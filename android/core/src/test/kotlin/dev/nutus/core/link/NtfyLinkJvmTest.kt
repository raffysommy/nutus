// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.core.link

import dev.nutus.core.Identity
import dev.nutus.core.decodeEnvelope
import dev.nutus.core.encodeEnvelope
import dev.nutus.core.ntfyReqTopic
import dev.nutus.core.ntfyRespTopic
import dev.nutus.core.onewayOpen
import dev.nutus.core.onewaySeal
import dev.nutus.core.proto.Alg
import dev.nutus.core.proto.Envelope
import dev.nutus.core.proto.ImportKey
import dev.nutus.core.proto.ImportResult
import dev.nutus.core.proto.KeyInfo
import dev.nutus.core.proto.KeyOrigin
import dev.nutus.core.proto.Keys
import dev.nutus.core.proto.ListKeys
import dev.nutus.core.proto.Protection
import dev.nutus.core.proto.Purpose
import dev.nutus.core.proto.RotateKey
import dev.nutus.core.proto.RotateResult
import dev.nutus.core.proto.Storage
import dev.nutus.core.proto.Message
import dev.nutus.core.proto.TotpRequest
import dev.nutus.core.proto.TotpResponse
import dev.nutus.core.proto.Via
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** The phone's ntfy side against frames sealed as the Rust laptop seals them. */
class NtfyLinkJvmTest {
    private val phone = Identity.generate()
    private val laptopId = Identity.generate()
    private val laptop = PairedLaptop(ByteArray(16) { 4 }, "laptop", laptopId.peer(), ByteArray(32) { 9 }, 0, "https://ntfy.example")
    private var clock = 1_800_000_000L

    private val posted = mutableListOf<Triple<String, String, ByteArray>>()
    private val fetched = mutableListOf<Triple<String, String, Long>>()
    /** What the `req` topic holds. */
    private val reqTopic = mutableListOf<ByteArray>()
    private val handled = mutableListOf<Pair<Message, Via>>()
    private val link = NtfyLink(
        identity = phone,
        laptops = { listOf(laptop) },
        requests = RequestHandler { _, msg, via, reply ->
            handled += msg to via
            reply(Message.Keys(Keys(listOf(key(Purpose.SshAuth), key(Purpose.Totp), key(Purpose.GitSsh)))))
        },
        post = { l, topic, frame -> posted += Triple(l.ntfy, topic, frame) },
        fetch = { l, topic, since -> fetched += Triple(l.ntfy, topic, since); reqTopic.toList() },
        now = { clock },
        sleep = { slept += it; onSleep(it) },
    )
    private val slept = mutableListOf<Long>()
    private var onSleep: (Long) -> Unit = {}

    private fun key(purpose: Purpose) = KeyInfo(
        ByteArray(16), Alg.EcdsaP256, purpose, Protection.PerUse, Storage.StrongBox, KeyOrigin.Generated,
        purpose.toString(), 0u, null, emptyList(), false,
    )

    private fun request(msg: Message, id: Byte = 1, ts: Long = clock, from: Identity = laptopId): ByteArray =
        onewaySeal(from, phone.peer(), encodeEnvelope(Envelope(1u, ByteArray(16) { id }, ts.toULong(), msg)))

    /** The laptop's view of the last answer. */
    private fun answer(): Envelope {
        val (server, topic, frame) = posted.last()
        assertEquals("https://ntfy.example", server)
        assertEquals(ntfyRespTopic(laptop.pairingKey), topic)
        return decodeEnvelope(onewayOpen(laptopId, phone.peer().x25519, frame))
    }

    @Test
    fun pingAndRequestsAreAnswered() {
        assertEquals(NtfyOutcome.ANSWERED, link.onFrame(laptop.idHex, request(Message.Ping, id = 1)))
        val pong = answer()
        assertEquals(Message.Pong, pong.msg)
        assertArrayEquals(ByteArray(16) { 1 }, pong.id)
        assertEquals(NtfyOutcome.ANSWERED, link.onFrame(laptop.idHex, request(Message.ListKeys(ListKeys(null)), id = 2)))
        assertTrue(answer().msg is Message.Keys)
        // The handler learns the request came over ntfy: its policy differs.
        assertEquals(Via.NTFY, handled.single().second)
    }

    @Test
    fun totpAndImportAreRefusedOverNtfy() {
        link.onFrame(laptop.idHex, request(Message.TotpRequest(TotpRequest(ByteArray(16), "https://example.org")), id = 3))
        val totp = answer().msg as Message.TotpResponse
        assertEquals("not over ntfy", (totp.v1 as TotpResponse.Failure).v1.reason)
        link.onFrame(laptop.idHex, request(Message.ImportKey(ImportKey(Purpose.SshAuth, Protection.PerUse, "k", ByteArray(0), null)), id = 4))
        val import = answer().msg as Message.ImportResult
        assertEquals("not over ntfy", (import.v1 as ImportResult.Failure).v1.reason)
        link.onFrame(laptop.idHex, request(Message.RotateKey(RotateKey(ByteArray(16), null, null)), id = 10))
        val rotate = answer().msg as Message.RotateResult
        assertEquals("not over ntfy", (rotate.v1 as RotateResult.Failure).v1.reason)
        assertTrue(handled.isEmpty())
    }

    @Test
    fun totpAccountsAreNotListedOverNtfy() {
        link.onFrame(laptop.idHex, request(Message.ListKeys(ListKeys(null)), id = 9))
        val keys = (answer().msg as Message.Keys).v1.keys
        assertEquals(listOf(Purpose.SshAuth, Purpose.GitSsh), keys.map { it.purpose })
    }

    @Test
    fun aRestartDoesNotAnswerTwice() {
        val file = kotlin.io.path.createTempFile("ntfy-seen").toFile().also { it.delete() }
        try {
            fun restarted() = NtfyLink(
                identity = phone,
                laptops = { listOf(laptop) },
                requests = RequestHandler { _, _, _, reply -> reply(Message.Pong) },
                post = { l, topic, frame -> posted += Triple(l.ntfy, topic, frame) },
                fetch = { _, _, _ -> emptyList() },
                now = { clock },
                seenFile = file,
            )
            val f = request(Message.Ping, id = 11)
            assertEquals(NtfyOutcome.ANSWERED, restarted().onFrame(laptop.idHex, f))
            clock += 60
            assertEquals(NtfyOutcome.STALE_OR_REPLAYED, restarted().onFrame(laptop.idHex, f))
            assertEquals(1, posted.size)
        } finally {
            file.delete()
        }
    }

    @Test
    fun staleReplayedForgedAndMisdirectedAreDropped() {
        val f = request(Message.Ping, id = 5)
        assertEquals(NtfyOutcome.ANSWERED, link.onFrame(laptop.idHex, f))
        assertEquals(NtfyOutcome.STALE_OR_REPLAYED, link.onFrame(laptop.idHex, f))
        assertEquals(NtfyOutcome.STALE_OR_REPLAYED, link.onFrame(laptop.idHex, request(Message.Ping, id = 6, ts = clock - 121)))
        assertEquals(NtfyOutcome.UNREADABLE, link.onFrame(laptop.idHex, request(Message.Ping, id = 7, from = Identity.generate())))
        assertEquals(NtfyOutcome.UNREADABLE, link.onFrame(laptop.idHex, byteArrayOf(6, 1, 2, 3)))
        assertEquals(NtfyOutcome.UNKNOWN_LAPTOP, link.onFrame("00", request(Message.Ping, id = 8)))
        assertEquals(1, posted.size)
    }

    @Test
    fun aWakeReadsTheReqTopicAndAnswersEachRequestOnce() {
        reqTopic += request(Message.Ping, id = 20)
        reqTopic += byteArrayOf(1, 2, 3)
        assertEquals(listOf(NtfyOutcome.ANSWERED, NtfyOutcome.UNREADABLE), link.onWake(laptop.idHex))
        assertEquals(Triple("https://ntfy.example", ntfyReqTopic(laptop.pairingKey), clock - 130), fetched.single())
        assertEquals(listOf(0L), slept)
        assertEquals(1, posted.size)
        // A second wake (another request, or a repeated push) re-reads the topic.
        reqTopic += request(Message.Ping, id = 21)
        assertEquals(
            listOf(NtfyOutcome.STALE_OR_REPLAYED, NtfyOutcome.UNREADABLE, NtfyOutcome.ANSWERED),
            link.onWake(laptop.idHex),
        )
        assertEquals(2, posted.size)
        assertEquals(listOf(NtfyOutcome.UNKNOWN_LAPTOP), link.onWake("00"))
    }

    @Test
    fun aWakeBeforeTheRequestIsReadableReadsAgain() {
        reqTopic += request(Message.Ping, id = 30)
        link.onWake(laptop.idHex)
        slept.clear()
        fetched.clear()
        // Only the old request is readable for now: read again, at most four times.
        assertEquals(List(4) { NtfyOutcome.STALE_OR_REPLAYED }, link.onWake(laptop.idHex))
        assertEquals(listOf(0L, 1000L, 2000L, 3000L), slept)
        assertEquals(4, fetched.size)
    }

    @Test
    fun mergedWakesReadUntilEveryRequestIsFound() {
        // Two wakes merged into one, the second request readable only later.
        val late = request(Message.Ping, id = 41)
        reqTopic += request(Message.Ping, id = 40)
        onSleep = { if (it == 2000L) reqTopic += late }
        link.onWake(laptop.idHex, wakes = 2)
        assertEquals(2, posted.size)
        assertEquals(listOf(0L, 1000L, 2000L), slept)
    }

    @Test
    fun anUnreadableFrameDoesNotEndTheReads() {
        reqTopic += byteArrayOf(1, 2, 3)
        onSleep = { if (it == 1000L) reqTopic += request(Message.Ping, id = 42) }
        link.onWake(laptop.idHex)
        assertEquals(1, posted.size)
    }
}
