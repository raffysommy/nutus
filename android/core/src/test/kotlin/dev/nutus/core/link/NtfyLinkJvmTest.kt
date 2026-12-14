// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.core.link

import dev.nutus.core.Identity
import dev.nutus.core.decodeEnvelope
import dev.nutus.core.encodeEnvelope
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
    private val handled = mutableListOf<Pair<Message, Via>>()
    private val link = NtfyLink(
        identity = phone,
        laptops = { listOf(laptop) },
        requests = RequestHandler { _, msg, via, reply ->
            handled += msg to via
            reply(Message.Keys(Keys(listOf(key(Purpose.SshAuth), key(Purpose.Totp), key(Purpose.GitSsh)))))
        },
        post = { l, topic, frame -> posted += Triple(l.ntfy, topic, frame) },
        now = { clock },
    )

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
        assertEquals(NtfyOutcome.ANSWERED, link.onPush(laptop.idHex, request(Message.Ping, id = 1)))
        val pong = answer()
        assertEquals(Message.Pong, pong.msg)
        assertArrayEquals(ByteArray(16) { 1 }, pong.id)
        assertEquals(NtfyOutcome.ANSWERED, link.onPush(laptop.idHex, request(Message.ListKeys(ListKeys(null)), id = 2)))
        assertTrue(answer().msg is Message.Keys)
        // The handler learns the request came over ntfy: its policy differs.
        assertEquals(Via.NTFY, handled.single().second)
    }

    @Test
    fun totpAndImportAreRefusedOverNtfy() {
        link.onPush(laptop.idHex, request(Message.TotpRequest(TotpRequest(ByteArray(16), "https://example.org")), id = 3))
        val totp = answer().msg as Message.TotpResponse
        assertEquals("not over ntfy", (totp.v1 as TotpResponse.Failure).v1.reason)
        link.onPush(laptop.idHex, request(Message.ImportKey(ImportKey(Purpose.SshAuth, Protection.PerUse, "k", ByteArray(0), null)), id = 4))
        val import = answer().msg as Message.ImportResult
        assertEquals("not over ntfy", (import.v1 as ImportResult.Failure).v1.reason)
        link.onPush(laptop.idHex, request(Message.RotateKey(RotateKey(ByteArray(16), null, null)), id = 10))
        val rotate = answer().msg as Message.RotateResult
        assertEquals("not over ntfy", (rotate.v1 as RotateResult.Failure).v1.reason)
        assertTrue(handled.isEmpty())
    }

    @Test
    fun totpAccountsAreNotListedOverNtfy() {
        link.onPush(laptop.idHex, request(Message.ListKeys(ListKeys(null)), id = 9))
        val keys = (answer().msg as Message.Keys).v1.keys
        assertEquals(listOf(Purpose.SshAuth, Purpose.GitSsh), keys.map { it.purpose })
    }

    @Test
    fun staleReplayedForgedAndMisdirectedAreDropped() {
        val f = request(Message.Ping, id = 5)
        assertEquals(NtfyOutcome.ANSWERED, link.onPush(laptop.idHex, f))
        assertEquals(NtfyOutcome.STALE_OR_REPLAYED, link.onPush(laptop.idHex, f))
        assertEquals(NtfyOutcome.STALE_OR_REPLAYED, link.onPush(laptop.idHex, request(Message.Ping, id = 6, ts = clock - 121)))
        assertEquals(NtfyOutcome.UNREADABLE, link.onPush(laptop.idHex, request(Message.Ping, id = 7, from = Identity.generate())))
        assertEquals(NtfyOutcome.UNREADABLE, link.onPush(laptop.idHex, byteArrayOf(6, 1, 2, 3)))
        assertEquals(NtfyOutcome.UNKNOWN_LAPTOP, link.onPush("00", request(Message.Ping, id = 8)))
        assertEquals(1, posted.size)
    }
}
