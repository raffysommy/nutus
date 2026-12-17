// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.core.link

import dev.nutus.core.BleFragmenter
import dev.nutus.core.BleReassembler
import dev.nutus.core.Identity
import dev.nutus.core.TestLaptop
import dev.nutus.core.generateKemSeed
import dev.nutus.core.parsePairingQrText
import dev.nutus.core.proto.Envelope
import dev.nutus.core.proto.Hello
import dev.nutus.core.proto.Message
import dev.nutus.core.proto.PairConfirm
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** The phone's engine against the Rust laptop roles, with BLE fragmentation in between. */
class PhoneLinkJvmTest {
    private val advKey = ByteArray(32) { 0x5a }

    /** Frames from the phone, after fragmenting and reassembling at the minimum MTU. */
    private class Wire {
        val frag = BleFragmenter(23u)
        val re = BleReassembler()
        val frames = ArrayDeque<ByteArray>()
        fun send(frame: ByteArray) {
            for (f in frag.fragment(frame)) re.push(f)?.let { frames.add(it) }
        }
        fun next(): ByteArray = frames.removeFirstOrNull() ?: error("phone sent nothing")
    }

    private class Rig(advKey: ByteArray, val identity: Identity = Identity.generate()) {
        val laptop: TestLaptop = TestLaptop()
        val wire = Wire()
        val events = mutableListOf<LinkEvent>()
        val paired = mutableListOf<PairedLaptop>()
        val link = PhoneLink(identity, "Pixel 9", advKey, { paired.toList() }, wire::send, { events += it })
    }

    private fun env(msg: Message) = Envelope(1u, ByteArray(16) { 3 }, 0u, msg)

    private fun pair(r: Rig, phoneAccepts: Boolean, laptopAccepts: Boolean) {
        r.link.startPairing(parsePairingQrText(r.laptop.qrText()))
        r.link.onFrame(r.laptop.answerPair1(r.wire.next()))
        val ask = r.events.removeFirst() as LinkEvent.ConfirmPairing
        assertEquals("test-laptop", ask.laptopName)
        assertEquals(fingerprint(r.laptop.peer().x25519), ask.fingerprint)
        // The code the phone shows is the one the laptop asks for.
        assertEquals(r.laptop.pairingCode(), ask.code)
        assertEquals(6, ask.code.length)
        // The laptop answers first here; the phone's user decides after.
        r.link.onFrame(r.laptop.encrypt(env(Message.PairConfirm(PairConfirm(laptopAccepts, null)))))
        r.link.decide(phoneAccepts)
        // After the laptop's rejection the phone has nothing more to say.
        if (!laptopAccepts) {
            assertTrue(r.wire.frames.isEmpty())
            return
        }
        val mine = r.laptop.decrypt(r.wire.next()).msg as Message.PairConfirm
        assertEquals(phoneAccepts, mine.v1.accepted)
        if (phoneAccepts) assertArrayEquals(advKey, mine.v1.advKey) else assertNull(mine.v1.advKey)
    }

    @Test
    fun pairingThenSessionsAndRekey() {
        val r = Rig(advKey)
        pair(r, phoneAccepts = true, laptopAccepts = true)
        val done = r.events.removeFirst() as LinkEvent.Paired
        assertEquals("test-laptop", done.laptop.name)
        assertEquals(32, done.laptop.pairingKey.size)
        r.paired += done.laptop

        // A new link: KK session, Hello, Ping, then a rekey on the same link.
        val link2 = PhoneLink(r.identity, "Pixel 9", advKey, { r.paired.toList() }, r.wire::send, { r.events += it })
        link2.onFrame(r.laptop.startSession())
        r.laptop.finishSession(r.wire.next())
        assertEquals(LinkEvent.SessionStarted(done.laptop, rekey = false), r.events.removeFirst())

        link2.onFrame(r.laptop.encrypt(env(Message.Hello(Hello(listOf(1u), "test-laptop", emptyList())))))
        val ack = r.laptop.decrypt(r.wire.next())
        assertTrue(ack.msg is Message.HelloAck)
        assertArrayEquals(ByteArray(16) { 3 }, ack.id)

        link2.onFrame(r.laptop.encrypt(env(Message.Ping)))
        assertEquals(Message.Pong, r.laptop.decrypt(r.wire.next()).msg)
        assertEquals(LinkEvent.Pinged, r.events.removeFirst())

        link2.onFrame(r.laptop.startSession())
        r.laptop.finishSession(r.wire.next())
        assertEquals(LinkEvent.SessionStarted(done.laptop, rekey = true), r.events.removeFirst())
        link2.onFrame(r.laptop.encrypt(env(Message.Ping)))
        assertEquals(Message.Pong, r.laptop.decrypt(r.wire.next()).msg)
    }

    @Test
    fun rejectionOnEitherSide() {
        Rig(advKey).let { r ->
            pair(r, phoneAccepts = false, laptopAccepts = true)
            assertEquals(LinkEvent.PairingFailed("rejected on this phone"), r.events.single())
        }
        Rig(advKey).let { r ->
            pair(r, phoneAccepts = true, laptopAccepts = false)
            assertEquals(LinkEvent.PairingFailed("rejected on the laptop"), r.events.single())
        }
    }

    @Test
    fun unknownLaptopIsRefused() {
        val r = Rig(advKey)
        pair(r, phoneAccepts = true, laptopAccepts = true)
        // Paired with nobody: session-1 matches no key.
        val stranger = PhoneLink(Identity.generate(), "Pixel 9", advKey, { emptyList() }, r.wire::send, {})
        try {
            stranger.onFrame(r.laptop.startSession())
            fail("accepted a session from an unknown laptop")
        } catch (_: LinkException) {
        }
    }

    @Test
    fun keystoreBackedIdentityInteroperates() {
        // A software stand-in for the Keystore key, through the callback.
        val sw = Identity.generate()
        val ks = object : dev.nutus.core.KeystoreDh {
            override fun publicKey() = sw.x25519Public()
            override fun dh(peer: ByteArray) = dev.nutus.core.x25519DhForTest(sw.x25519Private()!!, peer)
        }
        val id = Identity.withKeystore(ks, generateKemSeed())
        assertNull(id.x25519Private())
        val r = Rig(advKey, id)
        pair(r, phoneAccepts = true, laptopAccepts = true)
        assertTrue(r.events.single() is LinkEvent.Paired)
    }
}
