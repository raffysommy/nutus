// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.core.link

import dev.nutus.core.Identity
import dev.nutus.core.TestLaptop
import dev.nutus.core.encodeEnvelope
import dev.nutus.core.onewaySeal
import dev.nutus.core.parsePairingQrText
import dev.nutus.core.proto.Envelope
import dev.nutus.core.proto.Message
import dev.nutus.core.proto.ListKeys
import dev.nutus.core.proto.PairConfirm
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The phone keeps answering Bluetooth while ntfy reads and signatures take their time. */
class PhoneWorkJvmTest {
    private val phone = Identity.generate()
    private val runs = CopyOnWriteArrayList<Int>()
    private var onWake: (String, Int) -> Unit = { _, _ -> }
    private val work = PhoneWork(onWake = { i, n -> runs += n; onWake(i, n) })

    @After
    fun stop() = work.shutdown()

    /** A laptop on a Bluetooth link whose frames run on the link thread. */
    private inner class Ble(handler: RequestHandler = RequestHandler { _, _, _, _ -> }) {
        val laptop = TestLaptop()
        val sent = LinkedBlockingQueue<ByteArray>()
        private val paired = CopyOnWriteArrayList<PairedLaptop>()
        private val events = { e: LinkEvent -> if (e is LinkEvent.Paired) paired += e.laptop }
        private fun newLink(h: RequestHandler) =
            PhoneLink(phone, "Pixel", ByteArray(32), { paired }, { sent.add(it) }, events, h)

        init {
            val p = newLink(handler)
            p.startPairing(parsePairingQrText(laptop.qrText()))
            p.onFrame(laptop.answerPair1(next()))
            p.onFrame(laptop.encrypt(env(Message.PairConfirm(PairConfirm(true, null)))))
            p.decide(true)
            laptop.decrypt(next())
        }

        val link = newLink(handler)
        fun next(): ByteArray = sent.poll(5, TimeUnit.SECONDS) ?: error("the phone did not answer in time")
        fun send(frame: ByteArray) = work.link.execute { link.onFrame(frame) }
        fun connect() {
            send(laptop.startSession())
            laptop.finishSession(next())
        }
        fun ping() {
            send(laptop.encrypt(env(Message.Ping)))
            assertEquals(Message.Pong, laptop.decrypt(next()).msg)
        }
    }

    private fun env(msg: Message, id: Byte = 3) = Envelope(1u, ByteArray(16) { id }, 0u, msg)

    @Test
    fun aBurstOfWakesDoesNotHoldUpAReconnect() {
        val clock = 1_800_000_000L
        val sender = Identity.generate()
        val away = PairedLaptop(ByteArray(16) { 4 }, "away", sender.peer(), ByteArray(32) { 9 }, 0)
        val topic = List(15) {
            onewaySeal(sender, phone.peer(), encodeEnvelope(Envelope(1u, ByteArray(16) { _ -> it.toByte() }, clock.toULong(), Message.Ping)))
        }
        val reading = CountDownLatch(1)
        val release = CountDownLatch(1)
        val answers = CountDownLatch(15)
        val posts = CopyOnWriteArrayList<String>()
        val ntfy = NtfyLink(
            identity = phone,
            laptops = { listOf(away) },
            requests = RequestHandler { _, _, _, _ -> },
            post = { _, t, _ -> work.post { posts += t; answers.countDown() } },
            fetch = { _, _, _ ->
                reading.countDown()
                release.await(20, TimeUnit.SECONDS)
                topic
            },
            now = { clock },
            sleep = {},
        )
        onWake = { i, n -> ntfy.onWake(i, n) }
        val ble = Ble()
        repeat(15) { work.wake(away.idHex) }
        assertTrue(reading.await(5, TimeUnit.SECONDS))

        // The ntfy read hangs; the laptop comes back over Bluetooth.
        ble.connect()
        ble.ping()

        release.countDown()
        assertTrue(answers.await(5, TimeUnit.SECONDS))
        assertEquals(15, posts.size)
        // The wakes that piled up were one more read, not fourteen.
        val drained = CountDownLatch(1)
        onWake = { _, _ -> drained.countDown() }
        work.wake("other")
        assertTrue(drained.await(5, TimeUnit.SECONDS))
        assertTrue("$runs", runs.size <= 3)
        assertEquals(16, runs.sum())
    }

    @Test
    fun aSlowSignatureDoesNotHoldUpPings() {
        val signing = CountDownLatch(1)
        val release = CountDownLatch(1)
        // ListKeys stands for a signature: any message the handler gets.
        val ble = Ble { _, _, _, reply ->
            work.sign({ true }, {}) {
                signing.countDown()
                release.await(20, TimeUnit.SECONDS)
                reply(Message.Pong)
            }
        }
        ble.connect()
        ble.send(ble.laptop.encrypt(env(Message.ListKeys(ListKeys(null)), id = 7)))
        assertTrue(signing.await(5, TimeUnit.SECONDS))
        ble.ping()
        release.countDown()
        assertEquals(7.toByte(), ble.laptop.decrypt(ble.next()).id[0])
    }

    @Test
    fun aSignatureNobodyWaitsForIsDropped() {
        val ble = Ble()
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val ran = CopyOnWriteArrayList<String>()
        work.sign({ ble.link.open }, {}) {
            started.countDown()
            release.await(20, TimeUnit.SECONDS)
            ran += "first"
        }
        work.sign({ ble.link.open }, {}) { ran += "queued" }
        assertTrue(started.await(5, TimeUnit.SECONDS))
        ble.link.close()
        release.countDown()
        val end = CountDownLatch(1)
        work.sign({ true }, {}) { end.countDown() }
        assertTrue(end.await(5, TimeUnit.SECONDS))
        assertEquals(listOf("first"), ran)
    }

    @Test
    fun workThatThrowsIsReportedAndTheNextRuns() {
        val failed = LinkedBlockingQueue<Throwable>()
        work.sign({ true }, { failed.add(it) }) { error("boom") }
        assertNotNull(failed.poll(5, TimeUnit.SECONDS))
        val next = CountDownLatch(1)
        work.sign({ true }, {}) { next.countDown() }
        assertTrue(next.await(5, TimeUnit.SECONDS))
    }
}
