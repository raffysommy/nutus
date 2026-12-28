// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.core.link

import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * The phone's threads (docs/design/architecture.md, "Threads on the
 * phone"). Only quick work runs on [link], so pings and new sessions are
 * answered whatever else goes on: the laptop drops a link that does not
 * answer within seconds.
 */
class PhoneWork(
    /** Reads the `req` topic for `wakes` merged wakes of one pairing; may block. */
    private val onWake: (instance: String, wakes: Int) -> Unit,
    /** Work that threw: logged, never fatal. */
    private val onError: (Throwable) -> Unit = {},
) {
    /** Bluetooth: frames, sessions, advertising. Never block it. */
    val link: ExecutorService = single("nutus-link")

    /**
     * Signature requests, one at a time: the policy reads how many were
     * signed before, so a decision and its signature must not interleave
     * with another's.
     */
    private val signing = single("nutus-sign")

    /** Reads of the `req` topics, which wait and retry. */
    private val waking = single("nutus-wake")

    /** Answers over ntfy: not behind a read that waits, nor behind each other. */
    private val posting = Executors.newFixedThreadPool(POSTS) { Thread(it, "nutus-post") }

    /** Wakes not handled yet, per pairing. */
    private val wakes = HashMap<String, Int>()

    /**
     * Runs `block` after the signature requests before it, unless `wanted`
     * is false by then: nobody waits for the answer of a link that is gone.
     */
    fun sign(wanted: () -> Boolean, failed: (Throwable) -> Unit, block: () -> Unit) = signing.execute {
        if (!wanted()) return@execute
        guarded {
            try {
                block()
            } catch (e: Exception) {
                failed(e)
                throw e
            }
        }
    }

    /** A wake for a pairing. Wakes that arrive before their turn become one read of the topic. */
    fun wake(instance: String) {
        val first = synchronized(wakes) {
            val n = wakes[instance] ?: 0
            wakes[instance] = n + 1
            n == 0
        }
        if (!first) return
        waking.execute {
            val n = synchronized(wakes) { wakes.remove(instance) } ?: return@execute
            guarded { onWake(instance, n) }
        }
    }

    /** Publishes an answer over ntfy; may block. */
    fun post(block: () -> Unit) = posting.execute { guarded(block) }

    fun shutdown() = listOf(link, signing, waking, posting).forEach { it.shutdown() }

    private fun guarded(block: () -> Unit) {
        try {
            block()
        } catch (e: Exception) {
            onError(e)
        }
    }

    private companion object {
        const val POSTS = 4
        fun single(name: String): ExecutorService = Executors.newSingleThreadExecutor { Thread(it, name) }
    }
}
