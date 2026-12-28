// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.core.link

import dev.nutus.core.Identity
import dev.nutus.core.NtfyReplayCache
import dev.nutus.core.decodeEnvelope
import dev.nutus.core.encodeEnvelope
import dev.nutus.core.ntfyFreshSecs
import dev.nutus.core.ntfyReqTopic
import dev.nutus.core.ntfyRespTopic
import dev.nutus.core.onewayOpen
import dev.nutus.core.onewaySeal
import dev.nutus.core.proto.Envelope
import dev.nutus.core.proto.Failure
import dev.nutus.core.proto.FailureStatus
import dev.nutus.core.proto.ImportResult
import dev.nutus.core.proto.Message
import dev.nutus.core.proto.Purpose
import dev.nutus.core.proto.RotateResult
import dev.nutus.core.proto.CtapResponse
import dev.nutus.core.proto.TotpResponse
import dev.nutus.core.proto.Via
import java.io.File

/** What happened to one request frame, for logs and tests. */
enum class NtfyOutcome { ANSWERED, UNKNOWN_LAPTOP, UNREADABLE, STALE_OR_REPLAYED, IGNORED }

/**
 * The phone's side of the ntfy transport (`protocol/ntfy.md`): a push
 * message for the instance of one pairing is only a wake; the requests wait
 * on that pairing's `req` topic and the answers go to its `resp` topic.
 * Everything about a request is checked here; the relay is untrusted.
 */
class NtfyLink(
    private val identity: Identity,
    private val laptops: () -> List<PairedLaptop>,
    private val requests: RequestHandler,
    /** Publishes `frame` to `topic` on the laptop's ntfy server (off the caller's thread). */
    private val post: (laptop: PairedLaptop, topic: String, frame: ByteArray) -> Unit,
    /**
     * The frames published to `topic` on the laptop's ntfy server since
     * `since` (unix time); blocking, so call [onWake] off the main thread.
     */
    private val fetch: (laptop: PairedLaptop, topic: String, since: Long) -> List<ByteArray>,
    private val now: () -> Long = { System.currentTimeMillis() / 1000 },
    private val sleep: (Long) -> Unit = { Thread.sleep(it) },
    /**
     * Where the replay cache is kept across restarts, or null for memory
     * only. Without it a restart within the window would answer a request
     * read again from the server's cache a second time.
     */
    private val seenFile: File? = null,
) {
    private val replay = NtfyReplayCache().also { cache ->
        runCatching {
            seenFile?.takeIf { it.exists() }?.readLines()?.forEach { line ->
                val (id, expiry) = line.split(' ', limit = 2)
                cache.remember(id.chunked(2).map { it.toInt(16).toByte() }.toByteArray(), expiry.toULong())
            }
        }
    }

    /** Saves the ids still remembered; called after each accepted request. */
    private fun saveSeen() {
        val f = seenFile ?: return
        runCatching {
            val text = replay.entries(now().toULong()).joinToString("") { "${it.id.toHex()} ${it.expiry}\n" }
            val tmp = File(f.path + ".tmp")
            tmp.writeText(text)
            tmp.renameTo(f)
        }
    }

    /**
     * A wake for push instance `instance` (a pairing id); its content does
     * not matter. Reads the pairing's `req` topic over the freshness window
     * and handles each frame; ones already answered are dropped as replays.
     * `wakes` is how many wakes this one stands for: each announced a
     * request, so it reads again until it has seen as many new ones.
     */
    fun onWake(instance: String, wakes: Int = 1): List<NtfyOutcome> {
        val laptop = laptops().firstOrNull { it.idHex == instance } ?: return listOf(NtfyOutcome.UNKNOWN_LAPTOP)
        val topic = ntfyReqTopic(laptop.pairingKey)
        val outcomes = mutableListOf<NtfyOutcome>()
        // ntfy.sh may take about a second to make a published message
        // readable, and a Firebase wake can be quicker: read again a few
        // times while fewer new requests than wakes have turned up. (Some
        // may have been answered on an earlier wake: then the reads run out.)
        var new = 0
        for (wait in RETRY_MS) {
            sleep(wait)
            // A little more than the window, for clock skew against the server.
            val since = now() - ntfyFreshSecs().toLong() - 10
            val round = fetch(laptop, topic, since).map { onFrame(instance, it) }
            outcomes += round
            new += round.count { it == NtfyOutcome.ANSWERED || it == NtfyOutcome.IGNORED }
            if (new >= wakes) break
        }
        return outcomes
    }

    companion object {
        /** Pauses before each read of the `req` topic after a wake. */
        val RETRY_MS = longArrayOf(0, 1000, 2000, 3000)
    }

    /** Handles the request frame `frame` read from the `req` topic of pairing `instance`. */
    fun onFrame(instance: String, frame: ByteArray): NtfyOutcome {
        val laptop = laptops().firstOrNull { it.idHex == instance } ?: return NtfyOutcome.UNKNOWN_LAPTOP
        val env = try {
            decodeEnvelope(onewayOpen(identity, laptop.peer.x25519, frame))
        } catch (e: Exception) {
            return NtfyOutcome.UNREADABLE
        }
        try {
            replay.check(env.id, env.ts, now().toULong())
        } catch (e: Exception) {
            return NtfyOutcome.STALE_OR_REPLAYED
        }
        saveSeen()
        val reply = { msg: Message ->
            val out = encodeEnvelope(Envelope(PhoneLink.PROTOCOL_VERSION, env.id, now().toULong(), msg))
            post(laptop, ntfyRespTopic(laptop.pairingKey), onewaySeal(identity, laptop.peer, out))
        }
        // TOTP, key import and rotation rely on proximity: never over ntfy.
        val notHere = Failure(FailureStatus.Denied, "not over ntfy")
        when (val m = env.msg) {
            is Message.Ping -> reply(Message.Pong)
            // TOTP accounts and passkeys (sites, account names) stay off the relay too.
            is Message.ListKeys -> requests.onRequest(laptop, m, Via.NTFY) { r ->
                val private = setOf(Purpose.Totp, Purpose.Fido)
                reply(if (r is Message.Keys) Message.Keys(r.v1.copy(keys = r.v1.keys.filter { it.purpose !in private })) else r)
            }
            is Message.SignRequest -> requests.onRequest(laptop, m, Via.NTFY, reply)
            is Message.TotpRequest -> reply(Message.TotpResponse(TotpResponse.Failure(notHere)))
            is Message.ImportKey -> {
                m.v1.pkcs8.fill(0)
                reply(Message.ImportResult(ImportResult.Failure(notHere)))
            }
            is Message.RotateKey -> reply(Message.RotateResult(RotateResult.Failure(notHere)))
            // A security key is used where the phone is: never through the relay.
            is Message.CtapRequest -> reply(Message.CtapResponse(CtapResponse.Failure(notHere)))
            else -> return NtfyOutcome.IGNORED
        }
        return NtfyOutcome.ANSWERED
    }
}
