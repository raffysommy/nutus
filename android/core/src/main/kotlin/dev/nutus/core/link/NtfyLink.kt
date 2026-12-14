// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.core.link

import dev.nutus.core.Identity
import dev.nutus.core.NtfyReplayCache
import dev.nutus.core.decodeEnvelope
import dev.nutus.core.encodeEnvelope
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
import dev.nutus.core.proto.TotpResponse
import dev.nutus.core.proto.Via

/** What happened to one push message, for logs and tests. */
enum class NtfyOutcome { ANSWERED, UNKNOWN_LAPTOP, UNREADABLE, STALE_OR_REPLAYED, IGNORED }

/**
 * The phone's side of the ntfy transport (`protocol/ntfy.md`): a request
 * arrives as a UnifiedPush message for the instance of one pairing, the
 * answer goes to that pairing's `resp` topic. Everything about the message
 * is checked here; the relay is untrusted.
 */
class NtfyLink(
    private val identity: Identity,
    private val laptops: () -> List<PairedLaptop>,
    private val requests: RequestHandler,
    /** Publishes `frame` to `topic` on the laptop's ntfy server (off the caller's thread). */
    private val post: (laptop: PairedLaptop, topic: String, frame: ByteArray) -> Unit,
    private val now: () -> Long = { System.currentTimeMillis() / 1000 },
) {
    private val replay = NtfyReplayCache()

    /** Handles the push message `frame` for UnifiedPush instance `instance` (a pairing id). */
    fun onPush(instance: String, frame: ByteArray): NtfyOutcome {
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
        val reply = { msg: Message ->
            val out = encodeEnvelope(Envelope(PhoneLink.PROTOCOL_VERSION, env.id, now().toULong(), msg))
            post(laptop, ntfyRespTopic(laptop.pairingKey), onewaySeal(identity, laptop.peer, out))
        }
        // TOTP, key import and rotation rely on proximity: never over ntfy.
        val notHere = Failure(FailureStatus.Denied, "not over ntfy")
        when (val m = env.msg) {
            is Message.Ping -> reply(Message.Pong)
            // TOTP accounts (labels, allowed sites) stay off the relay too.
            is Message.ListKeys -> requests.onRequest(laptop, m, Via.NTFY) { r ->
                reply(if (r is Message.Keys) Message.Keys(r.v1.copy(keys = r.v1.keys.filter { it.purpose != Purpose.Totp })) else r)
            }
            is Message.SignRequest -> requests.onRequest(laptop, m, Via.NTFY, reply)
            is Message.TotpRequest -> reply(Message.TotpResponse(TotpResponse.Failure(notHere)))
            is Message.ImportKey -> {
                m.v1.pkcs8.fill(0)
                reply(Message.ImportResult(ImportResult.Failure(notHere)))
            }
            is Message.RotateKey -> reply(Message.RotateResult(RotateResult.Failure(notHere)))
            else -> return NtfyOutcome.IGNORED
        }
        return NtfyOutcome.ANSWERED
    }
}
