// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.core.link

import dev.nutus.core.Identity
import dev.nutus.core.PairingInitiator
import dev.nutus.core.PairingResult
import dev.nutus.core.Peer
import dev.nutus.core.Session
import dev.nutus.core.decodeEnvelope
import dev.nutus.core.encodeEnvelope
import dev.nutus.core.pairingCode
import dev.nutus.core.proto.Envelope
import dev.nutus.core.proto.HelloAck
import dev.nutus.core.proto.Message
import dev.nutus.core.proto.PushAddress
import dev.nutus.core.proto.PairConfirm
import dev.nutus.core.proto.PairingQr
import dev.nutus.core.proto.Via
import dev.nutus.core.sessionAccept
import java.security.MessageDigest
import java.security.SecureRandom

/** A laptop this phone is paired with. `pairingKey` is secret. */
class PairedLaptop(
    val id: ByteArray,
    val name: String,
    val peer: Peer,
    val pairingKey: ByteArray,
    /** Unix time of pairing. */
    val created: Long,
    /** The laptop's ntfy server, from the pairing QR code (`protocol/ntfy.md`). */
    val ntfy: String = DEFAULT_NTFY,
) {
    val idHex: String get() = id.toHex()
    val fingerprint: String get() = fingerprint(peer.x25519)
}

/** What a link reports to the app. */
sealed interface LinkEvent {
    /** A session (or a rekey) with a paired laptop. */
    data class SessionStarted(val laptop: PairedLaptop, val rekey: Boolean) : LinkEvent

    /** Pairing reached the confirmation step: ask the user, then call [PhoneLink.decide]. */
    /** `code`: shown to the user, who types it on the laptop. */
    data class ConfirmPairing(val laptopName: String, val fingerprint: String, val code: String) : LinkEvent

    /** Both sides accepted; store the laptop. */
    data class Paired(val laptop: PairedLaptop) : LinkEvent

    /** Rejected on either side. */
    data class PairingFailed(val reason: String) : LinkEvent

    /** The laptop pinged (keepalive or `nutus ping`). */
    data object Pinged : LinkEvent
}

/**
 * Answers requests the link does not handle itself (ListKeys, TotpRequest,
 * later SignRequest). It may answer later, from any thread, after asking the
 * user; a reply after the link closed is dropped.
 */
fun interface RequestHandler {
    fun onRequest(laptop: PairedLaptop, msg: Message, via: Via, reply: (Message) -> Unit)
}

/** A protocol error: the caller drops the connection. */
class LinkException(message: String, cause: Throwable? = null) : Exception(message, cause)

/**
 * The phone's side of one link (`protocol/ble.md`, `protocol/noise.md`):
 * pairing as initiator, sessions and rekeys as responder, Hello and Ping.
 * Frames in and out are whole frames; BLE fragmentation is below this.
 * Not thread-safe by itself: calls are serialised with `@Synchronized`.
 */
class PhoneLink(
    private val identity: Identity,
    private val phoneName: String,
    private val advKey: ByteArray,
    private val laptops: () -> List<PairedLaptop>,
    private val send: (ByteArray) -> Unit,
    private val events: (LinkEvent) -> Unit,
    private val requests: RequestHandler = RequestHandler { _, _, _, _ -> },
    private val now: () -> Long = { System.currentTimeMillis() / 1000 },
    /** This phone's UnifiedPush endpoint for a laptop, reported in HelloAck. */
    private val pushEndpoint: (PairedLaptop) -> String? = { null },
    /** This phone's other push address (Firebase), reported in HelloAck. */
    private val pushAddress: () -> PushAddress? = { null },
) {
    private var closed = false
    private var session: Session? = null
    private var laptop: PairedLaptop? = null

    private var pairing: PairingInitiator? = null
    private var pairingNtfy: String = DEFAULT_NTFY
    private var paired: PairingResult? = null
    private var myDecision: Boolean? = null
    private var laptopDecision: Boolean? = null

    /** The laptop of the current session, if any. */
    @get:Synchronized
    val current: PairedLaptop? get() = laptop

    /** False once the link is gone: nobody waits for an answer. */
    @get:Synchronized
    val open: Boolean get() = !closed

    /** The link is gone: late replies are dropped. */
    @Synchronized
    fun close() {
        closed = true
        session = null
    }

    /** Starts pairing with the laptop that showed `qr`: sends pair-1. */
    @Synchronized
    fun startPairing(qr: PairingQr) {
        val p = PairingInitiator.start(identity, qr, phoneName)
        pairing = p
        pairingNtfy = qr.ntfyUrl
        send(p.firstFrame())
    }

    @Synchronized
    fun onFrame(frame: ByteArray) {
        try {
            when (frame.firstOrNull()?.toInt()) {
                FRAME_PAIR2 -> pair2(frame)
                FRAME_SESSION1 -> session1(frame)
                FRAME_TRANSPORT -> transport(frame)
                else -> throw LinkException("unexpected frame type ${frame.firstOrNull()}")
            }
        } catch (e: LinkException) {
            throw e
        } catch (e: Exception) {
            throw LinkException(e.message ?: e.toString(), e)
        }
    }

    /** The user's answer to [LinkEvent.ConfirmPairing]. */
    @Synchronized
    fun decide(accept: Boolean) {
        val s = paired?.session ?: return
        if (myDecision != null) return
        myDecision = accept
        val confirm = PairConfirm(accepted = accept, advKey = if (accept) advKey else null)
        send(s.encrypt(encodeEnvelope(request(Message.PairConfirm(confirm)))))
        settle()
    }

    private fun pair2(frame: ByteArray) {
        val p = pairing ?: throw LinkException("pair-2 without pairing")
        pairing = null
        val r = p.finish(frame)
        paired = r
        events(LinkEvent.ConfirmPairing(r.laptopName, fingerprint(r.laptop.x25519), pairingCode(r.session.handshakeHash())))
    }

    private fun session1(frame: ByteArray) {
        if (paired != null) throw LinkException("session-1 during pairing")
        val accepted = laptops().firstNotNullOfOrNull { l ->
            runCatching { l to sessionAccept(identity, l.peer, frame) }.getOrNull()
        } ?: throw LinkException("session-1 from no paired laptop")
        val (l, a) = accepted
        val before = laptop
        if (before != null && !before.id.contentEquals(l.id)) {
            throw LinkException("rekey from a different laptop")
        }
        send(a.frame)
        session = a.session
        laptop = l
        events(LinkEvent.SessionStarted(l, rekey = before != null))
    }

    private fun transport(frame: ByteArray) {
        val s = paired?.session ?: session ?: throw LinkException("transport frame without a session")
        val env = decodeEnvelope(s.decrypt(frame))
        val reply: Message = when (val m = env.msg) {
            is Message.Hello -> {
                if (PROTOCOL_VERSION !in m.v1.versions) throw LinkException("laptop speaks ${m.v1.versions}")
                Message.HelloAck(
                    HelloAck(PROTOCOL_VERSION, phoneName, emptyList(), laptop?.let(pushEndpoint), pushAddress()),
                )
            }
            is Message.Ping -> {
                events(LinkEvent.Pinged)
                Message.Pong
            }
            is Message.PairConfirm -> {
                if (paired == null || laptopDecision != null) throw LinkException("unexpected PairConfirm")
                laptopDecision = m.v1.accepted
                settle()
                return
            }
            is Message.ListKeys, is Message.TotpRequest, is Message.SignRequest, is Message.ImportKey, is Message.RotateKey,
            is Message.CtapRequest -> {
                val l = laptop ?: throw LinkException("request outside a session")
                if (paired != null) throw LinkException("request during pairing")
                requests.onRequest(l, m, Via.BLE) { r -> respond(env.id, r) }
                return
            }
            else -> return // Not for this phone version; ignored.
        }
        send(s.encrypt(encodeEnvelope(Envelope(PROTOCOL_VERSION, env.id, now().toULong(), reply))))
    }

    @Synchronized
    private fun respond(id: ByteArray, msg: Message) {
        if (closed) return
        val s = session ?: return
        send(s.encrypt(encodeEnvelope(Envelope(PROTOCOL_VERSION, id, now().toULong(), msg))))
    }

    /** Ends pairing once the outcome is known. */
    private fun settle() {
        val r = paired ?: return
        val mine = myDecision
        val theirs = laptopDecision
        when {
            mine == false -> fail("rejected on this phone")
            theirs == false -> fail("rejected on the laptop")
            mine == true && theirs == true -> {
                paired = null
                events(
                    LinkEvent.Paired(
                        PairedLaptop(r.pairingId, r.laptopName, r.laptop, r.pairingKey, now(), pairingNtfy),
                    ),
                )
            }
        }
    }

    private fun fail(reason: String) {
        paired = null
        events(LinkEvent.PairingFailed(reason))
    }

    private fun request(msg: Message): Envelope {
        val id = ByteArray(16).also { random.nextBytes(it) }
        return Envelope(PROTOCOL_VERSION, id, now().toULong(), msg)
    }

    companion object {
        const val FRAME_PAIR2 = 0x02
        const val FRAME_SESSION1 = 0x03
        const val FRAME_TRANSPORT = 0x05
        val PROTOCOL_VERSION: ULong = 1u
        private val random = SecureRandom()
    }
}

/** The ntfy server of pairings made before it was stored. */
const val DEFAULT_NTFY = "https://ntfy.sh"

fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

/** First 8 bytes of SHA-256 of a key, in groups of four hex digits (as the CLI shows). */
fun fingerprint(key: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(key).copyOf(8).toList().chunked(2)
        .joinToString(":") { it.toByteArray().toHex() }
