// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.core.ssh

import dev.nutus.core.NutusException
import dev.nutus.core.SshAuthCheck
import dev.nutus.core.SshHost
import dev.nutus.core.openpgpSignatureTypeName
import dev.nutus.core.openpgpV4SignInput
import dev.nutus.core.pkcs11SignInput
import dev.nutus.core.link.PairedLaptop
import dev.nutus.core.link.toHex
import dev.nutus.core.proto.Alg
import dev.nutus.core.proto.ContextField
import dev.nutus.core.proto.Decision
import dev.nutus.core.proto.Failure
import dev.nutus.core.proto.FailureStatus
import dev.nutus.core.proto.KeyInfo
import dev.nutus.core.proto.KeyOrigin
import dev.nutus.core.proto.PayloadKind
import dev.nutus.core.proto.Protection
import dev.nutus.core.proto.Purpose
import dev.nutus.core.proto.SignRequest
import dev.nutus.core.proto.SignResponse
import dev.nutus.core.proto.SshFacts
import dev.nutus.core.proto.Storage
import dev.nutus.core.proto.Via
import dev.nutus.core.gitPolicy
import dev.nutus.core.proto.GitFacts
import dev.nutus.core.sshCheckAuth
import dev.nutus.core.sshCheckSshsig
import dev.nutus.core.sshsigNamespaceGit
import dev.nutus.core.sshPolicy
import dev.nutus.core.sshSignature

/**
 * A host key approved for a key, by its `SHA256:` fingerprint, from one
 * laptop: another laptop (a newly paired one, say) asks again.
 */
data class KnownHost(
    val fingerprint: String,
    /** Host key, SSH wire format. */
    val key: ByteArray,
    /** Unix time of the first approval. */
    val since: Long,
    /** Trust always: sign for this host without asking (app-policy keys only). */
    val trusted: Boolean,
    /**
     * The laptop it was approved from ([PairedLaptop.fingerprint], its
     * static key). Null for hosts approved before 0.2.1, which apply to the
     * laptops already paired then.
     */
    val laptop: String? = null,
) {
    /** Whether this approval counts for requests from `l`. */
    fun appliesTo(l: PairedLaptop): Boolean =
        if (laptop != null) laptop == l.fingerprint else l.created <= since

    override fun equals(other: Any?) =
        other is KnownHost && other.fingerprint == fingerprint && other.trusted == trusted && other.laptop == laptop
    override fun hashCode() = fingerprint.hashCode()
}

/**
 * A signing key in the Keystore (the private key never leaves it), or an
 * imported Ed25519 key wrapped by a Keystore key (`storage` software).
 */
class SshKey(
    val id: ByteArray,
    val label: String,
    val alg: Alg,
    val purpose: Purpose,
    val protection: Protection,
    val storage: Storage,
    val origin: KeyOrigin,
    val created: Long,
    /** SubjectPublicKeyInfo DER. */
    val spki: ByteArray,
    val knownHosts: List<KnownHost>,
    /** Replaced by `nutus rotate`; kept until the user deletes it. */
    val retiring: Boolean = false,
) {
    val idHex: String get() = id.toHex()

    fun keyInfo(): KeyInfo = KeyInfo(
        keyId = id,
        alg = alg,
        purpose = purpose,
        protection = protection,
        storage = storage,
        origin = origin,
        label = label,
        created = created.toULong(),
        publicKey = spki,
        totpOrigins = emptyList(),
        retiring = retiring,
    )
}

/** What the Keystore did with a signing attempt. */
sealed class SignOutcome {
    /** DER ECDSA, raw Ed25519 or raw PKCS#1 v1.5. */
    class Signed(val raw: ByteArray) : SignOutcome()
    /** The key needs a fresh user authentication (window keys past the hour). */
    data object NeedsAuth : SignOutcome()
    class Failed(val why: String) : SignOutcome()
}

/** Signs with Keystore keys (the app) or software keys (tests). */
interface SshSigner {
    /**
     * For keys that need authentication on every use: an operation to
     * authenticate (`BiometricPrompt.CryptoObject`), passed back to [sign].
     */
    fun prepare(key: SshKey, flags: UInt): Any?
    fun sign(key: SshKey, data: ByteArray, flags: UInt, authenticated: Any?): SignOutcome
}

/** Everything the approval screen shows for one SSH request. */
class SshView(
    val laptop: String,
    val key: SshKey,
    /** Verified by its `session-bind` host signature; null when unknown. */
    val destination: SshHost?,
    /** Verified hosts the agent was forwarded through, laptop side first. */
    val hops: List<SshHost>,
    /** The destination's key is new for this key. */
    val newHost: Boolean,
    /** Reported by the laptop: user name and context fields. */
    val user: String,
    val reported: List<ContextField>,
    val why: String,
    /** Trust always may be offered (app-policy key, verified, not forwarded). */
    val canTrust: Boolean,
    /**
     * The request came over ntfy (phone away). For a new host, a forwarded
     * agent or an unknown destination, the user confirms the fingerprint
     * explicitly then.
     */
    val away: Boolean = false,
)

/** The user's answer. */
class SshApproval(val trustAlways: Boolean, val authenticated: Any?)

/** Asks the user; calls `done` once: an approval, or null (declined: false, timeout: null). */
/** What the approval screen shows for a Git signature. */
class GitView(
    val laptop: String,
    val key: SshKey,
    /** Verified: the signature is valid only for this SSHSIG namespace; null for OpenPGP and PKCS#11. */
    val namespace: String?,
    /** Verified for SSHSIG and OpenPGP (the phone hashes); reported for PKCS#11. */
    val hashAlg: String,
    /** Reported by the laptop (the signing client). */
    val reported: List<ContextField>,
    val why: String,
    /** OpenPGP, verified: what kind of signature ("binary document", "subkey binding"). */
    val signatureType: String? = null,
    /** OpenPGP: not a document signature, it changes or vouches for keys. */
    val keyChange: Boolean = false,
)

/** Asks the user; `done` is called once: approval, or null with false (declined) or null (timeout). */
interface SshApprover {
    fun ask(view: SshView, crypto: Any?, done: (Boolean?, SshApproval?) -> Unit): Prompt
    fun askGit(view: GitView, crypto: Any?, done: (Boolean?, SshApproval?) -> Unit): Prompt
}

/** A question on the screen. */
fun interface Prompt {
    /** Takes it back unanswered: `done` is not called any more. False if it was answered already. */
    fun withdraw(): Boolean
}

/** What happened to a request, for notifications and the audit log. */
data class SshEvent(
    val time: Long,
    val laptop: String,
    val key: String,
    /** `SHA256:` of the verified destination, or null when unknown. */
    val host: String?,
    val hops: List<String>,
    /** `automatic`, `approved`, `denied`, `timeout`, `refused` or `error`. */
    val outcome: String,
    val reason: String? = null,
    /** For Git signatures: the verified SSHSIG namespace. */
    val namespace: String? = null,
)

/**
 * The phone's SSH rules (`protocol/ssh.md`, docs/design/keys-and-approvals.md):
 * known key of purpose `ssh-auth`, the core's checks of the request and its
 * bindings, the core's policy; approvals add the destination to the key's
 * known hosts.
 */
class SshResponder(
    private val keys: () -> List<SshKey>,
    private val signer: SshSigner,
    private val now: () -> Long,
    private val sinceUnlock: () -> Long?,
    private val unlockWindow: () -> Long,
    private val paused: () -> Boolean,
    private val approver: SshApprover,
    /** Records an approved host for the key and laptop; `true` = trust always. */
    private val remember: (SshKey, PairedLaptop, SshHost, Boolean) -> Unit,
    private val record: (SshEvent) -> Unit,
    /** The user approved a request: call [recheck] soon, where requests are handled. */
    private val approved: () -> Unit = {},
) {
    private val signed = ArrayDeque<Long>()

    fun keys(purpose: Purpose?): List<KeyInfo> =
        keys().filter { purpose == null || it.purpose == purpose }.map { it.keyInfo() }

    @Synchronized
    fun signsLast10Min(): Int {
        val t = now()
        while (signed.isNotEmpty() && signed.first() <= t - 600) signed.removeFirst()
        return signed.size
    }

    /** Last approval of an SSH login, per laptop, key and verified host (unix seconds). */
    private val hostApproved = HashMap<String, Long>()

    /** Last approval of a Git signature, per laptop and key (unix seconds). */
    private val gitApproved = HashMap<String, Long>()

    /** A request on the screen, waiting for the user. */
    private class Waiting(val recheck: (Waiting) -> Unit) {
        @Volatile
        var prompt: Prompt? = null
    }

    private val waiting = LinkedHashSet<Waiting>()

    /** Shows a question with `show`, and keeps the request for [recheck] until it is answered. */
    private fun wait(recheck: (Waiting) -> Unit, show: (answered: () -> Unit) -> Prompt) {
        val w = Waiting(recheck)
        synchronized(waiting) { waiting += w }
        w.prompt = show { synchronized(waiting) { waiting -= w } }
    }

    /** Takes a waiting request's question back; false if the user was quicker. */
    private fun withdraw(w: Waiting): Boolean {
        if (w.prompt?.withdraw() != true) return false
        synchronized(waiting) { waiting -= w }
        return true
    }

    /**
     * Decides the waiting requests again, after an unlock or an approval:
     * what the policy would now sign without asking is signed and its
     * question goes away. The policy is the one for a new request, so
     * nothing passes that would not pass if the laptop asked again. Call it
     * where [request] is called: one request at a time.
     */
    fun recheck() = synchronized(waiting) { waiting.toList() }.forEach { it.recheck(it) }

    /** `wanted`: whether the laptop still waits for the answer. */
    fun request(laptop: PairedLaptop, req: SignRequest, via: Via, wanted: () -> Boolean = { true }, reply: (SignResponse) -> Unit) {
        fun refuse(key: String, why: String) {
            reply(SignResponse.Failure(Failure(FailureStatus.Denied, why)))
            record(SshEvent(now(), laptop.name, key, null, emptyList(), "refused", why))
        }
        val key = keys().firstOrNull { it.id.contentEquals(req.keyId) }
            ?: return refuse(req.keyId.toHex(), "unknown key")
        // One purpose per key, checked here whatever the laptop claims.
        if (req.purpose != key.purpose) return refuse(key.label, "wrong purpose for this key")
        when {
            key.purpose == Purpose.GitSsh && req.payload.kind == PayloadKind.Sshsig ->
                return git(laptop, key, req, via, wanted, reply, ::refuse)
            key.purpose == Purpose.OpenPgp && req.payload.kind == PayloadKind.OpenPgpV4 ->
                return git(laptop, key, req, via, wanted, reply, ::refuse)
            // A bare digest could be a certification or a key binding: never.
            key.purpose == Purpose.OpenPgp && req.payload.kind == PayloadKind.OpenPgp ->
                return refuse(key.label, "bare OpenPGP digests are no longer signed: update nutus on the laptop")
            key.purpose == Purpose.OpenPgp -> return refuse(key.label, "this key only makes OpenPGP signatures")
            key.purpose == Purpose.Pkcs11 && req.payload.kind == PayloadKind.Pkcs11 ->
                return git(laptop, key, req, via, wanted, reply, ::refuse)
            key.purpose == Purpose.Pkcs11 -> return refuse(key.label, "this key only makes PKCS#11 signatures")
            key.purpose == Purpose.SshAuth && req.payload.kind == PayloadKind.Ssh -> {}
            key.purpose == Purpose.GitSsh -> return refuse(key.label, "this key only signs Git objects")
            key.purpose == Purpose.SshAuth -> return refuse(key.label, "this key is not for Git signatures")
            else -> return refuse(key.label, "this key is not an SSH key")
        }
        val check: SshAuthCheck = try {
            sshCheckAuth(req.payload.data, key.spki, req.flags, req.sessionBinds)
        } catch (e: NutusException) {
            return refuse(key.label, e.message ?: "invalid request")
        }
        val dest = check.destination
        val hostSlot = dest?.let { laptop.idHex + ":" + key.idHex + ":" + it.fingerprint }
        // Read afresh for each decision: approvals add known hosts.
        val facts = {
            // Known and trusted per laptop: pairing another laptop inherits nothing.
            val hosts = keys().firstOrNull { it.id.contentEquals(key.id) }?.knownHosts.orEmpty().filter { it.appliesTo(laptop) }
            val sinceHostApproval = hostSlot?.let { h -> synchronized(this) { hostApproved[h] } }
                ?.let { (now() - it).coerceAtLeast(0) }
            SshFacts(
                via = via,
                protection = key.protection,
                knownHost = dest?.let { d -> hosts.any { it.fingerprint == d.fingerprint } },
                forwarded = check.hops.isNotEmpty(),
                trusted = dest != null && hosts.any { it.fingerprint == dest.fingerprint && it.trusted },
                sinceUnlock = sinceUnlock()?.toULong(),
                unlockWindow = unlockWindow().toULong(),
                signsLast10Min = signsLast10Min().toUInt(),
                paused = paused(),
                sinceHostApproval = sinceHostApproval?.toULong(),
            )
        }
        val first = facts()
        val view = { why: String ->
            SshView(
                laptop = laptop.name,
                key = key,
                destination = dest,
                hops = check.hops,
                newHost = first.knownHost == false,
                user = check.user,
                reported = req.reported,
                why = why,
                canTrust = key.protection == Protection.AppPolicy && dest != null && check.hops.isEmpty(),
                away = via != Via.BLE,
            )
        }
        val event = { outcome: String, why: String? ->
            record(SshEvent(now(), laptop.name, key.label, dest?.fingerprint, check.hops.map { it.fingerprint }, outcome, why))
        }
        fun ask(why: String) {
            val again = { w: Waiting ->
                if (wanted() && sshPolicy(facts()) is Decision.Allow && withdraw(w)) {
                    sign(key, req, null, reply, retry = { ask(NEEDS_AUTH) }) { o, e -> event(o, e) }
                }
            }
            wait(again) { answered ->
                approver.ask(view(why), signer.prepare(key, req.flags)) { ok, approval ->
                    answered()
                    when {
                        ok == true && approval != null -> {
                            if (dest != null) remember(key, laptop, dest, approval.trustAlways)
                            if (hostSlot != null) synchronized(this) { hostApproved[hostSlot] = now() }
                            sign(key, req, approval.authenticated, reply, retry = null) { o, w -> event(o, w ?: why) }
                            approved()
                        }
                        ok == false -> {
                            reply(SignResponse.Failure(Failure(FailureStatus.Denied, "declined on the phone")))
                            event("denied", why)
                        }
                        else -> {
                            reply(SignResponse.Failure(Failure(FailureStatus.Timeout, null)))
                            event("timeout", why)
                        }
                    }
                }
            }
        }
        when (val d = sshPolicy(first)) {
            is Decision.Allow -> sign(key, req, null, reply, retry = { ask(NEEDS_AUTH) }) { o, w -> event(o, w) }
            is Decision.Ask -> ask(d.why)
            is Decision.Refuse -> refuse(key.label, d.why)
        }
    }

    /**
     * A Git signature: SSHSIG data for an allowed namespace (`protocol/ssh.md`),
     * or for an `openpgp` key a v4 signature whose hash the phone finishes
     * itself, reading the signature type (certifications and key bindings
     * always ask); or a PKCS#11 signature (`pkcs11` key): a SHA-2 digest.
     */
    private fun git(
        laptop: PairedLaptop,
        key: SshKey,
        req: SignRequest,
        via: Via,
        wanted: () -> Boolean,
        reply: (SignResponse) -> Unit,
        refuse: (String, String) -> Unit,
    ) {
        val openpgp = key.purpose == Purpose.OpenPgp || key.purpose == Purpose.Pkcs11
        // What the Keystore signs, the verified namespace (SSHSIG only) and the hash.
        var signatureType: UByte? = null
        val (data, namespace, hashAlg) = try {
            if (openpgp) {
                val hash = req.payload.hashAlg ?: return refuse(key.label, "no digest algorithm")
                val input = if (key.purpose == Purpose.Pkcs11) {
                    pkcs11SignInput(key.alg, hash, req.payload.data)
                } else {
                    val state = req.payload.hashState ?: return refuse(key.label, "no hash state")
                    val v4 = openpgpV4SignInput(key.alg, hash, req.payload.data, state)
                    signatureType = v4.sigType
                    v4.input
                }
                Triple(input, null, hash)
            } else {
                val c = sshCheckSshsig(req.payload.data, key.spki, req.flags, listOf(sshsigNamespaceGit()))
                Triple(req.payload.data, c.namespace, c.hashAlg)
            }
        } catch (e: NutusException) {
            return refuse(key.label, e.message ?: "invalid request")
        }
        val slot = laptop.idHex + ":" + key.idHex
        val facts = {
            val sinceApproval = synchronized(this) { gitApproved[slot] }?.let { (now() - it).coerceAtLeast(0) }
            GitFacts(
                via = via,
                protection = key.protection,
                sinceUnlock = sinceUnlock()?.toULong(),
                unlockWindow = unlockWindow().toULong(),
                sinceApproval = sinceApproval?.toULong(),
                signsLast10Min = signsLast10Min().toUInt(),
                paused = paused(),
                signatureType = signatureType,
            )
        }
        val event = { outcome: String, why: String? ->
            record(SshEvent(now(), laptop.name, key.label, null, emptyList(), outcome, why, namespace ?: if (key.purpose == Purpose.Pkcs11) "pkcs11" else "openpgp"))
        }
        fun ask(why: String) {
            val typeName = signatureType?.let { openpgpSignatureTypeName(it) }
            val view = GitView(laptop.name, key, namespace, hashAlg, req.reported, why, typeName, signatureType?.let { it > 1u } ?: false)
            val again = { w: Waiting ->
                if (wanted() && gitPolicy(facts()) is Decision.Allow && withdraw(w)) {
                    sign(key, req, null, reply, retry = { ask(NEEDS_AUTH) }, data = data, raw = openpgp) { o, e -> event(o, e) }
                }
            }
            wait(again) { answered ->
                approver.askGit(view, signer.prepare(key, req.flags)) { ok, approval ->
                    answered()
                    when {
                        ok == true && approval != null -> {
                            synchronized(this) { gitApproved[slot] = now() }
                            sign(key, req, approval.authenticated, reply, retry = null, data = data, raw = openpgp) { o, w -> event(o, w ?: why) }
                            approved()
                        }
                        ok == false -> {
                            reply(SignResponse.Failure(Failure(FailureStatus.Denied, "declined on the phone")))
                            event("denied", why)
                        }
                        else -> {
                            reply(SignResponse.Failure(Failure(FailureStatus.Timeout, null)))
                            event("timeout", why)
                        }
                    }
                }
            }
        }
        when (val d = gitPolicy(facts())) {
            is Decision.Allow -> sign(key, req, null, reply, retry = { ask(NEEDS_AUTH) }, data = data, raw = openpgp) { o, w -> event(o, w) }
            is Decision.Ask -> ask(d.why)
            is Decision.Refuse -> refuse(key.label, d.why)
        }
    }

    /** Signs; `retry` asks the user when the Keystore wants authentication. */
    private fun sign(
        key: SshKey,
        req: SignRequest,
        authenticated: Any?,
        reply: (SignResponse) -> Unit,
        retry: (() -> Unit)?,
        data: ByteArray = req.payload.data,
        /** OpenPGP: reply with the Keystore's signature as it is. */
        raw: Boolean = false,
        event: (String, String?) -> Unit,
    ) {
        val outcome = if (authenticated != null) "approved" else if (retry == null) "approved" else "automatic"
        when (val r = signer.sign(key, data, req.flags, authenticated)) {
            is SignOutcome.Signed -> {
                val sig = try {
                    if (raw) r.raw.copyOf() else sshSignature(key.alg, r.raw, req.flags)
                } catch (e: NutusException) {
                    reply(SignResponse.Failure(Failure(FailureStatus.Error, e.message)))
                    event("error", e.message)
                    return
                } finally {
                    r.raw.fill(0)
                }
                synchronized(this) { signed.addLast(now()) }
                reply(SignResponse.Signature(sig))
                event(outcome, null)
            }
            is SignOutcome.NeedsAuth -> if (retry != null) retry() else {
                reply(SignResponse.Failure(Failure(FailureStatus.Error, "the key was not authenticated")))
                event("error", "not authenticated")
            }
            is SignOutcome.Failed -> {
                reply(SignResponse.Failure(Failure(FailureStatus.Error, "keystore: ${r.why}")))
                event("error", r.why)
            }
        }
    }

    private companion object {
        const val NEEDS_AUTH = "the key needs your fingerprint or PIN"
    }
}
