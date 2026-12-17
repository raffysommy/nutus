// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.core.fido

import dev.nutus.core.FidoKeyAgreement
import dev.nutus.core.fidoAssertionAuthData
import dev.nutus.core.fidoAssertionResponse
import dev.nutus.core.fidoGetInfo
import dev.nutus.core.fidoMakeCredentialAuthData
import dev.nutus.core.fidoMakeCredentialResponse
import dev.nutus.core.fidoParse
import dev.nutus.core.link.PairedLaptop
import dev.nutus.core.link.toHex
import dev.nutus.core.proto.Alg
import dev.nutus.core.proto.CtapRequest
import dev.nutus.core.proto.CtapResponse
import dev.nutus.core.proto.Failure
import dev.nutus.core.proto.FailureStatus
import dev.nutus.core.proto.FidoCommand
import dev.nutus.core.proto.FidoUser
import dev.nutus.core.proto.GetAssertion
import dev.nutus.core.proto.KeyInfo
import dev.nutus.core.proto.KeyOrigin
import dev.nutus.core.proto.Keys
import dev.nutus.core.proto.MakeCredential
import dev.nutus.core.proto.Protection
import dev.nutus.core.proto.Purpose
import dev.nutus.core.proto.Storage
import dev.nutus.core.proto.Via
import java.security.SecureRandom

/** A FIDO credential: a Keystore P-256 key (and HMAC key) bound to one site. */
class FidoCredential(
    /** Credential id (16 random bytes); also names the Keystore keys. */
    val id: ByteArray,
    val rpId: String,
    val userId: ByteArray,
    val userName: String?,
    val displayName: String?,
    /** A passkey: found by site alone, without a credential id. */
    val discoverable: Boolean,
    /** Unix time of creation. */
    val created: Long,
    val storage: Storage,
    val spki: ByteArray,
    /**
     * credProtect level: 1 any use, 2 found by site alone only after user
     * verification, 3 only after user verification.
     */
    val credProtect: Int = 1,
) {
    val idHex: String get() = id.toHex()

    /** What the Keys screen and `nutus keys` show. */
    val label: String get() = listOfNotNull(rpId, userName ?: displayName).joinToString(" · ")

    fun user(withNames: Boolean) = FidoUser(userId, if (withNames) userName else null, if (withNames) displayName else null)

    fun keyInfo(): KeyInfo = KeyInfo(
        keyId = id,
        alg = Alg.EcdsaP256,
        purpose = Purpose.Fido,
        protection = Protection.AppPolicy,
        storage = storage,
        origin = KeyOrigin.Generated,
        label = label,
        created = created.toULong(),
        publicKey = spki,
        totpOrigins = emptyList(),
        retiring = false,
    )
}

/** The credentials and their Keystore keys (the app's Keystore; plain keys in tests). */
interface FidoVault {
    fun credentials(): List<FidoCredential>

    /** Makes the keys for a new credential and stores it, replacing [replaces]. */
    fun create(
        rpId: String,
        user: FidoUser,
        discoverable: Boolean,
        credProtect: Int,
        replaces: FidoCredential?,
    ): FidoCredential

    /** ECDSA P-256 with SHA-256 over `data`, DER. */
    fun sign(credential: FidoCredential, data: ByteArray): ByteArray

    /** HMAC-SHA-256 with the credential's hmac-secret key. */
    fun hmac(credential: FidoCredential, data: ByteArray): ByteArray
}

/** What the user is asked. */
data class FidoView(
    val laptop: String,
    val kind: Kind,
    /** As reported by the laptop (the browser checked it, the phone cannot). */
    val rpId: String,
    val rpName: String?,
    /** Accounts involved (user names or display names). */
    val accounts: List<String>,
) {
    enum class Kind { REGISTER, SIGN_IN, SELECT }
}

/** Asks the user; `done(true)` only after a biometric or the screen lock. */
fun interface FidoApprover {
    fun ask(laptop: PairedLaptop, view: FidoView, done: (Boolean?) -> Unit)
}

/** What happened, for the notification and the audit log. */
data class FidoEvent(
    val time: Long,
    val laptop: String,
    val rpId: String,
    /** `register`, `sign-in`, `probe` or `select`. */
    val kind: String,
    /** `approved`, `automatic`, `denied`, `timeout`, `refused` or `error`. */
    val outcome: String,
    val reason: String? = null,
)

/**
 * The phone as a CTAP2 authenticator (docs/design/features.md, "Passkeys and security key"). Requests come
 * from the laptop's virtual security key over BLE only. Every operation
 * that needs user presence is approved on the phone with a biometric or the
 * screen lock, so approved responses carry both UP and UV. Silent probes
 * (`up=false`, used by browsers to find which key holds a credential) are
 * answered without asking and without either flag, and reveal only that the
 * credential exists: the signature covers a hash the phone picks, not the
 * laptop's, and extensions (hmac-secret) are never computed.
 */
class FidoResponder(
    private val vault: FidoVault,
    private val approver: FidoApprover,
    /** Unix seconds. */
    private val now: () -> Long,
    private val record: (FidoEvent) -> Unit,
) {
    private val keyAgreement: FidoKeyAgreement by lazy { FidoKeyAgreement() }

    /** Responses left for GetNextAssertion, per laptop. */
    private class Next(val laptop: String, val responses: ArrayDeque<ByteArray>, val until: Long)

    private var next: Next? = null

    private val random = SecureRandom()

    fun keys(purpose: Purpose?): Keys =
        Keys(if (purpose == null || purpose == Purpose.Fido) vault.credentials().map { it.keyInfo() } else emptyList())

    fun request(laptop: PairedLaptop, req: CtapRequest, via: Via, reply: (CtapResponse) -> Unit) {
        if (via != Via.BLE) {
            reply(CtapResponse.Failure(Failure(FailureStatus.Denied, "ctap is refused over ntfy")))
            return
        }
        val ctap: (ByteArray) -> Unit = { reply(CtapResponse.Ctap(it)) }
        when (val c = fidoParse(req.ctap)) {
            is FidoCommand.GetInfo -> ctap(fidoGetInfo())
            is FidoCommand.MakeCredential -> makeCredential(laptop, c.v1, ctap)
            is FidoCommand.GetAssertion -> getAssertion(laptop, c.v1, ctap)
            is FidoCommand.GetNextAssertion -> ctap(nextAssertion(laptop))
            is FidoCommand.ClientPin -> ctap(
                if (c.protocol == 1UL && c.subCommand == 2UL) keyAgreement.clientPinResponse() else status(PIN_NOT_SET),
            )
            is FidoCommand.Selection -> select(laptop, ctap) { ok -> if (ok) status(OK) else status(OPERATION_DENIED) }
            // Credentials are removed one by one in the app, never wholesale by a laptop.
            is FidoCommand.Reset -> ctap(status(OPERATION_DENIED))
            is FidoCommand.Invalid -> ctap(status(c.status))
        }
    }

    private fun makeCredential(laptop: PairedLaptop, m: MakeCredential, ctap: (ByteArray) -> Unit) {
        // Chrome's "touch the key" request for CTAP 2.0 keys: no credential.
        if (m.rpId == DUMMY_RP) {
            select(laptop, ctap) { status(OPERATION_DENIED) }
            return
        }
        val refuse = { s: UByte, why: String ->
            ctap(status(s))
            record(FidoEvent(now(), laptop.name, m.rpId, "register", "refused", why))
        }
        if (!m.es256) return refuse(UNSUPPORTED_ALGORITHM, "the site offers no ES256")
        // A platform that believes a PIN is set: there is none.
        if (m.pinAuth != null) return refuse(if (m.pinAuth!!.isEmpty()) PIN_NOT_SET else PIN_AUTH_INVALID, "PIN")
        val mine = vault.credentials().filter { it.rpId == m.rpId }
        if (mine.any { c -> m.excludeList.any { it.contentEquals(c.id) } }) {
            return refuse(CREDENTIAL_EXCLUDED, "already registered")
        }
        val account = m.user.name ?: m.user.displayName ?: m.user.id.toHex()
        val view = FidoView(laptop.name, FidoView.Kind.REGISTER, m.rpId, m.rpName, listOf(account))
        approver.ask(laptop, view) { ok ->
            if (ok != true) {
                ctap(status(if (ok == null) USER_ACTION_TIMEOUT else OPERATION_DENIED))
                record(FidoEvent(now(), laptop.name, m.rpId, "register", if (ok == null) "timeout" else "denied"))
                return@ask
            }
            try {
                val replaces = if (m.rk) mine.firstOrNull { it.discoverable && it.userId.contentEquals(m.user.id) } else null
                val level = m.credProtect?.toInt() ?: 1
                val c = vault.create(m.rpId, m.user, m.rk, level, replaces)
                val authData = fidoMakeCredentialAuthData(m.rpId, c.id, c.spki, true, m.hmacSecret, m.credProtect)
                // Self attestation: the new key signs its own registration.
                ctap(fidoMakeCredentialResponse(authData, vault.sign(c, authData + m.clientDataHash)))
                record(FidoEvent(now(), laptop.name, m.rpId, "register", "approved"))
            } catch (e: Exception) {
                ctap(status(OTHER))
                record(FidoEvent(now(), laptop.name, m.rpId, "register", "error", e.message))
            }
        }
    }

    private fun getAssertion(laptop: PairedLaptop, g: GetAssertion, ctap: (ByteArray) -> Unit) {
        synchronized(this) { next = null }
        if (g.pinAuth != null) {
            ctap(status(if (g.pinAuth!!.isEmpty()) PIN_NOT_SET else PIN_AUTH_INVALID))
            return
        }
        val mine = vault.credentials().filter { it.rpId == g.rpId }
        val listed = if (g.allowList.isNotEmpty()) {
            mine.filter { c -> g.allowList.any { it.contentEquals(c.id) } }
        } else {
            mine.filter { it.discoverable }.sortedByDescending { it.created }
        }
        val silent = !g.up && !g.uv
        // credProtect: without user verification, level 3 is never found and
        // level 2 only by its credential id. (Approvals always verify.)
        val found = if (silent) {
            listed.filter { it.credProtect < 3 && (it.credProtect < 2 || g.allowList.isNotEmpty()) }
        } else {
            listed
        }
        if (found.isEmpty()) {
            ctap(status(NO_CREDENTIALS))
            if (!silent) record(FidoEvent(now(), laptop.name, g.rpId, "sign-in", "refused", "no credential for this site"))
            return
        }
        if (silent) {
            // A pre-flight check: the platform reads only the status. Signing
            // the laptop's hash would hand out a usable assertion (UP clear,
            // but ssh-keygen -Y verify and some servers accept that).
            val unusable = ByteArray(32).also { random.nextBytes(it) }
            ctap(assertions(laptop, g, found, up = false, uv = false, clientDataHash = unusable) ?: status(OTHER))
            record(FidoEvent(now(), laptop.name, g.rpId, "probe", "automatic"))
            return
        }
        val accounts = found.map { it.userName ?: it.displayName ?: it.userId.toHex() }
        approver.ask(laptop, FidoView(laptop.name, FidoView.Kind.SIGN_IN, g.rpId, null, accounts)) { ok ->
            if (ok != true) {
                ctap(status(if (ok == null) USER_ACTION_TIMEOUT else OPERATION_DENIED))
                record(FidoEvent(now(), laptop.name, g.rpId, "sign-in", if (ok == null) "timeout" else "denied"))
                return@ask
            }
            val r = assertions(laptop, g, found, up = g.up, uv = true)
            ctap(r ?: status(OTHER))
            record(FidoEvent(now(), laptop.name, g.rpId, "sign-in", if (r != null) "approved" else "error"))
        }
    }

    /**
     * Signs with every credential found; returns the first response and
     * keeps the rest for GetNextAssertion (the browser shows the accounts).
     */
    private fun assertions(
        laptop: PairedLaptop,
        g: GetAssertion,
        found: List<FidoCredential>,
        up: Boolean,
        uv: Boolean,
        clientDataHash: ByteArray = g.clientDataHash,
    ): ByteArray? = try {
        // Never without user presence (the parser already refuses it).
        val salts = if (up) g.hmacSecret?.let { keyAgreement.salts(it) } else null
        val discoverable = g.allowList.isEmpty()
        val count = if (discoverable) found.size.toUInt() else null
        val responses = found.map { c ->
            val ext = if (salts != null && g.hmacSecret != null) {
                val outputs = salts.map { vault.hmac(c, it) }
                try {
                    keyAgreement.hmacSecretExtension(g.hmacSecret!!, outputs)
                } finally {
                    outputs.forEach { it.fill(0) }
                }
            } else {
                null
            }
            val authData = fidoAssertionAuthData(g.rpId, up, uv, ext)
            val sig = vault.sign(c, authData + clientDataHash)
            fidoAssertionResponse(c.id, authData, sig, if (discoverable) c.user(uv) else null, count)
        }
        salts?.forEach { it.fill(0) }
        if (responses.size > 1) {
            synchronized(this) { next = Next(laptop.idHex, ArrayDeque(responses.drop(1)), now() + NEXT_SECS) }
        }
        responses.first()
    } catch (e: dev.nutus.core.NutusException) {
        // saltAuth did not match, or a bad platform key.
        status(PIN_AUTH_INVALID)
    } catch (e: Exception) {
        null
    }

    private fun nextAssertion(laptop: PairedLaptop): ByteArray = synchronized(this) {
        val n = next
        if (n == null || n.laptop != laptop.idHex || now() > n.until || n.responses.isEmpty()) {
            next = null
            return status(NOT_ALLOWED)
        }
        n.responses.removeFirst().also { if (n.responses.isEmpty()) next = null }
    }

    private fun select(laptop: PairedLaptop, ctap: (ByteArray) -> Unit, answer: (Boolean) -> ByteArray) {
        approver.ask(laptop, FidoView(laptop.name, FidoView.Kind.SELECT, "", null, emptyList())) { ok ->
            ctap(if (ok == null) status(USER_ACTION_TIMEOUT) else answer(ok))
            record(FidoEvent(now(), laptop.name, "", "select", if (ok == true) "approved" else if (ok == null) "timeout" else "denied"))
        }
    }

    companion object {
        /** Chrome's relying party for "touch your key" requests. */
        const val DUMMY_RP = ".dummy"
        /** GetNextAssertion must follow within this many seconds. */
        const val NEXT_SECS = 30L

        const val OK: UByte = 0x00u
        const val CREDENTIAL_EXCLUDED: UByte = 0x19u
        const val UNSUPPORTED_ALGORITHM: UByte = 0x26u
        const val OPERATION_DENIED: UByte = 0x27u
        const val NO_CREDENTIALS: UByte = 0x2eu
        const val USER_ACTION_TIMEOUT: UByte = 0x2fu
        const val NOT_ALLOWED: UByte = 0x30u
        const val PIN_AUTH_INVALID: UByte = 0x33u
        const val PIN_NOT_SET: UByte = 0x35u
        const val OTHER: UByte = 0x7fu

        fun status(s: UByte) = byteArrayOf(s.toByte())
    }
}
