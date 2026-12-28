// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.core.ssh

import dev.nutus.core.Peer
import dev.nutus.core.SshHost
import dev.nutus.core.link.PairedLaptop
import dev.nutus.core.link.PhoneWork
import dev.nutus.core.proto.Alg
import dev.nutus.core.proto.ContextField
import dev.nutus.core.proto.FailureStatus
import dev.nutus.core.proto.HashState
import dev.nutus.core.proto.KeyOrigin
import dev.nutus.core.proto.PayloadKind
import dev.nutus.core.proto.Protection
import dev.nutus.core.proto.Purpose
import dev.nutus.core.proto.SessionBind
import dev.nutus.core.proto.SignPayload
import dev.nutus.core.proto.SignRequest
import dev.nutus.core.proto.SignResponse
import dev.nutus.core.proto.Storage
import dev.nutus.core.proto.Via
import dev.nutus.core.sshAuthorizedKey
import dev.nutus.core.sshFingerprint
import dev.nutus.core.sshSignature
import java.io.ByteArrayOutputStream
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** SSH rules through the Rust core, with JDK software keys in place of the Keystore. */
class SshResponderJvmTest {
    private val laptop = PairedLaptop(ByteArray(16), "laptop", Peer(ByteArray(32), ByteArray(1184)), ByteArray(32), 0)
    private val user: KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private val hostA: KeyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
    private val hostB: KeyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()

    private fun string(out: ByteArrayOutputStream, b: ByteArray) {
        out.write(byteArrayOf((b.size ushr 24).toByte(), (b.size ushr 16).toByte(), (b.size ushr 8).toByte(), b.size.toByte()))
        out.write(b)
    }

    private fun hostBlob(k: KeyPair): ByteArray = ByteArrayOutputStream().also {
        string(it, "ssh-ed25519".toByteArray())
        string(it, k.public.encoded.takeLast(32).toByteArray())
    }.toByteArray()

    private fun bind(k: KeyPair, sid: ByteArray, forwarded: Boolean): SessionBind {
        val raw = Signature.getInstance("Ed25519").run { initSign(k.private); update(sid); sign() }
        return SessionBind(hostBlob(k), sid, sshSignature(Alg.Ed25519, raw, 0u), forwarded)
    }

    /** The user key's SSH blob, from its authorized_keys line. */
    private fun userBlob(): ByteArray =
        java.util.Base64.getDecoder().decode(sshAuthorizedKey(user.public.encoded, "").split(" ")[1])

    private fun userauth(sid: ByteArray): ByteArray = ByteArrayOutputStream().also {
        string(it, sid)
        it.write(50)
        string(it, "alice".toByteArray())
        string(it, "ssh-connection".toByteArray())
        string(it, "publickey".toByteArray())
        it.write(1)
        string(it, "ecdsa-sha2-nistp256".toByteArray())
        string(it, userBlob())
    }.toByteArray()

    private fun key(protection: Protection = Protection.Window, known: List<KnownHost> = emptyList(), purpose: Purpose = Purpose.SshAuth) =
        SshKey(ByteArray(16) { 7 }, "work", Alg.EcdsaP256, purpose, protection, Storage.StrongBox, KeyOrigin.Generated, 1, user.public.encoded, known)

    private fun known(k: KeyPair, trusted: Boolean = false) = KnownHost(sshFingerprint(hostBlob(k)), hostBlob(k), 1, trusted)

    /** A prompt left on the screen until the test answers it. */
    private class Held(val done: (Boolean?) -> Unit) : Prompt {
        var open = true
        override fun withdraw() = open.also { open = false }
        fun answer(ok: Boolean?) { if (withdraw()) done(ok) }
    }

    private inner class Rig(
        var key: SshKey,
        var sinceUnlock: Long? = 60,
        val answer: Boolean? = true,
        val trustAlways: Boolean = false,
        val needsAuth: Boolean = false,
    ) {
        var hold = false
        var paused = false
        val held = mutableListOf<Held>()
        val asked = mutableListOf<SshView>()
        val gitAsked = mutableListOf<GitView>()
        var clock = 1_800_000_000L
        val remembered = mutableListOf<Pair<String, Boolean>>()
        var onRemember: () -> Unit = {}
        val events = mutableListOf<SshEvent>()
        var replies = mutableListOf<SignResponse>()
        val responder = SshResponder(
            keys = { listOf(key) },
            signer = object : SshSigner {
                override fun prepare(key: SshKey, flags: UInt): Any? = if (key.protection == Protection.PerUse) "crypto" else null
                override fun sign(key: SshKey, data: ByteArray, flags: UInt, authenticated: Any?): SignOutcome {
                    if (needsAuth && authenticated == null && asked.isEmpty()) return SignOutcome.NeedsAuth
                    if (key.protection == Protection.PerUse && authenticated != "crypto") return SignOutcome.NeedsAuth
                    return SignOutcome.Signed(Signature.getInstance("SHA256withECDSA").run { initSign(user.private); update(data); sign() })
                }
            },
            now = { clock },
            sinceUnlock = { sinceUnlock },
            unlockWindow = { 3600 },
            paused = { paused },
            approver = object : SshApprover {
                fun answer(crypto: Any?, done: (Boolean?, SshApproval?) -> Unit): Prompt {
                    if (hold) {
                        val p = Held { ok -> done(ok, if (ok == true) SshApproval(trustAlways, crypto) else null) }
                        held += p
                        return p
                    }
                    when (answer) {
                        true -> done(true, SshApproval(trustAlways, crypto))
                        false -> done(false, null)
                        null -> done(null, null)
                    }
                    return Prompt { false }
                }
                override fun ask(view: SshView, crypto: Any?, done: (Boolean?, SshApproval?) -> Unit): Prompt {
                    asked += view
                    return answer(crypto, done)
                }
                override fun askGit(view: GitView, crypto: Any?, done: (Boolean?, SshApproval?) -> Unit): Prompt {
                    gitAsked += view
                    return answer(crypto, done)
                }
            },
            remember = { _, _, host: SshHost, trust -> remembered += host.fingerprint to trust; onRemember() },
            record = { events += it },
        )

        fun sign(data: ByteArray, binds: List<SessionBind>, kind: PayloadKind = PayloadKind.Ssh, reported: List<ContextField> = emptyList(), via: Via = Via.BLE, from: PairedLaptop = laptop): SignResponse {
            replies.clear()
            val req = SignRequest(key.id, Purpose.SshAuth, SignPayload(kind, data, null, null), 0u, binds, reported)
            responder.request(from, req, via) { replies += it }
            return replies.single()
        }

        /** A Git signature request (`ssh-keygen -Y sign`). */
        fun git(data: ByteArray, via: Via = Via.BLE, purpose: Purpose = Purpose.GitSsh): SignResponse {
            replies.clear()
            val req = SignRequest(key.id, purpose, SignPayload(PayloadKind.Sshsig, data, null, null), 0u, emptyList(), listOf(ContextField("client", "ssh-keygen")))
            responder.request(laptop, req, via) { replies += it }
            return replies.single()
        }
    }

    private fun sshsig(namespace: String = "git", hashAlg: String = "sha512", hash: ByteArray = ByteArray(64) { 9 }): ByteArray =
        ByteArrayOutputStream().also {
            it.write("SSHSIG".toByteArray())
            string(it, namespace.toByteArray())
            string(it, ByteArray(0))
            string(it, hashAlg.toByteArray())
            string(it, hash)
        }.toByteArray()

    private fun gitKey(protection: Protection = Protection.AppPolicy) = key(protection, purpose = Purpose.GitSsh)

    @Test
    fun gitSignsAutomaticallyOverBleWhenUnlockedRecently() {
        val rig = Rig(gitKey())
        val data = sshsig()
        verifies(rig.git(data), data)
        assertTrue(rig.gitAsked.isEmpty())
        assertEquals("git", rig.events.single().namespace)
        assertEquals("automatic", rig.events.single().outcome)
    }

    @Test
    fun oneApprovalOpensTenMinutes() {
        val rig = Rig(gitKey(), sinceUnlock = null)
        val data = sshsig()
        // 30 commits in a rebase: one approval.
        repeat(30) { verifies(rig.git(data), data); rig.clock += 5 }
        val view = rig.gitAsked.single()
        assertEquals("git", view.namespace)
        assertEquals("sha512", view.hashAlg)
        assertEquals(listOf(ContextField("client", "ssh-keygen")), view.reported)
        assertEquals(listOf("approved") + List(29) { "automatic" }, rig.events.map { it.outcome })
        // Ten minutes after the approval, it asks again; away from the phone too.
        rig.clock += 600
        verifies(rig.git(data, via = Via.NTFY), data)
        assertEquals(2, rig.gitAsked.size)
    }

    @Test
    fun gitAwayAsksAndPerUseAlwaysAsks() {
        val away = Rig(gitKey())
        verifies(away.git(sshsig(), via = Via.NTFY), sshsig())
        assertEquals(1, away.gitAsked.size)
        val perUse = Rig(gitKey(Protection.PerUse))
        repeat(2) { verifies(perUse.git(sshsig()), sshsig()) }
        assertEquals(2, perUse.gitAsked.size)
        val declined = Rig(gitKey(), sinceUnlock = null, answer = false)
        assertEquals(FailureStatus.Denied, (declined.git(sshsig()) as SignResponse.Failure).v1.status)
        // A decline opens nothing.
        declined.git(sshsig())
        assertEquals(2, declined.gitAsked.size)
    }

    @Test
    fun gitRefusals() {
        fun denied(r: SignResponse) = assertEquals("$r", FailureStatus.Denied, (r as SignResponse.Failure).v1.status)
        // Other namespaces, malformed data, logins with a Git key, SSHSIG with an SSH key.
        denied(Rig(gitKey()).git(sshsig(namespace = "file")))
        denied(Rig(gitKey()).git(sshsig(hashAlg = "md5")))
        denied(Rig(gitKey()).git(sshsig(hash = ByteArray(32))))
        denied(Rig(gitKey()).git(userauth(sidA)))
        denied(Rig(gitKey()).sign(userauth(sidA), emptyList()))
        denied(Rig(key()).git(sshsig(), purpose = Purpose.SshAuth))
        denied(Rig(key()).git(sshsig()))
        val rig = Rig(gitKey())
        rig.git(sshsig(namespace = "file"))
        assertTrue(rig.gitAsked.isEmpty())
        assertEquals("refused", rig.events.single().outcome)
    }

    /** A bare digest: what `pkcs11` keys sign (and what `openpgp` keys no longer do). */
    private fun Rig.digest(
        digest: ByteArray = ByteArray(32) { 5 },
        hash: String? = "sha256",
        kind: PayloadKind = PayloadKind.Pkcs11,
        purpose: Purpose = Purpose.Pkcs11,
    ): SignResponse {
        replies.clear()
        val req = SignRequest(key.id, purpose, SignPayload(kind, digest, hash, null), 0u, emptyList(), listOf(ContextField("client", "nutus-gpg")))
        responder.request(laptop, req, Via.BLE) { replies += it }
        return replies.single()
    }

    /** A v4 hashed part with no subpackets: version, type, ECDSA, SHA-256. */
    private fun v4Part(type: Int, version: Int = 4, algo: Int = 19, hashId: Int = 8) =
        byteArrayOf(version.toByte(), type.toByte(), algo.toByte(), hashId.toByte(), 0, 0)

    private val sha256Iv = listOf(
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ).flatMap { w -> (3 downTo 0).map { ((w shr (8 * it)) and 0xff).toByte() } }.toByteArray()

    /** What the phone must sign: SHA-256 over data, hashed part and v4 trailer. */
    private fun pgpDigest(data: ByteArray, part: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(
            data + part + byteArrayOf(4, 0xff.toByte(), 0, 0, 0, part.size.toByte()),
        )

    /** An OpenPGP request for an `openpgp` key: short data, so the whole of it is the tail. */
    private fun Rig.pgp(
        data: ByteArray = "tree 4b82\n".toByteArray(),
        part: ByteArray = v4Part(0x00),
        hash: String? = "sha256",
        state: HashState? = HashState(sha256Iv, 0uL, data),
        kind: PayloadKind = PayloadKind.OpenPgpV4,
        purpose: Purpose = Purpose.OpenPgp,
    ): SignResponse {
        replies.clear()
        val req = SignRequest(key.id, purpose, SignPayload(kind, part, hash, state), 0u, emptyList(), listOf(ContextField("client", "nutus-gpg")))
        responder.request(laptop, req, Via.BLE) { replies += it }
        return replies.single()
    }

    @Test
    fun openpgpFinishesTheHashAndSignsDocuments() {
        val rig = Rig(key(Protection.AppPolicy, purpose = Purpose.OpenPgp))
        val data = "a commit".toByteArray()
        val sig = (rig.pgp(data) as SignResponse.Signature).signature
        // The raw Keystore signature over the digest the phone computed itself.
        val digest = pgpDigest(data, v4Part(0x00))
        assertTrue(Signature.getInstance("SHA256withECDSA").run { initVerify(user.public); update(digest); verify(sig) })
        assertTrue(rig.gitAsked.isEmpty())
        assertEquals("openpgp", rig.events.single().namespace)
        assertEquals("automatic", rig.events.single().outcome)
        // A text document too.
        assertTrue(rig.pgp(part = v4Part(0x01)) is SignResponse.Signature)
        assertTrue(rig.gitAsked.isEmpty())
    }

    @Test
    fun openpgpKeyChangesAlwaysAsk() {
        for ((type, name) in listOf(0x18 to "subkey binding", 0x13 to "certification of a user ID", 0x20 to "key revocation")) {
            val rig = Rig(key(Protection.AppPolicy, purpose = Purpose.OpenPgp))
            // Even right after an approval opened the 10-minute window.
            assertTrue(rig.pgp() is SignResponse.Signature)
            assertTrue(rig.pgp(part = v4Part(type)) is SignResponse.Signature)
            val view = rig.gitAsked.single()
            assertEquals(name, view.signatureType)
            assertTrue(view.keyChange)
            assertTrue(view.why, view.why.contains(name))
        }
    }

    @Test
    fun openpgpRefusals() {
        fun denied(r: SignResponse) = assertEquals("$r", FailureStatus.Denied, (r as SignResponse.Failure).v1.status)
        val rig = Rig(key(Protection.AppPolicy, purpose = Purpose.OpenPgp))
        // A bare digest: it could be anything.
        denied(rig.digest(kind = PayloadKind.OpenPgp, purpose = Purpose.OpenPgp))
        denied(rig.pgp(hash = "sha512"))
        denied(rig.pgp(hash = null))
        denied(rig.pgp(state = null))
        denied(rig.pgp(part = v4Part(0x00, version = 5)))
        denied(rig.pgp(part = v4Part(0x00, algo = 1)))
        denied(rig.pgp(part = v4Part(0x00, hashId = 10)))
        denied(rig.pgp(state = HashState(sha256Iv.copyOf(31), 0uL, ByteArray(0))))
        denied(rig.pgp(kind = PayloadKind.Sshsig))
        denied(rig.git(sshsig(), purpose = Purpose.OpenPgp))
        // Other keys never make OpenPGP signatures.
        denied(Rig(gitKey()).pgp(purpose = Purpose.GitSsh))
        denied(Rig(gitKey()).pgp())
        denied(Rig(key()).pgp(purpose = Purpose.SshAuth))
        assertTrue(rig.gitAsked.isEmpty())
    }

    @Test
    fun openpgpAskShowsTheVerifiedType() {
        val rig = Rig(key(Protection.PerUse, purpose = Purpose.OpenPgp))
        assertTrue(rig.pgp() is SignResponse.Signature)
        val view = rig.gitAsked.single()
        assertEquals(null, view.namespace)
        assertEquals("sha256", view.hashAlg)
        assertEquals("binary document", view.signatureType)
        assertTrue(!view.keyChange)
    }

    @Test
    fun pkcs11SignsADigestUnderTheGitPolicy() {
        val rig = Rig(key(Protection.AppPolicy, purpose = Purpose.Pkcs11))
        val digest = ByteArray(32) { 9 }
        val sig = (rig.digest(digest) as SignResponse.Signature).signature
        assertTrue(Signature.getInstance("SHA256withECDSA").run { initVerify(user.public); update(digest); verify(sig) })
        assertEquals("pkcs11", rig.events.single().namespace)
        assertEquals("automatic", rig.events.single().outcome)

        val ask = Rig(key(Protection.PerUse, purpose = Purpose.Pkcs11))
        assertTrue(ask.digest() is SignResponse.Signature)
        assertEquals("sha256", ask.gitAsked.single().hashAlg)
    }

    @Test
    fun pkcs11Refusals() {
        fun denied(r: SignResponse) = assertEquals("$r", FailureStatus.Denied, (r as SignResponse.Failure).v1.status)
        val rig = Rig(key(Protection.AppPolicy, purpose = Purpose.Pkcs11))
        // SHA-1 and wrong lengths.
        denied(rig.digest(ByteArray(20), hash = "sha1"))
        denied(rig.digest(ByteArray(31)))
        // A pkcs11 key never makes OpenPGP or SSH signatures, and no other key makes pkcs11 ones.
        denied(rig.pgp(purpose = Purpose.Pkcs11))
        denied(rig.digest(purpose = Purpose.OpenPgp))
        denied(rig.git(sshsig(), purpose = Purpose.Pkcs11))
        denied(Rig(key(Protection.AppPolicy, purpose = Purpose.OpenPgp)).digest(purpose = Purpose.OpenPgp))
        denied(Rig(key()).digest(purpose = Purpose.SshAuth))
        assertTrue(rig.gitAsked.isEmpty())
    }

    private fun verifies(r: SignResponse, data: ByteArray) {
        assertTrue("$r", r is SignResponse.Signature)
        // The SSH signature's ECDSA values, checked against the user key.
        val sig = (r as SignResponse.Signature).signature
        val inner = sig.copyOfRange(4 + 19 + 4, sig.size)
        fun mpint(b: ByteArray, at: Int): Pair<java.math.BigInteger, Int> {
            val n = ((b[at].toInt() and 0xff) shl 24) or ((b[at + 1].toInt() and 0xff) shl 16) or ((b[at + 2].toInt() and 0xff) shl 8) or (b[at + 3].toInt() and 0xff)
            return java.math.BigInteger(1, b.copyOfRange(at + 4, at + 4 + n)) to at + 4 + n
        }
        val (rr, next) = mpint(inner, 0)
        val (ss, _) = mpint(inner, next)
        fun der(i: java.math.BigInteger): ByteArray = i.toByteArray().let { byteArrayOf(2, it.size.toByte()) + it }
        val body = der(rr) + der(ss)
        val derSig = byteArrayOf(0x30, body.size.toByte()) + body
        assertTrue(Signature.getInstance("SHA256withECDSA").run { initVerify(user.public); update(data); verify(derSig) })
    }

    private val sidA = ByteArray(32) { 1 }
    private val sidB = ByteArray(32) { 2 }

    @Test
    fun knownHostIsAutomatic() {
        val rig = Rig(key(known = listOf(known(hostB))))
        val data = userauth(sidB)
        verifies(rig.sign(data, listOf(bind(hostB, sidB, false))), data)
        assertTrue(rig.asked.isEmpty())
        assertEquals("automatic", rig.events.single().outcome)
        assertEquals(sshFingerprint(hostBlob(hostB)), rig.events.single().host)
    }

    @Test
    fun newHostAsksShowsTheVerifiedHostAndRemembersIt() {
        val rig = Rig(key())
        val data = userauth(sidB)
        val r = rig.sign(data, listOf(bind(hostB, sidB, false)), reported = listOf(ContextField("client", "ssh (pid 1)")))
        verifies(r, data)
        val v = rig.asked.single()
        assertEquals(sshFingerprint(hostBlob(hostB)), v.destination?.fingerprint)
        assertTrue(v.newHost)
        assertEquals("alice", v.user)
        assertEquals("ssh (pid 1)", v.reported.single().value)
        assertEquals(listOf(sshFingerprint(hostBlob(hostB)) to false), rig.remembered)
        assertEquals("approved", rig.events.single().outcome)
    }

    @Test
    fun forwardedAgentShowsTheHops() {
        val rig = Rig(key(known = listOf(known(hostB))))
        val data = userauth(sidB)
        verifies(rig.sign(data, listOf(bind(hostA, sidA, true), bind(hostB, sidB, false))), data)
        val v = rig.asked.single()
        assertEquals(listOf(sshFingerprint(hostBlob(hostA))), v.hops.map { it.fingerprint })
        assertEquals("forwarded agent", v.why)
    }

    @Test
    fun unboundAsksWithUnknownDestination() {
        val rig = Rig(key())
        verifies(rig.sign(userauth(sidA), emptyList()), userauth(sidA))
        assertNull(rig.asked.single().destination)
        assertTrue(rig.remembered.isEmpty())
    }

    @Test
    fun declineAndTimeout() {
        val declined = Rig(key(), answer = false).sign(userauth(sidA), emptyList())
        assertEquals(FailureStatus.Denied, (declined as SignResponse.Failure).v1.status)
        val timedOut = Rig(key(), answer = null).sign(userauth(sidA), emptyList())
        assertEquals(FailureStatus.Timeout, (timedOut as SignResponse.Failure).v1.status)
    }

    @Test
    fun refusals() {
        fun denied(r: SignResponse) = assertEquals(FailureStatus.Denied, (r as SignResponse.Failure).v1.status)
        denied(Rig(key(purpose = Purpose.GitSsh)).sign(userauth(sidA), emptyList()))
        denied(Rig(key()).sign("SSHSIG".toByteArray() + userauth(sidA), emptyList()))
        denied(Rig(key()).sign(userauth(sidA), emptyList(), kind = PayloadKind.Sshsig))
        // Session differs from the bound host's.
        val r = Rig(key(known = listOf(known(hostB))))
        denied(r.sign(userauth(sidA), listOf(bind(hostB, sidB, false))))
        assertTrue(r.asked.isEmpty())
    }

    @Test
    fun perUseKeysAuthenticateTheOperation() {
        val rig = Rig(key(Protection.PerUse, known = listOf(known(hostB))))
        verifies(rig.sign(userauth(sidB), listOf(bind(hostB, sidB, false))), userauth(sidB))
        assertEquals("this key asks every time", rig.asked.single().why)
    }

    @Test
    fun keystoreWantingAuthenticationAsks() {
        val rig = Rig(key(known = listOf(known(hostB))), needsAuth = true)
        verifies(rig.sign(userauth(sidB), listOf(bind(hostB, sidB, false))), userauth(sidB))
        assertEquals(1, rig.asked.size)
    }

    @Test
    fun knownHostsAndTrustArePerLaptop() {
        val other = PairedLaptop(ByteArray(16) { 1 }, "other", Peer(ByteArray(32) { 2 }, ByteArray(1184)), ByteArray(32), 0)
        val fromLaptop = KnownHost(sshFingerprint(hostBlob(hostB)), hostBlob(hostB), 1, true, laptop.fingerprint)
        val rig = Rig(key(Protection.AppPolicy, known = listOf(fromLaptop)), sinceUnlock = null)
        verifies(rig.sign(userauth(sidB), listOf(bind(hostB, sidB, false))), userauth(sidB))
        assertTrue(rig.asked.isEmpty())
        // Another laptop sees a new host and gets asked, even for a trusted one.
        verifies(rig.sign(userauth(sidB), listOf(bind(hostB, sidB, false)), from = other), userauth(sidB))
        assertTrue(rig.asked.single().newHost)

        // Hosts from before per-laptop rules count for laptops paired by then only.
        val legacy = known(hostB, trusted = true) // since 1
        val late = PairedLaptop(ByteArray(16) { 3 }, "late", Peer(ByteArray(32) { 4 }, ByteArray(1184)), ByteArray(32), 2)
        val old = Rig(key(Protection.AppPolicy, known = listOf(legacy)), sinceUnlock = null)
        verifies(old.sign(userauth(sidB), listOf(bind(hostB, sidB, false))), userauth(sidB))
        assertTrue(old.asked.isEmpty())
        verifies(old.sign(userauth(sidB), listOf(bind(hostB, sidB, false)), from = late), userauth(sidB))
        assertTrue(old.asked.single().newHost)
    }

    @Test
    fun trustAlways() {
        // Offered for app-policy keys; once set, no prompt even when locked.
        val first = Rig(key(Protection.AppPolicy), trustAlways = true)
        first.sign(userauth(sidB), listOf(bind(hostB, sidB, false)))
        assertTrue(first.asked.single().canTrust)
        assertEquals(listOf(sshFingerprint(hostBlob(hostB)) to true), first.remembered)
        val later = Rig(key(Protection.AppPolicy, known = listOf(known(hostB, trusted = true))), sinceUnlock = null)
        verifies(later.sign(userauth(sidB), listOf(bind(hostB, sidB, false))), userauth(sidB))
        assertTrue(later.asked.isEmpty())
        assertNotNull(later.events.single().host)
        // Not offered for window keys.
        val window = Rig(key())
        window.sign(userauth(sidB), listOf(bind(hostB, sidB, false)))
        assertTrue(!window.asked.single().canTrust)
    }

    @Test
    fun overNtfyOneApprovalOpensFiveMinutesForThatHost() {
        val rig = Rig(key(known = listOf(known(hostB))))
        val login = { sid: ByteArray -> rig.sign(userauth(sid), listOf(bind(hostB, sid, false)), via = Via.NTFY) }
        verifies(login(sidA), userauth(sidA))
        assertEquals(1, rig.asked.size)
        assertTrue(rig.asked.single().away)
        rig.clock += 300
        verifies(login(sidB), userauth(sidB))
        assertEquals(1, rig.asked.size)
        rig.clock += 1
        verifies(login(sidA), userauth(sidA))
        assertEquals(2, rig.asked.size)
    }

    @Test
    fun overNtfyNewHostsAlwaysAsk() {
        val rig = Rig(key())
        repeat(2) { rig.sign(userauth(sidB), listOf(bind(hostB, sidB, false)), via = Via.NTFY) }
        // The first approval remembers the host, but a new host asked with
        // its fingerprint marked for explicit confirmation.
        assertTrue(rig.asked.first().newHost && rig.asked.first().away)
        assertTrue(!Rig(key()).also { it.sign(userauth(sidB), listOf(bind(hostB, sidB, false))) }.asked.single().away)
    }

    @Test
    fun aParallelBurstStopsAtTheRateLimit() {
        val rig = Rig(key(known = listOf(known(hostB))))
        val work = PhoneWork(onWake = { _, _ -> })
        val done = CountDownLatch(210)
        val req = SignRequest(rig.key.id, Purpose.SshAuth, SignPayload(PayloadKind.Ssh, userauth(sidB), null, null), 0u, listOf(bind(hostB, sidB, false)), emptyList())
        List(7) {
            thread {
                repeat(30) {
                    work.sign(wanted = { true }, failed = { throw it }) { rig.responder.request(laptop, req, Via.BLE) { done.countDown() } }
                }
            }
        }.forEach { it.join() }
        assertTrue(done.await(30, TimeUnit.SECONDS))
        // Read on the signing thread, after the last event was recorded.
        val outcomes = CompletableFuture<List<String>>()
        work.sign({ true }, {}) { outcomes.complete(rig.events.map { it.outcome }) }
        assertEquals(List(200) { "automatic" } + List(10) { "approved" }, outcomes.get(10, TimeUnit.SECONDS))
        assertEquals(10, rig.asked.size)
        work.shutdown()
    }

    /** Sends a login without waiting for its answer; returns where the answer goes. */
    private fun Rig.login(host: KeyPair, via: Via = Via.BLE, forwarded: Boolean = false, wanted: () -> Boolean = { true }): List<SignResponse> {
        val out = mutableListOf<SignResponse>()
        val binds = if (forwarded) listOf(bind(hostA, sidA, true), bind(host, sidB, false)) else listOf(bind(host, sidB, false))
        val req = SignRequest(key.id, Purpose.SshAuth, SignPayload(PayloadKind.Ssh, userauth(sidB), null, null), 0u, binds, emptyList())
        responder.request(laptop, req, via, wanted) { out += it }
        return out
    }

    private fun held(k: SshKey, setup: Rig.() -> Unit = {}) = Rig(k, sinceUnlock = null).apply { hold = true; setup() }

    @Test
    fun anUnlockAnswersTheWaitingLogins() {
        val rig = held(key(known = listOf(known(hostB))))
        val logins = List(8) { rig.login(hostB) }
        assertEquals(8, rig.held.size)
        // Nothing changed: they keep waiting.
        rig.responder.recheck()
        assertTrue(logins.all { it.isEmpty() } && rig.held.all { it.open })
        rig.sinceUnlock = 0
        rig.responder.recheck()
        logins.forEach { verifies(it.single(), userauth(sidB)) }
        assertTrue(rig.held.none { it.open })
        assertEquals(List(8) { "automatic" }, rig.events.map { it.outcome })
        // Each is answered once, whatever comes later.
        rig.responder.recheck()
        rig.held.forEach { it.answer(true) }
        assertTrue(logins.all { it.size == 1 })
    }

    @Test
    fun oneApprovalOverNtfyAnswersTheOthersForThatHostOnly() {
        val rig = held(key(known = listOf(known(hostA), known(hostB))))
        val b = List(3) { rig.login(hostB, via = Via.NTFY) }
        val a = rig.login(hostA, via = Via.NTFY)
        rig.held[0].answer(true)
        rig.responder.recheck()
        b.forEach { verifies(it.single(), userauth(sidB)) }
        assertTrue(a.isEmpty() && rig.held[3].open)
    }

    @Test
    fun recheckLeavesWhatStillAsks() {
        // An unlock does not answer for a new host or a forwarded agent.
        val rig = held(key(known = listOf(known(hostB))))
        val waits = listOf(rig.login(hostA), rig.login(hostB, forwarded = true))
        rig.sinceUnlock = 0
        rig.responder.recheck()
        assertTrue(waits.all { it.isEmpty() } && rig.held.all { it.open })
        // Nor for a key that asks every time, nor while paused.
        for (r in listOf(held(key(Protection.PerUse, listOf(known(hostB)))), held(key(known = listOf(known(hostB)))) { paused = true })) {
            val l = r.login(hostB)
            r.sinceUnlock = 0
            r.responder.recheck()
            assertTrue(l.isEmpty() && r.held.single().open)
        }
    }

    @Test
    fun approvingANewHostAnswersTheOthersForIt() {
        val rig = held(key())
        val logins = List(3) { rig.login(hostB) }
        // The fingerprint that approves also counts as an unlock.
        rig.onRemember = { rig.key = key(known = listOf(known(hostB))); rig.sinceUnlock = 0 }
        rig.held[0].answer(true)
        rig.responder.recheck()
        logins.forEach { verifies(it.single(), userauth(sidB)) }
        assertEquals(listOf("approved", "automatic", "automatic"), rig.events.map { it.outcome })
    }

    @Test
    fun recheckSignsNothingForALaptopThatLeft() {
        val rig = held(key(known = listOf(known(hostB))))
        var open = true
        val login = rig.login(hostB, wanted = { open })
        open = false
        rig.sinceUnlock = 0
        rig.responder.recheck()
        assertTrue(login.isEmpty() && rig.events.isEmpty())
    }

    @Test
    fun recheckKeepsTheRateLimit() {
        val rig = held(key(known = listOf(known(hostB))))
        val logins = List(203) { rig.login(hostB) }
        rig.sinceUnlock = 0
        rig.responder.recheck()
        assertEquals(200, logins.count { it.isNotEmpty() })
        assertEquals(3, rig.held.count { it.open })
    }

    @Test
    fun oneGitApprovalAnswersTheWaitingOnes() {
        val rig = held(gitKey())
        val req = SignRequest(rig.key.id, Purpose.GitSsh, SignPayload(PayloadKind.Sshsig, sshsig(), null, null), 0u, emptyList(), emptyList())
        val out = List(4) { mutableListOf<SignResponse>().also { l -> rig.responder.request(laptop, req, Via.BLE) { r -> l += r } } }
        rig.held[1].answer(true)
        rig.responder.recheck()
        out.forEach { verifies(it.single(), sshsig()) }
    }
}
