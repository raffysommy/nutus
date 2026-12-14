// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.core.ssh

import dev.nutus.core.Peer
import dev.nutus.core.SshHost
import dev.nutus.core.link.PairedLaptop
import dev.nutus.core.proto.Alg
import dev.nutus.core.proto.ContextField
import dev.nutus.core.proto.FailureStatus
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
import java.security.Signature
import java.security.spec.ECGenParameterSpec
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

    private inner class Rig(
        val key: SshKey,
        val sinceUnlock: Long? = 60,
        val answer: Boolean? = true,
        val trustAlways: Boolean = false,
        val needsAuth: Boolean = false,
    ) {
        val asked = mutableListOf<SshView>()
        val remembered = mutableListOf<Pair<String, Boolean>>()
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
            now = { 1_800_000_000 },
            sinceUnlock = { sinceUnlock },
            unlockWindow = { 3600 },
            paused = { false },
            approver = { view, crypto, done ->
                asked += view
                when (answer) {
                    true -> done(true, SshApproval(trustAlways, crypto))
                    false -> done(false, null)
                    null -> done(null, null)
                }
            },
            remember = { _, host: SshHost, trust -> remembered += host.fingerprint to trust },
            record = { events += it },
        )

        fun sign(data: ByteArray, binds: List<SessionBind>, kind: PayloadKind = PayloadKind.Ssh, reported: List<ContextField> = emptyList()): SignResponse {
            val req = SignRequest(key.id, Purpose.SshAuth, SignPayload(kind, data, null), 0u, binds, reported)
            responder.request(laptop, req, Via.BLE) { replies += it }
            return replies.single()
        }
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
}
