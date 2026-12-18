// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.core.fido

import dev.nutus.core.Peer
import dev.nutus.core.link.PairedLaptop
import dev.nutus.core.proto.CtapRequest
import dev.nutus.core.proto.CtapResponse
import dev.nutus.core.proto.FidoUser
import dev.nutus.core.proto.Storage
import dev.nutus.core.proto.Via
import java.io.ByteArrayOutputStream
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The CTAP2 authenticator through the Rust core, with software keys for the Keystore. */
class FidoResponderJvmTest {
    private val laptop = PairedLaptop(ByteArray(16), "laptop", Peer(ByteArray(32), ByteArray(1184)), ByteArray(32), 0)
    private val cdh = ByteArray(32) { 7 }

    private class SoftVault : FidoVault {
        val creds = mutableListOf<FidoCredential>()
        val pairs = HashMap<String, KeyPair>()
        private var n = 0

        override fun credentials() = creds.toList()

        override fun create(rpId: String, user: FidoUser, discoverable: Boolean, credProtect: Int, replaces: FidoCredential?): FidoCredential {
            replaces?.let { r -> creds.removeAll { it.idHex == r.idHex } }
            val kp = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
            val id = ByteArray(16) { (++n).toByte() }
            val c = FidoCredential(id, rpId, user.id, user.name, user.displayName, discoverable, 1_700_000_000L + n, Storage.StrongBox, kp.public.encoded, credProtect)
            pairs[c.idHex] = kp
            creds += c
            return c
        }

        override fun sign(credential: FidoCredential, data: ByteArray): ByteArray =
            Signature.getInstance("SHA256withECDSA").apply { initSign(pairs.getValue(credential.idHex).private); update(data) }.sign()

        var hmacs = 0

        override fun hmac(credential: FidoCredential, data: ByteArray): ByteArray {
            hmacs++
            return Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(credential.id, "HmacSHA256")) }.doFinal(data)
        }
    }

    private class Rig(answer: Boolean?) {
        val vault = SoftVault()
        val asked = mutableListOf<FidoView>()
        val events = mutableListOf<FidoEvent>()
        var answer: Boolean? = answer
        val responder = FidoResponder(vault, { _, v, done -> asked += v; done(this.answer) }, { 1_800_000_000L }, { events += it })
    }

    private fun send(r: Rig, ctap: ByteArray, via: Via = Via.BLE): ByteArray {
        var out: CtapResponse? = null
        r.responder.request(laptop, CtapRequest(ctap), via) { out = it }
        return (out as CtapResponse.Ctap).ctap
    }

    // --- A little CBOR, enough for CTAP2 requests and responses -------------

    private fun enc(v: Any?, o: ByteArrayOutputStream = ByteArrayOutputStream()): ByteArray {
        fun head(major: Int, n: Long) {
            when {
                n < 24 -> o.write((major shl 5) or n.toInt())
                n < 256 -> { o.write((major shl 5) or 24); o.write(n.toInt()) }
                else -> { o.write((major shl 5) or 25); o.write((n shr 8).toInt()); o.write((n and 0xff).toInt()) }
            }
        }
        when (v) {
            is Int -> if (v >= 0) head(0, v.toLong()) else head(1, (-1 - v).toLong())
            is String -> { val b = v.toByteArray(); head(3, b.size.toLong()); o.write(b) }
            is ByteArray -> { head(2, v.size.toLong()); o.write(v) }
            is Boolean -> o.write(if (v) 0xf5 else 0xf4)
            is List<*> -> { head(4, v.size.toLong()); v.forEach { enc(it, o) } }
            is Map<*, *> -> { head(5, v.size.toLong()); v.forEach { (k, x) -> enc(k, o); enc(x, o) } }
            else -> error("cannot encode $v")
        }
        return o.toByteArray()
    }

    private class Dec(val b: ByteArray, var i: Int = 0) {
        fun next(): Any? {
            val ib = b[i++].toInt() and 0xff
            val major = ib shr 5
            val info = ib and 0x1f
            val n: Long = when (info) {
                in 0..23 -> info.toLong()
                24 -> (b[i++].toLong() and 0xff)
                25 -> ((b[i++].toLong() and 0xff) shl 8) or (b[i++].toLong() and 0xff)
                else -> error("length $info")
            }
            return when (major) {
                0 -> n
                1 -> -1 - n
                2 -> b.copyOfRange(i, i + n.toInt()).also { i += n.toInt() }
                3 -> String(b, i, n.toInt()).also { i += n.toInt() }
                4 -> List(n.toInt()) { next() }
                5 -> (0 until n).associate { next() to next() }
                7 -> info == 21
                else -> error("major $major")
            }
        }
    }

    private fun response(r: ByteArray): Map<*, *> {
        assertEquals("status", 0, r[0].toInt())
        return Dec(r, 1).next() as Map<*, *>
    }

    private fun makeCredential(
        rp: String = "webauthn.io",
        userId: String = "alice-id",
        rk: Boolean = true,
        algs: List<Int> = listOf(-7),
        exclude: List<ByteArray> = emptyList(),
        credProtect: Int? = null,
    ): ByteArray = byteArrayOf(0x01) + enc(
        mapOf(
            6 to (if (credProtect != null) mapOf("credProtect" to credProtect) else emptyMap<String, Any>()),
            1 to cdh,
            2 to mapOf("id" to rp, "name" to "WebAuthn.io"),
            3 to mapOf("id" to userId.toByteArray(), "name" to userId.removeSuffix("-id"), "displayName" to "Someone"),
            4 to algs.map { mapOf("alg" to it, "type" to "public-key") },
            5 to exclude.map { mapOf("id" to it, "type" to "public-key") },
            7 to mapOf("rk" to rk, "uv" to true),
        ),
    )

    private fun getAssertion(rp: String = "webauthn.io", allow: List<ByteArray> = emptyList(), up: Boolean = true): ByteArray =
        byteArrayOf(0x02) + enc(
            buildMap<Int, Any> {
                put(1, rp)
                put(2, cdh)
                if (allow.isNotEmpty()) put(3, allow.map { mapOf("id" to it, "type" to "public-key") })
                if (!up) put(5, mapOf("up" to false))
            },
        )

    private fun verifies(spki: ByteArray, authData: ByteArray, sig: ByteArray): Boolean {
        val pub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))
        return Signature.getInstance("SHA256withECDSA").apply { initVerify(pub); update(authData + cdh) }.verify(sig)
    }

    @Test
    fun registersAndSignsIn() {
        val r = Rig(true)
        val made = response(send(r, makeCredential()))
        assertEquals("packed", made[1L])
        val authData = made[2L] as ByteArray
        val attStmt = made[3L] as Map<*, *>
        assertEquals(-7L, attStmt["alg"])
        val rpHash = MessageDigest.getInstance("SHA-256").digest("webauthn.io".toByteArray())
        assertArrayEquals(rpHash, authData.copyOfRange(0, 32))
        assertEquals(0x45, authData[32].toInt() and 0xff) // UP | UV | AT
        val cred = r.vault.creds.single()
        assertArrayEquals(cred.id, authData.copyOfRange(55, 71))
        assertTrue("self attestation", verifies(cred.spki, authData, attStmt["sig"] as ByteArray))
        assertEquals(FidoView.Kind.REGISTER, r.asked.single().kind)
        assertEquals(listOf("alice"), r.asked.single().accounts)

        val got = response(send(r, getAssertion(allow = listOf(cred.id))))
        val ad = got[2L] as ByteArray
        assertEquals(0x05, ad[32].toInt()) // UP | UV
        assertTrue(verifies(cred.spki, ad, got[3L] as ByteArray))
        assertNull("no user for an allow-list sign-in", got[4L])
        assertEquals(listOf("register", "sign-in"), r.events.map { it.kind })
    }

    @Test
    fun passkeysAndGetNextAssertion() {
        val r = Rig(true)
        send(r, makeCredential(userId = "alice-id"))
        send(r, makeCredential(userId = "bob-id"))
        // Registering alice again replaces her passkey.
        send(r, makeCredential(userId = "alice-id"))
        assertEquals(2, r.vault.creds.size)
        val first = response(send(r, getAssertion()))
        assertEquals(2L, first[5L])
        val users = mutableListOf((first[4L] as Map<*, *>)["name"])
        val second = response(send(r, byteArrayOf(0x08)))
        users += (second[4L] as Map<*, *>)["name"]
        assertEquals(setOf("alice", "bob"), users.toSet())
        for (resp in listOf(first, second)) {
            val id = (resp[1L] as Map<*, *>)["id"] as ByteArray
            val c = r.vault.creds.single { it.id.contentEquals(id) }
            assertTrue(verifies(c.spki, resp[2L] as ByteArray, resp[3L] as ByteArray))
        }
        assertEquals(FidoResponder.NOT_ALLOWED.toInt(), send(r, byteArrayOf(0x08))[0].toInt())
        // Other sites see nothing.
        assertEquals(FidoResponder.NO_CREDENTIALS.toInt(), send(r, getAssertion(rp = "example.com"))[0].toInt())
    }

    @Test
    fun silentProbesAskNothing() {
        val r = Rig(true)
        send(r, makeCredential(rk = false))
        val id = r.vault.creds.single().id
        r.asked.clear()
        val got = response(send(r, getAssertion(allow = listOf(id), up = false)))
        assertEquals(0, (got[2L] as ByteArray)[32].toInt())
        assertTrue(r.asked.isEmpty())
        // Only existence: the signature is not over the laptop's hash.
        val c = r.vault.creds.single()
        assertFalse(verifies(c.spki, got[2L] as ByteArray, got[3L] as ByteArray))
        // A non-discoverable credential is not found without its id.
        assertEquals(FidoResponder.NO_CREDENTIALS.toInt(), send(r, getAssertion())[0].toInt())
    }

    @Test
    fun silentProbesNeverComputeHmacSecret() {
        val r = Rig(true)
        send(r, makeCredential(rk = false))
        val id = r.vault.creds.single().id
        r.asked.clear()
        val coord = ByteArray(32) { 1 }
        val hmacSecret = mapOf(
            1 to mapOf(1 to 2, 3 to -25, -1 to 1, -2 to coord, -3 to coord),
            2 to ByteArray(32),
            3 to ByteArray(16),
        )
        val probe = byteArrayOf(0x02) + enc(
            mapOf(
                1 to "webauthn.io",
                2 to cdh,
                3 to listOf(mapOf("id" to id, "type" to "public-key")),
                4 to mapOf("hmac-secret" to hmacSecret),
                5 to mapOf("up" to false),
            ),
        )
        assertEquals(0x2b, send(r, probe)[0].toInt())
        assertEquals(0, r.vault.hmacs)
        assertTrue(r.asked.isEmpty())
    }

    @Test
    fun credProtectHidesCredentialsFromSilentProbes() {
        val r = Rig(true)
        val made = response(send(r, makeCredential(userId = "a-id", credProtect = 2)))
        // credProtect echoed in the extensions (ED flag set).
        assertEquals(0xc5, (made[2L] as ByteArray)[32].toInt() and 0xff)
        send(r, makeCredential(userId = "b-id", credProtect = 3))
        val (two, three) = r.vault.creds
        assertEquals(listOf(2, 3), listOf(two.credProtect, three.credProtect))
        val probe = { allow: List<ByteArray> -> send(r, getAssertion(allow = allow, up = false))[0].toInt() }
        assertEquals(0, probe(listOf(two.id)))
        assertEquals(FidoResponder.NO_CREDENTIALS.toInt(), probe(listOf(three.id)))
        assertEquals(FidoResponder.NO_CREDENTIALS.toInt(), probe(emptyList()))
        // With an approval (always verified) both are found.
        assertEquals(2L, response(send(r, getAssertion()))[5L])
    }

    @Test
    fun refusals() {
        val r = Rig(false)
        assertEquals(FidoResponder.OPERATION_DENIED.toInt(), send(r, makeCredential())[0].toInt())
        r.answer = null
        assertEquals(FidoResponder.USER_ACTION_TIMEOUT.toInt(), send(r, makeCredential())[0].toInt())
        assertTrue(r.vault.creds.isEmpty())
        r.answer = true
        assertEquals(FidoResponder.UNSUPPORTED_ALGORITHM.toInt(), send(r, makeCredential(algs = listOf(-257)))[0].toInt())
        send(r, makeCredential())
        val asked = r.asked.size
        val excluded = send(r, makeCredential(exclude = listOf(r.vault.creds.single().id)))
        assertEquals(FidoResponder.CREDENTIAL_EXCLUDED.toInt(), excluded[0].toInt())
        assertEquals("excluded without asking", asked, r.asked.size)
        assertEquals(FidoResponder.OPERATION_DENIED.toInt(), send(r, byteArrayOf(0x07))[0].toInt()) // reset
        assertEquals(0x01, send(r, byteArrayOf(0x42))[0].toInt())
        // Never over ntfy.
        var out: CtapResponse? = null
        r.responder.request(laptop, CtapRequest(byteArrayOf(0x04)), Via.NTFY) { out = it }
        assertTrue(out is CtapResponse.Failure)
    }

    @Test
    fun infoAndKeyAgreement() {
        val r = Rig(true)
        val info = response(send(r, byteArrayOf(0x04)))
        assertEquals(listOf("FIDO_2_0"), info[1L])
        val ka = response(send(r, byteArrayOf(0x06) + enc(mapOf(1 to 1, 2 to 2))))
        val cose = ka[1L] as Map<*, *>
        assertEquals(-25L, cose[3L])
        assertEquals(FidoResponder.PIN_NOT_SET.toInt(), send(r, byteArrayOf(0x06) + enc(mapOf(1 to 1, 2 to 1)))[0].toInt())
    }
}
