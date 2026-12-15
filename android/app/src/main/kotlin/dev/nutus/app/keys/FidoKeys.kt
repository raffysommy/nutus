// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.keys

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import dev.nutus.core.fido.FidoCredential
import dev.nutus.core.fido.FidoVault
import dev.nutus.core.link.toHex
import dev.nutus.core.proto.FidoUser
import dev.nutus.core.proto.Storage
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import org.json.JSONArray
import org.json.JSONObject

/**
 * FIDO credentials (purpose `fido`): per credential a Keystore P-256 key
 * (StrongBox where present) and a Keystore HMAC-SHA256 key for
 * `hmac-secret`. Neither leaves the Keystore. The keys are app-policy: the
 * app asks the user before every use that needs presence. Site and account
 * names are sealed in the [Vault].
 */
class FidoKeys(private val vault: Vault) : FidoVault {
    private val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
    private var creds: List<FidoCredential> = load()

    val all: List<FidoCredential> @Synchronized get() = creds

    override fun credentials(): List<FidoCredential> = all

    @Synchronized
    override fun create(
        rpId: String,
        user: FidoUser,
        discoverable: Boolean,
        credProtect: Int,
        replaces: FidoCredential?,
    ): FidoCredential {
        val id = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val hex = id.toHex()
        fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(signAlias(hex), KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .apply { if (strongBox) setIsStrongBoxBacked(true) }
            .build()
        fun macSpec(strongBox: Boolean) = KeyGenParameterSpec.Builder(macAlias(hex), KeyProperties.PURPOSE_SIGN)
            .apply { if (strongBox) setIsStrongBoxBacked(true) }
            .build()
        val gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE)
        val macGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, KEYSTORE)
        val kp = try {
            gen.initialize(spec(true))
            gen.generateKeyPair().also {
                macGen.init(macSpec(true))
                macGen.generateKey()
            }
        } catch (_: StrongBoxUnavailableException) {
            gen.initialize(spec(false))
            gen.generateKeyPair().also {
                macGen.init(macSpec(false))
                macGen.generateKey()
            }
        }
        val c = FidoCredential(
            id = id,
            rpId = rpId,
            userId = user.id,
            userName = user.name,
            displayName = user.displayName,
            discoverable = discoverable,
            created = System.currentTimeMillis() / 1000,
            storage = storageOf(kp.private),
            spki = kp.public.encoded,
            credProtect = credProtect,
        )
        replaces?.let { deleteKeys(it.idHex) }
        creds = creds.filter { it.idHex != replaces?.idHex } + c
        save()
        return c
    }

    @Synchronized
    fun remove(idHex: String) {
        if (creds.none { it.idHex == idHex }) return
        deleteKeys(idHex)
        creds = creds.filter { it.idHex != idHex }
        save()
    }

    override fun sign(credential: FidoCredential, data: ByteArray): ByteArray {
        val key = ks.getKey(signAlias(credential.idHex), null) as PrivateKey
        return Signature.getInstance("SHA256withECDSA").apply { initSign(key); update(data) }.sign()
    }

    override fun hmac(credential: FidoCredential, data: ByteArray): ByteArray {
        val key = ks.getKey(macAlias(credential.idHex), null) as SecretKey
        return Mac.getInstance("HmacSHA256").apply { init(key) }.doFinal(data)
    }

    private fun deleteKeys(hex: String) {
        runCatching { ks.deleteEntry(signAlias(hex)) }
        runCatching { ks.deleteEntry(macAlias(hex)) }
    }

    private fun storageOf(k: PrivateKey): Storage = try {
        when (KeyFactory.getInstance(k.algorithm, KEYSTORE).getKeySpec(k, KeyInfo::class.java).securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> Storage.StrongBox
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> Storage.Tee
            else -> Storage.Software
        }
    } catch (_: Exception) {
        Storage.Software
    }

    private fun load(): List<FidoCredential> {
        val raw = vault.read(FILE) ?: return emptyList()
        val a = JSONArray(String(raw))
        return (0 until a.length()).map { i ->
            val o = a.getJSONObject(i)
            FidoCredential(
                id = b64(o.getString("id")),
                rpId = o.getString("rp"),
                userId = b64(o.getString("user_id")),
                userName = o.optString("user_name").takeIf { o.has("user_name") },
                displayName = o.optString("display_name").takeIf { o.has("display_name") },
                discoverable = o.getBoolean("discoverable"),
                created = o.getLong("created"),
                storage = when (o.getString("storage")) {
                    "strongbox" -> Storage.StrongBox
                    "tee" -> Storage.Tee
                    else -> Storage.Software
                },
                spki = b64(o.getString("spki")),
                credProtect = o.optInt("cred_protect", 1),
            )
        }
    }

    private fun save() {
        val a = JSONArray()
        for (c in creds) {
            a.put(
                JSONObject()
                    .put("id", b64(c.id))
                    .put("rp", c.rpId)
                    .put("user_id", b64(c.userId))
                    .put("discoverable", c.discoverable)
                    .put("created", c.created)
                    .put("storage", when (c.storage) { Storage.StrongBox -> "strongbox"; Storage.Tee -> "tee"; else -> "software" })
                    .put("spki", b64(c.spki))
                    .put("cred_protect", c.credProtect)
                    .apply {
                        c.userName?.let { put("user_name", it) }
                        c.displayName?.let { put("display_name", it) }
                    },
            )
        }
        vault.write(FILE, a.toString().toByteArray())
    }

    companion object {
        private const val KEYSTORE = "AndroidKeyStore"
        private const val FILE = "fido-credentials"

        private fun signAlias(hex: String) = "nutus-fido-$hex"
        private fun macAlias(hex: String) = "nutus-fido-mac-$hex"
        private fun b64(b: ByteArray): String = Base64.encodeToString(b, Base64.NO_WRAP)
        private fun b64(s: String): ByteArray = Base64.decode(s, Base64.NO_WRAP)
    }
}
