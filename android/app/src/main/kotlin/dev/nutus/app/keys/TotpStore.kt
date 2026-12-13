// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.keys

import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.KeyProtection
import dev.nutus.core.proto.Alg
import dev.nutus.core.proto.Storage
import dev.nutus.core.totp.TotpAccount
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.SecretKeySpec
import org.json.JSONArray
import org.json.JSONObject

/**
 * TOTP accounts: each secret is imported once as a non-exportable Keystore
 * HMAC key (`app-policy`: no user authentication on the key; the app's
 * policy decides) and never read back. The metadata is sealed by the vault.
 */
class TotpStore(private val vault: Vault) {
    private val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
    private var accounts: List<TotpAccount> = load()

    @get:Synchronized
    val all: List<TotpAccount> get() = accounts

    /** Imports `secret` (which the caller then wipes) and stores the account. */
    @Synchronized
    fun add(
        label: String,
        issuer: String,
        alg: Alg,
        digits: Int,
        period: Int,
        origins: List<String>,
        secret: ByteArray,
    ): TotpAccount {
        val id = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val alias = alias(id)
        val algName = jcaName(alg)
        val spec = SecretKeySpec(secret, algName)
        ks.setEntry(
            alias,
            KeyStore.SecretKeyEntry(spec),
            KeyProtection.Builder(KeyProperties.PURPOSE_SIGN).build(),
        )
        val account = TotpAccount(
            id = id,
            label = label,
            issuer = issuer,
            alg = alg,
            digits = digits,
            period = period,
            origins = origins,
            created = System.currentTimeMillis() / 1000,
            storage = storageOf(alias),
        )
        accounts = accounts + account
        save()
        return account
    }

    @Synchronized
    fun remove(idHex: String) {
        val a = accounts.firstOrNull { it.idHex == idHex } ?: return
        runCatching { ks.deleteEntry(alias(a.id)) }
        accounts = accounts - a
        save()
    }

    @Synchronized
    fun setOrigins(idHex: String, origins: List<String>) {
        accounts = accounts.map {
            if (it.idHex != idHex) it else TotpAccount(
                it.id, it.label, it.issuer, it.alg, it.digits, it.period, origins, it.created, it.storage,
            )
        }
        save()
    }

    /** HMAC of `msg` with the account's Keystore key. */
    fun hmac(account: TotpAccount, msg: ByteArray): ByteArray {
        val key = ks.getKey(alias(account.id), null) as SecretKey
        return Mac.getInstance(jcaName(account.alg)).run {
            init(key)
            doFinal(msg)
        }
    }

    private fun storageOf(alias: String): Storage = try {
        val key = ks.getKey(alias, null) as SecretKey
        val info = SecretKeyFactory.getInstance(key.algorithm, KEYSTORE).getKeySpec(key, KeyInfo::class.java) as KeyInfo
        when (info.securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> Storage.StrongBox
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> Storage.Tee
            else -> Storage.Software
        }
    } catch (_: Exception) {
        Storage.Software
    }

    private fun load(): List<TotpAccount> {
        val raw = vault.read(FILE) ?: return emptyList()
        val a = JSONArray(String(raw))
        return (0 until a.length()).map { i ->
            val o = a.getJSONObject(i)
            TotpAccount(
                id = o.getString("id").unhex(),
                label = o.getString("label"),
                issuer = o.optString("issuer"),
                alg = algOf(o.getString("alg")),
                digits = o.getInt("digits"),
                period = o.getInt("period"),
                origins = o.getJSONArray("origins").let { arr -> (0 until arr.length()).map(arr::getString) },
                created = o.getLong("created"),
                storage = when (o.optString("storage")) {
                    "strongbox" -> Storage.StrongBox
                    "tee" -> Storage.Tee
                    else -> Storage.Software
                },
            )
        }
    }

    private fun save() {
        val a = JSONArray()
        for (x in accounts) {
            a.put(
                JSONObject()
                    .put("id", x.idHex)
                    .put("label", x.label)
                    .put("issuer", x.issuer)
                    .put("alg", algText(x.alg))
                    .put("digits", x.digits)
                    .put("period", x.period)
                    .put("origins", JSONArray(x.origins))
                    .put("created", x.created)
                    .put(
                        "storage",
                        when (x.storage) {
                            Storage.StrongBox -> "strongbox"
                            Storage.Tee -> "tee"
                            else -> "software"
                        },
                    ),
            )
        }
        vault.write(FILE, a.toString().toByteArray())
    }

    companion object {
        private const val KEYSTORE = "AndroidKeyStore"
        private const val FILE = "totp-accounts"

        private fun alias(id: ByteArray) = "nutus-totp-" + id.hex()

        fun jcaName(alg: Alg): String = when (alg) {
            Alg.HmacSha256 -> KeyProperties.KEY_ALGORITHM_HMAC_SHA256
            Alg.HmacSha512 -> KeyProperties.KEY_ALGORITHM_HMAC_SHA512
            else -> KeyProperties.KEY_ALGORITHM_HMAC_SHA1
        }

        fun algText(alg: Alg): String = when (alg) {
            Alg.HmacSha256 -> "hmac-sha256"
            Alg.HmacSha512 -> "hmac-sha512"
            else -> "hmac-sha1"
        }

        private fun algOf(text: String): Alg = when (text) {
            "hmac-sha256" -> Alg.HmacSha256
            "hmac-sha512" -> Alg.HmacSha512
            else -> Alg.HmacSha1
        }
    }
}
