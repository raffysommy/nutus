// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.keys

import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.security.keystore.UserNotAuthenticatedException
import android.util.Base64
import dev.nutus.core.SshHost
import dev.nutus.core.proto.Alg
import dev.nutus.core.proto.KeyOrigin
import dev.nutus.core.proto.Protection
import dev.nutus.core.proto.Purpose
import dev.nutus.core.proto.Storage
import dev.nutus.core.ssh.KnownHost
import dev.nutus.core.ssh.SignOutcome
import dev.nutus.core.ssh.SshKey
import dev.nutus.core.ssh.SshSigner
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import org.json.JSONArray
import org.json.JSONObject

/**
 * Signing keys generated in the Keystore (DESIGN.md, "Keys"): purpose and
 * protection fixed at creation; the attestation chain kept for export. The
 * metadata and known hosts are sealed by the vault.
 */
class SshKeys(private val vault: Vault) : SshSigner {
    private val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
    private var keys: List<Stored> = load()

    /** A key and what only the app needs. */
    private class Stored(val key: SshKey, val attestation: List<ByteArray>)

    @get:Synchronized
    val all: List<SshKey> get() = keys.map { it.key }

    /** The attestation chain, leaf first (DER certificates). */
    @Synchronized
    fun attestation(idHex: String): List<ByteArray> = keys.firstOrNull { it.key.idHex == idHex }?.attestation.orEmpty()

    @Synchronized
    fun generate(label: String, purpose: Purpose, alg: Alg, protection: Protection): SshKey {
        val id = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val alias = alias(id)
        fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN).apply {
            when (alg) {
                Alg.Ed25519 -> {
                    setAlgorithmParameterSpec(ECGenParameterSpec("ed25519"))
                    setDigests(KeyProperties.DIGEST_NONE)
                }
                else -> {
                    setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    setDigests(KeyProperties.DIGEST_SHA256)
                }
            }
            when (protection) {
                Protection.PerUse -> {
                    setUserAuthenticationRequired(true)
                    setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
                }
                Protection.Window -> {
                    setUserAuthenticationRequired(true)
                    setUserAuthenticationParameters(WINDOW_SECS, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
                }
                else -> {}
            }
            setAttestationChallenge(id)
            if (strongBox) setIsStrongBoxBacked(true)
        }.build()
        val gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE)
        // StrongBox has no Ed25519 (docs/device-notes.md).
        val kp = if (alg == Alg.EcdsaP256) {
            try {
                gen.initialize(spec(true))
                gen.generateKeyPair()
            } catch (_: StrongBoxUnavailableException) {
                gen.initialize(spec(false))
                gen.generateKeyPair()
            }
        } else {
            gen.initialize(spec(false))
            gen.generateKeyPair()
        }
        val chain = ks.getCertificateChain(alias)?.map { it.encoded }.orEmpty()
        val key = SshKey(
            id = id,
            label = label,
            alg = alg,
            purpose = purpose,
            protection = protection,
            storage = storageOf(kp.private),
            origin = KeyOrigin.Generated,
            created = System.currentTimeMillis() / 1000,
            spki = kp.public.encoded,
            knownHosts = emptyList(),
        )
        keys = keys + Stored(key, chain)
        save()
        return key
    }

    @Synchronized
    fun remove(idHex: String) {
        val k = keys.firstOrNull { it.key.idHex == idHex } ?: return
        runCatching { ks.deleteEntry(alias(k.key.id)) }
        keys = keys - k
        save()
    }

    /** Adds a host to a key's known hosts, or sets its trust-always flag. */
    @Synchronized
    fun remember(key: SshKey, host: SshHost, trust: Boolean) = update(key.idHex) { k ->
        val others = k.knownHosts.filter { it.fingerprint != host.fingerprint }
        val old = k.knownHosts.firstOrNull { it.fingerprint == host.fingerprint }
        others + KnownHost(host.fingerprint, host.key, old?.since ?: (System.currentTimeMillis() / 1000), trust || old?.trusted == true)
    }

    @Synchronized
    fun forgetHost(idHex: String, fingerprint: String) = update(idHex) { k -> k.knownHosts.filter { it.fingerprint != fingerprint } }

    @Synchronized
    fun untrust(idHex: String, fingerprint: String) = update(idHex) { k ->
        k.knownHosts.map { if (it.fingerprint == fingerprint) it.copy(trusted = false) else it }
    }

    private fun update(idHex: String, hosts: (SshKey) -> List<KnownHost>) {
        keys = keys.map { s ->
            if (s.key.idHex != idHex) s else Stored(
                with(s.key) { SshKey(id, label, alg, purpose, protection, storage, origin, created, spki, hosts(this)) },
                s.attestation,
            )
        }
        save()
    }

    // --- Signing ----------------------------------------------------------------

    private fun signature(key: SshKey): Signature =
        Signature.getInstance(if (key.alg == Alg.Ed25519) "Ed25519" else "SHA256withECDSA")

    private fun privateKey(key: SshKey): PrivateKey =
        ks.getKey(alias(key.id), null) as? PrivateKey ?: throw IllegalStateException("key is missing from the Keystore")

    /** A `Signature` to authenticate through `BiometricPrompt.CryptoObject`. */
    override fun prepare(key: SshKey, flags: UInt): Any? {
        if (key.protection != Protection.PerUse) return null
        return try {
            signature(key).apply { initSign(privateKey(key)) }
        } catch (_: Exception) {
            null
        }
    }

    override fun sign(key: SshKey, data: ByteArray, flags: UInt, authenticated: Any?): SignOutcome = try {
        val s = authenticated as? Signature ?: signature(key).apply { initSign(privateKey(key)) }
        s.update(data)
        SignOutcome.Signed(s.sign())
    } catch (_: UserNotAuthenticatedException) {
        SignOutcome.NeedsAuth
    } catch (_: KeyPermanentlyInvalidatedException) {
        SignOutcome.Failed("the key was invalidated (screen lock or biometrics changed)")
    } catch (e: Exception) {
        // Per-use keys used without an authenticated operation.
        if (key.protection == Protection.PerUse && authenticated == null) SignOutcome.NeedsAuth
        else SignOutcome.Failed(e.message ?: e.javaClass.simpleName)
    }

    // --- Storage ----------------------------------------------------------------

    private fun storageOf(k: PrivateKey): Storage = try {
        val info = KeyFactory.getInstance(k.algorithm.let { if (it == "1.3.101.112") "EC" else it }, KEYSTORE)
            .getKeySpec(k, KeyInfo::class.java)
        when (info.securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> Storage.StrongBox
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> Storage.Tee
            else -> Storage.Software
        }
    } catch (_: Exception) {
        Storage.Software
    }

    private fun load(): List<Stored> {
        val raw = vault.read(FILE) ?: return emptyList()
        val a = JSONArray(String(raw))
        return (0 until a.length()).map { i ->
            val o = a.getJSONObject(i)
            val hosts = o.getJSONArray("known_hosts")
            val chain = o.optJSONArray("attestation") ?: JSONArray()
            Stored(
                SshKey(
                    id = o.getString("id").unhex(),
                    label = o.getString("label"),
                    alg = if (o.getString("alg") == "ed25519") Alg.Ed25519 else Alg.EcdsaP256,
                    purpose = purposeOf(o.getString("purpose")),
                    protection = protectionOf(o.getString("protection")),
                    storage = when (o.getString("storage")) {
                        "strongbox" -> Storage.StrongBox
                        "tee" -> Storage.Tee
                        else -> Storage.Software
                    },
                    origin = if (o.optString("origin") == "imported") KeyOrigin.Imported else KeyOrigin.Generated,
                    created = o.getLong("created"),
                    spki = b64(o.getString("spki")),
                    knownHosts = (0 until hosts.length()).map { j ->
                        val h = hosts.getJSONObject(j)
                        KnownHost(h.getString("fingerprint"), b64(h.getString("key")), h.getLong("since"), h.getBoolean("trusted"))
                    },
                ),
                (0 until chain.length()).map { b64(chain.getString(it)) },
            )
        }
    }

    private fun save() {
        val a = JSONArray()
        for (s in keys) {
            val k = s.key
            a.put(
                JSONObject()
                    .put("id", k.idHex)
                    .put("label", k.label)
                    .put("alg", if (k.alg == Alg.Ed25519) "ed25519" else "ecdsa-p256")
                    .put("purpose", purposeText(k.purpose))
                    .put("protection", protectionText(k.protection))
                    .put(
                        "storage",
                        when (k.storage) {
                            Storage.StrongBox -> "strongbox"
                            Storage.Tee -> "tee"
                            else -> "software"
                        },
                    )
                    .put("origin", if (k.origin == KeyOrigin.Imported) "imported" else "generated")
                    .put("created", k.created)
                    .put("spki", b64(k.spki))
                    .put(
                        "known_hosts",
                        JSONArray(
                            k.knownHosts.map {
                                JSONObject().put("fingerprint", it.fingerprint).put("key", b64(it.key))
                                    .put("since", it.since).put("trusted", it.trusted)
                            },
                        ),
                    )
                    .put("attestation", JSONArray(s.attestation.map(::b64))),
            )
        }
        vault.write(FILE, a.toString().toByteArray())
    }

    companion object {
        private const val KEYSTORE = "AndroidKeyStore"
        private const val FILE = "sign-keys"
        const val WINDOW_SECS = 3600

        /** Ed25519 generation needs API 33 and stays in the TEE. */
        val ed25519Available: Boolean get() = Build.VERSION.SDK_INT >= 33

        /** What a prompt for an approval accepts. */
        const val AUTHENTICATORS = BIOMETRIC_STRONG or DEVICE_CREDENTIAL

        private fun alias(id: ByteArray) = "nutus-sign-" + id.hex()

        private fun b64(b: ByteArray): String = Base64.encodeToString(b, Base64.NO_WRAP)
        private fun b64(s: String): ByteArray = Base64.decode(s, Base64.NO_WRAP)

        fun protectionText(p: Protection) = when (p) {
            Protection.PerUse -> "per-use"
            Protection.Window -> "window"
            else -> "app-policy"
        }

        private fun protectionOf(s: String) = when (s) {
            "per-use" -> Protection.PerUse
            "window" -> Protection.Window
            else -> Protection.AppPolicy
        }

        private fun purposeText(p: Purpose) = when (p) {
            Purpose.GitSsh -> "git-ssh"
            Purpose.OpenPgp -> "openpgp"
            else -> "ssh-auth"
        }

        private fun purposeOf(s: String) = when (s) {
            "git-ssh" -> Purpose.GitSsh
            "openpgp" -> Purpose.OpenPgp
            else -> Purpose.SshAuth
        }
    }
}
