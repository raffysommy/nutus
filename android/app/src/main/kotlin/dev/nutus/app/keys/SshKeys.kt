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
import android.security.keystore.KeyProtection
import android.util.Base64
import dev.nutus.core.SshHost
import dev.nutus.core.link.PairedLaptop
import dev.nutus.core.importCanonicalPkcs8
import dev.nutus.core.importCertificate
import dev.nutus.core.importEd25519Sign
import dev.nutus.core.importInspect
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
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONArray
import org.json.JSONObject

/**
 * Signing keys in the Keystore (docs/design/keys-and-approvals.md): generated, or imported
 * from the laptop ("Importing existing SSH keys"). Purpose and protection
 * are fixed at creation; the attestation chain is kept for export. Ed25519
 * keys the Keystore cannot import are wrapped by a Keystore AES key with the
 * same protection. The metadata and known hosts are sealed by the vault.
 *
 * `forceWrapped` is a debug-build test hook: wrap every imported Ed25519 key.
 */
class SshKeys(private val vault: Vault, private val forceWrapped: () -> Boolean = { false }) : SshSigner {
    private val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
    private var keys: List<Stored> = load()

    /**
     * A key and what only the app needs: the attestation chain, and for a
     * wrapped key IV ‖ AES-GCM ciphertext of its PKCS#8.
     */
    private class Stored(val key: SshKey, val attestation: List<ByteArray>, val wrapped: ByteArray? = null)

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
                    // OpenPGP, PKCS#11: the laptop hashes, the phone signs the digest.
                    setDigests(if (signsDigest(purpose)) KeyProperties.DIGEST_NONE else KeyProperties.DIGEST_SHA256)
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
        runCatching { ks.deleteEntry(wrapAlias(k.key.id)) }
        keys = keys - k
        save()
    }

    // --- Import -------------------------------------------------------------------

    /** What an import will do, decided before the approval. */
    class ImportPlan(val id: ByteArray, val wrap: Boolean, val alg: Alg, val spki: ByteArray) {
        /** For wrapped keys with user authentication: the encryption to authenticate. */
        var cipher: Cipher? = null
    }

    /**
     * Checks the key and plans its storage. For a wrapped key that needs user
     * authentication, creates its AES key and returns the cipher the approval
     * must authenticate (`plan.cipher`).
     */
    @Synchronized
    fun planImport(pkcs8: ByteArray, protection: Protection): ImportPlan {
        val info = importInspect(pkcs8)
        val id = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val wrap = info.alg == Alg.Ed25519 && (!ed25519Available || forceWrapped())
        val plan = ImportPlan(id, wrap, info.alg, info.publicKey)
        if (wrap) {
            val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
            gen.init(
                KeyGenParameterSpec.Builder(wrapAlias(id), KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setKeySize(256)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .apply { authFor(protection)?.let { (secs, kinds) -> setUserAuthenticationRequired(true); setUserAuthenticationParameters(secs, kinds) } }
                    .build(),
            )
            val key = gen.generateKey()
            if (protection != Protection.AppPolicy) {
                plan.cipher = Cipher.getInstance(WRAP_TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key) }
            }
        }
        return plan
    }

    /** Drops what [planImport] created when the import is refused. */
    @Synchronized
    fun abandon(plan: ImportPlan) {
        runCatching { ks.deleteEntry(wrapAlias(plan.id)) }
    }

    /**
     * Stores an approved import. `authenticated` is the cipher the approval
     * authenticated, for wrapped keys. The caller zeroes `pkcs8`.
     */
    @Synchronized
    fun completeImport(
        plan: ImportPlan,
        label: String,
        purpose: Purpose,
        protection: Protection,
        pkcs8: ByteArray,
        created: Long?,
        authenticated: Any?,
    ): SshKey {
        var wrapped: ByteArray? = null
        val storage = if (plan.wrap) {
            val c = authenticated as? Cipher ?: plan.cipher ?: Cipher.getInstance(WRAP_TRANSFORMATION).apply {
                init(Cipher.ENCRYPT_MODE, ks.getKey(wrapAlias(plan.id), null))
            }
            c.updateAAD(wrapAlias(plan.id).toByteArray())
            wrapped = c.iv + c.doFinal(pkcs8)
            Storage.Software
        } else {
            keystoreImport(alias(plan.id), plan.alg, purpose, pkcs8, protection)
        }
        val key = SshKey(
            id = plan.id,
            label = label,
            alg = plan.alg,
            purpose = purpose,
            protection = protection,
            storage = storage,
            origin = KeyOrigin.Imported,
            created = created ?: (System.currentTimeMillis() / 1000),
            spki = plan.spki,
            knownHosts = emptyList(),
        )
        keys = keys + Stored(key, emptyList(), wrapped)
        save()
        return key
    }

    private fun keystoreImport(alias: String, alg: Alg, purpose: Purpose, sent: ByteArray, protection: Protection): Storage {
        // Ed25519 as RFC 8410 v1: Conscrypt refuses the v2 form.
        val pkcs8 = importCanonicalPkcs8(sent)
        try {
            return keystoreImportCanonical(alias, alg, purpose, pkcs8, protection)
        } finally {
            pkcs8.fill(0)
        }
    }

    private fun keystoreImportCanonical(alias: String, alg: Alg, purpose: Purpose, pkcs8: ByteArray, protection: Protection): Storage {
        val factory = when (alg) {
            Alg.Ed25519 -> "Ed25519"
            Alg.Rsa -> "RSA"
            else -> "EC"
        }
        val private = KeyFactory.getInstance(factory).generatePrivate(PKCS8EncodedKeySpec(pkcs8))
        val cert = CertificateFactory.getInstance("X.509")
            .generateCertificate(importCertificate(pkcs8).inputStream()) as X509Certificate
        fun spec(strongBox: Boolean) = KeyProtection.Builder(KeyProperties.PURPOSE_SIGN).apply {
            when {
                // OpenPGP, PKCS#11: the laptop hashes, the phone signs the digest (RSA: DigestInfo added by the core).
                signsDigest(purpose) -> {
                    setDigests(KeyProperties.DIGEST_NONE)
                    if (alg == Alg.Rsa) setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
                }
                alg == Alg.Ed25519 -> setDigests(KeyProperties.DIGEST_NONE)
                alg == Alg.EcdsaP384 -> setDigests(KeyProperties.DIGEST_SHA384)
                alg == Alg.EcdsaP521 -> setDigests(KeyProperties.DIGEST_SHA512)
                alg == Alg.Rsa -> {
                    setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512)
                    setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
                }
                else -> setDigests(KeyProperties.DIGEST_SHA256)
            }
            authFor(protection)?.let { (secs, kinds) ->
                setUserAuthenticationRequired(true)
                setUserAuthenticationParameters(secs, kinds)
            }
            if (strongBox) setIsStrongBoxBacked(true)
        }.build()
        val entry = KeyStore.PrivateKeyEntry(private, arrayOf(cert))
        // StrongBox for P-256 only: no Ed25519 there, and RSA there lacks SHA-512 (docs/device-notes.md).
        if (alg == Alg.EcdsaP256) {
            try {
                ks.setEntry(alias, entry, spec(true))
            } catch (_: Exception) {
                runCatching { ks.deleteEntry(alias) }
                ks.setEntry(alias, entry, spec(false))
            }
        } else {
            ks.setEntry(alias, entry, spec(false))
        }
        return storageOf(ks.getKey(alias, null) as PrivateKey)
    }

    /** Marks a key replaced by `nutus rotate`. */
    @Synchronized
    fun markRetiring(idHex: String) {
        keys = keys.map { s ->
            if (s.key.idHex != idHex) s else Stored(s.key.copy(retiring = true), s.attestation, s.wrapped)
        }
        save()
    }

    /**
     * Adds a host to a key's known hosts for one laptop, or sets its
     * trust-always flag there. An entry from before per-laptop hosts stays
     * as it is.
     */
    @Synchronized
    fun remember(key: SshKey, laptop: PairedLaptop, host: SshHost, trust: Boolean) = update(key.idHex) { k ->
        val mine = { h: KnownHost -> h.fingerprint == host.fingerprint && h.laptop == laptop.fingerprint }
        val old = k.knownHosts.firstOrNull(mine)
        k.knownHosts.filterNot(mine) +
            KnownHost(host.fingerprint, host.key, old?.since ?: (System.currentTimeMillis() / 1000), trust || old?.trusted == true, laptop.fingerprint)
    }

    @Synchronized
    fun forgetHost(idHex: String, fingerprint: String, laptop: String?) = update(idHex) { k ->
        k.knownHosts.filterNot { it.fingerprint == fingerprint && it.laptop == laptop }
    }

    @Synchronized
    fun untrust(idHex: String, fingerprint: String, laptop: String?) = update(idHex) { k ->
        k.knownHosts.map { if (it.fingerprint == fingerprint && it.laptop == laptop) it.copy(trusted = false) else it }
    }

    /** Drops every host approved from a laptop that is no longer paired. */
    @Synchronized
    fun forgetLaptop(fingerprint: String) {
        keys = keys.map { s -> Stored(s.key.copy(knownHosts = s.key.knownHosts.filterNot { it.laptop == fingerprint }), s.attestation, s.wrapped) }
        save()
    }

    private fun update(idHex: String, hosts: (SshKey) -> List<KnownHost>) {
        keys = keys.map { s ->
            if (s.key.idHex != idHex) s else Stored(s.key.copy(knownHosts = hosts(s.key)), s.attestation, s.wrapped)
        }
        save()
    }

    private fun SshKey.copy(knownHosts: List<KnownHost> = this.knownHosts, retiring: Boolean = this.retiring) =
        SshKey(id, label, alg, purpose, protection, storage, origin, created, spki, knownHosts, retiring)

    // --- Signing ----------------------------------------------------------------

    /** The Keystore signature for `key`; for RSA the agent flags pick the hash. */
    private fun signature(key: SshKey, flags: UInt): Signature = Signature.getInstance(
        if (signsDigest(key.purpose)) {
            // The data is the digest (RSA: DigestInfo ‖ digest), from openpgpSignInput or pkcs11SignInput.
            when (key.alg) {
                Alg.Ed25519 -> "Ed25519"
                Alg.Rsa -> "NONEwithRSA"
                else -> "NONEwithECDSA"
            }
        } else when (key.alg) {
            Alg.Ed25519 -> "Ed25519"
            Alg.EcdsaP384 -> "SHA384withECDSA"
            Alg.EcdsaP521 -> "SHA512withECDSA"
            Alg.Rsa -> when {
                flags and RSA_SHA2_512 != 0u -> "SHA512withRSA"
                flags and RSA_SHA2_256 != 0u -> "SHA256withRSA"
                else -> throw IllegalArgumentException("ssh-rsa (SHA-1) signatures are refused")
            }
            else -> "SHA256withECDSA"
        },
    )

    private fun privateKey(key: SshKey): PrivateKey =
        ks.getKey(alias(key.id), null) as? PrivateKey ?: throw IllegalStateException("key is missing from the Keystore")

    private fun wrappedOf(key: SshKey): ByteArray? = synchronized(this) { keys.firstOrNull { it.key.idHex == key.idHex }?.wrapped }

    private fun unwrapCipher(key: SshKey, sealed: ByteArray): Cipher =
        Cipher.getInstance(WRAP_TRANSFORMATION).apply {
            init(Cipher.DECRYPT_MODE, ks.getKey(wrapAlias(key.id), null), GCMParameterSpec(128, sealed, 0, IV_LEN))
        }

    /**
     * The operation to authenticate through `BiometricPrompt.CryptoObject`:
     * a `Signature`, or for a wrapped key the `Cipher` that unwraps it.
     */
    override fun prepare(key: SshKey, flags: UInt): Any? {
        if (key.protection != Protection.PerUse) return null
        return try {
            val sealed = wrappedOf(key)
            if (sealed != null) unwrapCipher(key, sealed) else signature(key, flags).apply { initSign(privateKey(key)) }
        } catch (_: Exception) {
            null
        }
    }

    override fun sign(key: SshKey, data: ByteArray, flags: UInt, authenticated: Any?): SignOutcome = try {
        val sealed = wrappedOf(key)
        if (sealed != null) {
            // Wrapped Ed25519: unwrap, sign in the Rust core, zero the copy.
            val c = authenticated as? Cipher ?: unwrapCipher(key, sealed)
            c.updateAAD(wrapAlias(key.id).toByteArray())
            val pkcs8 = c.doFinal(sealed, IV_LEN, sealed.size - IV_LEN)
            try {
                SignOutcome.Signed(importEd25519Sign(pkcs8, data))
            } finally {
                pkcs8.fill(0)
            }
        } else {
            val s = authenticated as? Signature ?: signature(key, flags).apply { initSign(privateKey(key)) }
            s.update(data)
            SignOutcome.Signed(s.sign())
        }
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
                    alg = algOf(o.getString("alg")),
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
                        KnownHost(
                            h.getString("fingerprint"), b64(h.getString("key")), h.getLong("since"), h.getBoolean("trusted"),
                            h.optString("laptop").takeIf { it.isNotEmpty() },
                        )
                    },
                    retiring = o.optBoolean("retiring", false),
                ),
                (0 until chain.length()).map { b64(chain.getString(it)) },
                o.optString("wrapped").takeIf { it.isNotEmpty() }?.let(::b64),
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
                    .put("alg", algText(k.alg))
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
                                    .apply { it.laptop?.let { l -> put("laptop", l) } }
                            },
                        ),
                    )
                    .put("attestation", JSONArray(s.attestation.map(::b64)))
                    .apply {
                        if (k.retiring) put("retiring", true)
                        s.wrapped?.let { put("wrapped", b64(it)) }
                    },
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
        private fun wrapAlias(id: ByteArray) = "nutus-wrap-" + id.hex()
        private const val WRAP_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val IV_LEN = 12

        /** Agent flags (draft-miller-ssh-agent, 4.5.1). */
        private const val RSA_SHA2_256 = 2u
        private const val RSA_SHA2_512 = 4u

        /** Keystore user-authentication parameters for a protection level; null for none. */
        private fun authFor(p: Protection): Pair<Int, Int>? = when (p) {
            Protection.PerUse -> 0 to (KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
            Protection.Window -> WINDOW_SECS to (KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
            else -> null
        }

        fun algText(a: Alg) = when (a) {
            Alg.Ed25519 -> "ed25519"
            Alg.EcdsaP384 -> "ecdsa-p384"
            Alg.EcdsaP521 -> "ecdsa-p521"
            Alg.Rsa -> "rsa"
            else -> "ecdsa-p256"
        }

        private fun algOf(s: String) = when (s) {
            "ed25519" -> Alg.Ed25519
            "ecdsa-p384" -> Alg.EcdsaP384
            "ecdsa-p521" -> Alg.EcdsaP521
            "rsa" -> Alg.Rsa
            else -> Alg.EcdsaP256
        }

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

        /** Keys whose requests carry a digest the laptop computed. */
        fun signsDigest(p: Purpose) = p == Purpose.OpenPgp || p == Purpose.Pkcs11

        fun purposeText(p: Purpose) = when (p) {
            Purpose.GitSsh -> "git-ssh"
            Purpose.OpenPgp -> "openpgp"
            Purpose.Pkcs11 -> "pkcs11"
            else -> "ssh-auth"
        }

        private fun purposeOf(s: String) = when (s) {
            "git-ssh" -> Purpose.GitSsh
            "openpgp" -> Purpose.OpenPgp
            "pkcs11" -> Purpose.Pkcs11
            else -> Purpose.SshAuth
        }
    }
}
