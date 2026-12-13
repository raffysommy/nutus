// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.spike

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.KeyProtection
import android.util.Base64
import java.io.ByteArrayInputStream
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.SecretKeySpec

/**
 * Probes the Android Keystore for the capabilities the design depends on:
 * StrongBox, X25519 key agreement, Ed25519 generation and import, and HMAC
 * import for TOTP. Each probe reports `ok ...` or `error <Exception>: ...`;
 * keys are deleted afterwards.
 */
class KeystoreSpike(private val context: Context, private val report: (String, String) -> Unit) {
    private val ks: KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    fun runAll() {
        device()
        strongBox()
        x25519(strongBox = false)
        x25519(strongBox = true)
        ed25519Generate(strongBox = false)
        ed25519Generate(strongBox = true)
        ed25519Import(strongBox = false)
        ed25519Import(strongBox = true)
        for (bits in listOf(2048, 3072, 4096)) rsaImport(bits, strongBox = false)
        rsaImport(2048, strongBox = true)
        for (alg in listOf("SHA1", "SHA256", "SHA512")) {
            hmacImport(alg, strongBox = false)
            hmacImport(alg, strongBox = true)
        }
        for (alias in cleanup) runCatching { ks.deleteEntry(alias) }
    }

    private fun device() {
        report("device.model", "${Build.MANUFACTURER} ${Build.MODEL} (${Build.DEVICE})")
        report("device.sdk", "${Build.VERSION.SDK_INT} (Android ${Build.VERSION.RELEASE})")
        report("device.security_patch", Build.VERSION.SECURITY_PATCH)
        report("device.build", Build.FINGERPRINT)
        val features = context.packageManager.systemAvailableFeatures.associate { (it.name ?: "") to it.version }
        for (f in listOf(
            PackageManager.FEATURE_HARDWARE_KEYSTORE,
            PackageManager.FEATURE_STRONGBOX_KEYSTORE,
            PackageManager.FEATURE_KEYSTORE_APP_ATTEST_KEY,
            PackageManager.FEATURE_KEYSTORE_SINGLE_USE_KEY,
        )) {
            report("feature.${f.removePrefix("android.hardware.")}", features[f]?.let { "present version=$it" } ?: "absent")
        }
    }

    private fun strongBox() {
        val present = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        report("strongbox.feature", if (present) "present" else "absent")
        probe("strongbox.ecdsa_p256.generate") {
            val kp = generate("EC", ECGenParameterSpec("secp256r1"), KeyProperties.PURPOSE_SIGN, true) {
                setDigests(KeyProperties.DIGEST_SHA256)
            }
            val ok = signVerify("SHA256withECDSA", kp.private, kp.public)
            "ok level=${level(kp.private)} sign_verify=$ok"
        }
    }

    private fun x25519(strongBox: Boolean) = probe("x25519.keystore.${where(strongBox)}") {
        requireApi(33)
        // Keystore generates X25519 under the "EC" algorithm; "XDH" is for KeyAgreement.
        val kp = stage("generate") {
            generate("EC", ECGenParameterSpec("x25519"), KeyProperties.PURPOSE_AGREE_KEY, strongBox) {}
        }
        // Agreement against a software peer; both sides must derive the same secret.
        // Conscrypt's XDH generator takes no parameter spec and defaults to X25519.
        val peer = stage("software-peer") { KeyPairGenerator.getInstance("XDH").generateKeyPair() }
        val hw = stage("keystore-agree") {
            KeyAgreement.getInstance("XDH", ANDROID_KEYSTORE).run {
                init(kp.private); doPhase(peer.public, true); generateSecret()
            }
        }
        val sw = stage("software-agree") {
            KeyAgreement.getInstance("XDH").run {
                init(peer.private); doPhase(softwarePublic("XDH", kp.public), true); generateSecret()
            }
        }
        "ok level=${level(kp.private)} agreement=${if (hw.contentEquals(sw)) "match" else "MISMATCH"}"
    }

    private fun ed25519Generate(strongBox: Boolean) = probe("ed25519.generate.${where(strongBox)}") {
        requireApi(33)
        val kp = generate("EC", ECGenParameterSpec("ed25519"), KeyProperties.PURPOSE_SIGN, strongBox) {
            setDigests(KeyProperties.DIGEST_NONE)
        }
        "ok level=${level(kp.private)} sign_verify=${signVerify("Ed25519", kp.private, kp.public)}"
    }

    private fun ed25519Import(strongBox: Boolean) = probe("ed25519.import.${where(strongBox)}") {
        val (key, path) = ed25519PrivateKey()
        val cert = CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(b64(ED25519_CERT)))
        val alias = alias()
        try {
            ks.setEntry(
                alias,
                KeyStore.PrivateKeyEntry(key, arrayOf(cert)),
                KeyProtection.Builder(KeyProperties.PURPOSE_SIGN)
                    .setDigests(KeyProperties.DIGEST_NONE)
                    .setIsStrongBoxBacked(strongBox)
                    .build(),
            )
            val imported = ks.getKey(alias, null) as PrivateKey
            val pub = softwarePublic("Ed25519", cert.publicKey)
            "ok level=${level(imported)} key_from=$path sign_verify=${signVerify("Ed25519", imported, pub)}"
        } finally {
            ks.deleteEntry(alias)
        }
    }

    /**
     * RSA import (migration path for existing SSH and GPG keys), then the
     * signing modes the design uses: SHA256withRSA / SHA512withRSA for SSH
     * rsa-sha2-256/512, and NONEwithRSA over a prefixed DigestInfo for
     * OpenPGP digests. Each signature is verified in software.
     */
    private fun rsaImport(bits: Int, strongBox: Boolean) = probe("rsa$bits.import.${where(strongBox)}") {
        val (keyB64, certB64) = RsaTestKeys.KEYS.getValue(bits)
        val key = KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(b64(keyB64)))
        val cert = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(b64(certB64)))
        val alias = alias()
        try {
            stage("import") {
                ks.setEntry(
                    alias,
                    KeyStore.PrivateKeyEntry(key, arrayOf(cert)),
                    KeyProtection.Builder(KeyProperties.PURPOSE_SIGN)
                        .setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512)
                        .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
                        .setIsStrongBoxBacked(strongBox)
                        .build(),
                )
            }
            val imported = ks.getKey(alias, null) as PrivateKey
            val pub = cert.publicKey
            val modes = listOf("SHA256withRSA", "SHA512withRSA").joinToString(" ") { alg ->
                "${alg.substringBefore("with").lowercase()}=" +
                    runCatching { signVerify(alg, imported, pub) }.getOrElse { "error ${describe(it)}" }
            }
            val none = runCatching { rawPkcs1(imported, pub) }.getOrElse { "error ${describe(it)}" }
            "ok level=${level(imported)} $modes none_digestinfo=$none"
        } finally {
            ks.deleteEntry(alias)
        }
    }

    /** NONEwithRSA over DigestInfo(SHA-256) must equal SHA256withRSA (RFC 8017 §9.2). */
    private fun rawPkcs1(priv: PrivateKey, pub: PublicKey): String {
        val msg = "nutus device spike".toByteArray()
        val digest = java.security.MessageDigest.getInstance("SHA-256").digest(msg)
        val prefix = byteArrayOf(
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04,
            0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
        )
        val sig = Signature.getInstance("NONEwithRSA").run { initSign(priv); update(prefix + digest); sign() }
        val ok = Signature.getInstance("SHA256withRSA").run { initVerify(pub); update(msg); verify(sig) }
        return if (ok) "pass" else "FAIL"
    }

    private fun hmacImport(alg: String, strongBox: Boolean) =
        probe("hmac_${alg.lowercase()}.import.${where(strongBox)}") {
            val (secret, expected) = RFC6238[alg]!!
            val alias = alias()
            try {
                ks.setEntry(
                    alias,
                    KeyStore.SecretKeyEntry(SecretKeySpec(secret, "Hmac$alg")),
                    KeyProtection.Builder(KeyProperties.PURPOSE_SIGN).setIsStrongBoxBacked(strongBox).build(),
                )
                val key = ks.getKey(alias, null) as SecretKey
                val code = totp(key, "Hmac$alg", time = 59, digits = 8)
                val match = if (code == expected) "match" else "MISMATCH expected=$expected"
                "ok level=${level(key)} totp_t59=$code $match"
            } finally {
                ks.deleteEntry(alias)
            }
        }

    // --- helpers ---------------------------------------------------------

    private fun probe(key: String, body: () -> String) {
        val result = try {
            body()
        } catch (e: Unsupported) {
            "unsupported ${e.message}"
        } catch (t: Throwable) {
            "error ${describe(t)}"
        }
        report(key, result)
    }

    private fun describe(t: Throwable): String {
        val parts = generateSequence(t) { it.cause }.take(3).map { "${it.javaClass.simpleName}: ${it.message}" }
        return parts.joinToString(" <- ")
    }

    private class Unsupported(message: String) : Exception(message)

    /** Runs one step of a probe, naming the step if it fails. */
    private fun <T> stage(name: String, body: () -> T): T = try {
        body()
    } catch (t: Throwable) {
        throw RuntimeException("at $name", t)
    }

    private fun requireApi(level: Int) {
        if (Build.VERSION.SDK_INT < level) throw Unsupported("needs API $level")
    }

    private fun where(strongBox: Boolean) = if (strongBox) "strongbox" else "tee"

    private var counter = 0
    private fun alias() = "nutus-spike-${counter++}"

    private fun generate(
        algorithm: String,
        spec: ECGenParameterSpec,
        purposes: Int,
        strongBox: Boolean,
        configure: KeyGenParameterSpec.Builder.() -> Unit,
    ): KeyPair {
        val alias = alias()
        val builder = KeyGenParameterSpec.Builder(alias, purposes)
            .setAlgorithmParameterSpec(spec)
            .setIsStrongBoxBacked(strongBox)
        builder.configure()
        val kpg = KeyPairGenerator.getInstance(algorithm, ANDROID_KEYSTORE)
        kpg.initialize(builder.build())
        cleanup += alias
        return kpg.generateKeyPair()
    }

    private val cleanup = mutableListOf<String>()

    /** Security level from KeyInfo; never throws (reports what failed instead). */
    private fun level(key: java.security.Key): String {
        val info: KeyInfo = try {
            when (key) {
                is PrivateKey -> listOf(key.algorithm, "EC", "XDH", "Ed25519").distinct().firstNotNullOfOrNull { alg ->
                    runCatching {
                        KeyFactory.getInstance(alg, ANDROID_KEYSTORE).getKeySpec(key, KeyInfo::class.java)
                    }.getOrNull()
                } ?: return "unknown(no KeyFactory for ${key.algorithm})"
                is SecretKey -> SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
                    .getKeySpec(key, KeyInfo::class.java) as KeyInfo
                else -> return "unknown"
            }
        } catch (t: Throwable) {
            return "unknown(${t.javaClass.simpleName})"
        }
        return when (info.securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> "STRONGBOX"
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE"
            KeyProperties.SECURITY_LEVEL_SOFTWARE -> "SOFTWARE"
            KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> "UNKNOWN_SECURE"
            else -> "UNKNOWN(${info.securityLevel})"
        } + " key_alg=${key.algorithm}"
    }

    private fun signVerify(alg: String, priv: PrivateKey, pub: PublicKey): String {
        val msg = "nutus device spike".toByteArray()
        val sig = Signature.getInstance(alg).run { initSign(priv); update(msg); sign() }
        val ok = Signature.getInstance(alg).run { initVerify(softwarePublic(alg, pub)); update(msg); verify(sig) }
        return if (ok) "pass" else "FAIL"
    }

    /** Re-creates a public key with the default (software) provider. */
    private fun softwarePublic(alg: String, pub: PublicKey): PublicKey {
        val factoryAlg = when (alg) {
            "SHA256withECDSA" -> "EC"
            else -> alg
        }
        return runCatching { KeyFactory.getInstance(factoryAlg).generatePublic(X509EncodedKeySpec(pub.encoded)) }
            .getOrDefault(pub)
    }

    /** The fixed test key, through the first path the platform accepts. */
    private fun ed25519PrivateKey(): Pair<PrivateKey, String> {
        val der = b64(ED25519_PKCS8)
        for (alg in listOf("Ed25519", "EdDSA")) {
            runCatching { KeyFactory.getInstance(alg).generatePrivate(PKCS8EncodedKeySpec(der)) }
                .getOrNull()?.let { return it to "KeyFactory($alg)" }
        }
        return RawPkcs8Key("Ed25519", der) to "raw-pkcs8"
    }

    private class RawPkcs8Key(private val alg: String, private val der: ByteArray) : PrivateKey {
        override fun getAlgorithm() = alg
        override fun getFormat() = "PKCS#8"
        override fun getEncoded() = der.clone()
    }

    private fun totp(key: SecretKey, macAlg: String, time: Long, digits: Int): String {
        val counter = time / 30
        val msg = ByteArray(8) { i -> (counter ushr (8 * (7 - i))).toByte() }
        val h = Mac.getInstance(macAlg).run { init(key); doFinal(msg) }
        val off = h.last().toInt() and 0x0f
        val bin = ((h[off].toInt() and 0x7f) shl 24) or ((h[off + 1].toInt() and 0xff) shl 16) or
            ((h[off + 2].toInt() and 0xff) shl 8) or (h[off + 3].toInt() and 0xff)
        var mod = 1
        repeat(digits) { mod *= 10 }
        return (bin % mod).toString().padStart(digits, '0')
    }

    private fun b64(s: String) = Base64.decode(s, Base64.DEFAULT)

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"

        /** RFC 6238 Appendix B secrets and the 8-digit code at T = 59 s. */
        private val RFC6238 = mapOf(
            "SHA1" to ("12345678901234567890".toByteArray() to "94287082"),
            "SHA256" to ("12345678901234567890123456789012".toByteArray() to "46119246"),
            "SHA512" to (
                "1234567890123456789012345678901234567890123456789012345678901234".toByteArray() to "90693936"
                ),
        )

        /** A fixed Ed25519 test key (openssl genpkey) and its self-signed certificate. */
        private const val ED25519_PKCS8 = "MC4CAQAwBQYDK2VwBCIEICrQEW5FiLa7+WrmA4TDfNKKEURWRxmBWxIR2OHIgexo"
        private const val ED25519_CERT =
            "MIIBUDCCAQKgAwIBAgIBATAFBgMrZXAwJjEkMCIGA1UEAwwbbnV0dXMgZGV2aWNlIHNwaWtlIHRlc3Qga2V5MCAXDTI2" +
                "MTIxMzE5NTk1MloYDzIxMjYxMTE5MTk1OTUyWjAmMSQwIgYDVQQDDBtudXR1cyBkZXZpY2Ugc3Bpa2UgdGVzdCBr" +
                "ZXkwKjAFBgMrZXADIQCkeh2KIca1CgctX7/bJ/rouGdjTeTg65SmKnG/G8D/7KNTMFEwHQYDVR0OBBYEFI4cHLs5" +
                "NPNwDjOvTZVrVov8umEIMB8GA1UdIwQYMBaAFI4cHLs5NPNwDjOvTZVrVov8umEIMA8GA1UdEwEB/wQFMAMBAf8w" +
                "BQYDK2VwA0EAUdXdHMgfBjclSJzbWNvo3UVWZH8x0iffvCBlbGq4JAmtCEDzGC8pp0nunWXP3FkzbYCwOrNi0VFH" +
                "gMkmYGXqCQ=="
    }
}
