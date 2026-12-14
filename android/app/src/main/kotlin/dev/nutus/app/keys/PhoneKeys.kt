// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.keys

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import dev.nutus.core.Identity
import dev.nutus.core.KeystoreDh
import dev.nutus.core.KeystoreException
import dev.nutus.core.Peer
import dev.nutus.core.generateKemSeed
import dev.nutus.core.link.DEFAULT_NTFY
import dev.nutus.core.link.PairedLaptop
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.KeyAgreement

/**
 * The phone's identity and pairings.
 *
 * The X25519 static key is a Keystore key (API 33+, TEE) used through
 * [KeystoreDh]; it never leaves the Keystore. On API 31–32, which have no
 * Keystore X25519, it is a software key sealed in the [Vault] and briefly
 * in app memory during handshakes. The ML-KEM seed, the advertising key and
 * the laptops' pairing keys are sealed in the vault.
 */
class PhoneKeys(private val vault: Vault) {
    private val random = SecureRandom()

    /** Secrets and pairings, sealed together. */
    private class State(
        val kemSeed: ByteArray,
        val advKey: ByteArray,
        /** API 31–32 only. */
        val x25519: ByteArray?,
        val laptops: List<PairedLaptop>,
    )

    private var state: State = load()

    val identity: Identity = when {
        Build.VERSION.SDK_INT >= 33 -> Identity.withKeystore(KeystoreX25519.loadOrCreate(), state.kemSeed)
        else -> Identity.fromSecrets(state.x25519 ?: error("no software X25519 key"), state.kemSeed)
    }

    /** Whether the identity key is held by the Keystore (always, from API 33). */
    val keystoreBacked: Boolean get() = Build.VERSION.SDK_INT >= 33

    val advKey: ByteArray get() = state.advKey.copyOf()

    @get:Synchronized
    val laptops: List<PairedLaptop> get() = state.laptops

    @Synchronized
    fun addLaptop(l: PairedLaptop) {
        // Pairing the same laptop again replaces it.
        val rest = state.laptops.filterNot { it.peer.x25519.contentEquals(l.peer.x25519) }
        state = State(state.kemSeed, state.advKey, state.x25519, rest + l)
        save()
    }

    @Synchronized
    fun removeLaptop(idHex: String) {
        state = State(state.kemSeed, state.advKey, state.x25519, state.laptops.filterNot { it.idHex == idHex })
        save()
    }

    private fun load(): State {
        val raw = vault.read(FILE) ?: return create()
        val o = JSONObject(String(raw))
        val laptops = o.getJSONArray("laptops").let { a ->
            (0 until a.length()).map { i ->
                val l = a.getJSONObject(i)
                PairedLaptop(
                    id = l.getString("id").unhex(),
                    name = l.getString("name"),
                    peer = Peer(l.getString("x25519").unhex(), l.getString("kem_public").unhex()),
                    pairingKey = l.getString("pairing_key").unhex(),
                    created = l.getLong("created"),
                    ntfy = l.optString("ntfy", DEFAULT_NTFY),
                )
            }
        }
        return State(
            kemSeed = o.getString("kem_seed").unhex(),
            advKey = o.getString("adv_key").unhex(),
            x25519 = o.optString("x25519", "").takeIf { it.isNotEmpty() }?.unhex(),
            laptops = laptops,
        )
    }

    private fun create(): State {
        val sw = if (Build.VERSION.SDK_INT >= 33) null else Identity.generate().x25519Private()
        return State(generateKemSeed(), ByteArray(32).also { random.nextBytes(it) }, sw, emptyList())
            .also { state = it; save() }
    }

    private fun save() {
        val s = state
        val o = JSONObject()
            .put("format", 1)
            .put("kem_seed", s.kemSeed.hex())
            .put("adv_key", s.advKey.hex())
            .put(
                "laptops",
                JSONArray(
                    s.laptops.map { l ->
                        JSONObject()
                            .put("id", l.id.hex())
                            .put("name", l.name)
                            .put("x25519", l.peer.x25519.hex())
                            .put("kem_public", l.peer.kemPublic.hex())
                            .put("pairing_key", l.pairingKey.hex())
                            .put("created", l.created)
                            .put("ntfy", l.ntfy)
                    },
                ),
            )
        s.x25519?.let { o.put("x25519", it.hex()) }
        vault.write(FILE, o.toString().toByteArray())
    }

    private companion object {
        const val FILE = "phone-state"
    }
}

/** A Keystore X25519 key used for Noise's static DH. */
class KeystoreX25519 private constructor(private val private: PrivateKey, private val public: ByteArray) :
    KeystoreDh {
    override fun publicKey(): ByteArray = public.copyOf()

    override fun dh(peer: ByteArray): ByteArray = try {
        val pub = KeyFactory.getInstance("XDH").generatePublic(X509EncodedKeySpec(SPKI_PREFIX + peer))
        KeyAgreement.getInstance("XDH", KEYSTORE).run {
            init(private)
            doPhase(pub, true)
            generateSecret()
        }
    } catch (e: Exception) {
        throw KeystoreException.Failed(e.toString())
    }

    companion object {
        private const val KEYSTORE = "AndroidKeyStore"
        private const val ALIAS = "nutus-x25519"
        /** X.509 SubjectPublicKeyInfo header of an X25519 key (RFC 8410). */
        private val SPKI_PREFIX = "302a300506032b656e032100".unhex()

        fun loadOrCreate(): KeystoreX25519 {
            val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
            val entry = ks.getEntry(ALIAS, null) as? KeyStore.PrivateKeyEntry
            val (priv, pubEncoded) = if (entry != null) {
                entry.privateKey to entry.certificate.publicKey.encoded
            } else {
                // Keystore generates X25519 under "EC" with the x25519 curve
                // name (see docs/device-notes.md).
                val g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE)
                g.initialize(
                    KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_AGREE_KEY)
                        .setAlgorithmParameterSpec(ECGenParameterSpec("x25519"))
                        .build(),
                )
                val kp = g.generateKeyPair()
                kp.private to kp.public.encoded
            }
            check(pubEncoded.size == 44 && pubEncoded.copyOf(12).contentEquals(SPKI_PREFIX)) {
                "unexpected X25519 public key encoding"
            }
            return KeystoreX25519(priv, pubEncoded.copyOfRange(12, 44))
        }
    }
}

internal fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }
internal fun String.unhex(): ByteArray = chunked(2).map { it.toInt(16).toByte() }.toByteArray()
