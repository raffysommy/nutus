// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.keys

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Files sealed with a non-exportable AES-256-GCM Keystore key. Holds the
 * phone's secrets that are not Keystore keys themselves: the ML-KEM seed,
 * the advertising key and each pairing's key. File layout: IV (12) ‖ ciphertext.
 */
class Vault(context: Context) {
    private val dir = File(context.noBackupFilesDir, "vault").apply { mkdirs() }

    private fun key(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        gen.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .build(),
        )
        return gen.generateKey()
    }

    fun read(name: String): ByteArray? {
        val f = File(dir, name)
        if (!f.exists()) return null
        val raw = f.readBytes()
        require(raw.size > IV_LEN) { "vault file $name is truncated" }
        val c = Cipher.getInstance(TRANSFORMATION)
        c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, raw, 0, IV_LEN))
        c.updateAAD(name.toByteArray())
        return c.doFinal(raw, IV_LEN, raw.size - IV_LEN)
    }

    fun write(name: String, data: ByteArray) {
        val c = Cipher.getInstance(TRANSFORMATION)
        c.init(Cipher.ENCRYPT_MODE, key())
        c.updateAAD(name.toByteArray())
        val sealed = c.iv + c.doFinal(data)
        val tmp = File(dir, "$name.tmp")
        tmp.writeBytes(sealed)
        check(tmp.renameTo(File(dir, name))) { "cannot replace vault file $name" }
    }

    companion object {
        private const val KEYSTORE = "AndroidKeyStore"
        private const val ALIAS = "nutus-vault"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val IV_LEN = 12
    }
}
