// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.keys

import android.util.Log
import dev.nutus.app.approve.Approvals
import dev.nutus.core.link.PairedLaptop
import dev.nutus.core.proto.Alg
import dev.nutus.core.proto.Failure
import dev.nutus.core.proto.FailureStatus
import dev.nutus.core.proto.ImportKey
import dev.nutus.core.proto.ImportResult
import dev.nutus.core.proto.Purpose
import dev.nutus.core.proto.RotateKey
import dev.nutus.core.proto.RotateResult
import dev.nutus.core.sshFingerprintSpki
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executor

/**
 * `ImportKey` and `RotateKey` from a laptop (docs/design/features.md,
 * "Importing and rotating keys"): over BLE only (the link layers refuse them over ntfy), each
 * after a biometric approval.
 */
class KeyRequests(
    private val keys: SshKeys,
    private val approvals: Approvals,
    private val worker: Executor,
    private val record: (op: String, laptop: String, key: String, outcome: String, reason: String?) -> Unit,
    private val changed: () -> Unit,
) {
    fun import(laptop: PairedLaptop, req: ImportKey, reply: (ImportResult) -> Unit) {
        val pkcs8 = req.pkcs8
        fun fail(why: String) {
            pkcs8.fill(0)
            record("import", laptop.name, req.label, "error", why)
            reply(ImportResult.Failure(Failure(FailureStatus.Error, why)))
        }
        if (req.purpose != Purpose.SshAuth && req.purpose != Purpose.GitSsh && req.purpose != Purpose.OpenPgp &&
            req.purpose != Purpose.Pkcs11
        ) {
            return fail("only ssh-auth, git-ssh, openpgp and pkcs11 keys can be imported")
        }
        val plan = try {
            keys.planImport(pkcs8, req.protection)
        } catch (e: Exception) {
            return fail(e.message ?: "unsupported key")
        }
        if (req.purpose == Purpose.Pkcs11 && plan.alg != Alg.EcdsaP256 && plan.alg != Alg.Rsa) {
            return fail("pkcs11 keys are ECDSA P-256 or RSA")
        }
        val fingerprint = runCatching { sshFingerprintSpki(plan.spki) }.getOrDefault("?")
        approvals.askImport(
            laptop = laptop.name,
            label = req.label,
            alg = SshKeys.algText(plan.alg),
            fingerprint = fingerprint,
            purpose = SshKeys.purposeText(req.purpose),
            protection = SshKeys.protectionText(req.protection),
            storage = if (plan.wrap) "software" else "Keystore",
            crypto = plan.cipher,
        ) { ok, authenticated ->
            worker.execute {
                if (ok != true) {
                    keys.abandon(plan)
                    pkcs8.fill(0)
                    record("import", laptop.name, req.label, if (ok == null) "timeout" else "declined", null)
                    reply(ImportResult.Failure(Failure(FailureStatus.Denied, if (ok == null) "not approved in time" else "declined on the phone")))
                    return@execute
                }
                try {
                    val key = keys.completeImport(plan, req.label, req.purpose, req.protection, pkcs8, req.created?.toLong(), authenticated)
                    record("import", laptop.name, req.label, "approved", null)
                    changed()
                    reply(ImportResult.Imported(key.id, key.storage, key.protection))
                } catch (e: Exception) {
                    Log.w(TAG, "import failed", e)
                    keys.abandon(plan)
                    record("import", laptop.name, req.label, "error", e.message)
                    reply(ImportResult.Failure(Failure(FailureStatus.Error, "keystore: ${e.message ?: e.javaClass.simpleName}")))
                } finally {
                    pkcs8.fill(0)
                }
            }
        }
    }

    fun rotate(laptop: PairedLaptop, req: RotateKey, reply: (RotateResult) -> Unit) {
        val old = keys.all.firstOrNull { it.id.contentEquals(req.keyId) }
            ?: return reply(RotateResult.Failure(Failure(FailureStatus.Error, "no such key on the phone")))
        // A new hardware key: P-256 (StrongBox when available) unless Ed25519 is asked for and possible.
        val alg = when (req.alg) {
            Alg.Ed25519 -> if (SshKeys.ed25519Available) Alg.Ed25519 else
                return reply(RotateResult.Failure(Failure(FailureStatus.Error, "this phone cannot generate Ed25519 keys")))
            null, Alg.EcdsaP256 -> Alg.EcdsaP256
            else -> return reply(RotateResult.Failure(Failure(FailureStatus.Error, "new keys are ecdsa-p256 or ed25519")))
        }
        val label = req.label ?: "${old.label} ${SimpleDateFormat("yyyy-MM-dd", Locale.ROOT).format(Date())}"
        approvals.askRotate(laptop.name, old.label, SshKeys.algText(alg), old.knownHosts.size) { ok ->
            worker.execute {
                if (ok != true) {
                    record("rotate", laptop.name, old.label, if (ok == null) "timeout" else "declined", null)
                    reply(RotateResult.Failure(Failure(FailureStatus.Denied, if (ok == null) "not approved in time" else "declined on the phone")))
                    return@execute
                }
                try {
                    val new = keys.generate(label, old.purpose, alg, old.protection)
                    keys.markRetiring(old.idHex)
                    record("rotate", laptop.name, old.label, "approved", "new key ${new.label}")
                    changed()
                    reply(RotateResult.Rotated(new.keyInfo(), old.knownHosts.map { it.fingerprint }.distinct()))
                } catch (e: Exception) {
                    Log.w(TAG, "rotation failed", e)
                    record("rotate", laptop.name, old.label, "error", e.message)
                    reply(RotateResult.Failure(Failure(FailureStatus.Error, "keystore: ${e.message ?: e.javaClass.simpleName}")))
                }
            }
        }
    }

    private companion object {
        const val TAG = "nutus.keys"
    }
}
