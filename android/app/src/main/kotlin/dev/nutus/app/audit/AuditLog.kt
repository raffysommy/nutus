// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.audit

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import dev.nutus.app.R
import dev.nutus.core.ssh.SshEvent
import dev.nutus.core.totp.TotpEvent
import org.json.JSONArray
import java.io.File
import org.json.JSONObject

/**
 * Every answered request, as JSON lines in app-private storage (export comes
 * with Phase 8), and a silent notification for each code given.
 */
class AuditLog(private val context: Context) {
    private val file = File(context.noBackupFilesDir, "audit.jsonl")
    private val nm = context.getSystemService(NotificationManager::class.java)

    init {
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, context.getString(R.string.channel_activity), NotificationManager.IMPORTANCE_LOW),
        )
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_PAIRING, context.getString(R.string.channel_pairing), NotificationManager.IMPORTANCE_DEFAULT),
        )
    }

    /** A new laptop: logged, and a notification that stays until dismissed. */
    @Synchronized
    fun paired(laptop: String, fingerprint: String) {
        append(
            JSONObject()
                .put("time", System.currentTimeMillis() / 1000)
                .put("op", "pair")
                .put("laptop", laptop)
                .put("fingerprint", fingerprint)
                .put("outcome", "approved"),
        )
        nm.notify(
            "pair:$fingerprint",
            NOTIFICATION_ID_PAIRING,
            Notification.Builder(context, CHANNEL_PAIRING)
                .setSmallIcon(dev.nutus.app.R.drawable.ic_notification)
                .setContentTitle(context.getString(R.string.paired_title, laptop))
                .setStyle(Notification.BigTextStyle().bigText(context.getString(R.string.paired_text, fingerprint)))
                .setContentText(context.getString(R.string.paired_text, fingerprint))
                .build(),
        )
    }

    @Synchronized
    fun totp(e: TotpEvent) {
        val line = JSONObject()
            .put("time", e.time)
            .put("op", "totp")
            .put("laptop", e.laptop)
            .put("account", e.account)
            .put("origin", e.origin)
            .put("outcome", e.outcome)
            .apply { e.reason?.let { put("reason", it) } }
        append(line)
        if (e.outcome == "automatic" || e.outcome == "approved") {
            nm.notify(
                NOTIFICATION_ID,
                Notification.Builder(context, CHANNEL)
                    .setSmallIcon(dev.nutus.app.R.drawable.ic_notification)
                    .setContentTitle(context.getString(R.string.totp_given_title, e.account))
                    .setContentText(context.getString(R.string.totp_given_text, e.laptop, e.origin))
                    .setAutoCancel(true)
                    .build(),
            )
        }
    }

    @Synchronized
    fun ssh(e: SshEvent) {
        append(
            JSONObject()
                .put("time", e.time)
                .put("op", if (e.namespace != null) "git" else "ssh")
                .put("laptop", e.laptop)
                .put("key", e.key)
                .put("outcome", e.outcome)
                .apply {
                    e.host?.let { put("host", it) }
                    if (e.hops.isNotEmpty()) put("hops", JSONArray(e.hops))
                    e.reason?.let { put("reason", it) }
                    e.namespace?.let { put("namespace", it) }
                },
        )
        if (e.outcome == "automatic" || e.outcome == "approved") {
            nm.notify(
                NOTIFICATION_ID,
                Notification.Builder(context, CHANNEL)
                    .setSmallIcon(dev.nutus.app.R.drawable.ic_notification)
                    .apply {
                        if (e.namespace != null) {
                            val title = when (e.namespace) {
                                "openpgp" -> R.string.pgp_signed_title
                                "pkcs11" -> R.string.pkcs11_signed_title
                                else -> R.string.git_signed_title
                            }
                            setContentTitle(context.getString(title, e.key))
                            setContentText(context.getString(R.string.git_signed_text, e.laptop))
                        } else {
                            setContentTitle(context.getString(R.string.ssh_signed_title, e.key))
                            setContentText(context.getString(R.string.ssh_signed_text, e.laptop, e.host ?: context.getString(R.string.unknown_host_short)))
                        }
                    }
                    .setAutoCancel(true)
                    .build(),
            )
        }
    }

    /** Passkey registrations, sign-ins and refusals; silent probes are not logged. */
    @Synchronized
    fun fido(e: dev.nutus.core.fido.FidoEvent) {
        if (e.kind == "probe") return
        append(
            JSONObject()
                .put("time", e.time)
                .put("op", "fido")
                .put("kind", e.kind)
                .put("laptop", e.laptop)
                .put("site", e.rpId)
                .put("outcome", e.outcome)
                .apply { e.reason?.let { put("reason", it) } },
        )
    }

    /** Key import and rotation (`op`: import, rotate). */
    @Synchronized
    fun key(op: String, laptop: String, key: String, outcome: String, reason: String?) {
        append(
            JSONObject()
                .put("time", System.currentTimeMillis() / 1000)
                .put("op", op)
                .put("laptop", laptop)
                .put("key", key)
                .put("outcome", outcome)
                .apply { reason?.let { put("reason", it) } },
        )
    }

    private fun append(line: JSONObject) {
        if (file.length() > MAX_BYTES) {
            // Keep the newer half.
            val lines = file.readLines()
            file.writeText(lines.drop(lines.size / 2).joinToString("\n", postfix = "\n"))
        }
        file.appendText(line.toString() + "\n")
    }

    /** Every entry, oldest first, as one JSON array. */
    @Synchronized
    fun export(out: java.io.OutputStream) {
        val all = JSONArray()
        if (file.exists()) {
            file.forEachLine { line -> runCatching { JSONObject(line) }.getOrNull()?.let { all.put(it) } }
        }
        out.write(all.toString(2).toByteArray())
    }

    /** The newest entries, newest first. */
    @Synchronized
    fun recent(n: Int): List<JSONObject> =
        if (!file.exists()) emptyList() else file.readLines().takeLast(n).reversed().mapNotNull {
            runCatching { JSONObject(it) }.getOrNull()
        }

    companion object {
        private const val CHANNEL = "activity"
        private const val NOTIFICATION_ID = 2
        private const val NOTIFICATION_ID_PAIRING = 3
        private const val CHANNEL_PAIRING = "pairing"
        private const val MAX_BYTES = 1_000_000L
    }
}
