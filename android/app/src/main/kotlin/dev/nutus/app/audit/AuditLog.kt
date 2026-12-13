// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.audit

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import dev.nutus.app.R
import dev.nutus.core.totp.TotpEvent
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
        if (file.length() > MAX_BYTES) {
            // Keep the newer half.
            val lines = file.readLines()
            file.writeText(lines.drop(lines.size / 2).joinToString("\n", postfix = "\n"))
        }
        file.appendText(line.toString() + "\n")
        if (e.outcome == "automatic" || e.outcome == "approved") {
            nm.notify(
                NOTIFICATION_ID,
                Notification.Builder(context, CHANNEL)
                    .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
                    .setContentTitle(context.getString(R.string.totp_given_title, e.account))
                    .setContentText(context.getString(R.string.totp_given_text, e.laptop, e.origin))
                    .setAutoCancel(true)
                    .build(),
            )
        }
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
        private const val MAX_BYTES = 1_000_000L
    }
}
