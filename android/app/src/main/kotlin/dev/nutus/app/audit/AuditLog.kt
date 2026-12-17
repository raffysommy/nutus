// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.audit

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import dev.nutus.app.R
import dev.nutus.core.audit.LogLimits
import dev.nutus.core.ssh.SshEvent
import dev.nutus.core.totp.TotpEvent
import android.text.format.DateFormat
import java.util.Date
import org.json.JSONArray
import java.io.File
import org.json.JSONObject

/**
 * Every answered request, as JSON lines in app-private storage, and one
 * silent notification that counts every code and signature given since it
 * was last dismissed, so a later one cannot hide an earlier one.
 *
 * Laptops choose some of what is logged (origins, sites, reasons): each
 * string is capped and stripped of control characters, and when the log is
 * full, refusals go before anything given, so a flood of refused requests
 * cannot push out the record of what was signed.
 */
class AuditLog(private val context: Context) {
    private val file = File(context.noBackupFilesDir, "audit.jsonl")
    private val nm = context.getSystemService(NotificationManager::class.java)

    /** What the activity notification shows: the newest lines and a count. */
    private val givenLines = ArrayDeque<String>()
    private var givenCount = 0
    private var givenSince = 0L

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
            given(
                context.getString(R.string.totp_given_title, clean(e.account)),
                context.getString(R.string.totp_given_text, clean(e.laptop), clean(e.origin)),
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
            if (e.namespace != null) {
                val title = when (e.namespace) {
                    "openpgp" -> R.string.pgp_signed_title
                    "pkcs11" -> R.string.pkcs11_signed_title
                    else -> R.string.git_signed_title
                }
                given(
                    context.getString(title, clean(e.key)),
                    context.getString(R.string.git_signed_text, clean(e.laptop)),
                )
            } else {
                given(
                    context.getString(R.string.ssh_signed_title, clean(e.key)),
                    context.getString(R.string.ssh_signed_text, clean(e.laptop), e.host ?: context.getString(R.string.unknown_host_short)),
                )
            }
        }
    }

    /**
     * Adds to the activity notification. While it is showing, it keeps
     * counting; once dismissed, it starts again.
     */
    private fun given(title: String, text: String) {
        val now = System.currentTimeMillis()
        if (nm.activeNotifications.none { it.id == NOTIFICATION_ID && it.tag == null }) {
            givenLines.clear()
            givenCount = 0
            givenSince = now
        }
        givenCount++
        givenLines.addFirst("$title · $text")
        while (givenLines.size > SHOWN_LINES) givenLines.removeLast()
        val since = DateFormat.getTimeFormat(context).format(Date(givenSince))
        val b = Notification.Builder(context, CHANNEL)
            .setSmallIcon(dev.nutus.app.R.drawable.ic_notification)
            .setOnlyAlertOnce(true)
            .setAutoCancel(true)
        if (givenCount == 1) {
            b.setContentTitle(title).setContentText(text)
        } else {
            val summary = context.resources.getQuantityString(R.plurals.given_count, givenCount, givenCount, since)
            b.setContentTitle(summary)
                .setContentText(givenLines.first())
                .setNumber(givenCount)
                .setStyle(
                    Notification.InboxStyle().also { s ->
                        givenLines.forEach { s.addLine(it) }
                        if (givenCount > givenLines.size) {
                            s.setSummaryText(context.resources.getQuantityString(R.plurals.given_more, givenCount - givenLines.size, givenCount - givenLines.size))
                        }
                    },
                )
        }
        nm.notify(NOTIFICATION_ID, b.build())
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
        file.appendText(sanitize(line).toString() + "\n")
        if (file.length() > MAX_BYTES) trim()
    }

    /** Brings the log down to half its limit, refusals first, and says so in the log. */
    private fun trim() {
        val (kept, dropped) = LogLimits.trim(file.readLines().filter { it.isNotBlank() }, MAX_BYTES / 2) { l ->
            runCatching { JSONObject(l).optString("outcome") == "refused" }.getOrDefault(true)
        }
        val marker = JSONObject()
            .put("time", System.currentTimeMillis() / 1000)
            .put("op", "trimmed")
            .put("dropped", dropped)
            .put("outcome", "trimmed")
        file.writeText((kept + marker.toString()).joinToString("\n", postfix = "\n"))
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
        private const val SHOWN_LINES = 5

        private fun clean(s: String) = LogLimits.clean(s)

        /** Caps every string, also inside arrays. */
        fun sanitize(o: JSONObject): JSONObject {
            for (k in o.keys().asSequence().toList()) {
                when (val v = o.get(k)) {
                    is String -> o.put(k, clean(v))
                    is JSONArray -> for (i in 0 until v.length()) (v.opt(i) as? String)?.let { v.put(i, clean(it)) }
                }
            }
            return o
        }
    }
}
