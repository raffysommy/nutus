// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.approve

import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import dev.nutus.app.R
import dev.nutus.core.link.PairedLaptop
import dev.nutus.core.totp.Approver
import dev.nutus.core.totp.TotpAccount
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/** One request waiting for the user. */
class PendingApproval(
    val id: String,
    val laptop: String,
    val account: String,
    /** As reported by the laptop (the browser's origin, relayed). */
    val origin: String,
    val why: String,
    private val done: (Boolean?) -> Unit,
) {
    private val answered = AtomicBoolean(false)

    /** Answers once; later answers are ignored. */
    fun answer(ok: Boolean?): Boolean {
        if (!answered.compareAndSet(false, true)) return false
        done(ok)
        return true
    }
}

/**
 * Asks the user through a high-priority notification whose full-screen
 * intent opens [ApprovalActivity]; unanswered requests time out.
 */
class Approvals(private val context: Context) : Approver {
    private val nm = context.getSystemService(NotificationManager::class.java)
    private val main = Handler(Looper.getMainLooper())

    init {
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, context.getString(R.string.channel_approvals), NotificationManager.IMPORTANCE_HIGH),
        )
    }

    override fun ask(laptop: PairedLaptop, account: TotpAccount, origin: String, why: String, done: (Boolean?) -> Unit) {
        val id = ByteArray(8).also { SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it) }
        val notificationId = id.hashCode()
        val p = PendingApproval(id, laptop.name, account.label, origin, why) { ok ->
            pending.remove(id)
            nm.cancel(notificationId)
            done(ok)
        }
        pending[id] = p
        val open = PendingIntent.getActivity(
            context, notificationId,
            Intent(context, ApprovalActivity::class.java)
                .putExtra(ApprovalActivity.EXTRA_ID, id)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val n = Notification.Builder(context, CHANNEL)
            .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
            .setContentTitle(context.getString(R.string.approve_totp_title, account.label))
            .setContentText(context.getString(R.string.approve_totp_text, laptop.name, origin))
            .setCategory(Notification.CATEGORY_CALL)
            .setContentIntent(open)
            .setFullScreenIntent(open, true)
            .setAutoCancel(true)
            .setTimeoutAfter(TIMEOUT_MS)
            .build()
        nm.notify(notificationId, n)
        main.postDelayed({ p.answer(null) }, TIMEOUT_MS)
    }

    companion object {
        private const val CHANNEL = "approvals"
        /** The laptop waits 60 s; answer before it gives up. */
        const val TIMEOUT_MS = 55_000L

        val pending = ConcurrentHashMap<String, PendingApproval>()
    }
}

/**
 * "Unlocked in the last hour" (DESIGN.md, "Approval policy"): the last
 * screen unlock (`ACTION_USER_PRESENT`) or biometric in this app.
 */
object UnlockTracker {
    @Volatile
    private var last: Long? = null

    fun mark() {
        last = SystemClock.elapsedRealtime()
    }

    /** Seconds since the last unlock; 0 while the phone is unlocked now. */
    fun sinceUnlock(context: Context): Long? {
        val km = context.getSystemService(KeyguardManager::class.java)
        if (!km.isDeviceLocked) return 0
        return last?.let { (SystemClock.elapsedRealtime() - it) / 1000 }
    }

    /** Registers for unlocks; the receiver lives as long as `context`. */
    fun register(context: Context): BroadcastReceiver {
        val r = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) {
                if (i.action == Intent.ACTION_USER_PRESENT) mark()
            }
        }
        val filter = IntentFilter(Intent.ACTION_USER_PRESENT)
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            context.registerReceiver(r, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            // A protected system broadcast: only the system can send it.
            context.registerReceiver(r, filter)
        }
        if (!context.getSystemService(KeyguardManager::class.java).isDeviceLocked) mark()
        return r
    }
}
