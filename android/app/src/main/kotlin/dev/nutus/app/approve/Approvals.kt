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
import android.os.PowerManager
import android.os.SystemClock
import dev.nutus.app.R
import dev.nutus.core.fido.FidoApprover
import dev.nutus.core.fido.FidoView
import dev.nutus.core.link.PairedLaptop
import dev.nutus.core.proto.Purpose
import dev.nutus.core.totp.Approver
import dev.nutus.core.ssh.SshApproval
import dev.nutus.core.ssh.GitView
import dev.nutus.core.ssh.Prompt
import dev.nutus.core.ssh.SshApprover
import dev.nutus.core.ssh.SshView
import dev.nutus.core.totp.TotpAccount
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/** One request waiting for the user. */
class PendingApproval(
    val id: String,
    val title: String,
    /** Verified by the Noise session's pinned key. */
    val laptop: String,
    /** Checked by the phone (label, value). */
    val verified: List<Pair<String, String>>,
    /** As reported by the laptop, not checked (label, value). */
    val reported: List<Pair<String, String>>,
    val why: String,
    /** Shown prominently, e.g. a host never seen with this key. */
    val warning: String?,
    /** Offer "trust this host always". */
    val canTrust: Boolean,
    /** For keys that need authentication on every use: the operation to authenticate (`Signature` or `Cipher`). */
    val crypto: Any?,
    /** A statement the user must tick before approving (fingerprint over ntfy). */
    val confirm: String? = null,
    /** The question is over, answered or not: takes the notification away. */
    private val over: () -> Unit,
    private val done: (ok: Boolean?, trust: Boolean, authenticated: Any?) -> Unit,
) : Prompt {
    private val answered = AtomicBoolean(false)

    /** Closes the screen that shows this question (any thread). */
    @Volatile
    var close: (() -> Unit)? = null

    val isOver: Boolean get() = answered.get()

    /** Answers once; later answers are ignored. */
    fun answer(ok: Boolean?, trust: Boolean = false, authenticated: Any? = null): Boolean {
        if (!withdraw()) return false
        done(ok, trust, authenticated)
        return true
    }

    override fun withdraw(): Boolean {
        if (!answered.compareAndSet(false, true)) return false
        over()
        close?.invoke()
        return true
    }
}

/**
 * Asks the user through a high-priority notification whose full-screen
 * intent opens [ApprovalActivity]; unanswered requests time out.
 */
class Approvals(private val context: Context) : Approver, SshApprover, FidoApprover {
    private val nm = context.getSystemService(NotificationManager::class.java)
    private val main = Handler(Looper.getMainLooper())

    init {
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, context.getString(R.string.channel_approvals), NotificationManager.IMPORTANCE_HIGH),
        )
    }

    override fun ask(laptop: PairedLaptop, account: TotpAccount, origin: String, why: String, done: (Boolean?) -> Unit) {
        val c = context
        post(
            title = c.getString(R.string.approve_totp_title, account.label),
            text = c.getString(R.string.approve_totp_text, laptop.name, origin),
            laptop = laptop.name,
            verified = emptyList(),
            reported = listOf(c.getString(R.string.field_site) to origin),
            why = why,
            warning = null,
            canTrust = false,
            crypto = null,
        ) { ok, _, _ -> done(ok) }
    }

    override fun ask(view: SshView, crypto: Any?, done: (Boolean?, SshApproval?) -> Unit): Prompt {
        val c = context
        val dest = view.destination
        val verified = buildList {
            add(c.getString(R.string.field_host_key) to (dest?.fingerprint ?: c.getString(R.string.host_unknown)))
            view.hops.forEachIndexed { i, h -> add(c.getString(R.string.field_hop, i + 1) to h.fingerprint) }
            add(c.getString(R.string.field_user) to view.user)
        }
        val reported = view.reported.map { it.name to it.value }
        val warning = when {
            dest == null -> c.getString(R.string.warn_unbound)
            view.hops.isNotEmpty() -> c.resources.getQuantityString(R.plurals.warn_forwarded, view.hops.size, view.hops.size)
            view.newHost -> c.getString(R.string.warn_new_host)
            else -> null
        }
        return post(
            title = c.getString(R.string.approve_ssh_title, view.key.label),
            text = c.getString(R.string.approve_ssh_text, view.laptop, view.user, dest?.fingerprint ?: c.getString(R.string.host_unknown)),
            laptop = view.laptop,
            verified = verified,
            reported = reported,
            why = view.why,
            warning = warning,
            canTrust = view.canTrust,
            crypto = crypto,
            // Away from Bluetooth, anything but a known host is confirmed explicitly.
            confirm = if (view.away && (dest == null || view.newHost || view.hops.isNotEmpty())) {
                c.getString(R.string.confirm_fingerprint, dest?.fingerprint ?: c.getString(R.string.host_unknown))
            } else {
                null
            },
        ) { ok, trust, authenticated -> done(ok, if (ok == true) SshApproval(trust, authenticated) else null) }
    }

    override fun askGit(view: GitView, crypto: Any?, done: (Boolean?, SshApproval?) -> Unit): Prompt {
        val c = context
        val namespace = view.namespace
        val pkcs11 = view.key.purpose == Purpose.Pkcs11
        return post(
            title = when {
                pkcs11 -> c.getString(R.string.approve_pkcs11_title, view.key.label)
                namespace == null -> c.getString(R.string.approve_pgp_title, view.key.label)
                else -> c.getString(R.string.approve_git_title, view.key.label)
            },
            text = when {
                pkcs11 -> c.getString(R.string.approve_pkcs11_text, view.laptop)
                namespace == null -> c.getString(R.string.approve_pgp_text, view.laptop)
                else -> c.getString(R.string.approve_git_text, view.laptop, namespace)
            },
            laptop = view.laptop,
            // PKCS#11: the phone gets a bare digest, so its hash is a claim.
            verified = listOfNotNull(
                namespace?.let { c.getString(R.string.field_namespace) to it },
                view.signatureType?.let { c.getString(R.string.field_signature_type) to it },
                if (pkcs11) null else c.getString(R.string.field_hash) to view.hashAlg,
            ),
            reported = (if (pkcs11) listOf(c.getString(R.string.field_hash) to view.hashAlg) else emptyList()) +
                view.reported.map { it.name to it.value },
            why = view.why,
            warning = if (view.keyChange) c.getString(R.string.warn_pgp_key_change, view.signatureType) else null,
            canTrust = false,
            crypto = crypto,
        ) { ok, _, authenticated -> done(ok, if (ok == true) SshApproval(false, authenticated) else null) }
    }

    override fun ask(laptop: PairedLaptop, view: FidoView, done: (Boolean?) -> Unit) {
        val c = context
        val site = view.rpId.removePrefix("ssh:").ifEmpty { view.rpId }
        val (title, text) = when (view.kind) {
            FidoView.Kind.REGISTER ->
                c.getString(R.string.approve_fido_register_title, site) to c.getString(R.string.approve_fido_register_text, laptop.name, view.rpId)
            FidoView.Kind.SIGN_IN ->
                c.getString(R.string.approve_fido_sign_in_title, site) to c.getString(R.string.approve_fido_sign_in_text, laptop.name, view.rpId)
            FidoView.Kind.SELECT ->
                c.getString(R.string.approve_fido_select_title) to c.getString(R.string.approve_fido_select_text, laptop.name)
        }
        post(
            title = title,
            text = text,
            laptop = laptop.name,
            verified = emptyList(),
            reported = buildList {
                if (view.rpId.isNotEmpty()) add(c.getString(R.string.field_site) to view.rpId)
                view.rpName?.takeIf { it != view.rpId }?.let { add(c.getString(R.string.field_site_name) to it) }
                view.accounts.forEach { add(c.getString(R.string.field_accounts) to it) }
            },
            why = c.getString(R.string.why_fido),
            warning = null,
            canTrust = false,
            crypto = null,
        ) { ok, _, _ -> done(ok) }
    }

    /**
     * An existing key arriving from the laptop (BLE only). Always a
     * biometric: [ApprovalActivity] authenticates every approval.
     */
    fun askImport(
        laptop: String,
        label: String,
        alg: String,
        fingerprint: String,
        purpose: String,
        protection: String,
        storage: String,
        crypto: Any?,
        done: (Boolean?, Any?) -> Unit,
    ) {
        val c = context
        post(
            title = c.getString(R.string.approve_import_title, label),
            text = c.getString(R.string.approve_import_text, laptop, fingerprint),
            laptop = laptop,
            verified = listOf(
                c.getString(R.string.field_key) to fingerprint,
                c.getString(R.string.field_alg) to alg,
                c.getString(R.string.field_purpose) to purpose,
                c.getString(R.string.field_protection) to protection,
                c.getString(R.string.field_storage) to storage,
            ),
            reported = listOf(c.getString(R.string.field_label) to label),
            why = c.getString(R.string.why_import),
            warning = if (storage == "software") c.getString(R.string.warn_wrapped) else null,
            canTrust = false,
            crypto = crypto,
        ) { ok, _, authenticated -> done(ok, authenticated) }
    }

    /** A new hardware key to replace `old` (BLE only). */
    fun askRotate(laptop: String, old: String, alg: String, hosts: Int, done: (Boolean?) -> Unit) {
        val c = context
        post(
            title = c.getString(R.string.approve_rotate_title, old),
            text = c.getString(R.string.approve_rotate_text, laptop),
            laptop = laptop,
            verified = listOf(
                c.getString(R.string.field_key) to old,
                c.getString(R.string.field_alg) to alg,
                c.getString(R.string.field_hosts) to hosts.toString(),
            ),
            reported = emptyList(),
            why = c.getString(R.string.why_rotate),
            warning = null,
            canTrust = false,
            crypto = null,
        ) { ok, _, _ -> done(ok) }
    }

    private fun post(
        title: String,
        text: String,
        laptop: String,
        verified: List<Pair<String, String>>,
        reported: List<Pair<String, String>>,
        why: String,
        warning: String?,
        canTrust: Boolean,
        crypto: Any?,
        confirm: String? = null,
        done: (Boolean?, Boolean, Any?) -> Unit,
    ): PendingApproval {
        val id = ByteArray(8).also { SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it) }
        val notificationId = id.hashCode()
        val p = PendingApproval(id, title, laptop, verified, reported, why, warning, canTrust, crypto, confirm, over = {
            pending.remove(id)
            nm.cancel(notificationId)
        }, done)
        pending[id] = p
        val open = PendingIntent.getActivity(
            context, notificationId,
            Intent(context, ApprovalActivity::class.java)
                .putExtra(ApprovalActivity.EXTRA_ID, id)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val n = Notification.Builder(context, CHANNEL)
            .setSmallIcon(dev.nutus.app.R.drawable.ic_notification)
            .setContentTitle(title)
            .setContentText(text)
            .setCategory(Notification.CATEGORY_CALL)
            .setContentIntent(open)
            .setFullScreenIntent(open, true)
            .setAutoCancel(true)
            .setTimeoutAfter(TIMEOUT_MS)
            .build()
        nm.notify(notificationId, n)
        main.postDelayed({ p.answer(null) }, TIMEOUT_MS)
        return p
    }

    companion object {
        private const val CHANNEL = "approvals"
        /** The laptop waits 60 s; answer before it gives up. */
        const val TIMEOUT_MS = 55_000L

        val pending = ConcurrentHashMap<String, PendingApproval>()
    }
}

/**
 * "Unlocked in the last hour" (docs/design/keys-and-approvals.md, "The approval policy"): the last
 * screen unlock (`ACTION_USER_PRESENT`) or biometric in this app.
 *
 * Only a real unlock counts. A phone with no secure lock screen has none, so it never approves
 * automatically. A phone that Smart Lock (a trust agent) or the "lock after timeout" grace period
 * keeps unlocked behind a showing keyguard, or with the screen off, is not "unlocked now": it
 * counts from the last unlock.
 */
object UnlockTracker {
    @Volatile
    private var last: Long? = null

    /** Called after each unlock: waiting requests may now pass. */
    @Volatile
    var onUnlock: (() -> Unit)? = null

    fun mark() {
        last = SystemClock.elapsedRealtime()
        onUnlock?.invoke()
    }

    /**
     * Seconds since the last unlock; 0 while the phone is in use unlocked; null with no secure lock
     * screen or no unlock seen.
     */
    fun sinceUnlock(context: Context): Long? {
        val km = context.getSystemService(KeyguardManager::class.java)
        if (!km.isDeviceSecure) return null
        if (inUse(context)) return 0
        return last?.let { (SystemClock.elapsedRealtime() - it) / 1000 }
    }

    /** Screen on, no keyguard showing and the device unlocked. */
    private fun inUse(context: Context): Boolean {
        val km = context.getSystemService(KeyguardManager::class.java)
        val pm = context.getSystemService(PowerManager::class.java)
        return pm.isInteractive && !km.isKeyguardLocked && !km.isDeviceLocked
    }

    /** Registers for unlocks; the receiver lives as long as `context`. */
    fun register(context: Context): BroadcastReceiver {
        val r = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) {
                if (i.action == Intent.ACTION_USER_PRESENT) mark()
            }
        }
        val filter = IntentFilter(Intent.ACTION_USER_PRESENT)
        // Exported: SystemUI sends USER_PRESENT from its own uid, which a
        // RECEIVER_NOT_EXPORTED receiver never hears (seen on a Pixel 9,
        // Android 16). It is a protected broadcast: only system components
        // can send it, so exporting the receiver lets no app fake an unlock.
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            context.registerReceiver(r, filter, Context.RECEIVER_EXPORTED)
        } else {
            context.registerReceiver(r, filter)
        }
        val km = context.getSystemService(KeyguardManager::class.java)
        if (km.isDeviceSecure && inUse(context)) mark()
        return r
    }
}
