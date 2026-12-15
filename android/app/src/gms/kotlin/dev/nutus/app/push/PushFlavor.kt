// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.push

import android.content.Context
import android.util.Log
import com.google.firebase.messaging.FirebaseMessaging
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import dev.nutus.app.BuildConfig
import dev.nutus.app.service.Nutus
import dev.nutus.app.service.NutusService
import dev.nutus.core.proto.PushAddress

/**
 * The Google build: Firebase Cloud Messaging wakes the phone, through the
 * wake relay of this build (`protocol/ntfy.md`, kind "fcm"). One token for
 * the app, so a wake reads the `req` topic of every paired laptop. Firebase
 * only ever carries the content-free wake; requests stay on ntfy.
 */
object PushFlavor {
    private const val TAG = "nutus.fcm"
    private const val PREFS = "fcm"

    const val BUILT_IN = true

    /** Fetches the current token (Firebase also calls [FcmService.onNewToken]). */
    fun start(context: Context) {
        val app = context.applicationContext
        runCatching {
            FirebaseMessaging.getInstance().token
                .addOnSuccessListener { save(app, it) }
                .addOnFailureListener { Log.w(TAG, "no Firebase token: $it") }
        }.onFailure { Log.w(TAG, "Firebase unavailable: $it") }
    }

    fun address(context: Context): PushAddress? =
        token(context)?.let { PushAddress("fcm", it, BuildConfig.WAKE_RELAY) }

    private fun token(context: Context): String? =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("token", null)

    internal fun save(context: Context, token: String) {
        if (token == token(context)) return
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString("token", token).apply()
        // Laptops learn it in their next Bluetooth session.
        Nutus.service?.pushChanged()
    }
}

/** Receives Firebase tokens and wakes. */
class FcmService : FirebaseMessagingService() {
    override fun onNewToken(token: String) = PushFlavor.save(this, token)

    override fun onMessageReceived(message: RemoteMessage) {
        if (message.data["nutus"] != "wake") return
        val laptops = Nutus.state.value.laptops.map { it.idHex }
        val s = Nutus.service
        if (s != null) {
            laptops.forEach { s.onWake(it) }
            return
        }
        // Not running: a high-priority message may start the foreground service.
        laptops.forEach { Nutus.queueWake(it) }
        runCatching { NutusService.start(this) }.onFailure { Log.w("nutus.fcm", "cannot start the service: $it") }
    }
}
