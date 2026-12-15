// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.push

import android.app.Activity
import android.content.Context
import android.util.Log
import dev.nutus.app.service.Nutus
import dev.nutus.app.service.NutusService
import dev.nutus.core.link.PairedLaptop
import dev.nutus.core.ntfyCheckEndpoint
import dev.nutus.core.ntfyDecodeBody
import dev.nutus.core.ntfyMaxBodyLen
import dev.nutus.core.ntfyParseLine
import dev.nutus.core.proto.NtfyItem
import java.net.HttpURLConnection
import java.net.URL
import java.util.Base64
import org.unifiedpush.android.connector.FailedReason
import org.unifiedpush.android.connector.PushService
import org.unifiedpush.android.connector.UnifiedPush
import org.unifiedpush.android.connector.data.PublicKeySet
import org.unifiedpush.android.connector.data.PushEndpoint
import org.unifiedpush.android.connector.data.PushMessage
import org.unifiedpush.android.connector.keys.KeyManager

/**
 * UnifiedPush (`protocol/ntfy.md`): one registration per paired laptop,
 * whose instance is the pairing id. The endpoint goes to the laptop in the
 * next BLE session (HelloAck). A push message is only a wake: the requests
 * wait on the pairing's `req` topic, read with [poll].
 */
object Push {
    private const val TAG = "nutus.push"
    private const val PREFS = "push-endpoints"

    /** The endpoint registered for `laptop`, if any. Not secret: the laptop gets it. */
    fun endpoint(context: Context, laptop: PairedLaptop): String? =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(laptop.idHex, null)

    internal fun save(context: Context, instance: String, url: String?) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().apply {
            if (url == null) remove(instance) else putString(instance, url)
        }.apply()
    }

    /** A distributor (such as the ntfy app) is installed and chosen. */
    fun ready(context: Context): Boolean = UnifiedPush.getSavedDistributor(context) != null

    fun distributors(context: Context): List<String> = UnifiedPush.getDistributors(context)

    /** Picks the distributor (asking if there are several), then registers every laptop. */
    fun setUp(activity: Activity, laptops: List<PairedLaptop>, done: (Boolean) -> Unit) {
        UnifiedPush.tryUseCurrentOrDefaultDistributor(activity) { ok ->
            if (ok) laptops.forEach { register(activity, it) }
            done(ok)
        }
    }

    /** Registers `laptop` if a distributor is chosen; the endpoint arrives later. */
    fun register(context: Context, laptop: PairedLaptop) {
        if (!ready(context)) return
        UnifiedPush.register(context, laptop.idHex, "nutus: ${laptop.name}", null, NoWebPushKeys)
    }

    fun unregister(context: Context, idHex: String) {
        runCatching { UnifiedPush.unregister(context, idHex) }
        save(context, idHex, null)
    }

    /** Publishes a response frame to the laptop's `resp` topic (call off the main thread). */
    fun publish(laptop: PairedLaptop, topic: String, frame: ByteArray) {
        val url = URL(laptop.ntfy.trimEnd('/') + "/" + topic)
        val c = url.openConnection() as HttpURLConnection
        try {
            c.requestMethod = "POST"
            c.connectTimeout = 10_000
            c.readTimeout = 15_000
            c.doOutput = true
            c.setRequestProperty("Content-Type", "text/plain")
            c.outputStream.use { it.write(Base64.getEncoder().encode(frame)) }
            val code = c.responseCode
            if (code !in 200..299) Log.w(TAG, "ntfy answered HTTP $code")
        } finally {
            c.disconnect()
        }
    }

    /**
     * The frames published to `topic` on the laptop's ntfy server since
     * `since` (unix time), attachments included (only from that server).
     * Blocking: call off the main thread.
     */
    fun poll(laptop: PairedLaptop, topic: String, since: Long): List<ByteArray> {
        val server = laptop.ntfy.trimEnd('/')
        val max = ntfyMaxBodyLen().toInt()
        val lines = get(URL("$server/$topic/json?poll=1&since=$since"), 16 * max)
            ?.toString(Charsets.UTF_8)?.lineSequence() ?: return emptyList()
        return lines.filter { it.isNotBlank() }.mapNotNull { line ->
            when (val item = ntfyParseLine(line, server)) {
                is NtfyItem.Frame -> item.frame
                is NtfyItem.Attachment -> get(URL(item.url), max)?.let { ntfyDecodeBody(it) }
                null -> null
            }
        }.toList()
    }

    /** The body at `url`, if the server answers 2xx within `max` bytes. */
    private fun get(url: URL, max: Int): ByteArray? {
        val c = url.openConnection() as HttpURLConnection
        return try {
            c.connectTimeout = 10_000
            c.readTimeout = 15_000
            c.instanceFollowRedirects = false
            val code = c.responseCode
            if (code !in 200..299) {
                Log.w(TAG, "ntfy answered HTTP $code")
                return null
            }
            c.inputStream.use { input ->
                val out = java.io.ByteArrayOutputStream()
                val buf = ByteArray(8192)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    out.write(buf, 0, n)
                    if (out.size() > max) return null
                }
                out.toByteArray()
            }
        } finally {
            c.disconnect()
        }
    }

    /**
     * Push messages are content-free wakes: no Web Push encryption, so no
     * Keystore keys for it either. Messages arrive with `decrypted = false`.
     */
    private object NoWebPushKeys : KeyManager {
        override fun decrypt(instance: String, sealed: ByteArray): ByteArray? = null
        override fun generate(instance: String) {}
        override fun getPublicKeySet(instance: String): PublicKeySet? = null
        override fun exists(instance: String): Boolean = true
        override fun delete(instance: String) {}
    }
}

/** Receives endpoints and push messages from the distributor. */
class NutusPushService : PushService() {
    override fun onNewEndpoint(endpoint: PushEndpoint, instance: String) {
        val ok = runCatching { ntfyCheckEndpoint(endpoint.url) }.isSuccess
        if (!ok) {
            Log.w(TAG, "ignoring a push endpoint that is not https")
            return
        }
        Push.save(this, instance, endpoint.url)
        Nutus.service?.pushChanged()
    }

    override fun onMessage(message: PushMessage, instance: String) {
        val s = Nutus.service
        if (s != null) {
            s.onWake(instance)
            return
        }
        // Not running (updated, or stopped by the system): start it; it takes the wake.
        Log.i(TAG, "push message: starting the nutus service")
        Nutus.queueWake(instance)
        runCatching { NutusService.start(this) }.onFailure { Log.w(TAG, "cannot start the service: $it") }
    }

    override fun onRegistrationFailed(reason: FailedReason, instance: String) {
        Log.w(TAG, "push registration failed: $reason")
        Nutus.service?.pushChanged()
    }

    override fun onUnregistered(instance: String) {
        Push.save(this, instance, null)
        Nutus.service?.pushChanged()
    }

    private companion object {
        const val TAG = "nutus.push"
    }
}
