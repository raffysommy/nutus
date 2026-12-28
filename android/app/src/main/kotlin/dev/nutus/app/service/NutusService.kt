// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.service

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import android.Manifest
import android.app.AlarmManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import dev.nutus.app.MainActivity
import dev.nutus.app.R
import dev.nutus.app.approve.Approvals
import dev.nutus.app.approve.UnlockTracker
import dev.nutus.app.audit.AuditLog
import dev.nutus.app.ble.Advertiser
import dev.nutus.app.ble.GattServer
import dev.nutus.app.keys.PhoneKeys
import dev.nutus.app.keys.FidoKeys
import dev.nutus.app.keys.SshKeys
import dev.nutus.app.keys.TotpStore
import dev.nutus.app.keys.Vault
import dev.nutus.core.bleAdvTag
import dev.nutus.core.blePairingAdvTag
import dev.nutus.core.link.LinkEvent
import dev.nutus.app.keys.KeyRequests
import dev.nutus.app.push.Push
import dev.nutus.app.push.PushFlavor
import dev.nutus.core.link.NtfyLink
import dev.nutus.core.link.PairedLaptop
import dev.nutus.core.link.PhoneLink
import dev.nutus.core.link.PhoneWork
import dev.nutus.core.link.RequestHandler
import dev.nutus.core.parsePairingQrText
import dev.nutus.core.proto.Alg
import dev.nutus.core.proto.Failure
import dev.nutus.core.proto.FailureStatus
import dev.nutus.core.proto.ImportResult
import dev.nutus.core.proto.RotateResult
import dev.nutus.core.proto.Message
import dev.nutus.core.proto.PairingQr
import dev.nutus.core.proto.Keys
import dev.nutus.core.proto.Protection
import dev.nutus.core.proto.Purpose
import dev.nutus.core.proto.SignResponse
import dev.nutus.core.proto.Via
import dev.nutus.core.fido.FidoResponder
import dev.nutus.core.ssh.SshResponder
import dev.nutus.core.totp.TotpResponder
import java.io.File
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Keeps the GATT server and the advertisement up while the phone holds
 * pairings, and runs pairing when the user scans a code. A foreground
 * service of type `connectedDevice`.
 */
class NutusService : Service() {
    private val work = PhoneWork(
        onWake = { instance, wakes -> Log.i(TAG, "wake x$wakes: ${ntfy.onWake(instance, wakes)}") },
        onError = { Log.w(TAG, "background work failed", it) },
    )
    /** The Bluetooth thread: nothing that blocks (see [PhoneWork]). */
    private val worker: ExecutorService get() = work.link
    private lateinit var keys: PhoneKeys
    private lateinit var gatt: GattServer
    private lateinit var adv: Advertiser
    private lateinit var totp: TotpStore
    private lateinit var signKeys: SshKeys
    private lateinit var fidoKeys: FidoKeys
    private lateinit var fido: FidoResponder
    private lateinit var ssh: SshResponder
    private lateinit var responder: TotpResponder
    /** When a laptop was last connected (elapsed realtime), for the advertising interval. */
    @Volatile
    private var lastConnected = SystemClock.elapsedRealtime()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var notificationJob: Job? = null
    private lateinit var audit: AuditLog
    private lateinit var settings: NutusSettings
    private lateinit var ntfy: NtfyLink
    private lateinit var keyRequests: KeyRequests
    private var unlockReceiver: BroadcastReceiver? = null
    private var bluetoothReceiver: BroadcastReceiver? = null
    private val phoneName: String by lazy {
        Settings.Global.getString(contentResolver, Settings.Global.DEVICE_NAME) ?: Build.MODEL
    }

    /** A pairing in progress (worker thread only). */
    private class Pairing(val qr: PairingQr, val deadline: Long) {
        var link: PhoneLink? = null
        var connection: GattServer.Connection? = null
    }

    private var pairing: Pairing? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        startInForeground()
        PushFlavor.start(this)
        try {
            val vault = Vault(this)
            keys = PhoneKeys(vault)
            totp = TotpStore(vault)
            // Test hook, debug builds only: `adb shell run-as dev.nutus.app touch files/force-wrapped-ed25519`.
            val debuggable = applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE != 0
            signKeys = SshKeys(vault) { debuggable && java.io.File(filesDir, "force-wrapped-ed25519").exists() }
            fidoKeys = FidoKeys(vault)
        } catch (e: Exception) {
            Log.e(TAG, "cannot load keys", e)
            Nutus.update { it.copy(error = "Cannot load this phone's keys: ${e.message}") }
            stopSelf()
            return
        }
        adv = Advertiser(this)
        settings = NutusSettings(this)
        audit = AuditLog(this)
        unlockReceiver = UnlockTracker.register(this)
        val approvals = Approvals(this)
        ssh = SshResponder(
            keys = { signKeys.all },
            signer = signKeys,
            now = ::networkTime,
            sinceUnlock = { UnlockTracker.sinceUnlock(this) },
            unlockWindow = { settings.unlockWindowSecs },
            paused = { settings.paused },
            approver = approvals,
            remember = { key, laptop, host, trust ->
                signKeys.remember(key, laptop, host, trust)
                Nutus.update { it.copy(sshKeys = signKeys.all) }
            },
            record = audit::ssh,
            approved = ::recheck,
        )
        UnlockTracker.onUnlock = ::recheck
        responder = TotpResponder(
            accounts = { totp.all },
            hmac = totp::hmac,
            now = ::networkTime,
            sinceUnlock = { UnlockTracker.sinceUnlock(this) },
            unlockWindow = { settings.unlockWindowSecs },
            paused = { settings.paused },
            approver = approvals,
            record = { e ->
                audit.totp(e)
                saveUsage()
            },
        )
        fido = FidoResponder(
            vault = object : dev.nutus.core.fido.FidoVault by fidoKeys {
                override fun create(
                    rpId: String,
                    user: dev.nutus.core.proto.FidoUser,
                    discoverable: Boolean,
                    credProtect: Int,
                    replaces: dev.nutus.core.fido.FidoCredential?,
                ) = fidoKeys.create(rpId, user, discoverable, credProtect, replaces).also {
                    Nutus.update { s -> s.copy(fidoCredentials = fidoKeys.all) }
                }
            },
            approver = approvals,
            now = ::networkTime,
            record = audit::fido,
        )
        keyRequests = KeyRequests(
            keys = signKeys,
            approvals = approvals,
            worker = worker,
            record = audit::key,
            changed = { Nutus.update { it.copy(sshKeys = signKeys.all) } },
        )
        loadUsage()
        gatt = GattServer(this, worker, { pairing != null }, ::handlerFor) {
            // A disconnection: advertise again (a connection stopped it).
            lastConnected = SystemClock.elapsedRealtime()
            rotate(force = true)
        }
        if (!hasBluetoothPermissions()) {
            Nutus.update { it.copy(error = "Bluetooth permissions are missing") }
            stopSelf()
            return
        }
        ntfy = NtfyLink(
            identity = keys.identity,
            laptops = { keys.laptops },
            requests = requests,
            post = { laptop, topic, frame ->
                work.post {
                    runCatching { Push.publish(laptop, topic, frame) }
                        .onFailure { Log.w(TAG, "ntfy publish failed: $it") }
                }
            },
            seenFile = File(noBackupFilesDir, "ntfy-seen.txt"),
            fetch = { laptop, topic, since ->
                runCatching { Push.poll(laptop, topic, since) }
                    .onFailure { Log.w(TAG, "ntfy poll failed: $it") }
                    .getOrDefault(emptyList())
            },
            now = ::networkTime,
        )
        // With Bluetooth off the service still runs: ntfy requests need it.
        if (bluetoothOn()) openGatt()
        bluetoothReceiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                when (intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, -1)) {
                    BluetoothAdapter.STATE_ON -> worker.execute {
                        openGatt()
                        rotate(force = true)
                    }
                    BluetoothAdapter.STATE_TURNING_OFF -> {
                        adv.stop()
                        gatt.close()
                    }
                }
            }
        }.also {
            // Sent by the Bluetooth stack (not the system uid); protected, so only it can send it.
            val filter = IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED)
            if (Build.VERSION.SDK_INT >= 33) registerReceiver(it, filter, RECEIVER_EXPORTED) else registerReceiver(it, filter)
        }
        Nutus.service = this
        Nutus.update {
            it.copy(
                running = true,
                error = null,
                laptops = keys.laptops,
                keystoreBacked = keys.keystoreBacked,
                totpAccounts = totp.all,
                sshKeys = signKeys.all,
                fidoCredentials = fidoKeys.all,
                paused = settings.paused,
            )
        }
        pushChanged()
        worker.execute { rotate() }
        // Pushes that arrived while the service was not running.
        Nutus.takePendingWakes().forEach { onWake(it) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (worker.isShutdown) return START_NOT_STICKY
        Log.i(TAG, "start command ${intent?.action}")
        when (intent?.action) {
            ACTION_ROTATE -> worker.execute { rotate() }
            ACTION_PAIR -> intent.getStringExtra(EXTRA_QR)?.let { text -> worker.execute { startPairing(text) } }
            ACTION_PAUSE -> setPaused(true)
            ACTION_RESUME -> setPaused(false)
        }
        return START_STICKY
    }

    override fun onDestroy() {
        Nutus.service = null
        UnlockTracker.onUnlock = null
        scope.cancel()
        Nutus.update { it.copy(running = false, connectedLaptop = null, pairing = null) }
        unlockReceiver?.let { runCatching { unregisterReceiver(it) } }
        bluetoothReceiver?.let { runCatching { unregisterReceiver(it) } }
        if (::adv.isInitialized) adv.stop()
        if (::gatt.isInitialized) gatt.close()
        work.shutdown()
        super.onDestroy()
    }

    // --- Called by the UI -------------------------------------------------

    fun decide(accept: Boolean) = worker.execute {
        val p = pairing ?: return@execute
        try {
            p.link?.decide(accept)
        } catch (e: Exception) {
            endPairing("Pairing failed: ${e.message}")
        }
    }

    fun cancelPairing() = worker.execute { endPairing(null) }

    fun pairWithCode(text: String) = worker.execute { startPairing(text) }

    fun forget(idHex: String) = worker.execute {
        Push.unregister(this, idHex)
        val gone = keys.laptops.firstOrNull { it.idHex == idHex }
        keys.removeLaptop(idHex)
        // Its known hosts and trust-always rules go with it.
        if (gone != null && keys.laptops.none { it.fingerprint == gone.fingerprint }) signKeys.forgetLaptop(gone.fingerprint)
        Nutus.update { it.copy(laptops = keys.laptops, sshKeys = signKeys.all) }
        pushChanged()
        rotate()
    }

    /** Enrols a TOTP account; `secret` is wiped afterwards. */
    fun addTotp(
        label: String,
        issuer: String,
        alg: Alg,
        digits: Int,
        period: Int,
        origins: List<String>,
        secret: ByteArray,
    ) = worker.execute {
        try {
            totp.add(label, issuer, alg, digits, period, origins, secret)
            Nutus.update { it.copy(totpAccounts = totp.all, error = null, notice = "Added $label") }
        } catch (e: Exception) {
            Log.w(TAG, "TOTP import failed", e)
            Nutus.update { it.copy(error = "Could not store the account: ${e.message}") }
        } finally {
            secret.fill(0)
        }
    }

    fun removeTotp(idHex: String) = worker.execute {
        totp.remove(idHex)
        Nutus.update { it.copy(totpAccounts = totp.all) }
    }

    fun generateKey(label: String, purpose: Purpose, alg: Alg, protection: Protection) = worker.execute {
        try {
            signKeys.generate(label, purpose, alg, protection)
            Nutus.update { it.copy(sshKeys = signKeys.all, error = null, notice = "Created $label") }
        } catch (e: Exception) {
            Log.w(TAG, "key generation failed", e)
            Nutus.update { it.copy(error = "Could not create the key: ${e.message}") }
        }
    }

    fun removeKey(idHex: String) = worker.execute {
        signKeys.remove(idHex)
        Nutus.update { it.copy(sshKeys = signKeys.all) }
    }

    fun removeFido(idHex: String) = worker.execute {
        fidoKeys.remove(idHex)
        Nutus.update { it.copy(fidoCredentials = fidoKeys.all) }
    }

    fun forgetHost(idHex: String, fingerprint: String, laptop: String?) = worker.execute {
        signKeys.forgetHost(idHex, fingerprint, laptop)
        Nutus.update { it.copy(sshKeys = signKeys.all) }
    }

    fun untrustHost(idHex: String, fingerprint: String, laptop: String?) = worker.execute {
        signKeys.untrust(idHex, fingerprint, laptop)
        Nutus.update { it.copy(sshKeys = signKeys.all) }
    }

    /** Writes the whole audit log as a JSON array (export). */
    fun exportActivity(out: java.io.OutputStream) = audit.export(out)

    /** The newest audit log entries, newest first (for the Home tab). */
    fun recentActivity(n: Int): List<org.json.JSONObject> =
        if (::audit.isInitialized) audit.recent(n) else emptyList()

    fun setPaused(paused: Boolean) {
        settings.paused = paused
        Nutus.update { it.copy(paused = paused) }
    }

    // --- Away from Bluetooth (ntfy) -----------------------------------------

    /** A push message from the distributor: a wake, requests wait on `req`. */
    fun onWake(instance: String) = work.wake(instance)

    /** Endpoints or the distributor changed: refresh what the screen shows. */
    fun pushChanged() {
        // The Google build's Firebase token reaches every laptop.
        val builtIn = PushFlavor.address(this) != null
        val ready = builtIn || Push.ready(this)
        val with = keys.laptops.filter { builtIn || Push.endpoint(this, it) != null }.map { it.idHex }.toSet()
        Nutus.update { it.copy(pushReady = ready, pushEndpoints = with) }
    }

    /** Registers every laptop with the chosen distributor (after [Push.setUp]). */
    fun registerPush() = worker.execute {
        keys.laptops.forEach { Push.register(this, it) }
        pushChanged()
    }

    // --- Requests from laptops ----------------------------------------------

    private val requests = RequestHandler { laptop, msg, via, reply -> handle(laptop, msg, via, { true }, reply) }

    /** An unlock or an approval: requests on the screen may now pass without asking. */
    private fun recheck() {
        if (!worker.isShutdown) work.sign({ true }, {}) { ssh.recheck() }
    }

    /** `wanted`: whether the laptop still waits when a queued signature's turn comes. */
    private fun handle(laptop: PairedLaptop, msg: Message, via: Via, wanted: () -> Boolean, reply: (Message) -> Unit) {
        when (msg) {
            is Message.ListKeys -> reply(
                Message.Keys(Keys(responder.keys(msg.v1.purpose).keys + ssh.keys(msg.v1.purpose) + fido.keys(msg.v1.purpose).keys)),
            )
            is Message.TotpRequest -> responder.request(laptop, msg.v1, via) { reply(Message.TotpResponse(it)) }
            is Message.SignRequest -> work.sign(
                wanted = wanted,
                failed = { reply(Message.SignResponse(SignResponse.Failure(Failure(FailureStatus.Error, "internal error")))) },
            ) { ssh.request(laptop, msg.v1, via, wanted) { reply(Message.SignResponse(it)) } }
            // Proximity only: NtfyLink refuses it, and the responder checks again.
            is Message.CtapRequest -> fido.request(laptop, msg.v1, via) { reply(Message.CtapResponse(it)) }
            // Proximity only: NtfyLink refuses these before they get here.
            is Message.ImportKey -> if (via == Via.BLE) {
                keyRequests.import(laptop, msg.v1) { reply(Message.ImportResult(it)) }
            } else {
                msg.v1.pkcs8.fill(0)
                reply(Message.ImportResult(ImportResult.Failure(Failure(FailureStatus.Denied, "not over ntfy"))))
            }
            is Message.RotateKey -> if (via == Via.BLE) {
                keyRequests.rotate(laptop, msg.v1) { reply(Message.RotateResult(it)) }
            } else {
                reply(Message.RotateResult(RotateResult.Failure(Failure(FailureStatus.Denied, "not over ntfy"))))
            }
            else -> {}
        }
    }

    /** Network time where the platform has it (API 33+), else the system clock. */
    private fun networkTime(): Long {
        if (Build.VERSION.SDK_INT >= 33) {
            runCatching { return SystemClock.currentNetworkTimeClock().millis() / 1000 }
        }
        return System.currentTimeMillis() / 1000
    }

    /** Rate-limit history survives restarts (timestamps only, not secret). */
    private fun usageFile() = File(noBackupFilesDir, "totp-usage.json")

    private fun loadUsage() {
        runCatching {
            val o = JSONObject(usageFile().readText())
            responder.restore(
                o.keys().asSequence().associateWith { k ->
                    val a = o.getJSONArray(k)
                    (0 until a.length()).map(a::getLong)
                },
            )
        }
    }

    private fun saveUsage() {
        val o = JSONObject()
        responder.history().forEach { (k, v) -> o.put(k, JSONArray(v)) }
        runCatching { usageFile().writeText(o.toString()) }
    }

    // --- Worker thread ----------------------------------------------------

    private fun startPairing(text: String) {
        val qr = try {
            parsePairingQrText(text)
        } catch (e: Exception) {
            Nutus.update { it.copy(error = "Not a nutus pairing code") }
            return
        }
        pairing?.connection?.close()
        Log.i(TAG, "pairing with ${qr.laptopName}")
        pairing = Pairing(qr, SystemClock.elapsedRealtime() + PAIRING_WINDOW_MS)
        Nutus.update { it.copy(pairing = PairingUi.Waiting(qr.laptopName), error = null) }
        rotate()
        // Give up after the window unless pairing got further.
        val p = pairing
        Executors.newSingleThreadScheduledExecutor().schedule(
            { worker.execute { if (pairing === p && p?.link == null) endPairing("The laptop did not connect") } },
            PAIRING_WINDOW_MS, TimeUnit.MILLISECONDS,
        )
    }

    private fun endPairing(message: String?) {
        pairing?.connection?.close()
        pairing = null
        Nutus.update { it.copy(pairing = null, error = message) }
        rotate()
    }

    private fun handlerFor(c: GattServer.Connection): GattServer.Handler {
        lateinit var link: PhoneLink
        link = PhoneLink(
            identity = keys.identity,
            phoneName = phoneName,
            advKey = keys.advKey,
            laptops = { keys.laptops },
            send = c::send,
            events = { onEvent(c, it) },
            requests = RequestHandler { laptop, msg, via, reply ->
                c.busy()
                handle(laptop, msg, via, { link.open }, reply)
            },
            now = ::networkTime,
            pushEndpoint = { Push.endpoint(this, it) },
            pushAddress = { PushFlavor.address(this) },
        )
        return object : GattServer.Handler {
            override fun onSubscribed() {
                val p = pairing ?: return
                // The first laptop to subscribe within the window gets pair-1; a
                // wrong one fails at pair-1 (it lacks the QR code's secret).
                if (p.link != null || SystemClock.elapsedRealtime() > p.deadline) return
                p.link = link
                p.connection = c
                link.startPairing(p.qr)
            }

            override fun onFrame(frame: ByteArray) = link.onFrame(frame)

            override fun onClosed() {
                link.close()
                val p = pairing
                if (p != null && p.connection === c) {
                    endPairing("The laptop disconnected during pairing")
                }
                Nutus.update { s ->
                    if (s.connectedLaptop != null && link.current?.name == s.connectedLaptop) {
                        s.copy(connectedLaptop = null)
                    } else {
                        s
                    }
                }
            }
        }
    }

    private fun onEvent(c: GattServer.Connection, e: LinkEvent) {
        when (e) {
            is LinkEvent.SessionStarted -> {
                Log.i(TAG, "session with ${e.laptop.name}")
                Nutus.update { it.copy(connectedLaptop = e.laptop.name, sessionSince = System.currentTimeMillis()) }
                // Every paired laptop may now be connected: slow advertising down.
                rotate()
            }
            is LinkEvent.Pinged -> Nutus.update { it.copy(lastPing = System.currentTimeMillis()) }
            is LinkEvent.ConfirmPairing -> {
                val duplicate = keys.laptops.any { it.name == e.laptopName && it.fingerprint != e.fingerprint }
                Nutus.update { it.copy(pairing = PairingUi.Confirm(e.laptopName, e.fingerprint, e.code, duplicate)) }
            }
            is LinkEvent.Paired -> {
                keys.addLaptop(e.laptop)
                audit.paired(e.laptop.name, e.laptop.fingerprint)
                Push.register(this, e.laptop)
                pairing = null
                Nutus.update {
                    it.copy(pairing = null, laptops = keys.laptops, error = null, notice = "Paired with ${e.laptop.name}")
                }
                // The new laptop is reachable away from Bluetooth if a push is set up.
                pushChanged()
                rotate()
            }
            is LinkEvent.PairingFailed -> {
                endPairing("Pairing failed: ${e.reason}")
                c.close()
            }
        }
    }

    /** Advertises the right tag now and schedules the next rotation. */
    /**
     * Advertising, tuned for battery: fast while pairing; at low power while
     * every paired laptop is connected, or after [IDLE_AFTER_MS] without any
     * connection (checked at each rotation, so no extra wakeups); balanced
     * otherwise. It never stops: the laptop's Bluetooth stack can keep a
     * connection up after its daemon went away, and the daemon finds the
     * phone again only by its advertisement.
     */
    private fun rotate(force: Boolean = false) {
        val p = pairing
        val now = System.currentTimeMillis() / 1000
        val connected = gatt.connected()
        if (connected > 0) lastConnected = SystemClock.elapsedRealtime()
        val idle = SystemClock.elapsedRealtime() - lastConnected > IDLE_AFTER_MS
        when {
            p != null -> adv.advertise(blePairingAdvTag(p.qr.pairingSecret), Advertiser.Mode.Pairing, force = force)
            keys.laptops.isEmpty() -> adv.stop()
            else -> adv.advertise(
                bleAdvTag(keys.advKey, now.toULong()),
                if (idle || connected >= keys.laptops.size) Advertiser.Mode.LowPower else Advertiser.Mode.Balanced,
                force = force,
            )
        }
        scheduleRotation(now)
    }

    private fun scheduleRotation(now: Long) {
        val next = (now / PERIOD + 1) * PERIOD
        val delayMs = (next - now) * 1000 + 1000
        val am = getSystemService(AlarmManager::class.java)
        val pi = PendingIntent.getBroadcast(
            this, 0, Intent(this, RotateReceiver::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        // Inexact but allowed in Doze; the laptop accepts the neighbouring periods.
        am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, SystemClock.elapsedRealtime() + delayMs, pi)
    }

    private fun bluetoothOn(): Boolean =
        getSystemService(BluetoothManager::class.java)?.adapter?.isEnabled == true

    private fun openGatt() {
        try {
            gatt.open()
        } catch (e: IllegalStateException) {
            Log.w(TAG, "GATT server not open (Bluetooth off?): ${e.message}")
        }
    }

    private fun hasBluetoothPermissions(): Boolean =
        listOf(Manifest.permission.BLUETOOTH_CONNECT, Manifest.permission.BLUETOOTH_ADVERTISE)
            .all { checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }

    /**
     * The foreground service's notification, with the kill switch. The channel
     * asks for minimum importance (Android raises a foreground service's
     * notification to low), and the user may turn it off from the app: the
     * service runs on regardless, and Android 13+ lists it in the task
     * manager instead.
     */
    private fun startInForeground() {
        val nm = getSystemService(NotificationManager::class.java)
        // Channel importance is fixed at creation: the old LOW channel goes.
        nm.deleteNotificationChannel(OLD_CHANNEL)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, getString(R.string.channel_status), NotificationManager.IMPORTANCE_MIN).apply {
                description = getString(R.string.channel_status_text)
                setShowBadge(false)
            },
        )
        startForeground(NOTIFICATION_ID, statusNotification(Nutus.state.value), ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE)
        notificationJob = scope.launch {
            Nutus.state
                .map { Triple(it.connectedLaptop, it.paused, it.laptops.isEmpty()) }
                .distinctUntilChanged()
                .collect { nm.notify(NOTIFICATION_ID, statusNotification(Nutus.state.value)) }
        }
    }

    private fun statusNotification(s: UiState): Notification {
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE,
        )
        val toggle = PendingIntent.getService(
            this, 1,
            Intent(this, NutusService::class.java).setAction(if (s.paused) ACTION_RESUME else ACTION_PAUSE),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val text = when {
            s.paused -> getString(R.string.notification_paused)
            s.connectedLaptop != null -> getString(R.string.status_connected, s.connectedLaptop)
            s.laptops.isEmpty() -> getString(R.string.status_unpaired)
            else -> getString(R.string.notification_text)
        }
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(dev.nutus.app.R.drawable.ic_notification)
            .setContentTitle(text)
            .setContentIntent(open)
            .setOngoing(true)
            .setShowWhen(false)
            .addAction(
                Notification.Action.Builder(
                    null,
                    getString(if (s.paused) R.string.notification_resume else R.string.notification_pause),
                    toggle,
                )
                    // Pausing is always safe; resuming automatic approvals needs an unlocked phone.
                    .setAuthenticationRequired(s.paused)
                    .build(),
            )
            .build()
    }

    /** Rotates the advertising tag (alarm). */
    class RotateReceiver : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            Nutus.service?.let { context.startService(Intent(context, NutusService::class.java).setAction(ACTION_ROTATE)) }
        }
    }

    /** Starts the service at boot when the phone holds pairings. */
    class BootReceiver : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == Intent.ACTION_BOOT_COMPLETED || intent.action == Intent.ACTION_MY_PACKAGE_REPLACED) {
                start(context)
            }
        }
    }

    companion object {
        private const val TAG = "NutusService"
        private const val CHANNEL = "status"
        private const val OLD_CHANNEL = "link"
        private const val NOTIFICATION_ID = 1
        private const val PERIOD = 900L
        private const val IDLE_AFTER_MS = 10 * 60_000L
        private const val PAIRING_WINDOW_MS = 120_000L
        const val ACTION_ROTATE = "dev.nutus.app.ROTATE"
        const val ACTION_PAIR = "dev.nutus.app.PAIR"
        const val ACTION_PAUSE = "dev.nutus.app.PAUSE"
        const val ACTION_RESUME = "dev.nutus.app.RESUME"

        /** The status notification's channel, for "hide it" in the app. */
        const val STATUS_CHANNEL = CHANNEL
        const val EXTRA_QR = "qr"

        fun start(context: Context) {
            context.startForegroundService(Intent(context, NutusService::class.java))
        }

        fun pair(context: Context, qrText: String) {
            context.startForegroundService(
                Intent(context, NutusService::class.java).setAction(ACTION_PAIR).putExtra(EXTRA_QR, qrText),
            )
        }
    }
}
