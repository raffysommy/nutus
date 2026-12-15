// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.ble

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothProfile
import android.content.Context
import android.os.Handler
import android.util.Log
import java.util.concurrent.ExecutorService

/**
 * Connection parameters for battery: the laptop (central) picks a short
 * interval with no peripheral latency, so the phone's radio wakes every
 * ~45 ms even when the link is idle. Android lets only a GATT client ask for
 * other parameters, so the phone opens a client on the existing LE link (no
 * new connection, no discovery) just to request them:
 *
 * - idle: balanced. On the Pixel 9 with a Linux laptop this gives 45 ms with
 *   peripheral latency 5, so the phone listens about every 270 ms.
 * - while requests flow, and for [IDLE_MS] after the last one: high (short
 *   interval, no latency), so requests do not wait for the phone to listen.
 *   Pings do not count as activity.
 *
 * Low power (100 ms and more) is not used: Linux refuses peripheral requests
 * above its `MaxConnectionInterval` (70 ms by default), and Android does not
 * tell the app that a request was refused.
 *
 * Closing the client leaves the link up: the GATT server still uses it.
 */
@SuppressLint("MissingPermission") // Used only with BLUETOOTH_CONNECT granted.
class LinkPower(
    private val context: Context,
    private val worker: ExecutorService,
    private val timers: Handler,
) {
    private inner class Client(val device: BluetoothDevice) {
        var gatt: BluetoothGatt? = null
        var connected = false
        var applied: Int? = null
        var wanted = BluetoothGatt.CONNECTION_PRIORITY_BALANCED
        val idle = Runnable { worker.execute { want(this, BluetoothGatt.CONNECTION_PRIORITY_BALANCED) } }

        val callback = object : BluetoothGattCallback() {
            override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
                worker.execute {
                    connected = newState == BluetoothProfile.STATE_CONNECTED
                    if (connected) apply(this@Client) else applied = null
                }
            }
        }
    }

    private val clients = HashMap<String, Client>()

    /** A laptop's link started (worker thread): idle, so balanced. */
    fun attach(device: BluetoothDevice) {
        if (clients.containsKey(device.address)) return
        val c = Client(device)
        clients[device.address] = c
        c.gatt = runCatching { device.connectGatt(context, false, c.callback, BluetoothDevice.TRANSPORT_LE) }
            .onFailure { Log.w(TAG, "no GATT client for ${device.address}: $it") }
            .getOrNull()
    }

    /** A request from the laptop (any thread): high priority until [IDLE_MS] after the last one. */
    fun busy(address: String) = worker.execute {
        val c = clients[address] ?: return@execute
        timers.removeCallbacks(c.idle)
        timers.postDelayed(c.idle, IDLE_MS)
        want(c, BluetoothGatt.CONNECTION_PRIORITY_HIGH)
    }

    /** The link ended (worker thread). */
    fun detach(address: String) {
        val c = clients.remove(address) ?: return
        timers.removeCallbacks(c.idle)
        runCatching { c.gatt?.close() }
    }

    fun detachAll() = clients.keys.toList().forEach(::detach)

    private fun want(c: Client, priority: Int) {
        c.wanted = priority
        apply(c)
    }

    private fun apply(c: Client) {
        if (!c.connected || c.applied == c.wanted) return
        val ok = runCatching { c.gatt?.requestConnectionPriority(c.wanted) == true }.getOrDefault(false)
        Log.i(TAG, "${c.device.address}: ${name(c.wanted)}${if (ok) "" else " refused"}")
        if (ok) c.applied = c.wanted
    }

    private fun name(p: Int) = when (p) {
        BluetoothGatt.CONNECTION_PRIORITY_LOW_POWER -> "low power"
        BluetoothGatt.CONNECTION_PRIORITY_BALANCED -> "balanced"
        BluetoothGatt.CONNECTION_PRIORITY_HIGH -> "high"
        else -> "priority $p"
    }

    private companion object {
        const val TAG = "NutusPower"
        const val IDLE_MS = 10_000L
    }
}
