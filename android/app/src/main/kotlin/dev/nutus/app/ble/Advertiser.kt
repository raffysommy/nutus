// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.ble

import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.content.Context
import android.os.Build
import android.os.ParcelUuid
import android.util.Log
import dev.nutus.core.bleUuids

/**
 * Connectable advertisement carrying only service data: the service UUID and
 * an 8-byte tag (`protocol/ble.md`, "Advertising"). No name, no UUID list.
 *
 * Outside pairing the advertisement is non-discoverable where Android allows
 * it (API 34+), which leaves out the Flags field. After LE Secure Connections
 * bonding the laptop also holds a BR/EDR key (cross-transport derivation),
 * and BlueZ connects to a dual-mode device over BR/EDR when an advertisement
 * with Flags lacking "BR/EDR not supported" was seen as recently as the LE
 * one: GATT over LE then never comes up. Without Flags BlueZ picks LE.
 */
@SuppressLint("MissingPermission") // Started only with BLUETOOTH_ADVERTISE granted.
class Advertiser(context: Context) {
    private val manager = context.getSystemService(BluetoothManager::class.java)
    private val service = ParcelUuid.fromString(bleUuids().service)
    private var current: ByteArray? = null
    private var mode = Mode.Balanced

    /** Advertising interval: about 100 ms, 250 ms and 1 s. */
    enum class Mode(val android: Int) {
        Pairing(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY),
        Balanced(AdvertiseSettings.ADVERTISE_MODE_BALANCED),
        LowPower(AdvertiseSettings.ADVERTISE_MODE_LOW_POWER),
    }

    private val callback = object : AdvertiseCallback() {
        override fun onStartFailure(errorCode: Int) {
            Log.w(TAG, "advertising failed: $errorCode")
            current = null
        }
    }

    /**
     * Advertises `tag` in `mode`; discoverable only while pairing.
     * `force` starts again even with the same tag: a connection on a legacy
     * connectable advertisement stops it in the controller, and the stack
     * does not always resume it after the disconnection.
     */
    @Synchronized
    fun advertise(tag: ByteArray, mode: Mode, force: Boolean = false) {
        if (!force && current?.contentEquals(tag) == true && this.mode == mode) return
        stop()
        val adv = manager.adapter?.bluetoothLeAdvertiser ?: return
        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(mode.android)
            .setConnectable(true)
            .setTimeout(0)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
            .apply { if (Build.VERSION.SDK_INT >= 34) setDiscoverable(mode == Mode.Pairing) }
            .build()
        val data = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .setIncludeTxPowerLevel(false)
            .addServiceData(service, tag)
            .build()
        adv.startAdvertising(settings, data, callback)
        current = tag.copyOf()
        this.mode = mode
    }

    @Synchronized
    fun stop() {
        if (current == null) return
        runCatching { manager.adapter?.bluetoothLeAdvertiser?.stopAdvertising(callback) }
        current = null
    }

    private companion object {
        const val TAG = "NutusAdv"
    }
}
