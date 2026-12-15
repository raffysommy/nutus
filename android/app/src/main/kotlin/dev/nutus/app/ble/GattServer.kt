// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.ble

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.content.Context
import android.os.Build
import android.os.Handler as LooperHandler
import android.os.Looper
import android.util.Log
import dev.nutus.core.BleFragmenter
import dev.nutus.core.BleReassembler
import dev.nutus.core.bleUuids
import java.util.ArrayDeque
import java.util.UUID
import java.util.concurrent.ExecutorService

/**
 * The phone's GATT server (`protocol/ble.md`). Each connection gets its own
 * fragmenter, reassembler and [Handler]. All link work runs on [worker], one
 * thread, so handlers never run concurrently.
 */
@SuppressLint("MissingPermission") // The service starts only with BLUETOOTH_CONNECT granted.
class GattServer(
    private val context: Context,
    private val worker: ExecutorService,
    /** Whether an unbonded device may connect now (a pairing is in progress). */
    private val acceptUnbonded: () -> Boolean,
    private val newHandler: (Connection) -> Handler,
    /** A device disconnected (worker thread): advertising must resume. */
    private val onDisconnected: () -> Unit = {},
) {
    /**
     * Protocol logic for one link: from the laptop enabling notifications on
     * `tx` until it disables them, subscribes again or disconnects (see
     * protocol/ble.md). Exceptions drop the connection.
     */
    interface Handler {
        /** The laptop subscribed to `tx`: frames can be sent. */
        fun onSubscribed()
        fun onFrame(frame: ByteArray)
        fun onClosed()
    }

    private val uuids = bleUuids()
    private val serviceUuid = UUID.fromString(uuids.service)
    private val rxUuid = UUID.fromString(uuids.rx)
    private val txUuid = UUID.fromString(uuids.tx)
    private val manager = context.getSystemService(BluetoothManager::class.java)
    private var server: BluetoothGattServer? = null
    private lateinit var tx: BluetoothGattCharacteristic
    private lateinit var service: BluetoothGattService
    private val timers = LooperHandler(Looper.getMainLooper())
    private val connections = HashMap<String, Connection>()
    private val power = LinkPower(context, worker, timers)

    /** One connected laptop. */
    inner class Connection(val device: BluetoothDevice) {
        private var mtu = MIN_MTU
        private var fragmenter = BleFragmenter(MIN_MTU)
        private var reassembler = BleReassembler()
        private val queue = ArrayDeque<ByteArray>()
        private var inFlight = false
        internal var handler: Handler? = null
        private var subscribed = false
        internal val isSubscribed get() = subscribed

        val address: String get() = device.address

        /** Sends a frame as notifications, one at a time (Android requires waiting for each). */
        fun send(frame: ByteArray) = worker.execute {
            fragmenter.fragment(frame).forEach(queue::add)
            pump()
        }

        fun close() = worker.execute { server?.cancelConnection(device) }

        /** The laptop sent a request (not a ping): faster connection parameters for a while. */
        fun busy() = power.busy(address)

        internal fun setMtu(value: Int) {
            mtu = value.toUInt()
            fragmenter.setMtu(mtu)
        }

        /** The laptop enabled notifications: a new link with fresh state. */
        internal fun startLink() {
            endLink()
            fragmenter = BleFragmenter(mtu)
            reassembler = BleReassembler()
            subscribed = true
            Log.i(TAG, "link started with $address (MTU $mtu)")
            handler = newHandler(this).also { it.onSubscribed() }
            power.attach(device)
        }

        /** Notifications disabled or disconnected: the link's state is dropped. */
        internal fun endLink() {
            subscribed = false
            queue.clear()
            handler?.let {
                handler = null
                it.onClosed()
            }
        }

        internal fun onWrite(value: ByteArray) {
            val frame = reassembler.push(value) ?: return
            handler?.onFrame(frame)
        }

        internal fun onSent(ok: Boolean) {
            inFlight = false
            if (!ok) {
                fail("notification failed")
                return
            }
            pump()
        }

        private fun pump() {
            if (inFlight || !subscribed) return
            val next = queue.poll() ?: return
            val s = server ?: return
            inFlight = true
            val status = if (Build.VERSION.SDK_INT >= 33) {
                s.notifyCharacteristicChanged(device, tx, false, next)
            } else {
                @Suppress("DEPRECATION")
                tx.value = next
                @Suppress("DEPRECATION")
                if (s.notifyCharacteristicChanged(device, tx, false)) BluetoothGatt.GATT_SUCCESS else -1
            }
            if (status != BluetoothGatt.GATT_SUCCESS) {
                inFlight = false
                fail("notify returned $status")
            }
        }

        internal fun fail(why: String) {
            Log.w(TAG, "dropping $address: $why")
            server?.cancelConnection(device)
        }
    }

    fun open() {
        if (server != null) return
        val s = manager.openGattServer(context, callback) ?: error("cannot open the GATT server")
        service = BluetoothGattService(serviceUuid, BluetoothGattService.SERVICE_TYPE_PRIMARY)
        val rx = BluetoothGattCharacteristic(
            rxUuid,
            BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
            BluetoothGattCharacteristic.PERMISSION_WRITE_ENCRYPTED,
        )
        tx = BluetoothGattCharacteristic(txUuid, BluetoothGattCharacteristic.PROPERTY_NOTIFY, 0)
        tx.addDescriptor(
            BluetoothGattDescriptor(
                CCCD,
                BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE_ENCRYPTED,
            ),
        )
        service.addCharacteristic(rx)
        service.addCharacteristic(tx)
        s.addService(service)
        server = s
    }

    /**
     * A bonded laptop can keep a GATT cache taken while the service was not
     * registered (the app was stopped) and then never see it. Registering
     * the service again sends Service Changed, so the laptop discovers it.
     * Done only when no laptop is subscribed, so no link is disturbed.
     */
    private fun refreshIfUnused(c: Connection) {
        val s = server ?: return
        if (connections[c.device.address] !== c || connections.values.any { it.isSubscribed }) return
        Log.i(TAG, "no subscription after connect: registering the service again")
        s.removeService(service)
        s.addService(service)
    }

    fun close() {
        timers.removeCallbacksAndMessages(null)
        worker.execute {
            connections.values.forEach { it.handler?.onClosed() }
            connections.clear()
            power.detachAll()
        }
        server?.close()
        server = null
    }

    /** Laptops connected now. */
    fun connected(): Int = connections.size

    private val callback = object : BluetoothGattServerCallback() {
        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
            worker.execute {
                when (newState) {
                    BluetoothProfile.STATE_CONNECTED -> {
                        if (device.bondState != BluetoothDevice.BOND_BONDED && !acceptUnbonded()) {
                            // Only bonded laptops, except while pairing.
                            server?.cancelConnection(device)
                            return@execute
                        }
                        val c = Connection(device)
                        connections[device.address] = c
                        timers.postDelayed({ worker.execute { refreshIfUnused(c) } }, SUBSCRIBE_GRACE_MS)
                    }
                    BluetoothProfile.STATE_DISCONNECTED -> {
                        connections.remove(device.address)?.endLink()
                        power.detach(device.address)
                        onDisconnected()
                    }
                }
            }
        }

        override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
            worker.execute { runCatching { connections[device.address]?.setMtu(mtu) } }
        }

        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray?,
        ) {
            val ok = characteristic.uuid == rxUuid && !preparedWrite && offset == 0 && value != null
            if (responseNeeded) {
                server?.sendResponse(
                    device, requestId,
                    if (ok) BluetoothGatt.GATT_SUCCESS else BluetoothGatt.GATT_REQUEST_NOT_SUPPORTED,
                    0, null,
                )
            }
            if (!ok) return
            val data = value.copyOf()
            worker.execute {
                val c = connections[device.address] ?: return@execute
                try {
                    c.onWrite(data)
                } catch (e: Exception) {
                    c.fail(e.message ?: e.toString())
                }
            }
        }

        override fun onDescriptorWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            descriptor: BluetoothGattDescriptor,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray?,
        ) {
            val ok = descriptor.uuid == CCCD && !preparedWrite && offset == 0 && value != null
            if (responseNeeded) {
                server?.sendResponse(
                    device, requestId,
                    if (ok) BluetoothGatt.GATT_SUCCESS else BluetoothGatt.GATT_REQUEST_NOT_SUPPORTED,
                    0, null,
                )
            }
            if (!ok) return
            val enable = value.contentEquals(BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)
            worker.execute {
                val c = connections[device.address] ?: return@execute
                try {
                    if (enable) c.startLink() else c.endLink()
                } catch (e: Exception) {
                    c.fail(e.message ?: e.toString())
                }
            }
        }

        override fun onNotificationSent(device: BluetoothDevice, status: Int) {
            worker.execute { connections[device.address]?.onSent(status == BluetoothGatt.GATT_SUCCESS) }
        }
    }

    companion object {
        private const val TAG = "NutusGatt"
        private val MIN_MTU = 23u

        /** How long a laptop has to subscribe before the service is registered again. */
        private const val SUBSCRIBE_GRACE_MS = 5_000L
        private val CCCD: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
    }
}
