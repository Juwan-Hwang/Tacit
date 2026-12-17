// Reference Android implementation of Tacit's host-driven BLE backend.
//
// Rust decides *what* to do (discovery policy, encryption, authentication,
// reliability); this class only drives the Android BLE stack and reports back
// through BleHostBridge. Every ForeignBleHost method returns quickly: Android's
// BLE calls are asynchronous and their results arrive in the callbacks below.
//
// Requirements: minSdk 26. Permissions (see README.md): BLUETOOTH_SCAN,
// BLUETOOTH_CONNECT and BLUETOOTH_ADVERTISE on Android 12+, ACCESS_FINE_LOCATION
// on Android 11 and older. Request them at run time before enabling BLE.
//
// Usage:
//   val host = TacitBleHost(context)
//   val bridge = BleHostBridge(host)
//   host.attach(bridge)
//   engine.ffiSetBleHost(bridge)
//   engine.ffiStartNetwork(config.copy(ble = FfiBleConfig(false, FfiRadioMode.LOW_POWER, FfiRadioMode.LOW_POWER, 0)))
//   ...
//   engine.ffiStopNetwork(); host.detach()

package io.tacit.android

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.ParcelUuid
import android.util.Log
import io.tacit.sdk.BleHostBridge
import io.tacit.sdk.FfiBleAdvertisement
import io.tacit.sdk.FfiBleScan
import io.tacit.sdk.FfiRadioMode
import io.tacit.sdk.ForeignBleHost
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

@SuppressLint("MissingPermission") // permissions are checked by the app before BLE is enabled
class TacitBleHost(private val context: Context) : ForeignBleHost {
    companion object {
        private const val TAG = "TacitBle"
        val SERVICE_UUID: UUID = UUID.fromString("339a0c27-edfc-4e88-9c76-834b361c82c1")
        val RX_UUID: UUID = UUID.fromString("2ec67b90-c98c-4e8b-9190-d4cdc753f8f5")
        val TX_UUID: UUID = UUID.fromString("736feb3d-45e1-42d2-beaa-07ba55e77cb2")
        val CCCD_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
        private const val ATT_OVERHEAD = 3
        private const val MAX_MTU = 517
    }

    private val manager = context.getSystemService(BluetoothManager::class.java)
    private val adapter: BluetoothAdapter? get() = manager?.adapter
    @Volatile private var bridge: BleHostBridge? = null
    private var server: BluetoothGattServer? = null
    private var tx: BluetoothGattCharacteristic? = null

    /** One GATT connection in either role. */
    private class Link(
        val id: ULong,
        val device: BluetoothDevice,
        val gatt: BluetoothGatt?, // null: we are the peripheral
    ) {
        @Volatile var mtu = 23
        @Volatile var rx: BluetoothGattCharacteristic? = null
        val busy = AtomicBoolean(false)
    }

    private val links = ConcurrentHashMap<ULong, Link>()
    private val peripheralLinks = ConcurrentHashMap<String, ULong>() // device address -> link id
    private val serverMtu = ConcurrentHashMap<String, Int>()

    fun attach(bridge: BleHostBridge) {
        this.bridge = bridge
        context.registerReceiver(adapterReceiver, IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED))
    }

    fun detach() {
        stop()
        runCatching { context.unregisterReceiver(adapterReceiver) }
        bridge = null
    }

    private val adapterReceiver = object : BroadcastReceiver() {
        override fun onReceive(c: Context, intent: Intent) {
            val state = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR)
            bridge?.onAdapterChanged(state == BluetoothAdapter.STATE_ON)
        }
    }

    private inline fun guarded(what: String, block: () -> Unit): String = try {
        block(); ""
    } catch (e: SecurityException) {
        Log.w(TAG, "$what: permission denied", e); "permission denied"
    } catch (e: Exception) {
        Log.w(TAG, "$what failed", e); e.message ?: e.javaClass.simpleName
    }

    // ── Peripheral role ─────────────────────────────────────────────────

    override fun startGattServer(): String = guarded("startGattServer") {
        val m = manager ?: error("no Bluetooth")
        val s = m.openGattServer(context, serverCallback) ?: error("openGattServer failed")
        val service = BluetoothGattService(SERVICE_UUID, BluetoothGattService.SERVICE_TYPE_PRIMARY)
        val rx = BluetoothGattCharacteristic(
            RX_UUID,
            BluetoothGattCharacteristic.PROPERTY_WRITE or BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
            BluetoothGattCharacteristic.PERMISSION_WRITE,
        )
        val txc = BluetoothGattCharacteristic(
            TX_UUID,
            BluetoothGattCharacteristic.PROPERTY_NOTIFY,
            BluetoothGattCharacteristic.PERMISSION_READ,
        )
        txc.addDescriptor(
            BluetoothGattDescriptor(
                CCCD_UUID,
                BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE,
            ),
        )
        service.addCharacteristic(rx)
        service.addCharacteristic(txc)
        if (!s.addService(service)) error("addService failed")
        server = s
        tx = txc
    }

    private val serverCallback = object : BluetoothGattServerCallback() {
        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
            if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                serverMtu.remove(device.address)
                peripheralLinks.remove(device.address)?.let { id ->
                    links.remove(id)
                    bridge?.onLinkClosed(id)
                }
            }
        }

        override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
            serverMtu[device.address] = mtu
            peripheralLinks[device.address]?.let { links[it]?.mtu = mtu }
        }

        override fun onDescriptorWriteRequest(
            device: BluetoothDevice, requestId: Int, descriptor: BluetoothGattDescriptor,
            preparedWrite: Boolean, responseNeeded: Boolean, offset: Int, value: ByteArray,
        ) {
            val ok = descriptor.uuid == CCCD_UUID && descriptor.characteristic.uuid == TX_UUID
            if (responseNeeded) {
                server?.sendResponse(
                    device, requestId,
                    if (ok) BluetoothGatt.GATT_SUCCESS else BluetoothGatt.GATT_FAILURE, offset, null,
                )
            }
            if (!ok) return
            val enable = value.contentEquals(BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)
            val b = bridge ?: return
            if (enable && !peripheralLinks.containsKey(device.address)) {
                val mtu = serverMtu[device.address] ?: 23
                val id = b.onCentralSubscribed(device.address, (mtu - ATT_OVERHEAD).toUInt())
                val link = Link(id, device, null).also { it.mtu = mtu }
                links[id] = link
                peripheralLinks[device.address] = id
            } else if (!enable) {
                peripheralLinks.remove(device.address)?.let { id ->
                    links.remove(id)
                    b.onLinkClosed(id)
                }
            }
        }

        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice, requestId: Int, characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean, responseNeeded: Boolean, offset: Int, value: ByteArray,
        ) {
            val ok = characteristic.uuid == RX_UUID && !preparedWrite && offset == 0
            if (responseNeeded) {
                server?.sendResponse(
                    device, requestId,
                    if (ok) BluetoothGatt.GATT_SUCCESS else BluetoothGatt.GATT_FAILURE, offset, null,
                )
            }
            if (!ok) return
            peripheralLinks[device.address]?.let { bridge?.onPacket(it, value) }
        }

        override fun onNotificationSent(device: BluetoothDevice, status: Int) {
            val id = peripheralLinks[device.address] ?: return
            links[id]?.busy?.set(false)
            bridge?.onReady(id)
        }
    }

    override fun setAdvertising(adv: FfiBleAdvertisement?): String = guarded("setAdvertising") {
        val advertiser = adapter?.bluetoothLeAdvertiser ?: error("advertising unsupported")
        advertiser.stopAdvertising(advertiseCallback)
        if (adv == null) return@guarded
        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(
                when (adv.mode) {
                    FfiRadioMode.LOW_LATENCY -> AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY
                    FfiRadioMode.BALANCED -> AdvertiseSettings.ADVERTISE_MODE_BALANCED
                    FfiRadioMode.LOW_POWER -> AdvertiseSettings.ADVERTISE_MODE_LOW_POWER
                },
            )
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
            .setConnectable(true)
            .build()
        val data = AdvertiseData.Builder()
            .addServiceUuid(ParcelUuid.fromString(adv.serviceUuid))
            .setIncludeDeviceName(false)
            .build()
        // The rotating tag goes in the scan response as a second 128-bit UUID.
        val scanResponse = AdvertiseData.Builder()
            .addServiceUuid(ParcelUuid.fromString(adv.tagUuid))
            .setIncludeDeviceName(false)
            .build()
        advertiser.startAdvertising(settings, data, scanResponse, advertiseCallback)
    }

    private val advertiseCallback = object : AdvertiseCallback() {
        override fun onStartFailure(errorCode: Int) {
            Log.w(TAG, "advertising failed: $errorCode")
        }
    }

    // ── Central role ────────────────────────────────────────────────────

    override fun setScanning(scan: FfiBleScan?): String = guarded("setScanning") {
        val scanner = adapter?.bluetoothLeScanner ?: error("scanning unsupported")
        scanner.stopScan(scanCallback)
        if (scan == null) return@guarded
        val filter = ScanFilter.Builder().setServiceUuid(ParcelUuid.fromString(scan.serviceUuid)).build()
        val settings = ScanSettings.Builder()
            .setScanMode(
                when (scan.mode) {
                    FfiRadioMode.LOW_LATENCY -> ScanSettings.SCAN_MODE_LOW_LATENCY
                    FfiRadioMode.BALANCED -> ScanSettings.SCAN_MODE_BALANCED
                    FfiRadioMode.LOW_POWER -> ScanSettings.SCAN_MODE_LOW_POWER
                },
            )
            .build()
        scanner.startScan(listOf(filter), settings, scanCallback)
    }

    private val scanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            val record = result.scanRecord ?: return
            val uuids = record.serviceUuids?.map { it.uuid.toString() } ?: emptyList()
            val serviceData = record.getServiceData(ParcelUuid(SERVICE_UUID))
            bridge?.onDiscovered(result.device.address, uuids, serviceData, result.rssi.toShort())
        }

        override fun onBatchScanResults(results: MutableList<ScanResult>) {
            results.forEach { onScanResult(ScanSettings.CALLBACK_TYPE_ALL_MATCHES, it) }
        }

        override fun onScanFailed(errorCode: Int) {
            Log.w(TAG, "scan failed: $errorCode")
        }
    }

    override fun connect(device: String, linkId: ULong): String = guarded("connect") {
        val a = adapter ?: error("no Bluetooth")
        val remote = a.getRemoteDevice(device)
        val gatt = remote.connectGatt(context, false, CentralCallback(linkId), BluetoothDevice.TRANSPORT_LE)
            ?: error("connectGatt failed")
        links[linkId] = Link(linkId, remote, gatt)
    }

    private inner class CentralCallback(private val id: ULong) : BluetoothGattCallback() {
        private fun fail(gatt: BluetoothGatt, why: String) {
            links.remove(id)
            runCatching { gatt.close() }
            bridge?.onConnectFailed(id, why)
        }

        override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
            when {
                newState == BluetoothProfile.STATE_CONNECTED && status == BluetoothGatt.GATT_SUCCESS ->
                    if (!gatt.requestMtu(MAX_MTU)) gatt.discoverServices()
                newState == BluetoothProfile.STATE_DISCONNECTED -> {
                    val wasOpen = links.remove(id)?.rx != null
                    runCatching { gatt.close() }
                    if (wasOpen) bridge?.onLinkClosed(id) else bridge?.onConnectFailed(id, "status $status")
                }
            }
        }

        override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
            links[id]?.mtu = if (status == BluetoothGatt.GATT_SUCCESS) mtu else 23
            if (!gatt.discoverServices()) fail(gatt, "discoverServices failed")
        }

        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
            val service = gatt.getService(SERVICE_UUID) ?: return fail(gatt, "no Tacit service")
            val rx = service.getCharacteristic(RX_UUID) ?: return fail(gatt, "no RX")
            val txc = service.getCharacteristic(TX_UUID) ?: return fail(gatt, "no TX")
            val cccd = txc.getDescriptor(CCCD_UUID) ?: return fail(gatt, "no CCCD")
            links[id]?.rx = rx
            gatt.setCharacteristicNotification(txc, true)
            val ok = if (Build.VERSION.SDK_INT >= 33) {
                gatt.writeDescriptor(cccd, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE) ==
                    BluetoothStatusCodes.SUCCESS
            } else {
                @Suppress("DEPRECATION")
                cccd.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
                @Suppress("DEPRECATION")
                gatt.writeDescriptor(cccd)
            }
            if (!ok) fail(gatt, "CCCD write failed")
        }

        override fun onDescriptorWrite(gatt: BluetoothGatt, descriptor: BluetoothGattDescriptor, status: Int) {
            if (status != BluetoothGatt.GATT_SUCCESS) return fail(gatt, "subscribe failed: $status")
            val mtu = links[id]?.mtu ?: 23
            bridge?.onLinkOpened(id, (mtu - ATT_OVERHEAD).toUInt())
        }

        @Deprecated("Android < 13 callback")
        override fun onCharacteristicChanged(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic) {
            @Suppress("DEPRECATION")
            val value = characteristic.value ?: return
            if (characteristic.uuid == TX_UUID) bridge?.onPacket(id, value.copyOf())
        }

        override fun onCharacteristicChanged(
            gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, value: ByteArray,
        ) {
            if (characteristic.uuid == TX_UUID) bridge?.onPacket(id, value)
        }

        override fun onCharacteristicWrite(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, status: Int) {
            links[id]?.busy?.set(false)
            bridge?.onReady(id)
        }
    }

    // ── Both roles ──────────────────────────────────────────────────────

    override fun sendPacket(linkId: ULong, packet: ByteArray): Boolean {
        val link = links[linkId] ?: return false
        if (!link.busy.compareAndSet(false, true)) return false
        val sent = try {
            val gatt = link.gatt
            if (gatt != null) {
                val rx = link.rx ?: return false.also { link.busy.set(false) }
                if (Build.VERSION.SDK_INT >= 33) {
                    gatt.writeCharacteristic(rx, packet, BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE) ==
                        BluetoothStatusCodes.SUCCESS
                } else {
                    @Suppress("DEPRECATION")
                    rx.writeType = BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
                    @Suppress("DEPRECATION")
                    rx.value = packet
                    @Suppress("DEPRECATION")
                    gatt.writeCharacteristic(rx)
                }
            } else {
                val s = server ?: return false.also { link.busy.set(false) }
                val t = tx ?: return false.also { link.busy.set(false) }
                if (Build.VERSION.SDK_INT >= 33) {
                    s.notifyCharacteristicChanged(link.device, t, false, packet) == BluetoothStatusCodes.SUCCESS
                } else {
                    @Suppress("DEPRECATION")
                    t.value = packet
                    @Suppress("DEPRECATION")
                    s.notifyCharacteristicChanged(link.device, t, false)
                }
            }
        } catch (e: SecurityException) {
            false
        }
        if (!sent) link.busy.set(false)
        return sent
    }

    override fun closeLink(linkId: ULong) {
        val link = links.remove(linkId) ?: return
        try {
            val gatt = link.gatt
            if (gatt != null) {
                gatt.disconnect()
                gatt.close()
            } else {
                peripheralLinks.remove(link.device.address)
                server?.cancelConnection(link.device)
            }
        } catch (e: SecurityException) {
            Log.w(TAG, "closeLink: permission denied", e)
        }
    }

    override fun stop() {
        guarded("stop") {
            adapter?.bluetoothLeAdvertiser?.stopAdvertising(advertiseCallback)
            adapter?.bluetoothLeScanner?.stopScan(scanCallback)
            links.keys.toList().forEach { closeLink(it) }
            server?.close()
            server = null
            tx = null
        }
    }
}
