# Android reference host code

Kotlin reference implementations of the two host interfaces Tacit's Android
build needs. They are written against the UniFFI-generated bindings (package
`io.tacit.sdk`, see `crates/tacit-ffi/uniffi.toml`) and the Android SDK
(minSdk 26, compileSdk 34). Copy them into the app module and adapt
logging and permission handling to the app.

| File | Implements | Uses |
|---|---|---|
| `TacitBleHost.kt` | `ForeignBleHost` (driven through `BleHostBridge`) | `BluetoothGattServer`, `BluetoothLeAdvertiser`, `BluetoothLeScanner`, `BluetoothGatt` |
| `TacitSms.kt` | `ForeignSmsHost`, plus `TacitSmsReceiver` | `SmsManager`, a `BroadcastReceiver` |

Generate the bindings with:

```sh
cargo build -p tacit-ffi --features sms
cargo run -p tacit-bindgen -- generate --library target/debug/libtacit_ffi.so --language kotlin \
  --config crates/tacit-ffi/uniffi.toml --out-dir bindings/kotlin
```

## Bluetooth LE

```kotlin
val host = TacitBleHost(context)
val bridge = BleHostBridge(host)
host.attach(bridge)
engine.ffiSetBleHost(bridge)
engine.ffiStartNetwork(
    FfiNetworkConfig(
        listenAddr = "0.0.0.0:0", groupId = groupId,
        relayAddr = null, relayCertDerHex = null, relaySecretHex = null,
        ble = FfiBleConfig(native = false, advertiseMode = FfiRadioMode.LOW_POWER,
                           scanMode = FfiRadioMode.LOW_POWER, maxLinks = 0),
        sms = null,
    ),
)
```

Manifest:

```xml
<uses-feature android:name="android.hardware.bluetooth_le" android:required="false" />
<!-- Android 12+ -->
<uses-permission android:name="android.permission.BLUETOOTH_SCAN"
    android:usesPermissionFlags="neverForLocation" />
<uses-permission android:name="android.permission.BLUETOOTH_CONNECT" />
<uses-permission android:name="android.permission.BLUETOOTH_ADVERTISE" />
<!-- Android 11 and older -->
<uses-permission android:name="android.permission.BLUETOOTH" android:maxSdkVersion="30" />
<uses-permission android:name="android.permission.BLUETOOTH_ADMIN" android:maxSdkVersion="30" />
<uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" android:maxSdkVersion="30" />
```

Request the run-time permissions before enabling BLE. Scanning and
advertising continue in the background only while the app holds a foreground
service (type `connectedDevice`); without one Android stops them shortly
after the app leaves the screen.

## SMS (last resort, off by default)

The library must be built with `--features sms`, and the network started with
`FfiNetworkConfig.sms` set:

```kotlin
TacitSms.engine = engine
engine.ffiSetSmsHost(TacitSmsHost(context))
val sms = FfiSmsConfig(
    encoding = FfiSmsEncoding.DATA, dataPort = 0,
    maxPerHour = 0, maxPerDay = 0, maxPerPeerPerHour = 0, // 0 = defaults (60 / 200 / 40)
    offlineAfterSecs = 0, // 0 = 30 minutes
    peers = listOf(FfiPeerPhone(peerId = otherDevice, number = "+8613800138000")),
)
```

Manifest:

```xml
<uses-feature android:name="android.hardware.telephony" android:required="false" />
<uses-permission android:name="android.permission.SEND_SMS" />
<uses-permission android:name="android.permission.RECEIVE_SMS" />

<receiver android:name="io.tacit.android.TacitSmsReceiver" android:exported="true"
    android:permission="android.permission.BROADCAST_SMS">
    <!-- data SMS on Tacit's port (7464 by default; must match FfiSmsConfig.dataPort) -->
    <intent-filter>
        <action android:name="android.intent.action.DATA_SMS_RECEIVED" />
        <data android:scheme="sms" android:host="*" android:port="7464" />
    </intent-filter>
    <!-- text fallback (FfiSmsEncoding.TEXT) -->
    <intent-filter>
        <action android:name="android.provider.Telephony.SMS_RECEIVED" />
    </intent-filter>
</receiver>
```

Text-fallback SMS also appear in the user's default messaging app; data SMS do
not. Google Play allows `SEND_SMS` / `RECEIVE_SMS` only for apps that qualify
under its SMS permission policy. iOS has no API to send or receive SMS
programmatically, so the SMS path is not available there.
