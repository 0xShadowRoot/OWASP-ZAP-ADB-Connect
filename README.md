<img src="src/main/javahelp/org/zaproxy/addon/adbconnect/resources/help/contents/images/adbconnect-logo.png" align="right" width="96">

# ADB Connect – ZAP add-on

A [ZAP](https://www.zaproxy.org/) add-on that prepares Android devices and emulators for interception over ADB:

- **Set Proxy** – points the device's global HTTP proxy at ZAP (via `adb reverse` by default, so it works for emulators and USB devices without exposing ZAP on the network).
- **Inject CA Cert** – installs the ZAP Root CA into the **system** trust store of rooted devices, including the **Android 14+ Conscrypt APEX** store, without modifying `/system` or disabling SELinux. Lasts until reboot.
- **Check Device** – Android version, root method, trust store type, current proxy, whether the ZAP CA is installed.
- **Open URL on Android Device** – context menu on any HTTP message.
- **API** (`adbConnect`) – automate all of the above, e.g. in daemon mode / CI.

## Requirements

- ZAP 2.17.0 or later.
- Android SDK platform-tools (`adb`), auto-detected or configured in *Options > ADB Connect*.
- For certificate injection: root (`adb root` on non-Play emulator images, or Magisk/KernelSU `su`).

## Usage

1. Start an emulator or connect a device with USB debugging enabled.
2. Open the **ADB Connect** tab at the bottom of ZAP, click **Refresh** and select the device.
3. Click **Set Proxy**, then **Inject CA Cert**.
4. Restart the target app. When done, use **Clear Proxy** / **Remove CA Cert** (or reboot).

Via the API (serial optional when only one device is connected):

```bash
curl "http://localhost:8080/JSON/adbConnect/action/setProxy/?apikey=$KEY"
curl "http://localhost:8080/JSON/adbConnect/action/injectCertificate/?apikey=$KEY"
curl "http://localhost:8080/JSON/adbConnect/view/deviceInfo/?apikey=$KEY"
```

## How the injection works

The ZAP Root CA is read from the Network add-on and named `<subject_hash_old>.0` (computed in Java, so OpenSSL is not needed on the host or device). The certificate and [`inject-ca.sh`](src/main/resources/org/zaproxy/addon/adbconnect/resources/inject-ca.sh) are pushed to `/data/local/tmp/zap-adbconnect` and run as root:

1. A `tmpfs` with a copy of the current CA store is mounted over `/system/etc/security/cacerts` and the ZAP certificate is added (`root:root`, `644`, `system_file` SELinux context).
2. On Android 14+ the overlay is bind mounted over `/apex/com.android.conscrypt/cacerts` inside the mount namespaces of `zygote`/`zygote64` and every running app, using `nsenter`.

[`remove-ca.sh`](src/main/resources/org/zaproxy/addon/adbconnect/resources/remove-ca.sh) undoes it.

## Building

This add-on is built as part of [zap-extensions](https://github.com/zaproxy/zap-extensions). The directory **must** be named `adbconnect`:

```bash
cd zap-extensions/addOns
git clone https://github.com/0xShadowRoot/OWASP-ZAP-ADB-Connect.git adbconnect
# add "adbconnect" to the addOns list in zap-extensions/settings.gradle.kts
cd ..
./gradlew :addOns:adbconnect:spotlessApply :addOns:adbconnect:test :addOns:adbconnect:jarZapAddOn
```

The add-on is written to `addOns/adbconnect/build/zapAddOn/bin/`. Install it in ZAP with *File > Load Add-on File...*, or use `:addOns:adbconnect:copyZapAddOn` to copy it into a sibling `zaproxy` checkout.

## Layout

```
adbconnect.gradle.kts                       build/manifest (zap-extensions conventions)
src/main/java/org/zaproxy/addon/adbconnect/
  ExtensionAdbConnect.java                  extension entry point (hooks, background executor)
  AdbConnectService.java                    operations, UI independent (GUI, API, daemon)
  AdbConnectApi.java                        ZAP API
  AdbConnectParam.java                      options
  NetworkZapEnvironment.java                ZAP proxy + Root CA via the Network add-on
  adb/                                      adb discovery and execution (no host shell)
  cert/                                     subject_hash_old, PEM, device-side injection
  ui/                                       status panel, options panel, context menu
src/main/resources/.../resources/           Messages.properties, icon, device scripts
src/main/javahelp/.../resources/help/       JavaHelp
src/test/java/                              unit tests
```

## License

Apache License 2.0
