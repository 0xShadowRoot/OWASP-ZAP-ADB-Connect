# Changelog
All notable changes to this add-on will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## Unreleased

### Added
- First version.
- ADB Connect panel to list devices, check them, set/clear the device proxy and inject/remove the ZAP Root CA certificate.
- System CA injection through a tmpfs overlay, including the Android 14+ Conscrypt APEX trust store (propagated to Zygote and running apps with `nsenter`).
- Proxy setup through `adb reverse` (default) or a configurable host.
- Options to configure the `adb` executable (auto-detected on Windows, macOS and Linux), proxy mode and command timeout.
- "Open URL on Android Device" context menu item.
- `adbConnect` API (views `devices`, `deviceInfo`; actions `setProxy`, `clearProxy`, `injectCertificate`, `removeCertificate`, `openUrl`).
