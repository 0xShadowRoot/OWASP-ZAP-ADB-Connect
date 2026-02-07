Complete Development Paln

Phase 1: Core Architecture & Environment
Modular Design: Use the zap-extensions repository structure. Separate the ADB Bridge (logic for process execution), Certificate Service (OpenSSL/BouncyCastle logic), and ZAP Extension UI (Swing components).

Tech Stack: Java 17+, Gradle (Kotlin DSL), and the ZAP core API.

Phase 2: Implementation of Enriched Features
Zero-Config Root CA Integration: Instead of manual downloads, use ZAP’s internal Network API to fetch the active Root CA.

Intelligent Device Discovery: Implement a background observer that monitors ADB for new device connections and updates the ZAP UI in real-time.

Multi-Version Injection Engine:

Android <14: standard /system mount.

Android 14+: APEX overlay logic using tmpfs and nsenter.

Safety & Debugging: Integrated diagnostic console within the add-on that captures the standard output and error streams of all ADB commands.

Phase 3: Edge Case Handling Logic
Root Detection: Verify su binary existence and permissions before enabling advanced injection options.

Port Check: Check if the designated proxy port (e.g., 8080) is actually being used by ZAP before pushing settings to the device.

Process Re-Entry: For "Live Injection," implement a loop to re-apply mounts if target app processes are restarted.