/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.zaproxy.addon.adbconnect;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class ADBDeviceManager {
    private DependencyManager depManager;
    private static final Pattern DEVICE_PATTERN = Pattern.compile("^(\\S+)\\s+device\\b");

    public ADBDeviceManager(DependencyManager depManager) {
        this.depManager = depManager;
    }

    public List<String> getDevices() {
        List<String> devices = new ArrayList<>();
        String output = depManager.executeCommand("adb devices");
        String[] lines = output.split("\\r?\\n");
        for (String line : lines) {
            Matcher matcher = DEVICE_PATTERN.matcher(line.trim());
            if (matcher.find()) {
                devices.add(matcher.group(1));
            }
        }
        return devices;
    }

    public boolean hasRootAccess(String serial) {
        String output = depManager.executeCommand("adb -s " + serial + " shell \"su -c id; exit\"");
        return output.contains("uid=0");
    }

    public void setProxy(String serial, String host, int port) {
        depManager.executeCommand(
                String.format("adb -s %s shell \"su -c 'setenforce 0'; exit\"", serial));
        depManager.executeCommand(
                String.format(
                        "adb -s %s shell \"su -c 'settings put global http_proxy %s:%d'; exit\"",
                        serial, host, port));
        depManager.executeCommand(
                String.format(
                        "adb -s %s shell \"su -c 'settings put global global_http_proxy_host %s'; exit\"",
                        serial, host));
        depManager.executeCommand(
                String.format(
                        "adb -s %s shell \"su -c 'settings put global global_http_proxy_port %d'; exit\"",
                        serial, port));
        depManager.executeCommand(
                String.format(
                        "adb -s %s shell \"su -c 'am broadcast -a android.intent.action.PROXY_CHANGE'; exit\"",
                        serial));
    }

    /** Injects the ZAP Certificate into the System Trust Store using a RAM Overlay. */
    public void injectCertificate(String serial, int zapPort) {
        String deviceTmp = "/data/local/tmp";
        String certUrl = "http://10.0.2.2:" + zapPort + "/cert";

        // 1. Download and format certificate on the device via curl [cite: 41, 47]
        depManager.executeCommand(
                String.format(
                        "adb -s %s shell \"curl -s %s -o %s/zap.der\"",
                        serial, certUrl, deviceTmp));

        // 2. Generate the OpenSSL hash and rename (simplified for this example, usually requires
        // openssl)
        // For ZAP, the common hash is often c8750f0d.0 or similar.
        // We will use a script block to perform the 'Live Injection'[cite: 71, 103].
        String script =
                "setenforce 0; "
                        + "SDK=$(getprop ro.build.version.sdk); "
                        + "if [ \"$SDK\" -ge 34 ]; then TARGET='/apex/com.android.conscrypt/cacerts'; else TARGET='/system/etc/security/cacerts'; fi; "
                        + "mkdir -p /data/local/tmp/certs; "
                        + "mount -t tmpfs tmpfs /data/local/tmp/certs; "
                        + "cp $TARGET/* /data/local/tmp/certs/; "
                        + "openssl x509 -inform DER -in /data/local/tmp/zap.der -out /data/local/tmp/zap.pem; "
                        + "HASH=$(openssl x509 -inform PEM -subject_hash_old -in /data/local/tmp/zap.pem | head -1); "
                        + "cp /data/local/tmp/zap.pem /data/local/tmp/certs/$HASH.0; "
                        + "chown 0:0 /data/local/tmp/certs/*; chmod 644 /data/local/tmp/certs/*; "
                        + "chcon u:object_r:system_file:s0 /data/local/tmp/certs/*; "
                        + "mount --bind /data/local/tmp/certs $TARGET; "
                        + "echo \"INJECTED_$HASH\"";

        depManager.executeCommand(
                String.format("adb -s %s shell \"su -c '%s'; exit\"", serial, script));
    }

    public void clearProxy(String serial) {
        depManager.executeCommand(
                String.format(
                        "adb -s %s shell \"su -c 'settings delete global http_proxy'; exit\"",
                        serial));
        depManager.executeCommand(
                String.format(
                        "adb -s %s shell \"su -c 'settings delete global global_http_proxy_host'; exit\"",
                        serial));
        depManager.executeCommand(
                String.format(
                        "adb -s %s shell \"su -c 'settings delete global global_http_proxy_port'; exit\"",
                        serial));
        depManager.executeCommand(
                String.format(
                        "adb -s %s shell \"su -c 'settings put global http_proxy :0'; exit\"",
                        serial));
        depManager.executeCommand(
                String.format(
                        "adb -s %s shell \"su -c 'umount -l /system/etc/security/cacerts'; exit\"",
                        serial));
        depManager.executeCommand(
                String.format(
                        "adb -s %s shell \"su -c 'umount -l /apex/com.android.conscrypt/cacerts'; exit\"",
                        serial));
        depManager.executeCommand(
                String.format(
                        "adb -s %s shell \"su -c 'am broadcast -a android.intent.action.PROXY_CHANGE'; exit\"",
                        serial));
        depManager.executeCommand(
                String.format(
                        "adb -s %s shell \"su -c 'am force-stop com.android.chrome'; exit\"",
                        serial));
    }
}
