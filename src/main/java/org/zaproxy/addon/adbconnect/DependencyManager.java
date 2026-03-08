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

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.util.ArrayList;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.view.View;
import org.zaproxy.addon.network.ExtensionNetwork;
import org.zaproxy.addon.network.server.ServerInfo;

public class DependencyManager {
    private final boolean isWindows =
            System.getProperty("os.name").toLowerCase().startsWith("windows");
    private String adbResolvedPath = "adb";

    public DependencyManager() {
        resolveAdbPath();
    }

    private void resolveAdbPath() {
        String defaultMacPath =
                System.getProperty("user.home") + "/Library/Android/sdk/platform-tools/adb";
        if (new File(defaultMacPath).exists()) {
            adbResolvedPath = defaultMacPath;
        } else if (new File("/opt/homebrew/bin/adb").exists()) {
            adbResolvedPath = "/opt/homebrew/bin/adb";
        }
    }

    public DependencyStatus validateAll() {
        int zapPort = 8080;
        ExtensionNetwork extNet =
                Control.getSingleton().getExtensionLoader().getExtension(ExtensionNetwork.class);
        if (extNet != null) {
            ServerInfo info = extNet.getMainProxyServerInfo();
            if (info != null) zapPort = info.getPort();
        }
        return new DependencyStatus(
                true, new ArrayList<>(), new ArrayList<>(), "macOS", "zsh", zapPort);
    }

    public String executeCommand(String command) {
        String finalCommand =
                command.startsWith("adb") ? adbResolvedPath + command.substring(3) : command;
        if (View.getSingleton() != null) {
            View.getSingleton().getOutputPanel().append("[SHELL EXEC] " + finalCommand + "\n");
        }

        StringBuilder output = new StringBuilder();
        Process p = null;
        try {
            ProcessBuilder pb =
                    isWindows
                            ? new ProcessBuilder("cmd.exe", "/c", finalCommand)
                            : new ProcessBuilder("/bin/sh", "-c", finalCommand);
            pb.redirectErrorStream(true);
            p = pb.start();

            try (BufferedReader reader =
                    new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    output.append(line).append("\n");
                    if (View.getSingleton() != null) {
                        View.getSingleton().getOutputPanel().append("  [STDOUT] " + line + "\n");
                    }
                }
            }
            p.waitFor();
        } catch (Exception e) {
            if (View.getSingleton() != null)
                View.getSingleton().getOutputPanel().append("  [ERROR] " + e.getMessage() + "\n");
        } finally {
            if (p != null) p.destroy(); // Ensure process is killed
        }
        return output.toString().trim();
    }
}
