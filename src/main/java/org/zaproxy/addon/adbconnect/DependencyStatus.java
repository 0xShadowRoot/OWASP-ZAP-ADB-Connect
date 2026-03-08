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

import java.util.List;

public class DependencyStatus {
    private final boolean success;
    private final List<String> missing;
    private final List<String> fixes;
    private final String osInfo;
    private final String shell;
    private final int zapPort; // Field must exist

    public DependencyStatus(
            boolean success,
            List<String> missing,
            List<String> fixes,
            String osInfo,
            String shell,
            int zapPort) {
        this.success = success;
        this.missing = missing;
        this.fixes = fixes;
        this.osInfo = osInfo;
        this.shell = shell;
        this.zapPort = zapPort;
    }

    public boolean isSuccess() {
        return success;
    }

    public int getZapPort() { // This method resolves the "cannot find symbol" error
        return zapPort;
    }

    @Override
    public String toString() {
        return String.format("[ADB] Status: %b | Port: %d | OS: %s", success, zapPort, osInfo);
    }
}
