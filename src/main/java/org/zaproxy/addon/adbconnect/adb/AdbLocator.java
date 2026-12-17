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
package org.zaproxy.addon.adbconnect.adb;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Predicate;

/** Finds the {@code adb} executable on Windows, macOS and Linux. */
public class AdbLocator {

    private final Map<String, String> env;
    private final String osName;
    private final String userHome;
    private final Predicate<Path> executable;

    public AdbLocator() {
        this(
                System.getenv(),
                System.getProperty("os.name", ""),
                System.getProperty("user.home", ""),
                p -> Files.isRegularFile(p) && Files.isExecutable(p));
    }

    AdbLocator(
            Map<String, String> env, String osName, String userHome, Predicate<Path> executable) {
        this.env = env;
        this.osName = osName.toLowerCase(Locale.ROOT);
        this.userHome = userHome;
        this.executable = executable;
    }

    private boolean isWindows() {
        return osName.startsWith("windows");
    }

    private boolean isMac() {
        return osName.startsWith("mac");
    }

    private String adbFileName() {
        return isWindows() ? "adb.exe" : "adb";
    }

    /**
     * Resolves the {@code adb} executable to use.
     *
     * @param configuredPath the path configured by the user, might be {@code null} or empty to
     *     auto-detect.
     * @return the path (or command name) of {@code adb}, never {@code null}.
     */
    public String resolve(String configuredPath) {
        if (configuredPath != null && !configuredPath.isBlank()) {
            return configuredPath.trim();
        }
        for (Path candidate : getCandidates()) {
            if (executable.test(candidate)) {
                return candidate.toString();
            }
        }
        return "adb";
    }

    List<Path> getCandidates() {
        List<Path> candidates = new ArrayList<>();
        String adb = adbFileName();

        addSdkCandidate(candidates, env.get("ANDROID_HOME"), adb);
        addSdkCandidate(candidates, env.get("ANDROID_SDK_ROOT"), adb);

        if (isWindows()) {
            addSdkCandidate(candidates, join(env.get("LOCALAPPDATA"), "Android", "Sdk"), adb);
        } else if (isMac()) {
            addSdkCandidate(candidates, join(userHome, "Library", "Android", "sdk"), adb);
            candidates.add(Paths.get("/opt/homebrew/bin", adb));
            candidates.add(Paths.get("/usr/local/bin", adb));
        } else {
            addSdkCandidate(candidates, join(userHome, "Android", "Sdk"), adb);
            candidates.add(Paths.get("/usr/bin", adb));
            candidates.add(Paths.get("/usr/local/bin", adb));
        }

        String path = env.get("PATH");
        if (path != null) {
            for (String dir : path.split(File.pathSeparator)) {
                if (!dir.isBlank()) {
                    candidates.add(Paths.get(dir, adb));
                }
            }
        }
        return candidates;
    }

    private static void addSdkCandidate(List<Path> candidates, String sdkDir, String adb) {
        if (sdkDir != null && !sdkDir.isBlank()) {
            candidates.add(Paths.get(sdkDir, "platform-tools", adb));
        }
    }

    private static String join(String base, String... more) {
        if (base == null || base.isBlank()) {
            return null;
        }
        return Paths.get(base, more).toString();
    }
}
