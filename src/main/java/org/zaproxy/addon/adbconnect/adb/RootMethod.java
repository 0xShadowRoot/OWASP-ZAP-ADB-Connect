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

import java.util.Locale;

/** How root privileges are obtained on a device. */
public enum RootMethod {

    /** {@code adbd} already runs as root (e.g. after {@code adb root} on userdebug builds). */
    ADB_ROOT,

    /** A {@code su} that accepts {@code su -c <command>} (Magisk, KernelSU, SuperSU). */
    SU_C,

    /** The AOSP/emulator {@code su} that accepts {@code su 0 <command...>}. */
    SU_UID,

    /** No root access available. */
    NONE;

    /**
     * Wraps the given device shell command so that it runs as root.
     *
     * @param command the command, already quoted as needed for the device shell.
     * @return the command to pass to {@code adb shell}.
     * @throws IllegalStateException if this is {@link #NONE}.
     */
    public String wrap(String command) {
        switch (this) {
            case ADB_ROOT:
                return command;
            case SU_C:
                return "su -c " + ShellQuote.quote(command);
            case SU_UID:
                return "su 0 sh -c " + ShellQuote.quote(command);
            default:
                throw new IllegalStateException("No root access available.");
        }
    }

    public boolean isRoot() {
        return this != NONE;
    }

    public String getDisplayName() {
        switch (this) {
            case ADB_ROOT:
                return "adb root";
            case SU_C:
                return "su -c";
            case SU_UID:
                return "su 0";
            default:
                return name().toLowerCase(Locale.ROOT);
        }
    }
}
