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

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** A device as reported by {@code adb devices -l}. */
public final class AdbDevice {

    /** The state reported by ADB for a device that is online and authorised. */
    public static final String STATE_DEVICE = "device";

    private static final String NO_PERMISSIONS = "no permissions";
    private static final Pattern MODEL_PATTERN = Pattern.compile("\\bmodel:(\\S+)");
    private static final Pattern WHITESPACE = Pattern.compile("\\s+");

    private final String serial;
    private final String state;
    private final String model;

    public AdbDevice(String serial, String state, String model) {
        this.serial = Objects.requireNonNull(serial);
        this.state = state == null ? "" : state;
        this.model = model == null ? "" : model;
    }

    public String getSerial() {
        return serial;
    }

    public String getState() {
        return state;
    }

    public String getModel() {
        return model;
    }

    /**
     * Tells whether or not the device is online and authorised, that is, usable for commands.
     *
     * @return {@code true} if the device is ready, {@code false} otherwise.
     */
    public boolean isReady() {
        return STATE_DEVICE.equals(state);
    }

    /**
     * Parses the output of {@code adb devices -l} (or {@code adb devices}).
     *
     * @param output the output of the command.
     * @return the devices, never {@code null}.
     */
    public static List<AdbDevice> parse(String output) {
        if (output == null || output.isBlank()) {
            return Collections.emptyList();
        }
        List<AdbDevice> devices = new ArrayList<>();
        for (String rawLine : output.split("\\r?\\n")) {
            String line = rawLine.trim();
            if (line.isEmpty()
                    || line.startsWith("*")
                    || line.startsWith("List of devices")
                    || line.startsWith("adb ")) {
                continue;
            }
            String[] parts = WHITESPACE.split(line, 2);
            if (parts.length < 2) {
                continue;
            }
            String serial = parts[0];
            String rest = parts[1].trim();
            String state;
            if (rest.startsWith(NO_PERMISSIONS)) {
                state = NO_PERMISSIONS;
            } else {
                state = WHITESPACE.split(rest, 2)[0];
            }
            Matcher matcher = MODEL_PATTERN.matcher(rest);
            String model = matcher.find() ? matcher.group(1) : "";
            devices.add(new AdbDevice(serial, state, model));
        }
        return devices;
    }

    @Override
    public int hashCode() {
        return Objects.hash(serial, state, model);
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) {
            return true;
        }
        if (!(obj instanceof AdbDevice)) {
            return false;
        }
        AdbDevice other = (AdbDevice) obj;
        return serial.equals(other.serial)
                && state.equals(other.state)
                && model.equals(other.model);
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder();
        if (!model.isEmpty()) {
            sb.append(model).append(" (").append(serial).append(')');
        } else {
            sb.append(serial);
        }
        if (!isReady()) {
            sb.append(" [").append(state).append(']');
        }
        return sb.toString();
    }
}
