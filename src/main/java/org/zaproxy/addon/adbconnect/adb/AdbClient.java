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

import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.function.Supplier;

/** Device level ADB operations built on top of {@link AdbExecutor}. */
public class AdbClient {

    /** Minimum time given to {@code su}, which might wait for the user to grant access. */
    private static final Duration SU_TIMEOUT = Duration.ofSeconds(30);

    private final AdbExecutor executor;
    private final Supplier<Duration> timeoutSupplier;

    public AdbClient(AdbExecutor executor, Supplier<Duration> timeoutSupplier) {
        this.executor = Objects.requireNonNull(executor);
        this.timeoutSupplier = Objects.requireNonNull(timeoutSupplier);
    }

    public AdbExecutor getExecutor() {
        return executor;
    }

    private Duration timeout() {
        return timeoutSupplier.get();
    }

    private Duration suTimeout() {
        Duration timeout = timeout();
        return timeout.compareTo(SU_TIMEOUT) < 0 ? SU_TIMEOUT : timeout;
    }

    /**
     * Gets the devices known to ADB, starting the ADB server if needed.
     *
     * @return the devices, never {@code null}.
     * @throws AdbException if an error occurred while running {@code adb}.
     */
    public List<AdbDevice> listDevices() throws AdbException {
        executor.startServer(timeout());
        CommandResult result = executor.run(null, timeout(), "devices", "-l");
        if (!result.isSuccess()) {
            throw new AdbException("Failed to list devices: " + result.getOutput());
        }
        return AdbDevice.parse(result.getOutput());
    }

    /**
     * Runs a command in the device shell, as the {@code shell} user.
     *
     * @param serial the serial of the device.
     * @param deviceCommand the command, interpreted by the device shell.
     * @return the result.
     * @throws AdbException if an error occurred while running {@code adb}.
     */
    public CommandResult shell(String serial, String deviceCommand) throws AdbException {
        return shell(serial, deviceCommand, timeout());
    }

    public CommandResult shell(String serial, String deviceCommand, Duration timeout)
            throws AdbException {
        return executor.run(serial, timeout, "shell", deviceCommand);
    }

    /**
     * Runs a command in the device shell as root.
     *
     * @param serial the serial of the device.
     * @param rootMethod how to obtain root.
     * @param deviceCommand the command, interpreted by the device shell.
     * @return the result.
     * @throws AdbException if an error occurred while running {@code adb} or if there's no root.
     */
    public CommandResult rootShell(String serial, RootMethod rootMethod, String deviceCommand)
            throws AdbException {
        if (!rootMethod.isRoot()) {
            throw new AdbException("Root access is required but not available on " + serial);
        }
        return shell(serial, rootMethod.wrap(deviceCommand), suTimeout());
    }

    /**
     * Gets a system property of the device.
     *
     * @param serial the serial of the device.
     * @param name the name of the property.
     * @return the value, empty if not set.
     * @throws AdbException if an error occurred while running {@code adb}.
     */
    public String getProp(String serial, String name) throws AdbException {
        CommandResult result = shell(serial, "getprop " + ShellQuote.quote(name));
        return result.isSuccess() ? result.getOutput().trim() : "";
    }

    /**
     * Gets the API level of the device.
     *
     * @param serial the serial of the device.
     * @return the API level, or {@code -1} if not known.
     * @throws AdbException if an error occurred while running {@code adb}.
     */
    public int getSdkLevel(String serial) throws AdbException {
        try {
            return Integer.parseInt(getProp(serial, "ro.build.version.sdk"));
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /**
     * Detects how root can be obtained on the device.
     *
     * @param serial the serial of the device.
     * @return the root method, {@link RootMethod#NONE} if not rooted.
     * @throws AdbException if an error occurred while running {@code adb}.
     */
    public RootMethod detectRoot(String serial) throws AdbException {
        CommandResult result = shell(serial, "id -u");
        if (result.isSuccess() && "0".equals(result.getOutput().trim())) {
            return RootMethod.ADB_ROOT;
        }
        result = shell(serial, "su -c id", suTimeout());
        if (result.getOutput().contains("uid=0")) {
            return RootMethod.SU_C;
        }
        result = shell(serial, "su 0 id", suTimeout());
        if (result.getOutput().contains("uid=0")) {
            return RootMethod.SU_UID;
        }
        return RootMethod.NONE;
    }

    /**
     * Copies a local file to the device.
     *
     * @param serial the serial of the device.
     * @param local the local file.
     * @param remote the destination path on the device.
     * @throws AdbException if an error occurred or the copy failed.
     */
    public void push(String serial, Path local, String remote) throws AdbException {
        CommandResult result =
                executor.run(serial, timeout(), "push", local.toAbsolutePath().toString(), remote);
        if (!result.isSuccess()) {
            throw new AdbException("Failed to push file to " + remote + ": " + result.getOutput());
        }
    }

    /**
     * Forwards connections to a port on the device to a port on this host ({@code adb reverse}).
     *
     * @param serial the serial of the device.
     * @param devicePort the port on the device.
     * @param hostPort the port on this host.
     * @throws AdbException if an error occurred or the command failed.
     */
    public void reverse(String serial, int devicePort, int hostPort) throws AdbException {
        CommandResult result =
                executor.run(serial, timeout(), "reverse", "tcp:" + devicePort, "tcp:" + hostPort);
        if (!result.isSuccess()) {
            throw new AdbException("adb reverse failed: " + result.getOutput());
        }
    }

    /**
     * Removes a reverse forwarding, ignoring errors (e.g. if it does not exist).
     *
     * @param serial the serial of the device.
     * @param devicePort the port on the device.
     * @return {@code true} if removed, {@code false} otherwise.
     * @throws AdbException if {@code adb} could not be executed.
     */
    public boolean removeReverse(String serial, int devicePort) throws AdbException {
        return executor.run(serial, timeout(), "reverse", "--remove", "tcp:" + devicePort)
                .isSuccess();
    }
}
