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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Runs {@code adb} commands.
 *
 * <p>Commands are always executed directly (never through a host shell such as {@code sh -c} or
 * {@code cmd.exe /c}), so arguments are passed verbatim and cannot be used to inject host commands.
 * Each command has a timeout, after which the process is killed.
 */
public class AdbExecutor {

    private static final long READER_JOIN_MILLIS = 2000;

    private final Supplier<String> adbPathSupplier;
    private final Consumer<String> commandLogger;

    /**
     * Constructs an {@code AdbExecutor}.
     *
     * @param adbPathSupplier supplies the path of the {@code adb} executable, called for each
     *     command so that option changes are picked up immediately.
     * @param commandLogger receives a line for each command executed and its output, for
     *     diagnostics.
     */
    public AdbExecutor(Supplier<String> adbPathSupplier, Consumer<String> commandLogger) {
        this.adbPathSupplier = Objects.requireNonNull(adbPathSupplier);
        this.commandLogger = Objects.requireNonNull(commandLogger);
    }

    public String getAdbPath() {
        return adbPathSupplier.get();
    }

    /**
     * Starts the ADB server, if not already running.
     *
     * <p>The server is started with its output discarded, otherwise the forked daemon would keep
     * the output pipe open and the read would only end on timeout.
     *
     * @param timeout the maximum time to wait.
     * @throws AdbException if {@code adb} could not be executed or failed to start the server.
     */
    public void startServer(Duration timeout) throws AdbException {
        String adb = getAdbPath();
        List<String> command = Arrays.asList(adb, "start-server");
        commandLogger.accept("$ " + String.join(" ", command));
        ProcessBuilder pb = new ProcessBuilder(command);
        pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
        pb.redirectError(ProcessBuilder.Redirect.DISCARD);
        Process process = start(pb, adb);
        try {
            if (!process.waitFor(timeout.toMillis(), TimeUnit.MILLISECONDS)) {
                process.destroyForcibly();
                throw new AdbException("Timed out while starting the ADB server.");
            }
            if (process.exitValue() != 0) {
                throw new AdbException(
                        "Failed to start the ADB server (exit code " + process.exitValue() + ").");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            process.destroyForcibly();
            throw new AdbException("Interrupted while starting the ADB server.", e);
        }
    }

    /**
     * Runs an {@code adb} command, optionally targeting a specific device.
     *
     * @param serial the serial of the device, or {@code null} for commands not specific to a
     *     device.
     * @param timeout the maximum time the command is allowed to run.
     * @param args the arguments to {@code adb}.
     * @return the result of the command.
     * @throws AdbException if {@code adb} could not be executed or the thread was interrupted.
     */
    public CommandResult run(String serial, Duration timeout, String... args) throws AdbException {
        String adb = getAdbPath();
        List<String> command = new ArrayList<>(args.length + 3);
        command.add(adb);
        if (serial != null) {
            command.add("-s");
            command.add(serial);
        }
        command.addAll(Arrays.asList(args));
        commandLogger.accept("$ " + String.join(" ", command));

        ProcessBuilder pb = new ProcessBuilder(command);
        pb.redirectErrorStream(true);
        Process process = start(pb, adb);
        try {
            process.getOutputStream().close();
        } catch (IOException e) {
            // Nothing to do, we do not send any input.
        }

        ByteArrayOutputStream output = new ByteArrayOutputStream();
        InputStream processOutput = process.getInputStream();
        Thread reader =
                new Thread(
                        () -> {
                            try {
                                processOutput.transferTo(output);
                            } catch (IOException e) {
                                // Stream closed, process killed or finished.
                            }
                        },
                        "ZAP-AdbConnect-OutputReader");
        reader.setDaemon(true);
        reader.start();

        boolean timedOut = false;
        try {
            if (!process.waitFor(timeout.toMillis(), TimeUnit.MILLISECONDS)) {
                timedOut = true;
                process.descendants().forEach(ProcessHandle::destroyForcibly);
                process.destroyForcibly();
                process.waitFor(READER_JOIN_MILLIS, TimeUnit.MILLISECONDS);
            }
            reader.join(READER_JOIN_MILLIS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            process.destroyForcibly();
            throw new AdbException("Interrupted while running adb.", e);
        } finally {
            if (reader.isAlive()) {
                try {
                    processOutput.close();
                } catch (IOException e) {
                    // Nothing to do.
                }
            }
        }

        String text = output.toString(StandardCharsets.UTF_8).replace("\r", "").trim();
        int exitCode = timedOut ? -1 : process.exitValue();
        CommandResult result = new CommandResult(exitCode, text, timedOut);
        if (!text.isEmpty()) {
            for (String line : text.split("\n")) {
                commandLogger.accept("  " + line);
            }
        }
        if (timedOut) {
            commandLogger.accept("  (timed out after " + timeout.toSeconds() + "s)");
        } else if (exitCode != 0) {
            commandLogger.accept("  (exit code " + exitCode + ")");
        }
        return result;
    }

    private static Process start(ProcessBuilder pb, String adb) throws AdbException {
        try {
            return pb.start();
        } catch (IOException e) {
            throw new AdbException(
                    "Unable to execute adb ("
                            + adb
                            + "): "
                            + e.getMessage()
                            + ". Install the Android SDK platform-tools or set the adb path in"
                            + " the ADB Connect options.",
                    e);
        }
    }
}
