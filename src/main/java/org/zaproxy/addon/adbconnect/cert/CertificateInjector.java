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
package org.zaproxy.addon.adbconnect.cert;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.zaproxy.addon.adbconnect.adb.AdbClient;
import org.zaproxy.addon.adbconnect.adb.AdbException;
import org.zaproxy.addon.adbconnect.adb.CommandResult;
import org.zaproxy.addon.adbconnect.adb.RootMethod;

/**
 * Installs and removes a CA certificate in the Android system trust store of a rooted device.
 *
 * <p>The certificate and a shell script are pushed to the device and the script is run as root,
 * which avoids the fragile nested quoting of passing a long script through {@code adb shell} and
 * {@code su}. See {@code inject-ca.sh} and {@code remove-ca.sh} for the device side logic.
 */
public class CertificateInjector {

    static final String WORK_DIR = "/data/local/tmp/zap-adbconnect";
    static final String CERT_PATH = WORK_DIR + "/zap-root-ca.pem";
    static final String INJECT_SCRIPT_PATH = WORK_DIR + "/inject-ca.sh";
    static final String REMOVE_SCRIPT_PATH = WORK_DIR + "/remove-ca.sh";

    private static final String RESOURCES = "/org/zaproxy/addon/adbconnect/resources/";
    private static final Pattern RESULT_PATTERN =
            Pattern.compile("^ZAP_ADB_RESULT=(OK|FAIL)\\s*(.*)$", Pattern.MULTILINE);
    private static final Pattern HASH_PATTERN = Pattern.compile("[0-9a-f]{8}");

    private final AdbClient adb;
    private final Consumer<String> log;

    public CertificateInjector(AdbClient adb, Consumer<String> log) {
        this.adb = Objects.requireNonNull(adb);
        this.log = Objects.requireNonNull(log);
    }

    /**
     * Installs the certificate in the system trust store of the device.
     *
     * @param serial the serial of the device.
     * @param rootMethod how to obtain root on the device.
     * @param certificate the CA certificate.
     * @return the name of the file created in the trust store, for example {@code 9a5ba575.0}.
     * @throws AdbException if the certificate could not be installed.
     */
    public String inject(String serial, RootMethod rootMethod, AndroidCaCertificate certificate)
            throws AdbException {
        if (!rootMethod.isRoot()) {
            throw new AdbException(
                    "Root access is required to install the certificate in the system trust store.");
        }
        if (!certificate.isCa()) {
            throw new AdbException("The certificate is not a CA certificate.");
        }

        Map<String, String> values = new LinkedHashMap<>();
        values.put("CERT_PATH", CERT_PATH);
        values.put("CERT_HASH", certificate.getSubjectHash());
        values.put("SCRIPT_PATH", INJECT_SCRIPT_PATH);
        values.put("WORK_DIR", WORK_DIR);
        String script = renderScript(loadScript("inject-ca.sh"), values);

        log.accept(
                "Installing certificate "
                        + certificate.getCertificate().getSubjectX500Principal().getName()
                        + " as "
                        + certificate.getFileName());

        Path tempDir = createTempDir();
        try {
            Path certFile = tempDir.resolve("zap-root-ca.pem");
            Path scriptFile = tempDir.resolve("inject-ca.sh");
            write(certFile, certificate.getPemBytes());
            write(scriptFile, script.getBytes(StandardCharsets.UTF_8));

            prepareWorkDir(serial, rootMethod);
            adb.push(serial, certFile, CERT_PATH);
            adb.push(serial, scriptFile, INJECT_SCRIPT_PATH);

            CommandResult result = adb.rootShell(serial, rootMethod, "sh " + INJECT_SCRIPT_PATH);
            return parseResult(result, "install the certificate");
        } finally {
            cleanUp(serial, rootMethod);
            deleteRecursively(tempDir);
        }
    }

    /**
     * Removes the trust store overlay, restoring the original system trust store.
     *
     * @param serial the serial of the device.
     * @param rootMethod how to obtain root on the device.
     * @throws AdbException if the overlay could not be removed.
     */
    public void remove(String serial, RootMethod rootMethod) throws AdbException {
        if (!rootMethod.isRoot()) {
            throw new AdbException("Root access is required to restore the system trust store.");
        }
        Map<String, String> values = new LinkedHashMap<>();
        values.put("SCRIPT_PATH", REMOVE_SCRIPT_PATH);
        String script = renderScript(loadScript("remove-ca.sh"), values);

        Path tempDir = createTempDir();
        try {
            Path scriptFile = tempDir.resolve("remove-ca.sh");
            write(scriptFile, script.getBytes(StandardCharsets.UTF_8));
            prepareWorkDir(serial, rootMethod);
            adb.push(serial, scriptFile, REMOVE_SCRIPT_PATH);
            CommandResult result = adb.rootShell(serial, rootMethod, "sh " + REMOVE_SCRIPT_PATH);
            parseResult(result, "restore the system trust store");
        } finally {
            cleanUp(serial, rootMethod);
            deleteRecursively(tempDir);
        }
    }

    /**
     * Gets the outcome reported by a device script.
     *
     * @param result the result of running the script.
     * @param action the action, for error messages.
     * @return the details reported on success.
     * @throws AdbException if the script failed or did not report a result.
     */
    static String parseResult(CommandResult result, String action) throws AdbException {
        if (result.isTimedOut()) {
            throw new AdbException("Timed out while trying to " + action + ".");
        }
        Matcher matcher = RESULT_PATTERN.matcher(result.getOutput());
        String status = null;
        String details = "";
        while (matcher.find()) {
            status = matcher.group(1);
            details = matcher.group(2).trim();
        }
        if (status == null) {
            throw new AdbException(
                    "Failed to " + action + ", unexpected output: " + result.getOutput());
        }
        if (!"OK".equals(status)) {
            throw new AdbException("Failed to " + action + ": " + details);
        }
        return details;
    }

    static String renderScript(String template, Map<String, String> values) {
        String script = template;
        for (Map.Entry<String, String> entry : values.entrySet()) {
            String value = entry.getValue();
            if (value.indexOf('\'') != -1 || value.indexOf('\n') != -1) {
                throw new IllegalArgumentException("Unsafe script value: " + value);
            }
            if ("CERT_HASH".equals(entry.getKey()) && !HASH_PATTERN.matcher(value).matches()) {
                throw new IllegalArgumentException("Invalid certificate hash: " + value);
            }
            script = script.replace("@@" + entry.getKey() + "@@", value);
        }
        if (script.contains("@@")) {
            throw new IllegalArgumentException("Script has unresolved placeholders.");
        }
        // The device shell does not handle CRLF line endings.
        return script.replace("\r\n", "\n");
    }

    static String loadScript(String name) {
        try (InputStream is = CertificateInjector.class.getResourceAsStream(RESOURCES + name)) {
            if (is == null) {
                throw new IllegalStateException("Script not found: " + name);
            }
            return new String(is.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to read script: " + name, e);
        }
    }

    private void prepareWorkDir(String serial, RootMethod rootMethod) throws AdbException {
        // Remove leftovers of a previous run (possibly owned by root), then recreate as shell.
        adb.rootShell(serial, rootMethod, "rm -rf " + WORK_DIR);
        CommandResult result = adb.shell(serial, "mkdir -p " + WORK_DIR);
        if (!result.isSuccess()) {
            throw new AdbException(
                    "Failed to create " + WORK_DIR + " on the device: " + result.getOutput());
        }
    }

    private void cleanUp(String serial, RootMethod rootMethod) {
        try {
            adb.rootShell(serial, rootMethod, "rm -rf " + WORK_DIR);
        } catch (AdbException e) {
            log.accept("Failed to remove temporary files from the device: " + e.getMessage());
        }
    }

    private static Path createTempDir() throws AdbException {
        try {
            return Files.createTempDirectory("zap-adbconnect");
        } catch (IOException e) {
            throw new AdbException("Failed to create temporary directory: " + e.getMessage(), e);
        }
    }

    private static void write(Path file, byte[] data) throws AdbException {
        try {
            Files.write(file, data);
        } catch (IOException e) {
            throw new AdbException("Failed to write " + file + ": " + e.getMessage(), e);
        }
    }

    private static void deleteRecursively(Path dir) {
        try (Stream<Path> paths = Files.walk(dir)) {
            paths.sorted(Comparator.reverseOrder())
                    .forEach(
                            p -> {
                                try {
                                    Files.deleteIfExists(p);
                                } catch (IOException e) {
                                    // Best effort.
                                }
                            });
        } catch (IOException e) {
            // Best effort.
        }
    }
}
