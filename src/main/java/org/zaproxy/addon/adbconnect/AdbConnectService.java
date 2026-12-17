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

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.zaproxy.addon.adbconnect.adb.AdbClient;
import org.zaproxy.addon.adbconnect.adb.AdbDevice;
import org.zaproxy.addon.adbconnect.adb.AdbException;
import org.zaproxy.addon.adbconnect.adb.CommandResult;
import org.zaproxy.addon.adbconnect.adb.RootMethod;
import org.zaproxy.addon.adbconnect.adb.ShellQuote;
import org.zaproxy.addon.adbconnect.cert.AndroidCaCertificate;
import org.zaproxy.addon.adbconnect.cert.CertificateInjector;

/**
 * The operations of the add-on, independent of the UI so they can be used from the GUI, the API and
 * in daemon mode.
 *
 * <p>The methods block while the commands run, callers are expected to serialise and run them off
 * the EDT.
 */
public class AdbConnectService {

    static final String SYSTEM_CACERTS = "/system/etc/security/cacerts";
    static final String APEX_CACERTS = "/apex/com.android.conscrypt/cacerts";

    private static final String LOOPBACK = "127.0.0.1";
    private static final Pattern LOCAL_PROXY_PATTERN =
            Pattern.compile("^(?:127\\.0\\.0\\.1|localhost):(\\d+)$");
    private static final int CONNECT_TIMEOUT_MILLIS = 2000;

    private final AdbClient adb;
    private final CertificateInjector injector;
    private final AdbConnectParam param;
    private final ZapEnvironment zap;
    private final Consumer<String> log;

    public AdbConnectService(
            AdbClient adb, AdbConnectParam param, ZapEnvironment zap, Consumer<String> log) {
        this.adb = Objects.requireNonNull(adb);
        this.param = Objects.requireNonNull(param);
        this.zap = Objects.requireNonNull(zap);
        this.log = Objects.requireNonNull(log);
        this.injector = new CertificateInjector(adb, log);
    }

    public List<AdbDevice> listDevices() throws AdbException {
        List<AdbDevice> devices = adb.listDevices();
        log.accept("Found " + devices.size() + " device(s).");
        for (AdbDevice device : devices) {
            if (!device.isReady()) {
                log.accept(
                        "Device "
                                + device.getSerial()
                                + " is "
                                + device.getState()
                                + (("unauthorized".equals(device.getState()))
                                        ? ", accept the USB debugging prompt on the device."
                                        : "."));
            }
        }
        return devices;
    }

    /**
     * Collects information about the device relevant for interception (preflight check).
     *
     * @param serial the serial of the device.
     * @return the information, as ordered key/value pairs.
     * @throws AdbException if an error occurred.
     */
    public Map<String, String> checkDevice(String serial) throws AdbException {
        requireSerial(serial);
        Map<String, String> info = new LinkedHashMap<>();
        info.put("serial", serial);
        info.put("manufacturer", adb.getProp(serial, "ro.product.manufacturer"));
        info.put("model", adb.getProp(serial, "ro.product.model"));
        info.put("androidVersion", adb.getProp(serial, "ro.build.version.release"));
        int sdk = adb.getSdkLevel(serial);
        info.put("sdk", Integer.toString(sdk));
        info.put("abi", adb.getProp(serial, "ro.product.cpu.abi"));
        info.put("buildType", adb.getProp(serial, "ro.build.type"));

        RootMethod root = adb.detectRoot(serial);
        info.put("root", root.isRoot() ? root.getDisplayName() : "none");

        boolean apex = directoryExists(serial, APEX_CACERTS);
        info.put("apexTrustStore", Boolean.toString(apex));
        info.put("proxy", currentProxy(serial));

        String certStatus;
        try {
            AndroidCaCertificate cert = zap.getRootCaCertificate();
            String store = apex ? APEX_CACERTS : SYSTEM_CACERTS;
            boolean installed = fileExists(serial, store + "/" + cert.getFileName());
            certStatus = installed ? "installed (" + cert.getFileName() + ")" : "not installed";
        } catch (AdbException e) {
            certStatus = "unknown: " + e.getMessage();
        }
        info.put("zapRootCa", certStatus);

        info.forEach((k, v) -> log.accept("  " + k + ": " + v));
        if (!root.isRoot()) {
            log.accept(
                    "No root access: the ZAP Root CA can't be installed as a system CA. Apps"
                            + " targeting Android 7+ ignore user installed CAs by default.");
        }
        return info;
    }

    /**
     * Sets the global HTTP proxy of the device to ZAP's main proxy.
     *
     * @param serial the serial of the device.
     * @return the proxy set, {@code host:port}.
     * @throws AdbException if an error occurred.
     */
    public String setProxy(String serial) throws AdbException {
        requireSerial(serial);
        String address = zap.getProxyAddress();
        int port = zap.getProxyPort();
        warnIfZapNotListening(address, port);

        String host;
        if (param.isUseAdbReverse()) {
            if (!isLocalAddress(address)) {
                log.accept(
                        "WARNING: ZAP is bound to "
                                + address
                                + " but adb reverse connects to localhost, bind ZAP to"
                                + " localhost or 0.0.0.0 or disable adb reverse in the options.");
            }
            adb.reverse(serial, port, port);
            log.accept("adb reverse: device tcp:" + port + " -> ZAP tcp:" + port);
            host = LOOPBACK;
        } else {
            host = param.getProxyHost();
        }

        String proxy = host + ":" + port;
        CommandResult result =
                adb.shell(serial, "settings put global http_proxy " + ShellQuote.quote(proxy));
        if (!result.isSuccess()) {
            throw new AdbException("Failed to set the proxy: " + result.getOutput());
        }
        String current = currentProxy(serial);
        if (!proxy.equals(current)) {
            throw new AdbException(
                    "Proxy verification failed, the device reports '" + current + "'.");
        }
        log.accept("Device proxy set to " + proxy);
        return proxy;
    }

    /**
     * Removes the global HTTP proxy of the device, and the {@code adb reverse} if one was used.
     *
     * @param serial the serial of the device.
     * @throws AdbException if an error occurred.
     */
    public void clearProxy(String serial) throws AdbException {
        requireSerial(serial);
        String previous = currentProxy(serial);
        CommandResult result = adb.shell(serial, "settings put global http_proxy :0");
        if (!result.isSuccess()) {
            throw new AdbException("Failed to clear the proxy: " + result.getOutput());
        }
        adb.shell(serial, "settings delete global global_http_proxy_host");
        adb.shell(serial, "settings delete global global_http_proxy_port");

        Matcher matcher = LOCAL_PROXY_PATTERN.matcher(previous);
        if (matcher.matches() && adb.removeReverse(serial, Integer.parseInt(matcher.group(1)))) {
            log.accept("Removed adb reverse of tcp:" + matcher.group(1));
        }
        log.accept("Device proxy cleared (was '" + previous + "').");
    }

    /**
     * Installs the ZAP Root CA certificate in the system trust store of the (rooted) device.
     *
     * @param serial the serial of the device.
     * @return the name of the certificate file in the trust store.
     * @throws AdbException if an error occurred.
     */
    public String injectCertificate(String serial) throws AdbException {
        requireSerial(serial);
        RootMethod root = requireRoot(serial);
        AndroidCaCertificate cert = zap.getRootCaCertificate();
        String file = injector.inject(serial, root, cert);
        log.accept(
                "ZAP Root CA installed as system CA ("
                        + file
                        + "). It lasts until the device reboots. Restart the target app if it"
                        + " was already running.");
        return file;
    }

    /**
     * Removes the trust store overlay created by {@link #injectCertificate(String)}.
     *
     * @param serial the serial of the device.
     * @throws AdbException if an error occurred.
     */
    public void removeCertificate(String serial) throws AdbException {
        requireSerial(serial);
        RootMethod root = requireRoot(serial);
        injector.remove(serial, root);
        log.accept("System trust store restored.");
    }

    /**
     * Opens the URL in the default browser of the device.
     *
     * @param serial the serial of the device.
     * @param url the URL.
     * @throws AdbException if an error occurred.
     */
    public void openUrl(String serial, String url) throws AdbException {
        requireSerial(serial);
        if (url == null || url.isBlank()) {
            throw new AdbException("No URL provided.");
        }
        CommandResult result =
                adb.shell(
                        serial,
                        "am start -a android.intent.action.VIEW -d " + ShellQuote.quote(url));
        if (!result.isSuccess() || result.getOutput().contains("Error")) {
            throw new AdbException("Failed to open the URL: " + result.getOutput());
        }
        log.accept("Opened " + url + " on " + serial);
    }

    private RootMethod requireRoot(String serial) throws AdbException {
        RootMethod root = adb.detectRoot(serial);
        if (!root.isRoot()) {
            throw new AdbException(
                    "Root access is not available on "
                            + serial
                            + ". Use an emulator image without Google Play (then 'adb root'), or"
                            + " a device rooted with Magisk/KernelSU and grant root to the Shell.");
        }
        log.accept("Root access via " + root.getDisplayName());
        return root;
    }

    private String currentProxy(String serial) throws AdbException {
        CommandResult result = adb.shell(serial, "settings get global http_proxy");
        String value = result.isSuccess() ? result.getOutput().trim() : "";
        return "null".equals(value) ? "" : value;
    }

    private boolean directoryExists(String serial, String path) throws AdbException {
        return "yes"
                .equals(
                        adb.shell(
                                        serial,
                                        "[ -d "
                                                + ShellQuote.quote(path)
                                                + " ] && echo yes || echo no")
                                .getOutput()
                                .trim());
    }

    private boolean fileExists(String serial, String path) throws AdbException {
        return "yes"
                .equals(
                        adb.shell(
                                        serial,
                                        "[ -f "
                                                + ShellQuote.quote(path)
                                                + " ] && echo yes || echo no")
                                .getOutput()
                                .trim());
    }

    private void warnIfZapNotListening(String address, int port) {
        String host = isAnyAddress(address) ? LOOPBACK : address;
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, port), CONNECT_TIMEOUT_MILLIS);
        } catch (IOException e) {
            log.accept(
                    "WARNING: unable to connect to ZAP's proxy at "
                            + host
                            + ":"
                            + port
                            + " ("
                            + e.getMessage()
                            + ").");
        }
    }

    private static boolean isAnyAddress(String address) {
        return address == null
                || address.isEmpty()
                || "0.0.0.0".equals(address)
                || "::".equals(address)
                || "[::]".equals(address);
    }

    static boolean isLocalAddress(String address) {
        if (isAnyAddress(address)) {
            return true;
        }
        String value = address.toLowerCase(Locale.ROOT);
        return "localhost".equals(value)
                || value.startsWith("127.")
                || "::1".equals(value)
                || "[::1]".equals(value);
    }

    private static void requireSerial(String serial) throws AdbException {
        if (serial == null || serial.isBlank()) {
            throw new AdbException("No device selected.");
        }
    }
}
