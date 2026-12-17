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

import java.time.Duration;
import org.zaproxy.zap.common.VersionedAbstractParam;

/** The options of the ADB Connect add-on. */
public class AdbConnectParam extends VersionedAbstractParam {

    static final String BASE_KEY = "adbconnect";
    private static final String CONFIG_VERSION_KEY = BASE_KEY + VERSION_ATTRIBUTE;
    private static final int CURRENT_CONFIG_VERSION = 1;

    static final String ADB_PATH_KEY = BASE_KEY + ".adbPath";
    static final String USE_ADB_REVERSE_KEY = BASE_KEY + ".useAdbReverse";
    static final String PROXY_HOST_KEY = BASE_KEY + ".proxyHost";
    static final String COMMAND_TIMEOUT_KEY = BASE_KEY + ".commandTimeout";

    /** The address of the host machine as seen from the stock Android emulator. */
    public static final String DEFAULT_PROXY_HOST = "10.0.2.2";

    public static final int DEFAULT_COMMAND_TIMEOUT = 60;
    public static final int MIN_COMMAND_TIMEOUT = 5;
    public static final int MAX_COMMAND_TIMEOUT = 600;

    private String adbPath = "";
    private boolean useAdbReverse = true;
    private String proxyHost = DEFAULT_PROXY_HOST;
    private int commandTimeout = DEFAULT_COMMAND_TIMEOUT;

    @Override
    protected String getConfigVersionKey() {
        return CONFIG_VERSION_KEY;
    }

    @Override
    protected int getCurrentVersion() {
        return CURRENT_CONFIG_VERSION;
    }

    @Override
    protected void parseImpl() {
        adbPath = getString(ADB_PATH_KEY, "");
        useAdbReverse = getBoolean(USE_ADB_REVERSE_KEY, true);
        proxyHost = getString(PROXY_HOST_KEY, DEFAULT_PROXY_HOST);
        commandTimeout = clampTimeout(getInt(COMMAND_TIMEOUT_KEY, DEFAULT_COMMAND_TIMEOUT));
    }

    @Override
    protected void updateConfigsImpl(int fileVersion) {
        // Nothing to do.
    }

    /**
     * Gets the path to the {@code adb} executable.
     *
     * @return the path, empty to auto-detect.
     */
    public String getAdbPath() {
        return adbPath;
    }

    public void setAdbPath(String adbPath) {
        this.adbPath = adbPath == null ? "" : adbPath.trim();
        getConfig().setProperty(ADB_PATH_KEY, this.adbPath);
    }

    /**
     * Tells whether or not {@code adb reverse} is used to reach ZAP from the device, in which case
     * the device proxy is set to {@code 127.0.0.1}. Works for emulators and USB devices without
     * exposing ZAP to the network.
     *
     * @return {@code true} if {@code adb reverse} is used, {@code false} to use {@link
     *     #getProxyHost()}.
     */
    public boolean isUseAdbReverse() {
        return useAdbReverse;
    }

    public void setUseAdbReverse(boolean useAdbReverse) {
        this.useAdbReverse = useAdbReverse;
        getConfig().setProperty(USE_ADB_REVERSE_KEY, useAdbReverse);
    }

    /**
     * Gets the host the device should use to reach ZAP, when not using {@code adb reverse}.
     *
     * @return the host.
     */
    public String getProxyHost() {
        return proxyHost;
    }

    public void setProxyHost(String proxyHost) {
        this.proxyHost =
                proxyHost == null || proxyHost.isBlank() ? DEFAULT_PROXY_HOST : proxyHost.trim();
        getConfig().setProperty(PROXY_HOST_KEY, this.proxyHost);
    }

    /**
     * Gets the timeout of each {@code adb} command, in seconds.
     *
     * @return the timeout.
     */
    public int getCommandTimeout() {
        return commandTimeout;
    }

    public Duration getCommandTimeoutDuration() {
        return Duration.ofSeconds(commandTimeout);
    }

    public void setCommandTimeout(int commandTimeout) {
        this.commandTimeout = clampTimeout(commandTimeout);
        getConfig().setProperty(COMMAND_TIMEOUT_KEY, this.commandTimeout);
    }

    private static int clampTimeout(int value) {
        return Math.max(MIN_COMMAND_TIMEOUT, Math.min(MAX_COMMAND_TIMEOUT, value));
    }
}
