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

import org.zaproxy.addon.adbconnect.adb.AdbException;
import org.zaproxy.addon.adbconnect.cert.AndroidCaCertificate;

/** Provides the ZAP state needed to configure a device. */
public interface ZapEnvironment {

    /**
     * Gets the address the main proxy is bound to.
     *
     * @return the address, for example {@code localhost} or {@code 0.0.0.0}.
     * @throws AdbException if the main proxy is not available.
     */
    String getProxyAddress() throws AdbException;

    /**
     * Gets the port of the main proxy.
     *
     * @return the port.
     * @throws AdbException if the main proxy is not available.
     */
    int getProxyPort() throws AdbException;

    /**
     * Gets the ZAP Root CA certificate.
     *
     * @return the certificate.
     * @throws AdbException if the certificate is not available.
     */
    AndroidCaCertificate getRootCaCertificate() throws AdbException;
}
