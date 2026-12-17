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
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateException;
import org.parosproxy.paros.control.Control;
import org.zaproxy.addon.adbconnect.adb.AdbException;
import org.zaproxy.addon.adbconnect.cert.AndroidCaCertificate;
import org.zaproxy.addon.network.ExtensionNetwork;
import org.zaproxy.addon.network.server.ServerInfo;

/** A {@link ZapEnvironment} backed by the Network add-on. */
class NetworkZapEnvironment implements ZapEnvironment {

    private static ExtensionNetwork getExtensionNetwork() throws AdbException {
        ExtensionNetwork extension =
                Control.getSingleton().getExtensionLoader().getExtension(ExtensionNetwork.class);
        if (extension == null) {
            throw new AdbException("The Network add-on is not available.");
        }
        return extension;
    }

    private static ServerInfo getMainProxy() throws AdbException {
        ServerInfo info = getExtensionNetwork().getMainProxyServerInfo();
        if (info == null) {
            throw new AdbException("ZAP's main proxy is not running.");
        }
        return info;
    }

    @Override
    public String getProxyAddress() throws AdbException {
        return getMainProxy().getAddress();
    }

    @Override
    public int getProxyPort() throws AdbException {
        return getMainProxy().getPort();
    }

    @Override
    public AndroidCaCertificate getRootCaCertificate() throws AdbException {
        ExtensionNetwork extension = getExtensionNetwork();
        Path file = null;
        try {
            file = Files.createTempFile("zap-root-ca", ".pem");
            extension.writeRootCaCertAsPem(file);
            return AndroidCaCertificate.fromEncoded(Files.readAllBytes(file));
        } catch (IOException | CertificateException e) {
            throw new AdbException(
                    "Unable to get the ZAP Root CA certificate, make sure one is generated in"
                            + " Options > Network > Server Certificates: "
                            + e.getMessage(),
                    e);
        } finally {
            if (file != null) {
                try {
                    Files.deleteIfExists(file);
                } catch (IOException e) {
                    // Best effort.
                }
            }
        }
    }
}
