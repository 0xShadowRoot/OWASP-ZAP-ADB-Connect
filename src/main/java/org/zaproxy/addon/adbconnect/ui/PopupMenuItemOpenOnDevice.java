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
package org.zaproxy.addon.adbconnect.ui;

import java.util.concurrent.RejectedExecutionException;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.view.View;
import org.zaproxy.addon.adbconnect.ExtensionAdbConnect;
import org.zaproxy.addon.adbconnect.adb.AdbException;
import org.zaproxy.zap.view.messagecontainer.http.HttpMessageContainer;
import org.zaproxy.zap.view.popup.PopupMenuItemHttpMessageContainer;

/** A pop up menu item that opens the URL of the selected message on the selected device. */
@SuppressWarnings("serial")
public class PopupMenuItemOpenOnDevice extends PopupMenuItemHttpMessageContainer {

    private static final long serialVersionUID = 1L;

    private static final Logger LOGGER = LogManager.getLogger(PopupMenuItemOpenOnDevice.class);

    private final transient ExtensionAdbConnect extension;

    public PopupMenuItemOpenOnDevice(ExtensionAdbConnect extension) {
        super(Constant.messages.getString("adbconnect.popup.opendevice"));
        this.extension = extension;
    }

    @Override
    protected void performAction(HttpMessage msg) {
        String serial = extension.getSelectedDeviceSerial();
        if (serial == null) {
            View.getSingleton()
                    .showWarningDialog(Constant.messages.getString("adbconnect.popup.nodevice"));
            return;
        }
        String url = msg.getRequestHeader().getURI().toString();
        try {
            extension.submit(
                    service -> {
                        try {
                            service.openUrl(serial, url);
                        } catch (AdbException e) {
                            LOGGER.warn("Failed to open URL on device: {}", e.getMessage());
                        }
                        return null;
                    });
        } catch (RejectedExecutionException e) {
            // Extension unloaded.
        }
    }

    @Override
    protected boolean isEnableForInvoker(
            Invoker invoker, HttpMessageContainer httpMessageContainer) {
        return true;
    }

    @Override
    public boolean isSafe() {
        return true;
    }
}
