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

import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.view.View;
import org.zaproxy.zap.view.messagecontainer.http.HttpMessageContainer;
import org.zaproxy.zap.view.popup.PopupMenuItemHttpMessageContainer;

/**
 * A pop-up menu item that allows users to open the selected request's URL directly in the connected
 * Android device's browser.
 */
@SuppressWarnings("serial")
public class RightClickMsgMenu extends PopupMenuItemHttpMessageContainer {

    private static final long serialVersionUID = 1L;
    private ExtensionADBConnect extension;

    public RightClickMsgMenu(ExtensionADBConnect ext, String label) {
        super(label);
        this.extension = ext;
    }

    @Override
    public void performAction(HttpMessage msg) {
        // 1. Get the URI from the selected message
        String url = msg.getRequestHeader().getURI().toString();

        // 2. Identify if a device is currently selected in the Extension
        // Note: You would typically get the serial from a state maintained in ExtensionADBConnect
        String serial = extension.getSelectedDeviceSerial();

        if (serial == null || serial.isEmpty()) {
            View.getSingleton()
                    .showWarningDialog("Please select a device in the ADB Connect tab first.");
            return;
        }

        // 3. Construct the Android Intent command to open the browser
        // Logic: am start -a android.intent.action.VIEW -d <URL>
        String command =
                String.format(
                        "adb -s %s shell am start -a android.intent.action.VIEW -d \"%s\"",
                        serial, url);

        // 4. Execute via the Extension's DependencyManager
        extension.getDependencyManager().executeCommand(command);

        View.getSingleton()
                .getOutputPanel()
                .append("[ADB] Opening URL on " + serial + ": " + url + "\n");
    }

    @Override
    public boolean isEnableForInvoker(Invoker invoker, HttpMessageContainer httpMessageContainer) {
        // Enable this for any HTTP message selected in ZAP
        return true;
    }

    @Override
    public boolean isSafe() {
        // This is a safe operation as it only triggers a browser view
        return true;
    }
}
