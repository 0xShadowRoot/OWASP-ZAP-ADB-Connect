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

import java.awt.FlowLayout;
import java.util.List;
import javax.swing.JButton;
import javax.swing.JComboBox;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.AbstractPanel;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;
import org.parosproxy.paros.view.View;

public class ExtensionADBConnect extends ExtensionAdaptor {
    public static final String NAME = "ExtensionADBConnect";
    protected static final String PREFIX = "adbconnect";

    private String selectedDeviceSerial;
    private DependencyManager dependencyManager = new DependencyManager();
    private ADBDeviceManager adbDeviceManager = new ADBDeviceManager(dependencyManager);

    public ExtensionADBConnect() {
        super(NAME);
    }

    @Override
    public void hook(ExtensionHook extensionHook) {
        super.hook(extensionHook);
        if (hasView()) {
            // Register only the bottom status panel
            extensionHook.getHookView().addStatusPanel(getStatusPanel());
        }
    }

    public String getSelectedDeviceSerial() {
        return selectedDeviceSerial;
    }

    public DependencyManager getDependencyManager() {
        return dependencyManager;
    }

    private AbstractPanel getStatusPanel() {
        AbstractPanel panel = new AbstractPanel();
        panel.setName("ADB Connect");
        panel.setLayout(new FlowLayout(FlowLayout.LEFT));

        JComboBox<String> deviceComboBox = new JComboBox<>();
        JButton refreshButton = new JButton("Scan Devices");
        JButton preflightButton = new JButton("Preflight Check");
        JButton setProxyButton = new JButton("Set Proxy");
        JButton injectCertButton = new JButton("Inject Cert");
        JButton stopProxyButton = new JButton("Stop Proxy");

        refreshButton.addActionListener(
                e -> {
                    View.getSingleton()
                            .getOutputPanel()
                            .append("[UI CALLBACK] Clicked: Scan Devices\n");
                    new Thread(
                                    () -> {
                                        deviceComboBox.removeAllItems();
                                        List<String> devices = adbDeviceManager.getDevices();
                                        for (String device : devices)
                                            deviceComboBox.addItem(device);
                                        selectedDeviceSerial =
                                                (String) deviceComboBox.getSelectedItem();
                                        View.getSingleton()
                                                .getOutputPanel()
                                                .append("[ADB] UI Update: Scan Finished\n");
                                    })
                            .start();
                });

        deviceComboBox.addActionListener(
                e -> {
                    selectedDeviceSerial = (String) deviceComboBox.getSelectedItem();
                    View.getSingleton()
                            .getOutputPanel()
                            .append("[UI CALLBACK] Selection: " + selectedDeviceSerial + "\n");
                });

        preflightButton.addActionListener(
                e -> {
                    View.getSingleton()
                            .getOutputPanel()
                            .append("[UI CALLBACK] Clicked: Preflight Check\n");
                    if (selectedDeviceSerial == null) return;
                    new Thread(
                                    () -> {
                                        try {
                                            View.getSingleton()
                                                    .getOutputPanel()
                                                    .append(
                                                            "[ADB] Running Preflight for "
                                                                    + selectedDeviceSerial
                                                                    + "...\n");
                                            boolean rooted =
                                                    adbDeviceManager.hasRootAccess(
                                                            selectedDeviceSerial);
                                            View.getSingleton()
                                                    .getOutputPanel()
                                                    .append(
                                                            "[ADB] Preflight COMPLETE -> Rooted: "
                                                                    + rooted
                                                                    + "\n");
                                        } catch (Exception ex) {
                                            View.getSingleton()
                                                    .getOutputPanel()
                                                    .append(
                                                            "[ADB ERROR] Preflight failed: "
                                                                    + ex.getMessage()
                                                                    + "\n");
                                        }
                                    })
                            .start();
                });

        setProxyButton.addActionListener(
                e -> {
                    View.getSingleton()
                            .getOutputPanel()
                            .append("[UI CALLBACK] Clicked: Set Proxy\n");
                    if (selectedDeviceSerial == null) return;
                    new Thread(
                                    () -> {
                                        try {
                                            int port = 8080;
                                            try {
                                                Object ext =
                                                        Control.getSingleton()
                                                                .getExtensionLoader()
                                                                .getExtension("ExtensionNetwork");
                                                if (ext != null)
                                                    port =
                                                            dependencyManager
                                                                    .validateAll()
                                                                    .getZapPort();
                                            } catch (Throwable t) {
                                            }
                                            View.getSingleton()
                                                    .getOutputPanel()
                                                    .append(
                                                            "[ADB] Applying proxy to "
                                                                    + selectedDeviceSerial
                                                                    + " on port "
                                                                    + port
                                                                    + "...\n");
                                            adbDeviceManager.setProxy(
                                                    selectedDeviceSerial, "10.0.2.2", port);
                                            View.getSingleton()
                                                    .getOutputPanel()
                                                    .append("[ADB] Set Proxy COMPLETE.\n");
                                        } catch (Throwable t) {
                                            View.getSingleton()
                                                    .getOutputPanel()
                                                    .append(
                                                            "[ADB FATAL] Set Proxy Thread crashed: "
                                                                    + t.getMessage()
                                                                    + "\n");
                                        }
                                    })
                            .start();
                });

        injectCertButton.addActionListener(
                e -> {
                    View.getSingleton()
                            .getOutputPanel()
                            .append("[UI CALLBACK] Clicked: Inject Cert\n");
                    if (selectedDeviceSerial == null) return;
                    new Thread(
                                    () -> {
                                        try {
                                            int port = 8080;
                                            try {
                                                Object ext =
                                                        Control.getSingleton()
                                                                .getExtensionLoader()
                                                                .getExtension("ExtensionNetwork");
                                                if (ext != null)
                                                    port =
                                                            dependencyManager
                                                                    .validateAll()
                                                                    .getZapPort();
                                            } catch (Throwable t) {
                                            }
                                            View.getSingleton()
                                                    .getOutputPanel()
                                                    .append(
                                                            "[ADB] Injecting Certificate into "
                                                                    + selectedDeviceSerial
                                                                    + "...\n");
                                            adbDeviceManager.injectCertificate(
                                                    selectedDeviceSerial, port);
                                            View.getSingleton()
                                                    .getOutputPanel()
                                                    .append("[ADB] Injection COMPLETE.\n");
                                        } catch (Throwable t) {
                                            View.getSingleton()
                                                    .getOutputPanel()
                                                    .append(
                                                            "[ADB FATAL] Injection crashed: "
                                                                    + t.getMessage()
                                                                    + "\n");
                                        }
                                    })
                            .start();
                });

        stopProxyButton.addActionListener(
                e -> {
                    View.getSingleton()
                            .getOutputPanel()
                            .append("[UI CALLBACK] Clicked: Stop Proxy\n");
                    if (selectedDeviceSerial == null) return;
                    new Thread(
                                    () -> {
                                        try {
                                            adbDeviceManager.clearProxy(selectedDeviceSerial);
                                            View.getSingleton()
                                                    .getOutputPanel()
                                                    .append("[ADB] Stop Proxy COMPLETE.\n");
                                        } catch (Exception ex) {
                                            View.getSingleton()
                                                    .getOutputPanel()
                                                    .append(
                                                            "[ADB ERROR] Stop Proxy failed: "
                                                                    + ex.getMessage()
                                                                    + "\n");
                                        }
                                    })
                            .start();
                });

        panel.add(refreshButton);
        panel.add(deviceComboBox);
        panel.add(preflightButton);
        panel.add(setProxyButton);
        panel.add(injectCertButton);
        panel.add(stopProxyButton);
        return panel;
    }

    @Override
    public boolean canUnload() {
        return true;
    }
}
