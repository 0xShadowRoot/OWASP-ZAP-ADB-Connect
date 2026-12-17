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

import java.awt.BorderLayout;
import java.awt.Font;
import java.awt.event.ActionListener;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.Consumer;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.DefaultComboBoxModel;
import javax.swing.ImageIcon;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JToolBar;
import javax.swing.SwingUtilities;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.extension.AbstractPanel;
import org.zaproxy.addon.adbconnect.AdbConnectService;
import org.zaproxy.addon.adbconnect.ExtensionAdbConnect;
import org.zaproxy.addon.adbconnect.ExtensionAdbConnect.AdbTask;
import org.zaproxy.addon.adbconnect.adb.AdbDevice;
import org.zaproxy.addon.adbconnect.adb.AdbException;
import org.zaproxy.zap.extension.help.ExtensionHelp;
import org.zaproxy.zap.utils.DisplayUtils;

/** The ADB Connect status panel: device selection, actions and a diagnostic log. */
@SuppressWarnings("serial")
public class AdbConnectPanel extends AbstractPanel {

    private static final long serialVersionUID = 1L;

    private static final Logger LOGGER = LogManager.getLogger(AdbConnectPanel.class);

    private static final String ICON_PATH =
            "/org/zaproxy/addon/adbconnect/resources/adbconnect.png";
    private static final int MAX_LOG_CHARS = 500_000;
    private static final DateTimeFormatter TIME_FORMAT = DateTimeFormatter.ofPattern("HH:mm:ss");

    private final transient ExtensionAdbConnect extension;
    private final DefaultComboBoxModel<AdbDevice> devicesModel = new DefaultComboBoxModel<>();
    private final JComboBox<AdbDevice> devicesComboBox = new JComboBox<>(devicesModel);
    private final JTextArea logArea = new JTextArea();
    private final List<JComponent> deviceComponents = new ArrayList<>();
    private final JButton refreshButton;

    private volatile String selectedSerial;

    public AdbConnectPanel(ExtensionAdbConnect extension) {
        this.extension = extension;

        setName(Constant.messages.getString("adbconnect.panel.title"));
        setIcon(DisplayUtils.getScaledIcon(new ImageIcon(getClass().getResource(ICON_PATH))));
        setLayout(new BorderLayout());
        ExtensionHelp.enableHelpKey(this, "addon.adbconnect");

        JToolBar toolBar = new JToolBar();
        toolBar.setFloatable(false);
        toolBar.setRollover(true);
        toolBar.setBorder(BorderFactory.createEmptyBorder(2, 2, 2, 2));

        toolBar.add(new JLabel(Constant.messages.getString("adbconnect.panel.device") + " "));
        devicesComboBox.setPrototypeDisplayValue(
                new AdbDevice("sdk_gphone64_arm64 (emulator-5554)", AdbDevice.STATE_DEVICE, ""));
        devicesComboBox.addActionListener(e -> updateSelectedSerial());
        toolBar.add(devicesComboBox);

        refreshButton = createButton("refresh", e -> refreshDevices());
        toolBar.add(refreshButton);
        toolBar.addSeparator();

        addDeviceButton(toolBar, "check", e -> checkDevice());
        addDeviceButton(toolBar, "setproxy", e -> setProxy());
        addDeviceButton(toolBar, "clearproxy", e -> clearProxy());
        toolBar.addSeparator();
        addDeviceButton(toolBar, "inject", e -> injectCertificate());
        addDeviceButton(toolBar, "remove", e -> removeCertificate());

        toolBar.add(Box.createHorizontalGlue());
        toolBar.add(createButton("clearlog", e -> logArea.setText("")));
        add(toolBar, BorderLayout.NORTH);

        logArea.setEditable(false);
        logArea.setLineWrap(true);
        logArea.setWrapStyleWord(false);
        logArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, logArea.getFont().getSize()));
        add(new JScrollPane(logArea), BorderLayout.CENTER);

        extension.addLogListener(this::appendLog);
        appendLog(Constant.messages.getString("adbconnect.panel.welcome"));
        setBusy(false);
    }

    /**
     * Gets the serial of the selected device.
     *
     * @return the serial, or {@code null} if none selected.
     */
    public String getSelectedSerial() {
        return selectedSerial;
    }

    private JButton createButton(String key, ActionListener listener) {
        JButton button = new JButton(Constant.messages.getString("adbconnect.panel.button." + key));
        button.setToolTipText(
                Constant.messages.getString("adbconnect.panel.button." + key + ".tooltip"));
        button.addActionListener(listener);
        return button;
    }

    private void addDeviceButton(JToolBar toolBar, String key, ActionListener listener) {
        JButton button = createButton(key, listener);
        deviceComponents.add(button);
        toolBar.add(button);
    }

    private void updateSelectedSerial() {
        AdbDevice device = (AdbDevice) devicesComboBox.getSelectedItem();
        selectedSerial = device == null ? null : device.getSerial();
    }

    private void refreshDevices() {
        runTask(
                Constant.messages.getString("adbconnect.panel.button.refresh"),
                service -> service.listDevices(),
                devices -> {
                    String previous = selectedSerial;
                    devicesModel.removeAllElements();
                    AdbDevice toSelect = null;
                    for (AdbDevice device : devices) {
                        devicesModel.addElement(device);
                        if (device.getSerial().equals(previous)
                                || (toSelect == null && device.isReady())) {
                            toSelect = device;
                        }
                    }
                    if (toSelect != null) {
                        devicesComboBox.setSelectedItem(toSelect);
                    }
                    updateSelectedSerial();
                    if (devices.isEmpty()) {
                        appendLog(Constant.messages.getString("adbconnect.panel.nodevices"));
                    }
                });
    }

    private void checkDevice() {
        runDeviceTask("check", (service, serial) -> service.checkDevice(serial));
    }

    private void setProxy() {
        runDeviceTask("setproxy", (service, serial) -> service.setProxy(serial));
    }

    private void clearProxy() {
        runDeviceTask(
                "clearproxy",
                (service, serial) -> {
                    service.clearProxy(serial);
                    return null;
                });
    }

    private void injectCertificate() {
        runDeviceTask("inject", (service, serial) -> service.injectCertificate(serial));
    }

    private void removeCertificate() {
        runDeviceTask(
                "remove",
                (service, serial) -> {
                    service.removeCertificate(serial);
                    return null;
                });
    }

    @FunctionalInterface
    private interface DeviceTask<T> {
        T run(AdbConnectService service, String serial) throws AdbException;
    }

    private <T> void runDeviceTask(String key, DeviceTask<T> task) {
        AdbDevice device = (AdbDevice) devicesComboBox.getSelectedItem();
        if (device == null || !device.isReady()) {
            appendLog(Constant.messages.getString("adbconnect.panel.nodevice"));
            return;
        }
        String serial = device.getSerial();
        runTask(
                Constant.messages.getString("adbconnect.panel.button." + key) + " - " + serial,
                service -> task.run(service, serial),
                null);
    }

    private <T> void runTask(String title, AdbTask<T> task, Consumer<T> onSuccess) {
        setBusy(true);
        appendLog("» " + title);
        try {
            extension.submit(
                    service -> {
                        try {
                            T result = task.run(service);
                            if (onSuccess != null) {
                                SwingUtilities.invokeLater(() -> onSuccess.accept(result));
                            }
                            return result;
                        } catch (AdbException e) {
                            LOGGER.warn("{} failed: {}", title, e.getMessage());
                            appendLog(
                                    Constant.messages.getString(
                                            "adbconnect.panel.error", e.getMessage()));
                            return null;
                        } catch (RuntimeException e) {
                            LOGGER.error("{} failed: {}", title, e.getMessage(), e);
                            appendLog(
                                    Constant.messages.getString(
                                            "adbconnect.panel.error", e.toString()));
                            return null;
                        } finally {
                            SwingUtilities.invokeLater(() -> setBusy(false));
                        }
                    });
        } catch (RejectedExecutionException e) {
            setBusy(false);
        }
    }

    private void setBusy(boolean busy) {
        refreshButton.setEnabled(!busy);
        devicesComboBox.setEnabled(!busy);
        for (JComponent component : deviceComponents) {
            component.setEnabled(!busy);
        }
    }

    private void appendLog(String message) {
        String line = "[" + LocalTime.now().format(TIME_FORMAT) + "] " + message + "\n";
        if (SwingUtilities.isEventDispatchThread()) {
            appendLogEdt(line);
        } else {
            SwingUtilities.invokeLater(() -> appendLogEdt(line));
        }
    }

    private void appendLogEdt(String line) {
        logArea.append(line);
        int excess = logArea.getDocument().getLength() - MAX_LOG_CHARS;
        if (excess > 0) {
            logArea.replaceRange("", 0, excess);
        }
        logArea.setCaretPosition(logArea.getDocument().getLength());
    }
}
