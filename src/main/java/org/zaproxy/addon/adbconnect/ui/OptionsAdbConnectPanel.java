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

import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.File;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JPanel;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.OptionsParam;
import org.parosproxy.paros.view.AbstractParamPanel;
import org.zaproxy.addon.adbconnect.AdbConnectParam;
import org.zaproxy.addon.adbconnect.adb.AdbLocator;
import org.zaproxy.zap.utils.ZapNumberSpinner;
import org.zaproxy.zap.utils.ZapTextField;

/** The options panel of the ADB Connect add-on. */
@SuppressWarnings("serial")
public class OptionsAdbConnectPanel extends AbstractParamPanel {

    private static final long serialVersionUID = 1L;

    private final ZapTextField adbPathField = new ZapTextField(30);
    private final JLabel detectedAdbLabel = new JLabel();
    private final JCheckBox useAdbReverseCheckBox =
            new JCheckBox(Constant.messages.getString("adbconnect.options.reverse"));
    private final ZapTextField proxyHostField = new ZapTextField(20);
    private final ZapNumberSpinner timeoutSpinner =
            new ZapNumberSpinner(
                    AdbConnectParam.MIN_COMMAND_TIMEOUT,
                    AdbConnectParam.DEFAULT_COMMAND_TIMEOUT,
                    AdbConnectParam.MAX_COMMAND_TIMEOUT);

    public OptionsAdbConnectPanel() {
        setName(Constant.messages.getString("adbconnect.options.title"));
        setLayout(new GridBagLayout());

        JPanel panel = this;
        int row = 0;

        JLabel adbPathLabel = new JLabel(Constant.messages.getString("adbconnect.options.adbpath"));
        adbPathLabel.setLabelFor(adbPathField);
        adbPathField.setToolTipText(
                Constant.messages.getString("adbconnect.options.adbpath.tooltip"));
        JButton browseButton =
                new JButton(Constant.messages.getString("adbconnect.options.adbpath.browse"));
        browseButton.addActionListener(e -> browseAdb());

        panel.add(adbPathLabel, gbc(0, row, 0));
        panel.add(adbPathField, gbc(1, row, 1.0));
        panel.add(browseButton, gbc(2, row, 0));
        row++;
        panel.add(detectedAdbLabel, gbc(1, row, 1.0, 2));
        row++;

        useAdbReverseCheckBox.setToolTipText(
                Constant.messages.getString("adbconnect.options.reverse.tooltip"));
        useAdbReverseCheckBox.addItemListener(e -> updateProxyHostState());
        panel.add(useAdbReverseCheckBox, gbc(0, row, 1.0, 3));
        row++;

        JLabel proxyHostLabel =
                new JLabel(Constant.messages.getString("adbconnect.options.proxyhost"));
        proxyHostLabel.setLabelFor(proxyHostField);
        proxyHostField.setToolTipText(
                Constant.messages.getString("adbconnect.options.proxyhost.tooltip"));
        panel.add(proxyHostLabel, gbc(0, row, 0));
        panel.add(proxyHostField, gbc(1, row, 1.0, 2));
        row++;

        JLabel timeoutLabel = new JLabel(Constant.messages.getString("adbconnect.options.timeout"));
        timeoutLabel.setLabelFor(timeoutSpinner);
        panel.add(timeoutLabel, gbc(0, row, 0));
        panel.add(timeoutSpinner, gbc(1, row, 0, 1));
        row++;

        GridBagConstraints filler = gbc(0, row, 1.0, 3);
        filler.weighty = 1.0;
        panel.add(new JLabel(), filler);
    }

    private static GridBagConstraints gbc(int x, int y, double weightx) {
        return gbc(x, y, weightx, 1);
    }

    private static GridBagConstraints gbc(int x, int y, double weightx, int width) {
        GridBagConstraints c = new GridBagConstraints();
        c.gridx = x;
        c.gridy = y;
        c.gridwidth = width;
        c.weightx = weightx;
        c.anchor = GridBagConstraints.LINE_START;
        c.fill = weightx > 0 ? GridBagConstraints.HORIZONTAL : GridBagConstraints.NONE;
        c.insets = new Insets(2, 2, 2, 2);
        return c;
    }

    private void browseAdb() {
        JFileChooser chooser = new JFileChooser();
        String current = adbPathField.getText().trim();
        if (!current.isEmpty()) {
            chooser.setSelectedFile(new File(current));
        }
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            adbPathField.setText(chooser.getSelectedFile().getAbsolutePath());
        }
    }

    private void updateProxyHostState() {
        proxyHostField.setEnabled(!useAdbReverseCheckBox.isSelected());
    }

    @Override
    public void initParam(Object obj) {
        AdbConnectParam param = ((OptionsParam) obj).getParamSet(AdbConnectParam.class);
        adbPathField.setText(param.getAdbPath());
        adbPathField.discardAllEdits();
        detectedAdbLabel.setText(
                Constant.messages.getString(
                        "adbconnect.options.adbpath.detected", new AdbLocator().resolve(null)));
        useAdbReverseCheckBox.setSelected(param.isUseAdbReverse());
        proxyHostField.setText(param.getProxyHost());
        proxyHostField.discardAllEdits();
        timeoutSpinner.setValue(param.getCommandTimeout());
        updateProxyHostState();
    }

    @Override
    public void validateParam(Object obj) throws Exception {
        String path = adbPathField.getText().trim();
        if (!path.isEmpty() && path.contains(File.separator) && !new File(path).isFile()) {
            adbPathField.requestFocusInWindow();
            throw new IllegalArgumentException(
                    Constant.messages.getString("adbconnect.options.adbpath.invalid", path));
        }
        if (!useAdbReverseCheckBox.isSelected() && proxyHostField.getText().isBlank()) {
            proxyHostField.requestFocusInWindow();
            throw new IllegalArgumentException(
                    Constant.messages.getString("adbconnect.options.proxyhost.empty"));
        }
    }

    @Override
    public void saveParam(Object obj) throws Exception {
        AdbConnectParam param = ((OptionsParam) obj).getParamSet(AdbConnectParam.class);
        param.setAdbPath(adbPathField.getText());
        param.setUseAdbReverse(useAdbReverseCheckBox.isSelected());
        param.setProxyHost(proxyHostField.getText());
        param.setCommandTimeout(timeoutSpinner.getValue());
    }

    @Override
    public String getHelpIndex() {
        return "addon.adbconnect.options";
    }
}
