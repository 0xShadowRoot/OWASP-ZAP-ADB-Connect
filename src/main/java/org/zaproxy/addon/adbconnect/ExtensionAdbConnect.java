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

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.Consumer;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.extension.Extension;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;
import org.zaproxy.addon.adbconnect.adb.AdbClient;
import org.zaproxy.addon.adbconnect.adb.AdbException;
import org.zaproxy.addon.adbconnect.adb.AdbExecutor;
import org.zaproxy.addon.adbconnect.adb.AdbLocator;
import org.zaproxy.addon.adbconnect.ui.AdbConnectPanel;
import org.zaproxy.addon.adbconnect.ui.OptionsAdbConnectPanel;
import org.zaproxy.addon.adbconnect.ui.PopupMenuItemOpenOnDevice;
import org.zaproxy.addon.network.ExtensionNetwork;

/**
 * The ADB Connect extension: configures Android devices to be intercepted by ZAP, by setting the
 * device proxy and installing the ZAP Root CA certificate in the system trust store.
 */
public class ExtensionAdbConnect extends ExtensionAdaptor {

    public static final String NAME = "ExtensionAdbConnect";

    protected static final String PREFIX = "adbconnect";

    private static final Logger LOGGER = LogManager.getLogger(ExtensionAdbConnect.class);

    private static final List<Class<? extends Extension>> DEPENDENCIES =
            List.of(ExtensionNetwork.class);

    private final List<Consumer<String>> logListeners = new CopyOnWriteArrayList<>();

    private AdbConnectParam param;
    private AdbConnectService service;
    private ExecutorService executor;
    private AdbConnectPanel panel;

    public ExtensionAdbConnect() {
        super(NAME);
        setI18nPrefix(PREFIX);
    }

    @Override
    public String getUIName() {
        return Constant.messages.getString(PREFIX + ".name");
    }

    @Override
    public String getDescription() {
        return Constant.messages.getString(PREFIX + ".desc");
    }

    @Override
    public List<Class<? extends Extension>> getDependencies() {
        return DEPENDENCIES;
    }

    @Override
    public void init() {
        super.init();
        param = new AdbConnectParam();
        AdbLocator locator = new AdbLocator();
        AdbExecutor adbExecutor =
                new AdbExecutor(() -> locator.resolve(param.getAdbPath()), this::logCommand);
        AdbClient client = new AdbClient(adbExecutor, param::getCommandTimeoutDuration);
        service = new AdbConnectService(client, param, new NetworkZapEnvironment(), this::log);
        executor =
                Executors.newSingleThreadExecutor(
                        r -> {
                            Thread thread = new Thread(r, "ZAP-AdbConnect");
                            thread.setDaemon(true);
                            return thread;
                        });
    }

    @Override
    public void hook(ExtensionHook extensionHook) {
        super.hook(extensionHook);

        extensionHook.addOptionsParamSet(param);
        extensionHook.addApiImplementor(new AdbConnectApi(this));

        if (hasView()) {
            panel = new AdbConnectPanel(this);
            extensionHook.getHookView().addStatusPanel(panel);
            extensionHook.getHookView().addOptionPanel(new OptionsAdbConnectPanel());
            extensionHook.getHookMenu().addPopupMenuItem(new PopupMenuItemOpenOnDevice(this));
        }
    }

    @Override
    public boolean canUnload() {
        return true;
    }

    @Override
    public void unload() {
        super.unload();
        if (executor != null) {
            executor.shutdownNow();
        }
        logListeners.clear();
    }

    public AdbConnectParam getParam() {
        return param;
    }

    public AdbConnectService getService() {
        return service;
    }

    /**
     * Gets the serial of the device selected in the ADB Connect panel.
     *
     * @return the serial, or {@code null} if none selected or no view.
     */
    public String getSelectedDeviceSerial() {
        return panel == null ? null : panel.getSelectedSerial();
    }

    /**
     * Adds a listener of the log messages of the operations.
     *
     * @param listener the listener, called from any thread.
     */
    public void addLogListener(Consumer<String> listener) {
        logListeners.add(listener);
    }

    public void removeLogListener(Consumer<String> listener) {
        logListeners.remove(listener);
    }

    void log(String message) {
        LOGGER.info(message);
        notifyLogListeners(message);
    }

    private void logCommand(String message) {
        LOGGER.debug(message);
        notifyLogListeners(message);
    }

    private void notifyLogListeners(String message) {
        for (Consumer<String> listener : logListeners) {
            try {
                listener.accept(message);
            } catch (Exception e) {
                LOGGER.warn("Log listener failed: {}", e.getMessage(), e);
            }
        }
    }

    /** A task that runs ADB operations. */
    @FunctionalInterface
    public interface AdbTask<T> {
        T run(AdbConnectService service) throws AdbException;
    }

    /**
     * Submits a task to be run in the background. Tasks are run one at a time, in order.
     *
     * @param task the task.
     * @return the future of the task.
     * @throws RejectedExecutionException if the extension was unloaded.
     */
    public <T> Future<T> submit(AdbTask<T> task) {
        return executor.submit(() -> task.run(service));
    }

    /**
     * Runs a task in the background and waits for it to finish.
     *
     * @param task the task.
     * @return the result of the task.
     * @throws AdbException if the task failed.
     */
    public <T> T runAndWait(AdbTask<T> task) throws AdbException {
        try {
            return submit(task).get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AdbException("Interrupted.", e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof AdbException) {
                throw (AdbException) cause;
            }
            throw new AdbException(String.valueOf(cause), cause);
        } catch (RejectedExecutionException e) {
            throw new AdbException("The ADB Connect add-on is not running.", e);
        }
    }
}
