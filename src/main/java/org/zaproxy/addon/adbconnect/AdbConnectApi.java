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

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import net.sf.json.JSONObject;
import org.zaproxy.addon.adbconnect.adb.AdbDevice;
import org.zaproxy.addon.adbconnect.adb.AdbException;
import org.zaproxy.zap.extension.api.ApiAction;
import org.zaproxy.zap.extension.api.ApiException;
import org.zaproxy.zap.extension.api.ApiImplementor;
import org.zaproxy.zap.extension.api.ApiResponse;
import org.zaproxy.zap.extension.api.ApiResponseElement;
import org.zaproxy.zap.extension.api.ApiResponseList;
import org.zaproxy.zap.extension.api.ApiResponseSet;
import org.zaproxy.zap.extension.api.ApiView;

/**
 * The ZAP API of the ADB Connect add-on, allows to automate the device setup (e.g. in daemon mode).
 *
 * <p>The {@code serial} parameter is optional when exactly one device is connected.
 */
public class AdbConnectApi extends ApiImplementor {

    private static final String PREFIX = "adbConnect";

    static final String VIEW_DEVICES = "devices";
    static final String VIEW_DEVICE_INFO = "deviceInfo";

    static final String ACTION_SET_PROXY = "setProxy";
    static final String ACTION_CLEAR_PROXY = "clearProxy";
    static final String ACTION_INJECT_CERTIFICATE = "injectCertificate";
    static final String ACTION_REMOVE_CERTIFICATE = "removeCertificate";
    static final String ACTION_OPEN_URL = "openUrl";

    static final String PARAM_SERIAL = "serial";
    static final String PARAM_URL = "url";

    private static final String[] SERIAL_ONLY = {PARAM_SERIAL};

    private final ExtensionAdbConnect extension;

    public AdbConnectApi(ExtensionAdbConnect extension) {
        this.extension = extension;

        addApiView(new ApiView(VIEW_DEVICES));
        addApiView(new ApiView(VIEW_DEVICE_INFO, null, SERIAL_ONLY));

        addApiAction(new ApiAction(ACTION_SET_PROXY, null, SERIAL_ONLY));
        addApiAction(new ApiAction(ACTION_CLEAR_PROXY, null, SERIAL_ONLY));
        addApiAction(new ApiAction(ACTION_INJECT_CERTIFICATE, null, SERIAL_ONLY));
        addApiAction(new ApiAction(ACTION_REMOVE_CERTIFICATE, null, SERIAL_ONLY));
        addApiAction(new ApiAction(ACTION_OPEN_URL, new String[] {PARAM_URL}, SERIAL_ONLY));
    }

    @Override
    public String getPrefix() {
        return PREFIX;
    }

    @Override
    protected String getI18nPrefix() {
        return ExtensionAdbConnect.PREFIX;
    }

    @Override
    public ApiResponse handleApiView(String name, JSONObject params) throws ApiException {
        try {
            switch (name) {
                case VIEW_DEVICES:
                    List<AdbDevice> devices = extension.runAndWait(AdbConnectService::listDevices);
                    ApiResponseList list = new ApiResponseList(name);
                    for (AdbDevice device : devices) {
                        Map<String, String> values = new LinkedHashMap<>();
                        values.put("serial", device.getSerial());
                        values.put("state", device.getState());
                        values.put("model", device.getModel());
                        list.addItem(new ApiResponseSet<>("device", values));
                    }
                    return list;

                case VIEW_DEVICE_INFO:
                    String serial = resolveSerial(params);
                    Map<String, String> info = extension.runAndWait(s -> s.checkDevice(serial));
                    return new ApiResponseSet<>(name, info);

                default:
                    throw new ApiException(ApiException.Type.BAD_VIEW);
            }
        } catch (AdbException e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, e.getMessage());
        }
    }

    @Override
    public ApiResponse handleApiAction(String name, JSONObject params) throws ApiException {
        switch (name) {
            case ACTION_SET_PROXY:
            case ACTION_CLEAR_PROXY:
            case ACTION_INJECT_CERTIFICATE:
            case ACTION_REMOVE_CERTIFICATE:
            case ACTION_OPEN_URL:
                break;
            default:
                throw new ApiException(ApiException.Type.BAD_ACTION);
        }
        try {
            final String serial = resolveSerial(params);
            switch (name) {
                case ACTION_SET_PROXY:
                    return new ApiResponseElement(
                            name, extension.runAndWait(s -> s.setProxy(serial)));

                case ACTION_CLEAR_PROXY:
                    extension.runAndWait(
                            s -> {
                                s.clearProxy(serial);
                                return null;
                            });
                    return ApiResponseElement.OK;

                case ACTION_INJECT_CERTIFICATE:
                    return new ApiResponseElement(
                            name, extension.runAndWait(s -> s.injectCertificate(serial)));

                case ACTION_REMOVE_CERTIFICATE:
                    extension.runAndWait(
                            s -> {
                                s.removeCertificate(serial);
                                return null;
                            });
                    return ApiResponseElement.OK;

                case ACTION_OPEN_URL:
                default:
                    String url = getParam(params, PARAM_URL, "");
                    extension.runAndWait(
                            s -> {
                                s.openUrl(serial, url);
                                return null;
                            });
                    return ApiResponseElement.OK;
            }
        } catch (AdbException e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, e.getMessage());
        }
    }

    private String resolveSerial(JSONObject params) throws AdbException, ApiException {
        String serial = getParam(params, PARAM_SERIAL, "").trim();
        if (!serial.isEmpty()) {
            return serial;
        }
        List<AdbDevice> ready =
                extension.runAndWait(AdbConnectService::listDevices).stream()
                        .filter(AdbDevice::isReady)
                        .collect(Collectors.toList());
        if (ready.size() == 1) {
            return ready.get(0).getSerial();
        }
        throw new ApiException(
                ApiException.Type.MISSING_PARAMETER,
                PARAM_SERIAL
                        + " (required when "
                        + (ready.isEmpty() ? "no device is" : "more than one device is")
                        + " connected)");
    }
}
