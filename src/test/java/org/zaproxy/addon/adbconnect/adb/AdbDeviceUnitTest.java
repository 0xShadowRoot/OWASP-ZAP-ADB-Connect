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
package org.zaproxy.addon.adbconnect.adb;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;

/** Unit test for {@link AdbDevice}. */
class AdbDeviceUnitTest {

    @ParameterizedTest
    @NullAndEmptySource
    void shouldParseNoDevices(String output) {
        assertThat(AdbDevice.parse(output), is(empty()));
    }

    @Test
    void shouldParseDevicesLongFormat() {
        // Given
        String output =
                "* daemon not running; starting now at tcp:5037\n"
                        + "* daemon started successfully\n"
                        + "List of devices attached\n"
                        + "emulator-5554          device product:sdk_gphone64_arm64"
                        + " model:sdk_gphone64_arm64 device:emu64a transport_id:1\r\n"
                        + "R58M12ABCDE            unauthorized usb:1-1 transport_id:2\n"
                        + "192.168.1.20:5555      offline transport_id:3\n"
                        + "0123456789ABCDEF       no permissions (missing udev rules? user is in"
                        + " the plugdev group); see [http://developer.android.com/tools/device.html]"
                        + " usb:1-2\n"
                        + "\n";
        // When
        List<AdbDevice> devices = AdbDevice.parse(output);
        // Then
        assertThat(
                devices,
                contains(
                        new AdbDevice("emulator-5554", "device", "sdk_gphone64_arm64"),
                        new AdbDevice("R58M12ABCDE", "unauthorized", ""),
                        new AdbDevice("192.168.1.20:5555", "offline", ""),
                        new AdbDevice("0123456789ABCDEF", "no permissions", "")));
        assertThat(devices.get(0).isReady(), is(true));
        assertThat(devices.get(1).isReady(), is(false));
    }

    @Test
    void shouldParseDevicesShortFormat() {
        List<AdbDevice> devices =
                AdbDevice.parse("List of devices attached\nemulator-5556\tdevice\n");
        assertThat(devices, contains(new AdbDevice("emulator-5556", "device", "")));
    }

    @Test
    void shouldDisplayModelSerialAndState() {
        assertThat(
                new AdbDevice("emulator-5554", "device", "Pixel_7").toString(),
                is(equalTo("Pixel_7 (emulator-5554)")));
        assertThat(
                new AdbDevice("R58M12ABCDE", "unauthorized", "").toString(),
                is(equalTo("R58M12ABCDE [unauthorized]")));
    }
}
