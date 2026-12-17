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

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.zaproxy.addon.adbconnect.adb.AdbClient;
import org.zaproxy.addon.adbconnect.adb.AdbException;
import org.zaproxy.addon.adbconnect.adb.CommandResult;
import org.zaproxy.addon.adbconnect.adb.RootMethod;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/** Unit test for {@link AdbConnectService}. */
class AdbConnectServiceUnitTest {

    private static final String SERIAL = "emulator-5554";
    private static final int PORT = 8090;

    private AdbClient adb;
    private ZapEnvironment zap;
    private AdbConnectParam param;
    private List<String> logs;
    private AdbConnectService service;

    @BeforeEach
    void setUp() throws Exception {
        adb = mock(AdbClient.class);
        zap = mock(ZapEnvironment.class);
        given(zap.getProxyAddress()).willReturn("localhost");
        given(zap.getProxyPort()).willReturn(PORT);
        param = new AdbConnectParam();
        param.load(new ZapXmlConfiguration());
        logs = new ArrayList<>();
        service = new AdbConnectService(adb, param, zap, logs::add);
    }

    @Test
    void shouldSetProxyThroughAdbReverse() throws Exception {
        // Given
        given(adb.shell(eq(SERIAL), anyString())).willReturn(ok(""));
        given(adb.shell(SERIAL, "settings get global http_proxy"))
                .willReturn(ok("127.0.0.1:" + PORT));
        // When
        String proxy = service.setProxy(SERIAL);
        // Then
        assertThat(proxy, is(equalTo("127.0.0.1:" + PORT)));
        verify(adb).reverse(SERIAL, PORT, PORT);
        verify(adb).shell(SERIAL, "settings put global http_proxy '127.0.0.1:" + PORT + "'");
    }

    @Test
    void shouldSetProxyWithConfiguredHost() throws Exception {
        // Given
        param.setUseAdbReverse(false);
        param.setProxyHost("10.0.3.2");
        given(adb.shell(eq(SERIAL), anyString())).willReturn(ok(""));
        given(adb.shell(SERIAL, "settings get global http_proxy"))
                .willReturn(ok("10.0.3.2:" + PORT));
        // When
        String proxy = service.setProxy(SERIAL);
        // Then
        assertThat(proxy, is(equalTo("10.0.3.2:" + PORT)));
        verify(adb, never()).reverse(anyString(), anyInt(), anyInt());
    }

    @Test
    void shouldFailIfProxyNotApplied() throws Exception {
        given(adb.shell(eq(SERIAL), anyString())).willReturn(ok(""));
        given(adb.shell(SERIAL, "settings get global http_proxy")).willReturn(ok("null"));
        assertThrows(AdbException.class, () -> service.setProxy(SERIAL));
    }

    @Test
    void shouldClearProxyAndRemoveReverse() throws Exception {
        // Given
        given(adb.shell(eq(SERIAL), anyString())).willReturn(ok(""));
        given(adb.shell(SERIAL, "settings get global http_proxy"))
                .willReturn(ok("127.0.0.1:" + PORT));
        given(adb.removeReverse(SERIAL, PORT)).willReturn(true);
        // When
        service.clearProxy(SERIAL);
        // Then
        verify(adb).shell(SERIAL, "settings put global http_proxy :0");
        verify(adb).removeReverse(SERIAL, PORT);
    }

    @Test
    void shouldRequireRootToInjectCertificate() throws Exception {
        given(adb.detectRoot(SERIAL)).willReturn(RootMethod.NONE);
        assertThrows(AdbException.class, () -> service.injectCertificate(SERIAL));
        verify(zap, never()).getRootCaCertificate();
    }

    @Test
    void shouldRequireSerial() {
        assertThrows(AdbException.class, () -> service.setProxy(" "));
        assertThrows(AdbException.class, () -> service.injectCertificate(null));
    }

    @Test
    void shouldOpenQuotedUrl() throws Exception {
        given(adb.shell(eq(SERIAL), anyString())).willReturn(ok("Starting: Intent"));
        service.openUrl(SERIAL, "https://example.com/?a=1&b='x'");
        verify(adb)
                .shell(
                        SERIAL,
                        "am start -a android.intent.action.VIEW -d"
                                + " 'https://example.com/?a=1&b='\\''x'\\'''");
    }

    @ParameterizedTest
    @CsvSource({
        "localhost,true",
        "127.0.0.1,true",
        "0.0.0.0,true",
        "::,true",
        "::1,true",
        "192.168.1.10,false",
        "zap.example.com,false"
    })
    void shouldDetectLocalAddresses(String address, boolean local) {
        assertThat(AdbConnectService.isLocalAddress(address), is(equalTo(local)));
    }

    private static CommandResult ok(String output) {
        return new CommandResult(0, output, false);
    }
}
