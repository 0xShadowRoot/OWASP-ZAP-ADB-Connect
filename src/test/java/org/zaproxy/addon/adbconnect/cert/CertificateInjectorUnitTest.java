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
package org.zaproxy.addon.adbconnect.cert;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.zaproxy.addon.adbconnect.adb.AdbClient;
import org.zaproxy.addon.adbconnect.adb.AdbException;
import org.zaproxy.addon.adbconnect.adb.CommandResult;
import org.zaproxy.addon.adbconnect.adb.RootMethod;

/** Unit test for {@link CertificateInjector}. */
class CertificateInjectorUnitTest {

    private static final String SERIAL = "emulator-5554";

    private AdbClient adb;
    private List<String> logs;
    private CertificateInjector injector;

    @BeforeEach
    void setUp() {
        adb = mock(AdbClient.class);
        logs = new ArrayList<>();
        injector = new CertificateInjector(adb, logs::add);
    }

    @ParameterizedTest
    @ValueSource(strings = {"inject-ca.sh", "remove-ca.sh"})
    void shouldLoadScriptsWithUnixLineEndings(String name) {
        String script = CertificateInjector.loadScript(name);
        assertThat(script, containsString("#!/system/bin/sh"));
        assertThat(script, containsString("ZAP_ADB_RESULT=OK"));
        assertThat(script, not(containsString("\r")));
    }

    @Test
    void shouldRenderInjectScript() {
        Map<String, String> values = injectValues("e937ed69");
        String script =
                CertificateInjector.renderScript(
                        CertificateInjector.loadScript("inject-ca.sh"), values);
        assertThat(script, containsString("CERT_HASH='e937ed69'"));
        assertThat(script, containsString("CERT_SRC='" + CertificateInjector.CERT_PATH + "'"));
        assertThat(script, containsString("/apex/com.android.conscrypt/cacerts"));
        assertThat(script, containsString("nsenter --mount="));
        assertThat(script, not(containsString("@@")));
        assertThat(script, not(containsString("setenforce")));
    }

    @Test
    void shouldRejectInvalidHash() {
        Map<String, String> values = injectValues("'; reboot; '");
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        CertificateInjector.renderScript(
                                CertificateInjector.loadScript("inject-ca.sh"), values));
    }

    @Test
    void shouldRejectUnresolvedPlaceholders() {
        assertThrows(
                IllegalArgumentException.class,
                () -> CertificateInjector.renderScript("A='@@X@@'", new LinkedHashMap<>()));
    }

    @Test
    void shouldParseOkResult() throws Exception {
        CommandResult result =
                new CommandResult(0, "[device] Installed x\nZAP_ADB_RESULT=OK e937ed69.0", false);
        assertThat(CertificateInjector.parseResult(result, "x"), is(equalTo("e937ed69.0")));
    }

    @Test
    void shouldFailOnFailResult() {
        CommandResult result =
                new CommandResult(1, "ZAP_ADB_RESULT=FAIL cannot mount tmpfs", false);
        AdbException e =
                assertThrows(
                        AdbException.class, () -> CertificateInjector.parseResult(result, "x"));
        assertThat(e.getMessage(), containsString("cannot mount tmpfs"));
    }

    @Test
    void shouldFailWithoutResultMarker() {
        CommandResult result = new CommandResult(0, "su: permission denied", false);
        assertThrows(AdbException.class, () -> CertificateInjector.parseResult(result, "x"));
    }

    @Test
    void shouldFailOnTimeout() {
        CommandResult result = new CommandResult(-1, "", true);
        assertThrows(AdbException.class, () -> CertificateInjector.parseResult(result, "x"));
    }

    @Test
    void shouldInjectCertificate() throws Exception {
        // Given
        AndroidCaCertificate cert = AndroidCaCertificateUnitTest.caCertificate();
        given(adb.shell(eq(SERIAL), anyString())).willReturn(ok(""));
        given(adb.rootShell(eq(SERIAL), eq(RootMethod.SU_C), anyString())).willReturn(ok(""));
        given(
                        adb.rootShell(
                                SERIAL,
                                RootMethod.SU_C,
                                "sh " + CertificateInjector.INJECT_SCRIPT_PATH))
                .willReturn(ok("ZAP_ADB_RESULT=OK e937ed69.0"));
        // When
        String file = injector.inject(SERIAL, RootMethod.SU_C, cert);
        // Then
        assertThat(file, is(equalTo("e937ed69.0")));
        verify(adb).push(eq(SERIAL), any(Path.class), eq(CertificateInjector.CERT_PATH));
        verify(adb).push(eq(SERIAL), any(Path.class), eq(CertificateInjector.INJECT_SCRIPT_PATH));
        verify(adb).shell(SERIAL, "mkdir -p " + CertificateInjector.WORK_DIR);
    }

    @Test
    void shouldNotInjectWithoutRoot() throws Exception {
        AndroidCaCertificate cert = AndroidCaCertificateUnitTest.caCertificate();
        assertThrows(AdbException.class, () -> injector.inject(SERIAL, RootMethod.NONE, cert));
        verify(adb, never()).push(anyString(), any(Path.class), anyString());
    }

    private static Map<String, String> injectValues(String hash) {
        Map<String, String> values = new LinkedHashMap<>();
        values.put("CERT_PATH", CertificateInjector.CERT_PATH);
        values.put("CERT_HASH", hash);
        values.put("SCRIPT_PATH", CertificateInjector.INJECT_SCRIPT_PATH);
        values.put("WORK_DIR", CertificateInjector.WORK_DIR);
        return values;
    }

    private static CommandResult ok(String output) {
        return new CommandResult(0, output, false);
    }
}
