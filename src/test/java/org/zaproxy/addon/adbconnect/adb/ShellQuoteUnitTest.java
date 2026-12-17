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
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** Unit test for {@link ShellQuote} and {@link RootMethod}. */
class ShellQuoteUnitTest {

    @ParameterizedTest
    @CsvSource(
            delimiter = '|',
            quoteCharacter = '~',
            value = {
                "abc|'abc'",
                "https://example.com/?a=1&b=$(id)|'https://example.com/?a=1&b=$(id)'",
                "it's|'it'\\''s'",
                "\"q\" `x`|'\"q\" `x`'"
            })
    void shouldQuoteForDeviceShell(String value, String expected) {
        assertThat(ShellQuote.quote(value), is(equalTo(expected)));
    }

    @Test
    void shouldQuoteEmptyValue() {
        assertThat(ShellQuote.quote(""), is(equalTo("''")));
        assertThat(ShellQuote.quote(null), is(equalTo("''")));
    }

    @Test
    void shouldWrapCommandsForEachRootMethod() {
        String cmd = "sh /data/local/tmp/x.sh";
        assertThat(RootMethod.ADB_ROOT.wrap(cmd), is(equalTo(cmd)));
        assertThat(RootMethod.SU_C.wrap(cmd), is(equalTo("su -c 'sh /data/local/tmp/x.sh'")));
        assertThat(
                RootMethod.SU_UID.wrap(cmd), is(equalTo("su 0 sh -c 'sh /data/local/tmp/x.sh'")));
        assertThrows(IllegalStateException.class, () -> RootMethod.NONE.wrap(cmd));
    }
}
