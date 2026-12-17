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

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Unit test for {@link AdbLocator}. */
class AdbLocatorUnitTest {

    @Test
    void shouldUseConfiguredPath() {
        AdbLocator locator = new AdbLocator(Map.of(), "Mac OS X", "/Users/me", p -> true);
        assertThat(locator.resolve("  /custom/adb "), is(equalTo("/custom/adb")));
    }

    @Test
    void shouldPreferAndroidHome() {
        Path expected = Paths.get("/sdk", "platform-tools", "adb");
        Map<String, String> env = new HashMap<>();
        env.put("ANDROID_HOME", "/sdk");
        AdbLocator locator =
                new AdbLocator(env, "Linux", "/home/me", p -> p.equals(expected) || isHomeSdk(p));
        assertThat(locator.resolve(""), is(equalTo(expected.toString())));
    }

    @Test
    void shouldFindMacDefaultSdk() {
        Path expected = Paths.get("/Users/me/Library/Android/sdk", "platform-tools", "adb");
        AdbLocator locator = new AdbLocator(Map.of(), "Mac OS X", "/Users/me", expected::equals);
        assertThat(locator.resolve(null), is(equalTo(expected.toString())));
    }

    @Test
    void shouldFindHomebrewOnMac() {
        Path expected = Paths.get("/opt/homebrew/bin", "adb");
        AdbLocator locator = new AdbLocator(Map.of(), "Mac OS X", "/Users/me", expected::equals);
        assertThat(locator.resolve(null), is(equalTo(expected.toString())));
    }

    @Test
    void shouldFindLinuxDefaultSdk() {
        Path expected = Paths.get("/home/me/Android/Sdk", "platform-tools", "adb");
        AdbLocator locator = new AdbLocator(Map.of(), "Linux", "/home/me", expected::equals);
        assertThat(locator.resolve(null), is(equalTo(expected.toString())));
    }

    @Test
    void shouldUseExeOnWindows() {
        Path expected =
                Paths.get(
                        "C_Users_me_AppData_Local", "Android", "Sdk", "platform-tools", "adb.exe");
        Map<String, String> env = new HashMap<>();
        env.put("LOCALAPPDATA", "C_Users_me_AppData_Local");
        AdbLocator locator = new AdbLocator(env, "Windows 11", "C_Users_me", expected::equals);
        assertThat(locator.resolve(null), is(equalTo(expected.toString())));
    }

    @Test
    void shouldFallBackToCommandName() {
        AdbLocator locator = new AdbLocator(Map.of(), "Linux", "/home/me", p -> false);
        assertThat(locator.resolve(null), is(equalTo("adb")));
    }

    private static boolean isHomeSdk(Path p) {
        return p.startsWith(Paths.get("/home/me"));
    }
}
