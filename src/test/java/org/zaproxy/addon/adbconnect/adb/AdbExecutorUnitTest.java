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
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.lessThan;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

/** Unit test for {@link AdbExecutor}, using a fake {@code adb} script. */
@DisabledOnOs(OS.WINDOWS)
class AdbExecutorUnitTest {

    @TempDir Path tempDir;

    private Path fakeAdb;
    private List<String> logs;

    @BeforeEach
    void setUp() throws Exception {
        fakeAdb = tempDir.resolve("adb");
        Files.write(
                fakeAdb,
                ("#!/bin/sh\n"
                                + "if [ \"$1\" = sleep ]; then sleep 30; fi\n"
                                + "for a in \"$@\"; do echo \"arg=$a\"; done\n"
                                + "echo err >&2\n"
                                + "exit 3\n")
                        .getBytes(StandardCharsets.UTF_8));
        fakeAdb.toFile().setExecutable(true);
        logs = new ArrayList<>();
    }

    @Test
    void shouldPassArgumentsVerbatimWithoutHostShell() throws Exception {
        // Given
        AdbExecutor executor = new AdbExecutor(fakeAdb::toString, logs::add);
        String tricky = "settings put global http_proxy '1.2.3.4:8080'; $(touch pwned)";
        // When
        CommandResult result =
                executor.run("emulator-5554", Duration.ofSeconds(10), "shell", tricky);
        // Then
        assertThat(result.getExitCode(), is(equalTo(3)));
        assertThat(
                result.getOutput(),
                is(equalTo("arg=-s\narg=emulator-5554\narg=shell\narg=" + tricky + "\nerr")));
        assertThat(Files.exists(Path.of("pwned")), is(false));
        assertThat(logs, hasItem("  (exit code 3)"));
    }

    @Test
    void shouldKillCommandOnTimeout() throws Exception {
        // Given
        AdbExecutor executor = new AdbExecutor(fakeAdb::toString, logs::add);
        long start = System.nanoTime();
        // When
        CommandResult result = executor.run(null, Duration.ofSeconds(1), "sleep");
        // Then
        assertThat(result.isTimedOut(), is(true));
        assertThat(result.isSuccess(), is(false));
        assertThat(Duration.ofNanos(System.nanoTime() - start).toSeconds(), is(lessThan(10L)));
    }

    @Test
    void shouldFailIfAdbNotFound() {
        AdbExecutor executor =
                new AdbExecutor(() -> tempDir.resolve("missing-adb").toString(), logs::add);
        assertThrows(
                AdbException.class, () -> executor.run(null, Duration.ofSeconds(5), "devices"));
    }
}
