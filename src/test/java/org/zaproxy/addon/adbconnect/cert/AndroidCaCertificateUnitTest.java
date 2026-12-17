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
import static org.hamcrest.Matchers.endsWith;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.startsWith;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateException;
import java.util.Base64;
import org.junit.jupiter.api.Test;

/** Unit test for {@link AndroidCaCertificate}. */
class AndroidCaCertificateUnitTest {

    /**
     * CA certificate, subject {@code C=xx, ST=xx, L=xx, O=OWASP Root CA, OU=ZAP Root CA, CN=ZAP
     * Root CA}, {@code openssl x509 -noout -subject_hash_old} = {@code e937ed69}.
     */
    static final String CA_PEM =
            "-----BEGIN CERTIFICATE-----\n"
                    + "MIICaTCCAdKgAwIBAgIJAK92ZVoKSX/rMA0GCSqGSIb3DQEBCwUAMGsxCzAJBgNV\n"
                    + "BAYTAnh4MQswCQYDVQQIDAJ4eDELMAkGA1UEBwwCeHgxFjAUBgNVBAoMDU9XQVNQ\n"
                    + "IFJvb3QgQ0ExFDASBgNVBAsMC1pBUCBSb290IENBMRQwEgYDVQQDDAtaQVAgUm9v\n"
                    + "dCBDQTAgFw0yNjEyMTcwNDA1MTRaGA8yMTI2MTEyMzA0MDUxNFowazELMAkGA1UE\n"
                    + "BhMCeHgxCzAJBgNVBAgMAnh4MQswCQYDVQQHDAJ4eDEWMBQGA1UECgwNT1dBU1Ag\n"
                    + "Um9vdCBDQTEUMBIGA1UECwwLWkFQIFJvb3QgQ0ExFDASBgNVBAMMC1pBUCBSb290\n"
                    + "IENBMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDqw1ZB+pfIATUWV8kh5H9P\n"
                    + "LEQAtBQM7V0fAIXLtiF+UC2HHtV5zP/zqJ40VcNianYdHJ6tvYo8HbBfMEejtd7h\n"
                    + "lq/BUIA42cx41QmLgJeqf5tvYlmDMvVSnbgyFM87k8Gd8ztW+Vj00TxU5qDJiH51\n"
                    + "yx/1S3+yPRu4IwNE8VT6qQIDAQABoxMwETAPBgNVHRMBAf8EBTADAQH/MA0GCSqG\n"
                    + "SIb3DQEBCwUAA4GBAIx54fkE5pvnk94dxQUquyHyN2rZ6dGtsHgPgATQ1yZRzcYM\n"
                    + "85mEi266GJ7RNP9hHdz9vd5kUJU4+r//NS+EFuIB1lsDnBB0tu+ZppaywAny3gl2\n"
                    + "G3b1TNtXvPtoM8E5dmM8FZ9ytn5rRy9O3Mb3HI6z91QxxKyFjZFIiNX46bcy\n"
                    + "-----END CERTIFICATE-----\n";

    /** Leaf certificate, {@code CN=example.com}, subject_hash_old = {@code 38557bfa}. */
    static final String LEAF_PEM =
            "-----BEGIN CERTIFICATE-----\n"
                    + "MIIBvDCCASWgAwIBAgIJAJlGfDpjLGtIMA0GCSqGSIb3DQEBCwUAMBYxFDASBgNV\n"
                    + "BAMMC2V4YW1wbGUuY29tMCAXDTI2MTIxNzA0MDUxNFoYDzIxMjYxMTIzMDQwNTE0\n"
                    + "WjAWMRQwEgYDVQQDDAtleGFtcGxlLmNvbTCBnzANBgkqhkiG9w0BAQEFAAOBjQAw\n"
                    + "gYkCgYEAuWJR1yTKxQsvv7P5BgwOnViimsivd3n36RlPPySERDIAaPxbYrneNHZF\n"
                    + "tF7MuSKRMn4R2eLld6DoiSmw65Bdsf3REoDlpc+dEf4EJOcf8zXQDGzuZVGq7V3D\n"
                    + "omvCgOAXFF5mzMnQipnXCfNiYM6K0yXAsIo6DT5c9yJuCrCn0PMCAwEAAaMQMA4w\n"
                    + "DAYDVR0TAQH/BAIwADANBgkqhkiG9w0BAQsFAAOBgQAsJsFoimCB186snZbUAFn9\n"
                    + "5AlAclF0gimwzOc+abf31ca9jvX9wTGN5cUoMZfbyR3lxD5/0aMDtCIabx9zRhCL\n"
                    + "XQJ21KE7+7dZdvlugg4aeEooTVPbqWwkF3C8Tk8BlICGAyD/yI1bDzwk2u6ReJbN\n"
                    + "RTJSb9SUlkrvnnM0JOg81w==\n"
                    + "-----END CERTIFICATE-----\n";

    static AndroidCaCertificate caCertificate() throws CertificateException {
        return AndroidCaCertificate.fromEncoded(CA_PEM.getBytes(StandardCharsets.US_ASCII));
    }

    @Test
    void shouldComputeOpenSslSubjectHashOld() throws Exception {
        assertThat(caCertificate().getSubjectHash(), is(equalTo("e937ed69")));
        assertThat(
                AndroidCaCertificate.fromEncoded(LEAF_PEM.getBytes(StandardCharsets.US_ASCII))
                        .getSubjectHash(),
                is(equalTo("38557bfa")));
    }

    @Test
    void shouldUseHashWithZeroSuffixAsFileName() throws Exception {
        assertThat(caCertificate().getFileName(), is(equalTo("e937ed69.0")));
    }

    @Test
    void shouldProducePemWithUnixLineEndings() throws Exception {
        String pem = caCertificate().getPem();
        assertThat(pem, startsWith("-----BEGIN CERTIFICATE-----\n"));
        assertThat(pem, endsWith("\n-----END CERTIFICATE-----\n"));
        assertThat(pem, not(containsString("\r")));
        assertThat(pem, is(equalTo(CA_PEM)));
    }

    @Test
    void shouldParseDerEncodedCertificate() throws Exception {
        String base64 =
                CA_PEM.replace("-----BEGIN CERTIFICATE-----", "")
                        .replace("-----END CERTIFICATE-----", "")
                        .replace("\n", "");
        byte[] der = Base64.getDecoder().decode(base64);
        AndroidCaCertificate cert = AndroidCaCertificate.fromEncoded(der);
        assertThat(cert.getSubjectHash(), is(equalTo("e937ed69")));
    }

    @Test
    void shouldDetectCaCertificates() throws Exception {
        assertThat(caCertificate().isCa(), is(true));
        assertThat(
                AndroidCaCertificate.fromEncoded(LEAF_PEM.getBytes(StandardCharsets.US_ASCII))
                        .isCa(),
                is(false));
    }

    @Test
    void shouldFailForInvalidData() {
        assertThrows(
                CertificateException.class,
                () ->
                        AndroidCaCertificate.fromEncoded(
                                "not a cert".getBytes(StandardCharsets.US_ASCII)));
    }
}
