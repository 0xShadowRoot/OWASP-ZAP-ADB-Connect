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

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Locale;
import java.util.Objects;

/**
 * A CA certificate in the format expected by the Android system trust store.
 *
 * <p>Android stores each CA certificate as a PEM file named {@code <subject_hash_old>.<n>}, where
 * {@code subject_hash_old} is the OpenSSL pre-1.0 subject hash (the first four bytes of the MD5
 * digest of the DER encoded subject, as a little-endian hexadecimal number). It is computed here so
 * that OpenSSL is not needed, neither on the host nor on the device (where it is not available).
 */
public final class AndroidCaCertificate {

    private static final String PEM_BEGIN = "-----BEGIN CERTIFICATE-----";
    private static final String PEM_END = "-----END CERTIFICATE-----";

    private final X509Certificate certificate;
    private final String subjectHash;
    private final String pem;

    public AndroidCaCertificate(X509Certificate certificate) {
        this.certificate = Objects.requireNonNull(certificate);
        this.subjectHash = subjectHashOld(certificate);
        this.pem = toPem(certificate);
    }

    /**
     * Creates an {@code AndroidCaCertificate} from a PEM or DER encoded certificate.
     *
     * @param data the certificate data.
     * @return the certificate.
     * @throws CertificateException if the data is not a valid X.509 certificate.
     */
    public static AndroidCaCertificate fromEncoded(byte[] data) throws CertificateException {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        X509Certificate cert =
                (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(data));
        return new AndroidCaCertificate(cert);
    }

    public X509Certificate getCertificate() {
        return certificate;
    }

    /**
     * Gets the OpenSSL {@code subject_hash_old} of the certificate.
     *
     * @return the hash, 8 lowercase hexadecimal characters.
     */
    public String getSubjectHash() {
        return subjectHash;
    }

    /**
     * Gets the name of the file in the Android trust store, assuming no hash collisions.
     *
     * @return the file name, for example {@code 9a5ba575.0}.
     */
    public String getFileName() {
        return subjectHash + ".0";
    }

    /**
     * Gets the certificate in PEM format, with Unix line endings.
     *
     * @return the PEM.
     */
    public String getPem() {
        return pem;
    }

    public byte[] getPemBytes() {
        return pem.getBytes(StandardCharsets.US_ASCII);
    }

    /**
     * Tells whether or not the certificate is a CA certificate (basic constraints CA:true), which
     * Android requires for trust anchors.
     *
     * @return {@code true} if it is a CA certificate, {@code false} otherwise.
     */
    public boolean isCa() {
        return certificate.getBasicConstraints() >= 0;
    }

    /**
     * Computes the OpenSSL {@code subject_hash_old} of the given certificate.
     *
     * @param certificate the certificate.
     * @return the hash, 8 lowercase hexadecimal characters.
     */
    public static String subjectHashOld(X509Certificate certificate) {
        byte[] subject = certificate.getSubjectX500Principal().getEncoded();
        byte[] md5;
        try {
            md5 = MessageDigest.getInstance("MD5").digest(subject);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("MD5 not available", e);
        }
        long hash =
                (md5[0] & 0xffL)
                        | ((md5[1] & 0xffL) << 8)
                        | ((md5[2] & 0xffL) << 16)
                        | ((md5[3] & 0xffL) << 24);
        return String.format(Locale.ROOT, "%08x", hash);
    }

    static String toPem(X509Certificate certificate) {
        byte[] der;
        try {
            der = certificate.getEncoded();
        } catch (CertificateEncodingException e) {
            throw new IllegalArgumentException("Unable to encode the certificate", e);
        }
        String base64 =
                Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                        .encodeToString(der);
        return PEM_BEGIN + "\n" + base64 + "\n" + PEM_END + "\n";
    }
}
