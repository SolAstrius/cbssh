/*
 * ConnectBot SSH Library
 * Copyright 2026 Kenny Root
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

package org.connectbot.sshlib

import org.connectbot.sshlib.crypto.MldsaAlgorithm
import org.connectbot.sshlib.crypto.withMldsaTestProvider
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.parallel.ResourceLock
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** OpenSSH 10.6 certificates issued by an `ssh-mldsa44-ed25519` authority. */
@ResourceLock("JCA_PROVIDERS")
class MldsaCertificateAuthorityTest {
    private val authority = certificateAuthority("mldsa44-ed25519")

    @Test
    fun `user certificate from an ML-DSA authority decodes without a provider`() {
        val certificate = certificateFixture("user-ed25519-ca-mldsa44-ed25519")
        assertEquals(SshCertificate.Type.USER, certificate.type)
        assertEquals("ssh-ed25519-cert-v01@openssh.com", certificate.algorithmName)
        assertEquals("user-ed25519-ca-mldsa44-ed25519", certificate.keyId)
        assertEquals(120uL, certificate.serial)
        assertEquals(listOf("certificate-access"), certificate.principals)
        assertEquals(authority, certificate.signatureKey)
        assertEquals("ssh-mldsa44-ed25519", certificate.signatureKey.type)
        assertEquals(certificateFixture("user-ed25519").publicKey, certificate.publicKey)
        assertEquals(certificate.encoded.toList(), certificate.toAuthPublicKey().publicKeyBlob.toList())
    }

    @Test
    fun `default policy presents the certificate whether or not a provider is installed`() {
        val certificate = certificateFixture("user-ed25519-ca-mldsa44-ed25519")
        assertFalse(MldsaAlgorithm.MLDSA44_ED25519.isAvailable())
        assertTrue(SshCryptoPolicy.resolve().acceptsKey(certificate.encoded, AlgorithmCategory.PUBKEY))
        assertFalse(SshCryptoPolicy.resolve(CryptoPolicyPreset.FIPS).acceptsKey(certificate.encoded, AlgorithmCategory.PUBKEY))
        withMldsaTestProvider {
            assertTrue(SshCryptoPolicy.resolve().acceptsKey(certificate.encoded, AlgorithmCategory.PUBKEY))
        }
    }

    @Test
    fun `host certificate signed by an ML-DSA authority verifies only with a provider`() {
        val certificate = certificateFixture("host-ed25519-ca-mldsa44-ed25519")
        val key = PublicKey(certificate.algorithmName, certificate.encoded)
        assertFalse(verifyHostCertificate(key, "localhost", listOf(authority)))
        withMldsaTestProvider {
            assertTrue(validCertificateSignature(certificate))
            assertTrue(verifyHostCertificate(key, "localhost", listOf(authority)))
            assertFalse(verifyHostCertificate(key, "other.example.test.invalid", listOf(authority)))
            val tampered = certificate.encoded.apply { this[size - 1] = (this[size - 1].toInt() xor 1).toByte() }
            assertFalse(verifyHostCertificate(PublicKey(certificate.algorithmName, tampered), "localhost", listOf(authority)))
        }
    }

    @Test
    fun `ML-DSA certificates use OpenSSH's unsuffixed type name`() {
        val user = certificateFixture("user-mldsa44-ed25519")
        assertEquals("ssh-mldsa44-ed25519-cert", user.algorithmName)
        assertEquals(SshCertificate.Type.USER, user.type)
        // The fixture certifies the authority's own key, so the certified key equals the CA key.
        assertEquals(PublicKey("ssh-mldsa44-ed25519", authority.encoded), user.publicKey)
        assertEquals(authority, user.signatureKey)
        assertEquals(user.encoded.toList(), SshCertificate.decode(user.encoded).encoded.toList())
        assertEquals("ssh-mldsa44-ed25519-cert", user.toAuthPublicKey().algorithmName)
        val host = certificateFixture("host-mldsa44-ed25519")
        assertEquals(SshCertificate.Type.HOST, host.type)
        assertEquals(listOf("localhost", "*.example.test"), host.principals)
    }

    @Test
    fun `ML-DSA host certificate verifies with a provider and fails closed without one`() {
        val certificate = certificateFixture("host-mldsa44-ed25519")
        val key = PublicKey(certificate.algorithmName, certificate.encoded)
        assertFalse(verifyHostCertificate(key, "localhost", listOf(authority)))
        withMldsaTestProvider {
            assertTrue(verifyHostCertificate(key, "localhost", listOf(authority)))
            assertTrue(verifyHostCertificate(key, "db.example.test", listOf(authority)))
            assertFalse(verifyHostCertificate(key, "example.test", listOf(authority)))
            assertFalse(verifyHostCertificate(key, "localhost", listOf(certificateAuthority())))
            assertTrue(SshCryptoPolicy.resolve().acceptsKey(certificateFixture("user-mldsa44-ed25519").encoded, AlgorithmCategory.PUBKEY))
        }
    }

    @Test
    fun `known_hosts patterns match like OpenSSH`() {
        assertTrue(KnownHostsPatterns.matches("*.srv.astr.to", "arcturus.srv.astr.to"))
        assertFalse(KnownHostsPatterns.matches("*.srv.astr.to", "arcturus.srv.astr.to", 2222))
        assertTrue(KnownHostsPatterns.matches("[*.srv.astr.to]:2222", "arcturus.srv.astr.to", 2222))
        assertTrue(KnownHostsPatterns.matches("10.0.0.*", "10.0.0.7"))
        assertFalse(KnownHostsPatterns.matches("10.0.0.*", "10.0.1.7"))
        assertTrue(KnownHostsPatterns.matches("[daninc.ru]:8022", "daninc.ru", 8022))
        assertFalse(KnownHostsPatterns.matches("[daninc.ru]:8022", "daninc.ru"))
        assertFalse(KnownHostsPatterns.matches("*.example.test,!old.example.test", "old.example.test"))
        assertTrue(KnownHostsPatterns.matches("*.example.test,!old.example.test", "NEW.example.test"))
    }
}
