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
}
