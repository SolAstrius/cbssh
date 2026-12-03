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

package org.connectbot.sshlib.client

import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.connectbot.sshlib.AuthHandler
import org.connectbot.sshlib.AuthPublicKey
import org.connectbot.sshlib.AuthResult
import org.connectbot.sshlib.CertificateAuthorityVerifier
import org.connectbot.sshlib.ConnectResult
import org.connectbot.sshlib.HostKeyVerifier
import org.connectbot.sshlib.KeyboardInteractiveCallback
import org.connectbot.sshlib.KnownHostsVerifier
import org.connectbot.sshlib.PublicKey
import org.connectbot.sshlib.SshCertificate
import org.connectbot.sshlib.SshClient
import org.connectbot.sshlib.SshClientConfig
import org.connectbot.sshlib.SshCryptoPolicy
import org.connectbot.sshlib.SshSigning
import org.connectbot.sshlib.crypto.MlKemProviderFactory
import org.connectbot.sshlib.crypto.MldsaAlgorithm
import org.connectbot.sshlib.crypto.withMldsaTestProvider
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.parallel.ResourceLock
import java.io.File
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Path
import java.util.Base64
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * Logs in to a local, unprivileged OpenSSH 10.6+ `sshd` with an Ed25519 user certificate issued by an
 * ML-DSA-44/Ed25519 certificate authority, as a server mapping certificate principals to accounts would.
 *
 * Set `CBSSH_LOCAL_SSHD` to an `sshd` binary to run it; `ssh-keygen` from the same installation must be
 * on `PATH`. The server runs as the current user on 127.0.0.1 with its own configuration.
 */
@ResourceLock("JCA_PROVIDERS")
class LocalOpenSshMldsaCertificateTest {
    @TempDir
    lateinit var directory: Path

    private lateinit var sshd: Process
    private var port = 0
    private val user: String = System.getProperty("user.name")
    private val dir: File get() = directory.toFile()

    @BeforeEach
    fun startServer() {
        val binary = System.getenv("CBSSH_LOCAL_SSHD")
        assumeTrue(!binary.isNullOrBlank(), "CBSSH_LOCAL_SSHD is not set")
        keygen("-t", "mldsa44-ed25519", "-N", "", "-C", "", "-f", "ca")
        keygen("-t", "ed25519", "-N", "", "-C", "", "-f", "id_ed25519")
        keygen("-t", "ed25519", "-N", "", "-C", "", "-f", "host_ed25519")
        keygen("-t", "mldsa44-ed25519", "-N", "", "-C", "", "-f", "host_mldsa")
        keygen("-t", "mldsa44-ed25519", "-N", "", "-C", "", "-f", "id_mldsa")
        keygen("-t", "mldsa44-ed25519", "-N", "", "-C", "", "-f", "host_ca")
        // OpenSSH 10.6 names this host certificate type ssh-mldsa44-ed25519-cert.
        keygen("-s", "host_ca", "-h", "-I", "server", "-n", "127.0.0.1,localhost", "-V", "-5m:+1h", "host_mldsa.pub")
        File(dir, "principals").writeText("admin\n")
        File(dir, "authorized_keys").writeText("")
        port = ServerSocket(0).use { it.localPort }
        File(dir, "sshd_config").writeText(
            """
            ListenAddress 127.0.0.1
            Port $port
            HostKey ${dir.absolutePath}/host_ed25519
            HostKey ${dir.absolutePath}/host_mldsa
            HostCertificate ${dir.absolutePath}/host_mldsa-cert.pub
            PidFile ${dir.absolutePath}/sshd.pid
            TrustedUserCAKeys ${dir.absolutePath}/ca.pub
            AuthorizedPrincipalsFile ${dir.absolutePath}/principals
            AuthorizedKeysFile ${dir.absolutePath}/authorized_keys
            PubkeyAuthentication yes
            PasswordAuthentication no
            KbdInteractiveAuthentication no
            StrictModes no
            UsePAM no
            KexAlgorithms mlkem768x25519-sha256
            AllowUsers $user
            """.trimIndent() + "\n",
        )
        sshd = ProcessBuilder(binary, "-D", "-e", "-f", File(dir, "sshd_config").absolutePath)
            .redirectErrorStream(true)
            .redirectOutput(File(dir, "sshd.log"))
            .start()
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
        while (System.nanoTime() < deadline) {
            if (!sshd.isAlive) error("sshd exited: " + File(dir, "sshd.log").readText())
            if (runCatching { Socket("127.0.0.1", port).close() }.isSuccess) return
            Thread.sleep(50)
        }
        error("sshd did not start: " + File(dir, "sshd.log").readText())
    }

    @AfterEach
    fun stopServer() {
        if (::sshd.isInitialized) {
            sshd.destroy()
            sshd.waitFor(5, TimeUnit.SECONDS)
            println(File(dir, "sshd.log").readText())
        }
    }

    private fun keygen(vararg args: String) {
        val process = ProcessBuilder(listOf("ssh-keygen", "-q") + args).directory(dir).redirectErrorStream(true).start()
        val output = process.inputStream.bufferedReader().readText()
        assertEquals(0, process.waitFor(), output)
    }

    private fun certify(principal: String, key: String = "id_ed25519"): SshCertificate {
        File(dir, "$key-cert.pub").delete()
        keygen("-s", "ca", "-I", "device", "-n", principal, "-V", "-5m:+1h", "$key.pub")
        return SshCertificate.decode(File(dir, "$key-cert.pub").readText())
    }

    private fun authority(name: String): PublicKey = File(dir, "$name.pub").readText().trim().split(' ').let {
        PublicKey(it[0], Base64.getDecoder().decode(it[1]))
    }

    /** Prefer the ML-DSA host certificate; certificate algorithms are added on top of the policy. */
    private fun certificateClient(verifier: HostKeyVerifier) = SshClient(
        SshClientConfig {
            host = "127.0.0.1"
            port = this@LocalOpenSshMldsaCertificateTest.port
            cryptoPolicy(SshCryptoPolicy.resolve())
            hostKeyAlgorithms = "ssh-mldsa44-ed25519"
            hostKeyVerifier = verifier
            enableCertificateHostKeys()
        },
    )

    private fun client(hostKeyAlgorithm: String, seen: MutableList<String>) = SshClient(
        SshClientConfig {
            host = "127.0.0.1"
            port = this@LocalOpenSshMldsaCertificateTest.port
            // Applications such as ConnectBot always authenticate under a resolved policy.
            cryptoPolicy(SshCryptoPolicy.resolve())
            hostKeyAlgorithms = hostKeyAlgorithm
            hostKeyVerifier = object : HostKeyVerifier {
                override suspend fun verify(key: PublicKey): Boolean {
                    seen.add(key.type)
                    return true
                }
            }
        },
    )

    /** The external-signer path ConnectBot uses: offer the certificate and sign with the plain key. */
    private suspend fun SshClient.authenticateWithCertificate(certificate: SshCertificate, key: String = "id_ed25519"): Pair<AuthResult, List<String>> {
        val privateKey = File(dir, key).readText()
        val signed = mutableListOf<String>()
        val result = authenticate(
            user,
            object : AuthHandler {
                override suspend fun onPublicKeysNeeded(): List<AuthPublicKey> = listOf(certificate.toAuthPublicKey())

                override suspend fun onSignatureRequest(key: AuthPublicKey, dataToSign: ByteArray): ByteArray {
                    signed.add(key.algorithmName)
                    return SshSigning.sign(key.algorithmName, privateKey, null, dataToSign)
                }
                override suspend fun onKeyboardInteractivePrompt(name: String, instruction: String, prompts: List<KeyboardInteractiveCallback.Prompt>): List<String>? = null
                override suspend fun onPasswordNeeded(): String? = null
            },
        )
        return result to signed
    }

    private suspend fun SshClient.exec(command: String): String {
        val session = requireNotNull(openSession())
        assertTrue(session.requestExec(command))
        val output = StringBuilder()
        withTimeout(30_000) { while (true) output.append(String(session.read() ?: break)) }
        session.close()
        return output.toString().trim()
    }

    @Test
    fun `certificate from an ML-DSA authority logs in without a local ML-DSA provider`() = runBlocking {
        assumeTrue(!MldsaAlgorithm.MLDSA44_ED25519.isAvailable(), "an ML-DSA provider is installed")
        val certificate = certify("admin")
        assertEquals("ssh-mldsa44-ed25519", certificate.signatureKey.type)
        val seen = mutableListOf<String>()
        val client = client("ssh-ed25519", seen)
        try {
            assertIs<ConnectResult.Success>(client.connect())
            assertEquals("mlkem768x25519-sha256", client.connectionInfo?.kexAlgorithm)
            val (result, signed) = client.authenticateWithCertificate(certificate)
            assertIs<AuthResult.Success>(result)
            assertEquals(listOf("ssh-ed25519-cert-v01@openssh.com"), signed)
            assertEquals(user, client.exec("id -un"))
        } finally {
            client.disconnect()
        }
        assertEquals(listOf("ssh-ed25519"), seen)
    }

    @Test
    fun `documented private-key overload presents the certificate`() = runBlocking {
        val certificate = certify("admin")
        val client = client("ssh-ed25519", mutableListOf())
        try {
            assertIs<ConnectResult.Success>(client.connect())
            val result = client.authenticatePublicKey(
                username = user,
                privateKeyData = File(dir, "id_ed25519").readBytes(),
                certificate = certificate,
                passphrase = null,
            )
            assertIs<AuthResult.Success>(result)
            assertEquals("certificate-ok", client.exec("echo certificate-ok"))
        } finally {
            client.disconnect()
        }
    }

    @Test
    fun `server rejects a certificate without a mapped principal`() = runBlocking {
        val certificate = certify("nobody")
        val client = client("ssh-ed25519", mutableListOf())
        try {
            assertIs<ConnectResult.Success>(client.connect())
            val (result, _) = client.authenticateWithCertificate(certificate)
            assertFalse(result is AuthResult.Success)
        } finally {
            client.disconnect()
        }
    }

    @Test
    fun `ML-DSA host key and ML-DSA-signed user certificate interoperate with a provider`(): Unit = withMldsaTestProvider {
        runBlocking {
            val certificate = certify("admin")
            val seen = mutableListOf<String>()
            val client = client("ssh-mldsa44-ed25519", seen)
            try {
                assertIs<ConnectResult.Success>(client.connect())
                assertEquals("ssh-mldsa44-ed25519", client.connectionInfo?.serverHostKeyAlgorithm)
                val (result, _) = client.authenticateWithCertificate(certificate)
                assertIs<AuthResult.Success>(result)
                assertEquals(user, client.exec("id -un"))
            } finally {
                client.disconnect()
            }
            assertTrue(seen.all { it == "ssh-mldsa44-ed25519" })
        }
    }

    @Test
    fun `ML-DSA user key with a certificate from an ML-DSA authority logs in`(): Unit = withMldsaTestProvider {
        runBlocking {
            val certificate = certify("admin", key = "id_mldsa")
            assertEquals("ssh-mldsa44-ed25519-cert", certificate.algorithmName)
            assertEquals("ssh-mldsa44-ed25519", certificate.publicKey.type)
            val client = client("ssh-ed25519", mutableListOf())
            try {
                assertIs<ConnectResult.Success>(client.connect())
                val (result, signed) = client.authenticateWithCertificate(certificate, key = "id_mldsa")
                assertIs<AuthResult.Success>(result)
                assertEquals(listOf("ssh-mldsa44-ed25519-cert"), signed)
                assertEquals(user, client.exec("id -un"))
            } finally {
                client.disconnect()
            }
            val overload = client("ssh-ed25519", mutableListOf())
            try {
                assertIs<ConnectResult.Success>(overload.connect())
                assertIs<AuthResult.Success>(overload.authenticatePublicKey(user, File(dir, "id_mldsa").readBytes(), certificate, null))
            } finally {
                overload.disconnect()
            }
        }
    }

    @Test
    fun `plain ML-DSA key in authorized_keys logs in`(): Unit = withMldsaTestProvider {
        runBlocking {
            File(dir, "authorized_keys").writeText(File(dir, "id_mldsa.pub").readText())
            val client = client("ssh-ed25519", mutableListOf())
            try {
                assertIs<ConnectResult.Success>(client.connect())
                assertIs<AuthResult.Success>(client.authenticatePublicKey(user, File(dir, "id_mldsa").readText(), null))
                assertEquals(user, client.exec("id -un"))
            } finally {
                client.disconnect()
            }
        }
    }

    @Test
    fun `ML-DSA host certificate from a trusted ML-DSA authority is accepted for its principal`(): Unit = withMldsaTestProvider {
        runBlocking {
            val hostCa = authority("host_ca")
            val client = certificateClient(CertificateAuthorityVerifier("127.0.0.1", listOf(hostCa)))
            try {
                assertIs<ConnectResult.Success>(client.connect())
                assertEquals(MLDSA_CERT, client.connectionInfo?.serverHostKeyAlgorithm)
            } finally {
                client.disconnect()
            }

            val knownHosts = File(dir, "known_hosts").apply { writeText("@cert-authority 127.0.0.*,localhost ${File(dir, "host_ca.pub").readText().trim()}\n") }
            val viaKnownHosts = SshClient(
                SshClientConfig {
                    host = "127.0.0.1"
                    port = this@LocalOpenSshMldsaCertificateTest.port
                    cryptoPolicy(SshCryptoPolicy.resolve())
                    hostKeyVerifier = KnownHostsVerifier(knownHosts, "127.0.0.1", this@LocalOpenSshMldsaCertificateTest.port)
                    enableCertificateHostKeys()
                },
            )
            try {
                // A non-default port is matched as [host]:port, so the plain pattern does not apply.
                assertFalse(viaKnownHosts.connect() is ConnectResult.Success)
            } finally {
                viaKnownHosts.disconnect()
            }
            knownHosts.writeText("@cert-authority [127.0.0.*]:$port ${File(dir, "host_ca.pub").readText().trim()}\n")
            val withPort = SshClient(
                SshClientConfig {
                    host = "127.0.0.1"
                    port = this@LocalOpenSshMldsaCertificateTest.port
                    cryptoPolicy(SshCryptoPolicy.resolve())
                    hostKeyVerifier = KnownHostsVerifier(knownHosts, "127.0.0.1", this@LocalOpenSshMldsaCertificateTest.port)
                    enableCertificateHostKeys()
                },
            )
            try {
                assertIs<ConnectResult.Success>(withPort.connect())
                assertEquals(MLDSA_CERT, withPort.connectionInfo?.serverHostKeyAlgorithm)
            } finally {
                withPort.disconnect()
            }
        }
    }

    @Test
    fun `ML-DSA host certificate is rejected for another name or an untrusted authority`(): Unit = withMldsaTestProvider {
        runBlocking {
            for (verifier in listOf(
                CertificateAuthorityVerifier("wrong.example.test", listOf(authority("host_ca"))),
                CertificateAuthorityVerifier("127.0.0.1", listOf(authority("ca"))),
            )) {
                val client = certificateClient(verifier)
                try {
                    assertIs<ConnectResult.HostKeyRejected>(client.connect())
                } finally {
                    client.disconnect()
                }
            }
        }
    }

    private companion object {
        const val MLDSA_CERT = "ssh-mldsa44-ed25519-cert"

        // The ML-KEM backend is chosen once per process; choose it before a test provider is installed.
        @JvmStatic
        @BeforeAll
        fun selectKeyExchangeProvider() {
            MlKemProviderFactory.provider
        }
    }
}
