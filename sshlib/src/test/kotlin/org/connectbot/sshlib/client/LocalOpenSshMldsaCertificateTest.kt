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
import org.connectbot.sshlib.ConnectResult
import org.connectbot.sshlib.HostKeyVerifier
import org.connectbot.sshlib.KeyboardInteractiveCallback
import org.connectbot.sshlib.PublicKey
import org.connectbot.sshlib.SshCertificate
import org.connectbot.sshlib.SshClient
import org.connectbot.sshlib.SshClientConfig
import org.connectbot.sshlib.SshCryptoPolicy
import org.connectbot.sshlib.SshSigning
import org.connectbot.sshlib.crypto.MldsaAlgorithm
import org.connectbot.sshlib.crypto.withMldsaTestProvider
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.parallel.ResourceLock
import java.io.File
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Path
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
        File(dir, "principals").writeText("admin\n")
        port = ServerSocket(0).use { it.localPort }
        File(dir, "sshd_config").writeText(
            """
            ListenAddress 127.0.0.1
            Port $port
            HostKey ${dir.absolutePath}/host_ed25519
            HostKey ${dir.absolutePath}/host_mldsa
            PidFile ${dir.absolutePath}/sshd.pid
            TrustedUserCAKeys ${dir.absolutePath}/ca.pub
            AuthorizedPrincipalsFile ${dir.absolutePath}/principals
            AuthorizedKeysFile none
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

    private fun certify(principal: String): SshCertificate {
        File(dir, "id_ed25519-cert.pub").delete()
        keygen("-s", "ca", "-I", "device", "-n", principal, "-V", "-5m:+1h", "id_ed25519.pub")
        return SshCertificate.decode(File(dir, "id_ed25519-cert.pub").readText())
    }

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
    private suspend fun SshClient.authenticateWithCertificate(certificate: SshCertificate): Pair<AuthResult, List<String>> {
        val privateKey = File(dir, "id_ed25519").readText()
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
    fun `ML-DSA host key and ML-DSA-signed user certificate interoperate with a provider`() = withMldsaTestProvider {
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
}
