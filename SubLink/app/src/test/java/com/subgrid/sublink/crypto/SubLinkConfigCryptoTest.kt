package com.subgrid.sublink.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class SubLinkConfigCryptoTest {
    private val validPayload = SubLinkConfigCrypto.ConfigPayload(
        name = "pixel-8-pro",
        localId = 5,
        hubId = 1,
        hubName = "cn-hub",
        hubEndpoint = "203.0.113.10:18020",
        virtualSubnet = "10.70.0.0/24",
        localTunIp = "10.70.0.5/24",
        allowedSrc = "10.70.0.0/24",
        psk = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
        obfuscate = true,
        mtu = 1436,
        keepaliveSecs = 20,
        remoteRoutes = listOf("192.168.88.0/24"),
        consoleUrl = "https://10.70.0.1:8443",
    )

    @Test
    fun encryptDecryptRoundTripSucceeds() {
        val uri = SubLinkConfigCrypto.encryptToUri(validPayload, "correct-horse-battery", iterations = 10_000)
        val profile = SubLinkConfigCrypto.decrypt(uri, "correct-horse-battery")
        assertEquals("pixel-8-pro", profile.name)
        assertEquals("10.70.0.5/24", profile.localTunIp)
        assertEquals("https://10.70.0.1:8443", profile.consoleUrl)
        assertEquals(validPayload.psk, profile.psk)
    }

    @Test
    fun wrongPassphraseFailsClosed() {
        val uri = SubLinkConfigCrypto.encryptToUri(validPayload, "secret-1", iterations = 10_000)
        assertThrows(SecurityException::class.java) {
            SubLinkConfigCrypto.decrypt(uri, "wrong-secret")
        }
    }

    @Test
    fun cgnatSubnetIsRejected() {
        val bad = validPayload.copy(
            virtualSubnet = "100.64.0.0/24",
            localTunIp = "100.64.0.5/24",
            allowedSrc = "100.64.0.0/24",
        )
        assertThrows(IllegalArgumentException::class.java) {
            SubLinkConfigCrypto.encryptToUri(bad, "pass", iterations = 10_000)
        }
    }

    @Test
    fun publicConsoleUrlIsRejected() {
        val badPublicDomain = validPayload.copy(consoleUrl = "https://subgrid.example.com:8443")
        assertThrows(IllegalArgumentException::class.java) {
            SubLinkConfigCrypto.encryptToUri(badPublicDomain, "pass", iterations = 10_000)
        }
        val badPublicIp = validPayload.copy(consoleUrl = "https://8.8.8.8:8443")
        assertThrows(IllegalArgumentException::class.java) {
            SubLinkConfigCrypto.encryptToUri(badPublicIp, "pass", iterations = 10_000)
        }
    }

    @Test
    fun parseConsoleQrSupportsPrivateFormatsAndRejectsPublic() {
        val pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        val direct = SubLinkConfigCrypto.parseConsoleQr("https://10.70.0.1:8443?cert_sha256=$pin")
        assertEquals("https://10.70.0.1:8443", direct.consoleUrl)
        assertEquals(pin, direct.certSha256)

        val jsonQr = SubLinkConfigCrypto.parseConsoleQr("""{"console_url":"https://10.70.0.1:8443","cert_sha256":"$pin"}""")
        assertEquals("https://10.70.0.1:8443", jsonQr.consoleUrl)
        assertEquals(pin, jsonQr.certSha256)

        assertThrows(IllegalArgumentException::class.java) {
            SubLinkConfigCrypto.parseConsoleQr("https://console.example.com:8443")
        }
        assertThrows(IllegalArgumentException::class.java) {
            SubLinkConfigCrypto.parseConsoleQr("https://100.64.0.1:8443")
        }
    }
}
