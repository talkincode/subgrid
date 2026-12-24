package com.subgrid.sublink.crypto

import com.subgrid.sublink.data.SpokeProfile
import com.subgrid.sublink.protocol.Ipv4Cidr
import com.subgrid.sublink.protocol.SubnetraProtocol
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.net.URI
import java.security.SecureRandom
import java.util.Base64
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * Password-protected encrypted configuration envelope for QR codes & file import.
 *
 * Wire format:
 *   - Compact QR URI: `sublink://v1/<base64url-without-padding-of-json-envelope>`
 *   - Or raw JSON envelope (`format == "sublink_config_v1"`)
 *
 * KDF: PBKDF2-HMAC-SHA256 (210,000 iterations, 16-byte random salt)
 * AEAD: AES-256-GCM (12-byte random nonce, 128-bit tag, AAD = "sublink-config-v1")
 */
object SubLinkConfigCrypto {
    const val URI_PREFIX = "sublink://v1/"
    const val CONSOLE_URI_PREFIX = "subgrid-console://v1/"
    const val ENVELOPE_FORMAT = "sublink_config_v1"
    const val DEFAULT_ITERATIONS = 210_000
    private val AAD = "sublink-config-v1".toByteArray(Charsets.US_ASCII)

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    @Serializable
    data class EncryptedConfigEnvelope(
        val format: String = ENVELOPE_FORMAT,
        val kdf: String = "pbkdf2-sha256",
        val iterations: Int = DEFAULT_ITERATIONS,
        val salt: String,       // Base64URL
        val nonce: String,      // Base64URL (12 bytes)
        val ciphertext: String, // Base64URL (ciphertext || 16-byte GCM tag)
    )

    @Serializable
    data class ConfigPayload(
        val name: String,
        @SerialName("local_id") val localId: Int,
        @SerialName("hub_id") val hubId: Int = 1,
        @SerialName("hub_name") val hubName: String = "hub",
        @SerialName("hub_endpoint") val hubEndpoint: String,
        @SerialName("virtual_subnet") val virtualSubnet: String,
        @SerialName("local_tun_ip") val localTunIp: String,
        @SerialName("allowed_src") val allowedSrc: String? = null,
        val psk: String,
        val obfuscate: Boolean = true,
        @SerialName("local_tun_mtu") val mtu: Int = 1436,
        @SerialName("keepalive_secs") val keepaliveSecs: Int = 20,
        @SerialName("remote_routes") val remoteRoutes: List<String> = emptyList(),
        @SerialName("console_url") val consoleUrl: String? = null,
        @SerialName("console_cert_sha256") val consoleCertSha256: String? = null,
    )

    fun isEncryptedPayload(raw: String): Boolean {
        val trimmed = raw.trim()
        return trimmed.startsWith(URI_PREFIX) ||
            (trimmed.startsWith("{") && trimmed.contains(ENVELOPE_FORMAT))
    }

    fun encryptToUri(
        payload: ConfigPayload,
        passphrase: String,
        iterations: Int = DEFAULT_ITERATIONS,
    ): String {
        val envelope = encryptToEnvelope(payload, passphrase, iterations)
        val envBytes = json.encodeToString(envelope).toByteArray(Charsets.UTF_8)
        val encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(envBytes)
        return URI_PREFIX + encoded
    }

    fun encryptToJson(
        payload: ConfigPayload,
        passphrase: String,
        iterations: Int = DEFAULT_ITERATIONS,
    ): String {
        val envelope = encryptToEnvelope(payload, passphrase, iterations)
        return json.encodeToString(envelope)
    }

    fun encryptToEnvelope(
        payload: ConfigPayload,
        passphrase: String,
        iterations: Int = DEFAULT_ITERATIONS,
    ): EncryptedConfigEnvelope {
        require(passphrase.isNotEmpty()) { "Passphrase cannot be empty" }
        validatePayload(payload)

        val rng = SecureRandom()
        val salt = ByteArray(16).also { rng.nextBytes(it) }
        val nonce = ByteArray(12).also { rng.nextBytes(it) }
        val key = deriveKey(passphrase, salt, iterations)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(AAD)
        val plaintext = json.encodeToString(payload).toByteArray(Charsets.UTF_8)
        val ct = cipher.doFinal(plaintext)

        val b64 = Base64.getUrlEncoder().withoutPadding()
        return EncryptedConfigEnvelope(
            format = ENVELOPE_FORMAT,
            kdf = "pbkdf2-sha256",
            iterations = iterations,
            salt = b64.encodeToString(salt),
            nonce = b64.encodeToString(nonce),
            ciphertext = b64.encodeToString(ct),
        )
    }

    fun decrypt(rawInput: String, passphrase: String): SpokeProfile {
        require(passphrase.isNotEmpty()) { "Passphrase is required" }
        val trimmed = rawInput.trim()

        val envelopeJson = if (trimmed.startsWith(URI_PREFIX)) {
            val encoded = trimmed.removePrefix(URI_PREFIX)
            val decoded = try {
                Base64.getUrlDecoder().decode(encoded)
            } catch (e: Exception) {
                throw IllegalArgumentException("Malformed SubLink QR payload", e)
            }
            String(decoded, Charsets.UTF_8)
        } else {
            trimmed
        }

        val envelope = try {
            json.decodeFromString<EncryptedConfigEnvelope>(envelopeJson)
        } catch (e: Exception) {
            throw IllegalArgumentException("Not a valid encrypted SubLink configuration", e)
        }

        require(envelope.format == ENVELOPE_FORMAT) { "Unsupported config format: ${envelope.format}" }
        require(envelope.kdf == "pbkdf2-sha256") { "Unsupported KDF: ${envelope.kdf}" }
        require(envelope.iterations in 10_000..2_000_000) { "Invalid KDF iteration count" }

        val b64 = Base64.getUrlDecoder()
        val salt = b64.decode(envelope.salt)
        val nonce = b64.decode(envelope.nonce)
        val ct = b64.decode(envelope.ciphertext)
        require(salt.size >= 16) { "Salt too short" }
        require(nonce.size == 12) { "Invalid GCM nonce" }

        val key = deriveKey(passphrase, salt, envelope.iterations)
        val plaintext = try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            cipher.updateAAD(AAD)
            cipher.doFinal(ct)
        } catch (_: Exception) {
            throw SecurityException("Incorrect password or corrupted encrypted config")
        }

        val payload = try {
            json.decodeFromString<ConfigPayload>(String(plaintext, Charsets.UTF_8))
        } catch (e: Exception) {
            throw IllegalArgumentException("Decrypted config JSON is invalid", e)
        }

        validatePayload(payload)

        return SpokeProfile(
            id = UUID.randomUUID().toString(),
            name = payload.name.trim(),
            localId = payload.localId,
            hubId = payload.hubId,
            hubName = payload.hubName.trim().ifEmpty { "hub" },
            hubEndpoint = payload.hubEndpoint.trim(),
            virtualSubnet = payload.virtualSubnet.trim(),
            localTunIp = payload.localTunIp.trim(),
            allowedSrc = (payload.allowedSrc?.trim().takeUnless { it.isNullOrEmpty() }
                ?: payload.virtualSubnet.trim()),
            psk = payload.psk.trim().lowercase(),
            obfuscate = payload.obfuscate,
            mtu = payload.mtu,
            keepaliveSecs = payload.keepaliveSecs,
            remoteRoutes = payload.remoteRoutes.map { it.trim() }.filter { it.isNotEmpty() },
            consoleUrl = payload.consoleUrl?.trim()?.trimEnd('/')?.takeIf { it.isNotEmpty() },
            consoleCertSha256 = payload.consoleCertSha256?.trim()?.lowercase()?.takeIf { it.isNotEmpty() },
        )
    }

    fun validatePayload(payload: ConfigPayload) {
        require(payload.name.isNotBlank()) { "Node name is required" }
        require(payload.localId in 1..65535) { "local_id must be 1..65535" }
        require(payload.hubId in 1..65535 && payload.hubId != payload.localId) {
            "hub_id must be 1..65535 and distinct from local_id"
        }

        // Endpoint must be host:port
        val ep = payload.hubEndpoint.trim()
        val colonIdx = ep.lastIndexOf(':')
        require(colonIdx > 0 && colonIdx < ep.length - 1) { "Invalid hub_endpoint (expected host:port)" }
        val port = ep.substring(colonIdx + 1).toIntOrNull()
        require(port != null && port in 1..65535) { "Invalid hub_endpoint port" }

        // Authoritative RFC 1918 checks (rejects CGNAT 100.64.0.0/10)
        val vSubnet = Ipv4Cidr.parseCanonicalRfc1918(payload.virtualSubnet)
        val tunIp = Ipv4Cidr.parseInterfaceRfc1918(payload.localTunIp)
        require(vSubnet.containsIp(tunIp.addressInt)) {
            "local_tun_ip ${payload.localTunIp} is outside virtual_subnet ${payload.virtualSubnet}"
        }
        payload.allowedSrc?.takeIf { it.isNotBlank() }?.let {
            Ipv4Cidr.parseCanonicalRfc1918(it)
        }
        payload.remoteRoutes.forEach { route ->
            Ipv4Cidr.parseCanonicalRfc1918(route)
        }

        // PSK must be 64 hex chars (32 bytes)
        val pskBytes = SubnetraProtocol.hexToBytes(payload.psk)
        require(pskBytes.size == 32) { "PSK must be 64 hex characters (32 bytes)" }

        require(payload.mtu in 1280..1452) { "MTU must be 1280..1452" }
        require(payload.keepaliveSecs in 5..120) { "Keepalive must be 5..120 seconds" }

        // Control plane MUST be private RFC 1918 overlay IP only (never public internet)
        payload.consoleUrl?.trim()?.takeIf { it.isNotEmpty() }?.let { url ->
            validatePrivateConsoleUrl(url)
        }
    }

    /**
     * Enforces SubLink's non-negotiable security invariant:
     * Subgrid control plane APIs MUST ONLY target an RFC 1918 private IP inside
     * the Subnetra overlay (never public IPs, public DNS, or CGNAT 100.64.0.0/10).
     */
    fun validatePrivateConsoleUrl(url: String) {
        val uri = try {
            URI(url)
        } catch (e: Exception) {
            throw IllegalArgumentException("Invalid console_url: $url", e)
        }
        val scheme = uri.scheme?.lowercase()
        require(scheme == "https" || scheme == "http") {
            "console_url must use https (or http for local dev): $url"
        }
        val host = uri.host ?: throw IllegalArgumentException("console_url missing host: $url")
        require(Ipv4Cidr.isRfc1918Ip(host)) {
            "Subgrid console_url MUST be a private RFC 1918 overlay IP (public hosts & CGNAT are forbidden): $host"
        }
    }

    @Serializable
    data class ConsoleQrPayload(
        @SerialName("console_url") val consoleUrl: String,
        @SerialName("cert_sha256") val certSha256: String? = null,
    )

    /**
     * Parses a scanned Subgrid Console QR code:
     * - `subgrid-console://v1/<base64url-json>`
     * - JSON object `{"console_url":"https://10.70.0.1:8443","cert_sha256":"..."}`
     * - Direct private URL `https://10.70.0.1:8443` (optional `?cert_sha256=...`)
     *
     * Strictly enforces RFC 1918 private overlay IP invariant.
     */
    fun parseConsoleQr(rawInput: String): ConsoleQrPayload {
        val trimmed = rawInput.trim()
        require(trimmed.isNotEmpty()) { "Empty QR payload" }

        val parsed = when {
            trimmed.startsWith(CONSOLE_URI_PREFIX) -> {
                val decoded = try {
                    String(Base64.getUrlDecoder().decode(trimmed.removePrefix(CONSOLE_URI_PREFIX)), Charsets.UTF_8)
                } catch (e: Exception) {
                    throw IllegalArgumentException("Malformed Subgrid Console QR payload", e)
                }
                try {
                    json.decodeFromString<ConsoleQrPayload>(decoded)
                } catch (e: Exception) {
                    throw IllegalArgumentException("Invalid Subgrid Console QR JSON", e)
                }
            }
            trimmed.startsWith("{") -> {
                try {
                    json.decodeFromString<ConsoleQrPayload>(trimmed)
                } catch (e: Exception) {
                    throw IllegalArgumentException("Invalid Subgrid Console JSON", e)
                }
            }
            trimmed.startsWith("https://", ignoreCase = true) || trimmed.startsWith("http://", ignoreCase = true) -> {
                val uri = try {
                    URI(trimmed)
                } catch (e: Exception) {
                    throw IllegalArgumentException("Invalid console URL", e)
                }
                val certPin = uri.rawQuery
                    ?.split('&')
                    ?.mapNotNull { kv ->
                        val parts = kv.split('=', limit = 2)
                        if (parts.size == 2 && (parts[0] == "cert_sha256" || parts[0] == "pin")) parts[1] else null
                    }
                    ?.firstOrNull()
                val baseUrl = buildString {
                    append(uri.scheme.lowercase())
                    append("://")
                    append(uri.host)
                    if (uri.port != -1) {
                        append(":")
                        append(uri.port)
                    }
                }
                ConsoleQrPayload(consoleUrl = baseUrl, certSha256 = certPin)
            }
            else -> throw IllegalArgumentException("Unsupported Subgrid Console QR format")
        }

        val cleanUrl = parsed.consoleUrl.trim().trimEnd('/')
        validatePrivateConsoleUrl(cleanUrl)
        val cleanPin = parsed.certSha256?.trim()?.replace(":", "")?.lowercase()?.takeIf { it.isNotEmpty() }
        if (cleanPin != null) {
            require(cleanPin.length == 64 && cleanPin.all { it in '0'..'9' || it in 'a'..'f' }) {
                "Invalid cert_sha256 fingerprint (expected 64 hex chars)"
            }
        }
        return ConsoleQrPayload(consoleUrl = cleanUrl, certSha256 = cleanPin)
    }

    private fun deriveKey(passphrase: String, salt: ByteArray, iterations: Int): ByteArray {
        val spec = PBEKeySpec(passphrase.toCharArray(), salt, iterations, 256)
        val skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        return skf.generateSecret(spec).encoded
    }
}
