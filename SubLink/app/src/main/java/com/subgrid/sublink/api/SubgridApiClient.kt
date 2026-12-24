package com.subgrid.sublink.api

import com.subgrid.sublink.crypto.SubLinkConfigCrypto
import com.subgrid.sublink.data.ConsoleSession
import com.subgrid.sublink.data.DeviceFlowChallenge
import com.subgrid.sublink.data.DiagnosticsOverviewResponse
import com.subgrid.sublink.data.NodeDiagnosticDetailResponse
import com.subgrid.sublink.data.PollReportResponse
import com.subgrid.sublink.data.ProbeExecutionResponse
import com.subgrid.sublink.data.TunnelMode
import com.subgrid.sublink.vpn.TunnelController
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.net.InetSocketAddress
import java.net.Proxy
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

/**
 * Private-overlay-only Subgrid Console API client.
 *
 * Security invariants enforced on EVERY request:
 * 1. Subnetra VPN tunnel MUST be CONNECTED (never sends control-plane traffic over public internet).
 * 2. Target consoleUrl host MUST be a canonical RFC 1918 private IPv4 address.
 * 3. Operator access requires GitHub-style RFC 8628 Device Flow authorization.
 * 4. Scope is strictly monitoring & diagnostics (no destructive write actions).
 */
class SubgridApiClient {
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }
    private val jsonMediaType = "application/json; charset=utf-8".toMediaType()

    private fun guardPrivateOverlay(consoleUrl: String) {
        if (!TunnelController.isConnected) {
            throw OverlayRequiredException(
                "Subnetra tunnel is not connected. All Subgrid Console APIs must travel over the private overlay."
            )
        }
        SubLinkConfigCrypto.validatePrivateConsoleUrl(consoleUrl)
    }

    private fun buildClient(pinnedCertSha256: String?): OkHttpClient {
        val builder = OkHttpClient.Builder()
            .connectTimeout(8, TimeUnit.SECONDS)
            .readTimeout(12, TimeUnit.SECONDS)
            .writeTimeout(10, TimeUnit.SECONDS)

        if (TunnelController.activeMode == TunnelMode.COEXIST) {
            builder.proxy(
                Proxy(
                    Proxy.Type.SOCKS,
                    InetSocketAddress("127.0.0.1", TunnelController.activeSocksPort),
                ),
            )
        }

        if (!pinnedCertSha256.isNullOrBlank()) {
            val expectedPin = pinnedCertSha256.replace(":", "").lowercase()
            val trustManager = object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
                override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                    val leaf = chain?.firstOrNull()
                        ?: throw SecurityException("Missing server TLS certificate")
                    val digest = MessageDigest.getInstance("SHA-256").digest(leaf.encoded)
                    val actualHex = digest.joinToString("") { "%02x".format(it) }
                    if (actualHex != expectedPin) {
                        throw SecurityException("Subgrid TLS certificate pin mismatch")
                    }
                }
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            }
            val sslContext = SSLContext.getInstance("TLS")
            sslContext.init(null, arrayOf(trustManager), SecureRandom())
            builder.sslSocketFactory(sslContext.socketFactory, trustManager)
            builder.hostnameVerifier { _, _ -> true }
        }
        return builder.build()
    }

    // ========================================================================
    // GitHub-style Operator Device Flow (RFC 8628)
    // ========================================================================

    @Serializable
    private data class OperatorDeviceStartReq(
        @SerialName("client_name") val clientName: String,
        val scope: String = "diagnostics",
    )

    @Serializable
    private data class OperatorDeviceStartResp(
        @SerialName("device_code") val deviceCode: String,
        @SerialName("user_code") val userCode: String,
        @SerialName("verification_uri") val verificationUri: String,
        @SerialName("expires_in") val expiresIn: Long = 300,
        val interval: Int = 5,
    )

    @Serializable
    private data class OperatorDevicePollReq(
        @SerialName("device_code") val deviceCode: String,
    )

    @Serializable
    private data class OperatorDevicePollResp(
        val status: String = "",
        val error: String? = null,
        @SerialName("session_token") val sessionToken: String? = null,
        @SerialName("csrf_token") val csrfToken: String? = null,
        val operator: OperatorSummary? = null,
    )

    @Serializable
    private data class OperatorSummary(
        val username: String = "operator",
        val role: String = "viewer",
    )

    sealed class DevicePollOutcome {
        data object Pending : DevicePollOutcome()
        data object Denied : DevicePollOutcome()
        data object Expired : DevicePollOutcome()
        data class Approved(val session: ConsoleSession) : DevicePollOutcome()
    }

    suspend fun startOperatorDeviceFlow(
        consoleUrl: String,
        pinnedCertSha256: String?,
        clientName: String,
    ): DeviceFlowChallenge = withContext(Dispatchers.IO) {
        guardPrivateOverlay(consoleUrl)
        val client = buildClient(pinnedCertSha256)
        val body = json.encodeToString(OperatorDeviceStartReq(clientName = clientName))
            .toRequestBody(jsonMediaType)
        val req = Request.Builder()
            .url("${consoleUrl.trimEnd('/')}/api/v1/auth/device/start")
            .post(body)
            .build()

        client.newCall(req).execute().use { resp ->
            val raw = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                throw ApiCallException(resp.code, parseErrorMessage(raw, "Device Flow start failed (${resp.code})"))
            }
            val parsed = json.decodeFromString<OperatorDeviceStartResp>(raw)
            DeviceFlowChallenge(
                deviceCode = parsed.deviceCode,
                userCode = parsed.userCode,
                verificationUri = parsed.verificationUri,
                expiresAtMs = System.currentTimeMillis() + parsed.expiresIn * 1000L,
                intervalSecs = parsed.interval.coerceIn(2, 15),
            )
        }
    }

    suspend fun pollOperatorDeviceFlow(
        profileId: String,
        consoleUrl: String,
        pinnedCertSha256: String?,
        deviceCode: String,
    ): DevicePollOutcome = withContext(Dispatchers.IO) {
        guardPrivateOverlay(consoleUrl)
        val client = buildClient(pinnedCertSha256)
        val body = json.encodeToString(OperatorDevicePollReq(deviceCode = deviceCode))
            .toRequestBody(jsonMediaType)
        val req = Request.Builder()
            .url("${consoleUrl.trimEnd('/')}/api/v1/auth/device/poll")
            .post(body)
            .build()

        client.newCall(req).execute().use { resp ->
            val raw = resp.body?.string().orEmpty()
            if (resp.code == 400 || resp.code == 403 || resp.code == 410 || resp.code == 428) {
                val parsed = runCatching { json.decodeFromString<OperatorDevicePollResp>(raw) }.getOrNull()
                return@use when (parsed?.error ?: parsed?.status) {
                    "authorization_pending", "slow_down", "pending" -> DevicePollOutcome.Pending
                    "access_denied", "denied" -> DevicePollOutcome.Denied
                    "expired_token", "expired" -> DevicePollOutcome.Expired
                    else -> {
                        if (resp.code == 403) DevicePollOutcome.Denied
                        else if (resp.code == 410) DevicePollOutcome.Expired
                        else DevicePollOutcome.Pending
                    }
                }
            }
            if (!resp.isSuccessful) {
                throw ApiCallException(resp.code, parseErrorMessage(raw, "Device Flow poll failed (${resp.code})"))
            }
            val parsed = json.decodeFromString<OperatorDevicePollResp>(raw)
            if (parsed.error == "authorization_pending" || parsed.status == "pending") {
                return@use DevicePollOutcome.Pending
            }
            if (parsed.error == "access_denied" || parsed.status == "denied") {
                return@use DevicePollOutcome.Denied
            }
            if (parsed.error == "expired_token" || parsed.status == "expired") {
                return@use DevicePollOutcome.Expired
            }
            val token = parsed.sessionToken
                ?: throw ApiCallException(500, "Server approved Device Flow without session_token")
            DevicePollOutcome.Approved(
                ConsoleSession(
                    profileId = profileId,
                    consoleUrl = consoleUrl.trimEnd('/'),
                    sessionToken = token,
                    csrfToken = parsed.csrfToken.orEmpty(),
                    operatorUsername = parsed.operator?.username ?: "operator",
                    operatorRole = parsed.operator?.role ?: "viewer",
                    authenticatedAtMs = System.currentTimeMillis(),
                ),
            )
        }
    }

    // ========================================================================
    // Monitoring & Diagnostics Endpoints (subgrid-server M4)
    // ========================================================================

    suspend fun getDiagnosticsOverview(
        session: ConsoleSession,
        pinnedCertSha256: String?,
    ): DiagnosticsOverviewResponse = withContext(Dispatchers.IO) {
        guardPrivateOverlay(session.consoleUrl)
        val client = buildClient(pinnedCertSha256)
        val req = authenticatedRequest(session, "/api/v1/diagnostics/overview").get().build()
        client.newCall(req).execute().use { resp ->
            val raw = resp.body?.string().orEmpty()
            if (resp.code == 401) throw SessionExpiredException()
            if (!resp.isSuccessful) {
                throw ApiCallException(resp.code, parseErrorMessage(raw, "Failed to load diagnostics (${resp.code})"))
            }
            json.decodeFromString(raw)
        }
    }

    suspend fun getNodeDiagnosticDetail(
        session: ConsoleSession,
        pinnedCertSha256: String?,
        nodeId: String,
    ): NodeDiagnosticDetailResponse = withContext(Dispatchers.IO) {
        guardPrivateOverlay(session.consoleUrl)
        val client = buildClient(pinnedCertSha256)
        val req = authenticatedRequest(session, "/api/v1/diagnostics/nodes/$nodeId?history_limit=15&probe_limit=10")
            .get()
            .build()
        client.newCall(req).execute().use { resp ->
            val raw = resp.body?.string().orEmpty()
            if (resp.code == 401) throw SessionExpiredException()
            if (!resp.isSuccessful) {
                throw ApiCallException(resp.code, parseErrorMessage(raw, "Failed to load node detail (${resp.code})"))
            }
            json.decodeFromString(raw)
        }
    }

    suspend fun triggerPassivePoll(
        session: ConsoleSession,
        pinnedCertSha256: String?,
    ): PollReportResponse = withContext(Dispatchers.IO) {
        guardPrivateOverlay(session.consoleUrl)
        val client = buildClient(pinnedCertSha256)
        val req = authenticatedRequest(session, "/api/v1/diagnostics/poll")
            .post("{}".toRequestBody(jsonMediaType))
            .build()
        client.newCall(req).execute().use { resp ->
            val raw = resp.body?.string().orEmpty()
            if (resp.code == 401) throw SessionExpiredException()
            if (!resp.isSuccessful) {
                throw ApiCallException(resp.code, parseErrorMessage(raw, "Passive poll failed (${resp.code})"))
            }
            json.decodeFromString(raw)
        }
    }

    @Serializable
    private data class RunProbeBody(
        val mode: String,
        val port: Int? = null,
        @SerialName("timeout_ms") val timeoutMs: Long = 2000L,
    )

    suspend fun runActiveProbe(
        session: ConsoleSession,
        pinnedCertSha256: String?,
        nodeId: String,
        mode: String,
        port: Int? = null,
    ): ProbeExecutionResponse = withContext(Dispatchers.IO) {
        guardPrivateOverlay(session.consoleUrl)
        val client = buildClient(pinnedCertSha256)
        val body = json.encodeToString(RunProbeBody(mode = mode, port = port))
            .toRequestBody(jsonMediaType)
        val req = authenticatedRequest(session, "/api/v1/diagnostics/nodes/$nodeId/probe")
            .post(body)
            .build()
        client.newCall(req).execute().use { resp ->
            val raw = resp.body?.string().orEmpty()
            if (resp.code == 401) throw SessionExpiredException()
            if (!resp.isSuccessful) {
                throw ApiCallException(resp.code, parseErrorMessage(raw, "Probe failed (${resp.code})"))
            }
            json.decodeFromString(raw)
        }
    }

    private fun authenticatedRequest(session: ConsoleSession, path: String): Request.Builder {
        return Request.Builder()
            .url("${session.consoleUrl.trimEnd('/')}$path")
            .header("Cookie", "subgrid_session=${session.sessionToken}")
            .header("X-CSRF-Token", session.csrfToken)
            .header("Accept", "application/json")
    }

    @Serializable
    private data class GenericErrorBody(
        val error: String? = null,
        val message: String? = null,
    )

    private fun parseErrorMessage(raw: String, fallback: String): String {
        val parsed = runCatching { json.decodeFromString<GenericErrorBody>(raw) }.getOrNull()
        return parsed?.message?.takeIf { it.isNotBlank() }
            ?: parsed?.error?.takeIf { it.isNotBlank() }
            ?: fallback
    }
}

class OverlayRequiredException(message: String) : Exception(message)
class SessionExpiredException : Exception("Console session expired. Please re-authorize via Device Flow.")
class ApiCallException(val httpCode: Int, message: String) : Exception(message)
