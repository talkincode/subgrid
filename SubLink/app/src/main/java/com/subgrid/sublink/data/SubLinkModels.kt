package com.subgrid.sublink.data

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Decrypted mobile Spoke profile stored inside Android Keystore-encrypted vault.
 */
@Serializable
data class SpokeProfile(
    val id: String,
    val name: String,
    @SerialName("local_id")
    val localId: Int,
    @SerialName("hub_id")
    val hubId: Int = 1,
    @SerialName("hub_name")
    val hubName: String = "hub",
    @SerialName("hub_endpoint")
    val hubEndpoint: String,
    @SerialName("virtual_subnet")
    val virtualSubnet: String,
    @SerialName("local_tun_ip")
    val localTunIp: String,
    @SerialName("allowed_src")
    val allowedSrc: String,
    val psk: String, // 64-hex (32 bytes); never displayed or logged in cleartext
    val obfuscate: Boolean = true,
    @SerialName("local_tun_mtu")
    val mtu: Int = 1436,
    @SerialName("keepalive_secs")
    val keepaliveSecs: Int = 20,
    @SerialName("remote_routes")
    val remoteRoutes: List<String> = emptyList(),
    /** Optional private-overlay Subgrid Console base URL, e.g. "https://10.70.0.1:8443" */
    @SerialName("console_url")
    val consoleUrl: String? = null,
    /** Optional pinned SHA-256 hex fingerprint of the Subgrid TLS leaf cert */
    @SerialName("console_cert_sha256")
    val consoleCertSha256: String? = null,
    @SerialName("created_at")
    val createdAt: Long = System.currentTimeMillis(),
) {
    val overlayIpOnly: String
        get() = localTunIp.substringBefore('/')

    val hubHost: String
        get() = hubEndpoint.substringBeforeLast(':')

    val hubPort: Int
        get() = hubEndpoint.substringAfterLast(':').toIntOrNull() ?: 18020
}

enum class TunnelMode {
    /** Userspace smoltcp + local SOCKS5 (127.0.0.1:1080); coexists with APa / other VPNs. */
    COEXIST,
    /** Android VpnService TUN interface; system-wide RFC 1918 split-tunnel. */
    TUN,
}

enum class TunnelState {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    RECONNECTING,
    ERROR,
}

data class TunnelStatus(
    val state: TunnelState = TunnelState.DISCONNECTED,
    val mode: TunnelMode = TunnelMode.COEXIST,
    val socksPort: Int = 1080,
    val activeProfileId: String? = null,
    val activeProfileName: String? = null,
    val overlayIp: String? = null,
    val hubEndpoint: String? = null,
    val connectedSinceMs: Long? = null,
    val txBytes: Long = 0L,
    val rxBytes: Long = 0L,
    val txPackets: Long = 0L,
    val rxPackets: Long = 0L,
    val keepalivesSent: Long = 0L,
    val dropsAuth: Long = 0L,
    val dropsReplay: Long = 0L,
    val dropsOther: Long = 0L,
    val lastRxMs: Long? = null,
    val errorMessage: String? = null,
)

@Serializable
data class ConsoleSession(
    val profileId: String,
    val consoleUrl: String,
    val sessionToken: String,
    val csrfToken: String,
    val operatorUsername: String,
    val operatorRole: String,
    val authenticatedAtMs: Long,
)

data class DeviceFlowChallenge(
    val deviceCode: String,
    val userCode: String,
    val verificationUri: String,
    val expiresAtMs: Long,
    val intervalSecs: Int,
)

// ============================================================================
// Subgrid Diagnostics & Monitoring API DTOs (matches subgrid-server http_m4.rs)
// ============================================================================

@Serializable
data class DiagnosticsOverviewResponse(
    @SerialName("hub_id") val hubId: String = "",
    val counts: DiagnosticsCounts = DiagnosticsCounts(),
    val nodes: List<NodeDiagnosticSummary> = emptyList(),
    @SerialName("recent_probes") val recentProbes: List<ProbeRunRecord> = emptyList(),
)

@Serializable
data class DiagnosticsCounts(
    val online: Int = 0,
    val degraded: Int = 0,
    val offline: Int = 0,
    val unknown: Int = 0,
) {
    val total: Int get() = online + degraded + offline + unknown
}

@Serializable
data class NodeDiagnosticSummary(
    val node: NodeRecord,
    @SerialName("liveness_state") val livenessState: String = "unknown",
    @SerialName("root_cause") val rootCause: String = "healthy",
    @SerialName("latest_snapshot") val latestSnapshot: TelemetrySnapshotRecord? = null,
    @SerialName("latest_probe") val latestProbe: ProbeRunRecord? = null,
)

@Serializable
data class NodeRecord(
    val id: String,
    @SerialName("hub_id") val hubId: String = "",
    @SerialName("peer_id") val peerId: Int = 0,
    val name: String,
    @SerialName("display_name") val displayName: String? = null,
    @SerialName("node_type") val nodeType: String = "general_host",
    @SerialName("overlay_ip") val overlayIp: String = "",
    val mtu: Int = 1436,
    val status: String = "active",
    val exports: List<String> = emptyList(),
) {
    val label: String get() = displayName?.takeIf { it.isNotBlank() } ?: name
}

@Serializable
data class DropCounterDeltas(
    @SerialName("auth_drops_delta") val authDropsDelta: Long = 0,
    @SerialName("replay_drops_delta") val replayDropsDelta: Long = 0,
    @SerialName("route_drops_delta") val routeDropsDelta: Long = 0,
    @SerialName("mtu_drops_delta") val mtuDropsDelta: Long = 0,
    @SerialName("nat_keepalive_drops_delta") val natKeepaliveDropsDelta: Long = 0,
    @SerialName("other_drops_delta") val otherDropsDelta: Long = 0,
) {
    val totalDropsDelta: Long
        get() = authDropsDelta + replayDropsDelta + routeDropsDelta +
            mtuDropsDelta + natKeepaliveDropsDelta + otherDropsDelta
}

@Serializable
data class TelemetrySnapshotRecord(
    val id: Long = 0,
    @SerialName("hub_id") val hubId: String = "",
    @SerialName("node_id") val nodeId: String? = null,
    @SerialName("peer_id") val peerId: Int = 0,
    @SerialName("captured_at") val capturedAt: Long = 0,
    @SerialName("liveness_state") val livenessState: String = "unknown",
    @SerialName("root_cause") val rootCause: String = "healthy",
    @SerialName("last_handshake_secs") val lastSeenAgeSeconds: Long? = null,
    @SerialName("rx_packets") val rxPackets: Long = 0,
    @SerialName("tx_packets") val txPackets: Long = 0,
    @SerialName("drop_deltas") val dropDeltas: DropCounterDeltas = DropCounterDeltas(),
    val explanation: String = "",
) {
    val dropAuthDelta: Long get() = dropDeltas.authDropsDelta
    val dropMtuDelta: Long get() = dropDeltas.mtuDropsDelta
    val dropRouteDelta: Long get() = dropDeltas.routeDropsDelta
    val dropSpoofDelta: Long get() = dropDeltas.replayDropsDelta
    val totalDropsDelta: Long get() = dropDeltas.totalDropsDelta
}

@Serializable
data class ProbeRunRecord(
    val id: String = "",
    @SerialName("hub_id") val hubId: String = "",
    @SerialName("node_id") val nodeId: String = "",
    @SerialName("probe_kind") val probeKind: String = "icmp",
    @SerialName("target_ip") val targetIp: String = "",
    @SerialName("port") val targetPort: Int? = null,
    val status: String = "unknown",
    @SerialName("rtt_ms") val rttMs: Double? = null,
    @SerialName("pmtu_bytes") val pmtuBytes: Int? = null,
    @SerialName("detail") val summary: String? = null,
    @SerialName("started_at") val startedAt: Long = 0,
)

@Serializable
data class NodeDiagnosticDetailResponse(
    val node: NodeRecord,
    @SerialName("latest_snapshot") val latestSnapshot: TelemetrySnapshotRecord? = null,
    val history: List<TelemetrySnapshotRecord> = emptyList(),
    @SerialName("recent_probes") val recentProbes: List<ProbeRunRecord> = emptyList(),
)

@Serializable
data class ProbeExecutionResponse(
    @SerialName("probe_run") val probeRun: ProbeRunRecord,
)

@Serializable
data class PollReportResponse(
    @SerialName("peer_count_reported") val peerCountReported: Int = 0,
)
