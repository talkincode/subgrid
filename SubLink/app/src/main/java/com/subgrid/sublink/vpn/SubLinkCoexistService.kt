package com.subgrid.sublink.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.os.Build
import android.os.IBinder
import com.subgrid.sublink.MainActivity
import com.subgrid.sublink.data.ProfileVault
import com.subgrid.sublink.data.SpokeProfile
import com.subgrid.sublink.data.TunnelMode
import com.subgrid.sublink.data.TunnelState
import com.subgrid.sublink.data.TunnelStatus
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/**
 * JNI wrapper for `libsublink_net.so` (pure Rust smoltcp + Subnetra v1 + local SOCKS5).
 */
object SubLinkNetNative {
    init {
        System.loadLibrary("sublink_net")
    }

    external fun nativeStart(configJson: String): Long
    external fun nativeStats(handle: Long): String?
    external fun nativeStop(handle: Long): Int
}

/**
 * Foreground Service running Subnetra v1 in **Coexistence Mode** (no VpnService / no TUN).
 *
 * - Leaves Android's sole VpnService slot completely free for APa / Clash / Tailscale.
 * - Exposes a loopback-only SOCKS5 proxy (127.0.0.1:1080) restricted to RFC 1918 overlay prefixes.
 * - Routes SubLink's own Subgrid Console API requests over this SOCKS5 proxy.
 */
class SubLinkCoexistService : Service() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var nativeHandle: Long = 0L
    private var statsJob: Job? = null
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    @Serializable
    private data class NativeStartConfig(
        @SerialName("local_id") val localId: Int,
        @SerialName("hub_id") val hubId: Int,
        @SerialName("hub_endpoint") val hubEndpoint: String,
        @SerialName("local_tun_ip") val localTunIp: String,
        @SerialName("virtual_subnet") val virtualSubnet: String,
        @SerialName("remote_routes") val remoteRoutes: List<String>,
        val psk: String,
        val obfuscate: Boolean,
        val mtu: Int,
        @SerialName("keepalive_secs") val keepaliveSecs: Int,
        @SerialName("socks_port") val socksPort: Int = 1080,
    )

    @Serializable
    private data class NativeStats(
        val running: Boolean = false,
        @SerialName("socks_port") val socksPort: Int = 1080,
        @SerialName("active_conns") val activeConns: Long = 0,
        @SerialName("tx_bytes") val txBytes: Long = 0,
        @SerialName("rx_bytes") val rxBytes: Long = 0,
        @SerialName("tx_packets") val txPackets: Long = 0,
        @SerialName("rx_packets") val rxPackets: Long = 0,
        @SerialName("keepalives_sent") val keepalivesSent: Long = 0,
        @SerialName("drops_auth") val dropsAuth: Long = 0,
        @SerialName("drops_replay") val dropsReplay: Long = 0,
        @SerialName("drops_other") val dropsOther: Long = 0,
        @SerialName("last_rx_ms") val lastRxMs: Long = 0,
        val error: String? = null,
    )

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                stopEngine(null)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_CONNECT -> {
                val profileId = intent.getStringExtra(EXTRA_PROFILE_ID)
                if (profileId.isNullOrBlank()) {
                    stopEngine("Missing profile ID")
                    stopSelf()
                    return START_NOT_STICKY
                }
                val profile = ProfileVault(applicationContext).load().profiles.find { it.id == profileId }
                if (profile == null) {
                    stopEngine("Profile not found")
                    stopSelf()
                    return START_NOT_STICKY
                }
                startForeground(NOTIFICATION_ID, buildNotification(profile, 1080))
                startEngine(profile)
                return START_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    override fun onDestroy() {
        stopEngine(null)
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun startEngine(profile: SpokeProfile) {
        stopEngine(null)
        TunnelController.updateStatus {
            TunnelStatus(
                state = TunnelState.CONNECTING,
                mode = TunnelMode.COEXIST,
                activeProfileId = profile.id,
                activeProfileName = profile.name,
                overlayIp = profile.overlayIpOnly,
                hubEndpoint = profile.hubEndpoint,
            )
        }

        val cfgJson = json.encodeToString(
            NativeStartConfig(
                localId = profile.localId,
                hubId = profile.hubId,
                hubEndpoint = profile.hubEndpoint,
                localTunIp = profile.localTunIp,
                virtualSubnet = profile.virtualSubnet,
                remoteRoutes = profile.remoteRoutes,
                psk = profile.psk,
                obfuscate = profile.obfuscate,
                mtu = profile.mtu,
                keepaliveSecs = profile.keepaliveSecs,
                socksPort = DEFAULT_SOCKS_PORT,
            ),
        )

        val handle = try {
            SubLinkNetNative.nativeStart(cfgJson)
        } catch (t: Throwable) {
            stopEngine("Failed to load coexist engine: ${t.message}")
            stopSelf()
            return
        }
        if (handle == 0L) {
            stopEngine("Failed to start coexist engine")
            stopSelf()
            return
        }
        nativeHandle = handle

        val connectedAt = System.currentTimeMillis()
        statsJob = serviceScope.launch {
            while (isActive && nativeHandle != 0L) {
                val raw = SubLinkNetNative.nativeStats(nativeHandle)
                if (!raw.isNullOrBlank()) {
                    val s = runCatching { json.decodeFromString<NativeStats>(raw) }.getOrNull()
                    if (s != null) {
                        if (!s.error.isNullOrBlank()) {
                            stopEngine(s.error)
                            stopSelf()
                            return@launch
                        }
                        if (s.running) {
                            TunnelController.updateStatus { st ->
                                st.copy(
                                    state = TunnelState.CONNECTED,
                                    mode = TunnelMode.COEXIST,
                                    socksPort = s.socksPort,
                                    connectedSinceMs = st.connectedSinceMs ?: connectedAt,
                                    txBytes = s.txBytes,
                                    rxBytes = s.rxBytes,
                                    txPackets = s.txPackets,
                                    rxPackets = s.rxPackets,
                                    keepalivesSent = s.keepalivesSent,
                                    dropsAuth = s.dropsAuth,
                                    dropsReplay = s.dropsReplay,
                                    dropsOther = s.dropsOther,
                                    lastRxMs = if (s.lastRxMs > 0L) s.lastRxMs else st.lastRxMs,
                                    errorMessage = null,
                                )
                            }
                            updateNotification(profile, s.socksPort)
                        }
                    }
                }
                delay(700L)
            }
        }
    }

    private fun stopEngine(errorMessage: String?) {
        statsJob?.cancel()
        statsJob = null
        val h = nativeHandle
        nativeHandle = 0L
        if (h != 0L) {
            runCatching { SubLinkNetNative.nativeStop(h) }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
        TunnelController.reset(errorMessage, mode = TunnelMode.COEXIST)
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                "SubLink Coexist Mode",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "Userspace Subnetra tunnel + local SOCKS5 proxy (no VPN slot)"
                setShowBadge(false)
            }
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(profile: SpokeProfile, socksPort: Int): Notification {
        ensureNotificationChannel()
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val disconnectIntent = PendingIntent.getService(
            this,
            2,
            Intent(this, SubLinkCoexistService::class.java).apply { action = ACTION_DISCONNECT },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setContentTitle("SubLink (共存) · ${profile.name}")
            .setContentText("${profile.overlayIpOnly} · SOCKS5 127.0.0.1:$socksPort")
            .setSmallIcon(android.R.drawable.stat_sys_vp_phone_call)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(Notification.Action.Builder(null, "Disconnect", disconnectIntent).build())
            .build()
    }

    private fun updateNotification(profile: SpokeProfile, socksPort: Int) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIFICATION_ID, buildNotification(profile, socksPort))
    }

    companion object {
        const val ACTION_CONNECT = "com.subgrid.sublink.COEXIST_CONNECT"
        const val ACTION_DISCONNECT = "com.subgrid.sublink.COEXIST_DISCONNECT"
        const val EXTRA_PROFILE_ID = "profile_id"
        const val DEFAULT_SOCKS_PORT = 1080
        private const val CHANNEL_ID = "sublink_coexist_channel"
        private const val NOTIFICATION_ID = 1002
    }
}
