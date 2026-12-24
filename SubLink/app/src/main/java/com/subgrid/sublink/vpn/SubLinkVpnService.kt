package com.subgrid.sublink.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.subgrid.sublink.MainActivity
import com.subgrid.sublink.data.ProfileVault
import com.subgrid.sublink.data.SpokeProfile
import com.subgrid.sublink.data.TunnelMode
import com.subgrid.sublink.data.TunnelState
import com.subgrid.sublink.data.TunnelStatus
import com.subgrid.sublink.protocol.DropReason
import com.subgrid.sublink.protocol.Ipv4Cidr
import com.subgrid.sublink.protocol.ReceiveOutcome
import com.subgrid.sublink.protocol.SubnetraProtocol
import com.subgrid.sublink.protocol.SubnetraReceiver
import com.subgrid.sublink.protocol.SubnetraSender
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.security.SecureRandom
import kotlin.math.max

/**
 * Shared live state holder for the active Subnetra mobile Spoke tunnel.
 */
object TunnelController {
    private val _status = MutableStateFlow(TunnelStatus())
    val status: StateFlow<TunnelStatus> = _status.asStateFlow()

    val isConnected: Boolean
        get() = _status.value.state == TunnelState.CONNECTED

    val activeMode: TunnelMode
        get() = _status.value.mode

    val activeSocksPort: Int
        get() = _status.value.socksPort

    internal fun updateStatus(transform: (TunnelStatus) -> TunnelStatus) {
        _status.update(transform)
    }

    internal fun reset(errorMessage: String? = null, mode: TunnelMode = _status.value.mode) {
        _status.value = TunnelStatus(
            state = if (errorMessage != null) TunnelState.ERROR else TunnelState.DISCONNECTED,
            mode = mode,
            errorMessage = errorMessage,
        )
    }

    fun startTunnel(context: Context, profileId: String) {
        val intent = Intent(context, SubLinkVpnService::class.java).apply {
            action = SubLinkVpnService.ACTION_CONNECT
            putExtra(SubLinkVpnService.EXTRA_PROFILE_ID, profileId)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(intent)
        } else {
            context.startService(intent)
        }
    }

    fun startCoexist(context: Context, profileId: String) {
        val intent = Intent(context, SubLinkCoexistService::class.java).apply {
            action = SubLinkCoexistService.ACTION_CONNECT
            putExtra(SubLinkCoexistService.EXTRA_PROFILE_ID, profileId)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(intent)
        } else {
            context.startService(intent)
        }
    }

    fun stopAll(context: Context) {
        val vpnIntent = Intent(context, SubLinkVpnService::class.java).apply {
            action = SubLinkVpnService.ACTION_DISCONNECT
        }
        context.startService(vpnIntent)
        val coexistIntent = Intent(context, SubLinkCoexistService::class.java).apply {
            action = SubLinkCoexistService.ACTION_DISCONNECT
        }
        context.startService(coexistIntent)
    }

    fun stopTunnel(context: Context) = stopAll(context)
}

/**
 * Android VpnService implementing a conformant Subnetra Wire Protocol v1 Mobile Spoke.
 *
 * - Protects the outer UDP socket so underlay traffic bypasses the TUN.
 * - Routes only RFC 1918 overlay prefixes (virtual_subnet + remote_routes) through TUN.
 * - Runs ChaCha20-Poly1305 AEAD + BLAKE2b-256 KDF + optional header obfuscation +
 *   de-periodized NAT keepalives.
 */
class SubLinkVpnService : VpnService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var activeTunnelJob: Job? = null
    private var tunPfd: ParcelFileDescriptor? = null
    private var udpSocket: DatagramSocket? = null
    private val rng = SecureRandom()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                disconnectInternal(null)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_CONNECT -> {
                val profileId = intent.getStringExtra(EXTRA_PROFILE_ID)
                if (profileId.isNullOrBlank()) {
                    disconnectInternal("Missing profile ID")
                    stopSelf()
                    return START_NOT_STICKY
                }
                val vault = ProfileVault(applicationContext)
                val profile = vault.load().profiles.find { it.id == profileId }
                if (profile == null) {
                    disconnectInternal("Profile not found")
                    stopSelf()
                    return START_NOT_STICKY
                }
                startForeground(NOTIFICATION_ID, buildNotification(profile, TunnelState.CONNECTING))
                launchTunnel(profile)
                return START_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    override fun onRevoke() {
        disconnectInternal("VPN permission revoked")
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        disconnectInternal(null)
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun launchTunnel(profile: SpokeProfile) {
        teardownIo()
        activeTunnelJob?.cancel()

        TunnelController.updateStatus {
            TunnelStatus(
                state = TunnelState.CONNECTING,
                activeProfileId = profile.id,
                activeProfileName = profile.name,
                overlayIp = profile.overlayIpOnly,
                hubEndpoint = profile.hubEndpoint,
            )
        }

        activeTunnelJob = serviceScope.launch {
            try {
                val pskBytes = SubnetraProtocol.hexToBytes(profile.psk)
                val tunCidr = Ipv4Cidr.parseInterfaceRfc1918(profile.localTunIp)
                val virtualSubnet = Ipv4Cidr.parseCanonicalRfc1918(profile.virtualSubnet)
                val allowedSrc = Ipv4Cidr.parseCanonicalRfc1918(profile.allowedSrc)
                val remoteRoutes = profile.remoteRoutes.map { Ipv4Cidr.parseCanonicalRfc1918(it) }

                val hubAddr = InetAddress.getByName(profile.hubHost)
                val hubSocketAddr = InetSocketAddress(hubAddr, profile.hubPort)

                val sock = DatagramSocket()
                if (!protect(sock)) {
                    throw IllegalStateException("Failed to protect outer UDP socket")
                }
                sock.soTimeout = 1_000
                udpSocket = sock

                val builder = Builder()
                    .setSession("SubLink · ${profile.name}")
                    .setMtu(profile.mtu)
                    .addAddress(tunCidr.addressString, tunCidr.prefixLen)
                    .addRoute(virtualSubnet.networkString, virtualSubnet.prefixLen)
                    .setBlocking(true)

                remoteRoutes.forEach { route ->
                    builder.addRoute(route.networkString, route.prefixLen)
                }

                val pfd = builder.establish()
                    ?: throw IllegalStateException("VpnService.Builder.establish() returned null")
                tunPfd = pfd

                val sender = SubnetraSender(
                    psk = pskBytes,
                    localId = profile.localId,
                    peerId = profile.hubId,
                    obfuscate = profile.obfuscate,
                )
                val receiver = SubnetraReceiver(
                    psk = pskBytes,
                    expectedPeerId = profile.hubId,
                    localId = profile.localId,
                    obfuscate = profile.obfuscate,
                )

                val connectedAt = System.currentTimeMillis()
                TunnelController.updateStatus {
                    it.copy(
                        state = TunnelState.CONNECTED,
                        connectedSinceMs = connectedAt,
                        errorMessage = null,
                    )
                }
                updateNotification(profile, TunnelState.CONNECTED)

                // Send initial keepalive immediately so the Hub learns our NAT endpoint
                sendKeepalive(sock, hubSocketAddr, sender)

                val tunIn = FileInputStream(pfd.fileDescriptor)
                val tunOut = FileOutputStream(pfd.fileDescriptor)

                // Egress loop: TUN -> Subnetra seal -> UDP
                val egressJob = launch(Dispatchers.IO) {
                    val readBuf = ByteArray(profile.mtu + 128)
                    while (isActive) {
                        val n = try {
                            tunIn.read(readBuf)
                        } catch (_: Exception) {
                            break
                        }
                        if (n <= 0) continue
                        // Subnetra v1 carries IPv4 packets only
                        val ipVersion = (readBuf[0].toInt() ushr 4) and 0x0f
                        if (ipVersion != 4 || n > SubnetraProtocol.MAX_PLAINTEXT) continue

                        val packetBytes = readBuf.copyOfRange(0, n)
                        val datagram = sender.sealData(packetBytes)
                        try {
                            sock.send(DatagramPacket(datagram, datagram.size, hubSocketAddr))
                            TunnelController.updateStatus { st ->
                                st.copy(
                                    txBytes = st.txBytes + n,
                                    txPackets = st.txPackets + 1,
                                )
                            }
                        } catch (_: Exception) {
                            if (!isActive) break
                        }
                    }
                }

                // Ingress loop: UDP -> Subnetra open -> inner-src check -> TUN
                val ingressJob = launch(Dispatchers.IO) {
                    val rxBuf = ByteArray(2048)
                    val dp = DatagramPacket(rxBuf, rxBuf.size)
                    while (isActive) {
                        dp.length = rxBuf.size
                        try {
                            sock.receive(dp)
                        } catch (_: SocketTimeoutException) {
                            continue
                        } catch (_: Exception) {
                            break
                        }

                        when (val outcome = receiver.open(dp.data, dp.length)) {
                            is ReceiveOutcome.Data -> {
                                val srcIp = Ipv4Cidr.extractIpv4Source(outcome.plaintext)
                                val allowed = srcIp != null && (
                                    allowedSrc.containsIp(srcIp) ||
                                        remoteRoutes.any { it.containsIp(srcIp) }
                                    )
                                if (!allowed) {
                                    TunnelController.updateStatus { st ->
                                        st.copy(dropsOther = st.dropsOther + 1)
                                    }
                                    continue
                                }
                                try {
                                    tunOut.write(outcome.plaintext)
                                    TunnelController.updateStatus { st ->
                                        st.copy(
                                            rxBytes = st.rxBytes + outcome.plaintext.size,
                                            rxPackets = st.rxPackets + 1,
                                            lastRxMs = System.currentTimeMillis(),
                                        )
                                    }
                                } catch (_: Exception) {
                                    if (!isActive) break
                                }
                            }
                            is ReceiveOutcome.Keepalive -> {
                                TunnelController.updateStatus { st ->
                                    st.copy(lastRxMs = System.currentTimeMillis())
                                }
                            }
                            is ReceiveOutcome.Drop -> {
                                TunnelController.updateStatus { st ->
                                    when (outcome.reason) {
                                        DropReason.AUTH_FAILED -> st.copy(dropsAuth = st.dropsAuth + 1)
                                        DropReason.REPLAY -> st.copy(dropsReplay = st.dropsReplay + 1)
                                        else -> st.copy(dropsOther = st.dropsOther + 1)
                                    }
                                }
                            }
                        }
                    }
                }

                // Keepalive loop (de-periodized per PROTOCOL.md §3.4 when obfuscate == true)
                val keepaliveJob = launch(Dispatchers.IO) {
                    val baseMs = max(5, profile.keepaliveSecs) * 1000L
                    while (isActive) {
                        val waitMs = if (profile.obfuscate) {
                            val half = baseMs / 2
                            half + (rng.nextDouble() * half).toLong()
                        } else {
                            baseMs
                        }
                        delay(waitMs)
                        sendKeepalive(sock, hubSocketAddr, sender)
                    }
                }

                egressJob.join()
                ingressJob.cancel()
                keepaliveJob.cancel()
            } catch (e: Exception) {
                if (isActive) {
                    disconnectInternal(e.message ?: "Tunnel failed")
                }
            }
        }
    }

    private fun sendKeepalive(
        sock: DatagramSocket,
        hubSocketAddr: InetSocketAddress,
        sender: SubnetraSender,
    ) {
        try {
            val ka = sender.sealKeepalive()
            sock.send(DatagramPacket(ka, ka.size, hubSocketAddr))
            TunnelController.updateStatus { st ->
                st.copy(keepalivesSent = st.keepalivesSent + 1)
            }
        } catch (_: Exception) {
            // Silent retry on next keepalive interval
        }
    }

    private fun disconnectInternal(errorMessage: String?) {
        activeTunnelJob?.cancel()
        activeTunnelJob = null
        teardownIo()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
        TunnelController.reset(errorMessage)
    }

    private fun teardownIo() {
        try {
            udpSocket?.close()
        } catch (_: Exception) {
        }
        udpSocket = null

        try {
            tunPfd?.close()
        } catch (_: Exception) {
        }
        tunPfd = null
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                "SubLink VPN Tunnel",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "Active Subnetra mobile Spoke tunnel status"
                setShowBadge(false)
            }
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(profile: SpokeProfile, state: TunnelState): Notification {
        ensureNotificationChannel()
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val disconnectIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, SubLinkVpnService::class.java).apply { action = ACTION_DISCONNECT },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val title = when (state) {
            TunnelState.CONNECTED -> "SubLink · ${profile.name}"
            TunnelState.CONNECTING -> "Connecting · ${profile.name}"
            else -> "SubLink"
        }
        val text = "${profile.overlayIpOnly} → ${profile.hubEndpoint}"

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        return builder
            .setContentTitle(title)
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_sys_vp_phone_call)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(
                Notification.Action.Builder(
                    null,
                    "Disconnect",
                    disconnectIntent,
                ).build(),
            )
            .build()
    }

    private fun updateNotification(profile: SpokeProfile, state: TunnelState) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIFICATION_ID, buildNotification(profile, state))
    }

    companion object {
        const val ACTION_CONNECT = "com.subgrid.sublink.ACTION_CONNECT"
        const val ACTION_DISCONNECT = "com.subgrid.sublink.ACTION_DISCONNECT"
        const val EXTRA_PROFILE_ID = "profile_id"
        private const val CHANNEL_ID = "sublink_vpn_channel"
        private const val NOTIFICATION_ID = 1001
    }
}
