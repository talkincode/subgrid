package com.subgrid.sublink.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.FileUpload
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.ui.platform.LocalContext
import com.subgrid.sublink.data.SpokeProfile
import com.subgrid.sublink.data.TunnelMode
import com.subgrid.sublink.data.TunnelState
import com.subgrid.sublink.data.TunnelStatus
import com.subgrid.sublink.ui.theme.MonoFont
import com.subgrid.sublink.ui.theme.SubLinkColors
import kotlinx.coroutines.delay

/**
 * Refined ExpressVPN-inspired minimalist main screen for SubLink Mobile Spoke.
 */
@Composable
fun ConnectScreen(
    strings: UiStrings,
    activeProfile: SpokeProfile?,
    tunnelMode: TunnelMode,
    tunnelStatus: TunnelStatus,
    onSelectMode: (TunnelMode) -> Unit,
    onToggleConnection: () -> Unit,
    onOpenQrScanner: () -> Unit,
    onOpenFileImport: () -> Unit,
    onSwitchProfile: () -> Unit,
) {
    val isConnected = tunnelStatus.state == TunnelState.CONNECTED
    val isConnecting = tunnelStatus.state == TunnelState.CONNECTING ||
        tunnelStatus.state == TunnelState.RECONNECTING
    val isError = tunnelStatus.state == TunnelState.ERROR

    var showAddMenu by remember { mutableStateOf(false) }

    val glowColor by animateColorAsState(
        targetValue = when {
            isConnected -> SubLinkColors.Emerald
            isConnecting -> SubLinkColors.Amber
            isError -> SubLinkColors.Coral
            else -> Color(0xFF38BDF8)
        },
        animationSpec = tween(500),
        label = "glow",
    )

    val ringColor by animateColorAsState(
        targetValue = when {
            isConnected -> SubLinkColors.EmeraldBright
            isConnecting -> SubLinkColors.Amber
            isError -> SubLinkColors.Coral
            activeProfile != null -> Color(0xFF475569)
            else -> Color(0xFF283548)
        },
        animationSpec = tween(420),
        label = "ring",
    )

    val pulseTransition = rememberInfiniteTransition(label = "pulse")
    val pulseScale by pulseTransition.animateFloat(
        initialValue = 1.0f,
        targetValue = if (isConnected || isConnecting) 1.15f else 1.03f,
        animationSpec = infiniteRepeatable(
            animation = tween(
                durationMillis = if (isConnecting) 950 else 2800,
                easing = FastOutSlowInEasing,
            ),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "pulseScale",
    )

    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(isConnected) {
        while (isConnected) {
            nowMs = System.currentTimeMillis()
            delay(1000L)
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(
                Brush.radialGradient(
                    colors = listOf(
                        glowColor.copy(alpha = if (isConnected) 0.18f else 0.08f),
                        SubLinkColors.BgCanvas,
                    ),
                    radius = 950f,
                ),
            ),
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 24.dp, vertical = 14.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            // Ultra-clean top bar: brand mark + circular '+' dropdown trigger
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        contentAlignment = Alignment.Center,
                        modifier = Modifier
                            .size(28.dp)
                            .clip(RoundedCornerShape(8.dp))
                            .background(
                                Brush.linearGradient(
                                    colors = listOf(
                                        SubLinkColors.Emerald.copy(alpha = 0.24f),
                                        SubLinkColors.EmeraldDeep.copy(alpha = 0.65f),
                                    ),
                                ),
                            )
                            .border(
                                width = 0.8.dp,
                                color = SubLinkColors.Emerald.copy(alpha = 0.45f),
                                shape = RoundedCornerShape(8.dp),
                            ),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Shield,
                            contentDescription = null,
                            tint = SubLinkColors.EmeraldBright,
                            modifier = Modifier.size(15.dp),
                        )
                    }
                    Spacer(Modifier.width(10.dp))
                    Text(
                        text = "SubLink",
                        color = SubLinkColors.TextPrimary,
                        fontSize = 19.sp,
                        fontWeight = FontWeight.SemiBold,
                        letterSpacing = (-0.3).sp,
                    )
                }

                Box {
                    Surface(
                        shape = CircleShape,
                        color = SubLinkColors.BgCard.copy(alpha = 0.9f),
                        border = BorderStroke(1.dp, SubLinkColors.BorderSubtle),
                        modifier = Modifier
                            .size(40.dp)
                            .clip(CircleShape)
                            .clickable { showAddMenu = true },
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Icon(
                                imageVector = Icons.Rounded.Add,
                                contentDescription = "Add config",
                                tint = SubLinkColors.TextPrimary,
                                modifier = Modifier.size(22.dp),
                            )
                        }
                    }

                    DropdownMenu(
                        expanded = showAddMenu,
                        onDismissRequest = { showAddMenu = false },
                        shape = RoundedCornerShape(16.dp),
                        containerColor = SubLinkColors.BgCardElevated,
                        border = BorderStroke(1.dp, SubLinkColors.BorderSubtle),
                    ) {
                        DropdownMenuItem(
                            leadingIcon = {
                                Icon(
                                    imageVector = Icons.Rounded.QrCodeScanner,
                                    contentDescription = null,
                                    tint = SubLinkColors.EmeraldBright,
                                    modifier = Modifier.size(20.dp),
                                )
                            },
                            text = {
                                Column {
                                    Text(
                                        text = strings.scanQr,
                                        color = SubLinkColors.TextPrimary,
                                        fontSize = 14.sp,
                                        fontWeight = FontWeight.Medium,
                                    )
                                    Text(
                                        text = strings.scanQrSub,
                                        color = SubLinkColors.TextMuted,
                                        fontSize = 11.sp,
                                    )
                                }
                            },
                            onClick = {
                                showAddMenu = false
                                onOpenQrScanner()
                            },
                        )
                        HorizontalDivider(
                            color = SubLinkColors.BorderSubtle.copy(alpha = 0.6f),
                            thickness = 0.6.dp,
                            modifier = Modifier.padding(horizontal = 12.dp),
                        )
                        DropdownMenuItem(
                            leadingIcon = {
                                Icon(
                                    imageVector = Icons.Rounded.FileUpload,
                                    contentDescription = null,
                                    tint = Color(0xFF38BDF8),
                                    modifier = Modifier.size(20.dp),
                                )
                            },
                            text = {
                                Column {
                                    Text(
                                        text = strings.importConfig,
                                        color = SubLinkColors.TextPrimary,
                                        fontSize = 14.sp,
                                        fontWeight = FontWeight.Medium,
                                    )
                                    Text(
                                        text = strings.importConfigSub,
                                        color = SubLinkColors.TextMuted,
                                        fontSize = 11.sp,
                                    )
                                }
                            },
                            onClick = {
                                showAddMenu = false
                                onOpenFileImport()
                            },
                        )
                    }
                }
            }

            Spacer(Modifier.height(14.dp))

            // Sleek Dual-Mode Segmented Pill (Coexist / TUN)
            ModeSegmentedPill(
                isZh = strings.isZh,
                selectedMode = tunnelMode,
                onSelect = onSelectMode,
            )

            Spacer(Modifier.weight(1.0f))

            // Sculpted ExpressVPN-style Centerpiece Power Button
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier.size(248.dp),
            ) {
                // Soft ambient outer halo
                Box(
                    modifier = Modifier
                        .size(224.dp)
                        .scale(pulseScale)
                        .clip(CircleShape)
                        .background(
                            Brush.radialGradient(
                                colors = listOf(
                                    glowColor.copy(alpha = if (isConnected) 0.28f else 0.10f),
                                    glowColor.copy(alpha = if (isConnected) 0.08f else 0.02f),
                                    Color.Transparent,
                                ),
                            ),
                        ),
                )

                // Thin refined outer bezel ring
                Box(
                    modifier = Modifier
                        .size(188.dp)
                        .clip(CircleShape)
                        .border(
                            width = 1.5.dp,
                            brush = Brush.verticalGradient(
                                colors = listOf(
                                    ringColor.copy(alpha = if (isConnected) 0.95f else 0.55f),
                                    ringColor.copy(alpha = if (isConnected) 0.45f else 0.18f),
                                ),
                            ),
                            shape = CircleShape,
                        ),
                )

                // Tactile satin-lit power button disc
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier
                        .size(156.dp)
                        .shadow(
                            elevation = if (isConnected) 24.dp else 14.dp,
                            shape = CircleShape,
                            ambientColor = glowColor,
                            spotColor = glowColor,
                        )
                        .clip(CircleShape)
                        .background(
                            Brush.verticalGradient(
                                colors = if (isConnected) {
                                    listOf(
                                        Color(0xFF0E6F54),
                                        Color(0xFF064E3B),
                                    )
                                } else {
                                    listOf(
                                        Color(0xFF1D293A),
                                        Color(0xFF111926),
                                    )
                                },
                            ),
                        )
                        .border(
                            width = 1.dp,
                            brush = Brush.verticalGradient(
                                colors = listOf(
                                    Color.White.copy(alpha = if (isConnected) 0.30f else 0.14f),
                                    Color.Transparent,
                                ),
                            ),
                            shape = CircleShape,
                        )
                        .clickable {
                            if (activeProfile != null) {
                                onToggleConnection()
                            } else {
                                showAddMenu = true
                            }
                        },
                ) {
                    Icon(
                        imageVector = Icons.Rounded.PowerSettingsNew,
                        contentDescription = "Power",
                        tint = when {
                            isConnected -> SubLinkColors.EmeraldBright
                            isConnecting -> SubLinkColors.Amber
                            activeProfile != null -> SubLinkColors.TextPrimary
                            else -> SubLinkColors.TextSecondary
                        },
                        modifier = Modifier.size(62.dp),
                    )
                }
            }

            Spacer(Modifier.height(18.dp))

            // Crisp Status Headline
            Text(
                text = when (tunnelStatus.state) {
                    TunnelState.CONNECTED -> if (strings.isZh) "已连接" else "Connected"
                    TunnelState.CONNECTING, TunnelState.RECONNECTING -> strings.statusConnecting
                    TunnelState.ERROR -> tunnelStatus.errorMessage ?: strings.statusError
                    TunnelState.DISCONNECTED -> strings.statusDisconnected
                },
                color = when (tunnelStatus.state) {
                    TunnelState.CONNECTED -> SubLinkColors.EmeraldBright
                    TunnelState.CONNECTING, TunnelState.RECONNECTING -> SubLinkColors.Amber
                    TunnelState.ERROR -> SubLinkColors.Coral
                    TunnelState.DISCONNECTED -> SubLinkColors.TextPrimary
                },
                fontSize = 22.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = (-0.3).sp,
            )

            Spacer(Modifier.height(6.dp))

            Text(
                text = when {
                    activeProfile == null -> strings.noProfileHint
                    isConnected && tunnelStatus.mode == TunnelMode.COEXIST ->
                        "${activeProfile.overlayIpOnly} · SOCKS5 127.0.0.1:${tunnelStatus.socksPort}"
                    isConnected -> "${activeProfile.overlayIpOnly} · Subnetra Wire v1"
                    tunnelMode == TunnelMode.COEXIST ->
                        if (strings.isZh) "共存模式：不占用 VPN，可与 APa 同时在线" else "Coexist mode: keeps other VPNs active"
                    else -> strings.tapToConnect
                },
                color = SubLinkColors.TextSecondary,
                fontSize = 13.sp,
                textAlign = TextAlign.Center,
                fontFamily = if (isConnected) MonoFont else null,
            )

            if (isConnected && tunnelStatus.mode == TunnelMode.COEXIST) {
                val context = LocalContext.current
                var copied by remember { mutableStateOf(false) }
                Spacer(Modifier.height(8.dp))
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = SubLinkColors.BgCard.copy(alpha = 0.85f),
                    border = BorderStroke(0.8.dp, SubLinkColors.Emerald.copy(alpha = 0.4f)),
                    modifier = Modifier.clickable {
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        cm.setPrimaryClip(
                            ClipData.newPlainText(
                                "SubLink SOCKS5",
                                "socks5://127.0.0.1:${tunnelStatus.socksPort}",
                            ),
                        )
                        copied = true
                    },
                ) {
                    Text(
                        text = if (copied) {
                            if (strings.isZh) "已复制代理地址" else "Copied proxy URL"
                        } else {
                            if (strings.isZh) "点击复制 socks5://127.0.0.1:${tunnelStatus.socksPort}"
                            else "Copy socks5://127.0.0.1:${tunnelStatus.socksPort}"
                        },
                        color = SubLinkColors.EmeraldBright,
                        fontSize = 11.sp,
                        fontFamily = MonoFont,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 5.dp),
                    )
                }
            }

            Spacer(Modifier.weight(1.0f))

            // Sleek ExpressVPN-style Selected Location / Node Pill
            if (activeProfile != null) {
                ActiveProfilePill(
                    profile = activeProfile,
                    isConnected = isConnected,
                    onClick = onSwitchProfile,
                )

                AnimatedVisibility(
                    visible = isConnected,
                    enter = fadeIn(tween(300)),
                    exit = fadeOut(tween(200)),
                ) {
                    Column {
                        Spacer(Modifier.height(12.dp))
                        TelemetryStrip(
                            strings = strings,
                            status = tunnelStatus,
                            nowMs = nowMs,
                        )
                    }
                }
            } else {
                EmptyLocationPill(
                    strings = strings,
                    onClick = { showAddMenu = true },
                )
            }

            Spacer(Modifier.height(12.dp))
        }
    }
}

@Composable
private fun ModeSegmentedPill(
    isZh: Boolean,
    selectedMode: TunnelMode,
    onSelect: (TunnelMode) -> Unit,
) {
    Surface(
        shape = RoundedCornerShape(999.dp),
        color = SubLinkColors.BgCard.copy(alpha = 0.85f),
        border = BorderStroke(0.8.dp, SubLinkColors.BorderSubtle),
    ) {
        Row(modifier = Modifier.padding(3.dp)) {
            ModeChipItem(
                label = if (isZh) "共存模式" else "Coexist",
                selected = selectedMode == TunnelMode.COEXIST,
                onClick = { onSelect(TunnelMode.COEXIST) },
            )
            ModeChipItem(
                label = if (isZh) "TUN 模式" else "TUN",
                selected = selectedMode == TunnelMode.TUN,
                onClick = { onSelect(TunnelMode.TUN) },
            )
        }
    }
}

@Composable
private fun ModeChipItem(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
) {
    Surface(
        shape = RoundedCornerShape(999.dp),
        color = if (selected) SubLinkColors.EmeraldDeep else Color.Transparent,
        border = if (selected) BorderStroke(0.8.dp, SubLinkColors.Emerald.copy(alpha = 0.55f)) else null,
        modifier = Modifier
            .clip(RoundedCornerShape(999.dp))
            .clickable(onClick = onClick),
    ) {
        Text(
            text = label,
            color = if (selected) SubLinkColors.EmeraldBright else SubLinkColors.TextSecondary,
            fontSize = 12.sp,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 6.dp),
        )
    }
}

@Composable
private fun ActiveProfilePill(
    profile: SpokeProfile,
    isConnected: Boolean,
    onClick: () -> Unit,
) {
    Surface(
        shape = RoundedCornerShape(18.dp),
        color = SubLinkColors.BgCard.copy(alpha = 0.88f),
        border = BorderStroke(
            1.dp,
            if (isConnected) SubLinkColors.Emerald.copy(alpha = 0.35f) else SubLinkColors.BorderSubtle,
        ),
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .clickable(onClick = onClick),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier
                    .size(36.dp)
                    .clip(CircleShape)
                    .background(
                        if (isConnected) SubLinkColors.EmeraldDeep else SubLinkColors.BgCardElevated,
                    ),
            ) {
                Box(
                    modifier = Modifier
                        .size(10.dp)
                        .clip(CircleShape)
                        .background(if (isConnected) SubLinkColors.EmeraldBright else SubLinkColors.TextMuted),
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = profile.name,
                        color = SubLinkColors.TextPrimary,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Medium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    if (profile.obfuscate) {
                        Spacer(Modifier.width(6.dp))
                        Icon(
                            imageVector = Icons.Rounded.Lock,
                            contentDescription = "Obfuscated",
                            tint = SubLinkColors.Emerald,
                            modifier = Modifier.size(12.dp),
                        )
                    }
                }
                Spacer(Modifier.height(2.dp))
                Text(
                    text = "${profile.overlayIpOnly}  ·  ${profile.hubEndpoint}",
                    color = SubLinkColors.TextSecondary,
                    fontSize = 12.sp,
                    fontFamily = MonoFont,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Icon(
                imageVector = Icons.Rounded.ChevronRight,
                contentDescription = "Switch",
                tint = SubLinkColors.TextMuted,
                modifier = Modifier.size(20.dp),
            )
        }
    }
}

@Composable
private fun EmptyLocationPill(
    strings: UiStrings,
    onClick: () -> Unit,
) {
    Surface(
        shape = RoundedCornerShape(18.dp),
        color = SubLinkColors.BgCard.copy(alpha = 0.72f),
        border = BorderStroke(1.dp, SubLinkColors.BorderSubtle.copy(alpha = 0.85f)),
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .clickable(onClick = onClick),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier
                    .size(36.dp)
                    .clip(CircleShape)
                    .background(SubLinkColors.BgCardElevated),
            ) {
                Icon(
                    imageVector = Icons.Rounded.Add,
                    contentDescription = null,
                    tint = SubLinkColors.EmeraldBright,
                    modifier = Modifier.size(18.dp),
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = strings.noProfileTitle,
                    color = SubLinkColors.TextPrimary,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Medium,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = if (strings.isZh) "轻触扫码或导入加密配置文件" else "Tap to scan QR or import encrypted config",
                    color = SubLinkColors.TextMuted,
                    fontSize = 12.sp,
                )
            }
            Icon(
                imageVector = Icons.Rounded.ChevronRight,
                contentDescription = null,
                tint = SubLinkColors.TextMuted,
                modifier = Modifier.size(20.dp),
            )
        }
    }
}

@Composable
private fun TelemetryStrip(
    strings: UiStrings,
    status: TunnelStatus,
    nowMs: Long,
) {
    val uptimeSecs = status.connectedSinceMs?.let { ((nowMs - it) / 1000L).coerceAtLeast(0L) } ?: 0L
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = SubLinkColors.BgSurface.copy(alpha = 0.85f),
        border = BorderStroke(0.8.dp, SubLinkColors.BorderSubtle),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 12.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            MetricCell(label = strings.uptime, value = formatDuration(uptimeSecs))
            MetricCell(label = strings.txLabel, value = formatBytes(status.txBytes))
            MetricCell(label = strings.rxLabel, value = formatBytes(status.rxBytes))
            MetricCell(label = strings.keepaliveLabel, value = "${status.keepalivesSent}")
        }
    }
}

@Composable
private fun MetricCell(label: String, value: String) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(
            text = label,
            color = SubLinkColors.TextMuted,
            fontSize = 10.sp,
            fontWeight = FontWeight.Medium,
            letterSpacing = 0.6.sp,
        )
        Spacer(Modifier.height(3.dp))
        Text(
            text = value,
            color = SubLinkColors.TextPrimary,
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold,
            fontFamily = MonoFont,
        )
    }
}

fun formatDuration(totalSecs: Long): String {
    val h = totalSecs / 3600
    val m = (totalSecs % 3600) / 60
    val s = totalSecs % 60
    return if (h > 0) "%02d:%02d:%02d".format(h, m, s) else "%02d:%02d".format(m, s)
}

fun formatBytes(bytes: Long): String {
    return when {
        bytes < 1024 -> "${bytes} B"
        bytes < 1024 * 1024 -> "%.1f KB".format(bytes / 1024.0)
        bytes < 1024 * 1024 * 1024 -> "%.1f MB".format(bytes / (1024.0 * 1024.0))
        else -> "%.2f GB".format(bytes / (1024.0 * 1024.0 * 1024.0))
    }
}
