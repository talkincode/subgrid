package com.subgrid.sublink.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Logout
import androidx.compose.material.icons.rounded.NetworkCheck
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Sensors
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.subgrid.sublink.data.ConsoleSession
import com.subgrid.sublink.data.DeviceFlowChallenge
import com.subgrid.sublink.data.DiagnosticsOverviewResponse
import com.subgrid.sublink.data.NodeDiagnosticDetailResponse
import com.subgrid.sublink.data.NodeDiagnosticSummary
import com.subgrid.sublink.data.ProbeRunRecord
import com.subgrid.sublink.data.SpokeProfile
import com.subgrid.sublink.data.TunnelState
import com.subgrid.sublink.data.TunnelStatus
import com.subgrid.sublink.ui.theme.MonoFont
import com.subgrid.sublink.ui.theme.SubLinkColors
import kotlinx.coroutines.delay

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConsoleScreen(
    strings: UiStrings,
    state: MainUiState,
    tunnelStatus: TunnelStatus,
    onGoToConnect: () -> Unit,
    onScanConsoleQr: () -> Unit,
    onStartDeviceFlow: () -> Unit,
    onCancelDeviceFlow: () -> Unit,
    onSignOut: () -> Unit,
    onRefresh: () -> Unit,
    onPollNow: () -> Unit,
    onOpenNode: (String) -> Unit,
    onCloseNode: () -> Unit,
    onRunProbe: (nodeId: String, mode: String, port: Int?) -> Unit,
) {
    val isConnected = tunnelStatus.state == TunnelState.CONNECTED
    val activeProfile = state.activeProfile
    val session = state.activeSession

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(SubLinkColors.BgCanvas),
    ) {
        when {
            !isConnected -> PrivateOverlayGuardView(strings = strings, onGoToConnect = onGoToConnect)
            activeProfile?.consoleUrl.isNullOrBlank() -> MissingConsoleUrlView(
                strings = strings,
                message = state.deviceFlowMessage,
                onScanConsoleQr = onScanConsoleQr,
            )
            session == null -> DeviceFlowAuthView(
                strings = strings,
                consoleUrl = activeProfile!!.consoleUrl!!,
                challenge = state.deviceFlowChallenge,
                isStarting = state.isDeviceFlowStarting,
                message = state.deviceFlowMessage,
                onScanConsoleQr = onScanConsoleQr,
                onStart = onStartDeviceFlow,
                onCancel = onCancelDeviceFlow,
            )
            else -> DiagnosticsDashboardView(
                strings = strings,
                session = session,
                overview = state.overview,
                isLoading = state.isLoadingOverview,
                isPolling = state.isPollingHub,
                error = state.consoleError,
                onRefresh = onRefresh,
                onPollNow = onPollNow,
                onSignOut = onSignOut,
                onOpenNode = onOpenNode,
            )
        }

        if (state.selectedNodeDetail != null || state.isLoadingNodeDetail) {
            val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
            ModalBottomSheet(
                onDismissRequest = onCloseNode,
                sheetState = sheetState,
                containerColor = SubLinkColors.BgSurface,
            ) {
                if (state.isLoadingNodeDetail && state.selectedNodeDetail == null) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(40.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        CircularProgressIndicator(color = SubLinkColors.Emerald)
                    }
                } else {
                    state.selectedNodeDetail?.let { detail ->
                        NodeDiagnosticSheetContent(
                            strings = strings,
                            detail = detail,
                            isRunningProbe = state.isRunningProbe,
                            lastProbeResult = state.lastProbeResult,
                            probeError = state.probeError,
                            onRunProbe = { mode, port -> onRunProbe(detail.node.id, mode, port) },
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun PrivateOverlayGuardView(
    strings: UiStrings,
    onGoToConnect: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(28.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
                .size(68.dp)
                .clip(CircleShape)
                .background(SubLinkColors.BgCard),
        ) {
            Icon(
                imageVector = Icons.Rounded.Lock,
                contentDescription = null,
                tint = SubLinkColors.EmeraldBright,
                modifier = Modifier.size(30.dp),
            )
        }
        Spacer(Modifier.height(18.dp))
        Text(
            text = strings.consolePrivateTitle,
            color = SubLinkColors.TextPrimary,
            fontSize = 20.sp,
            fontWeight = FontWeight.SemiBold,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(10.dp))
        Text(
            text = strings.consolePrivateDesc,
            color = SubLinkColors.TextSecondary,
            fontSize = 14.sp,
            textAlign = TextAlign.Center,
            lineHeight = 20.sp,
        )
        Spacer(Modifier.height(14.dp))
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = SubLinkColors.BgCard,
            border = BorderStroke(1.dp, SubLinkColors.BorderSubtle),
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    imageVector = Icons.Rounded.Terminal,
                    contentDescription = null,
                    tint = SubLinkColors.Amber,
                    modifier = Modifier.size(16.dp),
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = strings.sshxHint,
                    color = SubLinkColors.TextSecondary,
                    fontSize = 12.sp,
                )
            }
        }
        Spacer(Modifier.height(24.dp))
        Button(
            onClick = onGoToConnect,
            colors = ButtonDefaults.buttonColors(
                containerColor = SubLinkColors.Emerald,
                contentColor = Color(0xFF042F2E),
            ),
            shape = RoundedCornerShape(14.dp),
        ) {
            Text(strings.goToConnect, fontWeight = FontWeight.SemiBold)
        }
    }
}

@Composable
private fun MissingConsoleUrlView(
    strings: UiStrings,
    message: String?,
    onScanConsoleQr: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(28.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
                .size(64.dp)
                .clip(CircleShape)
                .background(SubLinkColors.EmeraldDeep.copy(alpha = 0.6f)),
        ) {
            Icon(
                imageVector = Icons.Rounded.QrCodeScanner,
                contentDescription = null,
                tint = SubLinkColors.EmeraldBright,
                modifier = Modifier.size(30.dp),
            )
        }
        Spacer(Modifier.height(16.dp))
        Text(
            text = if (strings.isZh) "扫码接入 Subgrid 控制台" else "Pair Subgrid Console via QR",
            color = SubLinkColors.TextPrimary,
            fontSize = 19.sp,
            fontWeight = FontWeight.SemiBold,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(8.dp))
        Text(
            text = if (strings.isZh)
                "扫描 Subgrid 内网控制台二维码（仅允许 RFC 1918 私有地址），随后发起 Device Flow 完成设备授权。"
            else
                "Scan your Subgrid private Console QR code (RFC 1918 overlay IP only) to initiate Device Flow authorization.",
            color = SubLinkColors.TextSecondary,
            fontSize = 13.sp,
            textAlign = TextAlign.Center,
            lineHeight = 20.sp,
        )
        Spacer(Modifier.height(22.dp))
        Button(
            onClick = onScanConsoleQr,
            colors = ButtonDefaults.buttonColors(
                containerColor = SubLinkColors.Emerald,
                contentColor = Color(0xFF042F2E),
            ),
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier
                .fillMaxWidth()
                .height(48.dp),
        ) {
            Icon(Icons.Rounded.QrCodeScanner, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text(strings.scanConsoleQr, fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
        }
        if (!message.isNullOrBlank()) {
            Spacer(Modifier.height(12.dp))
            Text(
                text = message,
                color = SubLinkColors.Coral,
                fontSize = 12.sp,
                textAlign = TextAlign.Center,
            )
        }
    }
}

@Composable
private fun DeviceFlowAuthView(
    strings: UiStrings,
    consoleUrl: String,
    challenge: DeviceFlowChallenge?,
    isStarting: Boolean,
    message: String?,
    onScanConsoleQr: () -> Unit,
    onStart: () -> Unit,
    onCancel: () -> Unit,
) {
    val context = LocalContext.current
    var copiedNotice by remember { mutableStateOf(false) }
    var remainingSecs by remember { mutableLongStateOf(0L) }

    LaunchedEffect(challenge) {
        while (challenge != null) {
            remainingSecs = ((challenge.expiresAtMs - System.currentTimeMillis()) / 1000L).coerceAtLeast(0L)
            delay(1000L)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
                .size(64.dp)
                .clip(CircleShape)
                .background(SubLinkColors.EmeraldDeep.copy(alpha = 0.65f)),
        ) {
            Icon(
                imageVector = Icons.Rounded.Key,
                contentDescription = null,
                tint = SubLinkColors.EmeraldBright,
                modifier = Modifier.size(30.dp),
            )
        }
        Spacer(Modifier.height(16.dp))
        Text(
            text = strings.deviceFlowTitle,
            color = SubLinkColors.TextPrimary,
            fontSize = 20.sp,
            fontWeight = FontWeight.SemiBold,
        )
        Spacer(Modifier.height(6.dp))
        Text(
            text = consoleUrl,
            color = SubLinkColors.EmeraldBright,
            fontSize = 12.sp,
            fontFamily = MonoFont,
        )
        Spacer(Modifier.height(10.dp))
        Text(
            text = strings.deviceFlowDesc,
            color = SubLinkColors.TextSecondary,
            fontSize = 13.sp,
            textAlign = TextAlign.Center,
        )

        Spacer(Modifier.height(24.dp))

        if (challenge != null) {
            Surface(
                shape = RoundedCornerShape(22.dp),
                color = SubLinkColors.BgCard,
                border = BorderStroke(1.dp, SubLinkColors.Emerald.copy(alpha = 0.45f)),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(22.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Text(
                        text = challenge.userCode,
                        color = SubLinkColors.TextPrimary,
                        fontSize = 32.sp,
                        fontWeight = FontWeight.Bold,
                        fontFamily = MonoFont,
                        letterSpacing = 4.sp,
                    )
                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = challenge.verificationUri,
                        color = SubLinkColors.TextSecondary,
                        fontSize = 12.sp,
                        fontFamily = MonoFont,
                        textAlign = TextAlign.Center,
                    )
                    Spacer(Modifier.height(14.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                            color = SubLinkColors.EmeraldBright,
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = "${strings.waitingApproval} (${remainingSecs}s)",
                            color = SubLinkColors.EmeraldBright,
                            fontSize = 13.sp,
                        )
                    }
                    Spacer(Modifier.height(18.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Button(
                            onClick = {
                                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                cm.setPrimaryClip(ClipData.newPlainText("Subgrid Device Code", challenge.userCode))
                                copiedNotice = true
                            },
                            colors = ButtonDefaults.buttonColors(
                                containerColor = SubLinkColors.Emerald,
                                contentColor = Color(0xFF042F2E),
                            ),
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(if (copiedNotice) strings.copied else strings.copyCode, fontWeight = FontWeight.SemiBold)
                        }
                        OutlinedButton(
                            onClick = onCancel,
                            border = BorderStroke(1.dp, SubLinkColors.BorderSubtle),
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Text(strings.cancel, color = SubLinkColors.TextSecondary)
                        }
                    }
                }
            }
        } else {
            Button(
                onClick = onStart,
                enabled = !isStarting,
                colors = ButtonDefaults.buttonColors(
                    containerColor = SubLinkColors.Emerald,
                    contentColor = Color(0xFF042F2E),
                ),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(50.dp),
            ) {
                if (isStarting) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(20.dp),
                        strokeWidth = 2.dp,
                        color = Color(0xFF042F2E),
                    )
                } else {
                    Text(strings.startDeviceFlow, fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
                }
            }
            Spacer(Modifier.height(12.dp))
            OutlinedButton(
                onClick = onScanConsoleQr,
                border = BorderStroke(1.dp, SubLinkColors.BorderSubtle),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(46.dp),
            ) {
                Icon(
                    imageVector = Icons.Rounded.QrCodeScanner,
                    contentDescription = null,
                    tint = SubLinkColors.TextSecondary,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(Modifier.width(8.dp))
                Text(strings.rescanConsoleQr, color = SubLinkColors.TextPrimary, fontSize = 14.sp)
            }
        }

        if (!message.isNullOrBlank()) {
            Spacer(Modifier.height(14.dp))
            Text(
                text = message,
                color = SubLinkColors.Coral,
                fontSize = 12.sp,
                textAlign = TextAlign.Center,
            )
        }
    }
}

@Composable
private fun DiagnosticsDashboardView(
    strings: UiStrings,
    session: ConsoleSession,
    overview: DiagnosticsOverviewResponse?,
    isLoading: Boolean,
    isPolling: Boolean,
    error: String?,
    onRefresh: () -> Unit,
    onPollNow: () -> Unit,
    onSignOut: () -> Unit,
    onOpenNode: (String) -> Unit,
) {
    var filter by remember { mutableStateOf("all") }
    val nodes = remember(overview, filter) {
        val list = overview?.nodes.orEmpty()
        when (filter) {
            "online" -> list.filter { it.livenessState == "online" }
            "issue" -> list.filter { it.livenessState != "online" || it.rootCause != "healthy" }
            else -> list
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 20.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = strings.monitorTitle,
                        color = SubLinkColors.TextPrimary,
                        fontSize = 20.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        text = "${session.operatorUsername} · ${session.operatorRole} · ${session.consoleUrl}",
                        color = SubLinkColors.TextSecondary,
                        fontSize = 11.sp,
                        fontFamily = MonoFont,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Row {
                    IconButton(onClick = onPollNow, enabled = !isPolling) {
                        if (isPolling) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(18.dp),
                                strokeWidth = 2.dp,
                                color = SubLinkColors.Emerald,
                            )
                        } else {
                            Icon(Icons.Rounded.Sensors, contentDescription = strings.pollNow, tint = SubLinkColors.EmeraldBright)
                        }
                    }
                    IconButton(onClick = onRefresh, enabled = !isLoading) {
                        Icon(Icons.Rounded.Refresh, contentDescription = "Refresh", tint = SubLinkColors.TextPrimary)
                    }
                    IconButton(onClick = onSignOut) {
                        Icon(Icons.Rounded.Logout, contentDescription = "Sign out", tint = SubLinkColors.TextMuted)
                    }
                }
            }
        }

        if (!error.isNullOrBlank()) {
            item {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = SubLinkColors.CoralDeep,
                    border = BorderStroke(1.dp, SubLinkColors.Coral.copy(alpha = 0.5f)),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Text(error, color = Color(0xFFFCA5A5), fontSize = 13.sp)
                        Spacer(Modifier.height(4.dp))
                        Text(strings.sshxHint, color = SubLinkColors.TextSecondary, fontSize = 11.sp)
                    }
                }
            }
        }

        // KPI Summary Strip
        item {
            val counts = overview?.counts
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                KpiCard(Modifier.weight(1f), strings.online, counts?.online ?: 0, SubLinkColors.EmeraldBright)
                KpiCard(Modifier.weight(1f), strings.degraded, counts?.degraded ?: 0, SubLinkColors.Amber)
                KpiCard(Modifier.weight(1f), strings.offline, counts?.offline ?: 0, SubLinkColors.Coral)
                KpiCard(Modifier.weight(1f), strings.unknown, counts?.unknown ?: 0, SubLinkColors.TextMuted)
            }
        }

        // Filter Chips
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                val chipColors = FilterChipDefaults.filterChipColors(
                    selectedContainerColor = SubLinkColors.EmeraldDeep,
                    selectedLabelColor = SubLinkColors.EmeraldBright,
                )
                FilterChip(
                    selected = filter == "all",
                    onClick = { filter = "all" },
                    label = { Text(if (strings.isZh) "全部" else "All") },
                    colors = chipColors,
                )
                FilterChip(
                    selected = filter == "online",
                    onClick = { filter = "online" },
                    label = { Text(strings.online) },
                    colors = chipColors,
                )
                FilterChip(
                    selected = filter == "issue",
                    onClick = { filter = "issue" },
                    label = { Text(if (strings.isZh) "异常" else "Issues") },
                    colors = chipColors,
                )
            }
        }

        if (isLoading && overview == null) {
            item {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(48.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    CircularProgressIndicator(color = SubLinkColors.Emerald)
                }
            }
        } else {
            items(nodes, key = { it.node.id }) { item ->
                NodeMonitorCard(item = item, onClick = { onOpenNode(item.node.id) })
            }
        }
    }
}

@Composable
private fun KpiCard(modifier: Modifier, label: String, count: Int, accent: Color) {
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = SubLinkColors.BgCard,
        border = BorderStroke(1.dp, SubLinkColors.BorderSubtle),
        modifier = modifier,
    ) {
        Column(
            modifier = Modifier.padding(vertical = 12.dp, horizontal = 8.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text(
                text = count.toString(),
                color = accent,
                fontSize = 20.sp,
                fontWeight = FontWeight.Bold,
                fontFamily = MonoFont,
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = label,
                color = SubLinkColors.TextSecondary,
                fontSize = 11.sp,
            )
        }
    }
}

@Composable
private fun NodeMonitorCard(
    item: NodeDiagnosticSummary,
    onClick: () -> Unit,
) {
    val stateColor = livenessColor(item.livenessState)
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = SubLinkColors.BgCard,
        border = BorderStroke(1.dp, SubLinkColors.BorderSubtle),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    modifier = Modifier
                        .size(10.dp)
                        .clip(CircleShape)
                        .background(stateColor),
                )
                Spacer(Modifier.width(10.dp))
                Text(
                    text = item.node.label,
                    color = SubLinkColors.TextPrimary,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = stateColor.copy(alpha = 0.14f),
                ) {
                    Text(
                        text = item.livenessState.uppercase(),
                        color = stateColor,
                        fontSize = 10.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                    )
                }
            }

            Spacer(Modifier.height(6.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = "${item.node.overlayIp} · ${item.node.nodeType}",
                    color = SubLinkColors.TextSecondary,
                    fontSize = 12.sp,
                    fontFamily = MonoFont,
                )
                item.latestSnapshot?.lastSeenAgeSeconds?.let { age ->
                    Text(
                        text = "${age}s ago",
                        color = SubLinkColors.TextMuted,
                        fontSize = 11.sp,
                        fontFamily = MonoFont,
                    )
                }
            }

            if (item.rootCause != "healthy" || (item.latestSnapshot?.totalDropsDelta ?: 0L) > 0L) {
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (item.rootCause != "healthy") {
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = SubLinkColors.AmberDeep,
                        ) {
                            Text(
                                text = item.rootCause,
                                color = SubLinkColors.Amber,
                                fontSize = 11.sp,
                                fontFamily = MonoFont,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                            )
                        }
                    }
                    val drops = item.latestSnapshot?.totalDropsDelta ?: 0L
                    if (drops > 0L) {
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = SubLinkColors.CoralDeep,
                        ) {
                            Text(
                                text = "drops +$drops",
                                color = Color(0xFFFCA5A5),
                                fontSize = 11.sp,
                                fontFamily = MonoFont,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun NodeDiagnosticSheetContent(
    strings: UiStrings,
    detail: NodeDiagnosticDetailResponse,
    isRunningProbe: Boolean,
    lastProbeResult: ProbeRunRecord?,
    probeError: String?,
    onRunProbe: (mode: String, port: Int?) -> Unit,
) {
    var tcpPortText by remember { mutableStateOf("22") }
    val snap = detail.latestSnapshot

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 20.dp, vertical = 8.dp)
            .padding(bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Column {
            Text(
                text = detail.node.label,
                color = SubLinkColors.TextPrimary,
                fontSize = 20.sp,
                fontWeight = FontWeight.SemiBold,
            )
            Text(
                text = "${detail.node.overlayIp}  ·  MTU ${detail.node.mtu}  ·  ${detail.node.nodeType}",
                color = SubLinkColors.TextSecondary,
                fontSize = 12.sp,
                fontFamily = MonoFont,
            )
        }

        if (snap != null) {
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = SubLinkColors.BgCard,
                border = BorderStroke(1.dp, SubLinkColors.BorderSubtle),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(strings.dropStats, color = SubLinkColors.TextSecondary, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text("auth: ${snap.dropAuthDelta}", color = SubLinkColors.TextPrimary, fontSize = 12.sp, fontFamily = MonoFont)
                        Text("mtu: ${snap.dropMtuDelta}", color = SubLinkColors.TextPrimary, fontSize = 12.sp, fontFamily = MonoFont)
                        Text("route: ${snap.dropRouteDelta}", color = SubLinkColors.TextPrimary, fontSize = 12.sp, fontFamily = MonoFont)
                        Text("spoof: ${snap.dropSpoofDelta}", color = SubLinkColors.TextPrimary, fontSize = 12.sp, fontFamily = MonoFont)
                    }
                    Text(
                        text = "RX ${snap.rxPackets} pkts · TX ${snap.txPackets} pkts · root_cause=${snap.rootCause}",
                        color = SubLinkColors.TextMuted,
                        fontSize = 11.sp,
                        fontFamily = MonoFont,
                    )
                }
            }
        }

        HorizontalDivider(color = SubLinkColors.BorderSubtle)

        Text(
            text = strings.runProbe,
            color = SubLinkColors.TextPrimary,
            fontSize = 15.sp,
            fontWeight = FontWeight.SemiBold,
        )

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Button(
                onClick = { onRunProbe("icmp", null) },
                enabled = !isRunningProbe,
                colors = ButtonDefaults.buttonColors(
                    containerColor = SubLinkColors.Emerald,
                    contentColor = Color(0xFF042F2E),
                ),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.weight(1f),
            ) {
                Text("ICMP", fontWeight = FontWeight.SemiBold)
            }
            Button(
                onClick = { onRunProbe("pmtu", null) },
                enabled = !isRunningProbe,
                colors = ButtonDefaults.buttonColors(
                    containerColor = SubLinkColors.BgCardElevated,
                    contentColor = SubLinkColors.TextPrimary,
                ),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.weight(1f),
            ) {
                Text("PMTU", fontWeight = FontWeight.SemiBold)
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            OutlinedTextField(
                value = tcpPortText,
                onValueChange = { tcpPortText = it.filter(Char::isDigit).take(5) },
                label = { Text("TCP Port") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                modifier = Modifier.weight(1f),
            )
            Button(
                onClick = {
                    val p = tcpPortText.toIntOrNull()?.takeIf { it in 1..65535 } ?: 22
                    onRunProbe("tcp", p)
                },
                enabled = !isRunningProbe,
                colors = ButtonDefaults.buttonColors(
                    containerColor = SubLinkColors.BgCardElevated,
                    contentColor = SubLinkColors.TextPrimary,
                ),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.height(52.dp),
            ) {
                Text("TCP Probe", fontWeight = FontWeight.SemiBold)
            }
        }

        if (isRunningProbe) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = SubLinkColors.Emerald)
                Spacer(Modifier.width(8.dp))
                Text(if (strings.isZh) "正在通过 subgrid-probe 执行探测..." else "Running isolated probe...", color = SubLinkColors.TextSecondary, fontSize = 13.sp)
            }
        }

        probeError?.let {
            Text(it, color = SubLinkColors.Coral, fontSize = 12.sp)
        }

        lastProbeResult?.let { p ->
            ProbeResultRow(p, highlight = true)
        }

        if (detail.recentProbes.isNotEmpty()) {
            Text(
                text = strings.recentProbes,
                color = SubLinkColors.TextSecondary,
                fontSize = 12.sp,
                fontWeight = FontWeight.Medium,
            )
            detail.recentProbes.take(4).forEach { probe ->
                ProbeResultRow(probe, highlight = false)
            }
        }
    }
}

@Composable
private fun ProbeResultRow(probe: ProbeRunRecord, highlight: Boolean) {
    val ok = probe.status.equals("ok", ignoreCase = true) || probe.status.equals("reachable", ignoreCase = true)
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = if (highlight) SubLinkColors.EmeraldDeep.copy(alpha = 0.45f) else SubLinkColors.BgCard,
        border = BorderStroke(1.dp, if (highlight) SubLinkColors.Emerald.copy(alpha = 0.5f) else SubLinkColors.BorderSubtle),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "${probe.probeKind.uppercase()} → ${probe.targetIp}" +
                        (probe.targetPort?.let { ":$it" } ?: ""),
                    color = SubLinkColors.TextPrimary,
                    fontSize = 12.sp,
                    fontFamily = MonoFont,
                    fontWeight = FontWeight.Medium,
                )
                val metric = buildString {
                    probe.rttMs?.let { append("RTT %.1f ms".format(it)) }
                    probe.pmtuBytes?.let {
                        if (isNotEmpty()) append(" · ")
                        append("PMTU ${it}B")
                    }
                    if (isEmpty() && !probe.summary.isNullOrBlank()) append(probe.summary)
                }
                if (metric.isNotEmpty()) {
                    Text(metric, color = SubLinkColors.TextSecondary, fontSize = 11.sp, fontFamily = MonoFont)
                }
            }
            Text(
                text = probe.status.uppercase(),
                color = if (ok) SubLinkColors.EmeraldBright else SubLinkColors.Amber,
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                fontFamily = MonoFont,
            )
        }
    }
}

private fun livenessColor(state: String): Color = when (state.lowercase()) {
    "online" -> SubLinkColors.EmeraldBright
    "degraded" -> SubLinkColors.Amber
    "offline" -> SubLinkColors.Coral
    else -> SubLinkColors.TextMuted
}
