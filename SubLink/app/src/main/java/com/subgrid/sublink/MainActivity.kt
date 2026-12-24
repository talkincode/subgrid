package com.subgrid.sublink

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.MonitorHeart
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.subgrid.sublink.data.TunnelMode
import com.subgrid.sublink.data.TunnelState
import com.subgrid.sublink.ui.ConnectScreen
import com.subgrid.sublink.ui.ConsoleScreen
import com.subgrid.sublink.ui.ImportEncryptedConfigDialog
import com.subgrid.sublink.ui.MainTab
import com.subgrid.sublink.ui.PasswordConfirmDialog
import com.subgrid.sublink.ui.ProfilesScreen
import com.subgrid.sublink.ui.QrScannerOverlay
import com.subgrid.sublink.ui.SubLinkViewModel
import com.subgrid.sublink.ui.UiStrings
import com.subgrid.sublink.ui.theme.SubLinkColors
import com.subgrid.sublink.ui.theme.SubLinkTheme
import com.subgrid.sublink.vpn.TunnelController

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
        )
        super.onCreate(savedInstanceState)
        setContent {
            SubLinkTheme {
                SubLinkRoot()
            }
        }
    }
}

private enum class QrScanMode { SPOKE_CONFIG, CONSOLE_PAIR }

@Composable
private fun SubLinkRoot(vm: SubLinkViewModel = viewModel()) {
    val context = LocalContext.current
    val state by vm.uiState.collectAsStateWithLifecycle()
    val tunnelStatus by vm.tunnelStatus.collectAsStateWithLifecycle()
    val strings = remember(state.language) { UiStrings(isZh = state.language == "zh") }

    var qrScanMode by remember { mutableStateOf<QrScanMode?>(null) }
    var pendingQrScanMode by remember { mutableStateOf(QrScanMode.SPOKE_CONFIG) }
    var showImportDialog by remember { mutableStateOf(false) }

    // VPN consent launcher
    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            state.activeProfile?.let { TunnelController.startTunnel(context, it.id) }
        }
    }

    // Camera permission launcher for QR scanning
    val cameraPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { granted ->
        if (granted) qrScanMode = pendingQrScanMode
    }

    // SAF file picker for encrypted .sublink / .json files
    val filePickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            val content = runCatching {
                context.contentResolver.openInputStream(uri)?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }
            }.getOrNull()
            if (!content.isNullOrBlank()) {
                showImportDialog = false
                vm.beginEncryptedImport(content)
            }
        }
    }

    fun requestQrScan(mode: QrScanMode = QrScanMode.SPOKE_CONFIG) {
        pendingQrScanMode = mode
        val granted = ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED
        if (granted) {
            qrScanMode = mode
        } else {
            cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    fun toggleConnection() {
        val profile = state.activeProfile ?: return
        if (tunnelStatus.state == TunnelState.CONNECTED || tunnelStatus.state == TunnelState.CONNECTING) {
            TunnelController.stopAll(context)
        } else if (state.tunnelMode == TunnelMode.COEXIST) {
            TunnelController.startCoexist(context, profile.id)
        } else {
            val prepareIntent: Intent? = VpnService.prepare(context)
            if (prepareIntent != null) {
                vpnPermissionLauncher.launch(prepareIntent)
            } else {
                TunnelController.startTunnel(context, profile.id)
            }
        }
    }

    Box(modifier = Modifier.fillMaxSize()) {
        Scaffold(
            containerColor = SubLinkColors.BgCanvas,
            bottomBar = {
                NavigationBar(
                    containerColor = SubLinkColors.BgSurface,
                    contentColor = SubLinkColors.TextPrimary,
                ) {
                    val itemColors = NavigationBarItemDefaults.colors(
                        selectedIconColor = SubLinkColors.EmeraldBright,
                        selectedTextColor = SubLinkColors.EmeraldBright,
                        indicatorColor = SubLinkColors.EmeraldDeep.copy(alpha = 0.7f),
                        unselectedIconColor = SubLinkColors.TextMuted,
                        unselectedTextColor = SubLinkColors.TextMuted,
                    )

                    NavigationBarItem(
                        selected = state.selectedTab == MainTab.CONNECT,
                        onClick = { vm.selectTab(MainTab.CONNECT) },
                        icon = { Icon(Icons.Rounded.PowerSettingsNew, contentDescription = strings.tabConnect) },
                        label = { Text(strings.tabConnect) },
                        colors = itemColors,
                    )

                    if (state.consoleEnabled) {
                        NavigationBarItem(
                            selected = state.selectedTab == MainTab.CONSOLE,
                            onClick = { vm.selectTab(MainTab.CONSOLE) },
                            icon = { Icon(Icons.Rounded.MonitorHeart, contentDescription = strings.tabConsole) },
                            label = { Text(strings.tabConsole) },
                            colors = itemColors,
                        )
                    }

                    NavigationBarItem(
                        selected = state.selectedTab == MainTab.PROFILES,
                        onClick = { vm.selectTab(MainTab.PROFILES) },
                        icon = { Icon(Icons.Rounded.Tune, contentDescription = strings.tabProfiles) },
                        label = { Text(strings.tabProfiles) },
                        colors = itemColors,
                    )
                }
            },
        ) { innerPadding ->
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
            ) {
                when (state.selectedTab) {
                    MainTab.CONNECT -> ConnectScreen(
                        strings = strings,
                        activeProfile = state.activeProfile,
                        tunnelMode = state.tunnelMode,
                        tunnelStatus = tunnelStatus,
                        onSelectMode = { vm.setTunnelMode(it) },
                        onToggleConnection = { toggleConnection() },
                        onOpenQrScanner = { requestQrScan() },
                        onOpenFileImport = { showImportDialog = true },
                        onSwitchProfile = { vm.selectTab(MainTab.PROFILES) },
                    )
                    MainTab.CONSOLE -> ConsoleScreen(
                        strings = strings,
                        state = state,
                        tunnelStatus = tunnelStatus,
                        onGoToConnect = { vm.selectTab(MainTab.CONNECT) },
                        onScanConsoleQr = { requestQrScan(QrScanMode.CONSOLE_PAIR) },
                        onStartDeviceFlow = { vm.startDeviceFlow() },
                        onCancelDeviceFlow = { vm.cancelDeviceFlow() },
                        onSignOut = { vm.signOutConsole() },
                        onRefresh = { vm.refreshDiagnosticsOverview() },
                        onPollNow = { vm.triggerPassivePoll() },
                        onOpenNode = { vm.openNodeDetail(it) },
                        onCloseNode = { vm.closeNodeDetail() },
                        onRunProbe = { nodeId, mode, port -> vm.runProbe(nodeId, mode, port) },
                    )
                    MainTab.PROFILES -> ProfilesScreen(
                        strings = strings,
                        state = state,
                        onSelectProfile = { vm.selectProfile(it) },
                        onDeleteProfile = { vm.deleteProfile(it) },
                        onOpenQrScanner = { requestQrScan() },
                        onOpenImport = { showImportDialog = true },
                        onToggleConsole = { vm.setConsoleEnabled(it) },
                        onToggleLanguage = { vm.toggleLanguage() },
                    )
                }
            }
        }

        qrScanMode?.let { mode ->
            QrScannerOverlay(
                strings = strings,
                caption = if (mode == QrScanMode.CONSOLE_PAIR) {
                    if (strings.isZh) "扫描 Subgrid 内网控制台二维码（仅限 RFC 1918 地址）"
                    else "Scan Subgrid private Console QR code (RFC 1918 only)"
                } else {
                    if (strings.isZh) "扫描加密的 SubLink 配置二维码（随后需输入密码确认）"
                    else "Scan an encrypted SubLink QR code (passphrase required)"
                },
                onQrScanned = { raw ->
                    qrScanMode = null
                    if (mode == QrScanMode.CONSOLE_PAIR) {
                        vm.bindConsoleFromQr(raw)
                    } else {
                        vm.beginEncryptedImport(raw)
                    }
                },
                onClose = { qrScanMode = null },
            )
        }

        if (showImportDialog) {
            ImportEncryptedConfigDialog(
                strings = strings,
                onPickFile = { filePickerLauncher.launch(arrayOf("*/*")) },
                onSubmitRaw = { raw ->
                    showImportDialog = false
                    vm.beginEncryptedImport(raw)
                },
                onDismiss = { showImportDialog = false },
            )
        }

        if (state.pendingEncryptedRaw != null) {
            PasswordConfirmDialog(
                strings = strings,
                decryptedPreview = state.decryptedPreview,
                isDecrypting = state.isDecrypting,
                error = state.decryptError,
                onDecrypt = { vm.decryptPendingWithPassword(it) },
                onConfirmSave = { vm.confirmSaveDecryptedProfile() },
                onDismiss = { vm.dismissEncryptedImport() },
            )
        }
    }
}
