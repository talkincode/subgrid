package com.subgrid.sublink.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.subgrid.sublink.api.ApiCallException
import com.subgrid.sublink.api.OverlayRequiredException
import com.subgrid.sublink.api.SessionExpiredException
import com.subgrid.sublink.api.SubgridApiClient
import com.subgrid.sublink.crypto.SubLinkConfigCrypto
import com.subgrid.sublink.data.ConsoleSession
import com.subgrid.sublink.data.DeviceFlowChallenge
import com.subgrid.sublink.data.DiagnosticsOverviewResponse
import com.subgrid.sublink.data.NodeDiagnosticDetailResponse
import com.subgrid.sublink.data.ProbeRunRecord
import com.subgrid.sublink.data.ProfileVault
import com.subgrid.sublink.data.SpokeProfile
import com.subgrid.sublink.data.TunnelMode
import com.subgrid.sublink.vpn.TunnelController
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class MainTab { CONNECT, CONSOLE, PROFILES }

data class MainUiState(
    val selectedTab: MainTab = MainTab.CONNECT,
    val profiles: List<SpokeProfile> = emptyList(),
    val selectedProfileId: String? = null,
    val consoleEnabled: Boolean = false,
    val consoleSessions: Map<String, ConsoleSession> = emptyMap(),
    val language: String = "zh",
    val tunnelMode: TunnelMode = TunnelMode.COEXIST,

    // Encrypted import / QR confirmation flow
    val pendingEncryptedRaw: String? = null,
    val decryptedPreview: SpokeProfile? = null,
    val decryptError: String? = null,
    val isDecrypting: Boolean = false,

    // Device Flow state
    val deviceFlowChallenge: DeviceFlowChallenge? = null,
    val isDeviceFlowStarting: Boolean = false,
    val deviceFlowMessage: String? = null,

    // Console monitoring & diagnostics state
    val overview: DiagnosticsOverviewResponse? = null,
    val isLoadingOverview: Boolean = false,
    val isPollingHub: Boolean = false,
    val consoleError: String? = null,
    val selectedNodeDetail: NodeDiagnosticDetailResponse? = null,
    val isLoadingNodeDetail: Boolean = false,
    val isRunningProbe: Boolean = false,
    val lastProbeResult: ProbeRunRecord? = null,
    val probeError: String? = null,
) {
    val activeProfile: SpokeProfile?
        get() = profiles.find { it.id == selectedProfileId } ?: profiles.firstOrNull()

    val activeSession: ConsoleSession?
        get() = activeProfile?.id?.let { consoleSessions[it] }
}

class SubLinkViewModel(application: Application) : AndroidViewModel(application) {
    private val vault = ProfileVault(application.applicationContext)
    private val api = SubgridApiClient()

    private val _uiState = MutableStateFlow(MainUiState())
    val uiState: StateFlow<MainUiState> = _uiState.asStateFlow()
    val tunnelStatus = TunnelController.status

    private var deviceFlowPollJob: Job? = null

    init {
        loadVault()
    }

    private fun loadVault() {
        val loaded = vault.load()
        _uiState.update {
            it.copy(
                profiles = loaded.profiles,
                selectedProfileId = loaded.selectedProfileId ?: loaded.profiles.firstOrNull()?.id,
                consoleEnabled = loaded.consoleEnabled,
                consoleSessions = loaded.consoleSessions,
                language = loaded.language,
                tunnelMode = if (loaded.tunnelMode == "tun") TunnelMode.TUN else TunnelMode.COEXIST,
            )
        }
    }

    private fun persistVault(state: MainUiState) {
        vault.save(
            ProfileVault.VaultState(
                profiles = state.profiles,
                selectedProfileId = state.selectedProfileId,
                consoleEnabled = state.consoleEnabled,
                consoleSessions = state.consoleSessions,
                language = state.language,
                tunnelMode = if (state.tunnelMode == TunnelMode.TUN) "tun" else "coexist",
            ),
        )
    }

    fun setTunnelMode(mode: TunnelMode) {
        if (_uiState.value.tunnelMode == mode) return
        if (TunnelController.isConnected) {
            TunnelController.stopAll(getApplication())
        }
        _uiState.update { current ->
            val next = current.copy(tunnelMode = mode)
            persistVault(next)
            next
        }
    }

    fun selectTab(tab: MainTab) {
        _uiState.update { it.copy(selectedTab = tab) }
        if (tab == MainTab.CONSOLE && _uiState.value.activeSession != null && TunnelController.isConnected) {
            refreshDiagnosticsOverview()
        }
    }

    fun toggleLanguage() {
        _uiState.update { current ->
            val next = current.copy(language = if (current.language == "zh") "en" else "zh")
            persistVault(next)
            next
        }
    }

    fun setConsoleEnabled(enabled: Boolean) {
        _uiState.update { current ->
            val nextTab = if (!enabled && current.selectedTab == MainTab.CONSOLE) MainTab.CONNECT else current.selectedTab
            val next = current.copy(consoleEnabled = enabled, selectedTab = nextTab)
            persistVault(next)
            next
        }
        if (!enabled) {
            cancelDeviceFlow()
        }
    }

    fun selectProfile(profileId: String) {
        _uiState.update { current ->
            val next = current.copy(
                selectedProfileId = profileId,
                overview = null,
                consoleError = null,
                selectedNodeDetail = null,
            )
            persistVault(next)
            next
        }
    }

    fun deleteProfile(profileId: String) {
        if (TunnelController.status.value.activeProfileId == profileId && TunnelController.isConnected) {
            TunnelController.stopTunnel(getApplication())
        }
        _uiState.update { current ->
            val remaining = current.profiles.filterNot { it.id == profileId }
            val nextSelected = if (current.selectedProfileId == profileId) remaining.firstOrNull()?.id else current.selectedProfileId
            val nextSessions = current.consoleSessions - profileId
            val next = current.copy(
                profiles = remaining,
                selectedProfileId = nextSelected,
                consoleSessions = nextSessions,
            )
            persistVault(next)
            next
        }
    }

    // ========================================================================
    // Encrypted QR / File Import + Password Confirmation
    // ========================================================================

    fun beginEncryptedImport(rawPayload: String) {
        _uiState.update {
            it.copy(
                pendingEncryptedRaw = rawPayload.trim(),
                decryptedPreview = null,
                decryptError = null,
                isDecrypting = false,
            )
        }
    }

    fun dismissEncryptedImport() {
        _uiState.update {
            it.copy(
                pendingEncryptedRaw = null,
                decryptedPreview = null,
                decryptError = null,
                isDecrypting = false,
            )
        }
    }

    fun decryptPendingWithPassword(passphrase: String) {
        val raw = _uiState.value.pendingEncryptedRaw ?: return
        _uiState.update { it.copy(isDecrypting = true, decryptError = null) }
        viewModelScope.launch {
            val result = withContext(Dispatchers.Default) {
                runCatching { SubLinkConfigCrypto.decrypt(raw, passphrase) }
            }
            result.onSuccess { profile ->
                _uiState.update {
                    it.copy(
                        isDecrypting = false,
                        decryptedPreview = profile,
                        decryptError = null,
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        isDecrypting = false,
                        decryptedPreview = null,
                        decryptError = err.message ?: "Decryption failed",
                    )
                }
            }
        }
    }

    fun confirmSaveDecryptedProfile() {
        val preview = _uiState.value.decryptedPreview ?: return
        _uiState.update { current ->
            val updatedProfiles = current.profiles + preview
            val next = current.copy(
                profiles = updatedProfiles,
                selectedProfileId = preview.id,
                pendingEncryptedRaw = null,
                decryptedPreview = null,
                decryptError = null,
            )
            persistVault(next)
            next
        }
    }

    // ========================================================================
    // Subgrid Console QR Binding + GitHub-style Operator Device Flow
    // ========================================================================

    fun bindConsoleFromQr(rawQr: String) {
        if (SubLinkConfigCrypto.isEncryptedPayload(rawQr)) {
            beginEncryptedImport(rawQr)
            return
        }
        val active = _uiState.value.activeProfile
        if (active == null) {
            _uiState.update {
                it.copy(deviceFlowMessage = "Please import a Spoke profile first before binding Console")
            }
            return
        }
        val parsed = runCatching { SubLinkConfigCrypto.parseConsoleQr(rawQr) }.getOrElse { err ->
            _uiState.update { it.copy(deviceFlowMessage = err.message ?: "Invalid Console QR code") }
            return
        }
        val updatedProfile = active.copy(
            consoleUrl = parsed.consoleUrl,
            consoleCertSha256 = parsed.certSha256 ?: active.consoleCertSha256,
        )
        _uiState.update { current ->
            val updatedList = current.profiles.map { if (it.id == updatedProfile.id) updatedProfile else it }
            val next = current.copy(
                profiles = updatedList,
                consoleSessions = current.consoleSessions - updatedProfile.id,
                overview = null,
                deviceFlowMessage = null,
                consoleError = null,
            )
            persistVault(next)
            next
        }
        if (TunnelController.isConnected) {
            startDeviceFlow()
        }
    }

    fun startDeviceFlow() {
        val profile = _uiState.value.activeProfile ?: return
        val consoleUrl = profile.consoleUrl ?: return
        cancelDeviceFlow()

        _uiState.update {
            it.copy(
                isDeviceFlowStarting = true,
                deviceFlowMessage = null,
                consoleError = null,
            )
        }

        viewModelScope.launch {
            try {
                val challenge = api.startOperatorDeviceFlow(
                    consoleUrl = consoleUrl,
                    pinnedCertSha256 = profile.consoleCertSha256,
                    clientName = "SubLink (${android.os.Build.MODEL})",
                )
                _uiState.update {
                    it.copy(
                        isDeviceFlowStarting = false,
                        deviceFlowChallenge = challenge,
                        deviceFlowMessage = null,
                    )
                }
                beginDeviceFlowPolling(profile, challenge)
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        isDeviceFlowStarting = false,
                        deviceFlowMessage = e.message ?: "Unable to start Device Flow",
                    )
                }
            }
        }
    }

    private fun beginDeviceFlowPolling(profile: SpokeProfile, challenge: DeviceFlowChallenge) {
        val consoleUrl = profile.consoleUrl ?: return
        deviceFlowPollJob = viewModelScope.launch {
            while (isActive && System.currentTimeMillis() < challenge.expiresAtMs) {
                delay(challenge.intervalSecs * 1000L)
                if (!TunnelController.isConnected) {
                    _uiState.update {
                        it.copy(
                            deviceFlowChallenge = null,
                            deviceFlowMessage = "Tunnel disconnected during authorization",
                        )
                    }
                    return@launch
                }
                try {
                    when (
                        val outcome = api.pollOperatorDeviceFlow(
                            profileId = profile.id,
                            consoleUrl = consoleUrl,
                            pinnedCertSha256 = profile.consoleCertSha256,
                            deviceCode = challenge.deviceCode,
                        )
                    ) {
                        SubgridApiClient.DevicePollOutcome.Pending -> Unit
                        SubgridApiClient.DevicePollOutcome.Denied -> {
                            _uiState.update {
                                it.copy(
                                    deviceFlowChallenge = null,
                                    deviceFlowMessage = "Authorization denied by operator",
                                )
                            }
                            return@launch
                        }
                        SubgridApiClient.DevicePollOutcome.Expired -> {
                            _uiState.update {
                                it.copy(
                                    deviceFlowChallenge = null,
                                    deviceFlowMessage = "Device code expired. Please try again.",
                                )
                            }
                            return@launch
                        }
                        is SubgridApiClient.DevicePollOutcome.Approved -> {
                            _uiState.update { current ->
                                val next = current.copy(
                                    deviceFlowChallenge = null,
                                    deviceFlowMessage = null,
                                    consoleSessions = current.consoleSessions + (profile.id to outcome.session),
                                )
                                persistVault(next)
                                next
                            }
                            refreshDiagnosticsOverview()
                            return@launch
                        }
                    }
                } catch (e: Exception) {
                    // Transient poll errors are tolerated until expiry unless fatal
                    _uiState.update { it.copy(deviceFlowMessage = e.message) }
                }
            }
            _uiState.update {
                it.copy(
                    deviceFlowChallenge = null,
                    deviceFlowMessage = "Device code expired",
                )
            }
        }
    }

    fun cancelDeviceFlow() {
        deviceFlowPollJob?.cancel()
        deviceFlowPollJob = null
        _uiState.update {
            it.copy(
                deviceFlowChallenge = null,
                isDeviceFlowStarting = false,
                deviceFlowMessage = null,
            )
        }
    }

    fun signOutConsole() {
        val profileId = _uiState.value.activeProfile?.id ?: return
        cancelDeviceFlow()
        _uiState.update { current ->
            val next = current.copy(
                consoleSessions = current.consoleSessions - profileId,
                overview = null,
                selectedNodeDetail = null,
                consoleError = null,
            )
            persistVault(next)
            next
        }
    }

    // ========================================================================
    // Monitoring & Active Diagnostics
    // ========================================================================

    fun refreshDiagnosticsOverview() {
        val profile = _uiState.value.activeProfile ?: return
        val session = _uiState.value.activeSession ?: return
        _uiState.update { it.copy(isLoadingOverview = true, consoleError = null) }
        viewModelScope.launch {
            try {
                val overview = api.getDiagnosticsOverview(session, profile.consoleCertSha256)
                _uiState.update {
                    it.copy(
                        isLoadingOverview = false,
                        overview = overview,
                        consoleError = null,
                    )
                }
            } catch (e: SessionExpiredException) {
                signOutConsole()
                _uiState.update { it.copy(isLoadingOverview = false, deviceFlowMessage = e.message) }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        isLoadingOverview = false,
                        consoleError = e.message ?: "Failed to fetch diagnostics",
                    )
                }
            }
        }
    }

    fun triggerPassivePoll() {
        val profile = _uiState.value.activeProfile ?: return
        val session = _uiState.value.activeSession ?: return
        _uiState.update { it.copy(isPollingHub = true, consoleError = null) }
        viewModelScope.launch {
            try {
                api.triggerPassivePoll(session, profile.consoleCertSha256)
                val overview = api.getDiagnosticsOverview(session, profile.consoleCertSha256)
                _uiState.update {
                    it.copy(
                        isPollingHub = false,
                        overview = overview,
                        consoleError = null,
                    )
                }
            } catch (e: SessionExpiredException) {
                signOutConsole()
                _uiState.update { it.copy(isPollingHub = false, deviceFlowMessage = e.message) }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        isPollingHub = false,
                        consoleError = e.message ?: "Poll failed",
                    )
                }
            }
        }
    }

    fun openNodeDetail(nodeId: String) {
        val profile = _uiState.value.activeProfile ?: return
        val session = _uiState.value.activeSession ?: return
        _uiState.update {
            it.copy(
                isLoadingNodeDetail = true,
                lastProbeResult = null,
                probeError = null,
            )
        }
        viewModelScope.launch {
            try {
                val detail = api.getNodeDiagnosticDetail(session, profile.consoleCertSha256, nodeId)
                _uiState.update {
                    it.copy(
                        isLoadingNodeDetail = false,
                        selectedNodeDetail = detail,
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        isLoadingNodeDetail = false,
                        probeError = e.message ?: "Failed to load node diagnostics",
                    )
                }
            }
        }
    }

    fun closeNodeDetail() {
        _uiState.update {
            it.copy(
                selectedNodeDetail = null,
                lastProbeResult = null,
                probeError = null,
            )
        }
    }

    fun runProbe(nodeId: String, mode: String, port: Int? = null) {
        val profile = _uiState.value.activeProfile ?: return
        val session = _uiState.value.activeSession ?: return
        _uiState.update { it.copy(isRunningProbe = true, probeError = null) }
        viewModelScope.launch {
            try {
                val res = api.runActiveProbe(session, profile.consoleCertSha256, nodeId, mode, port)
                val refreshed = runCatching {
                    api.getNodeDiagnosticDetail(session, profile.consoleCertSha256, nodeId)
                }.getOrNull()
                _uiState.update {
                    it.copy(
                        isRunningProbe = false,
                        lastProbeResult = res.probeRun,
                        selectedNodeDetail = refreshed ?: it.selectedNodeDetail,
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        isRunningProbe = false,
                        probeError = when (e) {
                            is OverlayRequiredException, is ApiCallException -> e.message
                            else -> e.message ?: "Probe failed"
                        },
                    )
                }
            }
        }
    }
}
