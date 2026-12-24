package com.subgrid.sublink.ui

data class UiStrings(
    val isZh: Boolean,
    val tabConnect: String = if (isZh) "连接" else "Connect",
    val tabConsole: String = if (isZh) "控制台" else "Console",
    val tabProfiles: String = if (isZh) "配置" else "Profiles",

    val statusDisconnected: String = if (isZh) "未连接" else "Not Connected",
    val statusConnecting: String = if (isZh) "正在建立加密隧道..." else "Connecting...",
    val statusConnected: String = if (isZh) "已连接 · Subnetra 加密隧道" else "Connected · Subnetra Tunnel",
    val statusError: String = if (isZh) "连接异常" else "Connection Error",
    val tapToConnect: String = if (isZh) "点击开启移动 Spoke" else "Tap to connect mobile Spoke",
    val tapToDisconnect: String = if (isZh) "点击断开连接" else "Tap to disconnect",
    val noProfileTitle: String = if (isZh) "尚未导入 Spoke 配置" else "No Spoke Profile",
    val noProfileHint: String = if (isZh) "点击右上角 + 扫码或导入加密配置" else "Tap + above to scan QR or import config",
    val scanQr: String = if (isZh) "扫码配置" else "Scan QR Code",
    val scanQrSub: String = if (isZh) "扫描加密二维码" else "Scan encrypted QR",
    val importConfig: String = if (isZh) "导入配置" else "Import Config",
    val importConfigSub: String = if (isZh) "文件或加密文本" else "Encrypted file or text",

    val uptime: String = if (isZh) "在线时长" else "UPTIME",
    val txLabel: String = if (isZh) "上行 TX" else "UPLOAD",
    val rxLabel: String = if (isZh) "下行 RX" else "DOWNLOAD",
    val keepaliveLabel: String = if (isZh) "保活" else "KEEPALIVE",

    val consolePrivateTitle: String = if (isZh) "仅限 Subnetra 内网访问" else "Private Overlay Only",
    val consolePrivateDesc: String = if (isZh)
        "为了安全，Subgrid 控制面不开放公网，所有 API 请求均强制通过 Subnetra 加密隧道。请先连接移动 Spoke。"
    else
        "For security, Subgrid control plane is never exposed publicly. Connect your Subnetra Spoke tunnel first.",
    val sshxHint: String = if (isZh) "若控制面失效，请通过 sshx 进行带外维护。" else "If the control plane is unreachable, use sshx for out-of-band maintenance.",
    val goToConnect: String = if (isZh) "前往连接" else "Go to Connect",

    val deviceFlowTitle: String = if (isZh) "控制台设备授权" else "Console Device Authorization",
    val deviceFlowDesc: String = if (isZh)
        "管理与监控 Subgrid 控制台为可选项，需通过类似 GitHub 的 RFC 8628 Device Flow 在受信任控制台批准本次设备会话。"
    else
        "Subgrid Console access is optional and requires RFC 8628 Device Flow approval from a trusted console.",
    val startDeviceFlow: String = if (isZh) "发起 Device Flow 认证" else "Start Device Flow Auth",
    val scanConsoleQr: String = if (isZh) "扫码接入控制台" else "Scan Console QR",
    val rescanConsoleQr: String = if (isZh) "扫码更换控制台" else "Scan Another Console",
    val waitingApproval: String = if (isZh) "等待控制台批准..." else "Waiting for approval...",
    val copyCode: String = if (isZh) "复制授权码" else "Copy Code",
    val cancel: String = if (isZh) "取消" else "Cancel",
    val copied: String = if (isZh) "已复制" else "Copied",

    val monitorTitle: String = if (isZh) "节点监控与诊断" else "Nodes & Diagnostics",
    val online: String = if (isZh) "在线" else "Online",
    val degraded: String = if (isZh) "降级" else "Degraded",
    val offline: String = if (isZh) "离线" else "Offline",
    val unknown: String = if (isZh) "未知" else "Unknown",
    val pollNow: String = if (isZh) "立即采集" else "Poll Now",
    val runProbe: String = if (isZh) "主动诊断探测" else "Active Diagnostics Probe",
    val recentProbes: String = if (isZh) "最近探测记录" else "Recent Probes",
    val dropStats: String = if (isZh) "丢包增量分析" else "Drop Breakdown",

    val consoleToggleTitle: String = if (isZh) "启用 Subgrid 控制台" else "Enable Subgrid Console",
    val consoleToggleDesc: String = if (isZh) "可选功能：仅提供节点监控与主动诊断（需 Device Flow 认证）" else "Optional: read-only node monitoring & active diagnostics (Device Flow required)",
    val decryptTitle: String = if (isZh) "输入配置解密密码" else "Confirm Config Passphrase",
    val decryptHint: String = if (isZh) "扫码或导入的内容已加密，请输入密码以解密并验证配置" else "This configuration is encrypted. Enter the passphrase to decrypt and verify.",
    val passwordLabel: String = if (isZh) "配置密码" else "Passphrase",
    val decryptVerify: String = if (isZh) "解密并预览" else "Decrypt & Preview",
    val confirmSave: String = if (isZh) "确认保存" else "Confirm & Save",
)
