package com.subgrid.sublink.ui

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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.FileUpload
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.subgrid.sublink.data.SpokeProfile
import com.subgrid.sublink.ui.theme.MonoFont
import com.subgrid.sublink.ui.theme.SubLinkColors

@Composable
fun ProfilesScreen(
    strings: UiStrings,
    state: MainUiState,
    onSelectProfile: (String) -> Unit,
    onDeleteProfile: (String) -> Unit,
    onOpenQrScanner: () -> Unit,
    onOpenImport: () -> Unit,
    onToggleConsole: (Boolean) -> Unit,
    onToggleLanguage: () -> Unit,
) {
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(SubLinkColors.BgCanvas),
        contentPadding = PaddingValues(horizontal = 20.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = if (strings.isZh) "Spoke 配置与选项" else "Profiles & Options",
                    color = SubLinkColors.TextPrimary,
                    fontSize = 20.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = SubLinkColors.BgCard,
                    border = BorderStroke(1.dp, SubLinkColors.BorderSubtle),
                    modifier = Modifier.clickable { onToggleLanguage() },
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(Icons.Rounded.Language, contentDescription = null, tint = SubLinkColors.TextSecondary, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(5.dp))
                        Text(
                            text = if (strings.isZh) "EN" else "中文",
                            color = SubLinkColors.TextPrimary,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Medium,
                        )
                    }
                }
            }
        }

        // Provisioning actions
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Button(
                    onClick = onOpenQrScanner,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = SubLinkColors.Emerald,
                        contentColor = Color(0xFF042F2E),
                    ),
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(Icons.Rounded.QrCodeScanner, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(strings.scanQr, fontWeight = FontWeight.SemiBold)
                }
                OutlinedButton(
                    onClick = onOpenImport,
                    border = BorderStroke(1.dp, SubLinkColors.BorderSubtle),
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(Icons.Rounded.FileUpload, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(strings.importConfig, color = SubLinkColors.TextPrimary)
                }
            }
        }

        // Optional Subgrid Console Toggle Card
        item {
            Surface(
                shape = RoundedCornerShape(18.dp),
                color = SubLinkColors.BgCard,
                border = BorderStroke(1.dp, SubLinkColors.BorderSubtle),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = strings.consoleToggleTitle,
                            color = SubLinkColors.TextPrimary,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Spacer(Modifier.height(3.dp))
                        Text(
                            text = strings.consoleToggleDesc,
                            color = SubLinkColors.TextSecondary,
                            fontSize = 12.sp,
                        )
                    }
                    Spacer(Modifier.width(12.dp))
                    Switch(
                        checked = state.consoleEnabled,
                        onCheckedChange = onToggleConsole,
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = Color(0xFF042F2E),
                            checkedTrackColor = SubLinkColors.Emerald,
                        ),
                    )
                }
            }
        }

        // Saved Profiles List
        if (state.profiles.isNotEmpty()) {
            item {
                Text(
                    text = if (strings.isZh) "已保存的 Spoke 节点 (${state.profiles.size})" else "Saved Spoke Profiles (${state.profiles.size})",
                    color = SubLinkColors.TextSecondary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium,
                )
            }
            items(state.profiles, key = { it.id }) { profile ->
                ProfileRowCard(
                    profile = profile,
                    selected = profile.id == state.activeProfile?.id,
                    onSelect = { onSelectProfile(profile.id) },
                    onDelete = { onDeleteProfile(profile.id) },
                )
            }
        }

        // Security Architecture Posture Note
        item {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = SubLinkColors.BgSurface,
                border = BorderStroke(1.dp, SubLinkColors.BorderSubtle),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier.padding(14.dp),
                    verticalAlignment = Alignment.Top,
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Security,
                        contentDescription = null,
                        tint = SubLinkColors.Emerald,
                        modifier = Modifier
                            .padding(top = 2.dp)
                            .size(18.dp),
                    )
                    Spacer(Modifier.width(10.dp))
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(
                            text = if (strings.isZh) "安全边界" else "Security Boundary",
                            color = SubLinkColors.TextPrimary,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(
                            text = if (strings.isZh)
                                "• 仅支持 RFC 1918 私有网段（拒绝 CGNAT 100.64.0.0/10）\n• 扫码与导入配置全程 AES-256-GCM + 密码确认，本地由 Android Keystore 加密保存\n• 控制面 API 强制走 Subnetra 隧道；控制面失效时请使用 sshx 维护"
                            else
                                "• RFC 1918 private subnets only (rejects CGNAT 100.64.0.0/10)\n• QR & file imports require passphrase decryption; stored in Android Keystore\n• Control-plane APIs travel strictly inside Subnetra; use sshx for out-of-band recovery",
                            color = SubLinkColors.TextSecondary,
                            fontSize = 12.sp,
                            lineHeight = 18.sp,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ProfileRowCard(
    profile: SpokeProfile,
    selected: Boolean,
    onSelect: () -> Unit,
    onDelete: () -> Unit,
) {
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = SubLinkColors.BgCard,
        border = BorderStroke(
            1.dp,
            if (selected) SubLinkColors.Emerald.copy(alpha = 0.65f) else SubLinkColors.BorderSubtle,
        ),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onSelect),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (selected) {
                Icon(
                    imageVector = Icons.Rounded.CheckCircle,
                    contentDescription = "Selected",
                    tint = SubLinkColors.EmeraldBright,
                    modifier = Modifier.size(20.dp),
                )
            } else {
                Box(
                    modifier = Modifier
                        .size(18.dp)
                        .clip(CircleShape)
                        .background(SubLinkColors.BorderSubtle),
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = profile.name,
                    color = SubLinkColors.TextPrimary,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(
                    text = "${profile.localTunIp} → ${profile.hubEndpoint}",
                    color = SubLinkColors.TextSecondary,
                    fontSize = 12.sp,
                    fontFamily = MonoFont,
                )
                profile.consoleUrl?.let { url ->
                    Text(
                        text = "Console: $url",
                        color = SubLinkColors.Emerald,
                        fontSize = 11.sp,
                        fontFamily = MonoFont,
                    )
                }
            }
            IconButton(onClick = onDelete) {
                Icon(
                    imageVector = Icons.Rounded.DeleteOutline,
                    contentDescription = "Delete",
                    tint = SubLinkColors.TextMuted,
                )
            }
        }
    }
}
