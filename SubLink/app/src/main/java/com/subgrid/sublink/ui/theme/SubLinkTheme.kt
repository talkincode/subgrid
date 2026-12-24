package com.subgrid.sublink.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

object SubLinkColors {
    val BgCanvas = Color(0xFF080C11)
    val BgSurface = Color(0xFF101720)
    val BgCard = Color(0xFF151E2A)
    val BgCardElevated = Color(0xFF1B2636)
    val BorderSubtle = Color(0xFF233144)

    val Emerald = Color(0xFF10B981)
    val EmeraldBright = Color(0xFF34D399)
    val EmeraldDeep = Color(0xFF064E3B)

    val Amber = Color(0xFFF59E0B)
    val AmberDeep = Color(0xFF451A03)

    val Coral = Color(0xFFEF4444)
    val CoralDeep = Color(0xFF450A0A)

    val SlateIdle = Color(0xFF334155)
    val TextPrimary = Color(0xFFF1F5F9)
    val TextSecondary = Color(0xFF94A3B8)
    val TextMuted = Color(0xFF64748B)
}

private val SubLinkDarkScheme = darkColorScheme(
    primary = SubLinkColors.Emerald,
    onPrimary = Color(0xFF042F2E),
    primaryContainer = SubLinkColors.EmeraldDeep,
    onPrimaryContainer = SubLinkColors.EmeraldBright,
    secondary = Color(0xFF38BDF8),
    onSecondary = Color(0xFF082F49),
    background = SubLinkColors.BgCanvas,
    onBackground = SubLinkColors.TextPrimary,
    surface = SubLinkColors.BgSurface,
    onSurface = SubLinkColors.TextPrimary,
    surfaceVariant = SubLinkColors.BgCard,
    onSurfaceVariant = SubLinkColors.TextSecondary,
    outline = SubLinkColors.BorderSubtle,
    error = SubLinkColors.Coral,
    onError = Color.White,
)

private val SubLinkTypography = Typography(
    headlineLarge = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 28.sp,
        letterSpacing = (-0.5).sp,
    ),
    headlineSmall = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 20.sp,
        letterSpacing = (-0.2).sp,
    ),
    titleMedium = TextStyle(
        fontWeight = FontWeight.Medium,
        fontSize = 16.sp,
    ),
    bodyMedium = TextStyle(
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp,
    ),
    labelMedium = TextStyle(
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        letterSpacing = 0.3.sp,
    ),
)

val MonoFont = FontFamily.Monospace

@Composable
fun SubLinkTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = SubLinkDarkScheme,
        typography = SubLinkTypography,
        content = content,
    )
}
