package com.subgrid.sublink.ui

import android.view.ViewGroup
import androidx.annotation.OptIn
import androidx.camera.core.CameraSelector
import androidx.camera.core.ExperimentalGetImage
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import android.util.Size
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.FileUpload
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import com.google.mlkit.vision.barcode.BarcodeScannerOptions
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.common.InputImage
import com.subgrid.sublink.data.SpokeProfile
import com.subgrid.sublink.ui.theme.MonoFont
import com.subgrid.sublink.ui.theme.SubLinkColors
import java.util.concurrent.Executors

/**
 * Full-screen CameraX + ML Kit QR Scanner for encrypted SubLink configurations.
 */
@OptIn(ExperimentalGetImage::class)
@Composable
fun QrScannerOverlay(
    strings: UiStrings,
    caption: String? = null,
    onQrScanned: (String) -> Unit,
    onClose: () -> Unit,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val cameraExecutor = remember { Executors.newSingleThreadExecutor() }
    var scannedOnce by remember { mutableStateOf(false) }

    DisposableEffect(Unit) {
        onDispose { cameraExecutor.shutdown() }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color.Black),
    ) {
        AndroidView(
            modifier = Modifier.fillMaxSize(),
            factory = { ctx ->
                val previewView = PreviewView(ctx).apply {
                    layoutParams = ViewGroup.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.MATCH_PARENT,
                    )
                }
                val cameraProviderFuture = ProcessCameraProvider.getInstance(ctx)
                cameraProviderFuture.addListener(
                    {
                        val cameraProvider = cameraProviderFuture.get()
                        val preview = Preview.Builder().build().also {
                            it.surfaceProvider = previewView.surfaceProvider
                        }
                        val scannerOptions = BarcodeScannerOptions.Builder()
                            .setBarcodeFormats(Barcode.FORMAT_QR_CODE)
                            .build()
                        val scanner = BarcodeScanning.getClient(scannerOptions)
                        val resolutionSelector = ResolutionSelector.Builder()
                            .setResolutionStrategy(
                                ResolutionStrategy(
                                    Size(1280, 720),
                                    ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER,
                                ),
                            )
                            .build()
                        val analysis = ImageAnalysis.Builder()
                            .setResolutionSelector(resolutionSelector)
                            .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                            .build()

                        analysis.setAnalyzer(cameraExecutor) { imageProxy ->
                            val mediaImage = imageProxy.image
                            if (mediaImage != null && !scannedOnce) {
                                val inputImage = InputImage.fromMediaImage(
                                    mediaImage,
                                    imageProxy.imageInfo.rotationDegrees,
                                )
                                scanner.process(inputImage)
                                    .addOnSuccessListener { barcodes ->
                                        val hit = barcodes.firstOrNull()?.rawValue
                                        if (!hit.isNullOrBlank() && !scannedOnce) {
                                            scannedOnce = true
                                            onQrScanned(hit)
                                        }
                                    }
                                    .addOnCompleteListener { imageProxy.close() }
                            } else {
                                imageProxy.close()
                            }
                        }

                        runCatching {
                            cameraProvider.unbindAll()
                            cameraProvider.bindToLifecycle(
                                lifecycleOwner,
                                CameraSelector.DEFAULT_BACK_CAMERA,
                                preview,
                                analysis,
                            )
                        }
                    },
                    ContextCompat.getMainExecutor(ctx),
                )
                previewView
            },
        )

        // Minimalist viewfinder frame
        Box(
            modifier = Modifier
                .align(Alignment.Center)
                .size(250.dp)
                .border(2.dp, SubLinkColors.EmeraldBright, RoundedCornerShape(24.dp)),
        )

        // Top close button
        IconButton(
            onClick = onClose,
            modifier = Modifier
                .align(Alignment.TopEnd)
                .padding(top = 44.dp, end = 20.dp)
                .clip(CircleShape)
                .background(Color.Black.copy(alpha = 0.55f)),
        ) {
            Icon(Icons.Rounded.Close, contentDescription = "Close", tint = Color.White)
        }

        // Bottom caption
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = Color.Black.copy(alpha = 0.65f),
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .padding(bottom = 52.dp, start = 24.dp, end = 24.dp),
        ) {
            Text(
                text = caption ?: if (strings.isZh) "扫描加密的 SubLink 配置二维码（随后需输入密码确认）" else "Scan an encrypted SubLink QR code (passphrase required)",
                color = Color.White,
                fontSize = 13.sp,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
            )
        }
    }
}

/**
 * Dialog for importing an encrypted config either by picking a file or pasting text.
 */
@Composable
fun ImportEncryptedConfigDialog(
    strings: UiStrings,
    onPickFile: () -> Unit,
    onSubmitRaw: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var rawText by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = SubLinkColors.BgSurface,
        title = {
            Text(
                text = strings.importConfig,
                color = SubLinkColors.TextPrimary,
                fontWeight = FontWeight.SemiBold,
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedButton(
                    onClick = onPickFile,
                    border = BorderStroke(1.dp, SubLinkColors.Emerald.copy(alpha = 0.6f)),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Icon(Icons.Rounded.FileUpload, contentDescription = null, tint = SubLinkColors.EmeraldBright)
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = if (strings.isZh) "从文件选择 (.sublink / .json)" else "Choose File (.sublink / .json)",
                        color = SubLinkColors.EmeraldBright,
                    )
                }
                OutlinedTextField(
                    value = rawText,
                    onValueChange = { rawText = it },
                    label = {
                        Text(if (strings.isZh) "或粘贴加密配置 (sublink://v1/...)" else "Or paste encrypted payload")
                    },
                    minLines = 3,
                    maxLines = 5,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        confirmButton = {
            Button(
                onClick = { if (rawText.isNotBlank()) onSubmitRaw(rawText) },
                enabled = rawText.isNotBlank(),
                colors = ButtonDefaults.buttonColors(
                    containerColor = SubLinkColors.Emerald,
                    contentColor = Color(0xFF042F2E),
                ),
            ) {
                Text(if (strings.isZh) "下一步：输入密码" else "Next: Passphrase", fontWeight = FontWeight.SemiBold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(strings.cancel, color = SubLinkColors.TextSecondary)
            }
        },
    )
}

/**
 * Mandatory Password Confirmation + Decrypted Profile Verification Dialog.
 * Used for BOTH QR scan and encrypted config file/text import.
 */
@Composable
fun PasswordConfirmDialog(
    strings: UiStrings,
    decryptedPreview: SpokeProfile?,
    isDecrypting: Boolean,
    error: String?,
    onDecrypt: (String) -> Unit,
    onConfirmSave: () -> Unit,
    onDismiss: () -> Unit,
) {
    var passphrase by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = SubLinkColors.BgSurface,
        icon = {
            Icon(
                imageVector = if (decryptedPreview != null) Icons.Rounded.CheckCircle else Icons.Rounded.Lock,
                contentDescription = null,
                tint = SubLinkColors.EmeraldBright,
            )
        },
        title = {
            Text(
                text = if (decryptedPreview != null) {
                    if (strings.isZh) "验证并确认配置" else "Verify & Confirm Profile"
                } else {
                    strings.decryptTitle
                },
                color = SubLinkColors.TextPrimary,
                fontWeight = FontWeight.SemiBold,
            )
        },
        text = {
            if (decryptedPreview == null) {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = strings.decryptHint,
                        color = SubLinkColors.TextSecondary,
                        fontSize = 13.sp,
                    )
                    OutlinedTextField(
                        value = passphrase,
                        onValueChange = { passphrase = it },
                        label = { Text(strings.passwordLabel) },
                        singleLine = true,
                        visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                        trailingIcon = {
                            IconButton(onClick = { showPassword = !showPassword }) {
                                Icon(
                                    imageVector = if (showPassword) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                    contentDescription = null,
                                )
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    if (!error.isNullOrBlank()) {
                        Text(error, color = SubLinkColors.Coral, fontSize = 12.sp)
                    }
                }
            } else {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = SubLinkColors.BgCard,
                    border = BorderStroke(1.dp, SubLinkColors.Emerald.copy(alpha = 0.4f)),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        PreviewRow("Node", decryptedPreview.name)
                        PreviewRow("Overlay IP", decryptedPreview.localTunIp)
                        PreviewRow("Subnet", decryptedPreview.virtualSubnet)
                        PreviewRow("Hub", "${decryptedPreview.hubEndpoint} (id=${decryptedPreview.hubId})")
                        PreviewRow("PSK", "•••••••• (256-bit OK)")
                        PreviewRow("Obfuscate", if (decryptedPreview.obfuscate) "ON" else "OFF")
                        decryptedPreview.consoleUrl?.let {
                            PreviewRow("Console", it)
                        }
                    }
                }
            }
        },
        confirmButton = {
            if (decryptedPreview == null) {
                Button(
                    onClick = { onDecrypt(passphrase) },
                    enabled = passphrase.isNotEmpty() && !isDecrypting,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = SubLinkColors.Emerald,
                        contentColor = Color(0xFF042F2E),
                    ),
                ) {
                    if (isDecrypting) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                            color = Color(0xFF042F2E),
                        )
                    } else {
                        Text(strings.decryptVerify, fontWeight = FontWeight.SemiBold)
                    }
                }
            } else {
                Button(
                    onClick = onConfirmSave,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = SubLinkColors.Emerald,
                        contentColor = Color(0xFF042F2E),
                    ),
                ) {
                    Text(strings.confirmSave, fontWeight = FontWeight.SemiBold)
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(strings.cancel, color = SubLinkColors.TextSecondary)
            }
        },
    )
}

@Composable
private fun PreviewRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(label, color = SubLinkColors.TextMuted, fontSize = 12.sp)
        Spacer(Modifier.width(12.dp))
        Text(value, color = SubLinkColors.TextPrimary, fontSize = 12.sp, fontFamily = MonoFont)
    }
}
