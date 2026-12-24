package com.subgrid.sublink.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Android Keystore-backed AES-256-GCM vault for Spoke profiles (containing per-link PSKs)
 * and optional Console sessions. Plaintext secrets are never written to disk or logged.
 */
class ProfileVault(context: Context) {
    private val vaultFile = File(context.filesDir, "sublink_vault.enc")
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    @Serializable
    data class VaultState(
        val profiles: List<SpokeProfile> = emptyList(),
        val selectedProfileId: String? = null,
        val consoleEnabled: Boolean = false,
        val consoleSessions: Map<String, ConsoleSession> = emptyMap(),
        val language: String = "zh", // "zh" or "en"
        val tunnelMode: String = "coexist", // "coexist" or "tun"
    )

    @Synchronized
    fun load(): VaultState {
        if (!vaultFile.exists()) return VaultState()
        return try {
            val raw = vaultFile.readText(Charsets.UTF_8).trim()
            if (raw.isEmpty()) return VaultState()
            val parts = raw.split(':', limit = 2)
            if (parts.size != 2) return VaultState()
            val iv = Base64.getDecoder().decode(parts[0])
            val ct = Base64.getDecoder().decode(parts[1])
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(128, iv))
            val plaintext = cipher.doFinal(ct)
            json.decodeFromString<VaultState>(String(plaintext, Charsets.UTF_8))
        } catch (_: Exception) {
            VaultState()
        }
    }

    @Synchronized
    fun save(state: VaultState) {
        val plaintext = json.encodeToString(state).toByteArray(Charsets.UTF_8)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val iv = cipher.iv
        val ct = cipher.doFinal(plaintext)
        val encoded = Base64.getEncoder().encodeToString(iv) + ":" +
            Base64.getEncoder().encodeToString(ct)

        val tmp = File(vaultFile.parentFile, "sublink_vault.enc.tmp")
        tmp.writeText(encoded, Charsets.UTF_8)
        if (!tmp.renameTo(vaultFile)) {
            vaultFile.writeText(encoded, Charsets.UTF_8)
            tmp.delete()
        }
    }

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val existing = ks.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing

        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        keyGen.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return keyGen.generateKey()
    }

    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEY_ALIAS = "sublink_vault_master_v1"
    }
}
