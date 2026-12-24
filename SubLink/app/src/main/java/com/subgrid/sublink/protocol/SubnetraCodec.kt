package com.subgrid.sublink.protocol

import java.nio.ByteBuffer
import java.nio.ByteOrder
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Subnetra Wire Protocol v1 codec.
 * Normative specification: subnetra/docs/PROTOCOL.md.
 *
 * Verified byte-for-byte against subnetra/tests/protocol-vectors.json.
 */
object SubnetraProtocol {
    const val WIRE_VERSION: Byte = 1
    const val FLAG_KEEPALIVE: Byte = 0x01
    const val HEADER_LEN = 20
    const val TAG_LEN = 16
    const val KEEPALIVE_LEN = HEADER_LEN + TAG_LEN // 36 bytes
    const val MAX_PLAINTEXT = 1452
    const val MIN_VALID_EPOCH_NS: Long = 1_704_067_200_000_000_000L // 2024-01-01T00:00:00Z

    private val LABEL_LINK = "subnetra-v1-link".toByteArray(Charsets.US_ASCII)
    private val LABEL_SESSION = "subnetra-v1-session".toByteArray(Charsets.US_ASCII)
    private val LABEL_OBFS = "subnetra-v1-obfs".toByteArray(Charsets.US_ASCII)

    fun linkKey(psk: ByteArray, fromId: Int, toId: Int): ByteArray {
        require(psk.size == 32) { "PSK must be 32 bytes" }
        val msg = ByteBuffer.allocate(LABEL_LINK.size + 8).order(ByteOrder.BIG_ENDIAN)
            .put(LABEL_LINK)
            .putInt(fromId)
            .putInt(toId)
            .array()
        return Blake2b256.hash(key = psk, message = msg)
    }

    fun sessionKey(linkKey: ByteArray, epoch: Long): ByteArray {
        require(linkKey.size == 32) { "linkKey must be 32 bytes" }
        val msg = ByteBuffer.allocate(LABEL_SESSION.size + 8).order(ByteOrder.BIG_ENDIAN)
            .put(LABEL_SESSION)
            .putLong(epoch)
            .array()
        return Blake2b256.hash(key = linkKey, message = msg)
    }

    fun nonce(seq: Long): ByteArray {
        val out = ByteArray(12)
        ByteBuffer.wrap(out, 0, 8).order(ByteOrder.LITTLE_ENDIAN).putLong(seq)
        return out
    }

    fun obfuscationPad(linkKey: ByteArray, tag: ByteArray): ByteArray {
        require(tag.size == TAG_LEN)
        val msg = ByteArray(LABEL_OBFS.size + TAG_LEN)
        LABEL_OBFS.copyInto(msg, 0)
        tag.copyInto(msg, LABEL_OBFS.size)
        return Blake2b256.hash(key = linkKey, message = msg).copyOfRange(0, HEADER_LEN)
    }

    fun encodeHeader(
        flags: Byte,
        keyId: Int,
        epoch: Long,
        seq: Long,
    ): ByteArray {
        val buf = ByteBuffer.allocate(HEADER_LEN).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(WIRE_VERSION)
        buf.put(flags)
        buf.putShort(keyId.toShort())
        buf.putLong(epoch)
        buf.putLong(seq)
        return buf.array()
    }

    fun seal(
        linkKey: ByteArray,
        sessionKey: ByteArray,
        keyId: Int,
        epoch: Long,
        seq: Long,
        plaintext: ByteArray,
        flags: Byte = 0,
        obfuscate: Boolean = false,
    ): ByteArray {
        val cipher = Cipher.getInstance("ChaCha20-Poly1305")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(sessionKey, "ChaCha20"),
            IvParameterSpec(nonce(seq)),
        )
        val sealedBody = cipher.doFinal(plaintext) // ciphertext || 16-byte tag
        val header = encodeHeader(flags = flags, keyId = keyId, epoch = epoch, seq = seq)

        val out = ByteArray(HEADER_LEN + sealedBody.size)
        if (obfuscate) {
            val tag = sealedBody.copyOfRange(sealedBody.size - TAG_LEN, sealedBody.size)
            val pad = obfuscationPad(linkKey, tag)
            for (i in 0 until HEADER_LEN) {
                out[i] = (header[i].toInt() xor pad[i].toInt()).toByte()
            }
        } else {
            header.copyInto(out, 0)
        }
        sealedBody.copyInto(out, HEADER_LEN)
        return out
    }

    fun currentEpochNs(): Long {
        val nowMs = System.currentTimeMillis()
        val epochNs = nowMs * 1_000_000L
        require(epochNs >= MIN_VALID_EPOCH_NS) {
            "System wall clock is before 2024-01-01; refusing to start Subnetra session"
        }
        return epochNs
    }

    fun hexToBytes(hex: String): ByteArray {
        val clean = hex.trim()
        require(clean.length % 2 == 0) { "Invalid hex length" }
        val out = ByteArray(clean.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(clean[i * 2], 16)
            val lo = Character.digit(clean[i * 2 + 1], 16)
            require(hi >= 0 && lo >= 0) { "Invalid hex character" }
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    fun bytesToHex(bytes: ByteArray): String {
        val chars = CharArray(bytes.size * 2)
        val digits = "0123456789abcdef"
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xff
            chars[i * 2] = digits[v ushr 4]
            chars[i * 2 + 1] = digits[v and 0x0f]
        }
        return String(chars)
    }
}

/**
 * Stateful sender for a directional link (localId -> peerId).
 */
class SubnetraSender(
    psk: ByteArray,
    val localId: Int,
    val peerId: Int,
    val epoch: Long = SubnetraProtocol.currentEpochNs(),
    val obfuscate: Boolean = true,
) {
    private val linkKey = SubnetraProtocol.linkKey(psk, localId, peerId)
    private val sessionKey = SubnetraProtocol.sessionKey(linkKey, epoch)
    private var nextSeq: Long = 1L

    @Synchronized
    fun sealData(innerIpv4Packet: ByteArray): ByteArray {
        val seq = nextSeq++
        return SubnetraProtocol.seal(
            linkKey = linkKey,
            sessionKey = sessionKey,
            keyId = localId,
            epoch = epoch,
            seq = seq,
            plaintext = innerIpv4Packet,
            flags = 0,
            obfuscate = obfuscate,
        )
    }

    @Synchronized
    fun sealKeepalive(): ByteArray {
        val seq = nextSeq++
        return SubnetraProtocol.seal(
            linkKey = linkKey,
            sessionKey = sessionKey,
            keyId = localId,
            epoch = epoch,
            seq = seq,
            plaintext = ByteArray(0),
            flags = SubnetraProtocol.FLAG_KEEPALIVE,
            obfuscate = obfuscate,
        )
    }
}

sealed class ReceiveOutcome {
    data class Data(val plaintext: ByteArray, val seq: Long, val epoch: Long) : ReceiveOutcome()
    data class Keepalive(val seq: Long, val epoch: Long) : ReceiveOutcome()
    data class Drop(val reason: DropReason) : ReceiveOutcome()
}

enum class DropReason {
    TOO_SHORT,
    BAD_VERSION,
    BAD_FLAGS,
    BAD_KEY_ID,
    ZERO_EPOCH,
    STALE_EPOCH,
    AUTH_FAILED,
    REPLAY,
    SPOOFED_SOURCE,
}

/**
 * Stateful receiver for a directional link (peerId -> localId), implementing
 * Subnetra Wire Protocol v1 §5–§6 (forward-only epoch + 64-entry anti-replay).
 */
class SubnetraReceiver(
    psk: ByteArray,
    val expectedPeerId: Int,
    val localId: Int,
    val obfuscate: Boolean = true,
    initEpoch: Long = 0L,
) {
    private val linkKey = SubnetraProtocol.linkKey(psk, expectedPeerId, localId)
    var currentEpoch: Long = initEpoch
        private set
    private var cachedSessionKey: ByteArray? =
        if (initEpoch != 0L) SubnetraProtocol.sessionKey(linkKey, initEpoch) else null

    // 64-bit sliding anti-replay window
    private var hasReceivedInEpoch: Boolean = false
    private var highestSeq: ULong = 0uL
    private var replayBitmap: ULong = 0uL

    @Synchronized
    fun open(datagram: ByteArray, len: Int = datagram.size): ReceiveOutcome {
        if (len < SubnetraProtocol.HEADER_LEN + SubnetraProtocol.TAG_LEN) {
            return ReceiveOutcome.Drop(DropReason.TOO_SHORT)
        }

        val header = ByteArray(SubnetraProtocol.HEADER_LEN)
        if (obfuscate) {
            val tag = datagram.copyOfRange(len - SubnetraProtocol.TAG_LEN, len)
            val pad = SubnetraProtocol.obfuscationPad(linkKey, tag)
            for (i in 0 until SubnetraProtocol.HEADER_LEN) {
                header[i] = (datagram[i].toInt() xor pad[i].toInt()).toByte()
            }
        } else {
            datagram.copyInto(header, 0, 0, SubnetraProtocol.HEADER_LEN)
        }

        val version = header[0]
        if (version != SubnetraProtocol.WIRE_VERSION) {
            return ReceiveOutcome.Drop(DropReason.BAD_VERSION)
        }

        val flags = header[1]
        if ((flags.toInt() and SubnetraProtocol.FLAG_KEEPALIVE.toInt().inv()) != 0) {
            return ReceiveOutcome.Drop(DropReason.BAD_FLAGS)
        }
        val isKeepalive = (flags.toInt() and SubnetraProtocol.FLAG_KEEPALIVE.toInt()) != 0
        if (isKeepalive && len != SubnetraProtocol.KEEPALIVE_LEN) {
            return ReceiveOutcome.Drop(DropReason.BAD_FLAGS)
        }

        val buf = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN)
        val keyId = buf.getShort(2).toInt() and 0xffff
        if (keyId != expectedPeerId) {
            return ReceiveOutcome.Drop(DropReason.BAD_KEY_ID)
        }

        val epoch = buf.getLong(4)
        val seq = buf.getLong(12)
        if (epoch == 0L) {
            return ReceiveOutcome.Drop(DropReason.ZERO_EPOCH)
        }

        // Step 3: Forward-only epoch ordering (unsigned comparison)
        val epochU = epoch.toULong()
        val curU = currentEpoch.toULong()
        if (epochU < curU) {
            return ReceiveOutcome.Drop(DropReason.STALE_EPOCH)
        }

        // Pre-check replay when staying in current epoch (without mutating state)
        val seqU = seq.toULong()
        if (epochU == curU && hasReceivedInEpoch) {
            if (!wouldAcceptReplay(seqU)) {
                return ReceiveOutcome.Drop(DropReason.REPLAY)
            }
        }

        val candidateKey = if (epochU == curU && cachedSessionKey != null) {
            cachedSessionKey!!
        } else {
            SubnetraProtocol.sessionKey(linkKey, epoch)
        }

        // Step 4: Authenticate & decrypt BEFORE mutating any state
        val plaintext = try {
            val cipher = Cipher.getInstance("ChaCha20-Poly1305")
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(candidateKey, "ChaCha20"),
                IvParameterSpec(SubnetraProtocol.nonce(seq)),
            )
            cipher.doFinal(datagram, SubnetraProtocol.HEADER_LEN, len - SubnetraProtocol.HEADER_LEN)
        } catch (_: Exception) {
            return ReceiveOutcome.Drop(DropReason.AUTH_FAILED)
        }

        // Step 5: Commit newer epoch + reset anti-replay window
        if (epochU > curU) {
            currentEpoch = epoch
            cachedSessionKey = candidateKey
            hasReceivedInEpoch = false
            highestSeq = 0uL
            replayBitmap = 0uL
        }

        // Step 6: Commit anti-replay
        if (!commitReplay(seqU)) {
            return ReceiveOutcome.Drop(DropReason.REPLAY)
        }

        // Step 6a: Keepalive short-circuit
        if (isKeepalive) {
            return ReceiveOutcome.Keepalive(seq = seq, epoch = epoch)
        }

        return ReceiveOutcome.Data(plaintext = plaintext, seq = seq, epoch = epoch)
    }

    private fun wouldAcceptReplay(seq: ULong): Boolean {
        if (!hasReceivedInEpoch) return true
        if (seq > highestSeq) return true
        val diff = highestSeq - seq
        if (diff >= 64uL) return false
        val bit = 1uL shl diff.toInt()
        return (replayBitmap and bit) == 0uL
    }

    private fun commitReplay(seq: ULong): Boolean {
        if (!hasReceivedInEpoch) {
            hasReceivedInEpoch = true
            highestSeq = seq
            replayBitmap = 1uL
            return true
        }
        if (seq > highestSeq) {
            val shift = seq - highestSeq
            replayBitmap = if (shift >= 64uL) {
                1uL
            } else {
                (replayBitmap shl shift.toInt()) or 1uL
            }
            highestSeq = seq
            return true
        }
        val diff = highestSeq - seq
        if (diff >= 64uL) return false
        val bit = 1uL shl diff.toInt()
        if ((replayBitmap and bit) != 0uL) return false
        replayBitmap = replayBitmap or bit
        return true
    }
}
