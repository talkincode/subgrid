package com.subgrid.sublink.protocol

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SubnetraCodecConformanceTest {
    private val json = Json { ignoreUnknownKeys = true }

    @Serializable
    data class VectorFile(
        val vectors: List<SenderVector>,
        @SerialName("obfuscated_vectors") val obfuscatedVectors: List<ObfuscatedVector>,
        @SerialName("receiver_cases") val receiverCases: List<ReceiverCase>,
    )

    @Serializable
    data class SenderVector(
        val name: String,
        val input: SenderInput,
        val output: SenderOutput,
    )

    @Serializable
    data class SenderInput(
        val psk: String,
        @SerialName("from_id") val fromId: Int,
        @SerialName("to_id") val toId: Int,
        val epoch: Long,
        val seq: Long,
        val plaintext: String,
    )

    @Serializable
    data class SenderOutput(
        @SerialName("link_key") val linkKey: String,
        @SerialName("session_key") val sessionKey: String,
        val datagram: String,
    )

    @Serializable
    data class ObfuscatedVector(
        val name: String,
        val datagram: String,
    )

    @Serializable
    data class ReceiverCase(
        val name: String,
        val link: LinkInfo,
        @SerialName("init_epoch") val initEpoch: Long,
        val steps: List<ReceiverStep>,
    )

    @Serializable
    data class LinkInfo(
        val psk: String,
        @SerialName("from_id") val fromId: Int,
        @SerialName("to_id") val toId: Int,
    )

    @Serializable
    data class ReceiverStep(
        val note: String,
        val datagram: String,
        val expect: String,
        val plaintext: String? = null,
        @SerialName("epoch_after") val epochAfter: Long,
    )

    private fun loadVectors(): VectorFile {
        val stream = javaClass.classLoader!!.getResourceAsStream("protocol-vectors.json")
            ?: error("Missing protocol-vectors.json test resource")
        return json.decodeFromString(stream.bufferedReader().use { it.readText() })
    }

    @Test
    fun senderAndObfuscatedVectorsMatchByteForByte() {
        val file = loadVectors()
        val obfsByName = file.obfuscatedVectors.associateBy { it.name }

        for (v in file.vectors) {
            val psk = SubnetraProtocol.hexToBytes(v.input.psk)
            val linkKey = SubnetraProtocol.linkKey(psk, v.input.fromId, v.input.toId)
            assertEquals("${v.name} link_key", v.output.linkKey, SubnetraProtocol.bytesToHex(linkKey))

            val sessionKey = SubnetraProtocol.sessionKey(linkKey, v.input.epoch)
            assertEquals("${v.name} session_key", v.output.sessionKey, SubnetraProtocol.bytesToHex(sessionKey))

            val pt = SubnetraProtocol.hexToBytes(v.input.plaintext)
            val datagram = SubnetraProtocol.seal(
                linkKey = linkKey,
                sessionKey = sessionKey,
                keyId = v.input.fromId,
                epoch = v.input.epoch,
                seq = v.input.seq,
                plaintext = pt,
                flags = 0,
                obfuscate = false,
            )
            assertEquals("${v.name} datagram", v.output.datagram, SubnetraProtocol.bytesToHex(datagram))

            val expectedObfs = obfsByName[v.name]
            if (expectedObfs != null) {
                val obfsDatagram = SubnetraProtocol.seal(
                    linkKey = linkKey,
                    sessionKey = sessionKey,
                    keyId = v.input.fromId,
                    epoch = v.input.epoch,
                    seq = v.input.seq,
                    plaintext = pt,
                    flags = 0,
                    obfuscate = true,
                )
                assertEquals("${v.name} obfuscated", expectedObfs.datagram, SubnetraProtocol.bytesToHex(obfsDatagram))

                // Also verify obfuscated round-trip open
                val rx = SubnetraReceiver(
                    psk = psk,
                    expectedPeerId = v.input.fromId,
                    localId = v.input.toId,
                    obfuscate = true,
                )
                val opened = rx.open(obfsDatagram)
                assertTrue("${v.name} obfuscated open must accept", opened is ReceiveOutcome.Data)
                assertEquals(v.input.plaintext, SubnetraProtocol.bytesToHex((opened as ReceiveOutcome.Data).plaintext))
            }
        }
    }

    @Test
    fun receiverCasesMatchNormativeSemantics() {
        val file = loadVectors()
        for (c in file.receiverCases) {
            val psk = SubnetraProtocol.hexToBytes(c.link.psk)
            val rx = SubnetraReceiver(
                psk = psk,
                expectedPeerId = c.link.fromId,
                localId = c.link.toId,
                obfuscate = false,
                initEpoch = c.initEpoch,
            )

            for ((idx, step) in c.steps.withIndex()) {
                val dgram = SubnetraProtocol.hexToBytes(step.datagram)
                val outcome = rx.open(dgram)
                if (step.expect == "accept") {
                    assertTrue(
                        "${c.name} step #$idx (${step.note}) expected accept, got $outcome",
                        outcome is ReceiveOutcome.Data || outcome is ReceiveOutcome.Keepalive,
                    )
                    if (outcome is ReceiveOutcome.Data && step.plaintext != null) {
                        assertEquals(
                            "${c.name} step #$idx plaintext",
                            step.plaintext,
                            SubnetraProtocol.bytesToHex(outcome.plaintext),
                        )
                    }
                } else {
                    assertTrue(
                        "${c.name} step #$idx (${step.note}) expected drop, got $outcome",
                        outcome is ReceiveOutcome.Drop,
                    )
                }
                assertEquals(
                    "${c.name} step #$idx epoch_after",
                    step.epochAfter,
                    rx.currentEpoch,
                )
            }
        }
    }
}
