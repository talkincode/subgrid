package com.subgrid.sublink.protocol

/**
 * Pure Kotlin RFC 7693 BLAKE2b-256 implementation supporting native keyed mode
 * (NOT HMAC-BLAKE2b), as required by Subnetra Wire Protocol v1 (§2).
 */
object Blake2b256 {
    private val IV = longArrayOf(
        0x6a09e667f3bcc908L,
        -0x4498517a7b3558c5L, // 0xbb67ae8584caa73b
        0x3c6ef372fe94f82bL,
        -0x5ab00ac5a0e2c90fL, // 0xa54ff53a5f1d36f1
        0x510e527fade682d1L,
        -0x64fa9773d4c193e1L, // 0x9b05688c2b3e6c1f
        0x1f83d9abfb41bd6bL,
        0x5be0cd19137e2179L,
    )

    private val SIGMA = arrayOf(
        intArrayOf(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
        intArrayOf(14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
        intArrayOf(11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4),
        intArrayOf(7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8),
        intArrayOf(9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13),
        intArrayOf(2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9),
        intArrayOf(12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11),
        intArrayOf(13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10),
        intArrayOf(6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5),
        intArrayOf(10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0),
        intArrayOf(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
        intArrayOf(14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
    )

    fun hash(key: ByteArray = ByteArray(0), message: ByteArray): ByteArray {
        require(key.size <= 64) { "BLAKE2b key must be <= 64 bytes" }
        val h = IV.copyOf()
        // Parameter block: digest length = 32, key length = key.size, fanout = 1, depth = 1
        h[0] = h[0] xor (0x01010000L or (key.size.toLong() shl 8) or 32L)

        val buf = ByteArray(128)
        var bufPos = 0
        var totalLow = 0L
        var totalHigh = 0L

        fun addCounter(inc: Int) {
            val prev = totalLow
            totalLow += inc.toLong()
            if (totalLow.toULong() < prev.toULong()) {
                totalHigh += 1L
            }
        }

        if (key.isNotEmpty()) {
            key.copyInto(buf, 0, 0, key.size)
            bufPos = 128
        }

        var offset = 0
        var remaining = message.size
        while (remaining > 0) {
            if (bufPos == 128) {
                addCounter(128)
                compress(h, buf, totalLow, totalHigh, lastBlock = false)
                buf.fill(0)
                bufPos = 0
            }
            val take = minOf(remaining, 128 - bufPos)
            message.copyInto(buf, bufPos, offset, offset + take)
            bufPos += take
            offset += take
            remaining -= take
        }

        addCounter(bufPos)
        if (bufPos < 128) {
            buf.fill(0, bufPos, 128)
        }
        compress(h, buf, totalLow, totalHigh, lastBlock = true)

        val out = ByteArray(32)
        for (i in 0 until 4) {
            val v = h[i]
            val base = i * 8
            out[base] = (v and 0xff).toByte()
            out[base + 1] = ((v ushr 8) and 0xff).toByte()
            out[base + 2] = ((v ushr 16) and 0xff).toByte()
            out[base + 3] = ((v ushr 24) and 0xff).toByte()
            out[base + 4] = ((v ushr 32) and 0xff).toByte()
            out[base + 5] = ((v ushr 40) and 0xff).toByte()
            out[base + 6] = ((v ushr 48) and 0xff).toByte()
            out[base + 7] = ((v ushr 56) and 0xff).toByte()
        }
        return out
    }

    private fun compress(
        h: LongArray,
        block: ByteArray,
        t0: Long,
        t1: Long,
        lastBlock: Boolean,
    ) {
        val m = LongArray(16)
        for (i in 0 until 16) {
            val b = i * 8
            m[i] = (block[b].toLong() and 0xffL) or
                ((block[b + 1].toLong() and 0xffL) shl 8) or
                ((block[b + 2].toLong() and 0xffL) shl 16) or
                ((block[b + 3].toLong() and 0xffL) shl 24) or
                ((block[b + 4].toLong() and 0xffL) shl 32) or
                ((block[b + 5].toLong() and 0xffL) shl 40) or
                ((block[b + 6].toLong() and 0xffL) shl 48) or
                ((block[b + 7].toLong() and 0xffL) shl 56)
        }

        val v = LongArray(16)
        for (i in 0 until 8) {
            v[i] = h[i]
            v[i + 8] = IV[i]
        }
        v[12] = v[12] xor t0
        v[13] = v[13] xor t1
        if (lastBlock) {
            v[14] = v[14].inv()
        }

        fun g(a: Int, b: Int, c: Int, d: Int, x: Long, y: Long) {
            v[a] = v[a] + v[b] + x
            v[d] = java.lang.Long.rotateRight(v[d] xor v[a], 32)
            v[c] = v[c] + v[d]
            v[b] = java.lang.Long.rotateRight(v[b] xor v[c], 24)
            v[a] = v[a] + v[b] + y
            v[d] = java.lang.Long.rotateRight(v[d] xor v[a], 16)
            v[c] = v[c] + v[d]
            v[b] = java.lang.Long.rotateRight(v[b] xor v[c], 63)
        }

        for (r in 0 until 12) {
            val s = SIGMA[r]
            g(0, 4, 8, 12, m[s[0]], m[s[1]])
            g(1, 5, 9, 13, m[s[2]], m[s[3]])
            g(2, 6, 10, 14, m[s[4]], m[s[5]])
            g(3, 7, 11, 15, m[s[6]], m[s[7]])
            g(0, 5, 10, 15, m[s[8]], m[s[9]])
            g(1, 6, 11, 12, m[s[10]], m[s[11]])
            g(2, 7, 8, 13, m[s[12]], m[s[13]])
            g(3, 4, 9, 14, m[s[14]], m[s[15]])
        }

        for (i in 0 until 8) {
            h[i] = h[i] xor v[i] xor v[i + 8]
        }
    }
}
