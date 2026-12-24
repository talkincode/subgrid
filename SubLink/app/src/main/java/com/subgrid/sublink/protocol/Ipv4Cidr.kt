package com.subgrid.sublink.protocol

/**
 * Authoritative RFC 1918 IPv4 CIDR parser and validator.
 * Mirrors Subgrid & Subnetra's privatePrefix() invariant:
 * accepts ONLY 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16.
 * Explicitly rejects CGNAT (100.64.0.0/10) and public addresses.
 */
data class Ipv4Cidr(
    val addressInt: Int,
    val prefixLen: Int,
) {
    val networkInt: Int get() = addressInt and prefixMask(prefixLen)

    val addressString: String get() = intToIpv4(addressInt)
    val networkString: String get() = intToIpv4(networkInt)

    fun isRfc1918(): Boolean {
        val first = (networkInt ushr 24) and 0xff
        val second = (networkInt ushr 16) and 0xff
        return when {
            prefixLen >= 8 && first == 10 -> true
            prefixLen >= 12 && first == 172 && second in 16..31 -> true
            prefixLen >= 16 && first == 192 && second == 168 -> true
            else -> false
        }
    }

    fun containsIp(ipv4Int: Int): Boolean {
        val mask = prefixMask(prefixLen)
        return (ipv4Int and mask) == networkInt
    }

    override fun toString(): String = "$addressString/$prefixLen"

    companion object {
        fun prefixMask(prefixLen: Int): Int {
            require(prefixLen in 0..32)
            return if (prefixLen == 0) 0 else (-1 shl (32 - prefixLen))
        }

        fun parseIpv4Int(ip: String): Int? {
            val parts = ip.trim().split('.')
            if (parts.size != 4) return null
            var result = 0
            for (part in parts) {
                if (part.isEmpty() || (part.length > 1 && part.startsWith("0"))) return null
                val octet = part.toIntOrNull() ?: return null
                if (octet !in 0..255) return null
                result = (result shl 8) or octet
            }
            return result
        }

        fun intToIpv4(ip: Int): String {
            return "${(ip ushr 24) and 0xff}.${(ip ushr 16) and 0xff}.${(ip ushr 8) and 0xff}.${ip and 0xff}"
        }

        fun isRfc1918Ip(ip: String): Boolean {
            val v = parseIpv4Int(ip) ?: return false
            return Ipv4Cidr(v, 32).isRfc1918()
        }

        /** Parse an interface CIDR like "10.70.0.5/24" (host bits allowed). */
        fun parseInterfaceRfc1918(cidr: String): Ipv4Cidr {
            val parts = cidr.trim().split('/')
            require(parts.size == 2) { "Invalid CIDR: $cidr" }
            val addr = parseIpv4Int(parts[0]) ?: throw IllegalArgumentException("Invalid IPv4: ${parts[0]}")
            val prefix = parts[1].toIntOrNull() ?: throw IllegalArgumentException("Invalid prefix: ${parts[1]}")
            require(prefix in 8..32) { "Prefix out of range: $prefix" }
            val parsed = Ipv4Cidr(addr, prefix)
            require(parsed.isRfc1918()) { "Address must be within RFC 1918 space (CGNAT 100.64.0.0/10 is forbidden): $cidr" }
            return parsed
        }

        /** Parse a canonical network CIDR like "10.70.0.0/24" (host bits must be zero). */
        fun parseCanonicalRfc1918(cidr: String): Ipv4Cidr {
            val parsed = parseInterfaceRfc1918(cidr)
            require(parsed.addressInt == parsed.networkInt) {
                "Non-canonical prefix (host bits set): $cidr"
            }
            return parsed
        }

        /** Extract IPv4 source address from a raw IPv4 packet. */
        fun extractIpv4Source(packet: ByteArray): Int? {
            if (packet.size < 20) return null
            val version = (packet[0].toInt() ushr 4) and 0x0f
            if (version != 4) return null
            return ((packet[12].toInt() and 0xff) shl 24) or
                ((packet[13].toInt() and 0xff) shl 16) or
                ((packet[14].toInt() and 0xff) shl 8) or
                (packet[15].toInt() and 0xff)
        }
    }
}
