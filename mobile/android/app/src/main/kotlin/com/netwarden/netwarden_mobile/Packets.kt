package com.netwarden.netwarden_mobile

/** Minimal DNS message helpers (question name, synthetic answers). */
object Dns {
    fun questionName(m: ByteArray): String? {
        if (m.size < 17) return null
        val qd = ((m[4].toInt() and 0xff) shl 8) or (m[5].toInt() and 0xff)
        if (qd < 1 || (m[2].toInt() and 0x80) != 0) return null       // not a query
        var o = 12
        val sb = StringBuilder()
        while (o < m.size) {
            val len = m[o].toInt() and 0xff
            if (len == 0) break
            if (len and 0xc0 != 0 || o + 1 + len > m.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 1..len) sb.append((m[o + i].toInt() and 0xff).toChar())
            o += len + 1
        }
        return if (sb.isEmpty()) null else sb.toString().lowercase()
    }

    /** End of the question section (header + first question), or -1. */
    private fun questionEnd(m: ByteArray): Int {
        var o = 12
        while (o < m.size) {
            val len = m[o].toInt() and 0xff
            if (len == 0) return if (o + 5 <= m.size) o + 5 else -1
            o += len + 1
        }
        return -1
    }

    private fun answerWithCode(q: ByteArray, rcode: Int): ByteArray {
        val end = questionEnd(q)
        val r = if (end > 0) q.copyOf(end) else q.copyOf(12)
        r[2] = (0x80 or (q[2].toInt() and 0x01)).toByte()           // QR=1, keep RD
        r[3] = (0x80 or rcode).toByte()                                // RA=1, RCODE
        r[4] = 0; r[5] = if (end > 0) 1 else 0                         // QDCOUNT
        for (i in 6..11) r[i] = 0                                      // AN/NS/AR = 0
        return r
    }

    fun nxdomain(q: ByteArray) = answerWithCode(q, 3)

    /** Lowers every record's TTL to at most [max] seconds (in place). Returns the message unchanged if it can't be parsed. */
    fun capTtl(m: ByteArray, max: Int): ByteArray {
        fun u16(o: Int) = ((m[o].toInt() and 0xff) shl 8) or (m[o + 1].toInt() and 0xff)
        fun skipName(o0: Int): Int {
            var o = o0
            while (o < m.size) {
                val len = m[o].toInt() and 0xff
                if (len == 0) return o + 1
                if (len and 0xc0 == 0xc0) return o + 2
                o += len + 1
            }
            return -1
        }
        if (m.size < 12) return m
        val qd = u16(4); val rr = u16(6) + u16(8) + u16(10)
        var o = 12
        repeat(qd) { o = skipName(o); if (o < 0 || o + 4 > m.size) return m; o += 4 }
        repeat(rr) {
            o = skipName(o)
            if (o < 0 || o + 10 > m.size) return m
            val type = u16(o)
            val ttlOff = o + 4
            if (type != 41) {     // OPT pseudo-record: its "TTL" holds flags, leave it alone
                val ttl = ((m[ttlOff].toLong() and 0xff) shl 24) or ((m[ttlOff + 1].toLong() and 0xff) shl 16) or
                    ((m[ttlOff + 2].toLong() and 0xff) shl 8) or (m[ttlOff + 3].toLong() and 0xff)
                if (ttl > max) {
                    m[ttlOff] = 0; m[ttlOff + 1] = 0
                    m[ttlOff + 2] = (max shr 8).toByte(); m[ttlOff + 3] = max.toByte()
                }
            }
            o += 10 + u16(o + 8)
        }
        return m
    }
    fun servfail(q: ByteArray) = answerWithCode(q, 2)
}

/** Builds the IPv4/UDP packet that carries a DNS reply back into the tunnel. */
object Ip {
    fun udpReply(req: ByteArray, ihl: Int, clientPort: Int, payload: ByteArray): ByteArray {
        val total = 20 + 8 + payload.size
        val p = ByteArray(total)
        p[0] = 0x45; p[1] = 0
        p[2] = (total shr 8).toByte(); p[3] = total.toByte()
        p[4] = 0; p[5] = 0; p[6] = 0x40; p[7] = 0                       // DF
        p[8] = 64; p[9] = 17
        System.arraycopy(req, 16, p, 12, 4)                            // src = the DNS address it asked
        System.arraycopy(req, 12, p, 16, 4)                            // dst = the asking app
        val c = checksum(p, 0, 20)
        p[10] = (c shr 8).toByte(); p[11] = c.toByte()
        p[20] = 0; p[21] = 53
        p[22] = (clientPort shr 8).toByte(); p[23] = clientPort.toByte()
        val ul = 8 + payload.size
        p[24] = (ul shr 8).toByte(); p[25] = ul.toByte()
        p[26] = 0; p[27] = 0                                           // UDP checksum optional on IPv4
        System.arraycopy(payload, 0, p, 28, payload.size)
        return p
    }

    private fun checksum(b: ByteArray, off: Int, len: Int): Int {
        var sum = 0
        var i = off
        while (i < off + len) {
            sum += ((b[i].toInt() and 0xff) shl 8) or (b[i + 1].toInt() and 0xff)
            i += 2
        }
        while (sum shr 16 != 0) sum = (sum and 0xffff) + (sum shr 16)
        return sum.inv() and 0xffff
    }
}
