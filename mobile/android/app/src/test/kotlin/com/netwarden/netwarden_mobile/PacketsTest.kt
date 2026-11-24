package com.netwarden.netwarden_mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class PacketsTest {
    /** DNS query for "Evil.Example.com" type A, id 0x1234, RD set. */
    private fun query(): ByteArray {
        val name = byteArrayOf(4, 'E'.code.toByte(), 'v'.code.toByte(), 'i'.code.toByte(), 'l'.code.toByte(),
            7) + "Example".toByteArray() + byteArrayOf(3) + "com".toByteArray() + byteArrayOf(0)
        return byteArrayOf(0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0) + name + byteArrayOf(0, 1, 0, 1)
    }

    /** IPv4/UDP packet from 10.111.222.1:40000 to 10.111.222.2:53 carrying the query. */
    private fun ipPacket(dns: ByteArray): ByteArray {
        val total = 28 + dns.size
        val p = ByteArray(total)
        p[0] = 0x45; p[2] = (total shr 8).toByte(); p[3] = total.toByte(); p[8] = 64; p[9] = 17
        byteArrayOf(10, 111, 222.toByte(), 1).copyInto(p, 12)
        byteArrayOf(10, 111, 222.toByte(), 2).copyInto(p, 16)
        p[20] = (40000 shr 8).toByte(); p[21] = 40000.toByte(); p[22] = 0; p[23] = 53
        p[24] = ((8 + dns.size) shr 8).toByte(); p[25] = (8 + dns.size).toByte()
        dns.copyInto(p, 28)
        return p
    }

    private fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xff) shl 8) or (b[o + 1].toInt() and 0xff)

    @Test fun parsesQuestionName() {
        assertEquals("evil.example.com", Dns.questionName(query()))
    }

    @Test fun ignoresResponses() {
        val r = query(); r[2] = (r[2].toInt() or 0x80).toByte()
        assertNull(Dns.questionName(r))
    }

    @Test fun nxdomainKeepsIdAndQuestion() {
        val q = query()
        val r = Dns.nxdomain(q)
        assertEquals(q.size, r.size)                      // header + question, no answers
        assertEquals(0x1234, u16(r, 0))
        assertEquals(0x81, r[2].toInt() and 0xff)          // QR + RD
        assertEquals(0x83, r[3].toInt() and 0xff)          // RA + NXDOMAIN
        assertEquals(1, u16(r, 4)); assertEquals(0, u16(r, 6))
        assertEquals("evil.example.com", Dns.questionName(q))
    }

    @Test fun capsAnswerTtls() {
        // response: the query + 1 A answer (name pointer to offset 12, TTL 3600) + OPT record (must be untouched)
        val q = query()
        val ans = byteArrayOf(0xc0.toByte(), 12, 0, 1, 0, 1, 0, 0, 0x0e, 0x10, 0, 4, 93, 184.toByte(), 216.toByte(), 34)
        val opt = byteArrayOf(0, 0, 41, 0x10, 0, 0, 0, 0x80.toByte(), 0, 0, 0)
        val r = q + ans + opt
        r[2] = 0x81.toByte(); r[3] = 0x80.toByte(); r[7] = 1; r[11] = 1   // response, ANCOUNT=1, ARCOUNT=1
        Dns.capTtl(r, 30)
        val ttlOff = q.size + 6
        assertEquals(0, u16(r, ttlOff)); assertEquals(30, u16(r, ttlOff + 2))
        val optTtl = q.size + ans.size + 5
        assertEquals(0x8000, u16(r, optTtl + 2))                         // OPT flags (DO bit) kept
        assertEquals(93, r[q.size + 12].toInt() and 0xff)                 // address untouched
    }

    @Test fun replyPacketIsSwappedAndChecksummed() {
        val dns = query()
        val req = ipPacket(dns)
        val payload = Dns.nxdomain(dns)
        val p = Ip.udpReply(req, 20, 40000, payload)
        assertEquals(28 + payload.size, u16(p, 2))
        assertEquals("10.111.222.2", p.copyOfRange(12, 16).joinToString(".") { (it.toInt() and 0xff).toString() })
        assertEquals("10.111.222.1", p.copyOfRange(16, 20).joinToString(".") { (it.toInt() and 0xff).toString() })
        assertEquals(53, u16(p, 20)); assertEquals(40000, u16(p, 22))
        assertEquals(8 + payload.size, u16(p, 24))
        // a valid IPv4 header sums to 0xffff including its checksum
        var sum = 0
        for (i in 0 until 20 step 2) sum += u16(p, i)
        while (sum shr 16 != 0) sum = (sum and 0xffff) + (sum shr 16)
        assertEquals(0xffff, sum)
    }
}
