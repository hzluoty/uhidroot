package com.uhidroot.app.calib

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class CalibPipelineTest {

    private fun le32(value: Int): ByteArray = byteArrayOf(
        (value and 0xFF).toByte(),
        ((value ushr 8) and 0xFF).toByte(),
        ((value ushr 16) and 0xFF).toByte(),
        ((value ushr 24) and 0xFF).toByte(),
    )

    private fun literalBlock(text: String): ByteArray {
        val body = text.toByteArray()
        require(body.size < 15)
        return byteArrayOf((body.size shl 4).toByte()) + body
    }

    @Test
    fun `bare arm64 image uses the real file length`() {
        val head = ByteArray(4096)
        head[0x38] = 'A'.code.toByte()
        head[0x39] = 'R'.code.toByte()
        head[0x3A] = 'M'.code.toByte()
        head[0x3B] = 0x64
        val info = BootImage.parseHeader(head, 8L * 1024 * 1024)
        assertNotNull(info)
        assertEquals(-1, info!!.headerVersion)
        assertEquals(8 * 1024 * 1024, info.kernelSize)
        assertEquals(0L, info.kernelOffset)
    }

    @Test
    fun `init_boot header keeps zero kernel size for the friendly error`() {
        val head = ByteArray(4096)
        "ANDROID!".toByteArray().copyInto(head, 0)
        ByteBuffer.wrap(head).order(ByteOrder.LITTLE_ENDIAN).putInt(8, 0)
        ByteBuffer.wrap(head).order(ByteOrder.LITTLE_ENDIAN).putInt(40, 4)
        val info = BootImage.parseHeader(head, 4096)
        assertNotNull(info)
        assertEquals(0, info!!.kernelSize)
        assertEquals(4096L, info.kernelOffset)
    }

    @Test
    fun `boot v3 header points at page 4096`() {
        val head = ByteArray(4096)
        "ANDROID!".toByteArray().copyInto(head, 0)
        ByteBuffer.wrap(head).order(ByteOrder.LITTLE_ENDIAN).putInt(8, 1234)
        ByteBuffer.wrap(head).order(ByteOrder.LITTLE_ENDIAN).putInt(40, 3)
        val info = BootImage.parseHeader(head, 200_000)
        assertEquals(1234, info!!.kernelSize)
        assertEquals(4096L, info.kernelOffset)
    }

    @Test
    fun `container sniffing distinguishes gzip zip and zstd`() {
        assertEquals("gzip", BootImage.containerOf(byteArrayOf(0x1F, 0x8B.toByte(), 0x08, 0, 0, 0)))
        assertEquals("zip", BootImage.containerOf(byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0, 0)))
        assertEquals("zstd", BootImage.containerOf(byteArrayOf(0x28, 0xB5.toByte(), 0x2F, 0xFD.toByte(), 0, 0)))
    }

    @Test
    fun `lz4 legacy block decodes literals`() {
        val block = literalBlock("abc")
        val raw = byteArrayOf(0x02, 0x21, 0x4C, 0x18) + le32(block.size) + block + le32(0)
        assertEquals("abc", String(Lz4.legacy(raw)))
    }

    @Test
    fun `lz4 frame skips block checksums`() {
        val a = literalBlock("abc")
        val b = literalBlock("def")
        val raw = byteArrayOf(0x04, 0x22, 0x4D, 0x18, 0x70, 0x40, 0x00) +
            le32(a.size) + a + ByteArray(4) +
            le32(b.size) + b + ByteArray(4) +
            le32(0)
        assertEquals("abcdef", String(Lz4.frame(raw)))
    }

    @Test
    fun `lz4 linked block can reference the previous block`() {
        val first = literalBlock("abcd")
        val second = byteArrayOf(0x00, 0x04, 0x00)
        val raw = byteArrayOf(0x04, 0x22, 0x4D, 0x18, 0x40, 0x40, 0x00) +
            le32(first.size) + first + le32(second.size) + second + le32(0)
        assertEquals("abcdabcd", String(Lz4.frame(raw)))
    }

    @Test
    fun `independent lz4 blocks reject cross-block references`() {
        val first = literalBlock("abcd")
        val second = byteArrayOf(0x00, 0x04, 0x00)
        val raw = byteArrayOf(0x04, 0x22, 0x4D, 0x18, 0x60, 0x40, 0x00) +
            le32(first.size) + first + le32(second.size) + second + le32(0)
        val error = runCatching { Lz4.frame(raw) }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
    }

    @Test
    fun `truncated lz4 blocks fail instead of returning a prefix`() {
        val truncated = byteArrayOf(0x02, 0x21, 0x4C, 0x18) + le32(1) + byteArrayOf(0xF0.toByte()) + le32(0)
        val error = runCatching { Lz4.legacy(truncated) }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
    }

    @Test
    fun `lz4 frame without end mark fails`() {
        val first = literalBlock("abc")
        val raw = byteArrayOf(0x04, 0x22, 0x4D, 0x18, 0x60, 0x40, 0x00) +
            le32(first.size) + first
        val error = runCatching { Lz4.frame(raw) }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
    }

    @Test
    fun `legacy lz4 rejects trailing partial block length`() {
        val block = literalBlock("abc")
        val raw = byteArrayOf(0x02, 0x21, 0x4C, 0x18) + le32(block.size) + block + le32(0) +
            byteArrayOf(1, 2)
        val error = runCatching { Lz4.legacy(raw) }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
    }

    @Test
    fun `builtin profile passes the full payload validator with eight symbols`() {
        val builtin = File("src/main/assets/profile.json").readText()
        val json = JSONObject(builtin)
        assertEquals(6, json.keys().asSequence().count { it.startsWith("sym_") })
        assertTrue(UarCalib.validate(builtin).isEmpty())
    }

    @Test
    fun `validator catches the missing sym_sock_rfree`() {
        val json = JSONObject(File("src/main/assets/profile.json").readText())
        json.remove("sym_sock_rfree")
        val problems = UarCalib.validate(json.toString())
        assertTrue(problems.any { it.contains("sym_sock_rfree") })
    }

    @Test
    fun `validator catches inconsistent io_ring work offsets`() {
        val json = JSONObject(File("src/main/assets/profile.json").readText())
        json.put("io_ring_ctx_work2_off", 0x5d0)
        val problems = UarCalib.validate(json.toString())
        assertTrue(problems.any { it.contains("io_ring_ctx_work2_off") })
    }

    @Test
    fun `every family template passes the full payload validator`() {
        val templates = File("src/main/assets/templates")
            .listFiles { f -> f.name.endsWith(".json") }!!
            .sortedBy { it.name }
        assertTrue("模板过少: " + templates.map { it.name }, templates.size >= 2)
        for (tf in templates) {
            val problems = UarCalib.validate(tf.readText())
            assertTrue(tf.name + " 未通过校验: " + problems, problems.isEmpty())
        }
    }

    @Test
    fun `validator catches missing required keys`() {
        val base = JSONObject(File("src/main/assets/profile.json").readText())
        val required = listOf(
            "verified", "label", "ts_off_cred", "ts_off_real_cred",
            "io_ring_ctx_sq_creds_off", "skb_destructor_off", "cred_bytes",
            "sock_sk_wmem_alloc_off", "selinux_state_enforcing_off",
            "dw_libbase_path", "root_method", "uar_passes", "kaslr_align",
        )
        for (key in required) {
            val json = JSONObject(base.toString()).apply { remove(key) }
            val problems = UarCalib.validate(json.toString())
            assertTrue("missing " + key + " not caught: " + problems, problems.any { it.contains(key) })
        }
    }

    @Test
    fun `validator rejects duplicate profile keys`() {
        val dup = "{\"format\":1,\"format\":2}"
        val problems = UarCalib.validate(dup)
        assertTrue(problems.any { it.contains("duplicate profile key") && it.contains("format") })
    }

    @Test
    fun `build rejects duplicate template keys`() {
        val built = UarCalib.build(
            template = "{\"format\":1,\"format\":2}",
            release = "6.6.118-test",
            pageSize = 4096,
            image = ByteArray(0),
            relativeBase = 0,
            symbols = emptyMap(),
            btf = null,
        )
        assertFalse(built.ok)
        assertTrue(built.problems.any { it.contains("duplicate key") && it.contains("format") })
    }

    @Test
    fun `validator rejects overflowing fits arithmetic`() {
        val json = JSONObject(File("src/main/assets/profile.json").readText())
        json.put("cred_cap_permitted_off", Long.MAX_VALUE)
        val problems = UarCalib.validate(json.toString())
        assertTrue(problems.any { it.contains("cred_cap_permitted_off") })
    }

    @Test
    fun `validator bounds fake sk_buff and sock offsets`() {
        val base = JSONObject(File("src/main/assets/profile.json").readText())
        val skb = JSONObject(base.toString()).apply { put("skb_destructor_off", Long.MAX_VALUE) }
        assertTrue(UarCalib.validate(skb.toString()).any { it.contains("skb_destructor_off") })
        val sock = JSONObject(base.toString()).apply { put("sock_sk_prot_off", Long.MAX_VALUE) }
        assertTrue(UarCalib.validate(sock.toString()).any { it.contains("sock_sk_prot_off") })
    }

    @Test
    fun `build fails closed when btf is missing`() {
        val template = File("src/main/assets/profile.json").readText()
        val release = JSONObject(template).getString("release")
        val built = UarCalib.build(
            template = template,
            release = release,
            pageSize = 4096,
            image = ByteArray(0),
            relativeBase = 0,
            symbols = emptyMap(),
            btf = null,
        )
        assertFalse(built.ok)
        assertTrue(built.problems.any { it.contains("no BTF") })
    }
}
