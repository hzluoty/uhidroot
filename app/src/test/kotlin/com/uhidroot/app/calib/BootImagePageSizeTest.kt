package com.uhidroot.app.calib

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.GZIPOutputStream

class BootImagePageSizeTest {

    private fun kernelWithConfig(config: String, gzip: Boolean = true): ByteArray {
        val raw = config.toByteArray()
        val payload = if (gzip) {
            ByteArrayOutputStream().also { out -> GZIPOutputStream(out).use { it.write(raw) } }.toByteArray()
        } else {
            raw
        }
        return ByteArray(64) + "IKCFG_ST".toByteArray() + payload + "IKCFG_ED".toByteArray() + ByteArray(64)
    }

    @Test
    fun `4k config is detected`() {
        assertEquals(4096, BootImage.kernelPageSizeFromConfig(kernelWithConfig("CONFIG_ARM64_4K_PAGES=y\n")))
    }

    @Test
    fun `16k config is detected`() {
        assertEquals(16384, BootImage.kernelPageSizeFromConfig(kernelWithConfig("CONFIG_ARM64_16K_PAGES=y\n")))
    }

    @Test
    fun `64k config is detected`() {
        assertEquals(65536, BootImage.kernelPageSizeFromConfig(kernelWithConfig("CONFIG_ARM64_64K_PAGES=y\n")))
    }

    @Test
    fun `missing or unparsable config yields null`() {
        assertNull(BootImage.kernelPageSizeFromConfig(ByteArray(256)))
        assertNull(
            BootImage.kernelPageSizeFromConfig(
                ByteArray(64) + "IKCFG_ST".toByteArray() + ByteArray(8) + "IKCFG_ED".toByteArray(),
            ),
        )
    }

    @Test
    fun `fallback template matches the same-build builtin profile`() {
        /* assets/profile.json 是解析用的兜底模板，必须与同内核内置档数值一致：
         * 历史上两者的 sym_* 差 0x07800000（基址约定不同），继承错了不报错、只打错对象。 */
        fun find(name: String) = listOf(File("src/main/assets/" + name), File("app/src/main/assets/" + name))
            .firstOrNull { it.isFile } ?: error("找不到 " + name)
        val fallback = find("profile.json").readText()
        val builtin = find("profiles/gb1422e39c313.json").readText()
        assertEquals("兜底模板与内置档内容不一致", builtin, fallback)
        for (sym in listOf(
            "sym_selinux_state", "sym_anon_pipe_buf_ops", "sym_sock_rfree",
            "sym_sock_wfree", "sym_io_rsrc_put_work", "sym_fair_sched_class",
        )) assertTrue("兜底模板缺少 " + sym, fallback.contains(sym))
    }
}
