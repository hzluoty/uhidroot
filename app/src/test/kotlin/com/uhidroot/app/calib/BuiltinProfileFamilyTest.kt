package com.uhidroot.app.calib

import com.uhidroot.app.backend.KernelFamily
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * 内置档护栏：只覆盖受支持的 6.6 / 6.12 / 6.18 三个家族（共 39 档），
 * 每份都必须通过 UAR + DirtyWrap 的完整配置档校验；已修复 CVE-2026-143204 /
 * CVE-2026-145930 的内核（6.6.165+ / 6.12.122+ / 6.18.68+）与跨家族档必须被拒绝。
 */
class BuiltinProfileFamilyTest {

    private fun assetsDir(): File =
        listOf(File("src/main/assets"), File("app/src/main/assets")).firstOrNull { it.isDirectory }
            ?: error("找不到 assets 目录")

    private fun profiles(): List<File> =
        File(assetsDir(), "profiles").listFiles { f ->
            f.name.endsWith(".json") && f.name != "index.json"
        }!!.sortedBy { it.name }

    @Test
    fun `no builtin profile violates the kernel family rule`() {
        val files = profiles()
        assertEquals("内置档应为受支持家族的 39 档", 39, files.size)
        val bad = ArrayList<String>()
        for (f in files) {
            val release = Regex("\"release\"\\s*:\\s*\"([^\"]+)\"").find(f.readText())
                ?.groupValues?.get(1) ?: ""
            val fam = KernelFamily.of(release)
            if (fam !in KernelFamily.TEMPLATE_FAMILIES) {
                bad.add(f.name + ": unsupported family " + fam + " (" + release + ")")
            }
            val problems = UarCalib.validate(f.readText())
            if (problems.isNotEmpty()) bad.add(f.name + ": " + problems.joinToString("; "))
        }
        assertEquals("家族/配置档规则被违反：\n" + bad.joinToString("\n"), 0, bad.size)
    }

    @Test
    fun `validator rejects unsupported and patched kernels`() {
        val src = File(assetsDir(), "profiles/g9bc34d5b0c79.json")
        assertTrue("缺少 6.6 内置档", src.isFile)
        val cross = src.readText().replace("\"release\": \"6.6", "\"release\": \"5.15")
        val p1 = UarCalib.validate(cross)
        assertTrue("跨家族档未被拒绝: " + p1, p1.any { it.contains("unsupported kernel family") })
        val patched = src.readText().replace("6.6.118", "6.6.165")
        val p2 = UarCalib.validate(patched)
        assertTrue("已修复内核未被拒绝: " + p2, p2.any { it.contains("patched") })
    }

    @Test
    fun `every builtin profile passes full validation`() {
        val bad = ArrayList<String>()
        for (f in profiles()) {
            val problems = UarCalib.validate(f.readText())
            if (problems.isNotEmpty()) bad.add(f.name + ": " + problems.joinToString("; "))
        }
        assertEquals("以下内置档未通过校验：\n" + bad.joinToString("\n"), 0, bad.size)
    }
}
