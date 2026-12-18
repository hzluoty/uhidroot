package com.uhidroot.app.calib

import com.uhidroot.app.backend.KernelFamily
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * 模板必须与同家族的真机标定档**在所有内核相关键上一致**。
 *
 * 每个家族的模板必须自包含；历史上 6.12/6.18 模板曾与 6.6 逐字相同，
 * 选中即等于拿着别的内核的偏移去写当前内核。这里用数据驱动的方式锁死：
 *  - 模板与同家族全部内置档比较除 release、label、sym_*、verified 外的所有键；
 *  - 模板自身通过完整 payload 校验；
 *  - symbol 映射覆盖 UAR 链需要的 6 个符号且每份模板都有全部符号键。
 */
class TemplateMatchesProfilesTest {

    private fun assets(): File =
        listOf(File("src/main/assets"), File("app/src/main/assets")).firstOrNull { it.isDirectory }
            ?: error("找不到 assets 目录")

    /** 平铺 JSON，用正则取值即可（键值都是标量），避免引入额外依赖。 */
    private fun readJson(f: File): Map<String, String> {
        val re = Regex("\"([A-Za-z0-9_]+)\"\\s*:\\s*(\"([^\"]*)\"|[^,}\\s]+)")
        val out = LinkedHashMap<String, String>()
        for (m in re.findAll(f.readText())) {
            val raw = m.groupValues[2]
            out[m.groupValues[1]] = if (raw.startsWith("\"")) m.groupValues[3] else raw
        }
        return out
    }

    private fun templates(): List<File> =
        File(assets(), "templates").listFiles { f -> f.name.endsWith(".json") }!!.sortedBy { it.name }

    private fun profilesByFamily(): Map<String, List<Map<String, String>>> {
        val all = File(assets(), "profiles")
            .listFiles { f -> f.name.endsWith(".json") && f.name != "index.json" }!!
            .map { readJson(it) }
        return all.groupBy { KernelFamily.of(it["release"] ?: "") ?: "" }
    }

    @Test
    fun `every template agrees with all its family profiles on every kernel key`() {
        val excluded = setOf("release", "label", "verified")
        fun compared(key: String) = key !in excluded && !key.startsWith("sym_")
        val byFamily = profilesByFamily()
        val files = templates()
        assertEquals(
            "模板文件应与 TEMPLATE_FAMILIES 一致",
            KernelFamily.TEMPLATE_FAMILIES,
            files.map { it.name.removeSuffix(".json") }.toSet(),
        )
        val bad = ArrayList<String>()
        for (tf in files) {
            val fam = tf.name.removeSuffix(".json")
            val tpl = readJson(tf)
            val profiles = byFamily[fam].orEmpty()
            /* 精确家族样本数：6.6=25 / 6.12=11 / 6.18=3（防删档/假绿）。 */
            val expectedCount = mapOf("6.6" to 25, "6.12" to 11, "6.18" to 3)[fam] ?: -1
            assertEquals(fam + " 同家族内置档数量（实际 " + profiles.size + "）", expectedCount, profiles.size)
            assertEquals(fam + " 模板键集合", tpl.keys, profiles.first().keys)
            for (k in tpl.keys.filter(::compared)) {
                val want = profiles.map { it[k] }.distinct()
                assertEquals(fam + " 内置档里 " + k + " 不唯一: " + want, 1, want.size)
                if (tpl[k] != want.first()) {
                    bad.add(fam + "/" + k + ": template=" + tpl[k] + " profile=" + want.first())
                }
            }
            val extra = profiles.first().keys.filter { compared(it) && it !in tpl }
            assertTrue(fam + " 模板缺少键: " + extra, extra.isEmpty())
        }
        assertEquals("模板与实测档不一致：\n" + bad.joinToString("\n"), 0, bad.size)
    }

    @Test
    fun `every template passes full validation`() {
        for (tf in templates()) {
            val problems = UarCalib.validate(tf.readText())
            assertTrue(tf.name + " 模板未通过校验: " + problems, problems.isEmpty())
        }
    }

    @Test
    fun `symbol map covers the UAR chain and every profile has all symbols`() {
        assertEquals(
            setOf(
                "sym_selinux_state", "sym_anon_pipe_buf_ops", "sym_sock_rfree",
                "sym_sock_wfree", "sym_io_rsrc_put_work", "sym_fair_sched_class",
            ),
            UarCalib.SYM_KEYS.keys,
        )
        for (tf in templates()) {
            val tpl = readJson(tf)
            for (k in UarCalib.SYM_KEYS.keys) assertTrue(tf.name + " 缺少 " + k, tpl.containsKey(k))
        }
    }
}
