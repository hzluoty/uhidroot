package com.uhidroot.app.backend

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * 内置档一致性护栏。
 *
 * 不用 org.json / Robolectric：单测里的 org.json 是 android.jar 的桩，而 Robolectric 在本仓的
 * JDK 上会踩 raw FileDescriptor 兼容问题。这里直接按 JSON 文本结构做校验，依赖只有 File。
 * 内置档只覆盖受支持的 6.6 / 6.12 / 6.18 家族，共 39 档。
 */
class BuiltinProfilesTest {

    private fun assetsDir(): File {
        val candidates = listOf(File("src/main/assets/profiles"), File("app/src/main/assets/profiles"))
        return candidates.firstOrNull { it.isDirectory }
            ?: error("找不到 assets/profiles，工作目录=" + File(".").absolutePath)
    }

    private data class Entry(val release: String, val file: String, val key: String)

    private fun entries(): List<Entry> {
        val text = File(assetsDir(), "index.json").readText()
        val re = Regex(
            "\"release\":\\s*\"([^\"]+)\"[\\s\\S]*?\"file\":\\s*\"([^\"]+)\"" +
                "[\\s\\S]*?\"kernel_key\":\\s*\"([^\"]+)\""
        )
        return re.findAll(text).map {
            Entry(it.groupValues[1], it.groupValues[2], it.groupValues[3])
        }.toList()
    }

    /** 顶格两空格缩进的键 = 配置档的顶层键。 */
    private fun topLevelKeys(file: File): Set<String> =
        Regex("^  \"([A-Za-z0-9_]+)\":", RegexOption.MULTILINE)
            .findAll(file.readText()).map { it.groupValues[1] }.toSet()

    @Test
    fun `index and profile files stay in sync`() {
        val dir = assetsDir()
        val list = entries()
        assertTrue("index.json 解析出 0 条，格式可能变了", list.isNotEmpty())

        val onDisk = dir.listFiles { f -> f.name.endsWith(".json") && f.name != "index.json" }!!
            .map { it.name }.toSet()
        val declared = list.map { it.file.removePrefix("profiles/") }.toSet()

        assertEquals("磁盘档数 != 索引条数（漏提交或漏登记）", declared, onDisk)
        list.forEach { e ->
            assertEquals("file 命名必须是 profiles/<kernel_key>.json", "profiles/" + e.key + ".json", e.file)
            assertTrue("release 必须包含 kernel_key：" + e.key, e.release.contains(e.key))
        }
    }

    @Test
    fun `builtin profiles are 39 and contain no 6_1 release`() {
        val list = entries()
        assertEquals("内置档应只剩受支持家族的 39 档", 39, list.size)
        assertTrue("内置档不应包含 6.1 release", list.none { it.release.startsWith("6.1.") })
        assertTrue(
            "内置档只应覆盖受支持家族：" + list.map { KernelFamily.of(it.release) }.distinct(),
            list.all { KernelFamily.of(it.release) in KernelFamily.TEMPLATE_FAMILIES },
        )
    }

    @Test
    fun `every profile has the same key set as the first one`() {
        val dir = assetsDir().parentFile
        val list = entries()
        val expected = topLevelKeys(File(dir, list.first().file))
        assertEquals("配置档顶层键数应为 96", 96, expected.size)

        list.forEach { e ->
            val keys = topLevelKeys(File(dir, e.file))
            assertEquals("键集合不一致：" + e.key, expected, keys)
            /* tool 的校验要求存在 verified 键，缺失会直接 rc=2（"missing profile key: verified"）。
             * 它不参与 App 逻辑、界面也不显示，但不能从配置档里删掉。 */
            assertTrue("配置档缺少 verified 键（tool 会拒绝加载）：" + e.key,
                File(dir, e.file).readText().contains("\"verified\":"))
        }
    }

    @Test
    fun `releases and keys are unique`() {
        val list = entries()
        val releases = mutableSetOf<String>()
        val keys = mutableSetOf<String>()
        list.forEach { e ->
            assertTrue("release 重复：" + e.release, releases.add(e.release))
            assertTrue("kernel_key 重复：" + e.key, keys.add(e.key))
        }
    }

}
