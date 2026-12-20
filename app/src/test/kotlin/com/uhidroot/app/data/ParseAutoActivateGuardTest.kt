package com.uhidroot.app.data

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * M2 护栏：解析产物一律不得自动启用。
 *
 * release 字符串来自镜像内可伪造的 kallsyms 文本，范围校验挡不住"范围内但错误"的偏移，
 * 自动启用会让恶意 OTA 链接生成的档在下一次执行时直接用于真机。
 * 仓库层若重新引入 store.select(...) 自动启用路径，这里会失败。
 */
class ParseAutoActivateGuardTest {

    private fun source(): String {
        val candidates = listOf(
            File("src/main/kotlin/com/uhidroot/app/data/AndroidUhidrootRepository.kt"),
            File("app/src/main/kotlin/com/uhidroot/app/data/AndroidUhidrootRepository.kt"),
        )
        return candidates.firstOrNull { it.isFile }?.readText()
            ?: error("找不到 AndroidUhidrootRepository.kt")
    }

    @Test
    fun `parsed profiles are never auto activated`() {
        val text = source()
        assertTrue("autoActivated 必须恒为 false", text.contains("autoActivated = false"))
        assertFalse(
            "解析路径不得自动 select 档（M2 已移除）",
            Regex("""autoActivate[\s\S]{0,200}store\.select""").containsMatchIn(text),
        )
        assertTrue("必须向用户说明需要手动确认", text.contains("需手动确认，未自动启用"))
    }
}
