package com.uhidroot.app.backend

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * late-load.sh 的静态护栏。
 *
 * 背景：这个脚本里的 `$$ /$? / $@` 必须原样出现在产物里；历史上两次被
 * "String.replace 的 $$ 语义" 或模板插值吃掉（`_p=$`、`_self_start … /proc/$/stat`），
 * 而 `bash -n` 抓不到这类"语法合法但语义错误"的拼写。这里用最小集合在 CI 阶段兜住。
 */
class LateLoadScriptTest {

    private fun script(): File {
        val candidates = listOf(
            File("src/main/assets/late-load.sh"),
            File("app/src/main/assets/late-load.sh"),
        )
        return candidates.firstOrNull { it.isFile } ?: error("找不到 late-load.sh，工作目录=" + File(".").absolutePath)
    }

    @Test
    fun `pid expansions are not swallowed`() {
        val text = script().readText()
        assertTrue("缺少 _p=$$（祖先 PID 基线）", text.contains("_p=$$"))
        assertFalse("旧 starttime 判据已删，不得回来", text.contains("/proc/$$/stat"))
        assertFalse("旧 _self_start 变量已删，不得回来", text.contains("_self_start"))
    }

    @Test
    fun `holder kill only targets this run`() {
        val text = script().readText()
        assertTrue("缺少 HOLDER pid 标记", text.contains("HOLDER"))
        assertTrue("缺少 exact pid 比对", text.contains("if [ \"\$_q\" = \"\$_hpid\" ]; then"))
        assertFalse("不得再用 starttime 判据误判本次 holder", text.contains("-lt \"\$_self_start\""))
    }

    @Test
    fun `ksud temp copy is a single mktemp file cleaned by rm`() {
        val text = script().readText()
        assertTrue(text.contains("KS_TMP=$(mktemp \"\$_tbase/uhidroot-ksud.XXXXXX\" 2>/dev/null)"))
        assertFalse(text.contains("$(mktemp -d"))
        assertFalse(text.contains("KS_TMPDIR"))
    }

    @Test
    fun `guard unload happens before any other work`() {
        /* 已上锁设备上，从提权到 rmmod 之间的窗口会被 root_check 抓到并发 kevent；
         * 卸载越早越好，所以它必须排在第一条 === 日志之前。 */
        val text = script().readText()
        val guardAt = text.indexOf("guard unloaded")
        val bannerAt = text.indexOf("\"=== \$(date) ===\"")
        assertTrue("缺少 guard 卸载", guardAt > 0)
        assertTrue("缺少 === 横幅日志", bannerAt > 0)
        assertTrue("guard 卸载应排在横幅日志之前", guardAt < bannerAt)
        assertTrue("rmmod 失败必须写明后果", text.contains("guard 卸载失败"))
    }

    /** M1：收尾必须按 PAYLOAD_PID 回收 root_payload，且 exe 校验防 pid 复用误杀。 */
    @Test
    fun `reclaims root_payload via pid marker with exe check`() {
        val text = script().readText()
        assertTrue("缺少 PAYLOAD_PID 读取", text.contains("PAYLOAD_PID"))
        assertTrue("缺少 exe 路径校验（防 pid 复用）", text.contains("readlink /proc/\$_rpid/exe"))
        assertTrue("回收后必须删除 pid 文件", text.contains("rm -f \"\$_RPDIR/PAYLOAD_PID\""))
    }

}
