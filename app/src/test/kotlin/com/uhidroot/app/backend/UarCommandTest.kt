package com.uhidroot.app.backend

import com.uhidroot.app.domain.model.ToolSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UarCommandTest {

    private fun command(settings: ToolSettings) =
        UarCommand.build("/data/local/tmp/stage", settings)

    @Test
    fun `safe mode skips manager handover su wait and soft reboot`() {
        val cmd = command(ToolSettings(safeMode = true, softReboot = true))
        assertTrue(cmd.contains("UHIDROOT_SHELL_CMD='id; getenforce'"))
        assertFalse(cmd.contains("monkey -p"))
        assertFalse(cmd.contains("su -c"))
        assertFalse(cmd.contains("soft-reboot requested="))
        assertTrue(cmd.contains("safe mode: manager handover skipped"))
    }

    @Test
    fun `normal mode launches selected manager and requests soft reboot`() {
        val cmd = command(
            ToolSettings(
                softReboot = true,
                managerPackage = "com.sukisu.ultra",
            ),
        )
        assertTrue(cmd.contains("MGR_PKG='com.sukisu.ultra'"))
        assertTrue(cmd.contains("monkey -p 'com.sukisu.ultra'"))
        assertTrue(cmd.contains("late-load.txt.manager-started"))
        assertTrue(cmd.contains("manager restarted by ksud late-load"))
        /* 软重启路径改为动态解析 ksud，并保留 zygote 回退与失败告警（rc=126 不再被当成功） */
        assertTrue(cmd.contains("soft-reboot"))
        assertTrue(cmd.contains("ctl.restart zygote"))
        assertTrue(cmd.contains("ksud soft-reboot failed"))
        assertTrue(cmd.contains("soft-reboot requested=true"))
    }

    @Test
    fun `tool exit code is captured and propagated`() {
        val cmd = command(ToolSettings())
        val dollar = "$"
        assertTrue(cmd.contains("; rc=" + dollar + "?;"))
        assertTrue(cmd.contains("if [ \"" + dollar + "rc\" -ne 0 ]"))
        assertTrue(cmd.contains("exit \"" + dollar + "rc\""))
    }

    @Test
    fun `copy chain fails fast with and-and`() {
        val cmd = command(ToolSettings())
        assertTrue(cmd.contains("mkdir -p '/data/local/tmp/uhidroot'"))
        /* ETXTBSY 只靠 unlink 解决：rm -f 之后 cp 建新 inode，驻留进程继续用旧 inode */
        assertTrue(cmd.contains("rm -f '/data/local/tmp/uhidroot'/tool"))
        /* 绝不能 kill 驻留 holder：它占着内核侧仍被引用的槽位，杀掉会 panic */
        assertFalse(cmd.contains("kill -9"))
        assertTrue(cmd.contains("驻留进程仍在"))
        /* 拷贝仍然是 && 串联：任何一步失败都不会带着旧 tool 继续跑 */
        assertTrue(cmd.contains("&& cp '/data/local/tmp/stage'/tool"))
        assertTrue(cmd.contains("&& cp '/data/local/tmp/stage'/root_payload"))
        assertTrue(cmd.contains("&& chmod 755"))
        /* 前置链失败必须立即退出，不能继续启动看门狗或在错误 cwd 执行 ./tool */
        assertTrue(cmd.contains("|| { echo \"[fail] stage\"; exit 1; }"))
        assertTrue(cmd.contains("|| { echo \"[fail] stage files missing or unreadable\"; exit 1; }"))
        /* 清理失败也不能打断 stage 链；/data/adb 不再被 shell 清理（enforcing 后也进不去） */
        assertTrue(cmd.contains("/data/local/tmp/uhidroot-ksud.* /data/local/tmp/ksud.* 2>/dev/null || true"))
        assertFalse(cmd.contains("/data/adb/uhidroot-ksud"))
        assertTrue(cmd.indexOf("[fail] stage") < cmd.indexOf("UHIDROOT run-start"))
        assertTrue(cmd.indexOf("stage files missing") < cmd.indexOf("UHIDROOT run-start"))
    }

    @Test
    fun `invalid manager package is rejected before shell execution`() {
        val error = runCatching {
            command(ToolSettings(managerPackage = "me.weishu.kernelsu; rm -rf /"))
        }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
    }

    @Test
    fun `quote escapes single quotes`() {
        assertEquals("'a'\\''b'", UarCommand.quote("a'b"))
    }
    @Test
    fun `unmet goals produce exit code 4 instead of silent success`() {
        val cmd = command(ToolSettings(softReboot = true))
        /* 模块未加载 / su 未就绪 / 软重启全失败都计入 warn，并以 4 退出 */
        assertTrue(cmd.contains("warn=0; "))
        assertTrue(cmd.contains("kernelsu module not loaded"))
        assertTrue(cmd.contains("warn=1"))
        assertTrue(cmd.contains("完成但仍有未达成项"))
        assertTrue(cmd.contains("exit 4"))
        /* exit 0 只能出现在 warn 判定之后的分支末尾：exit 4 必须先于它 */
        val tail = cmd.substringAfter("soft-reboot requested=")
        val i4 = tail.indexOf("exit 4")
        val i0 = tail.lastIndexOf("exit 0")
        assertTrue("tail 缺少 exit 4", i4 >= 0)
        assertTrue("tail 缺少收尾 exit 0", i0 >= 0)
        assertTrue("exit 4 必须早于末尾 exit 0", i4 < i0)
    }

    @Test
    fun `command is valid POSIX shell`() {
        val sh = java.io.File("/bin/sh")
        org.junit.Assume.assumeTrue(sh.canExecute())
        for (settings in listOf(ToolSettings(softReboot = true), ToolSettings(safeMode = true, softReboot = true))) {
            val script = java.io.File.createTempFile("uhidroot-cmd", ".sh").apply {
                writeText(command(settings))
                deleteOnExit()
            }
            val p = ProcessBuilder("/bin/sh", "-n", script.absolutePath).redirectErrorStream(true).start()
            val out = p.inputStream.bufferedReader().readText()
            p.waitFor()
            assertEquals("shell 语法错误: " + out, 0, p.exitValue())
        }
    }

    @Test
    fun `cpu pinning validates against online cpus`() {
        val outOfRange = runCatching {
            UarCommand.build("/data/app/x", ToolSettings(cpu = 16))
        }.exceptionOrNull()
        assertTrue(outOfRange is IllegalArgumentException)
        val offline = runCatching {
            UarCommand.build(
                "/data/app/x",
                ToolSettings(cpu = 9),
                onlineCpus = listOf(0, 1, 2, 3, 7),
            )
        }.exceptionOrNull()
        assertTrue(offline is IllegalArgumentException)
        val high = UarCommand.build(
            "/data/app/x",
            ToolSettings(cpu = 17),
            onlineCpus = (0..17).toList(),
        )
        assertTrue(high.contains("--cpu 17"))
    }

    @Test
    fun `command surfaces leftover guard module`() {
        /* 已上锁设备上 guard 没卸掉时，ksud/管理器可能被杀：必须变成可见的未达成项。 */
        val cmd = UarCommand.build("/data/local/tmp/stage", ToolSettings(), workDir = "/data/local/tmp/uhidroot")
        assertTrue(cmd.contains("/sys/module/oplus_secure_guard_new"))
        /* legacy 模块名是另一个路径：late-load.sh 两个都卸，检查也要覆盖。 */
        assertTrue(cmd.contains("/sys/module/oplus_secure_guard "))
        assertTrue(cmd.contains("guard 已卸载"))
    }

    @Test
    fun `spread window is passed through from settings`() {
        /* 参数页保存的"喷射时间窗"必须真的进入命令行：--spread <次数> <窗口>。 */
        val settings = ToolSettings(spreadCount = 4096, spreadWindowMs = 400)
        val cmd = UarCommand.build("/data/local/tmp/stage", settings)
        assertTrue(cmd.contains("--spread 4096 400"))
    }

}
