package com.uhidroot.app.backend

import com.uhidroot.app.domain.model.ToolSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 命令拼装的历史回归防线：
 *  1. 已移除的 skip-setcon 路径不得回归（停在 SECINITSID_KERNEL 会产出 unlabeled 文件）；
 *  2. /dev/kmsg 面包屑 + 看门狗（硬复位后仍能知道活到第几秒）；
 *  3. 收尾的 SELinux 自检（armed failure 不恢复 initialized，必须提示用户重启）。
 */
class CommandGuardTest {

    /** 跳过 setcon 的开关已移除：它会让 shell 停在 SECINITSID_KERNEL，
     *  在 kernel 域创建的文件会落成 unlabeled（曾导致拨号闪退）。 */
    @Test
    fun `skip setcon is gone for good`() {
        val cmd = UarCommand.build("/data/app/x", ToolSettings())
        assertFalse(cmd.contains("UHIDROOT_SKIP_SETCON"))
    }

    /** 模式固定为 real_cred；tracefs / no-tracefs 分支不得再被拼进命令。 */
    @Test
    fun `mode is fixed to combined`() {
        val cmd = UarCommand.build("/data/app/x", ToolSettings())
        assertTrue(cmd.contains("--mode=combined"))
        assertFalse(cmd.contains("tracefs"))
        assertFalse(cmd.contains("no-tracefs"))
    }

    /** 正式版已完整剔除 prerelease 的 Download 日志导出。 */
    @Test
    fun `download log export is gone`() {
        val cmd = UarCommand.build("/data/app/x", ToolSettings())
        assertFalse(cmd.contains("/sdcard/Download"))
        assertFalse(cmd.contains("[log] 已导出"))
    }

    /** M1：payload pid 文件必须在前置与收尾两条清理链里，否则旧 pid 跨运行残留会被误杀。 */
    @Test
    fun `payload pid file is cleaned before and after the run`() {
        val cmd = UarCommand.build("/data/app/x", ToolSettings())
        assertTrue(cmd.contains("rm -f '/data/local/tmp/uhidroot'/ROOTED_FLAG '/data/local/tmp/uhidroot'/PAYLOAD_PID"))
        assertTrue(cmd.contains("rm -f '/data/local/tmp/uhidroot'/watchdog.pid '/data/local/tmp/uhidroot'/PAYLOAD_PID 2>/dev/null; "))
    }

    @Test
    fun `kmsg breadcrumbs suppress redirection errors and su warning is not duplicated`() {
        val cmd = UarCommand.build("/data/app/x", ToolSettings(softReboot = true))
        assertTrue(cmd.contains("{ echo \"UHIDROOT run-start\" > /dev/kmsg; } 2>/dev/null"))
        assertTrue(cmd.contains("{ echo \"UHIDROOT tool-exit rc=\$rc\" > /dev/kmsg; } 2>/dev/null"))
        assertFalse(cmd.contains("\"UHIDROOT run-start\" > /dev/kmsg 2>/dev/null"))
        assertFalse(cmd.contains("\"UHIDROOT tool-exit rc=\$rc\" > /dev/kmsg 2>/dev/null"))
        assertTrue(cmd.contains("\"UHIDROOT alive \${n}s\" > /dev/kmsg 2>/dev/null"))
        assertEquals(1, Regex("su 未就绪").findAll(cmd).count())
    }

    @Test
    fun `breadcrumbs and watchdog are always present`() {
        val cmd = UarCommand.build("/data/app/x", ToolSettings())
        assertTrue(cmd.contains("UHIDROOT run-start"))
        /* U9：pid 文件从共享的 /tmp 移到 tool 自己的 workdir，避免被别的进程
         * 覆盖后 kill 到别人的进程。断言跟着改，但仍然要求"看门狗 pid 文件
         * 必须在 workdir 下"——放回 /tmp 就等于把 U9 修的问题放回来。 */
        assertTrue(cmd.contains("/watchdog.pid"))
        assertFalse(cmd.contains("/tmp/uhidroot-watchdog.pid"))
        assertTrue(cmd.contains("UHIDROOT alive"))
        assertTrue(cmd.contains("UHIDROOT tool-exit rc="))
    }

    @Test
    fun `selinux self check runs after the tool`() {
        val cmd = UarCommand.build("/data/app/x", ToolSettings())
        assertTrue(cmd.contains("/proc/self/attr/current"))
        assertTrue(cmd.contains("SELinux 上下文异常"))
        /* 真实状态来自 tool.log / late-load.txt，而不是外层 shell 的 attr/current。 */
        assertTrue(cmd.contains("tool.log"))
        assertTrue(cmd.contains("late-load.txt"))
        assertTrue(cmd.contains("run ts="))
        assertTrue(cmd.contains("initialized still 0"))
        assertTrue(cmd.contains("llattr="))
        // 自检必须早于"退出码透传"，否则失败路径上看不到提示
        assertTrue(cmd.indexOf("SELinux 上下文异常") < cmd.indexOf("[fail] exploit exited rc="))
    }

    @Test
    fun `safe mode selinux self check does not require late load`() {
        val cmd = UarCommand.build("/data/app/x", ToolSettings(safeMode = true))
        assertTrue(cmd.contains("tool.log"))
        assertFalse(cmd.contains("未找到 late-load.txt"))
        assertFalse(cmd.contains("llattr="))
    }
}
