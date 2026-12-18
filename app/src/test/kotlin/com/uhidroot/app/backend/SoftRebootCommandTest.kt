package com.uhidroot.app.backend

import com.uhidroot.app.domain.model.ToolSettings
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 软重启走 App 侧、经 su 执行固定路径的 ksud（历史验证过的写法）。
 * 回归教训：曾改成"以 shell 身份探测 ksud 路径"，shell 对 /data/adb 无权限 → K 恒空，
 * ksud 从未被调用，只剩兜底分支，表现为自动软重启失效。
 */
class SoftRebootCommandTest {

    @Test
    fun `soft reboot uses fixed ksud path through su`() {
        val cmd = UarCommand.build("/data/app/x", ToolSettings(softReboot = true))
        assertTrue(cmd.contains("su -c \"\$c soft-reboot\""))
        assertTrue(cmd.contains("/data/adb/ksu/bin/ksud"))
        /* 不能再出现"shell 身份探测 ksud"的写法 */
        assertFalse(cmd.contains("[ -x \"\$c\" ]"))
    }

    @Test
    fun `soft reboot keeps ctl restart fallback and ignores stale flag`() {
        val cmd = UarCommand.build("/data/app/x", ToolSettings(softReboot = true))
        assertTrue(cmd.contains("ctl.restart zygote"))
        /* soft-reboot.flag 没有任何生产者，清理项已删除。 */
        assertFalse(cmd.contains("already issued by late-load"))
        assertFalse(cmd.contains("soft-reboot.flag"))
    }

    @Test
    fun `soft reboot block absent when disabled`() {
        val cmd = UarCommand.build("/data/app/x", ToolSettings(softReboot = false))
        assertFalse(cmd.contains("/data/adb/ksu/bin/ksud"))
        assertFalse(cmd.contains("ctl.restart zygote"))
    }

    @Test
    fun `cpu pinning is emitted`() {
        val cmd = UarCommand.build("/data/app/x", ToolSettings(cpu = 7))
        assertTrue(cmd.contains("--cpu 7"))
    }
}
