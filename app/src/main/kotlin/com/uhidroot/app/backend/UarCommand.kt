package com.uhidroot.app.backend

import com.uhidroot.app.BuildConfig

import com.uhidroot.app.domain.model.ToolFields
import com.uhidroot.app.domain.model.ToolSettings

/**
 * 纯函数命令拼装：不碰 Android，可脱离设备做单元测试。
 *
 * 新执行链（CVE-2026-143204 + CVE-2026-145930）：
 *  1. UAR（RebirthRoot）完成 Stage A/B：KASLR/cred 泄露 → 清 CAP 与 SELinux enforcing；
 *  2. Dirty Wrap 通过 kTLS 页缓存写改 `/system/lib64/libbase.so`，在 init 域拿到 uid 0
 *     并执行交接脚本；失败时回退到 RebirthRoot 的 ptrace 注入 root_payload；
 *  3. 拿到 uid 0 后执行 late-load.sh（卸载 guard → ksud late-load → su 就绪）。
 *
 * 纪律：
 *  - 所有路径与包名都过单引号转义（[quote]），包名另有白名单校验；
 *  - 前置拷贝全部用 &&，失败即中止，绝不带着旧 tool 继续跑；
 *  - 保留 ./tool 的真实退出码并原样向上传递，不再被末尾 echo 覆盖为 0；
 *  - 安全模式在 ./tool 结束后直接退出，不拉起管理器、不等 su、不软重启。
 */
object UarCommand {

    const val WORK_DIR = "/data/local/tmp/uhidroot"
    const val DEFAULT_MANAGER = "me.weishu.kernelsu"

    private val PACKAGE_NAME = Regex("^[A-Za-z0-9._]+$")

    fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"

    fun validPackage(value: String): Boolean = PACKAGE_NAME.matches(value)

    fun build(
        stageDir: String,
        settings: ToolSettings,
        workDir: String = WORK_DIR,
        onlineCpus: List<Int> = emptyList(),
    ): String {
        val manager = settings.managerPackage?.takeIf { it.isNotBlank() } ?: DEFAULT_MANAGER
        require(validPackage(manager)) { "非法管理器包名：" + manager }
        if (settings.cpu >= 0) {
            val allowed = if (onlineCpus.isNotEmpty()) onlineCpus else (0..ToolFields.CPU_MAX).toList()
            require(settings.cpu in allowed) {
                "非法 CPU 核：" + settings.cpu + "（在线 CPU：" + allowed.joinToString(",") + "）"
            }
        }
        val spray = settings.spray.coerceIn(256, 65_536)
        val spread = settings.spreadCount.coerceIn(32, 65_536)
        val window = settings.spreadWindowMs.coerceIn(8, 4_096)
        val w = quote(workDir)
        val b = quote(stageDir)

        val sb = StringBuilder(1_024)
        sb.append("mkdir -p ").append(w).append(" || { echo \"[fail] mkdir\"; exit 1; }")
        /* 上一次失败可能留下驻留 holder 进程（占住内核侧槽位）。它映射着 <workDir>/tool，
         * 直接 cp 会 ETXTBSY。只做 unlink：路径消失后 cp 创建新 inode，驻留进程继续用旧 inode。
         * 不要 kill 驻留进程——踩悬空指针会导致内核 panic。 */
        sb.append("; rm -f ").append(w).append("/tool ").append(w).append("/late-load.sh ")
            .append(w).append("/root_payload")
        sb.append("; rm -f ").append(w).append("/late-load.txt.manager-started")
        sb.append("; rm -f ").append(w).append("/reclaim-calib")
        sb.append("; rm -f ").append(w).append("/ROOTED_FLAG ").append(w).append("/PAYLOAD_PID ").append(w).append("/.dw_fired")
        sb.append("; rm -rf /data/local/tmp/uhidroot-ksud.* /data/local/tmp/ksud.* 2>/dev/null || true")
        sb.append(" && cp ").append(b).append("/tool ").append(w).append("/tool")
        sb.append(" && cp ").append(b).append("/profile.json ").append(w).append("/profile.json")
        sb.append(" && cp ").append(b).append("/late-load.sh ").append(w).append("/late-load.sh")
        sb.append(" && cp ").append(b).append("/root_payload ").append(w).append("/root_payload")
        sb.append(" && chmod 755 ").append(w).append("/tool ").append(w).append("/late-load.sh ")
            .append(w).append("/root_payload")
        sb.append(" && cd ").append(w)
        sb.append(" || { echo \"[fail] stage\"; exit 1; }")
        sb.append(" ; [ -x ").append(w).append("/tool ] && [ -r ").append(w)
            .append("/profile.json ] && [ -r ").append(w).append("/late-load.sh ] && [ -r ")
            .append(w).append("/root_payload ]")
        sb.append(" || { echo \"[fail] stage files missing or unreadable\"; exit 1; }")
        sb.append(" ; { echo \"UHIDROOT run-start\" > /dev/kmsg; } 2>/dev/null")
        sb.append(" ; ( n=0; while [ \$n -lt 40 ]; do sleep 3; n=\$((n+3)); ")
        sb.append("echo \"UHIDROOT alive \${n}s\" > /dev/kmsg 2>/dev/null; done ) >/dev/null 2>&1 & ")
        sb.append("echo \$! > ").append(w).append("/watchdog.pid")
        sb.append(" ; UHIDROOT_SPRAY_UDP=1 UHIDROOT_KEEP_PERMISSIVE=1")
        sb.append(" UHIDROOT_MGR_PKG=").append(quote(manager))
        sb.append(" UHIDROOT_ROOT_PAYLOAD=").append(quote(workDir + "/root_payload"))
        sb.append(" UHIDROOT_MARKER_PATH=").append(quote(workDir + "/ROOTED_FLAG"))
        sb.append(" UHIDROOT_RUNMETA=\"ver=")
            .append(BuildConfig.VERSION_NAME)
            .append("(")
            .append(BuildConfig.VERSION_CODE)
            .append(") prof=\$(sha256sum profile.json 2>/dev/null | cut -c1-8)\"")
        if (settings.safeMode) {
            sb.append(" UHIDROOT_SHELL_CMD=").append(quote("id; getenforce"))
        } else {
            sb.append(" UHIDROOT_SHELL_CMD=").append(quote("OUT=" + quote(workDir + "/late-load.txt") + " sh " + workDir + "/late-load.sh"))
        }
        sb.append(" ./tool --mode=combined --force-fire")
        sb.append(" --spray ").append(spray)
        sb.append(" --spread ").append(spread).append(' ').append(window)
        if (settings.cpu >= 0) sb.append(" --cpu ").append(settings.cpu)
        sb.append(" --profile ./profile.json")
        sb.append(" --workdir ").append(w)
        sb.append(" --root-method combined")
        sb.append("; rc=\$?; echo \"[done] tool rc=\$rc\"; ")
        sb.append("wp=\$(cat ").append(w).append("/watchdog.pid 2>/dev/null); ")
        sb.append("case \"\$wp\" in ''|*[!0-9]*) ;; *) kill \"\$wp\" 2>/dev/null ;; esac; ")
        sb.append("rm -f ").append(w).append("/watchdog.pid ").append(w).append("/PAYLOAD_PID 2>/dev/null; ")
        sb.append("rm -rf /data/local/tmp/uhidroot-ksud.* /data/local/tmp/ksud.* 2>/dev/null || true; ")
        sb.append("{ echo \"UHIDROOT tool-exit rc=\$rc\" > /dev/kmsg; } 2>/dev/null; ")
        sb.append("ctx=\$(cat /proc/self/attr/current 2>/dev/null); ")
        sb.append("se=\$(cat /sys/fs/selinux/enforce 2>/dev/null); ")
        sb.append("echo \"[sel] enforce=\${se:-?} ctx=\${ctx:-?}\"; warn=0; ")
        sb.append("if [ \"\${se:-1}\" = 0 ]; then ")
        sb.append("echo \"[i] SELinux 当前为 Permissive（UAR + late-load 需要，重启后恢复 Enforcing）\"; fi; ")
        sb.append("tlog=").append(w).append("/tool.log; ")
        sb.append("if [ -r \"\$tlog\" ]; then ")
        sb.append("rs=\$(grep -a -n 'run ts=' \"\$tlog\" 2>/dev/null | tail -1 | cut -d: -f1); ")
        sb.append("[ -n \"\$rs\" ] || rs=1; ")
        sb.append("if tail -n +\"\$rs\" \"\$tlog\" 2>/dev/null | grep -qE 'initialized still 0|head restore failed|head restore missed|enforcing left 0|enforcing left at 0|selinux restore failed'; then ")
        sb.append("echo \"[warn] SELinux 上下文异常：tool.log 记录 enforcing/initialized 恢复失败，请立即重启手机，否则系统会逐渐卡死\"; warn=1; ")
        sb.append("elif tail -n +\"\$rs\" \"\$tlog\" 2>/dev/null | grep -q 'armed failure:'; then ")
        sb.append("echo \"[warn] SELinux 上下文异常：tool 以 armed failure 退出（详见 tool.log）；若系统异常请立即重启手机\"; warn=1; ")
        sb.append("fi; ")
        sb.append("else echo \"[warn] SELinux 上下文异常：未找到 tool.log，无法确认实际状态\"; warn=1; fi; ")
        if (!settings.safeMode) {
            sb.append("ll=").append(w).append("/late-load.txt; ")
            sb.append("if [ -r \"\$ll\" ]; then ")
            sb.append("llattr=\$(grep -a -o 'attr=[^ ]*' \"\$ll\" 2>/dev/null | tail -1 | cut -d= -f2); ")
            sb.append("case \"\$llattr\" in u:r:kernel:*|u:object_r:*) ")
            sb.append("echo \"[warn] SELinux 上下文异常（late-load.txt attr=\${llattr:-空}）：本 boot 的 selinux_state 可能未恢复(initialized=0)，请立即重启手机，否则系统会逐渐卡死\"; warn=1;; ")
            sb.append("u:*) ;; ")
            sb.append("*) echo \"[warn] SELinux 上下文异常（late-load.txt attr=\${llattr:-空}）：本 boot 的 selinux_state 可能未恢复(initialized=0)，请立即重启手机，否则系统会逐渐卡死\"; warn=1;; esac; ")
            sb.append("else echo \"[warn] SELinux 上下文异常：未找到 late-load.txt，无法确认提权后 SELinux 状态\"; warn=1; fi; ")
        }
        sb.append("h=''; for p in \$(pidof tool 2>/dev/null); do ")
        sb.append("[ \"\$(readlink /proc/\$p/exe 2>/dev/null)\" = \"").append(workDir).append("/tool\" ] && h=\"\$h \$p\"; done; ")
        sb.append("if [ -n \"\$h\" ]; then echo \"[warn] 驻留进程仍在(\$h)：请重启手机后再试，不要直接重试\"; fi; ")

        sb.append("if [ \"\$rc\" -ne 0 ]; then echo \"[fail] exploit exited rc=\$rc\"; exit \"\$rc\"; fi; ")
        sb.append("if [ -d /sys/module/oplus_secure_guard_new ] || [ -d /sys/module/oplus_secure_guard ]; then ")
        sb.append("echo \"[warn] oplus_secure_guard 仍在（已上锁设备上可能杀掉后续进程）\"; warn=1; ")
        sb.append("else echo \"[done] guard 已卸载\"; fi; ")

        if (settings.safeMode) {
            sb.append("if [ \"\$warn\" -ne 0 ]; then echo \"[warn] safe mode: 完成但存在未达成项\"; exit 4; fi; ")
            sb.append("echo \"[done] safe mode: manager handover skipped\"; exit 0")
            return sb.toString()
        }

        sb.append("if [ -f ").append(w).append("/late-load.txt.manager-started ]; then echo \"[done] manager restarted by ksud late-load\"; else ")
        sb.append("monkey -p ").append(quote(manager))
        sb.append(" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1")
        sb.append(" || am start -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -p ")
        sb.append(quote(manager)).append(" >/dev/null 2>&1; fi; ")
        sb.append("k=\$(grep -c ^kernelsu /proc/modules); ")
        sb.append("if [ \"\$k\" -eq 0 ]; then echo \"[warn] kernelsu module not loaded\"; warn=1; ")
        sb.append("else echo \"[done] kernelsu=\$k\"; fi; ")
        sb.append("n=0; while [ \$n -lt 25 ] && [ ! -x /system/bin/su ]; do sleep 1; n=\$((n+1)); done; ")
        sb.append("if [ -x /system/bin/su ]; then echo \"[done] su ready\"; ")
        sb.append("else echo \"[warn] su 未就绪：若管理器里开启了「限制 shell」(shell_su_adb_only)，可能是误报\"; warn=1; fi; ")
        if (settings.softReboot) {
            sb.append("if [ -x /system/bin/su ]; then ")
            sb.append("sbrc=127; K=''; ")
            sb.append("for c in /data/adb/ksu/bin/ksud /data/adb/ksud; do ")
            sb.append("su -c \"\$c soft-reboot\" >/dev/null 2>&1; sbrc=\$?; ")
            sb.append("[ \"\$sbrc\" -eq 0 ] && { K=\$c; break; }; done; ")
            sb.append("if [ \"\$sbrc\" -eq 0 ]; then echo \"[done] soft-reboot rc=0 via \$K\"; ")
            sb.append("else echo \"[warn] ksud soft-reboot failed rc=\$sbrc; fallback ctl.restart zygote\"; ")
            sb.append("su -c 'setprop ctl.restart zygote'; zrc=\$?; ")
            sb.append("if [ \"\$zrc\" -eq 0 ]; then echo \"[done] soft-reboot via ctl.restart zygote\"; ")
            sb.append("else echo \"[warn] ctl.restart zygote rc=\$zrc\"; warn=1; fi; fi; ")
            sb.append("fi; ")
        }
        sb.append("echo \"[done] soft-reboot requested=").append(settings.softReboot).append("\"; ")
        /* L4：收尾删除 stage 目录副本（tool/root_payload/late-load.sh/profile.json），
         * exploit 二进制与偏移档不留在设备磁盘上。失败不遮主结果，仅提示。 */
        sb.append("if rm -rf ").append(quote(stageDir)).append(" 2>/dev/null; then ")
        sb.append("echo \"[done] stage 已清理\"; ")
        sb.append("else echo \"[warn] stage 清理失败（").append(stageDir).append(" 仍存在）\"; warn=1; fi; ")
        sb.append("if [ \"\$warn\" -ne 0 ]; then echo \"[warn] 完成但仍有未达成项（退出码=4）\"; exit 4; fi; ")
        sb.append("exit 0")
        return sb.toString()
    }
}
