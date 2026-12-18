package com.uhidroot.app.backend

import android.content.Context
import com.uhidroot.app.domain.model.ShizukuStatus
import com.uhidroot.app.shizuku.ShizukuAccess
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withContext
import moe.shizuku.server.IShizukuService
import rikka.shizuku.Shizuku
import java.io.BufferedReader
import java.io.File
import java.io.InputStream
import java.io.InputStreamReader

/**
 * 本项目后端：把 assets 里的 tool / profile.json / late-load.sh / root_payload
 * 送到设备工作目录，以 shell 身份（Shizuku）执行「UAR + Dirty Wrap 拿临时 root
 * → 加载 root 管理器模块」整条流程，并把输出实时转成日志行。
 */
class UarBackend(
    private val context: Context,
    private val store: ProfileStore,
) {

    enum class Status { READY, NOT_RUNNING, NO_PERMISSION }

    private val workDir = UarCommand.WORK_DIR

    fun status(): Status = when (ShizukuAccess.status()) {
        ShizukuStatus.READY -> Status.READY
        ShizukuStatus.PERMISSION_REQUIRED -> Status.NO_PERMISSION
        else -> Status.NOT_RUNNING
    }

    /**
     * 资源暂存：优先写 App 外部私有目录（shell 可读）；拿不到（刚重启未解锁、存储未挂载、
     * 多用户/隔离存储异常等）时，退化为经 Shizuku 把字节流直接写进 /data/local/tmp。
     *
     * filesDir 是 0700 的应用私有目录，Shizuku 的 shell（uid 2000）读不到，不能作为暂存位置。
     */
    private fun stage(onLog: (String) -> Unit, svc: IShizukuService): String? {
        val dir = context.getExternalFilesDir(null)
        if (dir != null && (dir.exists() || dir.mkdirs())) {
            if (stageToExternal(dir, onLog)) return dir.absolutePath
            onLog("<w> 外部私有目录写入失败，改用 /data/local/tmp 暂存")
        } else {
            onLog("<w> 外部私有目录不可用（storage=" +
                runCatching { android.os.Environment.getExternalStorageState() }.getOrDefault("?") +
                "），改用 /data/local/tmp 暂存")
        }
        return stageViaShell(svc, onLog)
    }

    private fun stageToExternal(dir: File, onLog: (String) -> Unit): Boolean {
        for (name in ASSETS) {
            val out = File(dir, name)
            val ok = runCatching {
                context.assets.open(name).use { input ->
                    out.outputStream().use { output -> input.copyTo(output) }
                }
                out.setReadable(true, false)
                out.setExecutable(true, false)
            }.isSuccess
            if (!ok) {
                onLog("<s> error: 无法写入暂存文件 " + name)
                return false
            }
        }
        val activeText = store.activeText()
        if (activeText.isBlank()) {
            onLog("<s> error: 当前配置档为空")
            return false
        }
        val ok = runCatching { File(dir, "profile.json").writeText(activeText) }.isSuccess
        if (!ok) {
            onLog("<s> error: 无法写入 profile.json")
            return false
        }
        logProfile(activeText, onLog)
        return true
    }

    /** 经 Shizuku 的 shell 把资源流式写进 WORK_DIR/.stage，完全不依赖外部存储。 */
    private fun stageViaShell(svc: IShizukuService, onLog: (String) -> Unit): String? {
        val dir = UarCommand.WORK_DIR + "/.stage"
        for (name in ASSETS) {
            val bytes = runCatching { context.assets.open(name).use { it.readBytes() } }.getOrNull()
            if (bytes == null) {
                onLog("<s> error: 无法读取内置资源 " + name)
                return null
            }
            val mode = if (name == "tool" || name == "root_payload" || name.endsWith(".sh")) "755" else "644"
            val cmd = "mkdir -p " + dir + " && cat > " + dir + "/" + name +
                " && chmod " + mode + " " + dir + "/" + name
            val ok = runCatching {
                val process = svc.newProcess(arrayOf("/system/bin/sh", "-c", cmd), null, null)
                android.os.ParcelFileDescriptor.AutoCloseOutputStream(process.outputStream).use { it.write(bytes) }
                process.waitFor() == 0
            }.getOrDefault(false)
            if (!ok) {
                onLog("<s> error: 无法经 shell 暂存 " + name)
                return null
            }
        }
        val activeText = store.activeText()
        if (activeText.isBlank()) {
            onLog("<s> error: 当前配置档为空")
            return null
        }
        val cmd = "mkdir -p " + dir + " && cat > " + dir + "/profile.json" +
            " && chmod 644 " + dir + "/profile.json"
        val ok = runCatching {
            val process = svc.newProcess(arrayOf("/system/bin/sh", "-c", cmd), null, null)
            android.os.ParcelFileDescriptor.AutoCloseOutputStream(process.outputStream).use { it.write(activeText.toByteArray()) }
            process.waitFor() == 0
        }.getOrDefault(false)
        if (!ok) {
            onLog("<s> error: 无法经 shell 暂存 profile.json")
            return null
        }
        logProfile(activeText, onLog)
        return dir
    }

    private fun logProfile(activeText: String, onLog: (String) -> Unit) {
        val release = runCatching {
            org.json.JSONObject(activeText).optString("release", "?")
        }.getOrDefault("?")
        val digest = java.security.MessageDigest.getInstance("SHA-256")
            .digest(activeText.toByteArray())
            .take(4)
            .joinToString("") { "%02x".format(it) }
        onLog("<s> 配置档：" + store.activeName())
        onLog("<s>   内核：" + release + "  sha256:" + digest + "  " + activeText.length + " 字节")
    }

    suspend fun run(uiLog: (String) -> Unit): Int = withContext(Dispatchers.IO) {
        val stamp = TimeStamps.fileStamp()
        val logger = RunLogger.open(context.filesDir, "uhidroot-run", "UHIDROOT", mirror = uiLog)
        val onLog = logger::line
        try {
            onLog("<b> 开始 " + stamp)
            when (status()) {
                Status.NOT_RUNNING -> {
                    val uid = ShizukuAccess.serverUid()
                    if (uid >= 0 && uid != 2000) {
                        onLog("<s> error: Shizuku 需以 shell 身份运行（当前 uid=" + uid + "）")
                    } else {
                        onLog("<s> error: Shizuku 未运行，请先启动 Shizuku")
                    }
                    return@withContext 1
                }

                Status.NO_PERMISSION -> {
                    onLog("<s> error: 未获得 Shizuku 授权")
                    return@withContext 1
                }

                Status.READY -> Unit
            }
            /* 刚开机时系统分配密集，UAR 时序容易错位；与 RebirthRoot 的 120s 建议对齐。 */
            val uptimeSec = android.os.SystemClock.elapsedRealtime() / 1000L
            if (uptimeSec < 90L) {
                onLog("<s> error: 系统启动仅 " + uptimeSec + " 秒，请等 2 分钟后再执行")
                onLog("<i> 刚开机时系统分配密集、时序容易错位，失败率明显偏高，建议等系统稳定后再试")
                return@withContext 2
            }
            if (uptimeSec < 180L) {
                onLog("<w> 提示：已启动 " + uptimeSec + " 秒，系统仍偏忙；失败请稍后重试")
            }

            val runningRelease = System.getProperty("os.version") ?: ""
            val profileRelease = runCatching {
                org.json.JSONObject(store.activeText()).optString("release", "")
            }.getOrDefault("")
            if (ReleaseGate.evaluate(runningRelease, profileRelease) == ReleaseGate.Verdict.MISMATCH) {
                onLog("<s> error: 当前配置档对应内核：" + profileRelease)
                onLog("<s> error: 本机内核是 " + runningRelease + "，两者不一致，已拒绝执行")
                onLog("<i> 请用「解析镜像」生成本机内核的档，或在「加载配置」里切换到正确档")
                return@withContext 3
            }

            if (!KernelFamily.isValidated(runningRelease)) {
                val fam = KernelFamily.of(runningRelease) ?: "未知"
                onLog("<s> error: 内核系列 " + fam + " 未经真机验证，已阻止执行")
                onLog("<i> 当前支持的系列：" + KernelFamily.VALIDATED.joinToString(" / "))
                return@withContext 5
            }

            if (!KernelFamily.isVulnerable(runningRelease)) {
                onLog("<s> error: 本机内核已修复 CVE-2026-143204 / CVE-2026-145930，无法利用")
                onLog("<i> 修复版本：6.6.165 / 6.12.122 / 6.18.68 及以上")
                return@withContext 6
            }

            val svc = runCatching { IShizukuService.Stub.asInterface(Shizuku.getBinder()) }
                .getOrNull()
            if (svc == null) {
                onLog("<s> error: Shizuku binder 为空")
                return@withContext 1
            }
            val base = stage(onLog, svc)
            if (base == null) {
                onLog("<s> error: 暂存目录不可写（外部目录与 /data/local/tmp 均失败）")
                return@withContext 1
            }
            onLog("<i> 配置档来源：" + store.activeSourceLabel())
            onLog("<b> 开始：UAR（CVE-2026-143204）+ Dirty Wrap（CVE-2026-145930）临时 root")
            val raw = store.settings()
            val autoCore = runCatching { CpuProbe.primeCore() }.getOrDefault(0)
            val settings = if (raw.cpu >= 0) raw else raw.copy(cpu = autoCore)
            onLog("<i> CPU 绑定：" + CpuProbe.label(settings.cpu) +
                (if (raw.cpu >= 0) "（手动指定）" else "（自动·最高频簇）"))
            val onlineCpus = runCatching { CpuProbe.onlineCpus() }.getOrDefault(emptyList())
            val command = runCatching { UarCommand.build(base, settings, onlineCpus = onlineCpus) }
                .getOrElse { error ->
                    onLog("<s> error: 命令参数非法：" + (error.message ?: "未知错误"))
                    return@withContext 1
                }
            onLog("<b> 执行：" + command.substringAfter("cd " + workDir + " && ", command).take(260))
            val process = runCatching {
                svc.newProcess(arrayOf("/system/bin/sh", "-c", command), null, null)
            }.getOrElse { error ->
                onLog("<s> error: 启动进程失败: " + error.message)
                return@withContext 1
            }
            if (process == null) {
                onLog("<s> error: newProcess 返回空")
                return@withContext 1
            }
            val out = Thread(
                {
                    pump(
                        android.os.ParcelFileDescriptor.AutoCloseInputStream(process.inputStream),
                        onLog,
                    )
                },
                "uar-out",
            ).apply {
                isDaemon = true
                start()
            }
            val err = Thread(
                {
                    pump(
                        android.os.ParcelFileDescriptor.AutoCloseInputStream(process.errorStream),
                        onLog,
                    )
                },
                "uar-err",
            ).apply {
                isDaemon = true
                start()
            }
            val code = try {
                runInterruptible { process.waitFor() }
            } catch (cancelled: CancellationException) {
                runCatching { process.destroy() }
                throw cancelled
            } finally {
                out.join(2_000)
                err.join(2_000)
                runCatching { process.destroy() }
            }
            when (code) {
                0 -> onLog("<b> 完成")
                4 -> onLog("<w> 完成，但存在未达成项（见上方 [warn] 行）")
                else -> onLog("<s> 结束，退出码=" + code)
            }
            code
        } finally {
            logger.close()
        }
    }

    private fun pump(stream: InputStream?, onLog: (String) -> Unit) {
        if (stream == null) return
        runCatching {
            BufferedReader(InputStreamReader(stream)).use { reader ->
                while (true) {
                    val line = reader.readLine() ?: break
                    onLog(line)
                }
            }
        }
    }

    private companion object {
        /** profile.json 由选中的配置档内容动态写入，不在此列。 */
        val ASSETS = listOf("tool", "late-load.sh", "root_payload")
    }
}
