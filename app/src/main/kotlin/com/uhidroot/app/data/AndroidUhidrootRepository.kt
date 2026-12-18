package com.uhidroot.app.data

import android.annotation.SuppressLint
import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.provider.MediaStore
import com.uhidroot.app.backend.CalibRunner
import com.uhidroot.app.backend.CpuProbe
import com.uhidroot.app.backend.KernelFamily
import com.uhidroot.app.backend.TimeStamps
import com.uhidroot.app.backend.UarBackend
import com.uhidroot.app.backend.ProfileStore
import com.uhidroot.app.backend.ReleaseGate
import com.uhidroot.app.domain.model.KernelSnapshot
import com.uhidroot.app.domain.model.ManagerCandidate
import com.uhidroot.app.domain.model.ImportResult
import com.uhidroot.app.domain.model.ProfileEntry
import com.uhidroot.app.domain.model.ToolSettings
import com.uhidroot.app.domain.model.ParseImageResult
import com.uhidroot.app.domain.repository.UhidrootRepository
import com.uhidroot.app.shizuku.ShizukuExploitRunner
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.util.Locale

/** CVE-2026-143204 + CVE-2026-145930 执行链的仓库实现：设备状态、参数/配置档、镜像解析、Shizuku 执行。 */
class AndroidUhidrootRepository(context: Context) : UhidrootRepository {

    private val appContext = context.applicationContext
    private val store = ProfileStore(appContext)
    private val backend = UarBackend(appContext, store)
    private val calibRunner = CalibRunner(appContext)
    private val shizuku = ShizukuExploitRunner()

    /* ---- 设备 / 权限状态 ---- */

    override suspend fun snapshot(): KernelSnapshot = withContext(Dispatchers.IO) {
        val settings = store.settings()
        KernelSnapshot(
            deviceName = resolveDeviceName(),
            kernelRelease = System.getProperty("os.version", "unknown").orEmpty(),
            socName = resolveSocName(),
            safeModeEnabled = settings.safeMode,
            softRebootEnabled = settings.softReboot,
            shizukuStatus = shizuku.status(),
        )
    }

    override fun setSafeModeEnabled(enabled: Boolean) {
        store.setSafeModeEnabled(enabled)
    }

    override fun setSoftRebootEnabled(enabled: Boolean) {
        store.setSoftRebootEnabled(enabled)
    }


    override fun primeCore(): Int = CpuProbe.primeCore()

    override fun selectedManagerPackage(): String? = store.settings().managerPackage

    override fun setSelectedManagerPackage(pkg: String?) {
        store.setManagerPackage(pkg)
    }

    override suspend fun installedManagers(): List<ManagerCandidate> = withContext(Dispatchers.IO) {
        runCatching {
            ManagerScanner.scan(appContext.packageManager, appContext.packageName)
        }.getOrDefault(emptyList())
    }

    /* ---- 参数 / 配置档 ---- */

    override fun settings(): ToolSettings = store.settings()

    override fun updateSettings(values: Map<String, Long>): ToolSettings =
        store.updateGeneral(values)


    override suspend fun profiles(): List<ProfileEntry> = withContext(Dispatchers.IO) {
        store.entries()
    }

    override suspend fun activeProfileName(): String = withContext(Dispatchers.IO) {
        store.activeName()
    }

    /**
     * 生效档与本机内核是否一致（命中内置档、或用户档已与本机内核相同，都算一致）。
     * 旧实现只看"本机内核是否在索引里"，会把自带同内核档的用户误报成"执行会被拒绝"。
     */
    override fun activeProfileMatchesKernel(): Boolean {
        val running = System.getProperty("os.version") ?: ""
        val release = runCatching {
            org.json.JSONObject(store.activeText()).optString("release", "")
        }.getOrDefault("")
        return ReleaseGate.evaluate(running, release) == ReleaseGate.Verdict.OK
    }

    override fun builtinAvailable(): Boolean =
        store.builtinMatch(System.getProperty("os.version") ?: "") != null

    override fun builtinLabel(): String = store.activeSourceLabel()

    override suspend fun activeProfileText(): String = withContext(Dispatchers.IO) {
        store.activeText()
    }

    override suspend fun selectProfile(name: String) = withContext(Dispatchers.IO) {
        store.select(name)
    }

    override suspend fun importProfile(name: String, text: String): ImportResult =
        withContext(Dispatchers.IO) { store.import(name, text) }

    override suspend fun deleteProfile(name: String): Boolean = withContext(Dispatchers.IO) {
        store.delete(name)
    }

    override suspend fun renameProfile(oldName: String, newName: String): String? =
        withContext(Dispatchers.IO) {
            when (val result = store.rename(oldName, newName)) {
                is ImportResult.Ok -> result.name
                is ImportResult.Failed -> null
            }
        }

    override suspend fun exportProfile(name: String): String = withContext(Dispatchers.IO) {
        val text = store.profileText(name)
        if (text.isBlank()) throw IOException("cannot export " + name)
        publishProfile(name.substringBeforeLast('.'), text)
    }

    /** 写入 Downloads 并返回可分享的 content:// URI。 */
    private fun publishProfile(stem: String, document: String): String {
        val safe = stem.replace(Regex("[^A-Za-z0-9._-]"), "_").ifBlank { "profile" }
        val stamp = TimeStamps.fileStamp("yyyyMMdd-HHmm")
        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, "uhidroot-profile-" + safe + "-" + stamp + ".json")
            put(MediaStore.Downloads.MIME_TYPE, "application/json")
        }
        val uri = appContext.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            ?: throw IOException("cannot create download entry")
        appContext.contentResolver.openOutputStream(uri, "wt")?.use { output ->
            output.write(document.toByteArray(StandardCharsets.UTF_8))
        } ?: throw IOException("cannot open download entry")
        return uri.toString()
    }

    /* ---- boot.img / OTA ---- */

    override suspend fun parseBootImage(uri: String, onLog: (String) -> Unit): ParseImageResult =
        withContext(Dispatchers.IO) {
            val sink = parseLogSink(onLog)
            try {
                parseProfileCore(uri = uri, file = null, onLog = sink)
            } finally {
                sink.close()
            }
        }

    override suspend fun parseOtaUrl(url: String, onLog: (String) -> Unit): ParseImageResult =
        withContext(Dispatchers.IO) {
            val sink = parseLogSink(onLog)
            try {
                parseOtaUrlWithSink(url, sink)
            } finally {
                sink.close()
            }
        }

    private suspend fun parseOtaUrlWithSink(url: String, sink: ParseLogSink): ParseImageResult =
        withContext(Dispatchers.IO) {
            val workDir = File(appContext.cacheDir, "ota").apply { mkdirs() }
            val bootFile = try {
                com.uhidroot.app.data.ota.OtaPayloadExtractor.extractBoot(url, workDir, sink)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Throwable) {
                sink("<e> 下载失败：" + (error.message ?: error.javaClass.simpleName))
                return@withContext ParseImageResult(
                    ok = false,
                    name = null,
                    release = null,
                    problems = listOf(error.message ?: error.javaClass.simpleName),
                )
            }
            sink("<s> 已取得 boot 分区：" + bootFile.name + "（" + (bootFile.length() / 1048576) + " MB）")
            try {
                parseProfileCore(uri = null, file = bootFile, onLog = sink)
            } finally {
                runCatching { bootFile.delete() }
            }
        }

    private suspend fun parseProfileCore(
        uri: String?,
        file: File?,
        onLog: (String) -> Unit,
    ): ParseImageResult = withContext(Dispatchers.IO) {
        /* 模板：先用兜底档（仅当未提供 resolver 时使用）；拿到 release 后由 resolver 选同内核内置档
         * 或同家族模板（单遍，不再重算）。 */
        val fallbackTemplate = store.builtinText()
        /* L0 精确命中内置档；L1 退到同家族模板（templates/<family>.json）。 */
        val templateFor: (String) -> CalibRunner.TemplateSource? = { release ->
            store.builtinMatch(release)?.let { CalibRunner.TemplateSource(it.text, "内置档") }
                ?: store.familyTemplate(release)?.let { text ->
                    val fam = KernelFamily.of(release) ?: "?"
                    CalibRunner.TemplateSource(text, "家族模板 templates/" + fam + ".json")
                }
        }
        val outcome = try {
            if (file != null) calibRunner.run(file, fallbackTemplate, onLog, templateFor)
            else calibRunner.run(android.net.Uri.parse(requireNotNull(uri)), fallbackTemplate, onLog, templateFor)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Throwable) {
            onLog("<e> " + (error.message ?: error.javaClass.simpleName))
            return@withContext ParseImageResult(
                ok = false,
                name = null,
                release = null,
                problems = listOf(error.message ?: error.javaClass.simpleName),
            )
        }
        val json = outcome.json
        if (!outcome.ok || json == null) {
            return@withContext ParseImageResult(
                ok = false,
                name = null,
                release = outcome.release,
                problems = outcome.problems,
            )
        }
        val stamp = TimeStamps.fileStamp()
        val name = "parsed-" + outcome.release.replace(Regex("[^A-Za-z0-9._-]"), "_") + "-" + stamp + ".json"
        /* 自动启用的判据：解析出的内核 build 与本机运行内核一致，且本次推导用的就是同内核模板。
         * 旧实现要求索引里另有一个"已验证"标记（已移除）——同一 build 但未标该标记的档不会自动启用，
         * 而"别的 build 但标了该标记"的档反而会被自动启用（随后又被 ReleaseGate 拒绝）。
         * builtinForRelease != null 这一项必须保留：没有同内核内置档时用的是家族模板或兜底模板，
         * 偏移可能继承自别的 build，自动启用等于把错误常量直接用于真机。 */
        val builtinForRelease = store.builtinMatch(outcome.release)
        val runningRelease = System.getProperty("os.version") ?: ""
        val autoActivate = runningRelease.isNotEmpty() &&
            builtinForRelease != null &&
            outcome.release == runningRelease
        /* 未自动启用只有两种原因：该 build 没有内置档，或 build 与本机内核不一致。
         * （命中内置档时 resolver 必然用该档做模板，所以"模板不同"这一分支不可达，不再保留。） */
        val notActivatedReason = if (builtinForRelease == null) {
            "该 build 没有内置档，需手动确认"
        } else {
            "目标内核与本机内核不一致，需手动确认"
        }
        when (val result = store.import(name, json, outcome.meta)) {
            is ImportResult.Ok -> {
                /* 只有"模板内核 == 目标内核"（已验证）才自动启用；
                 * 跨内核生成的档一律等用户确认，避免把未验证的偏移直接用于真机。 */
                if (autoActivate) {
                    store.select(result.name)
                    onLog("<s> 已生成配置档并设为当前：" + result.name)
                } else {
                    onLog("<s> 已生成配置档：" + result.name + "（未自动启用：" + notActivatedReason + "）")
                    onLog("<i> 请到「加载配置」确认后手动加载")
                }
                ParseImageResult(
                    ok = true,
                    name = result.name,
                    release = outcome.release,
                    autoActivated = autoActivate,
                    problems = outcome.problems + if (autoActivate) emptyList()
                    else listOf("未自动启用：" + notActivatedReason),
                )
            }

            is ImportResult.Failed -> {
                onLog("<e> 保存失败：" + result.reason)
                ParseImageResult(
                    ok = false,
                    name = null,
                    release = outcome.release,
                    problems = listOf(result.reason),
                )
            }
        }
    }

    /** 解析日志同时写文件与 logcat（界面日志随进程消失，事后无法核对）。 */
    private fun parseLogSink(onLog: (String) -> Unit): ParseLogSink {
        val logger = com.uhidroot.app.backend.RunLogger.open(
            appContext.filesDir,
            "uhidroot-parse",
            "UHIDROOTPARSE",
            mirror = onLog,
        )
        return ParseLogSink(logger)
    }

    private class ParseLogSink(
        private val logger: com.uhidroot.app.backend.RunLogger,
    ) : (String) -> Unit {
        override fun invoke(line: String) = logger.line(line)
        fun close() = logger.close()
    }

    /* ---- 执行 / Shizuku ---- */

    override suspend fun runExploit(onLog: (String) -> Unit): Int = backend.run(onLog)

    override fun requestShizukuPermission() = shizuku.requestPermission()

    override fun setShizukuStatusListener(listener: (() -> Unit)?) = shizuku.setStatusListener(listener)

    override suspend fun readDocument(uri: String): String = withContext(Dispatchers.IO) {
        appContext.contentResolver.openInputStream(android.net.Uri.parse(uri))
            ?.bufferedReader()
            ?.use { it.readText() }
            ?: throw IOException("cannot open " + uri)
    }

    override fun close() {
        shizuku.close()
    }

    /* ---- 设备名 / SoC ---- */

    @SuppressLint("PrivateApi")
    private fun systemProperty(key: String): String = try {
        val properties = Class.forName("android.os.SystemProperties")
        properties.getMethod("get", String::class.java).invoke(null, key) as? String ?: ""
    } catch (_: Throwable) {
        ""
    }

    private fun validDeviceName(value: String?): String? =
        value?.trim()?.takeIf {
            it.isNotEmpty() && !it.contains("unknown", true) && !it.contains("null", true)
        }

    private fun resolveDeviceName(): String {
        val manufacturer = Build.MANUFACTURER.orEmpty()
        val marketName = when (manufacturer.lowercase(Locale.ROOT)) {
            "xiaomi" -> firstValidProperty("ro.product.marketname")
            "oppo", "oneplus", "realme", "oplus" -> {
                val cn = Locale.getDefault().country.equals("CN", true)
                firstValidProperty(
                    *(if (cn) {
                        arrayOf("ro.vendor.oplus.market.name", "ro.vendor.oplus.market.enname")
                    } else {
                        arrayOf("ro.vendor.oplus.market.enname", "ro.vendor.oplus.market.name")
                    }),
                )
            }

            "vivo" -> firstValidProperty("ro.vivo.market.name")
            "honor", "huawei" -> firstValidProperty("ro.config.marketing_name")
            "zte", "nubia" -> firstValidProperty("ro.vendor.product.ztename")
            else -> null
        }
        return marketName ?: listOfNotNull(
            manufacturer,
            Build.BRAND.orEmpty().takeIf { !it.equals(manufacturer, true) },
            Build.MODEL.orEmpty(),
        ).filter { it.isNotBlank() }.joinToString(" ")
    }

    private fun resolveSocName(): String = listOf(
        systemProperty("ro.soc.manufacturer"),
        systemProperty("ro.soc.model"),
    ).mapNotNull(::validDeviceName).joinToString(" ").ifBlank { "unknown" }

    private fun firstValidProperty(vararg keys: String): String? =
        keys.asSequence().firstNotNullOfOrNull { validDeviceName(systemProperty(it)) }
}
