package com.uhidroot.app.backend

import android.content.Context
import com.uhidroot.app.calib.UarCalib
import com.uhidroot.app.domain.model.ToolFields
import com.uhidroot.app.domain.model.ImportResult
import com.uhidroot.app.domain.model.ProfileEntry
import com.uhidroot.app.domain.model.ToolSettings
import org.json.JSONObject
import java.io.File

/**
 * 参数与配置档的存储：参数放 SharedPreferences，配置档放 filesDir/profiles/。
 * 内置档来自 assets/profiles/index.json 索引及对应文件（assets/profile.json 是未命中时的兜底模板），
 * 导入档为用户粘贴或导入的 JSON。
 */
class ProfileStore(context: Context) {

    private val app = context.applicationContext
    private val prefs = app.getSharedPreferences("uhidroot_prefs", Context.MODE_PRIVATE)
    private val dir = File(app.filesDir, "profiles").apply { mkdirs() }

    /** 所有设置读写共用同一把锁：防止整份设置回写覆盖刚切换的开关。 */
    private val settingsLock = Any()

    /** 内存快照：避免 UI 主线程每次读取/保存都再读 SharedPreferences；写入后同步更新。 */
    private var cachedSettings: ToolSettings? = null

    /** active_profile 的检查、回退与选择共用一把锁，避免回退覆盖刚做出的选择。 */
    private val activeLock = Any()

    init {
        /* 旧版本遗留的键（已不再使用）：一次性清掉，避免配置文件里残留无效项。 */
        val stale = listOf("kill_holder", "cpu", "panic_off", "mode", "allow_unvalidated")
        if (stale.any { prefs.contains(it) }) {
            prefs.edit().apply { stale.forEach { remove(it) } }.apply()
        }
    }

    fun settings(): ToolSettings = synchronized(settingsLock) { readSettingsLocked() }

    private fun readSettingsLocked(): ToolSettings {
        cachedSettings?.let { return it }
        val loaded = ToolSettings(
            spray = prefs.getInt("spray", 4096),
            spreadCount = prefs.getInt("spread_count", 4096),
            spreadWindowMs = prefs.getInt("spread_window", 300),
            cpu = prefs.getInt("exec_cpu", -1),
            safeMode = prefs.getBoolean("safe_mode", false),
            softReboot = prefs.getBoolean("soft_reboot", false),
            managerPackage = prefs.getString("manager_pkg", null)?.takeIf { it.isNotBlank() },
        )
        cachedSettings = loaded
        return loaded
    }

    private fun writeSettingsLocked(value: ToolSettings) {
        cachedSettings = value
        prefs.edit()
            .putInt("spray", value.spray)
            .putInt("spread_count", value.spreadCount)
            .putInt("spread_window", value.spreadWindowMs)
            .putInt("exec_cpu", value.cpu)
            .putBoolean("safe_mode", value.safeMode)
            .putBoolean("soft_reboot", value.softReboot)
            .putString("manager_pkg", value.managerPackage)
            .apply()
    }

    /**
     * 原子读-改-写：同一把锁覆盖整个事务，调用方只能修改自己关心的字段。
     * 这是参数、开关、恢复默认共用的唯一写入入口。
     */
    fun updateSettings(transform: (ToolSettings) -> ToolSettings): ToolSettings =
        synchronized(settingsLock) {
            val next = transform(readSettingsLocked())
            writeSettingsLocked(next)
            next
        }

    fun updateGeneral(values: Map<String, Long>): ToolSettings =
        updateSettings { ToolFields.apply(values, it) }

    fun setSafeModeEnabled(enabled: Boolean): ToolSettings =
        updateSettings { it.copy(safeMode = enabled) }

    fun setSoftRebootEnabled(enabled: Boolean): ToolSettings =
        updateSettings { it.copy(softReboot = enabled) }

    fun setManagerPackage(pkg: String?): ToolSettings =
        updateSettings { it.copy(managerPackage = pkg) }

    fun activeName(): String = synchronized(activeLock) {
        val raw = prefs.getString("active_profile", BUILTIN) ?: BUILTIN
        if (raw == BUILTIN) return@synchronized raw
        /* 配置文件被外部删除时回退并清掉旧选中名，避免同名重新导入后意外激活。 */
        if (profileFile(raw)?.isFile == true) return@synchronized raw
        prefs.edit().putString("active_profile", BUILTIN).apply()
        BUILTIN
    }

    /** 只允许选中内置档或真实存在的配置文件，避免 active_profile 指向幽灵文件。 */
    fun select(name: String) = synchronized(activeLock) {
        val target = when {
            name == BUILTIN -> BUILTIN
            profileFile(name)?.isFile == true -> name
            else -> BUILTIN
        }
        prefs.edit().putString("active_profile", target).apply()
        Unit
    }

    /** 按内核家族取模板（assets/templates/<major.minor>.json）；没有该家族模板时返回 null。 */
    fun familyTemplate(release: String): String? {
        val asset = KernelFamily.templateAsset(release) ?: return null
        return runCatching { app.assets.open(asset).bufferedReader().use { it.readText() } }.getOrNull()
    }

    fun builtinText(): String = runCatching {
        app.assets.open("profile.json").bufferedReader().use { it.readText() }
    }.getOrDefault("")

    fun profileText(name: String): String {
        if (name == BUILTIN) return builtinText()
        val file = profileFile(name) ?: return ""
        return runCatching { file.readText() }.getOrDefault("")
    }

    fun activeText(): String {
        if (activeName() != BUILTIN) {
            val text = profileText(activeName())
            if (text.isNotBlank()) return text
        }
        /* 内置档：优先用与本机内核精确匹配的那一份，命中不了才回落到兜底模板。 */
        val running = System.getProperty("os.version") ?: ""
        builtinMatch(running)?.let { return it.text }
        val fallback = builtinText()
        return fallback
    }

    /** 界面上显示"当前用的是哪个档"（内置命中 / 兜底 / 用户导入）。 */
    fun activeSourceLabel(): String {
        val name = activeName()
        if (name != BUILTIN) return name
        val running = System.getProperty("os.version") ?: ""
        val m = builtinMatch(running) ?: return "兜底模板（未命中内置档）"
        return "内置档 " + m.kernelKey
    }

    fun entries(): List<ProfileEntry> {
        val list = mutableListOf<ProfileEntry>()
        /* 「内置（当前内核）」这一行展示实际会用的那份：命中内置档时用它 */
        val builtin = builtinMatch(System.getProperty("os.version") ?: "")?.text ?: builtinText()
        list += ProfileEntry(
            name = BUILTIN,
            builtin = true,
            sizeBytes = builtin.toByteArray().size.toLong(),
            importedAt = 0L,
            releases = releasesOf(builtin),
            problems = problemsOf(builtin),
        )
        dir.listFiles { file -> file.isFile && file.name.endsWith(".json") }
            ?.sortedBy { it.name }
            ?.forEach { file ->
                val text = runCatching { file.readText() }.getOrDefault("")
                list += ProfileEntry(
                    name = file.name,
                    builtin = false,
                    sizeBytes = file.length(),
                    importedAt = file.lastModified(),
                    releases = releasesOf(text),
                    problems = problemsOf(text),
                )
            }
        return list
    }

    fun import(name: String, text: String, meta: String? = null): ImportResult {
        val problems = problemsOf(text)
        if (problems.isNotEmpty()) return ImportResult.Failed(problems.joinToString("；"))
        val safe = sanitize(name)
        if (safe.isBlank()) return ImportResult.Failed("文件名不能为空")
        val target = File(dir, safe)
        if (target.exists()) return ImportResult.Failed("已存在同名配置档：" + safe)
        return runCatching {
            target.writeText(text)
            /* 标定元数据写在同名的 .meta（不能用 .meta.json，否则会被 entries() 当成配置档）。 */
            if (meta != null) runCatching { File(dir, safe + ".meta").writeText(meta) }
            ImportResult.Ok(safe)
        }.getOrElse { ImportResult.Failed(it.message ?: "写入失败") }
    }

    /** assets/profiles/index.json 里的一条内置档。 */
    data class BuiltinProfile(val kernelKey: String, val text: String)

    @Volatile private var indexCache: List<Pair<String, org.json.JSONObject>>? = null

    private fun builtinIndex(): List<Pair<String, org.json.JSONObject>> {
        indexCache?.let { return it }
        val list = runCatching {
            val raw = app.assets.open("profiles/index.json").bufferedReader().use { it.readText() }
            val arr = org.json.JSONObject(raw).getJSONArray("profiles")
            (0 until arr.length()).map { i ->
                val o = arr.getJSONObject(i)
                /* 深拷贝一份再缓存：避免把可变 JSONObject 暴露给并发读者 */
                o.getString("release") to JSONObject(o.toString())
            }
        }.getOrNull()
        /* 只有成功解析才缓存：此前把失败也写进缓存，一次瞬时读取失败会让整个进程
         * 永远只看到兜底档（叠加 release 闸门 = 完全不能跑）。 */
        if (list != null) indexCache = list
        return list ?: emptyList()
    }

    /** 按本机/目标的完整 release 串（= build 身份）精确命中内置档。 */
    fun builtinMatch(release: String): BuiltinProfile? {
        if (release.isBlank()) return null
        val hit = builtinIndex().firstOrNull { it.first == release } ?: return null
        val obj = hit.second
        val file = obj.optString("file", "")
        if (file.isBlank()) return null
        val text = runCatching { app.assets.open(file).bufferedReader().use { it.readText() } }.getOrNull() ?: return null
        return BuiltinProfile(
            kernelKey = obj.optString("kernel_key", ""),
            text = text,
        )
    }

    /**
     * 原生原子改名：同名直接成功、目标已存在返回冲突、重命名当前档保持激活态。
     * 绝不再走「先 import 再 delete」那条会删掉自己的路径。
     */
    fun rename(oldName: String, newName: String): ImportResult = synchronized(activeLock) {
        if (oldName == BUILTIN) return@synchronized ImportResult.Failed("内置配置档不能重命名")
        val source = profileFile(oldName)?.takeIf { it.isFile }
            ?: return@synchronized ImportResult.Failed("配置档不存在：" + oldName)
        val safe = sanitize(newName)
        if (safe.isBlank()) return@synchronized ImportResult.Failed("文件名不能为空")
        if (safe == oldName) return@synchronized ImportResult.Ok(oldName)
        val target = File(dir, safe)
        if (target.exists()) return@synchronized ImportResult.Failed("已存在同名配置档：" + safe)
        val wasActive = activeName() == oldName
        val renamed = runCatching { source.renameTo(target) }.getOrDefault(false)
        if (!renamed) return@synchronized ImportResult.Failed("重命名失败")
        /* sidecar 跟名字走，否则元数据丢失并留下孤儿文件 */
        runCatching {
            val oldMeta = File(dir, source.name + ".meta")
            if (oldMeta.isFile) oldMeta.renameTo(File(dir, target.name + ".meta"))
        }
        if (wasActive) select(safe)
        ImportResult.Ok(safe)
    }

    fun delete(name: String): Boolean = synchronized(activeLock) {
        runCatching { profileFile(name)?.let { File(dir, it.name + ".meta").delete() } }
        if (name == BUILTIN) return@synchronized false
        val file = profileFile(name) ?: return@synchronized false
        /* 必须删前记录：删除后 activeName() 会回退内置档，条件永远为假。 */
        val wasActive = activeName() == name
        val ok = file.delete()
        if (ok && wasActive) select(BUILTIN)
        ok
    }

    /** 校验：完整复用 UarCalib.validate，先挡掉非数字类型。 */
    private fun problemsOf(text: String): List<String> {
        if (text.isBlank()) return listOf("内容为空")
        val json = runCatching { JSONObject(text) }
            .getOrElse { return listOf("不是合法 JSON：" + (it.message ?: "")) }
        val requiredNumbers = listOf(
            "format", "kaslr_align", "ts_off_cred", "ts_off_real_cred",
            "io_ring_ctx_sq_creds_off", "skb_destructor_off", "cred_bytes",
            "sock_sk_wmem_alloc_off", "selinux_state_enforcing_off", "uar_passes",
        )
        val requiredStrings = listOf("release", "dw_libbase_path", "root_method", "dw_trigger_prop")
        val bad = requiredNumbers.filter { key ->
            !json.has(key) || json.isNull(key) || json.opt(key) !is Number
        } + requiredStrings.filter { key ->
            !json.has(key) || json.isNull(key) || json.optString(key, "").isBlank()
        }
        if (bad.isNotEmpty()) return listOf("缺字段或类型错误：" + bad.joinToString(","))
        return runCatching { UarCalib.validate(text) }
            .getOrElse { listOf("校验异常：" + (it.message ?: it.javaClass.simpleName)) }
    }

    private fun releasesOf(text: String): List<String> = runCatching {
        val json = JSONObject(text)
        val single = json.optString("release", "")
        if (single.isNotBlank()) listOf(single)
        else json.optJSONArray("releases")?.let { array ->
            (0 until array.length()).map { array.optString(it) }.filter { it.isNotBlank() }
        } ?: emptyList()
    }.getOrDefault(emptyList())

    /** 配置档只允许位于 profiles/ 下的 .json 文件（防路径遍历）。 */
    private fun profileFile(name: String): File? {
        if (name.isBlank() || !name.endsWith(".json")) return null
        if (name.contains('/') || name.contains('\\')) return null
        /* "a..b.json" 是合法文件名；真正的路径遍历由 canonical parent 校验兜底。 */
        val file = File(dir, name)
        val parent = runCatching { file.canonicalFile.parentFile }.getOrNull() ?: return null
        val base = runCatching { dir.canonicalFile }.getOrNull() ?: return null
        return file.takeIf { parent == base }
    }

    private fun sanitize(name: String): String {
        val base = name.trim().substringAfterLast('/').substringAfterLast('\\')
        val cleaned = base.replace(Regex("[^A-Za-z0-9._-]"), "_")
        if (cleaned.isBlank() || cleaned == "." || cleaned == "..") return ""
        return if (cleaned.endsWith(".json")) cleaned else cleaned + ".json"
    }

    companion object {
        const val BUILTIN = "内置（当前内核）"
    }
}
