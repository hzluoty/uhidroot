package com.uhidroot.app.backend

/**
 * 内核家族（major.minor）与"已验证"范围。
 *
 * 配置档里的 45 个继承键里，有 4 个随内核家族变（selinux_* ×2、kcfi ×2）、
 * 19 个几何键的约束随 input_dev/cred 大小变，所以模板必须按家族选，不能一律用 6.6。
 */
object KernelFamily {

    /** "6.6.118-android15-…" → "6.6"；无法解析时返回 null。 */
    fun of(release: String): String? {
        if (release.isBlank()) return null
        val ver = release.substringBefore('-')
        val parts = ver.split('.')
        if (parts.size < 2) return null
        if (parts[0].toIntOrNull() == null || parts[1].toIntOrNull() == null) return null
        return parts[0] + "." + parts[1]
    }

    /**
     * 有**独立标定模板**的内核家族。
     *
     * 每个家族必须是自包含的（键值来自本内核的 BTF/实测），不允许从别的家族复制一份冒充 ——
     * 历史上 6.12/6.18 的模板就曾是 6.6 的逐字克隆，选中即等于用错的偏移去打新内核。
     * 没有独立模板的家族返回 null，调用方必须拒绝而不是静默回退。
     */
    val TEMPLATE_FAMILIES: Set<String> = setOf("6.6", "6.12", "6.18")

    /** 模板资产名：templates/<family>.json；无独立模板时返回 null。 */
    fun templateAsset(release: String): String? =
        of(release)?.takeIf { it in TEMPLATE_FAMILIES }?.let { "templates/" + it + ".json" }

    /**
     * 已在真机上验证过的内核家族（执行闸门）。
     *
     *  - **6.6**：本仓 tool 在测试机多次跑通，一键全流程验证。
     *  - **6.12**：issue 报告者在 realme GT 8 Pro / 6.12.23-g13404bb4d51d 上用本 App
     *    的 prerelease 版跑通（自行标定）；用当时的标定器重跑该 build 与内置档逐键比对，
     *    除 kcfi 两个旧错值（详见 R46）外一致。
     *  - **6.18**：Yunnijian 在 6.18.21-g7fcbff / -g5489049 上实测跑通，但跑的是
     *    他们自己的 exp 二进制（spray 机制、SELinux 路径、KSU 加载方式与本仓不同），
     *    档层面与本仓参考档一致。本仓 tool 在 6.18 上仍有零实测路径：
     *    R39 的 EV_ABS defuzz 与 R44 的 input_handle_events_off=40 条件写，
     *    若 6.18 上出问题，这两处是首要怀疑。
     *
     * 不在集合里的家族一律拒绝执行（退出码 5），不再提供测试放行开关。
     */
    val VALIDATED: Set<String> = setOf("6.6", "6.12", "6.18")

    fun isValidated(release: String): Boolean = of(release)?.let { it in VALIDATED } ?: false

    /**
     * CVE-2026-143204（UAR）与 CVE-2026-145930（Dirty Wrap）的修复边界：
     * 4.20 引入，稳定分支分别修在 6.1.195 / 6.6.165 / 6.12.122 / 6.18.68。
     * 本仓库支持的 6.6 / 6.12 / 6.18 必须低于对应修复版本，否则明确拒绝执行。
     */
    private val PATCHED_MINOR: Map<String, Int> = mapOf(
        "6.6" to 165,
        "6.12" to 122,
        "6.18" to 68,
    )

    fun isVulnerable(release: String): Boolean {
        val fam = of(release) ?: return false
        if (fam !in VALIDATED) return false
        val ver = release.substringBefore('-').split('.')
        val minor = ver.getOrNull(2)?.toIntOrNull() ?: return false
        val fixed = PATCHED_MINOR[fam] ?: return false
        return minor < fixed
    }
}
