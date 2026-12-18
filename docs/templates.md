# 标定模板与内核家族

模板按**内核家族**（`major.minor`）选择：`assets/templates/<family>.json`。
解析镜像时命中同 build 内置档（L0）优先用内置档，否则退到同家族模板（L1）。
每个配置档与模板都是 **96 个顶层键**的扁平 JSON，覆盖 CVE-2026-143204（UAR）
与 CVE-2026-145930（Dirty Wrap）所需参数。

## 现有模板

| 家族 | 模板 | 内置档 | SoC |
|---|---|---|---|
| 6.6 | `templates/6.6.json` | 25 份 | SM8750（骁龙 8 Elite） |
| 6.12 | `templates/6.12.json` | 11 份 | SM8850（骁龙 8 Elite Gen 5） |
| 6.18 | `templates/6.18.json` | 3 份 | 骁龙 8 Elite Gen 6（8ee6） |

合计：3 份模板、39 份内置档（25 + 11 + 3）。
`KernelFamily.VALIDATED = {6.6, 6.12, 6.18}`；版本修复闸门只放行
6.6 < 165、6.12 < 122、6.18 < 68 的受影响内核，已修复内核以退出码 6 拒绝。

## 三条硬性规则（缺一不可）

1. **内核键必须从本内核派生**：`UarCalib` 用 kallsyms 填 6 个 `sym_*`，
   用 BTF 填 task_struct、io_ring_ctx、sk_buff、sock/proto/cred/selinux_state 偏移；
   未派生又不在 `UarCalib.KERNEL_INDEPENDENT` 白名单里的键一律硬失败并列出键名。
2. **模板与同家族内置档逐键一致**：除逐 build 字段外必须一致；
   模板本身必须通过 `UarCalib.validate`，由 `TemplateMatchesProfilesTest` 锁定。
3. **DirtyWrap 用户态键允许自适应**：`dw_libbase_hook_off` / `dw_libbase_cave_off`
   为 0 时，原生 `tool` 在设备上动态解析 ELF 的 `GetProperty` 符号与 RX 尾页零字节洞。
   非 0 值用于特定 ROM 的显式覆盖。

逐 build 字段（不要求模板与内置档相同）：
`release`、`label`、`sym_*`（6 个符号地址）、`verified`。

## 配置档分组

- 内核偏移/符号：`sym_*`、`ts_off_*`、`io_ring_ctx_*_off`、`skb_*_off`、
  `sock_*_off`、`proto_*_off`、`cred_*`、`selinux_state_enforcing_off`、`kaslr_*`。
- UAR/调参：`uar_passes`、`spray_*`。
- DirtyWrap/用户态：`dw_libbase_path`、`dw_getproperty_symbol`、`dw_trigger_prop`、
  `dw_toybox_path`、root 交付方式与端口。
- KernelSU/PM 与路径约定。
