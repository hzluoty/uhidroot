# uhidroot · 支持范围与进展

> 文档版本：随 1.5.0 稳定版更新（内置 39 个内核 build 配置档）
>
> 定位：CVE-2026-143204（RebirthRoot UAR）+ CVE-2026-145930（Dirty Wrap）临时 root 链
>
> 平台范围：欧加真（OPPO / OnePlus / realme）骁龙 8 Elite（SM8750）、骁龙 8 Elite Gen 5（SM8850）与骁龙 8 Elite Gen 6（8ee6）
>
> 支持内核家族：6.6 / 6.12 / 6.18（共 3 份家族模板、39 份内置档）

---

## 1. 结论摘要

| 能力 | 状态 |
|---|---|
| 跨系统版本 / 跨内核 build 的自动标定 | ✅ 已实现（按内核 build 精确匹配，无需手动标定） |
| 6.6（SM8750）内置 | ✅ 25 个内核 build |
| 6.12（SM8850）内置 | ✅ 11 个内核 build |
| 6.18（8ee6）内置 | ✅ 3 个内核 build |
| **一加 13**（PJZ110，6.6）真机可用 | ✅ 真机跑通（多个内核 build） |
| 6.12 / 6.18 真机验证 | ✅ 有独立真机成功记录（见 §2 说明） |
| 其他 SoC（未登记平台） | ❌ 不在支持范围（无独立模板/内置档，标定与执行均拒绝） |

---

## 2. 支持设备

### 6.6 家族（SM8750 / 骁龙 8 Elite）

全部为 **SM8750（骁龙 8 Elite）** 平台。同 SoC 下，同一内核 build 的内核 Image 逐字节相同，
因此一份配置档可跨机型复用。

| 代号 | 机型 | 形态 | 型号数 | 内核 build 数 | 验证等级 |
|---|---|---|---|---|---|
| `OPD2409` | OPPO Pad 4 Pro | 平板 | 11 | 6 | ◐ 离线验证 |
| `OPD2413` | 一加 Pad 2 Pro | 平板 | 15 | 8 | ◐ 离线验证 |
| `OPD2415` | 一加 Pad 2 Pro(新) | 平板 | 3 | 3 | ◐ 离线验证 |
| `PJZ110` | 一加 13 | 直板 | 30 | 11 | ✅ 真机验证 |
| `PKH110` | OPPO Find N5 | 折叠 | 13 | 7 | ◐ 离线验证 |
| `PKH120` | OPPO Find N5 卫星通信版 | 折叠 | 12 | 6 | ◐ 离线验证 |
| `PKJ110` | OPPO Find X8 Ultra | 直板 | 18 | 8 | ◐ 离线验证 |
| `PKR110` | 一加 Ace 5 Pro | 直板 | 26 | 7 | ◐ 离线验证 |
| `PKU110` | OPPO Find X8 Ultra 卫星通信版 | 直板 | 16 | 8 | ◐ 离线验证 |
| `PKX110` | 一加 13T | 直板 | 22 | 10 | ◐ 离线验证 |
| `PLQ110` | 一加 Ace 6 | 直板 | 16 | 6 | ◐ 离线验证 |
| `RMX5010` | realme GT7 Pro | 直板 | 14 | 6 | ◐ 离线验证 |
| `RMX5090` | realme GT7 Pro 竞速版 | 直板 | 14 | 6 | ◐ 离线验证 |

6.6 家族已覆盖 **13 个机型代号 / 25 个内核 build**。

验证等级：

- **✅ 真机验证**：实际跑通完整链路（提权 → 加载管理器 → `su` 可用 → 软重启）
- **◐ 离线验证**：boot.img 标定 `ok=true`；同 release 内核 Image 与其他机型 sha256 一致；配置档逐字段一致；**未**在真机跑过
- **○ 未验证**：无样本

### 6.12 / 6.18 家族（骁龙 8 Elite Gen 5 / 骁龙 8 Elite Gen 6）

| 家族 | 标定样本机型代号 | 内核 build 数 | 验证记录 |
|---|---|---|---|
| 6.12 | `RMX5200` / `PLK110` / `PLP120` / `PLZ110` / `OPD2513` / `PMA120` / `PLP110` / `OPD2511` | 11 | ✅ issue 报告者在 realme GT 8 Pro（`RMX5200`，6.12.23-g13404bb4d51d）上用本 App 的 prerelease 版真机跑通 |
| 6.18 | `PYB110` | 3 | ✅ 6.18.21 有外部实现（Yunnijian）真机成功记录；本仓 tool 在 6.18 上仍有两处未实测路径（见 §5） |

> 每个内置档的完整 release 与标定样本来源见 §3；同一 build 可跨机型复用。

---

## 3. 内核 build 一览（39 个）

App 自动选档以 **完整 `uname -r`** 为键（内核 build 身份，不是系统版本号）。
下表与 `app/src/main/assets/profiles/index.json` 的 39 条记录一一对应。

| # | 家族 | 内核 build | 内核版本 | 完整 release（`uname -r`） | 标定样本 source |
|---|---|---|---|---|---|
| 1 | 6.6 | `g013ec21bba94` | 6.6.30 | `6.6.30-android15-8-g013ec21bba94-abogki383916444-4k` | `PJZ110_15.0.0.502(CN01)` |
| 2 | 6.6 | `g0261dbe3cf7e` | 6.6.30 | `6.6.30-android15-8-g0261dbe3cf7e-ab12786384-4k` | `OPD2413_15.0.1.401(CN01)` |
| 3 | 6.6 | `g03734e3049cb` | 6.6.30 | `6.6.30-android15-8-g03734e3049cb-ab12479134-4k` | `PJZ110_15.0.0.301(CN01)` |
| 4 | 6.6 | `g06c41a4a6e98` | 6.6.30 | `6.6.30-android15-8-g06c41a4a6e98-abogki395793266-4k` | `PKX110_15.0.2.107(CN01)` |
| 5 | 6.6 | `gb5f0c188ea2a` | 6.6.30 | `6.6.30-android15-8-gb5f0c188ea2a-ab12656338-4k` | `PJZ110_15.0.0.401(CN01)` |
| 6 | 6.6 | `gc6f5283046c6` | 6.6.30 | `6.6.30-android15-8-gc6f5283046c6-ab12364222-4k` | `PJZ110_15.0.0.204(CN01)` |
| 7 | 6.6 | `g302cb15749a8` | 6.6.57 | `6.6.57-android15-8-g302cb15749a8-ab13157299-4k` | `OPD2413_15.0.1.600(CN01)` |
| 8 | 6.6 | `g7b1f455c7143` | 6.6.57 | `6.6.57-android15-8-g7b1f455c7143-ab13591283-4k` | `OPD2409_15.0.1.801(CN01)` |
| 9 | 6.6 | `g174d20254551` | 6.6.66 | `6.6.66-android15-8-g174d20254551-abogki436492307-4k` | `PKX110_15.0.2.601(CN01)` |
| 10 | 6.6 | `g29d86c5fc9dd` | 6.6.66 | `6.6.66-android15-8-g29d86c5fc9dd-abogki428889875-4k` | `PJZ110_15.0.0.861(CN01)` |
| 11 | 6.6 | `g4dc61d72e02f` | 6.6.66 | `6.6.66-android15-8-g4dc61d72e02f-abogki415959920-4k` | `PJZ110_15.0.0.851(CN01)` |
| 12 | 6.6 | `gba3bcfd39307` | 6.6.66 | `6.6.66-android15-8-gba3bcfd39307-abogki413159095-4k` | `PKX110_15.0.2.201(CN01)` |
| 13 | 6.6 | `gd43086512890` | 6.6.66 | `6.6.66-android15-8-gd43086512890-abogki423825152-4k` | `PKJ110_15.0.1.622(CN01)` |
| 14 | 6.6 | `g096cdb6ecefc` | 6.6.89 | `6.6.89-android15-8-g096cdb6ecefc-ab14358676-4k` | `OPD2409_16.0.3.501(CN01)` |
| 15 | 6.6 | `g5a0ffb447c1d` | 6.6.89 | `6.6.89-android15-8-g5a0ffb447c1d-ab13771415-4k` | `OPD2409_16.0.1.301(CN01)` |
| 16 | 6.6 | `g7e1f3c083cc6` | 6.6.89 | `6.6.89-android15-8-g7e1f3c083cc6-abogki467167594-4k` | `PJZ110_16.0.8.301(CN01)` |
| 17 | 6.6 | `g97a9aaefab9a` | 6.6.89 | `6.6.89-android15-8-g97a9aaefab9a-ab14519050-4k` | `OPD2409_16.0.5.700(CN01)` |
| 18 | 6.6 | `gf4dc45704e54` | 6.6.89 | `6.6.89-android15-8-gf4dc45704e54-abogki446052083-4k` | `PJZ110_16.0.3.502(CN01)` |
| 19 | 6.6 | `g2e6b9c3812c5` | 6.6.118 | `6.6.118-android15-8-g2e6b9c3812c5-ab15114928-4k` | `PKH110_16.0.10.501(CN01)` |
| 20 | 6.6 | `g93e223c276e7` | 6.6.118 | `6.6.118-android15-8-g93e223c276e7-abogki500782043-4k` | `PJZ110_16.0.10.501(CN01)` |
| 21 | 6.6 | `g9bc34d5b0c79` | 6.6.118 | `6.6.118-android15-8-g9bc34d5b0c79-abogki537459655-4k` | `PJZ110_17.0.0.103(CN01)` |
| 22 | 6.6 | `gb1422e39c313` | 6.6.118 | `6.6.118-android15-8-gb1422e39c313-abogki552867473-4k` | `PJZ110_17.0.1.202(CN01)` |
| 23 | 6.6 | `gc4127a25dcf3` | 6.6.118 | `6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k` | `PKH110_17.0.1.200(CN01)` |
| 24 | 6.12 | `g13404bb4d51d` | 6.12.23 | `6.12.23-android16-5-g13404bb4d51d-ab14275538-4k` | `RMX5200_16.0.0.295(CN01)` |
| 25 | 6.12 | `g188c695beb6d` | 6.12.23 | `6.12.23-android16-5-g188c695beb6d-ab14367805-4k` | `PLK110_16.0.5.702(CN01)` |
| 26 | 6.12 | `ga8f88ad96df3` | 6.12.23 | `6.12.23-android16-5-ga8f88ad96df3-ab13929693-4k` | `RMX5200_16.0.0.294(CN01)` |
| 27 | 6.12 | `gb2a876903b49` | 6.12.23 | `6.12.23-android16-5-gb2a876903b49-ab14541642-4k` | `RMX5200_16.0.7.205(CN01)` |
| 28 | 6.12 | `g844001fb8721` | 6.12.38 | `6.12.38-android16-5-g844001fb8721-ab14552068-4k` | `PLP120_16.0.7.203(CN01)` |
| 29 | 6.12 | `gbe6292a1543d` | 6.12.38 | `6.12.38-android16-5-gbe6292a1543d-ab14525421-4k` | `PLZ110_16.0.5.703(CN01)` |
| 30 | 6.12 | `g376529f3e739` | 6.12.58 | `6.12.58-android16-6-g376529f3e739-ab15072794-4k` | `OPD2513_16.0.7.220(CN01)` |
| 31 | 6.12 | `g7704a1ae279b` | 6.12.58 | `6.12.58-android16-6-g7704a1ae279b-ab15213644-4k` | `OPD2513_16.0.8.301(CN01)` |
| 32 | 6.12 | `g242e1a07f878` | 6.12.69 | `6.12.69-android16-6-g242e1a07f878-ab15865446-4k` | `PMA120_17.0.0.105(CN01)` |
| 33 | 6.12 | `g5fd39602326e` | 6.12.69 | `6.12.69-android16-6-g5fd39602326e-ab16372235-4k` | `PLP110_17.0.1.201(CN01)` |
| 34 | 6.18 | `g7fcbffcad3e1` | 6.18.21 | `6.18.21-android17-5-g7fcbffcad3e1-ab16353812-4k` | `PYB110_17.0.1.201(CN01)` |
| 35 | 6.18 | `gf957accaf563` | 6.18.21 | `6.18.21-android17-5-gf957accaf563-ab15926176-4k` | `PYB110_17.0.0.157(CN01)` |
| 36 | 6.6 | `gcfe96e1b603c` | 6.6.118 | `6.6.118-android15-8-gcfe96e1b603c-ab16683816-4k` | `PKH110_17.0.2.300(CN01)` |
| 37 | 6.6 | `ge10635625ae9` | 6.6.118 | `6.6.118-android15-8-ge10635625ae9-abogki577807702-4k` | `PKX110_17.0.2.300(CN01)` |
| 38 | 6.12 | `gb1d12d482d76` | 6.12.69 | `6.12.69-android16-6-gb1d12d482d76-ab16966461-4k` | `OPD2511_17.0.2.300(CN01)` |
| 39 | 6.18 | `g5489049a8442` | 6.18.21 | `6.18.21-android17-5-g5489049a8442-ab16881216-4k` | `PYB110_17.0.2.301(CN01)` |

真机验证记录（其余 build 为离线标定 + 同 release 内核逐字节一致）：

- 6.6：一加 13（`PJZ110`）上 `g29d86c5fc9dd`、`g7e1f3c083cc6`、`g9bc34d5b0c79`、`gb1422e39c313` 等 build 真机跑通。
- 6.12：`g13404bb4d51d`（6.12.23，`RMX5200`）有本 App prerelease 真机成功记录。
- 6.18：`g7fcbffcad3e1`（6.18.21，`PYB110`）有外部实现真机成功记录。

---

## 4. 自动选档机制

内置索引 `app/src/main/assets/profiles/index.json` 的格式（运行时只读取 `profiles` 数组）：

```json
{
  "schema": 1,
  "note": "内置标定档：key = 完整 uname -r（build 身份）",
  "profiles": [
    {
      "release": "6.6.118-android15-8-gb1422e39c313-abogki552867473-4k",
      "file": "profiles/gb1422e39c313.json",
      "kernel_key": "gb1422e39c313",
      "source": "PJZ110_17.0.1.202(CN01)"
    }
  ]
}
```

顶层只有 `schema` / `note` / `profiles`；
`profiles` 为数组，每条包含 `release`（完整 `uname -r`）、`file`（`profiles/<kernel_key>.json`）、
`kernel_key`（12 位 hex）、`source`（标定样本）。当前共 39 条，与磁盘 39 份配置档一致。

运行时流程：

```
System.getProperty("os.version") → 在 index.json 的 profiles 数组按 release 精确匹配
  命中 → 使用 profiles/<kernel_key>.json（同 build 内置档）
  未命中 → 解析 boot.img 时：
    1) 若目标 build 命中内置档，直接以该内置档为模板；
    2) 否则按内核家族取 assets/templates/<major.minor>.json；
    3) 家族没有独立模板 → CalibRunner 直接失败（fail-closed），不回退到 6.6 模板。
```

设计要点：

- **键是内核 build，不是系统版本号**：同一 build 对应多个系统版本与机型，一份档全复用
- **判身份必须用完整 release 串或 kernel sha**：实测存在"符号数完全相同但内核不同"的情况
  （`g06c41a4a6e98` 与 `g013ec21bba94` 都是 102,636 符号，内核 sha 不同）
- **未命中内置档不静默**：日志与主页都会明确显示"未命中内置档 / 兜底模板"；
  `assets/profile.json` 仅作兜底展示与解析入口，执行前 `ReleaseGate` 要求生效档 release 与本机内核一致，
  不一致直接拒绝
- **`verified` 键必须保留在配置档里**：它是 tool 的校验项，缺失会直接 `rc=2`
  （`missing profile key: verified`）；但 App 不读它、界面不显示，索引里也不保存"已验证"标记
- **自动启用判据 = 解析 boot 的 build 与本机内核一致，且用的是同内核模板**

---

## 5. 已知限制

### 验证缺口

- 6.6 家族中除一加 13 外的 12 个机型代号从未真机运行过：仅完成离线标定 + 内核一致性论证
- 未验证的具体项：Shizuku 可用性、管理器是否为 KernelSU、kTLS 可达性、libbase 布局与 init 触发属性、
  `ksud late-load` 行为、软重启后音频/相机状态
- **未解锁设备的 `oplus_secure_guard_new` 场景未实测**：该模块在解锁设备上走 `init do noting`，
  只有未解锁设备才会主动杀提权进程并上报；我们手上只有已解锁设备
- 6.12 的验证来自 issue 报告者在 `RMX5200` 上的本 App prerelease 实机记录；6.18 的验证来自外部实现
  （其 spray / SELinux / KSU 路径与本仓不同），本仓 tool 在 6.18 上仍有 `EV_ABS` defuzz 与
  `input_handle_events_off` 条件写两处零实测路径

### SoC 范围

| 平台 | 状态 |
|---|---|
| SM8750（骁龙 8 Elite） | ✅ 6.6 家族已登记（25 个 build） |
| SM8850（骁龙 8 Elite Gen 5） | ✅ 6.12 家族已登记（11 个 build） |
| 骁龙 8 Elite Gen 6（8ee6） | ✅ 6.18 家族已登记（3 个 build） |
| 其他 SoC（未登记平台） | ❌ 不在支持范围：无独立模板与内置档，标定/执行均拒绝 |

---

## 6. 运行环境要求

| 项 | 要求 |
|---|---|
| 系统 | ColorOS / OxygenOS 15 / 16 / 17（Android 15 / 16 / 17） |
| 内核版本 | 6.6 家族：6.6.30 / 6.6.57 / 6.6.66 / 6.6.89 / 6.6.118；6.12 家族：6.12.23 / 6.12.38 / 6.12.58 / 6.12.69；6.18 家族：6.18.21 |
| 内核页大小 | 4 KB（本批全部为 4K 页，`.config` 已确认 `CONFIG_ARM64_4K_PAGES=y`） |
| Shizuku | 必需（用于以 shell 身份执行） |
| root 管理器 | KernelSU 系（官方 KernelSU / SukiSU 等），需支持 `ksud late-load` |
| 每次运行限制 | 同一内核启动周期只能执行一次；失败后需重启再试（`PARKED` 标记由 tool 侧写入并校验，App 只负责在失败日志里提示） |
| 开机时间 | 启动 90 秒内拒绝执行、180 秒内提示系统偏忙 |

---

## 7. 附录（仓库内位置）

| 内容 | 位置 |
|---|---|
| 内置配置档（39 个） | `app/src/main/assets/profiles/` |
| 内置档索引 | `app/src/main/assets/profiles/index.json` |
| 家族模板（3 个：6.6 / 6.12 / 6.18） | `app/src/main/assets/templates/` |
| 标定模板与家族规则 | `docs/templates.md` |
| 真机现场记录 | `docs/field-reports.md` |
| OTA payload 解码 | `docs/ota-decoding.md` |
| native tool 源码与构建说明 | `native/tool/` |

---

## 8. 二进制资产

| 资产 | 位置 | 说明 |
|---|---|---|
| `tool` | `app/src/main/assets/tool` | 由 `native/tool/` 源码构建的 aarch64 动态 PIE；随版本重建 |
| `libzstd-jni` | `app/src/main/jniLibs/arm64-v8a/libzstd-jni-*.so` | 来自 `zstd-jni` 的 `linux/aarch64` 变体 |

会随版本变化的大小与 sha256 不在文档中写死；发布前按实际产物核对并记录到对应版本的 release notes：

```bash
ls -l app/src/main/assets/tool app/src/main/jniLibs/arm64-v8a/*.so
sha256sum app/src/main/assets/tool app/src/main/jniLibs/arm64-v8a/*.so
sh scripts/check-asset-paths.sh    # 必须输出 ok 并以 0 退出；缺文件或含构建机路径会失败
```

替换任一资产后必须重建并重新核对路径检查与大小/sha256。

---

## 9. 配置档 sidecar（`.meta`）

每个用户配置档旁会写一个同名 `.meta` 文件（标定时的字段级 status/evidence、派生与继承清单、kernel_key、
`template_same_build`）。**当前 App 没有读取它的位置**，仅作诊断产物保留；改名/删除会跟随。
后续若要"配置档详情页"，可直接接这个 sidecar。

---

## 10. 发版步骤

```bash
# 0) 可选：指定 versionCode（缺省用仓库内 app/build.gradle.kts 的 baseVersionCode）
#    产物名会同步为 uhidroot-v<versionName>(<versionCode>)-…
./gradlew --offline --no-daemon -PverCode=<N> assembleDebug

# 1) 测试（用例数以实际输出为准，不在文档写死数字）
./gradlew --offline --no-daemon testDebugUnitTest

# 2) 正式包：必须提供签名密钥，缺省会直接失败（不再回落 debug 证书）
KEYSTORE_PATH=/path/rel.jks KEYSTORE_PASS=*** KEY_ALIAS=*** KEY_PASSWORD=*** \
  ./gradlew --offline --no-daemon -x lintVitalRelease assembleRelease

# 3) 校验（硬门槛）
sh scripts/check-asset-paths.sh
apksigner verify --print-certs build/app/outputs/apk/release/*.apk | head -2   # 证书非 CN=Android Debug
unzip -l build/app/outputs/apk/release/*.apk | grep -c 'assets/templates/6\.'   # 期望 3
bash -n app/src/main/assets/late-load.sh                                       # 脚本语法
```

关于 `-x lintVitalRelease`：本仓 `lintVital` 在离线环境可能跑不起来（Gradle 配置缓存 / 离线依赖缺失），
**不是 lint 发现了问题**；联网后可先跑一次 `./gradlew lintVitalRelease` 收编其依赖，再恢复正常链路。

---

## 11. 已上锁设备（oplus_secure_guard_new）

真机实测（PJZ110，`ro.boot.verifiedbootstate=green`、`ro.boot.flash.locked=1`）：

| 环节 | 观测 |
|---|---|
| 启动时 | guard 模块处于加载状态（`/sys/module/oplus_secure_guard_new` 存在） |
| 提权瞬间 | dmesg: `[secureguard_new][root_check] Detect curr process (0), parent process sh(2000)`，并向 userspace 发 kevent |
| 我们卸载 | `late-load.sh` 第一段执行 `rmmod`，实测窗口 **60 ms**（优化前 89 ms），dmesg 出现 `oplus_harden_exit` |
| 之后 | `guard left: 0`、`ksud late-load rc=0`、`su` 可用（`uid=0`，`u:r:ksu:s0`） |

**guard 在载时会发生什么**：手动 `insmod` 回去后执行 `su`，dmesg 立刻出现

```
[root_check] detect abnormal current_uid not 0 so need kill! (/data/adb/ksud)
[root_check] oplus_report_execveat_new, common /data/adb/ksud result execve_block
```

即它会**拦掉 `/data/adb/ksud` 的 execve**（KSU 的用户态助手）。所以"卸载失败"必须当成未达成项报出来，
而不是静默继续——命令层因此在 tool 返回后检查该模块是否仍在，仍在则 `[warn]` + 退出码 4。

**观察结论**：卸载后 90 s / 60 s / 4 min 三次观察均未自动重装，故暂不实现"重装看门狗"。

**复现方式**（需一次重启，因为每颗 boot 只能跑一次）：

```bash
adb shell getprop ro.boot.verifiedbootstate   # green
adb shell ls -d /sys/module/oplus_secure_guard_new   # 开机后存在
# 跑一次 App，然后：
adb shell "su -c 'dmesg | grep -i secureguard | tail -3'"
adb shell "run-as com.uhidroot.app cat files/uhidroot-run-*.log" | grep -E "guard|==="
```
