# uhidroot

基于 **CVE-2026-143204（RebirthRoot / UAR）** 与 **CVE-2026-145930（Dirty Wrap）**，
面向欧加真设备（OPPO / OnePlus / realme）的免解锁 Bootloader 临时 root 实现。

## 本项目包含什么

| 模块 | 内容 |
|---|---|
| 标定引擎 | 从 boot.img 解出内核 → 还原 kallsyms → 解析 BTF → 生成 UAR + DirtyWrap 配置档；全程离线、无需 PC |
| 执行后端 | 命令拼装、参数注入、late-load 交接、guard 卸载、退出码语义（0 / 4 / 其它） |
| 利用链集成 | 原生载荷 `tool`：UAR 内核阶段 + DirtyWrap 页缓存阶段 + root 交付（init 域 / ptrace 回退） |
| 设备与配置管理 | 内置 39 个内核 build 配置档（6.6/6.12/6.18 三家族）、按 `uname -r` 选档、导入/导出/改名/删除、解析 OTA 与 boot.img |
| 界面 | Jetpack Compose（基于 YuKongA/ghostlock-app 的界面与架构），Shizuku 通道与执行日志 |

## 漏洞

| 编号 | 位置 | 用途 |
|---|---|---|
| **CVE-2026-143204** | Linux TCP UAR（`listen()+shutdown()+connect()` 等角色转换导致 OOO 队列浅拷贝 UAF） | 内核提权：KASLR/cred 泄露、伪造 skb 析构清 SELinux enforcing 与 cap 限制 |
| **CVE-2026-145930** | `net/tls/tls_sw.c` copy 游标（Dirty Wrap） | 页缓存写：改只读目标 `/system/lib64/libbase.so` 的 `GetProperty`，在 init 域执行 uid 0 交接脚本 |

触发方式与原生载荷参考：

- [xplicit-dev/RebirthRoot](https://github.com/xplicit-dev/RebirthRoot)（CVE-2026-143204，Android/arm64 移植与 UAR 链）
- [V4bel/UAR](https://github.com/V4bel/UAR)（CVE-2026-143204 原始研究）
- [AwesomeHyper/CVE-2026-145930](https://github.com/AwesomeHyper/CVE-2026-145930)（CVE-2026-145930 Android/arm64 渲染与 page-cache hook）
- [agusnicco/DirtyWrap](https://github.com/agusnicco/DirtyWrap)（CVE-2026-145930 原始研究）

界面与架构基于 [YuKongA/ghostlock-app](https://github.com/YuKongA/ghostlock-app)（Apache-2.0）。
设备端标定、配置档生成、执行后端与 guard 处理为本项目自有实现。

## 链路

```
1  准备      Shizuku 取得 shell 权限，把 tool / profile.json / late-load.sh / root_payload 推入 /data/local/tmp/uhidroot
2  UAR       触发 CVE-2026-143204 UAF，泄露 KASLR/cred 并重占 sk_buff 页
3  清限制    伪造 skb 析构链，清 selinux_state.enforcing 并拿到有效 capabilities
4  交付 root Dirty Wrap 改 libbase.so 页缓存 → init 域 uid 0 执行 root.sh；
             失败则回退 RebirthRoot 的 ptrace 注入 root_payload（127.0.0.1:14444）
5  提权      root.sh 执行 late-load.sh（uid 0）
6  guard     卸载 oplus_secure_guard_new（已上锁设备必须，见下）
7  KSU       ksud late-load 注入模块 → su 就绪 → 拉起管理器
```

> 两条漏洞的稳定修复边界一致：6.6.165 / 6.12.122 / 6.18.68。
> 本仓库在读档、执行前都会检查内核版本；已修复内核以退出码 6 明确拒绝。

## 设备与内核

内置 **39 个内核 build** 的配置档，覆盖 6.6 / 6.12 / 6.18 三个内核家族。
运行期按 `uname -r` 精确选档；未命中则拒绝执行，并提示先解析一次 `boot.img`。

| 机型 | 代号 | 内核 build |
|---|---|---|
| 一加 13 | `PJZ110` | 11 |
| 一加 13T | `PKX110` | 10 |
| 一加 Ace 5 Pro | `PKR110` | 7 |
| OPPO Find X8 Ultra | `PKJ110` | 8 |
| OPPO Find N5 / 卫星版 | `PKH110` / `PKH120` | 7 / 6 |
| OPPO Pad 4 Pro / 一加 Pad 2 Pro | `OPD2409` / `OPD2413` / `OPD2415` | 6 / 8 / 3 |
| realme GT7 Pro / 竞速版 | `RMX5010` / `RMX5090` | 7 / 6 |

完整列表见 [docs/supported-devices.md](docs/supported-devices.md)。

## 防止 ksud 被杀

`oplus_secure_guard_new` 由 bootargs 里的 `verified_bootstate` 决定是否生效：

- **已解锁**（`orange`）：模块加载后不做任何事
- **已上锁**（`green`）：在提权瞬间触发 `root_check` 并向 userspace 发 kevent，
  且会拦截 `/data/adb/ksud` 的 `execve`

所以 `late-load.sh` 拿到 root 后**第一件事**就是 `rmmod` 该模块（实测暴露窗口 60 ms）。
若卸载失败，App 会输出 `[warn]` 并以退出码 4 结束，而不是假装完成。

## 构建

| 项 | 版本 |
|---|---|
| Gradle | 9.7.1（wrapper） |
| Gradle daemon JVM | 25（`gradle/gradle-daemon-jvm.properties`） |
| Kotlin/Java 编译工具链 | 21（`jvmToolchain(21)`） |
| compileSdk | 37.2 / minSdk 31 / targetSdk 37 |

构建前需要 `local.properties`（`sdk.dir=…`）或环境变量 `ANDROID_HOME` 指向 Android SDK。

```bash
./gradlew testDebugUnitTest
./gradlew assembleDebug         # 调试包（固定使用调试证书）
```

原生载荷构建（需要 Android NDK r29）：

```bash
cd native/tool
make tool NDK=/path/to/android-ndk
make root_payload NDK=/path/to/android-ndk
cp build/tool build/root_payload ../../app/src/main/assets/
```

发布包必须提供签名密钥，缺省会直接失败（不会回落到调试证书）：

```bash
KEYSTORE_PATH=release.jks KEYSTORE_PASS=*** KEY_ALIAS=*** KEY_PASSWORD=*** \
  ./gradlew assembleRelease
```

## 目录

```
app/src/main/kotlin/com/uhidroot/app/
├── backend/   命令拼装、late-load 交接、配置档存储、标定运行
├── calib/     boot.img 解析、BTF / kallsyms 还原、配置档生成
├── data/      仓库实现、管理器扫描、OTA 分区读取
├── domain/    模型与用例（含纯函数闸门 ReleaseGate）
├── shizuku/   Shizuku 执行通道
└── ui/        Compose 界面与 ViewModel

native/tool/   tool 与 root_payload 的完整源码（GPL-2.0）
```

仓库内含两个预编译产物（`app/src/main/assets/tool`、`app/src/main/assets/root_payload`），
`native/tool/README.md` 有构建与复现说明。

## 风险

内核侧操作可能导致重启、数据丢失或设备不可用。仅用于自有设备的调试与恢复，
风险自负；请确认当地法律与厂商条款。

## 许可

GPL-2.0，见 [LICENSE](LICENSE)。与上游 UAR 研究及 Android 移植实现的 GPL-2.0-only 保持一致。
