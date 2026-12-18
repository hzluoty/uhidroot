# uhidroot native payload (tool)

本目录是 App 内置可执行文件 `app/src/main/assets/tool` 与注入载荷
`app/src/main/assets/root_payload` 的**完整源码**。
APK 分发的二进制与本目录源码一一对应（GPL-2.0，见仓库根 LICENSE）。

## 组成

| 文件 | 内容 |
|---|---|
| `src/tool.c` | 入口：加载 profile、写 `root.sh`、编排 root 交付 |
| `src/profile.c/.h` | 扁平 JSON 配置档解析与校验（UAR + DirtyWrap 键） |
| `src/uar_race.c` | CVE-2026-143204 UAR 触发，来自 `V4bel/UAR` 的 Android/arm64 移植（原版权头保留） |
| `src/uar_stage.c` | 基于 `xplicit-dev/RebirthRoot` 的 Stage A/B 提权链；偏移/符号全部读 profile |
| `src/dirtywrap.c` | CVE-2026-145930 页缓存写 + libbase GetProperty hook 安装与触发 |
| `src/dw_payload.S` | 注入 libbase RX 尾页代码洞的 init 域 uid 0 交接载荷 |
| `src/root_payload.c` | RebirthRoot 的 ptrace 注入 root shell 载荷（回退路径） |

## 构建

需要 Android NDK（已在 NDK r29 验证）与 GNU make。NDK 路径可用
`ANDROID_NDK_HOME` 环境变量提供，或通过 `NDK=` 显式指定：

```sh
make clean
make NDK=/path/to/android-ndk
cp build/tool build/root_payload ../../app/src/main/assets/
chmod 755 ../../app/src/main/assets/tool ../../app/src/main/assets/root_payload
```

`make tool` 会从 `dw_payload.S` 生成 `build/dw_payload.bin` 并嵌入 `tool`。
`make root_payload` 生成静态注入载荷 `build/root_payload`。

产物 `tool` 为**动态链接 PIE 可执行文件**：aarch64、bionic libc，动态链接器为
`/system/bin/linker64`。构建不写入 `__DATE__` / `__TIME__`，默认不带 `-g`，
并使用 `-ffile-prefix-map` / `-fmacro-prefix-map` 重写构建路径。

构建后在仓库根执行：

```sh
sh scripts/check-asset-paths.sh app/src/main/assets/tool
sh scripts/check-asset-paths.sh app/src/main/assets/root_payload
```
