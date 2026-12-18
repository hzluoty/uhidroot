# 真机现场记录

旧版内核链的真机记录已随执行链迁移清理。新链（CVE-2026-143204 + CVE-2026-145930）的现场记录
建议包含以下字段：

- `uname -r`、设备代号、系统 build、SELinux 状态；
- `tool.log` 中的 `STAGE*` / `STEP*` / `PWN_SUCCESS` 标记；
- DirtyWrap 阶段使用的 libbase 路径、hook site、cave 与触发属性；
- `late-load.txt` 中的 guard 卸载与 `ksud late-load` 结果。
