# Cleaner

Cleaner 是从本机已安装的 `/Applications/Mole.app` 派生出来的本地图形版应用。它复用 Mole 的原始 SwiftUI/AppKit 可执行文件、界面、交互和功能实现，只修改品牌、图标、Bundle/Helper 身份、Sparkle 更新源和会员限制。

当前构建基于 Mole GUI `1.26.2 (450)`，当前发布构建号为 `450007`（`PATCH_REVISION` 为 `7`，构建号规则为上游构建号 × 1000 + `PATCH_REVISION`），产物安装到 `/Applications/Cleaner.app`。原版 Mole 保持只读，继续作为更新同步的上游来源。

## 已实现

- 应用、Dock、关于页以及 Mole 1.26 新增的棕色/浅色备选图标（`AppIconBrownDark.png`、`AppIconBrownLight.png`）统一使用「蓝月环星」图标，深蓝底上以 C 形蓝月环抱金星；安装和构建时会刷新 `.app` 目录修改时间并重新注册 LaunchServices，避免覆盖安装后 Dock 命中旧图标缓存。
- 菜单栏的小星星落入月牙后，月牙轻轻下沉再回弹。播放速度随 CPU 负载变化，静态模式显示首帧。
- 重命名应用和可执行文件，隔离 Bundle ID `com.lwh.CleanerX`、Helper ID `com.lwh.CleanerX.systemhelper`、偏好域、日志、通知和 URL Scheme。
- 首次安装预置 `onboardingCompleted=1`，跳过在新 Bundle ID 下会空白的原版首次引导窗口，直接进入完整主界面。
- 反编译并修改原始许可证/完整性门禁：
  - `LicenseGate.licensed` 始终为 true。
  - 官方构建判定始终通过。
  - `LicenseManager.status` 写入入口停用，会员 UI 不出现。
  - 购买/激活入口的 URL 改为本机不存在的路径，不连接原付费服务。
- 用本地自签证书重签 Sparkle、Helper 和主程序；Helper 的 `SMPrivilegedExecutables` / `SMAuthorizedClients` 使用本机证书根哈希。
- 生成独立 Sparkle Ed25519 密钥和本地 appcast。
- 安装用户级同步器 `com.lwh.CleanerX.Sync`，监听 `/Applications/Mole.app`，在版本变化时自动重建 Cleaner、签名、打包并更新 `http://127.0.0.1:47832/appcast.xml`。

## 运行环境与前置条件

- macOS arm64（Apple Silicon），发布包仅包含 `arm64` 架构。
- Xcode Command Line Tools（提供 `lipo`、`codesign`、`ditto`、`hdiutil`、`iconutil`、`openssl` 等工具）。
- 系统 Python `/usr/bin/python3`（3.9+），已安装 `cryptography`、`macholib`、`Pillow`。
- GitHub CLI `gh` 已登录账号 `aaa150010`，并已配置到 `https://github.com/aaa150010/cleaner` 的推送权限。
- 本机已安装原版 `/Applications/Mole.app`，Bundle ID 为 `com.tw93.MoleApp`，签名 Team ID 为官方 `5EH69Y5X38`。
- `~/Library/Application Support/CleanerSync/` 中保存自签证书和 Sparkle Ed25519 密钥。这些密钥一旦生成就不能重新生成，否则已安装用户的 Sparkle 更新签名会失效。`setup` 只在全新空目录初始化；只要关键文件部分缺失或证书/公钥彼此不一致就会拒绝执行并报错，必须先从备份恢复原状态。

## 文件

- `tools/cleaner_sync.py`：兼容入口，负责身份初始化、反编译补丁、品牌资源替换、签名、Sparkle 归档、本地 feed、同步守护进程。
- `tools/cleaner/`：模块化的补丁、网络、状态迁移、溯源、健康状态、安装事务和验证实现。
- `tools/verify_cleaner.py`：统一的只读验证工具，支持已安装应用、本地发布产物和 GitHub 公开 feed 三种模式。
- `tools/test_cleaner_*.py`：基于 Python 标准库 `unittest` 的回归测试。
- `Assets/AppIcon-1024.png`：1024 × 1024 的「蓝月环星」图标源图。深蓝底铺满四角，圆角由系统绘制，避免 Dock 叠加灰色外框。
- `Assets/MoonRunner.png`：菜单栏透明动画序列，横排 10 帧，每帧 360 × 250。构建时从中提取默认 6 帧动画和静态图。

本机运行状态位于 `~/Library/Application Support/CleanerSync/`，其中包含签名身份、Sparkle 密钥、构建缓存和本地更新 feed。私钥不应复制到其他机器。

## 常用命令

```bash
python3 tools/cleaner_sync.py setup
python3 tools/cleaner_sync.py build --install
python3 tools/cleaner_sync.py install-agent
python3 tools/cleaner_sync.py patch-audit --arch all
python3 tools/cleaner_sync.py status
python3 tools/cleaner_sync.py doctor
python3 tools/cleaner_sync.py install-release --tag v<version>-cleaner.<revision>
python3 tools/verify_cleaner.py                # 校验 /Applications/Cleaner.app（只读静态检查，不启动应用）
python3 tools/verify_cleaner.py --mode release --require-current-fingerprint
python3 tools/verify_cleaner.py --mode release # 校验 CleanerSync/release 中历史或当前产物
python3 tools/verify_cleaner.py --mode public  # 校验 GitHub latest appcast 及远端 ZIP 哈希和签名
python3 -m unittest discover -s tools -p 'test_*.py' -v
```

在命令前加 `CLEANER_TIMINGS=1` 可将分段耗时输出到 stderr，例如 `CLEANER_TIMINGS=1 python3 tools/verify_cleaner.py --mode release`。记录包括签名、压缩和解压、DMG 创建与挂载、网络请求以及命令总耗时，格式为 `timing dmg.attach elapsed_ms=123.456`。计时记录只包含阶段名称和耗时。同步器计时还记录每轮输入指纹、实际读取 ZIP 计算哈希和状态写入，可用记录条数统计操作次数。

## GitHub 发布

发布构建只在本机运行，因为只有本机安装了原版 Mole。构建流程会生成 arm64 应用、DMG、Sparkle ZIP 和 appcast，然后上传到公开仓库的 Releases。

发布示例（每次修改补丁行为先递增 `tools/cleaner_sync.py` 中的 `PATCH_REVISION`，两条 `release` 命令传同一个新 tag，切勿复用已发布的 tag；构建要求工作区干净，因此先提交源码再构建）：

```bash
python3 -m py_compile tools/cleaner_sync.py tools/cleaner/*.py tools/verify_cleaner.py tools/test_*.py
python3 tools/cleaner_sync.py patch-audit --arch all
python3 -m unittest discover -s tools -p 'test_*.py' -v
# 提交源码更新后执行：
python3 tools/cleaner_sync.py release --build-only --tag v<version>-cleaner.<revision>
python3 tools/verify_cleaner.py --mode release --require-current-fingerprint
# 推送 main 后执行（传同一个新 tag）：
python3 tools/cleaner_sync.py release --tag v<version>-cleaner.<revision>
```

发布流程保障：

- 自 `v1.26.0-cleaner.5` 起写入验证器强制检查主程序与 Helper 可执行权限（主程序必须 `0755`），防止原子重写丢失执行位导致无法启动（`445005` 曾出现此问题，已用 `445006` 修复）。

- `release --build-only` 在干净提交上构建，记录 git HEAD/tree、工具链元数据、应用树哈希和关键文件哈希；在独立临时目录完成签名、打包和完整验证后原子写入 `~/Library/Application Support/CleanerSync/release`。
- 后续 `release --tag` 不重新构建，而是复用并复核同一批产物；上传前强制检查当前分支为 `main`、工作区干净、manifest 提交与 HEAD/tree 一致、HEAD 与 `origin/main` 一致，并校验 tag、远端资产和全量资产 SHA-256。
- 默认 `install-release` 复用校验时挂载的只读 DMG 作为安装源，完成后卸载；安装前校验、复制后的应用校验、失败回滚和启动确认均保留。显式传入 `--dmg` 时继续验证指定文件后再挂载安装。
- 正式发布先创建草稿 Release，下载并核对 DMG、ZIP、`appcast.xml` 的数量、大小和哈希后才转为正式版并设为 `latest`，随后验证公开 `appcast.xml` 与远端 ZIP 的 Ed25519 签名和 SHA-256。
- 显式传入 `--draft` 或 `--prerelease` 时只创建对应状态的 Release，不会修改 `latest`。
- 网络层统一处理 Git、`gh` 和 `curl` 的系统代理与 `CLEANER_PROXY`；配置代理时优先代理，失败后回退直连，本地回环地址始终绕过代理。
- 状态和发布 JSON 使用 `schema_version`，旧格式继续可读；覆盖旧状态前会备份到 `CleanerSync/backups/`，不会重建签名身份或 Sparkle 密钥。

发布 feed 固定为：

```text
https://github.com/aaa150010/cleaner/releases/latest/download/appcast.xml
```

仓库只提交构建脚本、图标资源和说明。Mole.app、完整反编译工程、签名私钥和本机 `CleanerSync` 状态保存在本地。

## 朋友安装

1. 打开 `https://github.com/aaa150010/cleaner/releases/latest`，下载最新的 `Cleaner-*-arm64.dmg`。
2. 打开 DMG，把 `Cleaner.app` 拖到 Applications。
3. 首次打开如果被 macOS 拦截，到“系统设置 → 隐私与安全性”点击“仍要打开”；或在终端执行 `xattr -dr com.apple.quarantine /Applications/Cleaner.app`。
4. 后续版本由应用内的 Sparkle 从公开 GitHub feed 检查并提示安装。

查看同步器状态：

```bash
launchctl print gui/$(id -u)/com.lwh.CleanerX.Sync
tail -f "$HOME/Library/Application Support/CleanerSync/logs/sync.log"
```

本地更新源：

```bash
curl http://127.0.0.1:47832/appcast.xml
```

## 更新逻辑

LaunchAgent `com.lwh.CleanerX.Sync` 直接运行本仓库的 `tools/cleaner_sync.py`（使用 `/usr/bin/python3`），移动或删除该仓库路径会导致同步服务无法运行。

同步器每 20 秒检查上游版本、输入指纹和本地 feed。进程启动后首次检查、ZIP 文件身份或预期哈希变化时，立即读取 ZIP 计算 SHA-256。平稳期间每 10 分钟复验，文件元数据未反映的内容损坏会在复验时发现。健康状态每 60 秒记录一次，构建和失败等状态变化即时记录。脚本或资源变化会自动重载同步器，相同输入指纹连续失败时使用 20s、40s、80s…最高 600s 的退避。`status` 和 `doctor` 会即时全量校验本地 ZIP。

触发重建后的步骤：

1. 验证原版 Mole 的完整代码签名、Bundle ID 和官方签名 Team ID。
2. 在独立临时目录快照复制原版，并在暂存副本上验证 arm64 与 x86_64 补丁锚点。
3. 在原始 Mach-O 上应用补丁、严格替换旧 Bundle ID 与付费入口。
4. 替换品牌、图标、本地化和 Helper 标识。
5. 重新签名整个应用及嵌套组件。
6. 生成使用内容哈希命名的不可变 Sparkle ZIP，在临时目录完成验证后原子替换 `appcast.xml` 和 `preview12.xml`，切换成功后才清理不再引用的旧归档。

本地 profile 使用 `http://127.0.0.1:47832/` 更新源；release profile 的 `SUFeedURL` 使用公开 GitHub feed，二进制中的 preview 更新地址改为本机丢弃端口 `http://127.0.0.1:9/`（Cleaner 只发布 stable 通道，不启用 preview 通道）。

如果新版 Mole 的许可证代码发生变化导致补丁签名不再匹配，或构建/验证任一步骤失败，同步器会停止并保留上一个可用版本，不会覆盖 Cleaner 的现有 feed。

Cleaner 保留 Sparkle 原始更新界面，自动检查更新，但安装仍由用户确认。模拟版本测试已确认 Sparkle 能识别本地 feed 中的新构建并显示安装提示。

## 当前补丁锚点

`patch-audit --arch all` 会列出全部 12 条锚点（arm64 9 条、x86_64 3 条）、命中地址、掩码状态、上下文十六进制和可用的反汇编片段。匹配仍以纯字节和命中数量为准，反汇编只用于诊断：

- `LicenseGate.licensed`
- `LicenseGate.officialVerdict`
- `LicenseManager.status` setter
- 设置页许可证操作 noop
- 首次引导完成默认值（arm64 三处与设置页一处）
- 菜单栏 runner 非模板渲染
- x86_64 对应许可证门禁

当前已验证的补丁结果：

- arm64 与 x86_64 均强制许可证放行和官方构建通过。
- `LicenseManager.status` 保持启动初值 `unknown`。
- 原版 Mole 与 Cleaner 可同时运行。
- 本地 feed、Sparkle 更新检测、版本升级模拟和自签验证均已通过。

后续 Mole 升级的完整执行约定见 `AGENTS.md`。
