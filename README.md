# Cleaner

Cleaner 是从本机已安装的 `/Applications/Mole.app` 派生出来的本地图形版应用。它复用 Mole 的原始 SwiftUI/AppKit 可执行文件、界面、交互和功能实现，只修改品牌、图标、Bundle/Helper 身份、Sparkle 更新源和会员限制。

当前构建基于 Mole GUI `1.26.0 (445)`，产物安装到 `/Applications/Cleaner.app`。原版 Mole 保持只读，继续作为更新同步的上游来源。

## 已实现

- 保留白底圆角、C 形红龙应用图标 `Assets/AppIcon-1024.png`，以及顶部 S 形红龙 runner 源图 `Assets/SDragonRunner.png`。
- 生成并安装 Cleaner 图标、关于页图标和菜单栏龙动画。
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

## 文件

- `tools/cleaner_sync.py`：身份初始化、反编译补丁、品牌资源替换、签名、Sparkle 归档、本地 feed、同步守护进程。
- `Assets/AppIcon-1024.png`：白底圆角、带留白的 C 形红龙应用图标。
- `Assets/SDragonRunner.png`：顶部菜单栏 S 形挥动红龙 runner 源图。
- `Assets/DragonTemplate.png`、`Assets/DragonTemplate@2x.png`：保留的龙模板素材。

本机运行状态位于 `~/Library/Application Support/CleanerSync/`，其中包含签名身份、Sparkle 密钥、构建缓存和本地更新 feed。私钥不应复制到其他机器。

## 常用命令

```bash
python3 tools/cleaner_sync.py setup
python3 tools/cleaner_sync.py build --install
python3 tools/cleaner_sync.py install-agent
python3 tools/verify_cleaner.py
```

## GitHub 发布

发布构建只在本机运行，因为只有本机安装了原版 Mole。构建流程会生成 arm64 应用、DMG、Sparkle ZIP 和 appcast，然后上传到公开仓库的 Releases：

```bash
python3 tools/cleaner_sync.py release --build-only
python3 tools/cleaner_sync.py release --tag v1.26.0-cleaner.2
```

发布 feed 固定为：

```text
https://github.com/aaa150010/cleaner/releases/latest/download/appcast.xml
```

仓库只提交构建脚本、龙图标资源和说明；不提交 Mole.app、完整反编译工程、签名私钥或本机 `CleanerSync` 状态。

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

同步器轮询 `/Applications/Mole.app` 的版本号和构建号。检测到新版后：

1. 验证原版 Mole 的 Bundle ID 和原始签名 Team ID。
2. 复制原版到暂存区。
3. 在原始 Mach-O 上重新应用 arm64 与 x86_64 最小补丁。
4. 替换品牌、图标、本地化和 Helper 标识。
5. 重新签名整个应用及嵌套组件。
6. 生成 Sparkle ZIP 和 `appcast.xml`，原子更新本地 feed。

如果新版 Mole 的许可证代码发生变化导致补丁签名不再匹配，同步器会停止发布并保留上一个可用版本，不会覆盖 Cleaner 的现有 feed。

Cleaner 保留 Sparkle 原始更新界面，自动检查更新，但安装仍由用户确认。模拟版本测试已确认 Sparkle 能识别本地 feed 中的新构建并显示安装提示。

## 当前补丁锚点

arm64 和 x86_64 都使用完整字节上下文匹配，不依赖固定文件偏移：

- `LicenseGate.licensed`
- `LicenseGate.officialVerdict`
- `LicenseManager.status` setter

当前已验证的补丁结果：

- arm64 与 x86_64 均强制许可证放行和官方构建通过。
- `LicenseManager.status` 保持启动初值 `unknown`。
- 原版 Mole 与 Cleaner 可同时运行。
- 本地 feed、Sparkle 更新检测、版本升级模拟和自签验证均已通过。

后续 Mole 升级的完整执行约定见 `AGENTS.md`。
