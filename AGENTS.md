# Cleaner 升级与发布约定

## 触发条件

当用户明确告知 Mole 已更新、升级或需要同步新版，例如“Mole 更新了”“mole 升级了”时，直接完成整套升级流程，无需再次询问是否构建、安装或发布：

1. 检查 `/Applications/Mole.app` 的版本、构建号和签名，并对照当前 `/Applications/Cleaner.app`。
2. 用当前 Mole 二进制逐一验证 `tools/cleaner_sync.py` 的 arm64/x86_64 补丁锚点。若匹配失败或语义变化，重新定位唯一、可验证的锚点后再继续。
3. 必须复用 Mole 原始 GUI 二进制、界面与交互，只维护 Cleaner 的品牌、图标、Bundle/Helper 身份、免费功能、空会员入口和 Sparkle 公开更新源，不按功能重写应用。
4. 运行语法检查并构建 arm64 发布包：

   ```bash
   python3 -m py_compile tools/cleaner_sync.py tools/verify_cleaner.py
   python3 tools/cleaner_sync.py release --build-only --tag v<version>-cleaner.<revision>
   ```

5. 验证 arm64 二进制、签名、Helper 约束、公开 feed、DMG 内容、Sparkle ZIP 与 Ed25519 签名，以及版本/构建号。
6. 先提交并推送本仓库的代码、资源和文档更新到 `main`，再发布 GitHub Release，确保 tag 指向包含本次补丁锚点的提交。
7. 发布并上传 DMG、ZIP 和 `appcast.xml`：

   ```bash
   python3 tools/cleaner_sync.py release --tag v<version>-cleaner.<revision>
   ```

8. 发布后重新验证 `https://github.com/aaa150010/cleaner/releases/latest/download/appcast.xml`，确认它为最新正式版且构建号正确。
9. 将本次发布产出的 DMG 安装到本机 `/Applications/Cleaner.app`，移除下载隔离属性，并确认本机版本/构建号与 GitHub Latest 完全一致。
10. 启动本机最新版做快速验证：直接进入主界面且标签可点击、设置中没有会员/购买入口、Dock 图标为红龙、菜单栏 runner 为红色动态龙。若本次修改了首次启动补丁，还需验证缺少 `onboardingCompleted` 时的首次启动行为。
11. 重启本机同步器以加载最新脚本并确认无报错：

    ```bash
    launchctl kickstart -k gui/$(id -u)/com.lwh.CleanerX.Sync
    ```

12. 最终向用户报告：上游版本、Release 版本/构建号、Release 链接、本机安装状态、推送状态和验证结果。

## 发布规则

- GitHub 仓库只提交构建脚本、龙图标、说明文档和 `AGENTS.md`。
- 禁止提交 `/Applications/Mole.app`、完整反编译工程、签名证书、Sparkle 私钥或本机 `~/Library/Application Support/CleanerSync/`。
- 自签签名身份与 Sparkle 密钥必须长期保留在本机状态目录，不能重新生成，否则已有用户的 Sparkle 更新签名会失效。
- 发布只在安装了原版 Mole 的本机执行，不使用 GitHub Actions。
- 同一个上游版本需要修改补丁行为时，递增 `PATCH_REVISION` 并使用新的 Release tag；每次 Release 必须保持 tag 唯一。
- 任何补丁匹配失败都应停止发布，保留 GitHub 和本机 feed 的上一个可用版本，不能带着部分补丁发布。
