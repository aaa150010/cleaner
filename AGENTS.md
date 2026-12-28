# Cleaner 升级与发布约定

## 触发条件

当用户明确告知 Mole 已更新、升级或需要同步新版，例如“Mole 更新了”“mole 升级了”时，直接完成整套升级流程，无需再次询问是否构建、安装或发布：

安装命令会始终启动新版本；不要截图或代替用户做界面、交互或功能验收，只需告诉用户“已安装完成，请自行验证”。

1. 检查 `/Applications/Mole.app` 的版本、构建号和签名，并对照当前 `/Applications/Cleaner.app`。
2. 用当前 Mole 二进制逐一验证 arm64/x86_64 补丁锚点：

   ```bash
   python3 tools/cleaner_sync.py patch-audit --arch all
   ```

   若匹配失败或语义变化，重新定位唯一、可验证的锚点后再继续。
3. 必须复用 Mole 原始 GUI 二进制、界面与交互，只维护 Cleaner 的品牌、图标、Bundle/Helper 身份、免费功能、空会员入口和 Sparkle 公开更新源，不按功能重写应用。
4. 运行语法检查、单元测试，将本次改动提交到本地 `main` 后在干净提交上构建 arm64 发布包（构建会拒绝脏工作区）：

   ```bash
   python3 -m py_compile tools/cleaner_sync.py tools/cleaner/*.py tools/verify_cleaner.py tools/test_*.py
   python3 -m unittest discover -s tools -p 'test_*.py' -v
   python3 tools/cleaner_sync.py release --build-only --tag v<version>-cleaner.<revision>
   ```

5. 验证 arm64 二进制、签名、Helper 约束、DMG 内容、Sparkle ZIP 与 Ed25519 签名、manifest 哈希、git 溯源，以及版本/构建号：

   ```bash
   python3 tools/verify_cleaner.py --mode release --require-current-fingerprint
   ```

6. 将构建验证通过的提交推送到 `main`，确认 `HEAD` 与 `origin/main` 一致，再发布 GitHub Release，确保 tag 指向包含本次补丁锚点的提交。
7. 发布并上传 DMG、ZIP 和 `appcast.xml`：

   ```bash
   python3 tools/cleaner_sync.py release --tag v<version>-cleaner.<revision>
   ```

8. 发布后重新验证 `https://github.com/aaa150010/cleaner/releases/latest/download/appcast.xml`，确认它为最新正式版且构建号正确：

   ```bash
   python3 tools/verify_cleaner.py --mode public
   ```

   该命令同时确认公开 `appcast.xml` 为最新正式版、构建号正确且远端 ZIP 哈希/签名匹配。
9. 用本次发布产出的 DMG 安装并启动 `/Applications/Cleaner.app`（先优雅退出运行中的旧进程；退出失败则中止安装）。安装命令会移除下载隔离属性、校验已安装应用与 Release 产物一致并始终启动新版本：

   ```bash
   python3 tools/cleaner_sync.py install-release --tag v<version>-cleaner.<revision>
   python3 tools/verify_cleaner.py
   ```

10. 重启本机同步器以加载最新脚本并确认无报错：

    ```bash
    launchctl kickstart -k gui/$(id -u)/com.lwh.CleanerX.Sync
    ```

11. 最终向用户报告：上游版本、Release 版本/构建号、Release 链接和推送状态，并明确告知“已安装完成，请自行验证”。

## 发布规则

- GitHub 仓库只提交构建脚本、蓝月环星图标、菜单栏动画资源、说明文档和 `AGENTS.md`。
- 禁止提交 `/Applications/Mole.app`、完整反编译工程、签名证书、Sparkle 私钥或本机 `~/Library/Application Support/CleanerSync/`。
- 自签签名身份与 Sparkle 密钥必须长期保留在本机状态目录，不能重新生成，否则已有用户的 Sparkle 更新签名会失效。
- 发布只在安装了原版 Mole 的本机执行，不使用 GitHub Actions。
- 同一个上游版本需要修改补丁行为时，递增 `PATCH_REVISION` 并使用新的 Release tag；每次 Release 必须保持 tag 唯一。
- 任何补丁匹配失败都应停止发布，保留 GitHub 和本机 feed 的上一个可用版本，不能带着部分补丁发布。
- 发布流程中的自动完整性检查可以保留；安装命令会按约定始终启动新版本，但不要截图或代替用户做人工界面验收。
