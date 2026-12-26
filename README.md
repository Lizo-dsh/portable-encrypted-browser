# PEB — 便携加密浏览器（Portable Encrypted Browser）

把一份 Chromium 用户配置（Cookie、登录态、书签、历史）装进**一个加密文件** `data.volume` 的 Windows 便携浏览器。
整个目录拷到 U 盘即可带走：不安装、不写注册表、不需要管理员权限；浏览期间数据只在临时目录明文存在，退出后重新加密并擦除。

## 目录

```
PEB.exe        启动器（自包含单文件，Win10 x64 可直接运行，约 45 MB）
browser/       ungoogled-chromium 159（去谷歌化 Chromium：无 Google 服务、无遥测、无 Safe Browsing）
data.volume    加密数据卷（首次运行后生成；内含浏览器配置 + os_crypt 密钥）
flags.txt      （可选）每行一个 Chromium 启动参数
peb.log        运行日志（不记密码）
src/           启动器源码（C#，.NET 9）
```

## 使用

1. 双击 `PEB.exe`。
2. **首次**：弹出「设置密码（至少 8 位）」，输两次 → 生成 `data.volume`，自动打开 Chromium。
3. **之后**：弹出解锁框，输入密码 → 打开 Chromium，Cookie/登录态原样在。
4. **关闭 Chromium 窗口**：PEB 自动把配置重新加密写回 `data.volume`，然后擦除临时会话目录并退出。

注意：
- 关闭浏览器窗口后要等 PEB 弹窗/日志出现保存完成（约几秒），再拔 U 盘。
- 密码忘记无法恢复（无后门、无恢复码）；丢密码等于丢数据。
- `data.volume` 与 `PEB.exe` 配套使用；换机器时把整个目录一起拷走。

## flags.txt（可选）

纯文本，每行一个 Chromium 参数，`#` 开头为注释。例如走本地代理：

```
--proxy-server=socks5://127.0.0.1:10808
```

也可在命令行给 URL：`PEB.exe https://example.com`。

## 加密设计

- 容器格式：自有头 + 密文 + HMAC。头含盐、KDF 参数、长度；**不是 VeraCrypt 卷文件**，VeraCrypt 本体打不开（卷内无文件系统，只有一段 zip 载荷）。
- KDF：PBKDF2-HMAC-SHA512，500 000 次迭代，64 字节随机盐。
- 加密：XTS-AES-256（数据单元 512 字节，tweak=单元号），密钥 96 字节 = 64 字节 XTS + 32 字节 HMAC-SHA512。
- 完整性：HMAC-SHA512 覆盖头 + 密文；错密码、篡改、截断都会拒绝打开。
- 原子保存：写 `.tmp` → fsync → 旧卷改 `.bak` → 改名替换；崩溃时下次启动自动从 `.bak` 恢复。
- Chromium 的 `os_crypt` 密钥随卷保存；解包时用当前 Windows 用户的 DPAPI 重新封装写入 `Local State`，换机器/换用户后仍可解出 Cookie（DPAPI 只保护本机临时副本）。
- 卷内只打包必要配置：`profile/`（排除缓存、GPU 缓存、Crashpad 等）与 `keys/oscrypt.key`。

## 从源码构建

需要 .NET 9 SDK，Windows x64。在项目根目录执行：

```powershell
pwsh ./build.ps1
```

生成 `PEB.exe`（自包含单文件）。然后把 [ungoogled-chromium](https://github.com/ungoogled-software/ungoogled-chromium-windows/releases) 的 Windows x64 便携包解压到 `browser/`（确保 `browser/chrome.exe` 存在）。

## 调试/自检

- `PEB.exe --selftest [--log 路径]`：14 项算法与流程自检（XTS/PBKDF2 官方向量、卷往返、错密码、篡改、截断、备份恢复、DPAPI、打包过滤、擦除）。
- `PEB.exe --test-run <密码> [--keep-session] <chromium 参数...>`：免对话框跑一遍（用于自动化）。
- 会话临时目录默认在安装目录下的 `session\<guid>`（如 U 盘）；安装目录不可写时退回 `%TEMP%\peb\<guid>`；环境变量 `PEB_SESSION_ROOT` 可覆盖。Chromium 子进程的 `TEMP/TMP` 也指向该会话目录，宿主机的 `%TEMP%` 不会收到明文。

## 已知限制

- 浏览器运行期间，解包出的配置在会话目录（默认安装目录下 `session\`）是明文的；PEB 在正常退出后覆写并删除该目录。若进程被强杀或断电，会话目录会残留明文，需手动清理（PEB 下次启动会清理无锁的旧会话目录）。
- SSD/写时复制文件系统上「覆写」不能 100% 保证物理擦除；强对抗场景请配合整盘加密。
- 只支持 Windows x64；未做代码签名，首次运行会出现 SmartScreen/「打开文件 - 安全警告」提示。
- 在受限沙箱（如本机 DSH 环境）里 Chromium 需 `flags.txt` 加 `--no-sandbox`；普通 Windows 机器不要加。
- 跨机器/跨用户解密依赖 DPAPI 重封装逻辑，已由自检模拟，未在第二台实体机实测。
