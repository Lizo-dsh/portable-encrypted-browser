# PEB — 便携加密浏览器（Portable Encrypted Browser）

把 Chromium 用户配置（Cookie、登录态、书签、历史）装进**加密卷文件**的 Windows 便携浏览器；支持多个 profile（每个 profile 一个加密卷）。
整个目录拷到 U 盘即可带走：不安装、不写注册表、不需要管理员权限；浏览期间数据只在会话目录明文存在，退出后重新加密并擦除。

当前版本：**PEB 1.1.0**（启动器）+ **Chromium 159.0.8154.112-1.1**（ungoogled-chromium）。窗口标题会显示 PEB 版本号，`PEB.exe --version` 输出 `PEB 1.1.0`。

## 目录

```
PEB.exe        启动器（自包含单文件，Win10 x64 可直接运行，约 45 MB）
browser/       ungoogled-chromium 159（去谷歌化 Chromium：无 Google 服务、无遥测、无 Safe Browsing）
browser.manifest  browser/ 的完整性清单（SHA3-256，每个文件一行；随 Chromium 包发布）
profiles/      各 profile 的加密卷：<名字>.volume（内含浏览器配置 + os_crypt 密钥）
flags.txt      （可选）每行一个 Chromium 启动参数
peb.log        运行日志（不记密码）
src/           启动器源码（C#，.NET 9）
```

## 下载与安装（两个压缩包）

发布包拆成两个，更新 PEB 程序时不用重新下载 Chromium：

| 压缩包 | 内容 |
|---|---|
| `PEB-v1.1-win-x64.zip` | `PEB.exe`、`src/`、`README.md`、`build.ps1`、`.gitignore` |
| `ungoogled-chromium-159.0.8154.112-1.1-win-x64.zip` | `browser/`、`browser.manifest` |

把两个压缩包都解压到**同一个目录**（如 U 盘根目录），得到 `PEB.exe`、`browser/`、`browser.manifest` 即可运行。以后只更新 PEB 程序时，只需替换 `PEB.exe`（或重新解压 PEB 包覆盖）——不要动 `browser/` 和 `browser.manifest`。

## 使用

1. 双击 `PEB.exe`，弹出「选择配置」窗口（首次会直接让你新建 profile，默认名 `default`）。
2. **新建**：输入 profile 名 → 设置密码（至少 8 位，输两次）→ 生成 `profiles\<名字>.volume`，自动打开 Chromium。
3. **打开**：选中一个 profile → 输入密码 → 打开 Chromium，Cookie/登录态原样在。
4. **改密码**：选中 profile → 输入当前密码 → 设置新密码；会用新盐、新密钥重加密整个卷，并删除仍可用旧密码打开的 `.bak`。
5. **删除**：选中 profile → 确认后删除 `<名字>.volume`（含 `.bak`/`.tmp`），数据不可恢复。
6. **关闭 Chromium 窗口**：PEB 自动把配置重新加密写回对应卷，然后擦除会话目录并退出。

注意：
- 关闭浏览器窗口后要等 PEB 保存完成（约几秒），再拔 U 盘。
- 密码忘记无法恢复（无后门、无恢复码）；丢密码等于丢数据。
- 命令行可直接打开指定 profile：`PEB.exe --profile work`（不存在则按新建流程设密码）。
- 旧版单卷 `data.volume` 会自动迁移为 `profiles\default.volume`。
- 整个目录（`PEB.exe`、`browser/`、`profiles/`）一起拷走。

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

## 密码与密钥的内存处理

- 密码输入使用 `Forms/NativePasswordBox.cs`：密码框是系统掩码的 TextBox，但读取密码时用 `WM_GETTEXT` 直接读到非托管缓冲区，转 UTF-8 字节后立即清零缓冲区与临时 char[]，**不读 `.Text` 属性、不产生托管 string**。
- 解锁后立即用 PBKDF2 派生 96 字节主密钥（64 字节 XTS + 32 字节 HMAC）保存在 `Volume.VolumeKey` 中，**密码字节当场清零**；整个会话只保留主密钥，退出保存时用同一主密钥重加密（盐不变），不再需要密码。
- 主密钥在退出时 `Dispose()` 清零；AES 的 key schedule 由 .NET 内部持有，无法清零（托管实现的固有限制）。
- 卷头只存盐、迭代次数、算法标识，不存密码。

## 浏览器完整性校验（SHA3-256）

启动时（解锁 profile 之前）用 SHA3-256（FIPS 202）逐个校验 `browser/` 下的所有文件，对照同目录的 `browser.manifest`：
- 任一文件被修改、缺失，或出现清单外的文件，PEB 拒绝启动（退出码 8）并列出问题。
- `browser.manifest` 缺失时首次启动会自动生成（信任首次使用，TOFU），日志记 `browser.manifest missing; generated`。
- 校验 75 个文件（约 430 MB）实测耗时约 6 秒，按文件并行计算。
- 重新生成清单：`PEB.exe --gen-manifest`；只校验不启动：`PEB.exe --verify-browser`（0 通过 / 1 不通过 / 2 清单缺失或格式错误）。
- SHA3-256 为自实现（托管代码，不依赖系统 CNG），自检里用 NIST 官方向量（空串、`abc`、多块 1000 字节）验证。

注意：`browser.manifest` 与 `PEB.exe` 都在 U 盘上是明文，这一层防的是**文件损坏、误替换、混入多余文件**；能改写 U 盘的人可以把清单一起改掉，要防这种篡改需要把清单放进加密卷（受卷 HMAC 保护）或给 exe 做代码签名。

## 从源码构建

需要 .NET 9 SDK，Windows x64。在项目根目录执行：

```powershell
pwsh ./build.ps1
```

生成 `PEB.exe`（自包含单文件）。然后把 [ungoogled-chromium](https://github.com/ungoogled-software/ungoogled-chromium-windows/releases) 的 Windows x64 便携包解压到 `browser/`（确保 `browser/chrome.exe` 存在）。

## 调试/自检

- `PEB.exe --selftest [--log 路径]`：19 项算法与流程自检（XTS/PBKDF2 官方向量、卷往返、错密码、篡改、截断、会话主密钥重存、备份恢复、DPAPI、打包过滤、擦除、改密码重加密并删旧备份、profile 名校验、SHA3-256 官方向量、浏览器清单校验与篡改检测）。
- `PEB.exe --verify-browser [--base 目录]` / `PEB.exe --gen-manifest [--base 目录]`：校验/生成 `browser.manifest`。
- `PEB.exe --test-run <密码> [--profile <名字>] [--keep-session] <chromium 参数...>`：免对话框跑一遍（用于自动化，默认 profile 为 `default`）。
- 会话临时目录默认在安装目录下的 `session\<guid>`（如 U 盘）；安装目录不可写时退回 `%TEMP%\peb\<guid>`；环境变量 `PEB_SESSION_ROOT` 可覆盖。Chromium 子进程的 `TEMP/TMP` 也指向该会话目录，宿主机的 `%TEMP%` 不会收到明文。

## 已知限制

- 浏览器运行期间，解包出的配置在会话目录（默认安装目录下 `session\`）是明文的；PEB 在正常退出后覆写并删除该目录。若进程被强杀或断电，会话目录会残留明文，需手动清理（PEB 下次启动会清理无锁的旧会话目录）。
- SSD/写时复制文件系统上「覆写」不能 100% 保证物理擦除；强对抗场景请配合整盘加密。
- 只支持 Windows x64；未做代码签名，首次运行会出现 SmartScreen/「打开文件 - 安全警告」提示。
- 浏览器完整性清单 `browser.manifest` 是明文文件，只能发现损坏/误替换，不能阻止有意同时改写清单与 PEB.exe 的攻击者。
- 在受限沙箱（如本机 DSH 环境）里 Chromium 需 `flags.txt` 加 `--no-sandbox`；普通 Windows 机器不要加。
- 跨机器/跨用户解密依赖 DPAPI 重封装逻辑，已由自检模拟，未在第二台实体机实测。
