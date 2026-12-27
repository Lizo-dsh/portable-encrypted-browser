using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Forms;
using Peb.Crypto;
using Peb.Forms;

namespace Peb;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Length > 0 && args[0] == "--version")
        {
            Console.WriteLine("PEB " + AppInfo.Version);
            return 0;
        }

        if (args.Length > 0 && args[0] == "--selftest")
            return Selftest.Run(args);

        if (args.Length > 0 && (args[0] == "--verify-browser" || args[0] == "--gen-manifest"))
            return BrowserCli.Run(args);

        // Hidden test/automation mode: PEB.exe --test-run <password> [--profile <name>] [--keep-session] <chrome args...>
        // Skips the password dialog and the status window. Never use it in normal operation.
        bool testMode = false;
        string? testPassword = null;
        string? profileArg = null;
        bool keepSession = false;
        var forwardArgs = new List<string>();
        int startIdx = 0;
        if (args.Length >= 2 && args[0] == "--test-run")
        {
            testMode = true;
            testPassword = args[1];
            startIdx = 2;
        }
        for (int i = startIdx; i < args.Length; i++)
        {
            string a = args[i];
            if (a == "--keep-session")
                keepSession = true;
            else if (a == "--profile" && i + 1 < args.Length)
                profileArg = args[++i];
            else if (testMode || !a.StartsWith("--", StringComparison.Ordinal))
                forwardArgs.Add(a);
        }

        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);

        string baseDir = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string chromeExe = Path.Combine(baseDir, "browser", "chrome.exe");
        Log.Init(Path.Combine(baseDir, "peb.log"));
        Log.Info("PEB " + AppInfo.Version + " start, base=" + baseDir);

        string mutexName = "Local\\PEB_" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(baseDir.ToLowerInvariant())))[..16];
        using var mutex = new Mutex(initiallyOwned: true, mutexName, out bool createdNew);
        if (!createdNew)
        {
            MessageBox.Show("PEB 已经在这个目录运行中。", "PEB", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return 2;
        }

        byte[] passwordBytes = Array.Empty<byte>();
        Volume.VolumeKey? vkey = null;
        try
        {
            if (!File.Exists(chromeExe))
            {
                MessageBox.Show("找不到浏览器：\n" + chromeExe + "\n\n请把 ungoogled-chromium 便携版解压到 browser 目录。", "PEB", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 3;
            }

            // Browser integrity: every file under browser/ must match browser.manifest (SHA3-256).
            try
            {
                BrowserVerifyResult integrity = BrowserIntegrity.Verify(baseDir);
                if (integrity.ManifestMissing)
                {
                    List<ManifestEntry> entries = BrowserIntegrity.BuildManifest(BrowserIntegrity.BrowserDir(baseDir));
                    BrowserIntegrity.WriteManifest(baseDir, entries);
                    Log.Warn("browser.manifest missing; generated (" + entries.Count + " files, trust-on-first-use)");
                }
                else if (!integrity.Ok)
                {
                    string detail = string.Join("\n", integrity.Problems.Take(10));
                    Log.Error("browser integrity FAILED: " + integrity.Problems.Count + " problem(s): " + string.Join(" | ", integrity.Problems.Take(10)));
                    if (!testMode)
                        MessageBox.Show("浏览器文件校验失败（可能被修改或损坏）：\n" + detail + "\n\nPEB 已拒绝启动。", "PEB", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return 8;
                }
                else
                {
                    Log.Info("browser integrity OK: " + integrity.Checked + " files");
                }
            }
            catch (Exception ex)
            {
                Log.Error("browser integrity check failed: " + ex.Message);
                if (!testMode)
                    MessageBox.Show("浏览器文件校验出错：\n" + ex.Message, "PEB", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 8;
            }

            string profilesDir = Path.Combine(baseDir, "profiles");
            Directory.CreateDirectory(profilesDir);
            MigrateLegacyVolume(baseDir, profilesDir);

            string profileName;
            if (testMode)
            {
                profileName = profileArg ?? "default";
                passwordBytes = Encoding.UTF8.GetBytes(testPassword!);
            }
            else if (profileArg != null)
            {
                profileName = profileArg;
                if (!Profiles.IsValidName(profileName))
                {
                    MessageBox.Show("配置名不合法：不能为空、不能含路径符号，最长 40 字。", "PEB", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return 1;
                }
                string vp = Profiles.VolumePath(profilesDir, profileName);
                using var dlg = new PasswordForm(!File.Exists(vp));
                if (dlg.ShowDialog() != DialogResult.OK)
                {
                    Log.Info("password dialog cancelled");
                    return 1;
                }
                passwordBytes = dlg.PasswordBytes;
            }
            else
            {
                using var chooser = new ProfileForm(profilesDir);
                if (chooser.ShowDialog() != DialogResult.OK || chooser.SelectedProfile == null)
                {
                    Log.Info("profile dialog cancelled");
                    return 1;
                }
                profileName = chooser.SelectedProfile;
                passwordBytes = chooser.PasswordBytes;
            }

            string volPath = Profiles.VolumePath(profilesDir, profileName);
            string bakPath = volPath + ".bak";
            string tmpPath = volPath + ".tmp";
            Log.Info("profile=" + profileName);

            // Recovery: restore from backup if the main volume is missing.
            if (!File.Exists(volPath) && File.Exists(bakPath))
            {
                try
                {
                    File.Move(bakPath, volPath);
                    Log.Warn("recovered data.volume from .bak");
                }
                catch (Exception ex)
                {
                    Log.Error("recover from .bak failed: " + ex.Message);
                }
            }
            if (File.Exists(tmpPath) && File.Exists(volPath))
            {
                try { File.Delete(tmpPath); } catch { }
            }

            bool isNew = !File.Exists(volPath);

            byte[] payload;
            if (isNew)
            {
                payload = ProfileStore.Pack(Path.Combine(Path.GetTempPath(), "peb-empty-does-not-exist"), null);
                vkey = Volume.Derive(passwordBytes);
            }
            else
            {
                try
                {
                    payload = Volume.Open(File.ReadAllBytes(volPath), passwordBytes, out vkey);
                }
                catch (Volume.WrongPasswordException)
                {
                    MessageBox.Show("密码错误。", "PEB", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return 4;
                }
                catch (Volume.CorruptVolumeException ex)
                {
                    MessageBox.Show("数据文件损坏：" + ex.Message, "PEB", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return 5;
                }
            }
            // The password is no longer needed: the derived master key stays in memory
            // (and is zeroed on Dispose at exit), the password bytes are wiped now.
            CryptographicOperations.ZeroMemory(passwordBytes);
            Log.Info(isNew ? "new volume" : "volume unlocked");

            string sessionRoot = Environment.GetEnvironmentVariable("PEB_SESSION_ROOT") ?? "";
            if (string.IsNullOrWhiteSpace(sessionRoot))
            {
                // Default: keep the plaintext session inside the portable directory (on the USB stick)
                // so the host machine's %TEMP% never receives plaintext. Fall back to %TEMP% if the
                // portable directory is not writable (read-only media).
                sessionRoot = Path.Combine(baseDir, "session");
                try
                {
                    Directory.CreateDirectory(sessionRoot);
                }
                catch
                {
                    sessionRoot = Path.Combine(Path.GetTempPath(), "peb");
                }
            }
            Directory.CreateDirectory(sessionRoot);
            CleanupStaleSessions(sessionRoot);
            string sessionDir = Path.Combine(sessionRoot, Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(sessionDir);
            string profileDir = Path.Combine(sessionDir, "profile");
            using var lockStream = new FileStream(Path.Combine(sessionDir, "owner.lock"), FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);

            byte[]? rawKey = ProfileStore.Unpack(payload, profileDir);
            if (rawKey != null)
            {
                ProfileStore.ApplyOscryptKey(profileDir, rawKey);
                Log.Info("oscrypt key re-wrapped for current user");
            }
            else
            {
                Log.Info("no oscrypt key in payload (fresh profile)");
            }

            var psi = new ProcessStartInfo
            {
                FileName = chromeExe,
                WorkingDirectory = Path.GetDirectoryName(chromeExe)!,
                UseShellExecute = false,
            };
            psi.ArgumentList.Add("--user-data-dir=" + profileDir);
            psi.ArgumentList.Add("--no-first-run");
            psi.ArgumentList.Add("--no-default-browser-check");
            // Keep Chromium's own temp files inside the session directory as well.
            string chromeTmp = Path.Combine(sessionDir, "tmp");
            Directory.CreateDirectory(chromeTmp);
            psi.Environment["TEMP"] = chromeTmp;
            psi.Environment["TMP"] = chromeTmp;

            string flagsFile = Path.Combine(baseDir, "flags.txt");
            if (File.Exists(flagsFile))
            {
                foreach (string line in File.ReadAllLines(flagsFile))
                {
                    string t = line.Trim();
                    if (t.Length > 0 && !t.StartsWith('#'))
                        psi.ArgumentList.Add(t);
                }
            }
            foreach (string a in forwardArgs)
                psi.ArgumentList.Add(a);

            Process? proc;
            try
            {
                proc = Process.Start(psi);
            }
            catch (Exception ex)
            {
                Log.Error("chrome start failed: " + ex);
                MessageBox.Show("启动浏览器失败：" + ex.Message, "PEB", MessageBoxButtons.OK, MessageBoxIcon.Error);
                lockStream.Dispose();
                FsUtil.WipeDirectory(sessionDir);
                return 6;
            }
            if (proc == null)
            {
                MessageBox.Show("启动浏览器失败。", "PEB", MessageBoxButtons.OK, MessageBoxIcon.Error);
                lockStream.Dispose();
                FsUtil.WipeDirectory(sessionDir);
                return 6;
            }
            Log.Info("chrome started, pid=" + proc.Id);

            if (testMode)
            {
                proc.WaitForExit();
            }
            else
            {
                using (var status = new StatusForm(proc))
                {
                    Application.Run(status);
                }
            }

            WaitForProfileRelease(profileDir, 20_000);

            bool saved = false;
            try
            {
                rawKey = ProfileStore.TryGetOscryptKey(profileDir);
                byte[] zip = ProfileStore.Pack(profileDir, rawKey);
                byte[] blob = Volume.Build(vkey!, zip);
                Volume.SaveAtomic(volPath, blob);
                saved = true;
                Log.Info("saved volume bytes=" + blob.Length + " payload=" + zip.Length + " key=" + (rawKey != null));
            }
            catch (Exception ex)
            {
                Log.Error("save failed: " + ex);
                MessageBox.Show("加密保存失败：\n" + ex.Message + "\n\n明文临时目录已保留以便恢复：\n" + sessionDir, "PEB", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }

            lockStream.Dispose();
            if (saved && !keepSession)
            {
                FsUtil.WipeDirectory(sessionDir);
                Log.Info("session wiped");
            }
            else
            {
                Log.Warn("session kept: " + sessionDir);
            }

            return saved ? 0 : 7;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
            vkey?.Dispose();
            try { mutex.ReleaseMutex(); } catch { }
        }
    }

    private static void CleanupStaleSessions(string root)
    {
        try
        {
            foreach (string dir in Directory.EnumerateDirectories(root))
            {
                string lockFile = Path.Combine(dir, "owner.lock");
                bool inUse = false;
                try
                {
                    if (File.Exists(lockFile))
                    {
                        using var fs = new FileStream(lockFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                    }
                }
                catch (IOException)
                {
                    inUse = true;
                }
                catch (UnauthorizedAccessException)
                {
                    inUse = true;
                }

                if (!inUse)
                {
                    FsUtil.WipeDirectory(dir);
                    Log.Info("cleaned stale session: " + dir);
                }
            }
        }
        catch (Exception ex)
        {
            Log.Warn("stale session cleanup failed: " + ex.Message);
        }
    }

    private static void WaitForProfileRelease(string profileDir, int timeoutMs)
    {
        string[] check =
        {
            "Local State",
            Path.Combine("Default", "Preferences"),
            Path.Combine("Default", "Cookies"),
            Path.Combine("Default", "Network", "Cookies"),
        };
        var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (DateTime.UtcNow < deadline)
        {
            bool ok = true;
            foreach (string rel in check)
            {
                string p = Path.Combine(profileDir, rel);
                if (!File.Exists(p))
                    continue;
                try
                {
                    using var fs = new FileStream(p, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                }
                catch (IOException)
                {
                    ok = false;
                    break;
                }
                catch (UnauthorizedAccessException)
                {
                    ok = false;
                    break;
                }
            }
            if (ok)
            {
                Thread.Sleep(300);
                return;
            }
            Thread.Sleep(250);
        }
        Log.Warn("profile files still locked after timeout; packing anyway");
    }

    private static void MigrateLegacyVolume(string baseDir, string profilesDir)
    {
        string legacy = Path.Combine(baseDir, "data.volume");
        string target = Path.Combine(profilesDir, "default.volume");
        if (!File.Exists(legacy) || File.Exists(target))
            return;
        try
        {
            File.Move(legacy, target);
            foreach (string ext in new[] { ".bak", ".tmp" })
            {
                string l = legacy + ext, t = target + ext;
                if (File.Exists(l) && !File.Exists(t))
                    File.Move(l, t);
            }
            Log.Info("migrated data.volume to profiles/default.volume");
        }
        catch (Exception ex)
        {
            Log.Warn("legacy volume migration failed: " + ex.Message);
        }
    }
}
