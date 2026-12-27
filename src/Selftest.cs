using System.Security.Cryptography;
using System.Text;
using Peb.Crypto;

namespace Peb;

internal static class Selftest
{
    private static int _passed;
    private static int _failed;
    private static readonly StringBuilder Output = new();

    public static int Run(string[] args)
    {
        try
        {
            string logPath = Path.Combine(AppContext.BaseDirectory, "selftest.log");
            for (int i = 1; i < args.Length - 1; i++)
                if (args[i] == "--log")
                    logPath = args[i + 1];

            RunTests();

            string text = Output.ToString();
            try { File.WriteAllText(logPath, text, Encoding.UTF8); } catch { }
            return _failed == 0 ? 0 : 1;
        }
        catch (Exception ex)
        {
            try
            {
                string logPath = Path.Combine(AppContext.BaseDirectory, "selftest.log");
                File.WriteAllText(logPath, "SELFTEST CRASH: " + ex, Encoding.UTF8);
            }
            catch { }
            return 2;
        }
    }

    private static void Check(string name, Action body)
    {
        try
        {
            body();
            _passed++;
            Output.AppendLine("PASS " + name);
        }
        catch (Exception ex)
        {
            _failed++;
            Output.AppendLine("FAIL " + name + ": " + ex.Message);
        }
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition)
            throw new Exception(message);
    }

    private static byte[] Pw(string s) => Encoding.UTF8.GetBytes(s);

    private static void RunTests()
    {
        Check("xts-aes-256 vector 10 encrypt", () =>
        {
            byte[] key = Convert.FromHexString(XtsVectors.Key1Hex + XtsVectors.Key2Hex);
            byte[] pt = Convert.FromHexString(XtsVectors.PlaintextHex);
            byte[] expected = Convert.FromHexString(XtsVectors.CiphertextHex);
            using var xts = new XtsAes256(key);
            byte[] buf = (byte[])pt.Clone();
            xts.Crypt(buf, XtsVectors.DataUnitNo, encrypt: true);
            Assert(buf.AsSpan().SequenceEqual(expected), "ciphertext mismatch");
        });

        Check("xts-aes-256 vector 10 decrypt", () =>
        {
            byte[] key = Convert.FromHexString(XtsVectors.Key1Hex + XtsVectors.Key2Hex);
            byte[] expected = Convert.FromHexString(XtsVectors.PlaintextHex);
            byte[] ct = Convert.FromHexString(XtsVectors.CiphertextHex);
            using var xts = new XtsAes256(key);
            byte[] buf = (byte[])ct.Clone();
            xts.Crypt(buf, XtsVectors.DataUnitNo, encrypt: false);
            Assert(buf.AsSpan().SequenceEqual(expected), "plaintext mismatch");
        });

        Check("pbkdf2-hmac-sha512 vector", () =>
        {
            byte[] got = Rfc2898DeriveBytes.Pbkdf2(
                Encoding.UTF8.GetBytes(XtsVectors.Pbkdf2Password),
                Convert.FromHexString(XtsVectors.Pbkdf2SaltHex),
                XtsVectors.Pbkdf2Iterations,
                HashAlgorithmName.SHA512,
                64);
            Assert(got.AsSpan().SequenceEqual(Convert.FromHexString(XtsVectors.Pbkdf2Expected64Hex)), "pbkdf2 mismatch");
        });

        Check("volume roundtrip (500k iterations)", () =>
        {
            byte[] plain = RandomNumberGenerator.GetBytes(100_000);
            byte[] pw = Pw("correct horse battery staple");
            byte[] blob = Volume.Build(pw, plain);
            Assert(blob.Length == Volume.HeaderSize + ((plain.Length + 511) / 512) * 512 + Volume.MacSize, "bad blob size");
            byte[] got = Volume.Open(blob, pw);
            Assert(got.AsSpan().SequenceEqual(plain), "roundtrip mismatch");
            CryptographicOperations.ZeroMemory(pw);
        });

        Check("volume roundtrip (empty payload)", () =>
        {
            byte[] blob = Volume.Build(Pw("pw-empty"), Array.Empty<byte>(), iterations: 10_000);
            byte[] got = Volume.Open(blob, Pw("pw-empty"));
            Assert(got.Length == 0, "expected empty");
        });

        Check("volume roundtrip (exact 512 bytes)", () =>
        {
            byte[] plain = RandomNumberGenerator.GetBytes(512);
            byte[] blob = Volume.Build(Pw("pw-512"), plain, iterations: 10_000);
            Assert(Volume.Open(blob, Pw("pw-512")).AsSpan().SequenceEqual(plain), "roundtrip mismatch");
        });

        Check("wrong password rejected", () =>
        {
            byte[] blob = Volume.Build(Pw("right-pw"), RandomNumberGenerator.GetBytes(4096), iterations: 10_000);
            bool threw = false;
            try { Volume.Open(blob, Pw("wrong-pw")); } catch (Volume.WrongPasswordException) { threw = true; }
            Assert(threw, "wrong password did not throw WrongPasswordException");
        });

        Check("tampered ciphertext rejected", () =>
        {
            byte[] blob = Volume.Build(Pw("tamper-pw"), RandomNumberGenerator.GetBytes(4096), iterations: 10_000);
            blob[Volume.HeaderSize + 10] ^= 0x01;
            bool threw = false;
            try { Volume.Open(blob, Pw("tamper-pw")); } catch (Volume.WrongPasswordException) { threw = true; }
            Assert(threw, "tampered blob did not fail");
        });

        Check("tampered header rejected", () =>
        {
            byte[] blob = Volume.Build(Pw("hdr-pw"), RandomNumberGenerator.GetBytes(4096), iterations: 10_000);
            blob[24] ^= 0x01; // salt
            bool threw = false;
            try { Volume.Open(blob, Pw("hdr-pw")); } catch (Volume.WrongPasswordException) { threw = true; }
            Assert(threw, "tampered header did not fail");
        });

        Check("truncated blob rejected", () =>
        {
            byte[] blob = Volume.Build(Pw("trunc-pw"), RandomNumberGenerator.GetBytes(4096), iterations: 10_000);
            bool threw = false;
            try { Volume.Open(blob[..(blob.Length - 10)], Pw("trunc-pw")); } catch (Volume.CorruptVolumeException) { threw = true; }
            Assert(threw, "truncated blob did not fail");
        });

        Check("session key re-saves without the password", () =>
        {
            byte[] plain = RandomNumberGenerator.GetBytes(2048);
            byte[] pw = Pw("session-key-pw");
            byte[] blob1 = Volume.Build(pw, plain, iterations: 10_000);
            byte[] got1 = Volume.Open(blob1, pw, out Volume.VolumeKey? key);
            Assert(key != null, "no session key returned");
            Assert(got1.AsSpan().SequenceEqual(plain), "first open mismatch");
            byte[] blob2 = Volume.Build(key!, plain);
            Assert(blob2.AsSpan().SequenceEqual(blob1), "same key should produce identical blob");
            key!.Dispose();
            Assert(key.Key.All(b => b == 0), "key not zeroed on Dispose");
            Assert(Volume.Open(blob2, pw).AsSpan().SequenceEqual(plain), "re-open mismatch");
            CryptographicOperations.ZeroMemory(pw);
        });

        Check("save atomic keeps .bak", () =>
        {
            string dir = Path.Combine(Path.GetTempPath(), "peb-selftest-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                string path = Path.Combine(dir, "data.volume");
                Volume.SaveAtomic(path, new byte[] { 1, 2, 3 });
                Volume.SaveAtomic(path, new byte[] { 4, 5, 6 });
                Assert(File.ReadAllBytes(path).AsSpan().SequenceEqual(new byte[] { 4, 5, 6 }), "new content");
                Assert(File.ReadAllBytes(path + ".bak").AsSpan().SequenceEqual(new byte[] { 1, 2, 3 }), "bak content");
                Assert(!File.Exists(path + ".tmp"), "tmp should be gone");
            }
            finally
            {
                FsUtil.WipeDirectory(dir);
            }
        });

        Check("dpapi roundtrip", () =>
        {
            byte[] data = RandomNumberGenerator.GetBytes(32);
            byte[] prot = Dpapi.Protect(data);
            byte[] back = Dpapi.Unprotect(prot);
            Assert(back.AsSpan().SequenceEqual(data), "dpapi roundtrip mismatch");
        });

        Check("profile pack/unpack with exclusions and oscrypt key", () =>
        {
            string dir = Path.Combine(Path.GetTempPath(), "peb-selftest-" + Guid.NewGuid().ToString("N"));
            string profile = Path.Combine(dir, "profile");
            Directory.CreateDirectory(Path.Combine(profile, "Default", "Network"));
            Directory.CreateDirectory(Path.Combine(profile, "Default", "Cache"));
            Directory.CreateDirectory(Path.Combine(profile, "Crashpad"));
            try
            {
                File.WriteAllText(Path.Combine(profile, "Default", "Network", "Cookies"), "cookie-data");
                File.WriteAllText(Path.Combine(profile, "Default", "History"), "history-data");
                File.WriteAllText(Path.Combine(profile, "Default", "Cache", "junk"), "cache-data");
                File.WriteAllText(Path.Combine(profile, "Crashpad", "dump"), "crash-data");
                File.WriteAllText(Path.Combine(profile, "First Run"), "x");

                byte[] rawKey = RandomNumberGenerator.GetBytes(32);
                // simulate a Local State written on another machine (just needs valid JSON here)
                File.WriteAllText(Path.Combine(profile, "Local State"), "{\"os_crypt\":{\"encrypted_key\":\"\"}}");

                byte[] zip = ProfileStore.Pack(profile, rawKey);
                string outDir = Path.Combine(dir, "out");
                byte[]? key2 = ProfileStore.Unpack(zip, outDir);
                Assert(key2 != null && key2.AsSpan().SequenceEqual(rawKey), "oscrypt key mismatch");
                Assert(File.ReadAllText(Path.Combine(outDir, "Default", "Network", "Cookies")) == "cookie-data", "cookies missing");
                Assert(File.ReadAllText(Path.Combine(outDir, "Default", "History")) == "history-data", "history missing");
                Assert(!File.Exists(Path.Combine(outDir, "Default", "Cache", "junk")), "cache should be excluded");
                Assert(!File.Exists(Path.Combine(outDir, "Crashpad", "dump")), "crashpad should be excluded");
                Assert(!File.Exists(Path.Combine(outDir, "First Run")), "First Run should be excluded");

                // re-wrap for this user, then read back
                ProfileStore.ApplyOscryptKey(outDir, rawKey);
                byte[]? key3 = ProfileStore.TryGetOscryptKey(outDir);
                Assert(key3 != null && key3.AsSpan().SequenceEqual(rawKey), "rewrapped key mismatch");
            }
            finally
            {
                FsUtil.WipeDirectory(dir);
            }
        });

        Check("wipe removes directory", () =>
        {
            string dir = Path.Combine(Path.GetTempPath(), "peb-selftest-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(Path.Combine(dir, "a"));
            File.WriteAllBytes(Path.Combine(dir, "a", "b.bin"), RandomNumberGenerator.GetBytes(200_000));
            FsUtil.WipeDirectory(dir);
            Assert(!Directory.Exists(dir), "dir still exists after wipe");
        });

        Check("profile password change re-encrypts and drops old backup", () =>
        {
            string dir = Path.Combine(Path.GetTempPath(), "peb-selftest-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                string path = Path.Combine(dir, "default.volume");
                byte[] payload = Encoding.UTF8.GetBytes("payload-" + Guid.NewGuid().ToString("N"));
                byte[] oldPw = Pw("old-pass-123");
                byte[] newPw = Pw("new-pass-456");
                Volume.SaveAtomic(path, Volume.Build(oldPw, payload));
                Volume.SaveAtomic(path, Volume.Build(oldPw, payload)); // creates .bak
                Profiles.ChangePassword(path, oldPw, newPw);
                bool oldRejected = false;
                try { Volume.Open(File.ReadAllBytes(path), oldPw); }
                catch (Volume.WrongPasswordException) { oldRejected = true; }
                Assert(oldRejected, "old password still opens volume");
                byte[] back = Volume.Open(File.ReadAllBytes(path), newPw);
                Assert(back.AsSpan().SequenceEqual(payload), "payload mismatch after password change");
                Assert(!File.Exists(path + ".bak"), ".bak with old password should be removed");
                CryptographicOperations.ZeroMemory(oldPw);
                CryptographicOperations.ZeroMemory(newPw);
            }
            finally
            {
                FsUtil.WipeDirectory(dir);
            }
        });

        Check("profile name validation", () =>
        {
            Assert(Profiles.IsValidName("work"), "work should be valid");
            Assert(Profiles.IsValidName("工作"), "chinese name should be valid");
            Assert(!Profiles.IsValidName("a/b"), "slash should be invalid");
            Assert(!Profiles.IsValidName(".."), "dotdot should be invalid");
            Assert(!Profiles.IsValidName(""), "empty should be invalid");
        });

        Check("sha3-256 known vectors", () =>
        {
            Assert(Convert.ToHexString(Sha3_256.HashData(Array.Empty<byte>())).ToLowerInvariant()
                == "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a", "empty vector");
            Assert(Convert.ToHexString(Sha3_256.HashData(Encoding.UTF8.GetBytes("abc"))).ToLowerInvariant()
                == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532", "abc vector");
            Assert(Convert.ToHexString(Sha3_256.HashData(Encoding.UTF8.GetBytes("PEB browser integrity test"))).ToLowerInvariant()
                == "78068c5dc6f62bced5bc6ba76db85d9bc1c20602dfcb8728ea25cb3e7a5fb5eb", "PEB vector");
            byte[] data = new byte[1000];
            for (int i = 0; i < data.Length; i++) data[i] = (byte)((i * 7 + 3) & 0xff);
            Assert(Convert.ToHexString(Sha3_256.HashData(data)).ToLowerInvariant()
                == "bd8b4d76041e0135e53fab1aaf425c7b1c129d8878ffb64cc31230ccafd7dc7c", "1000-byte multi-block vector");
        });

        Check("browser manifest verify and tamper detection", () =>
        {
            string dir = Path.Combine(Path.GetTempPath(), "peb-selftest-" + Guid.NewGuid().ToString("N"));
            string browser = Path.Combine(dir, "browser");
            Directory.CreateDirectory(Path.Combine(browser, "sub"));
            try
            {
                File.WriteAllText(Path.Combine(browser, "a.txt"), "alpha");
                File.WriteAllBytes(Path.Combine(browser, "sub", "b.bin"), RandomNumberGenerator.GetBytes(4096));

                List<ManifestEntry> entries = BrowserIntegrity.BuildManifest(browser);
                Assert(entries.Count == 2, "expected 2 manifest entries");
                BrowserIntegrity.WriteManifest(dir, entries);

                BrowserVerifyResult ok = BrowserIntegrity.Verify(dir);
                Assert(ok.Ok && ok.Checked == 2 && ok.Matched == 2, "clean tree should verify");

                // modify a file
                File.WriteAllText(Path.Combine(browser, "a.txt"), "alphX");
                BrowserVerifyResult modified = BrowserIntegrity.Verify(dir);
                Assert(!modified.Ok && modified.Problems.Any(p => p.StartsWith("modified: a.txt")), "modified file not detected");

                // restore, then delete a file
                File.WriteAllText(Path.Combine(browser, "a.txt"), "alpha");
                File.Delete(Path.Combine(browser, "sub", "b.bin"));
                BrowserVerifyResult missing = BrowserIntegrity.Verify(dir);
                Assert(!missing.Ok && missing.Problems.Any(p => p.StartsWith("missing: sub/b.bin")), "missing file not detected");

                // extra file
                File.WriteAllBytes(Path.Combine(browser, "sub", "b.bin"), new byte[4096]);
                BrowserIntegrity.WriteManifest(dir, BrowserIntegrity.BuildManifest(browser));
                File.WriteAllText(Path.Combine(browser, "injected.dll"), "x");
                BrowserVerifyResult extra = BrowserIntegrity.Verify(dir);
                Assert(!extra.Ok && extra.Problems.Any(p => p.StartsWith("extra: injected.dll")), "extra file not detected");

                // missing manifest is reported
                File.Delete(BrowserIntegrity.ManifestPath(dir));
                Assert(BrowserIntegrity.Verify(dir).ManifestMissing, "missing manifest not reported");
            }
            finally
            {
                FsUtil.WipeDirectory(dir);
            }
        });

        Output.AppendLine($"SUMMARY passed={_passed} failed={_failed}");
    }
}
