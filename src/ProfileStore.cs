using System.IO.Compression;
using System.Text;
using System.Text.Json.Nodes;

namespace Peb;

/// <summary>
/// Packs/unpacks the Chromium user-data directory into a zip payload and
/// handles the portable os_crypt key (Chromium encrypts cookies with a
/// DPAPI-wrapped key stored in "Local State"; the raw key travels inside the
/// encrypted container and is re-wrapped for the current Windows user on load).
/// </summary>
public static class ProfileStore
{
    private const string OscryptKeyEntry = "keys/oscrypt.key";
    private const string MetaEntry = "meta.json";
    private const string ProfilePrefix = "profile/";

    private static readonly string[] ExcludedDirs =
    {
        "crashpad",
        "shadercache",
        "grshadercache",
        "graphitedawncache",
        "component_crx_cache",
        "default/cache",
        "default/code cache",
        "default/gpucache",
        "default/dawncache",
        "default/dawngraphitecache",
        "default/dawnwebgpucache",
        "default/service worker/cachestorage",
        "default/service worker/scriptcache",
        "default/media cache",
        "default/gpupersistentcache",
        "default/optimization_guide_hint_cache_store",
        "default/optimization_guide_model_metadata_store",
        "default/safe browsing",
    };

    private static readonly string[] ExcludedFiles =
    {
        "first run",
        "lockfile",
        "singletonlock",
        "singletoncookie",
        "singletonsocket",
    };

    public static bool IsExcluded(string relativePath)
    {
        string p = relativePath.Replace('\\', '/').TrimStart('/').ToLowerInvariant();
        foreach (string f in ExcludedFiles)
        {
            if (p == f)
                return true;
        }
        foreach (string d in ExcludedDirs)
        {
            if (p == d || p.StartsWith(d + "/", StringComparison.Ordinal))
                return true;
        }
        return false;
    }

    /// <summary>Build a zip payload from the profile directory.</summary>
    public static byte[] Pack(string profileDir, byte[]? oscryptRawKey)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            WriteEntry(zip, MetaEntry, Encoding.UTF8.GetBytes(
                "{\"format\":1,\"app\":\"PEB\",\"savedUtc\":\"" + DateTime.UtcNow.ToString("o") + "\"}"));

            if (oscryptRawKey is { Length: > 0 })
                WriteEntry(zip, OscryptKeyEntry, oscryptRawKey);

            if (Directory.Exists(profileDir))
            {
                foreach (string file in Directory.EnumerateFiles(profileDir, "*", SearchOption.AllDirectories))
                {
                    string rel = Path.GetRelativePath(profileDir, file).Replace('\\', '/');
                    if (IsExcluded(rel))
                        continue;
                    byte[] bytes;
                    try
                    {
                        bytes = File.ReadAllBytes(file);
                    }
                    catch (IOException)
                    {
                        // A file still held open by a dying browser process: skip it.
                        continue;
                    }
                    catch (UnauthorizedAccessException)
                    {
                        continue;
                    }
                    WriteEntry(zip, ProfilePrefix + rel, bytes);
                }
            }
        }
        return ms.ToArray();
    }

    private static void WriteEntry(ZipArchive zip, string name, byte[] bytes)
    {
        var entry = zip.CreateEntry(name, CompressionLevel.Fastest);
        using var s = entry.Open();
        s.Write(bytes, 0, bytes.Length);
    }

    /// <summary>Extract a zip payload into profileDir; returns the stored raw os_crypt key if present.</summary>
    public static byte[]? Unpack(byte[] zipBytes, string profileDir)
    {
        Directory.CreateDirectory(profileDir);
        string fullProfile = Path.GetFullPath(profileDir) + Path.DirectorySeparatorChar;
        byte[]? oscryptKey = null;

        using var ms = new MemoryStream(zipBytes, writable: false);
        using var zip = new ZipArchive(ms, ZipArchiveMode.Read);
        foreach (var entry in zip.Entries)
        {
            string name = entry.FullName.Replace('\\', '/');
            if (name == OscryptKeyEntry)
            {
                using var s = entry.Open();
                using var b = new MemoryStream();
                s.CopyTo(b);
                oscryptKey = b.ToArray();
                continue;
            }
            if (name == MetaEntry || !name.StartsWith(ProfilePrefix, StringComparison.Ordinal))
                continue;

            string rel = name[ProfilePrefix.Length..];
            if (rel.Length == 0 || rel.EndsWith('/'))
                continue;

            string target = Path.GetFullPath(Path.Combine(profileDir, rel.Replace('/', Path.DirectorySeparatorChar)));
            if (!target.StartsWith(fullProfile, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("zip 条目路径越界: " + name);

            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            using var src = entry.Open();
            using var dst = new FileStream(target, FileMode.Create, FileAccess.Write, FileShare.None);
            src.CopyTo(dst);
        }
        return oscryptKey;
    }

    /// <summary>Read the raw os_crypt key from "Local State" (DPAPI-unwrapped). Returns null if unavailable.</summary>
    public static byte[]? TryGetOscryptKey(string profileDir)
    {
        string path = Path.Combine(profileDir, "Local State");
        if (!File.Exists(path))
            return null;
        try
        {
            JsonNode? root = JsonNode.Parse(File.ReadAllText(path, Encoding.UTF8));
            string? b64 = root?["os_crypt"]?["encrypted_key"]?.GetValue<string>();
            if (string.IsNullOrEmpty(b64))
                return null;
            byte[] blob = Convert.FromBase64String(b64);
            if (blob.Length <= 5 || !blob.AsSpan(0, 5).SequenceEqual("DPAPI"u8))
                return null;
            return Crypto.Dpapi.Unprotect(blob.AsSpan(5).ToArray());
        }
        catch
        {
            return null;
        }
    }

    /// <summary>Write a raw os_crypt key into "Local State", DPAPI-wrapped for the current Windows user.</summary>
    public static void ApplyOscryptKey(string profileDir, byte[] rawKey)
    {
        string path = Path.Combine(profileDir, "Local State");
        JsonObject root;
        if (File.Exists(path))
        {
            root = JsonNode.Parse(File.ReadAllText(path, Encoding.UTF8)) as JsonObject ?? new JsonObject();
        }
        else
        {
            root = new JsonObject();
        }

        if (root["os_crypt"] is not JsonObject os)
        {
            os = new JsonObject();
            root["os_crypt"] = os;
        }

        byte[] wrapped = Crypto.Dpapi.Protect(rawKey);
        byte[] blob = new byte[5 + wrapped.Length];
        "DPAPI"u8.CopyTo(blob);
        wrapped.CopyTo(blob, 5);
        os["encrypted_key"] = Convert.ToBase64String(blob);
        // App-bound encryption (Chrome 127+) is not used by ungoogled-chromium; if a
        // stale key exists, drop it so Chromium falls back to the DPAPI key above.
        os.Remove("app_bound_encrypted_key");

        string tmp = path + ".pebtmp";
        File.WriteAllText(tmp, root.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = false }), new UTF8Encoding(false));
        if (File.Exists(path))
            File.Delete(path);
        File.Move(tmp, path);
    }
}
