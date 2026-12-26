using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Peb.Crypto;

namespace Peb;

internal sealed class BrowserVerifyResult
{
    public bool ManifestMissing { get; set; }
    public int Checked { get; set; }
    public int Matched { get; set; }
    public List<string> Problems { get; } = new();
    public bool Ok => !ManifestMissing && Problems.Count == 0;
}

internal sealed record ManifestEntry(string HashHex, long Size, string RelPath);

/// <summary>
/// Integrity check of the bundled ungoogled-chromium against browser.manifest.
/// Every file under browser/ is hashed with SHA3-256 (FIPS 202).
/// </summary>
internal static class BrowserIntegrity
{
    public const string ManifestFileName = "browser.manifest";
    private const string HeaderPrefix = "# PEB browser manifest v1";

    public static string ManifestPath(string baseDir) => Path.Combine(baseDir, ManifestFileName);
    public static string BrowserDir(string baseDir) => Path.Combine(baseDir, "browser");

    public static List<ManifestEntry> BuildManifest(string browserDir)
    {
        if (!Directory.Exists(browserDir))
            throw new DirectoryNotFoundException("browser directory not found: " + browserDir);
        var list = new List<ManifestEntry>();
        foreach (string file in Directory.EnumerateFiles(browserDir, "*", SearchOption.AllDirectories))
        {
            string rel = Path.GetRelativePath(browserDir, file).Replace('\\', '/');
            byte[] h = Sha3_256.HashFile(file);
            list.Add(new ManifestEntry(Convert.ToHexString(h).ToLowerInvariant(), new FileInfo(file).Length, rel));
        }
        list.Sort((a, b) => string.CompareOrdinal(a.RelPath, b.RelPath));
        return list;
    }

    public static void WriteManifest(string baseDir, List<ManifestEntry> entries)
    {
        var sb = new StringBuilder();
        sb.AppendLine(HeaderPrefix + " sha3-256");
        foreach (ManifestEntry e in entries)
            sb.Append(e.HashHex).Append("  ").Append(e.Size).Append("  ").AppendLine(e.RelPath);
        string path = ManifestPath(baseDir);
        string tmp = path + ".tmp";
        File.WriteAllText(tmp, sb.ToString(), new UTF8Encoding(false));
        File.Move(tmp, path, overwrite: true);
    }

    public static List<ManifestEntry> ReadManifest(string baseDir)
    {
        string path = ManifestPath(baseDir);
        var entries = new List<ManifestEntry>();
        bool headerSeen = false;
        int lineNo = 0;
        foreach (string raw in File.ReadAllLines(path))
        {
            lineNo++;
            string line = raw.TrimEnd();
            if (line.Length == 0) continue;
            if (line.StartsWith('#'))
            {
                if (line.StartsWith(HeaderPrefix, StringComparison.Ordinal)) headerSeen = true;
                continue;
            }
            int i = line.IndexOf(' ');
            if (i <= 0) throw new InvalidDataException("bad manifest line " + lineNo);
            string hash = line.Substring(0, i);
            if (hash.Length != 64) throw new InvalidDataException("bad hash length at line " + lineNo);
            for (int k = 0; k < hash.Length; k++)
                if (!Uri.IsHexDigit(hash[k])) throw new InvalidDataException("bad hash char at line " + lineNo);
            while (i < line.Length && line[i] == ' ') i++;
            int j = line.IndexOf(' ', i);
            if (j < 0) throw new InvalidDataException("bad manifest line " + lineNo);
            if (!long.TryParse(line.Substring(i, j - i), out long size) || size < 0)
                throw new InvalidDataException("bad size at line " + lineNo);
            while (j < line.Length && line[j] == ' ') j++;
            string rel = line.Substring(j);
            if (rel.Length == 0 || rel.Contains('\\') || Path.IsPathRooted(rel))
                throw new InvalidDataException("bad relative path at line " + lineNo);
            foreach (string part in rel.Split('/'))
                if (part.Length == 0 || part == "." || part == "..")
                    throw new InvalidDataException("bad relative path at line " + lineNo);
            entries.Add(new ManifestEntry(hash.ToLowerInvariant(), size, rel));
        }
        if (!headerSeen) throw new InvalidDataException("manifest header missing");
        return entries;
    }

    public static BrowserVerifyResult Verify(string baseDir)
    {
        var res = new BrowserVerifyResult();
        if (!File.Exists(ManifestPath(baseDir)))
        {
            res.ManifestMissing = true;
            return res;
        }
        List<ManifestEntry> entries = ReadManifest(baseDir);
        res.Checked = entries.Count;
        string browserDir = BrowserDir(baseDir);
        var problems = new ConcurrentBag<string>();
        int matched = 0;
        Parallel.ForEach(entries, e =>
        {
            string full = Path.Combine(browserDir, e.RelPath.Replace('/', Path.DirectorySeparatorChar));
            if (!File.Exists(full))
            {
                problems.Add("missing: " + e.RelPath);
                return;
            }
            try
            {
                byte[] h = Sha3_256.HashFile(full);
                if (!Convert.ToHexString(h).Equals(e.HashHex, StringComparison.OrdinalIgnoreCase))
                    problems.Add("modified: " + e.RelPath);
                else
                    Interlocked.Increment(ref matched);
            }
            catch (Exception ex)
            {
                problems.Add("unreadable: " + e.RelPath + " (" + ex.Message + ")");
            }
        });
        res.Matched = matched;
        if (Directory.Exists(browserDir))
        {
            var known = new HashSet<string>(entries.Select(e => e.RelPath), StringComparer.OrdinalIgnoreCase);
            foreach (string file in Directory.EnumerateFiles(browserDir, "*", SearchOption.AllDirectories))
            {
                string rel = Path.GetRelativePath(browserDir, file).Replace('\\', '/');
                if (!known.Contains(rel))
                    problems.Add("extra: " + rel);
            }
        }
        res.Problems.AddRange(problems.OrderBy(p => p, StringComparer.Ordinal));
        return res;
    }
}
