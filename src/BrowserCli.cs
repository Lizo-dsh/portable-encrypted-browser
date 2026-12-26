using Peb.Crypto;

namespace Peb;

/// <summary>
/// Command line helpers: PEB.exe --gen-manifest [--base dir] | --verify-browser [--base dir]
/// </summary>
internal static class BrowserCli
{
    public static int Run(string[] args)
    {
        string baseDir = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        for (int i = 1; i < args.Length - 1; i++)
            if (args[i] == "--base")
                baseDir = Path.GetFullPath(args[i + 1]);

        if (args[0] == "--gen-manifest")
        {
            try
            {
                List<ManifestEntry> entries = BrowserIntegrity.BuildManifest(BrowserIntegrity.BrowserDir(baseDir));
                BrowserIntegrity.WriteManifest(baseDir, entries);
                Console.WriteLine("manifest written: " + BrowserIntegrity.ManifestPath(baseDir) + " (" + entries.Count + " files, sha3-256)");
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("gen-manifest failed: " + ex.Message);
                return 2;
            }
        }

        try
        {
            BrowserVerifyResult r = BrowserIntegrity.Verify(baseDir);
            if (r.ManifestMissing)
            {
                Console.Error.WriteLine("browser.manifest missing; run --gen-manifest first");
                return 2;
            }
            if (r.Ok)
            {
                Console.WriteLine("browser integrity OK: " + r.Checked + " files (sha3-256)");
                return 0;
            }
            Console.Error.WriteLine("browser integrity FAILED: " + r.Problems.Count + " problem(s)");
            foreach (string p in r.Problems.Take(50))
                Console.Error.WriteLine("  " + p);
            return 1;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("verify failed: " + ex.Message);
            return 2;
        }
    }
}
