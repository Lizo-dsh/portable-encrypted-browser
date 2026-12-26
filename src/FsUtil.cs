namespace Peb;

public static class FsUtil
{
    /// <summary>Best-effort overwrite with zeros, then delete. Not a guarantee on SSDs.</summary>
    public static void WipeDirectory(string dir)
    {
        if (!Directory.Exists(dir))
            return;

        try
        {
            foreach (string file in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories))
            {
                try
                {
                    FileAttributes attrs = File.GetAttributes(file);
                    if ((attrs & FileAttributes.ReadOnly) != 0)
                        File.SetAttributes(file, attrs & ~FileAttributes.ReadOnly);

                    long len = new FileInfo(file).Length;
                    if (len > 0)
                    {
                        using var fs = new FileStream(file, FileMode.Open, FileAccess.Write, FileShare.None);
                        byte[] zeros = new byte[64 * 1024];
                        long left = len;
                        while (left > 0)
                        {
                            int n = (int)Math.Min(zeros.Length, left);
                            fs.Write(zeros, 0, n);
                            left -= n;
                        }
                        fs.Flush(flushToDisk: true);
                    }
                    File.Delete(file);
                }
                catch
                {
                    // ignore individual failures; final Directory.Delete below reports
                }
            }

            foreach (string sub in Directory.EnumerateDirectories(dir, "*", SearchOption.AllDirectories)
                         .OrderByDescending(d => d.Length))
            {
                try { Directory.Delete(sub, recursive: false); } catch { }
            }
            Directory.Delete(dir, recursive: true);
        }
        catch
        {
            // best effort
        }
    }

    public static bool IsEmpty(string dir)
    {
        return !Directory.Exists(dir) || !Directory.EnumerateFileSystemEntries(dir).Any();
    }
}
