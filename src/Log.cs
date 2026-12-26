using System.Text;

namespace Peb;

public static class Log
{
    private static readonly object Sync = new();
    private static string _path = "";

    public static void Init(string path)
    {
        _path = path;
        try { File.WriteAllText(_path, "", Encoding.UTF8); } catch { }
    }

    public static void Info(string msg) => Write("INFO", msg);
    public static void Warn(string msg) => Write("WARN", msg);
    public static void Error(string msg) => Write("ERROR", msg);

    private static void Write(string level, string msg)
    {
        lock (Sync)
        {
            try
            {
                File.AppendAllText(_path, $"{DateTime.Now:HH:mm:ss.fff} [{level}] {msg}{Environment.NewLine}", Encoding.UTF8);
            }
            catch
            {
                // logging must never break the app
            }
        }
    }
}
