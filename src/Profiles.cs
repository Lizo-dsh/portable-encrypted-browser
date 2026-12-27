using System.Security.Cryptography;
using Peb.Crypto;

namespace Peb;

/// <summary>Profile volume helpers: naming, listing, deletion and password change.</summary>
internal static class Profiles
{
    public static string VolumePath(string profilesDir, string name) => Path.Combine(profilesDir, name + ".volume");

    public static bool IsValidName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
            return false;
        name = name.Trim();
        if (name.Length == 0 || name.Length > 40)
            return false;
        if (name == "." || name == "..")
            return false;
        foreach (char c in name)
        {
            if (c < 32 || c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' ||
                c == '"' || c == '<' || c == '>' || c == '|')
                return false;
        }
        if (name.EndsWith(' ') || name.EndsWith('.'))
            return false;
        return true;
    }

    public static List<string> ListNames(string profilesDir)
    {
        var names = new List<string>();
        if (!Directory.Exists(profilesDir))
            return names;
        foreach (string f in Directory.EnumerateFiles(profilesDir, "*.volume"))
        {
            string n = Path.GetFileNameWithoutExtension(f);
            if (n.Length > 0)
                names.Add(n);
        }
        names.Sort(StringComparer.OrdinalIgnoreCase);
        return names;
    }

    public static void DeleteVolume(string profilesDir, string name)
    {
        string p = VolumePath(profilesDir, name);
        foreach (string f in new[] { p, p + ".bak", p + ".tmp" })
        {
            try
            {
                if (File.Exists(f))
                    File.Delete(f);
            }
            catch
            {
                // best effort
            }
        }
    }

    /// <summary>
    /// Re-encrypts the volume with a new password (new random salt and key) and removes the
    /// previous .bak, because that backup still opens with the old password.
    /// </summary>
    public static void ChangePassword(string volumePath, byte[] oldPassword, byte[] newPassword)
    {
        byte[] payload = Volume.Open(File.ReadAllBytes(volumePath), oldPassword, out Volume.VolumeKey? oldKey);
        oldKey?.Dispose();
        try
        {
            using var newKey = Volume.Derive(newPassword);
            byte[] blob = Volume.Build(newKey, payload);
            Volume.SaveAtomic(volumePath, blob);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
        try
        {
            if (File.Exists(volumePath + ".bak"))
                File.Delete(volumePath + ".bak");
        }
        catch
        {
            // best effort
        }
    }
}
