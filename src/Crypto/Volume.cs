using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Peb.Crypto;

/// <summary>
/// Encrypted container for the portable browser profile.
/// Crypto suite follows VeraCrypt's non-system AES volume: XTS-AES-256 with
/// 512-byte data units and PBKDF2-HMAC-SHA512 (500,000 iterations by default,
/// 64-byte salt). The container header is this app's own format, so VeraCrypt
/// itself cannot open the file (it is not a filesystem volume).
///
/// Layout (little-endian):
///   0   magic "PEBVOL01" (8)
///   8   version u32 (1)
///   12  kdf u32 (1 = PBKDF2-HMAC-SHA512)
///   16  iterations u32
///   20  cipher u32 (1 = XTS-AES-256, 512-byte units)
///   24  salt (64)
///   88  plaintext length u64
///   96  ciphertext length u64 (multiple of 512)
///   104 reserved (24 bytes, zero)
///   128 ciphertext
///   end-64 HMAC-SHA512 over bytes [0, end-64)
/// </summary>
public static class Volume
{
    public const int HeaderSize = 128;
    public const int SaltSize = 64;
    public const int MacSize = 64;
    public const int DefaultIterations = 500_000;
    public const int MinIterations = 10_000;
    public const int MaxIterations = 5_000_000;

    private const uint Version = 1;
    private const uint KdfPbkdf2Sha512 = 1;
    private const uint CipherXtsAes256 = 1;
    private static readonly byte[] Magic = Encoding.ASCII.GetBytes("PEBVOL01");

    public sealed class WrongPasswordException : Exception
    {
        public WrongPasswordException() : base("密码错误或数据已损坏") { }
    }

    public sealed class CorruptVolumeException : Exception
    {
        public CorruptVolumeException(string message) : base(message) { }
    }

    /// <summary>PBKDF2-HMAC-SHA512 -> 96 bytes: 64-byte XTS key + 32-byte MAC key.</summary>
    public static byte[] DeriveKey(string password, ReadOnlySpan<byte> salt, int iterations)
    {
        byte[] pw = Encoding.UTF8.GetBytes(password);
        try
        {
            return Rfc2898DeriveBytes.Pbkdf2(pw, salt, iterations, HashAlgorithmName.SHA512, 96);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pw);
        }
    }

    public static byte[] Build(string password, byte[] plaintext, int iterations = DefaultIterations)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        if (iterations < MinIterations || iterations > MaxIterations)
            throw new ArgumentOutOfRangeException(nameof(iterations));

        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] key = DeriveKey(password, salt, iterations);
        try
        {
            byte[] xtsKey = key.AsSpan(0, 64).ToArray();
            byte[] macKey = key.AsSpan(64, 32).ToArray();
            try
            {
                int ctLen = checked(((plaintext.Length + XtsAes256.DataUnitSize - 1) / XtsAes256.DataUnitSize) * XtsAes256.DataUnitSize);
                byte[] ciphertext = new byte[ctLen];
                Buffer.BlockCopy(plaintext, 0, ciphertext, 0, plaintext.Length);
                using (var xts = new XtsAes256(xtsKey))
                {
                    xts.Crypt(ciphertext, 0, encrypt: true);
                }

                byte[] header = new byte[HeaderSize];
                Magic.CopyTo(header, 0);
                BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(8), Version);
                BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(12), KdfPbkdf2Sha512);
                BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(16), (uint)iterations);
                BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(20), CipherXtsAes256);
                salt.CopyTo(header, 24);
                BinaryPrimitives.WriteUInt64LittleEndian(header.AsSpan(88), (ulong)plaintext.Length);
                BinaryPrimitives.WriteUInt64LittleEndian(header.AsSpan(96), (ulong)ctLen);

                byte[] mac;
                using (var hmac = new HMACSHA512(macKey))
                {
                    hmac.TransformBlock(header, 0, header.Length, null, 0);
                    hmac.TransformBlock(ciphertext, 0, ciphertext.Length, null, 0);
                    hmac.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
                    mac = hmac.Hash!;
                }

                byte[] result = new byte[HeaderSize + ctLen + MacSize];
                Buffer.BlockCopy(header, 0, result, 0, HeaderSize);
                Buffer.BlockCopy(ciphertext, 0, result, HeaderSize, ctLen);
                Buffer.BlockCopy(mac, 0, result, HeaderSize + ctLen, MacSize);
                CryptographicOperations.ZeroMemory(ciphertext);
                return result;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(xtsKey);
                CryptographicOperations.ZeroMemory(macKey);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public static byte[] Open(byte[] blob, string password)
    {
        ArgumentNullException.ThrowIfNull(blob);
        if (blob.Length < HeaderSize + MacSize)
            throw new CorruptVolumeException("文件过短");
        if (!blob.AsSpan(0, 8).SequenceEqual(Magic))
            throw new CorruptVolumeException("不是 PEB 数据文件");

        uint version = BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(8));
        uint kdf = BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(12));
        uint iterations = BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(16));
        uint cipher = BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(20));
        if (version != Version || kdf != KdfPbkdf2Sha512 || cipher != CipherXtsAes256)
            throw new CorruptVolumeException("不支持的容器版本");
        if (iterations < MinIterations || iterations > MaxIterations)
            throw new CorruptVolumeException("迭代次数非法");

        ulong plainLen = BinaryPrimitives.ReadUInt64LittleEndian(blob.AsSpan(88));
        ulong ctLen = BinaryPrimitives.ReadUInt64LittleEndian(blob.AsSpan(96));
        ulong expectedCt = checked(((plainLen + XtsAes256.DataUnitSize - 1) / XtsAes256.DataUnitSize) * XtsAes256.DataUnitSize);
        if (ctLen != expectedCt)
            throw new CorruptVolumeException("密文长度不一致");
        if ((ulong)blob.Length != (ulong)HeaderSize + ctLen + MacSize)
            throw new CorruptVolumeException("文件长度不一致");

        ReadOnlySpan<byte> salt = blob.AsSpan(24, SaltSize);
        byte[] key = DeriveKey(password, salt, (int)iterations);
        try
        {
            byte[] xtsKey = key.AsSpan(0, 64).ToArray();
            byte[] macKey = key.AsSpan(64, 32).ToArray();
            try
            {
                int ctLenInt = (int)ctLen;
                byte[] expectedMac;
                using (var hmac = new HMACSHA512(macKey))
                {
                    expectedMac = hmac.ComputeHash(blob, 0, HeaderSize + ctLenInt);
                }

                if (!CryptographicOperations.FixedTimeEquals(expectedMac, blob.AsSpan(HeaderSize + ctLenInt, MacSize)))
                    throw new WrongPasswordException();

                byte[] ciphertext = new byte[ctLenInt];
                Buffer.BlockCopy(blob, HeaderSize, ciphertext, 0, ctLenInt);
                using (var xts = new XtsAes256(xtsKey))
                {
                    xts.Crypt(ciphertext, 0, encrypt: false);
                }

                byte[] plaintext = new byte[checked((int)plainLen)];
                Buffer.BlockCopy(ciphertext, 0, plaintext, 0, plaintext.Length);
                CryptographicOperations.ZeroMemory(ciphertext);
                return plaintext;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(xtsKey);
                CryptographicOperations.ZeroMemory(macKey);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>
    /// Writes via a temp file, keeps the previous file as .bak, then swaps in the
    /// new file. Works on FAT32/exFAT USB sticks (no ReplaceFile requirement).
    /// </summary>
    public static void SaveAtomic(string path, byte[] blob)
    {
        string tmp = path + ".tmp";
        string bak = path + ".bak";

        using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            fs.Write(blob, 0, blob.Length);
            fs.Flush(flushToDisk: true);
        }

        bool hadOld = File.Exists(path);
        if (hadOld)
        {
            if (File.Exists(bak))
                File.Delete(bak);
            File.Move(path, bak);
        }

        try
        {
            File.Move(tmp, path);
        }
        catch
        {
            if (hadOld && !File.Exists(path) && File.Exists(bak))
                File.Move(bak, path);
            throw;
        }
    }

    public static byte[] ReadAll(string path) => File.ReadAllBytes(path);
}
