using System.Security.Cryptography;

namespace Peb.Crypto;

/// <summary>
/// XTS-AES-256 with 512-byte data units (IEEE P1619 / VeraCrypt sector mode).
/// Key layout: 64 bytes = 32-byte data key (AES-256) || 32-byte tweak key (AES-256).
/// Tweak for data unit i = AES(tweakKey, little-endian 128-bit i).
/// </summary>
public sealed class XtsAes256 : IDisposable
{
    public const int DataUnitSize = 512;
    public const int BlockSize = 16;

    private readonly Aes _dataEnc;
    private readonly Aes _dataDec;
    private readonly Aes _tweak;

    public XtsAes256(ReadOnlySpan<byte> key64)
    {
        if (key64.Length != 64)
            throw new ArgumentException("XTS-AES-256 requires a 64-byte key", nameof(key64));

        byte[] dataKey = key64[..32].ToArray();
        byte[] tweakKey = key64[32..64].ToArray();

        _dataEnc = Aes.Create();
        _dataEnc.Key = dataKey;
        _dataEnc.Mode = CipherMode.ECB;
        _dataEnc.Padding = PaddingMode.None;

        _dataDec = Aes.Create();
        _dataDec.Key = dataKey;
        _dataDec.Mode = CipherMode.ECB;
        _dataDec.Padding = PaddingMode.None;

        _tweak = Aes.Create();
        _tweak.Key = tweakKey;
        _tweak.Mode = CipherMode.ECB;
        _tweak.Padding = PaddingMode.None;

        CryptographicOperations.ZeroMemory(dataKey);
        CryptographicOperations.ZeroMemory(tweakKey);
    }

    /// <summary>
    /// Encrypts or decrypts <paramref name="buffer"/> in place. Length must be a
    /// multiple of 512; the first data unit is numbered <paramref name="startUnit"/>.
    /// </summary>
    public void Crypt(byte[] buffer, long startUnit, bool encrypt)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        if (buffer.Length % DataUnitSize != 0)
            throw new ArgumentException("buffer length must be a multiple of 512", nameof(buffer));

        int units = buffer.Length / DataUnitSize;
        byte[] tweak = new byte[BlockSize];
        byte[] block = new byte[BlockSize];
        byte[] unitNo = new byte[BlockSize];

        for (int u = 0; u < units; u++)
        {
            Array.Clear(unitNo);
            BitConverter.TryWriteBytes(unitNo.AsSpan(0, 8), startUnit + u);
            _tweak.EncryptEcb(unitNo, tweak, PaddingMode.None);

            int off = u * DataUnitSize;
            for (int j = 0; j < DataUnitSize / BlockSize; j++)
            {
                int b = off + j * BlockSize;
                for (int i = 0; i < BlockSize; i++)
                    block[i] = (byte)(buffer[b + i] ^ tweak[i]);

                if (encrypt)
                    _dataEnc.EncryptEcb(block, block, PaddingMode.None);
                else
                    _dataDec.DecryptEcb(block, block, PaddingMode.None);

                for (int i = 0; i < BlockSize; i++)
                    buffer[b + i] = (byte)(block[i] ^ tweak[i]);

                MulAlpha(tweak);
            }
        }
    }

    /// <summary>Multiply the tweak by x in GF(2^128) (little-endian byte order).</summary>
    private static void MulAlpha(byte[] t)
    {
        byte carry = 0;
        for (int i = 0; i < BlockSize; i++)
        {
            byte b = t[i];
            byte nextCarry = (byte)(b >> 7);
            t[i] = (byte)((b << 1) | carry);
            carry = nextCarry;
        }
        if (carry != 0)
            t[0] ^= 0x87;
    }

    public void Dispose()
    {
        _dataEnc.Dispose();
        _dataDec.Dispose();
        _tweak.Dispose();
    }
}
