using System.Buffers.Binary;

namespace Peb.Crypto;

/// <summary>
/// Managed SHA3-256 (FIPS 202 / Keccak-f[1600]). Implemented here so it works on
/// every Windows version (the OS CNG provider on Windows 10 does not expose SHA-3).
/// </summary>
public sealed class Sha3_256
{
    private const int Rate = 136; // 1088 bits
    private const int RateWords = Rate / 8;

    private static readonly ulong[] RoundConstants =
    {
        0x0000000000000001UL, 0x0000000000008082UL, 0x800000000000808AUL, 0x8000000080008000UL,
        0x000000000000808BUL, 0x0000000080000001UL, 0x8000000080008081UL, 0x8000000000008009UL,
        0x000000000000008AUL, 0x0000000000000088UL, 0x0000000080008009UL, 0x000000008000000AUL,
        0x000000008000808BUL, 0x800000000000008BUL, 0x8000000000008089UL, 0x8000000000008003UL,
        0x8000000000008002UL, 0x8000000000000080UL, 0x000000000000800AUL, 0x800000008000000AUL,
        0x8000000080008081UL, 0x8000000000008080UL, 0x0000000080000001UL, 0x8000000080008008UL,
    };

    private static readonly int[] Rot =
    {
        0, 1, 62, 28, 27,
        36, 44, 6, 55, 20,
        3, 10, 43, 25, 39,
        41, 45, 15, 21, 8,
        18, 2, 61, 56, 14,
    };

    private readonly ulong[] _state = new ulong[25];
    private readonly byte[] _buffer = new byte[Rate];
    private int _bufLen;
    private bool _finished;

    public void Append(ReadOnlySpan<byte> data)
    {
        if (_finished) throw new InvalidOperationException("hash already finished");
        while (data.Length > 0)
        {
            int take = Math.Min(Rate - _bufLen, data.Length);
            data.Slice(0, take).CopyTo(_buffer.AsSpan(_bufLen));
            _bufLen += take;
            data = data.Slice(take);
            if (_bufLen == Rate)
            {
                AbsorbBlock(_buffer);
                _bufLen = 0;
            }
        }
    }

    public byte[] Finish()
    {
        if (_finished) throw new InvalidOperationException("hash already finished");
        _finished = true;
        for (int i = _bufLen; i < Rate; i++) _buffer[i] = 0;
        _buffer[_bufLen] ^= 0x06;
        _buffer[Rate - 1] ^= 0x80;
        AbsorbBlock(_buffer);
        byte[] output = new byte[32];
        for (int i = 0; i < 4; i++)
            BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(i * 8, 8), _state[i]);
        return output;
    }

    public static byte[] HashData(ReadOnlySpan<byte> data)
    {
        var h = new Sha3_256();
        h.Append(data);
        return h.Finish();
    }

    public static byte[] HashFile(string path)
    {
        var h = new Sha3_256();
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20);
        byte[] buf = new byte[1 << 20];
        int n;
        while ((n = fs.Read(buf, 0, buf.Length)) > 0)
            h.Append(buf.AsSpan(0, n));
        return h.Finish();
    }

    private void AbsorbBlock(ReadOnlySpan<byte> block)
    {
        for (int i = 0; i < RateWords; i++)
            _state[i] ^= BinaryPrimitives.ReadUInt64LittleEndian(block.Slice(i * 8, 8));
        KeccakF1600(_state);
    }

    private static ulong Rotl(ulong v, int n) => n == 0 ? v : (v << n) | (v >> (64 - n));

    private static void KeccakF1600(ulong[] a)
    {
        Span<ulong> c = stackalloc ulong[5];
        Span<ulong> d = stackalloc ulong[5];
        Span<ulong> b = stackalloc ulong[25];

        for (int round = 0; round < 24; round++)
        {
            // theta
            for (int x = 0; x < 5; x++)
                c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
            for (int x = 0; x < 5; x++)
            {
                d[x] = c[(x + 4) % 5] ^ Rotl(c[(x + 1) % 5], 1);
                for (int y = 0; y < 5; y++)
                    a[x + 5 * y] ^= d[x];
            }

            // rho + pi
            for (int x = 0; x < 5; x++)
                for (int y = 0; y < 5; y++)
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = Rotl(a[x + 5 * y], Rot[x + 5 * y]);

            // chi
            for (int x = 0; x < 5; x++)
                for (int y = 0; y < 5; y++)
                    a[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);

            // iota
            a[0] ^= RoundConstants[round];
        }
    }
}
