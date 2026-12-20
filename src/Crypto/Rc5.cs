using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace CryptCourse.Crypto;

public sealed class Rc5 : IBlockCipher
{
    private const int Rounds = 12;
    private const uint P32 = 0xB7E15163; // ODD((e - 2) ^ (2^w)
    private const uint Q32 = 0x9E3779B9; // ODD(((1 + sqrt(5)) / 2 - 1) ^ (2^w))
    private readonly uint[] subkeys = new uint[2 * (Rounds + 1)];
    private bool disposed;

    public int BlockSize => 8;

    public Rc5(ReadOnlySpan<byte> key)
    {
        if (key.Length != 16)
            throw new ArgumentException("RC5-32/12/16 expects a 16-byte key.", nameof(key));

        Span<uint> words = stackalloc uint[4];
        for (int i = 0; i < words.Length; i++)
            words[i] = BinaryPrimitives.ReadUInt32LittleEndian(key[(4 * i)..]);

        unchecked
        {
            subkeys[0] = P32;
            for (int i = 1; i < subkeys.Length; i++)
                subkeys[i] = subkeys[i - 1] + Q32;

            uint a = 0, b = 0;
            int subkeyIndex = 0, wordIndex = 0;
            for (int i = 0; i < 3 * subkeys.Length; i++)
            {
                a = subkeys[subkeyIndex] = BitOperations.RotateLeft(subkeys[subkeyIndex] + a + b, 3);
                b = words[wordIndex] = BitOperations.RotateLeft(words[wordIndex] + a + b, (int)(a + b));
                subkeyIndex = (subkeyIndex + 1) % subkeys.Length;
                wordIndex = (wordIndex + 1) % words.Length;
            }
        }

        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(words));
    }

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        CheckBlock(input, output);
        unchecked
        {
            uint a = BinaryPrimitives.ReadUInt32LittleEndian(input) + subkeys[0];
            uint b = BinaryPrimitives.ReadUInt32LittleEndian(input[4..]) + subkeys[1];
            for (int round = 1; round <= Rounds; round++)
            {
                a = BitOperations.RotateLeft(a ^ b, (int)b) + subkeys[2 * round];
                b = BitOperations.RotateLeft(b ^ a, (int)a) + subkeys[2 * round + 1];
            }

            BinaryPrimitives.WriteUInt32LittleEndian(output, a);
            BinaryPrimitives.WriteUInt32LittleEndian(output[4..], b);
        }
    }

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        CheckBlock(input, output);
        unchecked
        {
            uint a = BinaryPrimitives.ReadUInt32LittleEndian(input);
            uint b = BinaryPrimitives.ReadUInt32LittleEndian(input[4..]);
            for (int round = Rounds; round >= 1; round--)
            {
                b = BitOperations.RotateRight(b - subkeys[2 * round + 1], (int)a) ^ a;
                a = BitOperations.RotateRight(a - subkeys[2 * round], (int)b) ^ b;
            }

            BinaryPrimitives.WriteUInt32LittleEndian(output, a - subkeys[0]);
            BinaryPrimitives.WriteUInt32LittleEndian(output[4..], b - subkeys[1]);
        }
    }

    private void CheckBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (input.Length != BlockSize || output.Length != BlockSize)
            throw new ArgumentException("RC5 expects an 8-byte input and output block.");
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(subkeys.AsSpan()));
        disposed = true;
    }
}
