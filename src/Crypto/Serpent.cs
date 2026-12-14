using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace CryptCourse.Crypto;

public sealed class Serpent : IBlockCipher
{
    private const int Rounds = 32;
    private const uint Phi = 0x9E3779B9;
    private static readonly byte[][] Boxes =
    [
        [3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12],
        [15, 12, 2, 7, 9, 0, 5, 10, 1, 11, 14, 8, 6, 13, 3, 4],
        [8, 6, 7, 9, 3, 12, 10, 15, 13, 1, 14, 4, 0, 11, 5, 2],
        [0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14],
        [1, 15, 8, 3, 12, 0, 11, 6, 2, 5, 4, 10, 9, 14, 7, 13],
        [15, 5, 2, 11, 4, 10, 9, 12, 0, 3, 14, 8, 13, 6, 7, 1],
        [7, 2, 12, 5, 8, 4, 6, 11, 14, 9, 1, 15, 13, 3, 10, 0],
        [1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6]
    ];

    private static readonly byte[][] InverseBoxes = Boxes.Select(Invert).ToArray();
    private readonly State[] subkeys = new State[Rounds + 1];
    private bool disposed;

    public int BlockSize => 16;

    public Serpent(ReadOnlySpan<byte> key)
    {
        if (key.Length is not (16 or 24 or 32))
            throw new ArgumentException("Serpent expects a 16-, 24- or 32-byte key.", nameof(key));

        Span<uint> words = stackalloc uint[8 + 4 * (Rounds + 1)];
        words[..8].Clear();
        for (int i = 0; i < key.Length / 4; i++)
            words[i] = BinaryPrimitives.ReadUInt32LittleEndian(key[(4 * i)..]);
        if (key.Length < 32)
            words[key.Length / 4] = 1;

        for (int i = 0; i < words.Length - 8; i++)
        {
            uint mixed = words[i] ^ words[i + 3] ^ words[i + 5] ^ words[i + 7] ^ Phi ^ (uint)i;
            words[i + 8] = BitOperations.RotateLeft(mixed, 11);
        }

        for (int round = 0; round <= Rounds; round++)
        {
            int i = 8 + 4 * round;
            State state = new(words[i], words[i + 1], words[i + 2], words[i + 3]);
            subkeys[round] = Substitute(state, Boxes[(3 - round) & 7]);
        }

        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(words));
    }

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        CheckBlock(input, output);
        State state = State.Read(input);

        for (int round = 0; round < Rounds - 1; round++)
            state = Transform(Substitute(state.Xor(subkeys[round]), Boxes[round & 7]));

        Substitute(state.Xor(subkeys[Rounds - 1]), Boxes[7]).Xor(subkeys[Rounds]).Write(output);
    }

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        CheckBlock(input, output);
        State state = Substitute(State.Read(input).Xor(subkeys[Rounds]), InverseBoxes[7])
            .Xor(subkeys[Rounds - 1]);

        for (int round = Rounds - 2; round >= 0; round--)
            state = Substitute(InverseTransform(state), InverseBoxes[round & 7]).Xor(subkeys[round]);

        state.Write(output);
    }

    private static State Substitute(State state, ReadOnlySpan<byte> box)
    {
        var (a, b, c, d) = state;
        uint w = 0, x = 0, y = 0, z = 0;
        for (int value = 0; value < 16; value++)
        {
            uint mask = ((value & 1) == 0 ? ~a : a)
                      & ((value & 2) == 0 ? ~b : b)
                      & ((value & 4) == 0 ? ~c : c)
                      & ((value & 8) == 0 ? ~d : d);
            int mapped = box[value];
            if ((mapped & 1) != 0) w |= mask;
            if ((mapped & 2) != 0) x |= mask;
            if ((mapped & 4) != 0) y |= mask;
            if ((mapped & 8) != 0) z |= mask;
        }

        return new State(w, x, y, z);
    }

    private static State Transform(State state)
    {
        var (a, b, c, d) = state;
        a = BitOperations.RotateLeft(a, 13);
        c = BitOperations.RotateLeft(c, 3);
        b = BitOperations.RotateLeft(b ^ a ^ c, 1);
        d = BitOperations.RotateLeft(d ^ c ^ (a << 3), 7);
        a = BitOperations.RotateLeft(a ^ b ^ d, 5);
        c = BitOperations.RotateLeft(c ^ d ^ (b << 7), 22);
        return new State(a, b, c, d);
    }

    private static State InverseTransform(State state)
    {
        var (a, b, c, d) = state;
        c = BitOperations.RotateRight(c, 22) ^ d ^ (b << 7);
        a = BitOperations.RotateRight(a, 5) ^ b ^ d;
        d = BitOperations.RotateRight(d, 7) ^ c ^ (a << 3);
        b = BitOperations.RotateRight(b, 1) ^ a ^ c;
        c = BitOperations.RotateRight(c, 3);
        a = BitOperations.RotateRight(a, 13);
        return new State(a, b, c, d);
    }

    private static byte[] Invert(byte[] box)
    {
        byte[] inverse = new byte[box.Length];
        for (byte i = 0; i < box.Length; i++)
            inverse[box[i]] = i;
        return inverse;
    }

    private void CheckBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (input.Length != BlockSize || output.Length != BlockSize)
            throw new ArgumentException("Serpent expects a 16-byte input and output block.");
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(subkeys.AsSpan()));
        disposed = true;
    }

    private readonly record struct State(uint A, uint B, uint C, uint D)
    {
        public State Xor(State other) => new(A ^ other.A, B ^ other.B, C ^ other.C, D ^ other.D);

        public static State Read(ReadOnlySpan<byte> data) => new(
            BinaryPrimitives.ReadUInt32LittleEndian(data),
            BinaryPrimitives.ReadUInt32LittleEndian(data[4..]),
            BinaryPrimitives.ReadUInt32LittleEndian(data[8..]),
            BinaryPrimitives.ReadUInt32LittleEndian(data[12..]));

        public void Write(Span<byte> data)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(data, A);
            BinaryPrimitives.WriteUInt32LittleEndian(data[4..], B);
            BinaryPrimitives.WriteUInt32LittleEndian(data[8..], C);
            BinaryPrimitives.WriteUInt32LittleEndian(data[12..], D);
        }
    }
}
