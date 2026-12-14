using System.Security.Cryptography;

namespace CryptCourse.Crypto;

internal sealed class BlockModeTransform(
    IBlockCipher cipher, BlockMode mode, bool encrypting, ReadOnlySpan<byte> iv, ReadOnlySpan<byte> delta) : IDisposable
{
    private readonly byte[] state = iv.ToArray();
    private readonly byte[] temporary = new byte[cipher.BlockSize];
    private readonly byte[] step = CreateStep(mode, cipher.BlockSize, delta);

    public void Process(Span<byte> block)
    {
        switch (mode)
        {
            case BlockMode.Ecb:
                if (encrypting)
                    cipher.EncryptBlock(block, block);
                else
                    cipher.DecryptBlock(block, block);
                break;
            case BlockMode.Cbc:
            case BlockMode.Pcbc:
                TransformChained(block);
                break;
            case BlockMode.Cfb:
                TransformCfb(block);
                break;
            case BlockMode.Ofb:
                cipher.EncryptBlock(state, state);
                Xor(block, state);
                break;
            case BlockMode.Ctr:
            case BlockMode.RandomDelta:
                cipher.EncryptBlock(state, temporary);
                Xor(block, temporary);
                AdvanceCounter();
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(mode));
        }
    }

    private void TransformChained(Span<byte> block)
    {
        block.CopyTo(temporary);
        if (encrypting)
        {
            Xor(block, state);
            cipher.EncryptBlock(block, block);
        }
        else
        {
            cipher.DecryptBlock(block, block);
            Xor(block, state);
        }

        if (mode == BlockMode.Pcbc)
        {
            block.CopyTo(state);
            Xor(state, temporary);
        }
        else
        {
            ReadOnlySpan<byte> ciphertext = encrypting ? block : temporary;
            ciphertext.CopyTo(state);
        }
    }

    private void TransformCfb(Span<byte> block)
    {
        cipher.EncryptBlock(state, temporary);
        if (!encrypting)
            block.CopyTo(state);

        Xor(block, temporary);
        if (encrypting)
            block.CopyTo(state);
    }

    private static byte[] CreateStep(BlockMode mode, int blockSize, ReadOnlySpan<byte> delta)
    {
        if (mode != BlockMode.Ctr)
            return delta.ToArray();

        byte[] step = new byte[blockSize];
        step[^1] = 1;
        return step;
    }

    private void AdvanceCounter()
    {
        int carry = 0;
        for (int i = state.Length - 1; i >= 0; i--)
        {
            int sum = state[i] + step[i] + carry;
            state[i] = unchecked((byte)sum);
            carry = sum >> 8;
        }
    }

    private static void Xor(Span<byte> block, ReadOnlySpan<byte> other)
    {
        for (int i = 0; i < block.Length; i++)
            block[i] ^= other[i];
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(state);
        CryptographicOperations.ZeroMemory(temporary);
    }
}
