using System.Buffers.Binary;
using System.Security.Cryptography;

namespace CryptCourse.Crypto;

public static class FileCipher
{
    private const int LengthSize = sizeof(long);
    private const int BufferSize = 64 * 1024;

    public static int KeySize(CipherAlgorithm algorithm) => algorithm switch
    {
        CipherAlgorithm.Rc5 => 16,
        CipherAlgorithm.Serpent => 32,
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
    };

    private static int BlockSize(CipherAlgorithm algorithm) =>
        algorithm == CipherAlgorithm.Rc5 ? 8 : 16;

    public static async Task<CipherAlgorithm> ReadAlgorithmAsync(
        Stream source, CancellationToken cancellationToken = default) =>
        (await ReadOptionsAsync(source, cancellationToken)).Algorithm;

    public static async Task<FileCipherOptions> ReadOptionsAsync(
        Stream source, CancellationToken cancellationToken = default)
    {
        long position = source.Position;
        try
        {
            return (await Header.ReadAsync(source, cancellationToken)).Options;
        }
        finally
        {
            source.Position = position;
        }
    }

    public static Task EncryptAsync(
        Stream source, Stream destination, CipherAlgorithm algorithm, ReadOnlyMemory<byte> key,
        CancellationToken cancellationToken = default) =>
        EncryptAsync(source, destination, new FileCipherOptions(algorithm, BlockMode.Cbc, PaddingScheme.Pkcs7),
            key, cancellationToken);

    public static async Task EncryptAsync(
        Stream source, Stream destination, FileCipherOptions options, ReadOnlyMemory<byte> key,
        CancellationToken cancellationToken = default)
    {
        CheckKey(options.Algorithm, key);
        Header header = Header.Create(options);
        using IBlockCipher cipher = CreateCipher(options.Algorithm, key.Span);
        using var transform = new BlockModeTransform(cipher, options.Mode, encrypting: true, header.Iv, header.Delta);
        byte[] buffer = new byte[BufferSize];
        long plaintextSize = 0;
        await destination.WriteAsync(header.Bytes, cancellationToken);

        try
        {
            while (true)
            {
                int count = await source.ReadAtLeastAsync(buffer, buffer.Length, false, cancellationToken);
                plaintextSize = checked(plaintextSize + count);
                bool finalChunk = count < buffer.Length;
                if (finalChunk)
                {
                    int padding = PaddingSize(count, cipher.BlockSize, options.Padding);
                    WritePadding(buffer.AsSpan(count, padding), options.Padding);
                    count += padding;
                }

                for (int offset = 0; offset < count; offset += cipher.BlockSize)
                    transform.Process(buffer.AsSpan(offset, cipher.BlockSize));

                await destination.WriteAsync(buffer.AsMemory(0, count), cancellationToken);
                if (finalChunk)
                    break;
            }

            if (options.Padding == PaddingScheme.Zeros)
            {
                byte[] length = new byte[LengthSize];
                BinaryPrimitives.WriteInt64LittleEndian(length, plaintextSize);
                await destination.WriteAsync(length, cancellationToken);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    public static async Task DecryptAsync(
        Stream source, Stream destination, ReadOnlyMemory<byte> key,
        CancellationToken cancellationToken = default)
    {
        Header header = await Header.ReadAsync(source, cancellationToken);
        FileCipherOptions options = header.Options;
        CheckKey(options.Algorithm, key);
        int blockSize = BlockSize(options.Algorithm);
        long ciphertextStart = source.Position;
        bool hasOriginalLength = options.Padding == PaddingScheme.Zeros;
        long ciphertextSize = source.Length - ciphertextStart - (hasOriginalLength ? LengthSize : 0);
        if (ciphertextSize < 0 || ciphertextSize % blockSize != 0 ||
            (ciphertextSize == 0 && !hasOriginalLength))
            throw new InvalidDataException("Некорректная длина зашифрованного файла.");

        int zeroPadding = 0;
        if (hasOriginalLength)
        {
            byte[] length = new byte[LengthSize];
            source.Position = ciphertextStart + ciphertextSize;
            await source.ReadExactlyAsync(length, cancellationToken);
            zeroPadding = ValidateZeroPaddingLength(length, ciphertextSize, blockSize);
            source.Position = ciphertextStart;
        }

        byte[] buffer = new byte[BufferSize];
        using IBlockCipher cipher = CreateCipher(options.Algorithm, key.Span);
        using var transform = new BlockModeTransform(cipher, options.Mode, encrypting: false, header.Iv, header.Delta);
        try
        {
            for (long remaining = ciphertextSize; remaining > 0;)
            {
                int count = (int)Math.Min(remaining, buffer.Length);
                await source.ReadExactlyAsync(buffer.AsMemory(0, count), cancellationToken);
                for (int offset = 0; offset < count; offset += blockSize)
                    transform.Process(buffer.AsSpan(offset, blockSize));

                remaining -= count;
                if (remaining == 0)
                {
                    int padding = hasOriginalLength ? zeroPadding : buffer[count - 1];
                    ValidatePadding(buffer.AsSpan(count - blockSize, blockSize), padding, options.Padding);
                    count -= padding;
                }

                await destination.WriteAsync(buffer.AsMemory(0, count), cancellationToken);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    private static int PaddingSize(long size, int blockSize, PaddingScheme scheme)
    {
        int remainder = (int)(size % blockSize);
        return remainder == 0 && scheme == PaddingScheme.Zeros ? 0 : blockSize - remainder;
    }

    private static void WritePadding(Span<byte> padding, PaddingScheme scheme)
    {
        if (padding.IsEmpty)
            return;

        if (scheme == PaddingScheme.Pkcs7)
            padding.Fill((byte)padding.Length);
        else if (scheme == PaddingScheme.Iso10126)
            RandomNumberGenerator.Fill(padding[..^1]);
        else
            padding.Clear();

        if (scheme != PaddingScheme.Zeros)
            padding[^1] = (byte)padding.Length;
    }

    private static int ValidateZeroPaddingLength(ReadOnlySpan<byte> length, long ciphertextSize, int blockSize)
    {
        long plaintextSize = BinaryPrimitives.ReadInt64LittleEndian(length);
        if (plaintextSize < 0 || plaintextSize > ciphertextSize ||
            ciphertextSize - plaintextSize != PaddingSize(plaintextSize, blockSize, PaddingScheme.Zeros))
            throw new InvalidDataException("Некорректная исходная длина файла.");

        return (int)(ciphertextSize - plaintextSize);
    }

    private static void ValidatePadding(ReadOnlySpan<byte> finalBlock, int size, PaddingScheme scheme)
    {
        if (size == 0 && scheme == PaddingScheme.Zeros)
            return;
        if (size < 1 || size > finalBlock.Length)
            throw new InvalidDataException("Некорректная длина набивки последнего блока.");

        ReadOnlySpan<byte> padding = finalBlock[^size..];
        bool valid = scheme switch
        {
            PaddingScheme.Zeros => !padding.ContainsAnyExcept((byte)0),
            PaddingScheme.AnsiX923 => padding[^1] == size && !padding[..^1].ContainsAnyExcept((byte)0),
            PaddingScheme.Pkcs7 => !padding.ContainsAnyExcept((byte)size),
            PaddingScheme.Iso10126 => padding[^1] == size,
            _ => false
        };

        if (!valid)
            throw new InvalidDataException("Некорректная набивка последнего блока.");
    }

    private static IBlockCipher CreateCipher(CipherAlgorithm algorithm, ReadOnlySpan<byte> key) =>
        algorithm == CipherAlgorithm.Rc5 ? new Rc5(key) : new Serpent(key);

    private static void CheckKey(CipherAlgorithm algorithm, ReadOnlyMemory<byte> key)
    {
        if (key.Length != KeySize(algorithm))
            throw new ArgumentException("Неверная длина ключа.", nameof(key));
    }

    private sealed record Header(FileCipherOptions Options, byte[] Bytes)
    {
        private static ReadOnlySpan<byte> Magic => "CC32"u8;
        private const byte Rc5Code = (byte)'R';
        private const byte SerpentCode = (byte)'S';
        private const byte LegacyVersion = 3;
        private const int PrefixSize = 7;

        private int IvOffset => Bytes[4] == LegacyVersion ? PrefixSize + 1 : PrefixSize;

        public ReadOnlySpan<byte> Iv => Bytes.AsSpan(IvOffset, IvSize(Options));
        public ReadOnlySpan<byte> Delta => Bytes.AsSpan(IvOffset + IvSize(Options));

        public static Header Create(FileCipherOptions options)
        {
            if (!Enum.IsDefined(options.Mode))
                throw new ArgumentOutOfRangeException(nameof(options), "Неизвестный режим шифрования.");
            if (!Enum.IsDefined(options.Padding))
                throw new ArgumentOutOfRangeException(nameof(options), "Неизвестная набивка.");

            byte[] bytes = new byte[PrefixSize + IvSize(options) + DeltaSize(options)];
            Magic.CopyTo(bytes);
            bytes[4] = options.Algorithm == CipherAlgorithm.Rc5 ? Rc5Code : SerpentCode;
            bytes[5] = (byte)options.Mode;
            bytes[6] = (byte)options.Padding;
            RandomNumberGenerator.Fill(bytes.AsSpan(PrefixSize));
            if (options.Mode == BlockMode.RandomDelta)
                bytes[^1] |= 1;

            return new Header(options, bytes);
        }

        public static async Task<Header> ReadAsync(Stream source, CancellationToken cancellationToken)
        {
            byte[] prefix = new byte[PrefixSize];
            await source.ReadExactlyAsync(prefix, cancellationToken);
            if (!prefix.AsSpan(0, 4).SequenceEqual(Magic))
                throw new InvalidDataException("Неизвестный формат зашифрованного файла.");

            CipherAlgorithm algorithm = prefix[4] switch
            {
                Rc5Code => CipherAlgorithm.Rc5,
                SerpentCode => CipherAlgorithm.Serpent,
                LegacyVersion => (CipherAlgorithm)prefix[5],
                _ => throw new InvalidDataException("Неизвестный код шифра или неподдерживаемый формат файла.")
            };
            if (!Enum.IsDefined(algorithm))
                throw new InvalidDataException("Неизвестный шифр.");

            if (prefix[4] == LegacyVersion)
            {
                Array.Resize(ref prefix, PrefixSize + 1);
                await source.ReadExactlyAsync(prefix.AsMemory(PrefixSize), cancellationToken);
            }

            var options = new FileCipherOptions(algorithm, (BlockMode)prefix[^2], (PaddingScheme)prefix[^1]);
            if (!Enum.IsDefined(options.Mode) || !Enum.IsDefined(options.Padding))
                throw new InvalidDataException("Неизвестный режим шифрования или набивка.");

            byte[] bytes = new byte[prefix.Length + IvSize(options) + DeltaSize(options)];
            prefix.CopyTo(bytes, 0);
            await source.ReadExactlyAsync(bytes.AsMemory(prefix.Length), cancellationToken);
            return new Header(options, bytes);
        }

        private static int IvSize(FileCipherOptions options) =>
            options.Mode == BlockMode.Ecb ? 0 : BlockSize(options.Algorithm);

        private static int DeltaSize(FileCipherOptions options) =>
            options.Mode == BlockMode.RandomDelta ? BlockSize(options.Algorithm) : 0;
    }
}
