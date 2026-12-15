using System.Security.Cryptography;
using CryptCourse.Crypto;
using NUnit.Framework;

namespace CryptCourse.Tests;

public sealed class CipherTests
{
    [TestCase("00000000000000000000000000000000", "0000000000000000", "21A5DBEE154B8F6D")]
    [TestCase("915F4619BE41B2516355A50110A9CE91", "21A5DBEE154B8F6D", "F7C013AC5B2B8952")]
    [TestCase("783348E75AEB0F2FD7B169BB8DC16787", "F7C013AC5B2B8952", "2F42B3B70369FC92")]
    [TestCase("DC49DB1375A5584F6485B413B5F12BAF", "2F42B3B70369FC92", "65C178B284D197CC")]
    [TestCase("5269F149D41BA0152497574D7F153125", "65C178B284D197CC", "EB44E415DA319824")]
    public void Rc5MatchesRivestAppendix(string key, string plaintext, string ciphertext)
    {
        using var cipher = new Rc5(Convert.FromHexString(key));
        AssertVector(cipher, plaintext, ciphertext);
    }

    [Test]
    public void Rc5MatchesRfc2040()
    {
        using var cipher = new Rc5(Convert.FromHexString("01020304050607081020304050607080"));

        AssertVector(cipher, "1122334455667788", "294DDB46B3278D60");
    }

    [TestCase("8000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000", "A223AA1288463C0E2BE38EBD825616C0")]
    [TestCase("4000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000", "EAE1D405570174DF7DF2F9966D509159")]
    [TestCase("0000000000000000000000000000000000000000000000000000000000000000",
        "80000000000000000000000000000000", "8314675E8AD5C3ECD83D852BCF7F566E")]
    public void SerpentMatchesNessie(string key, string plaintext, string ciphertext)
    {
        using var cipher = new Serpent(Convert.FromHexString(key));
        AssertVector(cipher, plaintext, ciphertext);
    }

    [TestCase("00000000000000000000000000000000", "3620B17AE6A993D09618B8768266BAE9")]
    [TestCase("000000000000000000000000000000000000000000000000", "A583EF976A292B406BBD5DC8256B0442")]
    public void SerpentShortKeysMatchSpecification(string key, string ciphertext)
    {
        using var cipher = new Serpent(Convert.FromHexString(key));
        AssertVector(cipher, "00000000000000000000000000000000", ciphertext);
    }

    private static void AssertVector(IBlockCipher cipher, string plaintext, string ciphertext)
    {
        byte[] expected = Convert.FromHexString(ciphertext);
        byte[] input = Convert.FromHexString(plaintext);
        byte[] block = new byte[cipher.BlockSize];
        cipher.EncryptBlock(input, block);
        Assert.That(block, Is.EqualTo(expected));

        cipher.DecryptBlock(expected, expected);
        Assert.That(expected, Is.EqualTo(input));
    }

    [TestCase(CipherAlgorithm.Rc5, 0)]
    [TestCase(CipherAlgorithm.Rc5, 7)]
    [TestCase(CipherAlgorithm.Rc5, 8)]
    [TestCase(CipherAlgorithm.Rc5, 9)]
    [TestCase(CipherAlgorithm.Rc5, 65536)]
    [TestCase(CipherAlgorithm.Serpent, 0)]
    [TestCase(CipherAlgorithm.Serpent, 15)]
    [TestCase(CipherAlgorithm.Serpent, 16)]
    [TestCase(CipherAlgorithm.Serpent, 17)]
    [TestCase(CipherAlgorithm.Serpent, 65551)]
    public async Task FileRoundtripPreservesBytes(CipherAlgorithm algorithm, int size)
    {
        byte[] plaintext = RandomNumberGenerator.GetBytes(size);
        byte[] key = RandomNumberGenerator.GetBytes(FileCipher.KeySize(algorithm));
        using var encrypted = new MemoryStream(await EncryptAsync(plaintext, algorithm, key));
        using var decrypted = new MemoryStream();

        Assert.That(await FileCipher.ReadAlgorithmAsync(encrypted), Is.EqualTo(algorithm));
        Assert.That(encrypted.Position, Is.Zero);
        await FileCipher.DecryptAsync(encrypted, decrypted, key);
        Assert.That(decrypted.ToArray(), Is.EqualTo(plaintext));
    }

    [TestCase(CipherAlgorithm.Rc5)]
    [TestCase(CipherAlgorithm.Serpent)]
    public async Task FileFormatRejectsInvalidHeaderAndTruncatedCiphertext(CipherAlgorithm algorithm)
    {
        byte[] plaintext = RandomNumberGenerator.GetBytes(160);
        byte[] key = RandomNumberGenerator.GetBytes(FileCipher.KeySize(algorithm));
        byte[] encrypted = await EncryptAsync(plaintext, algorithm, key);

        foreach (int index in new[] { 0, 4, 5, 6 })
        {
            byte[] changed = (byte[])encrypted.Clone();
            changed[index] = 0;
            AssertInvalidFile(changed, key);
        }

        AssertInvalidFile(encrypted[..^1], key);
    }

    [Test]
    public async Task EveryModeAndPaddingRestoresOriginalBytes(
        [Values] CipherAlgorithm algorithm, [Values] BlockMode mode, [Values] PaddingScheme padding)
    {
        var options = new FileCipherOptions(algorithm, mode, padding);
        byte[] key = RandomNumberGenerator.GetBytes(FileCipher.KeySize(algorithm));
        int blockSize = algorithm == CipherAlgorithm.Rc5 ? 8 : 16;

        foreach (int size in new[] { 0, blockSize - 1, blockSize, blockSize + 1, 65553 })
        {
            byte[] plaintext = RandomNumberGenerator.GetBytes(size);
            if (size != 0)
                plaintext[^1] = 0;
            using var input = new MemoryStream(plaintext);
            using var encrypted = new MemoryStream();
            using var output = new MemoryStream();

            await FileCipher.EncryptAsync(input, encrypted, options, key);
            encrypted.Position = 0;
            Assert.That(await FileCipher.ReadOptionsAsync(encrypted), Is.EqualTo(options));
            await FileCipher.DecryptAsync(encrypted, output, key);
            Assert.That(output.ToArray(), Is.EqualTo(plaintext), $"Failed for length {size}.");
        }
    }

    [TestCase(CipherAlgorithm.Rc5, "00000000000000000000000000000000",
        "0000000000000000", "21A5DBEE154B8F6D")]
    [TestCase(CipherAlgorithm.Serpent, "8000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000", "A223AA1288463C0E2BE38EBD825616C0")]
    public async Task FileCipherUsesSuppliedKey(CipherAlgorithm algorithm, string keyHex, string plaintextHex,
        string ciphertextHex)
    {
        var options = new FileCipherOptions(algorithm, BlockMode.Ecb, PaddingScheme.Zeros);
        byte[] key = Convert.FromHexString(keyHex);
        using var input = new MemoryStream(Convert.FromHexString(plaintextHex));
        using var encrypted = new MemoryStream();
        await FileCipher.EncryptAsync(input, encrypted, options, key);

        byte[] bytes = encrypted.ToArray();
        int plaintextSize = plaintextHex.Length / 2;
        string cipherCode = algorithm == CipherAlgorithm.Rc5 ? "52" : "53";
        string container = $"0101{ciphertextHex}{plaintextSize:X2}00000000000000";
        Assert.That(bytes, Is.EqualTo(Convert.FromHexString($"43433332{cipherCode}{container}")));
        using var oldFile = new MemoryStream(Convert.FromHexString($"4343333203{(byte)algorithm:X2}{container}"));
        using var restored = new MemoryStream();
        await FileCipher.DecryptAsync(oldFile, restored, key);
        Assert.That(restored.ToArray(), Is.EqualTo(Convert.FromHexString(plaintextHex)));
        bytes[^1] = 1;
        AssertInvalidFile(bytes, key);
    }

    [TestCase(CipherAlgorithm.Rc5)]
    [TestCase(CipherAlgorithm.Serpent)]
    public async Task LegacyHeaderPreservesIvAndDelta(CipherAlgorithm algorithm)
    {
        var options = new FileCipherOptions(algorithm, BlockMode.RandomDelta, PaddingScheme.Pkcs7);
        byte[] key = RandomNumberGenerator.GetBytes(FileCipher.KeySize(algorithm));
        byte[] plaintext = RandomNumberGenerator.GetBytes(35);
        using var input = new MemoryStream(plaintext);
        using var encrypted = new MemoryStream();
        await FileCipher.EncryptAsync(input, encrypted, options, key);

        byte[] bytes = encrypted.ToArray();
        byte[] legacy = [.. bytes[..4], 3, (byte)algorithm, .. bytes[5..]];
        using var oldFile = new MemoryStream(legacy);
        using var restored = new MemoryStream();
        Assert.That(await FileCipher.ReadOptionsAsync(oldFile), Is.EqualTo(options));
        await FileCipher.DecryptAsync(oldFile, restored, key);
        Assert.That(restored.ToArray(), Is.EqualTo(plaintext));
    }

    private static void AssertInvalidFile(byte[] encrypted, byte[] key)
    {
        using var input = new MemoryStream(encrypted);
        using var output = new MemoryStream();
        Assert.ThrowsAsync<InvalidDataException>(() => FileCipher.DecryptAsync(input, output, key));
        Assert.That(output.Length, Is.Zero);
    }

    private static async Task<byte[]> EncryptAsync(byte[] plaintext, CipherAlgorithm algorithm, byte[] key)
    {
        using var input = new MemoryStream(plaintext);
        using var output = new MemoryStream();
        await FileCipher.EncryptAsync(input, output, algorithm, key);
        return output.ToArray();
    }
}
