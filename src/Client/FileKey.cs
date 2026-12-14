using System.Security.Cryptography;
using CryptCourse.Crypto;

namespace CryptCourse.Client;

public static class FileKey
{
    public static async Task CreateAsync(string path, CipherAlgorithm algorithm,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            Options = FileOptions.Asynchronous
        };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

        byte[] key = RandomNumberGenerator.GetBytes(FileCipher.KeySize(algorithm));
        try
        {
            var file = new FileStream(path, options);
            try
            {
                await using (file)
                    await file.WriteAsync(key, cancellationToken);
            }
            catch
            {
                File.Delete(path);
                throw;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public static async Task<byte[]> ReadAsync(string path, CipherAlgorithm algorithm,
        CancellationToken cancellationToken = default)
    {
        int size = FileCipher.KeySize(algorithm);
        await using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
            bufferSize: size, options: FileOptions.Asynchronous);
        if (file.Length != size)
            throw new InvalidDataException($"Размер файла ключа в байтах должен быть равен {size}.");

        byte[] key = new byte[size];
        try
        {
            await file.ReadExactlyAsync(key, cancellationToken);
            return key;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(key);
            throw;
        }
    }
}
