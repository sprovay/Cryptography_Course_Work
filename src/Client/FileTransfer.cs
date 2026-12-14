using CryptCourse.Contracts;
using CryptCourse.Crypto;

namespace CryptCourse.Client;

public sealed class FileTransfer(StorageClient client)
{
    public Task<FileEntry> UploadAsync(string path, CipherAlgorithm algorithm, ReadOnlyMemory<byte> key,
        CancellationToken cancellationToken = default) =>
        UploadAsync(path, new FileCipherOptions(algorithm, BlockMode.Cbc, PaddingScheme.Pkcs7),
            key, cancellationToken);

    public async Task<FileEntry> UploadAsync(string path, FileCipherOptions options, ReadOnlyMemory<byte> key,
        CancellationToken cancellationToken = default)
    {
        await using var source = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
            64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
        await using var encrypted = OpenTemporary(Path.GetTempPath(), deleteOnClose: true);

        await FileCipher.EncryptAsync(source, encrypted, options, key, cancellationToken);
        encrypted.Position = 0;
        return await client.UploadAsync(Path.GetFileName(path), encrypted, cancellationToken);
    }

    public async Task<FileStream> DownloadEncryptedAsync(Guid id, CancellationToken cancellationToken = default)
    {
        FileStream encrypted = OpenTemporary(Path.GetTempPath(), deleteOnClose: true);
        try
        {
            await client.DownloadAsync(id, encrypted, cancellationToken);
            encrypted.Position = 0;
            return encrypted;
        }
        catch
        {
            await encrypted.DisposeAsync();
            throw;
        }
    }

    public static async Task SavePlaintextAsync(Stream encrypted, string path, ReadOnlyMemory<byte> key,
        bool overwrite, CancellationToken cancellationToken = default)
    {
        string destination = Path.GetFullPath(path);
        string directory = Path.GetDirectoryName(destination)
            ?? throw new ArgumentException("Укажите имя файла.", nameof(path));

        FileStream output = OpenTemporary(directory, deleteOnClose: false);
        string temporary = output.Name;
        try
        {
            await using (output)
                await FileCipher.DecryptAsync(encrypted, output, key, cancellationToken);

            cancellationToken.ThrowIfCancellationRequested();
            File.Move(temporary, destination, overwrite);
        }
        finally
        {
            File.Delete(temporary);
        }
    }

    private static FileStream OpenTemporary(string directory, bool deleteOnClose)
    {
        string path = Path.Combine(directory, $".cryptcourse-{Guid.NewGuid():N}.tmp");
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.ReadWrite,
            Share = FileShare.None,
            BufferSize = 64 * 1024,
            Options = FileOptions.Asynchronous | FileOptions.SequentialScan
        };
        if (deleteOnClose)
            options.Options |= FileOptions.DeleteOnClose;
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

        return new FileStream(path, options);
    }
}
