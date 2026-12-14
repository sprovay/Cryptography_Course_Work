using CryptCourse.Contracts;

namespace CryptCourse.Server;

internal sealed class FileStore : IDisposable
{
    private readonly MetadataStore metadata;
    private readonly ILogger<FileStore> logger;
    private readonly string directory;
    private readonly FileStream storageLock;

    public FileStore(string dataRoot, MetadataStore metadata, ILogger<FileStore> logger)
    {
        this.metadata = metadata;
        this.logger = logger;
        directory = Path.Combine(dataRoot, "files");
        Directory.CreateDirectory(directory);
        storageLock = new FileStream(Path.Combine(dataRoot, ".storage.lock"), FileMode.OpenOrCreate,
            FileAccess.ReadWrite, FileShare.None);
        try
        {
            metadata.Initialize();
            CollectOrphans();
        }
        catch
        {
            storageLock.Dispose();
            throw;
        }
    }

    public List<FileEntry> List(long owner) => metadata.ListFiles(owner);

    public async Task<FileEntry?> SaveAsync(long owner, string name, Stream content, CancellationToken cancellationToken)
    {
        Guid id = Guid.NewGuid();
        string temporary = FilePath(id, ".upload");
        string path = FilePath(id);
        bool published = false;
        try
        {
            long length;
            await using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write,
                FileShare.None, 64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                await content.CopyToAsync(output, cancellationToken);
                length = output.Length;
            }

            if (length == 0)
                return null;

            cancellationToken.ThrowIfCancellationRequested();
            File.Move(temporary, path);
            published = true;
            return metadata.AddFile(owner, id, name, length);
        }
        catch
        {
            if (published)
                TryDelete(path);
            throw;
        }
        finally
        {
            TryDelete(temporary);
        }
    }

    public FileStream? Open(long owner, Guid id)
    {
        if (!metadata.OwnsFile(owner, id))
            return null;

        try
        {
            return new FileStream(FilePath(id), FileMode.Open, FileAccess.Read,
                FileShare.Read | FileShare.Delete, 64 * 1024,
                FileOptions.Asynchronous | FileOptions.SequentialScan);
        }
        catch (FileNotFoundException)
        {
            return null;
        }
    }

    public bool Delete(long owner, Guid id)
    {
        if (!metadata.RemoveFile(owner, id))
            return false;

        TryDelete(FilePath(id));
        return true;
    }

    private void CollectOrphans()
    {
        HashSet<Guid> recorded = metadata.AllFileIds();
        foreach (string path in Directory.EnumerateFiles(directory))
        {
            if (!Guid.TryParseExact(Path.GetFileNameWithoutExtension(path), "N", out Guid id))
                continue;

            string extension = Path.GetExtension(path);
            if (extension == ".upload" || (extension == ".blob" && !recorded.Contains(id)))
                TryDelete(path);
        }
    }

    private string FilePath(Guid id, string extension = ".blob") =>
        Path.Combine(directory, id.ToString("N") + extension);

    private void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            logger.LogWarning(exception, "Could not remove managed file {Path}.", path);
        }
    }

    public void Dispose() => storageLock.Dispose();
}
