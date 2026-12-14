using CryptCourse.Client;
using CryptCourse.Crypto;
using NUnit.Framework;

namespace CryptCourse.Tests;

public sealed class FileKeyTests
{
    [TestCase(CipherAlgorithm.Rc5, 16)]
    [TestCase(CipherAlgorithm.Serpent, 32)]
    public async Task GeneratedFileProvidesKeyAndCannotBeOverwritten(CipherAlgorithm algorithm, int size)
    {
        string directory = Directory.CreateTempSubdirectory("cryptcourse-key-").FullName;
        try
        {
            string path = Path.Combine(directory, "user.key");
            await FileKey.CreateAsync(path, algorithm);
            byte[] bytes = await File.ReadAllBytesAsync(path);

            Assert.That(bytes, Has.Length.EqualTo(size));
            Assert.That(await FileKey.ReadAsync(path, algorithm), Is.EqualTo(bytes));
            Assert.ThrowsAsync<IOException>(() => FileKey.CreateAsync(path, algorithm));
            Assert.That(await File.ReadAllBytesAsync(path), Is.EqualTo(bytes));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [TestCase(CipherAlgorithm.Rc5, 15)]
    [TestCase(CipherAlgorithm.Rc5, 32)]
    [TestCase(CipherAlgorithm.Serpent, 16)]
    [TestCase(CipherAlgorithm.Serpent, 33)]
    public async Task FileOfIncorrectLengthIsRejected(CipherAlgorithm algorithm, int length)
    {
        string path = Path.GetTempFileName();
        try
        {
            await File.WriteAllBytesAsync(path, new byte[length]);

            Assert.ThrowsAsync<InvalidDataException>(() => FileKey.ReadAsync(path, algorithm));
        }
        finally
        {
            File.Delete(path);
        }
    }
}
