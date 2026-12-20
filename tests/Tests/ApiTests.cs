using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CryptCourse.Client;
using CryptCourse.Contracts;
using CryptCourse.Crypto;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NUnit.Framework;
using ServerProgram = CryptCourse.Server.Program;

namespace CryptCourse.Tests;

public sealed class ApiTests
{
    private const string CertificatePassword = "integration-test-only";
    private const string Password = "test-password";
    private string root = null!;
    private string data = null!;
    private X509Certificate2 certificate = null!;
    private WebApplication? app;
    private MemoryTransport? memoryTransport;

    [SetUp]
    public void CreateEnvironment()
    {
        root = Directory.CreateTempSubdirectory("cryptcourse-test-").FullName;
        data = Path.Combine(root, "data");
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var subjectAltName = new SubjectAlternativeNameBuilder();
        subjectAltName.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(subjectAltName.Build());
        certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        File.WriteAllBytes(Path.Combine(root, "server.pfx"), certificate.Export(X509ContentType.Pfx, CertificatePassword));
    }

    [TearDown]
    public async Task DisposeEnvironment()
    {
        await StopAsync();
        certificate.Dispose();
        Directory.Delete(root, recursive: true);
    }

    [Test]
    public async Task RegistrationAndSessionValidation()
    {
        var clock = new TestClock();
        await StartAsync(clock);
        using var http = CreateHttpClient();
        var client = new StorageClient(http);
        using (HttpResponseMessage anonymous = await http.GetAsync("/api/files"))
            Assert.That(anonymous.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));

        await client.RegisterAsync("студент", Password);
        Expect(HttpStatusCode.Conflict, () => client.RegisterAsync("студент", Password));
        Expect(HttpStatusCode.Unauthorized, () => client.LoginAsync("студент", "wrong"));

        Session login = await client.LoginAsync("студент", Password);
        Assert.That(login.Token, Has.Length.EqualTo(64));
        Assert.That(await client.ListAsync(), Is.Empty);

        using var invalid = new HttpRequestMessage(HttpMethod.Get, "/api/files");
        invalid.Headers.Authorization = new AuthenticationHeaderValue("Bearer", new string('0', 64));
        using HttpResponseMessage response = await http.SendAsync(invalid);
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));

        clock.Now = login.ExpiresAt;
        Expect(HttpStatusCode.Unauthorized, () => client.ListAsync());
        Assert.That(client.Session, Is.Null);
    }

    [Test]
    public async Task CredentialsRespectLengthAndWhitespaceRules()
    {
        await StartAsync();
        using var http = CreateHttpClient();
        var client = new StorageClient(http);

        foreach (string login in new[] { "", " ", " a", "a ", "a\tb", "a\0b", new string('я', 129) })
        {
            Expect(HttpStatusCode.BadRequest, () => client.RegisterAsync(login, Password));
            Expect(HttpStatusCode.BadRequest, () => client.LoginAsync(login, Password));
        }
        foreach (string password in new[] { "", new string('x', 1025), new string('я', 100_000) })
        {
            Expect(HttpStatusCode.BadRequest, () => client.RegisterAsync("a", password));
            Expect(HttpStatusCode.BadRequest, () => client.LoginAsync("a", password));
        }

        foreach (var (login, password) in new[] { ("a", "1"), ("Иван 🚀", " пароль с пробелами "),
                     (new string('я', 128), new string('x', 1024)) })
        {
            await client.RegisterAsync(login, password);
            await client.LoginAsync(login, password);
            Assert.That(await client.ListAsync(), Is.Empty);
            client.Logout();
        }
    }

    [Test]
    public async Task FileNameLimitsUseUtf8BytesAndDuplicateNamesHaveIndependentIds()
    {
        await StartAsync();
        using var http = CreateHttpClient();
        var client = new StorageClient(http);
        await client.RegisterAsync("files", Password);
        await client.LoginAsync("files", Password);

        foreach (string name in new[] { "", " ", ".", "..", "a.", " a", "a ", "a/b", "a\\b", "a:b",
                     "a?b", "a*b", "a|b", "a<b", "a>b", "a\"b", "a\nb", new string('я', 128), new string('a', 256) })
            Expect(HttpStatusCode.BadRequest, () => client.UploadAsync(name, new MemoryStream([1])));

        Assert.That(await client.ListAsync(), Is.Empty);
        string longest = new string('я', 127) + "a";
        FileEntry first = await client.UploadAsync(longest, new MemoryStream([1]));
        FileEntry second = await client.UploadAsync(longest, new MemoryStream([2]));
        Assert.That(first.Id, Is.Not.EqualTo(second.Id));
        await client.DeleteAsync(first.Id);
        Expect(HttpStatusCode.NotFound, () => client.DeleteAsync(first.Id));
        Assert.That(await client.ListAsync(), Is.EqualTo(new[] { second }));
        using var copy = new MemoryStream();
        await client.DownloadAsync(second.Id, copy);
        Assert.That(copy.ToArray(), Is.EqualTo(new byte[] { 2 }));
        await client.DeleteAsync(second.Id);
        Assert.That(Directory.EnumerateFiles(Path.Combine(data, "files")), Is.Empty);
    }

    [Test]
    public async Task BothAlgorithmsRoundtripAndFilesStayPrivateAcrossRestart()
    {
        await StartAsync();
        using var http = CreateHttpClient();
        var alice = new StorageClient(http);
        var bob = new StorageClient(http);
        var transfer = new FileTransfer(alice);
        await alice.RegisterAsync("alice", Password);
        await bob.RegisterAsync("bob", Password);
        Session aliceSession = await alice.LoginAsync("alice", Password);
        await bob.LoginAsync("bob", Password);

        List<(FileEntry Entry, byte[] Payload, byte[] Key, FileCipherOptions Options)> files = [];
        foreach (CipherAlgorithm algorithm in Enum.GetValues<CipherAlgorithm>())
        {
            string keyPath = Path.Combine(root, $"{algorithm}.key");
            await FileKey.CreateAsync(keyPath, algorithm);

            FileCipherOptions options = algorithm == CipherAlgorithm.Rc5
                ? new(algorithm, BlockMode.Pcbc, PaddingScheme.AnsiX923)
                : new(algorithm, BlockMode.RandomDelta, PaddingScheme.Zeros);
            string name = $"отчёт + {algorithm}.bin";
            string source = Path.Combine(root, name);
            byte[] payload = RandomNumberGenerator.GetBytes(67009);
            payload[^1] = 0;
            byte[] key = await FileKey.ReadAsync(keyPath, algorithm);
            await File.WriteAllBytesAsync(source, payload);

            FileEntry entry = await transfer.UploadAsync(source, options, key);
            string stored = Path.Combine(data, "files", $"{entry.Id:N}.blob");
            Assert.That(entry.Path, Is.EqualTo($"/{entry.Id:N}/{name}"));
            Assert.That(entry.Size, Is.EqualTo(new FileInfo(stored).Length));
            Assert.That(await File.ReadAllBytesAsync(stored), Is.Not.EqualTo(payload));
            files.Add((entry, payload, key, options));

            using var request = new HttpRequestMessage(HttpMethod.Get, $"/api/files/{entry.Id}");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bob.Session!.Token);
            using HttpResponseMessage forbidden = await http.SendAsync(request);
            Assert.That(forbidden.StatusCode, Is.EqualTo(HttpStatusCode.NotFound));
            Expect(HttpStatusCode.NotFound, () => bob.DeleteAsync(entry.Id));
        }

        Assert.That(await bob.ListAsync(), Is.Empty);
        Assert.That(await alice.ListAsync(), Is.EquivalentTo(files.Select(file => file.Entry)));

        await StopAsync();
        string abandoned = Path.Combine(data, "files", $"{Guid.NewGuid():N}.upload");
        string orphan = Path.Combine(data, "files", $"{Guid.NewGuid():N}.blob");
        await File.WriteAllTextAsync(abandoned, "unpublished");
        await File.WriteAllTextAsync(orphan, "unregistered");
        await StartAsync();
        Assert.That(File.Exists(abandoned) || File.Exists(orphan), Is.False);

        using var restartedHttp = CreateHttpClient();
        using var afterRestart = new HttpRequestMessage(HttpMethod.Get, "/api/files");
        afterRestart.Headers.Authorization = new AuthenticationHeaderValue("Bearer", aliceSession.Token);
        using HttpResponseMessage persistedSession = await restartedHttp.SendAsync(afterRestart);
        Assert.That(persistedSession.StatusCode, Is.EqualTo(HttpStatusCode.OK));

        var owner = new StorageClient(restartedHttp);
        var restartedTransfer = new FileTransfer(owner);
        await owner.LoginAsync("alice", Password);
        Assert.That(await owner.ListAsync(), Is.EquivalentTo(files.Select(file => file.Entry)));
        foreach (var (entry, payload, key, options) in files)
        {
            string destination = Path.Combine(root, $"restored-{options.Algorithm}.bin");
            await using var encrypted = await restartedTransfer.DownloadEncryptedAsync(entry.Id);
            Assert.That(await FileCipher.ReadOptionsAsync(encrypted), Is.EqualTo(options));
            await FileTransfer.SavePlaintextAsync(encrypted, destination, key, overwrite: false);
            Assert.That(await File.ReadAllBytesAsync(destination), Is.EqualTo(payload));
            Assert.That(Directory.EnumerateFiles(root, ".cryptcourse-*.tmp"), Is.Empty);

            await owner.DeleteAsync(entry.Id);
            Expect(HttpStatusCode.NotFound, () => owner.DownloadAsync(entry.Id, Stream.Null));
            Assert.That(File.Exists(Path.Combine(data, "files", $"{entry.Id:N}.blob")), Is.False);
        }

        Assert.That(await owner.ListAsync(), Is.Empty);
    }

    [Test]
    public async Task InvalidUploadsAndTruncatedDownloadsDoNotPublishFiles()
    {
        await StartAsync();
        using var http = CreateHttpClient();
        var client = new StorageClient(http);
        var transfer = new FileTransfer(client);
        await client.RegisterAsync("alice", Password);
        await client.LoginAsync("alice", Password);

        Expect(HttpStatusCode.BadRequest, () => client.UploadAsync("../report.bin", new MemoryStream([1])));
        Expect(HttpStatusCode.BadRequest, () => client.UploadAsync("empty", new MemoryStream()));
        Assert.That(await client.ListAsync(), Is.Empty);
        Assert.That(Directory.EnumerateFiles(Path.Combine(data, "files")), Is.Empty);

        string source = Path.Combine(root, "input.bin");
        string target = Path.Combine(root, "output.bin");
        await File.WriteAllTextAsync(source, "temporary message");
        await File.WriteAllTextAsync(target, "keep this file");
        byte[] key = new byte[16];
        FileEntry entry = await transfer.UploadAsync(source, CipherAlgorithm.Rc5, key);
        await using var encrypted = await transfer.DownloadEncryptedAsync(entry.Id);
        encrypted.SetLength(encrypted.Length - 1);

        Assert.ThrowsAsync<InvalidDataException>(() =>
            FileTransfer.SavePlaintextAsync(encrypted, target, key, overwrite: true));
        Assert.That(await File.ReadAllTextAsync(target), Is.EqualTo("keep this file"));
        Assert.That(Directory.EnumerateFiles(root, ".cryptcourse-*.tmp"), Is.Empty);
    }

    private async Task StartAsync(TimeProvider? clock = null)
    {
        memoryTransport = CanBindLoopback() ? null : new MemoryTransport();
        app = ServerProgram.CreateApplication(
        [
            "--urls", "https://127.0.0.1:0",
            "--data-dir", data,
            "--Kestrel:Certificates:Default:Path", Path.Combine(root, "server.pfx"),
            "--Kestrel:Certificates:Default:Password", CertificatePassword,
            "--Logging:LogLevel:Default", "Warning"
        ], clock, builder =>
        {
            if (memoryTransport is not null)
            {
                builder.Services.RemoveAll<IConnectionListenerFactory>();
                builder.Services.AddSingleton<IConnectionListenerFactory>(memoryTransport);
            }
        });
        await app.StartAsync();
    }

    private async Task StopAsync()
    {
        if (app is null)
            return;

        try
        {
            await app.StopAsync();
        }
        finally
        {
            await app.DisposeAsync();
            app = null;
        }
    }

    private HttpClient CreateHttpClient()
    {
        var handler = new SocketsHttpHandler
        {
            SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, peer, _, errors) =>
                    peer is not null && peer.GetRawCertData().SequenceEqual(certificate.RawData) &&
                    (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None
            }
        };
        if (memoryTransport is not null)
            handler.ConnectCallback = memoryTransport.ConnectAsync;
        var client = new HttpClient(handler) { BaseAddress = new Uri(app!.Urls.Single()) };
        client.DefaultRequestHeaders.ConnectionClose = true;
        return client;
    }

    private static bool CanBindLoopback()
    {
        try
        {
            using var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
            socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            return true;
        }
        catch (SocketException exception) when (exception.SocketErrorCode == SocketError.AccessDenied)
        {
            return false;
        }
    }

    private static void Expect(HttpStatusCode status, AsyncTestDelegate action)
    {
        ApiException? error = Assert.ThrowsAsync<ApiException>(action);
        Assert.That(error?.Status, Is.EqualTo(status));
    }

    private sealed class TestClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => Now;
    }
}
