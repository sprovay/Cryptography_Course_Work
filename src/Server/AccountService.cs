using System.Globalization;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Encodings.Web;
using CryptCourse.Contracts;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace CryptCourse.Server;

internal sealed class AccountService
{
    private const int TokenSize = 32;
    private static readonly TimeSpan SessionLifetime = TimeSpan.FromHours(12);
    private readonly MetadataStore metadata;
    private readonly TimeProvider clock;
    private readonly PasswordHasher<Account> hasher = new();
    private readonly Account dummyAccount;

    public AccountService(MetadataStore metadata, TimeProvider clock)
    {
        this.metadata = metadata;
        this.clock = clock;
        var dummy = new Account(0, "", "");
        dummyAccount = dummy with { PasswordHash = hasher.HashPassword(dummy, CreateToken()) };
    }

    public static bool IsValid(Credentials request) =>
        !string.IsNullOrWhiteSpace(request.Login) && request.Login.Length <= 128 &&
        request.Login == request.Login.Trim() && !request.Login.Any(char.IsControl) &&
        !string.IsNullOrEmpty(request.Password) && request.Password.Length <= 1024;

    public bool Register(Credentials request)
    {
        Account account = new(0, request.Login, "");
        return metadata.AddUser(request.Login, hasher.HashPassword(account, request.Password));
    }

    public Session? Login(Credentials request)
    {
        Account? user = metadata.FindUser(request.Login);
        Account account = user ?? dummyAccount;

        if (hasher.VerifyHashedPassword(account, account.PasswordHash, request.Password)
                == PasswordVerificationResult.Failed || user is null)
            return null;

        string token = CreateToken();
        DateTimeOffset now = clock.GetUtcNow();
        DateTimeOffset expires = DateTimeOffset.FromUnixTimeSeconds((now + SessionLifetime).ToUnixTimeSeconds());
        metadata.AddSession(user.Id, HashToken(Convert.FromHexString(token)), expires, now);
        return new Session(token, expires);
    }

    public long? Authenticate(string token)
    {
        Span<byte> bytes = stackalloc byte[TokenSize];
        if (token.Length != TokenSize * 2 ||
            Convert.FromHexString(token, bytes, out _, out _) != System.Buffers.OperationStatus.Done)
            return null;

        return metadata.FindSessionOwner(HashToken(bytes), clock.GetUtcNow());
    }

    private static string CreateToken() => Convert.ToHexString(RandomNumberGenerator.GetBytes(TokenSize));
    private static string HashToken(ReadOnlySpan<byte> token) => Convert.ToHexString(SHA256.HashData(token));
}

internal sealed class BearerHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder,
    AccountService accounts) : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    public const string SchemeName = "Bearer";

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!AuthenticationHeaderValue.TryParse(Request.Headers.Authorization, out var header) ||
            !string.Equals(header.Scheme, SchemeName, StringComparison.OrdinalIgnoreCase) ||
            header.Parameter is null)
            return Task.FromResult(AuthenticateResult.NoResult());

        long? owner = accounts.Authenticate(header.Parameter);
        if (owner is null)
            return Task.FromResult(AuthenticateResult.Fail("Invalid or expired token."));

        var identity = new ClaimsIdentity(
            [new Claim(ClaimTypes.NameIdentifier, owner.Value.ToString(CultureInfo.InvariantCulture))], SchemeName);
        return Task.FromResult(AuthenticateResult.Success(
            new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName)));
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        Response.Headers.WWWAuthenticate = SchemeName;
        return base.HandleChallengeAsync(properties);
    }
}
