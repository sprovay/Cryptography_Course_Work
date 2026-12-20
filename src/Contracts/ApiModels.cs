namespace CryptCourse.Contracts;

public sealed record Credentials(string Login, string Password)
{
    public const int MaxLoginLength = 128;
    public const int MaxPasswordLength = 1024;

    public static bool IsValidLogin(string? login) =>
        !string.IsNullOrWhiteSpace(login) && login.Length <= MaxLoginLength &&
        login == login.Trim() && !login.Any(char.IsControl);

    public bool IsValid() => IsValidLogin(Login) &&
        !string.IsNullOrEmpty(Password) && Password.Length <= MaxPasswordLength;
}
public sealed record Session(string Token, DateTimeOffset ExpiresAt);
public sealed record FileEntry(Guid Id, string Name, string Path, long Size);
public sealed record ApiError(string Message);
