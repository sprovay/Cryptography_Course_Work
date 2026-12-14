namespace CryptCourse.Contracts;

public sealed record Credentials(string Login, string Password);
public sealed record Session(string Token, DateTimeOffset ExpiresAt);
public sealed record FileEntry(Guid Id, string Name, string Path, long Size);
public sealed record ApiError(string Message);
