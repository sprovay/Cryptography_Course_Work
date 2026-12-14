using CryptCourse.Contracts;

namespace CryptCourse.Server;

internal sealed class MetadataStore(string dataRoot)
{
    private readonly string databasePath = Path.Combine(dataRoot, "metadata.db");

    public void Initialize()
    {
        using var db = Open();
        db.Execute("PRAGMA journal_mode = WAL");
        db.Execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                login TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL
            )
            """);
        db.Execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id),
                expires_at INTEGER NOT NULL
            )
            """);
        db.Execute("CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at)");
        db.Execute("""
            CREATE TABLE IF NOT EXISTS files (
                id TEXT PRIMARY KEY,
                owner_id INTEGER NOT NULL REFERENCES users(id),
                name TEXT NOT NULL,
                size INTEGER NOT NULL CHECK(size > 0)
            )
            """);
        db.Execute("CREATE INDEX IF NOT EXISTS files_owner ON files(owner_id)");
    }

    private Sqlite Open() => new(databasePath);

    public bool AddUser(string login, string hash)
    {
        using var db = Open();
        return db.Execute("""
            INSERT INTO users(login, password_hash) VALUES (?1, ?2)
            ON CONFLICT(login) DO NOTHING
            """, login, hash) == 1;
    }

    public Account? FindUser(string login)
    {
        using var db = Open();
        using var query = db.Prepare("SELECT id, login, password_hash FROM users WHERE login = ?1", login);
        return query.Read() ? new Account(query.Int64(0), query.Text(1), query.Text(2)) : null;
    }

    public void AddSession(long userId, string tokenHash, DateTimeOffset expires, DateTimeOffset now)
    {
        using var db = Open();
        db.Execute("DELETE FROM sessions WHERE expires_at <= ?1", now.ToUnixTimeSeconds());
        db.Execute("INSERT INTO sessions(token_hash, user_id, expires_at) VALUES (?1, ?2, ?3)",
            tokenHash, userId, expires.ToUnixTimeSeconds());
    }

    public long? FindSessionOwner(string tokenHash, DateTimeOffset now)
    {
        using var db = Open();
        using var query = db.Prepare("SELECT user_id FROM sessions WHERE token_hash = ?1 AND expires_at > ?2",
            tokenHash, now.ToUnixTimeSeconds());
        return query.Read() ? query.Int64(0) : null;
    }

    public FileEntry AddFile(long ownerId, Guid id, string name, long size)
    {
        using var db = Open();
        db.Execute("INSERT INTO files(id, owner_id, name, size) VALUES (?1, ?2, ?3, ?4)",
            id.ToString("N"), ownerId, name, size);
        return Entry(id, name, size);
    }

    public List<FileEntry> ListFiles(long ownerId)
    {
        using var db = Open();
        using var query = db.Prepare("SELECT id, name, size FROM files WHERE owner_id = ?1 ORDER BY name, id",
            ownerId);
        List<FileEntry> files = [];
        while (query.Read())
            files.Add(Entry(Guid.ParseExact(query.Text(0), "N"), query.Text(1), query.Int64(2)));

        return files;
    }

    public bool OwnsFile(long ownerId, Guid id)
    {
        using var db = Open();
        using var query = db.Prepare("SELECT 1 FROM files WHERE owner_id = ?1 AND id = ?2",
            ownerId, id.ToString("N"));
        return query.Read();
    }

    public bool RemoveFile(long ownerId, Guid id)
    {
        using var db = Open();
        return db.Execute("DELETE FROM files WHERE owner_id = ?1 AND id = ?2", ownerId, id.ToString("N")) == 1;
    }

    public HashSet<Guid> AllFileIds()
    {
        using var db = Open();
        using var query = db.Prepare("SELECT id FROM files");
        HashSet<Guid> ids = [];
        while (query.Read())
            ids.Add(Guid.ParseExact(query.Text(0), "N"));
        return ids;
    }

    private static FileEntry Entry(Guid id, string name, long size) => new(id, name, $"/{id:N}/{name}", size);
}

internal sealed record Account(long Id, string Login, string PasswordHash);
