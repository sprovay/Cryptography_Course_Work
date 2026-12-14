using System.Reflection;
using System.Runtime.InteropServices;

namespace CryptCourse.Server;

internal sealed class Sqlite : IDisposable
{
    private IntPtr db;

    public Sqlite(string path)
    {
        const int readWriteCreate = 0x02 | 0x04;
        try
        {
            Check(Native.Open(path, out db, readWriteCreate, IntPtr.Zero));
            Check(Native.BusyTimeout(db, 5000));
            Execute("PRAGMA foreign_keys = ON");
            Execute("PRAGMA synchronous = FULL");
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    public int Execute(string sql, params object[] parameters)
    {
        using Statement statement = Prepare(sql, parameters);
        while (statement.Read())
        {
        }

        return Native.Changes(db);
    }

    public Statement Prepare(string sql, params object[] parameters)
    {
        Check(Native.Prepare(db, sql, -1, out IntPtr handle, IntPtr.Zero));
        var statement = new Statement(this, handle);
        try
        {
            for (int i = 0; i < parameters.Length; i++)
                statement.Bind(i + 1, parameters[i]);
            return statement;
        }
        catch
        {
            statement.Dispose();
            throw;
        }
    }

    private void Check(int result)
    {
        if (result != 0)
        {
            string? detail = db == IntPtr.Zero ? null : Marshal.PtrToStringUTF8(Native.ErrorMessage(db));
            throw new SqliteException($"SQLite error {result}. {detail}");
        }
    }

    public void Dispose()
    {
        if (db == IntPtr.Zero)
            return;
        Native.Close(db);
        db = IntPtr.Zero;
    }

    internal sealed class Statement(Sqlite connection, IntPtr handle) : IDisposable
    {
        public void Bind(int index, object value)
        {
            int status = value switch
            {
                string text => Native.BindText(handle, index, text, -1, new IntPtr(-1)),
                long integer => Native.BindInt64(handle, index, integer),
                _ => throw new ArgumentException("Unsupported SQLite parameter type.", nameof(value))
            };
            connection.Check(status);
        }

        public bool Read()
        {
            const int row = 100;
            const int done = 101;
            int status = Native.Step(handle);
            if (status is not (row or done))
                connection.Check(status);
            return status == row;
        }

        public long Int64(int column) => Native.ColumnInt64(handle, column);

        public string Text(int column) =>
            Marshal.PtrToStringUTF8(Native.ColumnText(handle, column))
            ?? throw new SqliteException("Unexpected NULL text value.");

        public void Dispose()
        {
            if (handle == IntPtr.Zero)
                return;
            Native.Finalize(handle);
            handle = IntPtr.Zero;
        }
    }

    private static class Native
    {
        private const string Library = "cryptcourse-sqlite";

        static Native() => NativeLibrary.SetDllImportResolver(typeof(Native).Assembly, Resolve);

        private static IntPtr Resolve(string name, Assembly assembly, DllImportSearchPath? searchPath)
        {
            if (name != Library)
                return IntPtr.Zero;

            string[] candidates = OperatingSystem.IsWindows() ? ["winsqlite3.dll", "sqlite3.dll"]
                : OperatingSystem.IsMacOS() ? ["libsqlite3.dylib", "/usr/lib/libsqlite3.dylib"]
                : ["libsqlite3.so.0", "libsqlite3.so"];

            foreach (string candidate in candidates)
            {
                if (NativeLibrary.TryLoad(candidate, assembly, searchPath, out IntPtr handle))
                    return handle;
            }

            throw new DllNotFoundException("System SQLite library was not found.");
        }

        [DllImport(Library, EntryPoint = "sqlite3_open_v2", CallingConvention = CallingConvention.Cdecl)]
        public static extern int Open([MarshalAs(UnmanagedType.LPUTF8Str)] string path, out IntPtr database,
            int flags, IntPtr vfs);

        [DllImport(Library, EntryPoint = "sqlite3_close_v2", CallingConvention = CallingConvention.Cdecl)]
        public static extern int Close(IntPtr database);

        [DllImport(Library, EntryPoint = "sqlite3_busy_timeout", CallingConvention = CallingConvention.Cdecl)]
        public static extern int BusyTimeout(IntPtr database, int milliseconds);

        [DllImport(Library, EntryPoint = "sqlite3_errmsg", CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr ErrorMessage(IntPtr database);

        [DllImport(Library, EntryPoint = "sqlite3_changes", CallingConvention = CallingConvention.Cdecl)]
        public static extern int Changes(IntPtr database);

        [DllImport(Library, EntryPoint = "sqlite3_prepare_v2", CallingConvention = CallingConvention.Cdecl)]
        public static extern int Prepare(IntPtr database, [MarshalAs(UnmanagedType.LPUTF8Str)] string sql,
            int size, out IntPtr statement, IntPtr remainder);

        [DllImport(Library, EntryPoint = "sqlite3_step", CallingConvention = CallingConvention.Cdecl)]
        public static extern int Step(IntPtr statement);

        [DllImport(Library, EntryPoint = "sqlite3_finalize", CallingConvention = CallingConvention.Cdecl)]
        public static extern int Finalize(IntPtr statement);

        [DllImport(Library, EntryPoint = "sqlite3_bind_text", CallingConvention = CallingConvention.Cdecl)]
        public static extern int BindText(IntPtr statement, int index, [MarshalAs(UnmanagedType.LPUTF8Str)]
            string value, int size, IntPtr destructor);

        [DllImport(Library, EntryPoint = "sqlite3_bind_int64", CallingConvention = CallingConvention.Cdecl)]
        public static extern int BindInt64(IntPtr statement, int index, long value);

        [DllImport(Library, EntryPoint = "sqlite3_column_int64", CallingConvention = CallingConvention.Cdecl)]
        public static extern long ColumnInt64(IntPtr statement, int column);

        [DllImport(Library, EntryPoint = "sqlite3_column_text", CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr ColumnText(IntPtr statement, int column);
    }
}

internal sealed class SqliteException(string message) : Exception(message);
