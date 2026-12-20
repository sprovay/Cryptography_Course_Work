using System.Globalization;
using System.Security.Claims;
using System.Text;
using CryptCourse.Contracts;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Net.Http.Headers;

namespace CryptCourse.Server;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        try
        {
            await CreateApplication(args).RunAsync();
            return 0;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or
            SqliteException or ArgumentException or FormatException or InvalidOperationException or
            System.Security.Cryptography.CryptographicException)
        {
            Console.Error.WriteLine("Ошибка сервера. " + exception.Message);
            return 1;
        }
    }

    public static WebApplication CreateApplication(string[] args, TimeProvider? clock = null,
        Action<WebApplicationBuilder>? configure = null)
    {
        var builder = WebApplication.CreateBuilder(args);
        if (string.IsNullOrEmpty(builder.Configuration["urls"]))
            builder.WebHost.UseUrls("https://localhost:7042");

        string root = Path.GetFullPath(builder.Configuration["data-dir"] ?? "data");
        builder.Services.AddProblemDetails();
        builder.Services.AddSingleton(clock ?? TimeProvider.System);
        builder.Services.AddSingleton(new MetadataStore(root));
        builder.Services.AddSingleton<AccountService>();
        builder.Services.AddSingleton(services =>
            new FileStore(root, services.GetRequiredService<MetadataStore>(), services.GetRequiredService<ILogger<FileStore>>()));
        builder.Services.AddAuthentication(BearerHandler.SchemeName)
            .AddScheme<AuthenticationSchemeOptions, BearerHandler>(BearerHandler.SchemeName, _ => { });
        builder.Services.AddAuthorization();
        configure?.Invoke(builder);

        var app = builder.Build();
        app.Services.GetRequiredService<FileStore>();
        app.UseExceptionHandler();
        app.Use(async (context, next) =>
        {
            if (!context.Request.IsHttps)
            {
                await Error(StatusCodes.Status400BadRequest, "Подключитесь к серверу по HTTPS.").ExecuteAsync(context);
                return;
            }

            context.Response.Headers.CacheControl = "no-store";
            await next(context);
        });
        app.UseAuthentication();
        app.UseAuthorization();

        var auth = app.MapGroup("/api/auth");
        auth.MapPost("/register", Register);
        auth.MapPost("/login", Login);

        var files = app.MapGroup("/api/files").RequireAuthorization();
        files.MapGet("", (ClaimsPrincipal user, FileStore store) => Results.Ok(store.List(Owner(user))));
        files.MapPost("", UploadAsync);
        files.MapGet("/{id:guid}", Download);
        files.MapDelete("/{id:guid}", Delete);

        return app;
    }

    private static IResult Register(Credentials credentials, AccountService accounts)
    {
        if (!credentials.IsValid())
            return Error(400, "Введите логин и пароль допустимой длины.");

        return accounts.Register(credentials)
            ? Results.StatusCode(201)
            : Error(409, "Этот логин уже занят.");
    }

    private static IResult Login(Credentials credentials, AccountService accounts)
    {
        if (!credentials.IsValid())
            return Error(400, "Введите логин и пароль допустимой длины.");

        var session = accounts.Login(credentials);
        return session is null ? Error(401, "Неверный логин или пароль.") : Results.Ok(session);
    }

    private static async Task<IResult> UploadAsync(HttpContext context, FileStore store, CancellationToken cancellationToken)
    {
        string? name = context.Request.Query["name"];
        if (!IsValidFileName(name))
            return Error(400, "Укажите допустимое имя файла.");

        if (!MediaTypeHeaderValue.TryParse(context.Request.ContentType, out var contentType) ||
            !contentType.MediaType.Equals("application/octet-stream", StringComparison.OrdinalIgnoreCase))
            return Error(415, "Ожидается application/octet-stream.");

        var limit = context.Features.Get<IHttpMaxRequestBodySizeFeature>();
        if (limit is { IsReadOnly: false })
            limit.MaxRequestBodySize = null;

        FileEntry? file = await store.SaveAsync(Owner(context.User), name!, context.Request.Body, cancellationToken);
        return file is null
            ? Error(400, "Отсутствуют зашифрованные данные файла.")
            : Results.Created($"/api/files/{file.Id}", file);
    }

    private static IResult Download(Guid id, ClaimsPrincipal user, FileStore store)
    {
        Stream? file = store.Open(Owner(user), id);
        return file is null ? Error(404, "Файл не найден.") : Results.Stream(file, "application/octet-stream");
    }

    private static IResult Delete(Guid id, ClaimsPrincipal user, FileStore store) =>
        store.Delete(Owner(user), id) ? Results.NoContent() : Error(404, "Файл не найден.");

    private static bool IsValidFileName(string? name) =>
        !string.IsNullOrWhiteSpace(name) && name == name.Trim() && name[^1] != '.' &&
        name.AsSpan().IndexOfAny("/\\<>:\"|?*") < 0 && !name.Any(char.IsControl) &&
        Encoding.UTF8.GetByteCount(name) <= 255;

    private static long Owner(ClaimsPrincipal user) =>
        long.Parse(user.FindFirstValue(ClaimTypes.NameIdentifier)!, CultureInfo.InvariantCulture);

    private static IResult Error(int status, string message) =>
        Results.Json(new ApiError(message), statusCode: status);
}
