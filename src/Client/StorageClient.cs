using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using CryptCourse.Contracts;

namespace CryptCourse.Client;

public sealed class StorageClient(HttpClient http)
{
    public Session? Session { get; private set; }

    public async Task RegisterAsync(string login, string password, CancellationToken cancellationToken = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/auth/register")
        {
            Content = JsonContent.Create(new Credentials(login, password))
        };
        using var response = await SendAsync(request, false, cancellationToken);
    }

    public async Task<Session> LoginAsync(string login, string password, CancellationToken cancellationToken = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/auth/login")
        {
            Content = JsonContent.Create(new Credentials(login, password))
        };
        using var response = await SendAsync(request, false, cancellationToken);
        Session = await ReadJsonAsync<Session>(response, cancellationToken);
        return Session;
    }

    public void Logout() => Session = null;

    public async Task<FileEntry[]> ListAsync(CancellationToken cancellationToken = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/files");
        using var response = await SendAsync(request, true, cancellationToken);
        return await ReadJsonAsync<FileEntry[]>(response, cancellationToken);
    }

    public async Task<FileEntry> UploadAsync(string name, Stream content, CancellationToken cancellationToken = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/files?name=" + Uri.EscapeDataString(name))
        {
            Content = new StreamContent(content)
        };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");

        using var response = await SendAsync(request, true, cancellationToken);
        return await ReadJsonAsync<FileEntry>(response, cancellationToken);
    }

    public async Task DownloadAsync(Guid id, Stream destination, CancellationToken cancellationToken = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, $"/api/files/{id}");
        using var response = await SendAsync(request, true, cancellationToken);
        await response.Content.CopyToAsync(destination, cancellationToken);
    }

    public async Task DeleteAsync(Guid id, CancellationToken cancellationToken = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Delete, $"/api/files/{id}");
        using var response = await SendAsync(request, true, cancellationToken);
    }

    private async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, bool authenticated, CancellationToken cancellationToken)
    {
        if (authenticated)
        {
            Session session = Session ?? throw new InvalidOperationException("Сначала войдите в аккаунт.");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", session.Token);
        }

        HttpResponseMessage response = await http.SendAsync(
            request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        if (response.IsSuccessStatusCode)
            return response;

        using (response)
        {
            if (authenticated && response.StatusCode == HttpStatusCode.Unauthorized)
            {
                Logout();
                throw new ApiException(response.StatusCode, "Сеанс завершён. Войдите снова.");
            }

            string? detail = null;
            if (response.Content.Headers.ContentType?.MediaType == "application/json")
            {
                try
                {
                    detail = (await response.Content.ReadFromJsonAsync<ApiError>(cancellationToken))?.Message;
                }
                catch (JsonException)
                {
                }
            }

            throw new ApiException(response.StatusCode, detail ?? $"Сервер вернул HTTP {(int)response.StatusCode}.");
        }
    }

    private static async Task<T> ReadJsonAsync<T>(HttpResponseMessage response, CancellationToken cancellationToken) =>
        await response.Content.ReadFromJsonAsync<T>(cancellationToken)
        ?? throw new InvalidDataException("Сервер вернул пустой ответ.");
}

public sealed class ApiException(HttpStatusCode status, string message) : Exception(message)
{
    public HttpStatusCode Status { get; } = status;
}
