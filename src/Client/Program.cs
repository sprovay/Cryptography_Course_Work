using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CryptCourse.Contracts;
using CryptCourse.Crypto;

namespace CryptCourse.Client;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        string address = args.Length == 0 ? "https://localhost:7042" : args[0];
        if (args.Length > 1 || !Uri.TryCreate(address, UriKind.Absolute, out Uri? uri) ||
            uri.Scheme != Uri.UriSchemeHttps || uri.Port == 0 || uri.AbsolutePath != "/" ||
            uri.UserInfo.Length != 0 || uri.Query.Length != 0 || uri.Fragment.Length != 0)
        {
            Console.Error.WriteLine("Использование: Client [https://адрес:порт]");
            return 2;
        }

        using var http = new HttpClient { BaseAddress = uri };
        var client = new StorageClient(http);
        await new ConsoleMenu(client, new FileTransfer(client)).RunAsync();
        return 0;
    }
}

internal sealed class ConsoleMenu(StorageClient client, FileTransfer transfer)
{
    private const string Rc5KeyFileName = "rc5.key";
    private const string SerpentKeyFileName = "serpent.key";

    private static readonly (BlockMode Value, string Label)[] Modes =
    [
        (BlockMode.Ecb, "ECB"), (BlockMode.Cbc, "CBC"), (BlockMode.Pcbc, "PCBC"),
        (BlockMode.Cfb, "CFB"), (BlockMode.Ofb, "OFB"), (BlockMode.Ctr, "CTR"),
        (BlockMode.RandomDelta, "Random Delta")
    ];

    private static readonly (PaddingScheme Value, string Label)[] Paddings =
    [
        (PaddingScheme.Zeros, "Нули"), (PaddingScheme.AnsiX923, "ANSI X9.23"),
        (PaddingScheme.Pkcs7, "PKCS#7"), (PaddingScheme.Iso10126, "ISO 10126")
    ];

    public async Task RunAsync()
    {
        while (true)
        {
            Console.WriteLine();
            Console.WriteLine("1. Регистрация    2. Вход");
            if (client.Session is not null)
            {
                Console.WriteLine("3. Список файлов  4. Загрузить   5. Скачать");
                Console.WriteLine("6. Удалить        7. Выйти из аккаунта");
            }
            Console.WriteLine("0. Закрыть");

            using var cancellation = new CancellationTokenSource();
            void Cancel(object? sender, ConsoleCancelEventArgs args)
            {
                args.Cancel = true;
                cancellation.Cancel();
            }

            try
            {
                string? choice = Read("Выберите действие: ", 32)?.Trim();
                if (choice is null or "0")
                    return;
                Console.CancelKeyPress += Cancel;
                await RunActionAsync(choice, cancellation.Token);
            }
            catch (OperationCanceledException)
            {
                Console.WriteLine(cancellation.IsCancellationRequested ? "Операция отменена." : "Истекло время ожидания.");
            }
            catch (HttpRequestException exception)
            {
                Console.WriteLine("Не удалось связаться с сервером. " + exception.Message);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or
                InvalidDataException or ArgumentException or NotSupportedException or CryptographicException or
                JsonException or ApiException)
            {
                Console.WriteLine("Ошибка. " + exception.Message);
            }
            finally
            {
                Console.CancelKeyPress -= Cancel;
            }
        }
    }

    private async Task RunActionAsync(string choice, CancellationToken cancellationToken)
    {
        switch (choice)
        {
            case "1":
            case "2":
                await AuthenticateAsync(choice == "1", cancellationToken);
                break;
            case "3" when client.Session is not null:
                await ShowFilesAsync(cancellationToken);
                break;
            case "4" when client.Session is not null:
                await UploadAsync(cancellationToken);
                break;
            case "5" when client.Session is not null:
                await DownloadAsync(cancellationToken);
                break;
            case "6" when client.Session is not null:
                await DeleteAsync(cancellationToken);
                break;
            case "7" when client.Session is not null:
                client.Logout();
                Console.WriteLine("Вы вышли из аккаунта.");
                break;
            default:
                Console.WriteLine("Выберите доступный пункт меню.");
                break;
        }
    }

    private async Task AuthenticateAsync(bool register, CancellationToken cancellationToken)
    {
        string? login = Read("Логин (пустая строка отменяет): ", Credentials.MaxLoginLength);
        if (string.IsNullOrWhiteSpace(login))
            return;
        if (!Credentials.IsValidLogin(login))
            throw new ArgumentException("Уберите пробелы по краям логина и управляющие символы.");

        string? password = ReadSecret("Пароль: ");
        if (string.IsNullOrEmpty(password))
            return;

        if (register)
        {
            await RegisterWithKeyFilesAsync(login, password, cancellationToken);
        }
        else
        {
            Session session = await client.LoginAsync(login, password, cancellationToken);
            Console.WriteLine($"Вход выполнен. Сеанс действует до {session.ExpiresAt.ToLocalTime():g}.");
        }
    }

    private async Task RegisterWithKeyFilesAsync(string login, string password, CancellationToken cancellationToken)
    {
        string? input = Read("Папка для файлов ключей [.]: ");
        if (input is null)
            return;

        string directory = Path.GetFullPath(string.IsNullOrWhiteSpace(input) ? "." : input);
        string rc5Path = Path.Combine(directory, Rc5KeyFileName);
        string serpentPath = Path.Combine(directory, SerpentKeyFileName);
        await FileKey.CreateAsync(rc5Path, CipherAlgorithm.Rc5, cancellationToken);
        try
        {
            await FileKey.CreateAsync(serpentPath, CipherAlgorithm.Serpent, cancellationToken);
        }
        catch
        {
            File.Delete(rc5Path);
            throw;
        }

        try
        {
            await client.RegisterAsync(login, password, cancellationToken);
        }
        catch (ApiException exception) when (exception.Status is HttpStatusCode.BadRequest or HttpStatusCode.Conflict)
        {
            File.Delete(rc5Path);
            File.Delete(serpentPath);
            throw;
        }
        catch
        {
            Console.WriteLine($"Файлы ключей сохранены в папке {directory}.");
            throw;
        }

        Console.WriteLine($"Аккаунт создан. Файлы {Rc5KeyFileName} и {SerpentKeyFileName} сохранены в папке {directory}.");
        Console.WriteLine("Для работы с файлами войдите.");
    }

    private async Task UploadAsync(CancellationToken cancellationToken)
    {
        string? path = Read("Путь к файлу (пустая строка отменяет): ");
        if (string.IsNullOrWhiteSpace(path))
            return;

        CipherAlgorithm? algorithm = Read("Шифр (1 — RC5, 2 — Serpent, Enter — отмена): ", 32) switch
        {
            "1" => CipherAlgorithm.Rc5,
            "2" => CipherAlgorithm.Serpent,
            null or "" => null,
            _ => throw new ArgumentException("Выберите 1 или 2.")
        };
        if (algorithm is null)
            return;

        BlockMode? mode = ReadChoice("Режим шифрования", Modes);
        if (mode is null)
            return;

        PaddingScheme? padding = ReadChoice("Набивка", Paddings);
        if (padding is null)
            return;

        var options = new FileCipherOptions(algorithm.Value, mode.Value, padding.Value);
        byte[]? key = await ReadFileKeyAsync(options.Algorithm, cancellationToken);
        if (key is null)
            return;

        try
        {
            FileEntry file = await transfer.UploadAsync(path, options, key, cancellationToken);
            Console.WriteLine($"Загружен {file.Path} ({file.Size} байт).");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private async Task DownloadAsync(CancellationToken cancellationToken)
    {
        FileEntry? selected = await SelectFileAsync(cancellationToken);
        if (selected is null)
            return;

        string? input = Read($"Сохранить как [{selected.Name}]: ");
        if (input is null)
            return;
        string path = string.IsNullOrWhiteSpace(input) ? selected.Name : input;
        bool overwrite = File.Exists(path);
        if (overwrite && !Confirm("Файл существует. Перезаписать? [д/Н]: "))
            return;

        await using FileStream encrypted = await transfer.DownloadEncryptedAsync(selected.Id, cancellationToken);
        FileCipherOptions options = await FileCipher.ReadOptionsAsync(encrypted, cancellationToken);
        string mode = Modes.Single(choice => choice.Value == options.Mode).Label;
        string padding = Paddings.Single(choice => choice.Value == options.Padding).Label;
        Console.WriteLine($"Режим — {mode}, набивка — {padding}.");
        byte[]? key = await ReadFileKeyAsync(options.Algorithm, cancellationToken);
        if (key is null)
            return;

        try
        {
            await FileTransfer.SavePlaintextAsync(encrypted, path, key, overwrite, cancellationToken);
            Console.WriteLine($"Сохранён файл {Path.GetFullPath(path)}.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private async Task DeleteAsync(CancellationToken cancellationToken)
    {
        FileEntry? selected = await SelectFileAsync(cancellationToken);
        if (selected is null || !Confirm($"Удалить {selected.Path}? [д/Н]: "))
            return;

        await client.DeleteAsync(selected.Id, cancellationToken);
        Console.WriteLine("Файл удалён.");
    }

    private async Task<FileEntry[]> ShowFilesAsync(CancellationToken cancellationToken)
    {
        FileEntry[] files = await client.ListAsync(cancellationToken);
        if (files.Length == 0)
            Console.WriteLine("Файлов пока нет.");

        for (int i = 0; i < files.Length; i++)
            Console.WriteLine($"{i + 1}. {files[i].Path} ({files[i].Size} байт)");

        return files;
    }

    private async Task<FileEntry?> SelectFileAsync(CancellationToken cancellationToken)
    {
        FileEntry[] files = await ShowFilesAsync(cancellationToken);
        if (files.Length == 0)
            return null;

        string? choice = Read("Номер файла (пустая строка отменяет): ", 32);
        if (string.IsNullOrWhiteSpace(choice))
            return null;
        if (!int.TryParse(choice, out int index) || index < 1 || index > files.Length)
            throw new ArgumentException("Нет файла с таким номером.");

        return files[index - 1];
    }

    private static T? ReadChoice<T>(string prompt, IReadOnlyList<(T Value, string Label)> choices) where T : struct
    {
        Console.WriteLine(prompt);
        for (int i = 0; i < choices.Count; i++)
            Console.WriteLine($"{i + 1}. {choices[i].Label}");

        string? input = Read("Номер (Enter — отмена): ", 32);
        if (string.IsNullOrWhiteSpace(input))
            return null;
        if (!int.TryParse(input, out int index) || index < 1 || index > choices.Count)
            throw new ArgumentException($"Выберите число от 1 до {choices.Count}.");

        return choices[index - 1].Value;
    }

    private static async Task<byte[]?> ReadFileKeyAsync(CipherAlgorithm algorithm, CancellationToken cancellationToken)
    {
        string defaultPath = algorithm == CipherAlgorithm.Rc5 ? Rc5KeyFileName : SerpentKeyFileName;
        string? input = Read($"Путь к файлу ключа [{defaultPath}]: ");
        if (input is null)
            return null;

        string path = string.IsNullOrWhiteSpace(input) ? defaultPath : input;
        return await FileKey.ReadAsync(path, algorithm, cancellationToken);
    }

    private static bool Confirm(string prompt) => Read(prompt, 32)?.Trim().ToLowerInvariant() is "д" or "да" or "y" or "yes";

    private static string? Read(string prompt, int limit = 32767)
    {
        Console.Write(prompt);
        string? line = Console.IsInputRedirected ? ReadRedirectedLine(limit) : Console.ReadLine();
        if (line?.Length > limit)
            throw new ArgumentException($"Слишком длинная строка. Максимум {limit} символов.");
        if (line?.Contains('\0') == true)
            throw new ArgumentException("Недопустимый нулевой символ.");
        return line;
    }

    private static string? ReadRedirectedLine(int limit)
    {
        var line = new StringBuilder();
        TextReader input = Console.In;
        int ch;
        while ((ch = input.Read()) is not (-1 or '\n' or '\r'))
        {
            if (line.Length <= limit)
                line.Append((char)ch);
        }
        if (ch == '\r' && input.Peek() == '\n')
            input.Read();
        return ch == -1 && line.Length == 0 ? null : line.ToString();
    }

    private static string? ReadSecret(string prompt)
    {
        if (Console.IsInputRedirected)
            return Read(prompt, Credentials.MaxPasswordLength);

        Console.Write(prompt);
        StringBuilder text = new();
        long excess = 0;
        while (true)
        {
            ConsoleKeyInfo key = Console.ReadKey(intercept: true);
            switch (key.Key)
            {
                case ConsoleKey.Enter:
                    Console.WriteLine();
                    if (excess > 0)
                        throw new ArgumentException($"Пароль длиннее {Credentials.MaxPasswordLength} символов.");
                    return text.ToString();
                case ConsoleKey.Escape:
                    Console.WriteLine();
                    return null;
                case ConsoleKey.Backspace when excess > 0:
                    excess--;
                    break;
                case ConsoleKey.Backspace when text.Length > 0:
                    text.Length--;
                    break;
                default:
                    if (char.IsControl(key.KeyChar))
                        break;
                    if (text.Length < Credentials.MaxPasswordLength)
                        text.Append(key.KeyChar);
                    else
                        excess++;
                    break;
            }
        }
    }
}
