using System.Globalization;
using System.Text.Json;
using WebGuard.Core.Updates;

namespace WebGuard.Detection;

/// <summary>
/// Retire.js's vulnerability data (jsrepository-v5.json), kept next to Azura's copy of Retire.js so scans never fetch it.
/// Refreshed from the Retire.js GitHub repository like the ClamAV signatures: from Settings → Components and, once
/// downloaded, at start-up when it is older than a day. Only a public file is downloaded; nothing is sent.
/// </summary>
public sealed class RetireJsDatabase(HttpClient http, string? home = null) : ISignatureDatabase
{
    private const long MaxBytes = 32L * 1024 * 1024;
    private readonly string _home = home ?? ExecutableLocator.RetireJsHome;

    public string Id => "retire-js-db";
    public string Name => "Retire.js vulnerability data";
    public string UpdaterMissingNote => "Install Retire.js first (Setup or install-deps.ps1 -RetireJs).";
    public string NotDownloadedNote => "Not downloaded yet (under 1 MB from github.com/RetireJS). Press Update.";

    private string DataFile => Path.Combine(_home, RetireJsEngine.RepositoryFileName);
    private bool ToolInstalled => File.Exists(Path.Combine(_home, "node_modules", "retire", "lib", "cli.js"));

    public SignatureDatabaseState Inspect()
    {
        var info = new FileInfo(DataFile);
        if (!info.Exists) return new SignatureDatabaseState(false, "No data yet.", null, ToolInstalled);
        return new SignatureDatabaseState(true, Describe(info), new DateTimeOffset(info.LastWriteTimeUtc, TimeSpan.Zero), ToolInstalled);
    }

    public async Task<string> UpdateAsync(CancellationToken cancellationToken)
    {
        if (!ToolInstalled) throw new InvalidOperationException(UpdaterMissingNote);
        using var response = await http.GetAsync(new Uri(RetireJsEngine.RepositoryUrl), HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentLength > MaxBytes) throw new InvalidOperationException("The Retire.js data file is unexpectedly large.");
        var bytes = await response.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
        if (bytes.Length > MaxBytes) throw new InvalidOperationException("The Retire.js data file is unexpectedly large.");
        var libraries = Validate(bytes);

        Directory.CreateDirectory(_home);
        var staged = DataFile + ".new";
        await File.WriteAllBytesAsync(staged, bytes, cancellationToken).ConfigureAwait(false);
        File.Move(staged, DataFile, overwrite: true);
        return $"Retire.js data updated: {libraries.ToString(CultureInfo.InvariantCulture)} libraries.";
    }

    /// <summary>A JSON object of libraries, each with a "vulnerabilities" list; anything else keeps the old file.</summary>
    public static int Validate(byte[] json)
    {
        try
        {
            using var document = JsonDocument.Parse(json);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
                throw new InvalidOperationException("The Retire.js data file has an unexpected format; the old file was kept.");
            var libraries = document.RootElement.EnumerateObject()
                .Count(p => p.Value.ValueKind == JsonValueKind.Object && p.Value.TryGetProperty("vulnerabilities", out var v) && v.ValueKind == JsonValueKind.Array);
            return libraries >= 10
                ? libraries
                : throw new InvalidOperationException("The Retire.js data file lists almost no libraries; the old file was kept.");
        }
        catch (JsonException ex)
        {
            throw new InvalidOperationException("The Retire.js data file is not valid JSON; the old file was kept. " + ex.Message, ex);
        }
    }

    private static string Describe(FileInfo info)
    {
        try
        {
            return $"{Validate(File.ReadAllBytes(info.FullName)).ToString(CultureInfo.InvariantCulture)} libraries";
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            return "unreadable data file";
        }
    }
}
