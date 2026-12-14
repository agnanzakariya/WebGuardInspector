using System.Text.Json;
using System.Text.Json.Serialization;
using WebGuard.Core.Detection;
using WebGuard.Core.Scanning;

namespace WebGuard.Presentation.Services;

public sealed record AppSettings
{
    public AppTheme Theme { get; init; } = AppTheme.Dark;
    public string? LastFolder { get; init; }
    public IReadOnlyList<string> ExcludedDirectories { get; init; } = ScanOptions.DefaultExcludedDirectories;
    public int MaxHashMegabytes { get; init; } = (int)(ScanOptions.DefaultMaxHashBytes / (1024 * 1024));
    public int MaxDegreeOfParallelism { get; init; } = ScanOptions.Default.MaxDegreeOfParallelism;

    /// <summary>Absolute paths to engine executables keyed by engine id. Empty = auto-detect an installed .exe.</summary>
    public IReadOnlyDictionary<string, string> EngineExecutables { get; init; } = new Dictionary<string, string>();

    /// <summary>Optional rule files/folders per engine (absolute paths). Empty = bundled rules.</summary>
    public IReadOnlyDictionary<string, string[]> EngineRulePaths { get; init; } = new Dictionary<string, string[]>();

    /// <summary>Engine ids switched off by the user.</summary>
    public IReadOnlyList<string> DisabledEngines { get; init; } = [];

    /// <summary>Optional engines (<see cref="OptionalEngines"/>) the user switched on; they are off otherwise.</summary>
    public IReadOnlyList<string> EnabledOptionalEngines { get; init; } = [];

    /// <summary>Engines that are off until the user switches them on: slow, or licensed for open-source code only.</summary>
    public static IReadOnlyCollection<string> OptionalEngines { get; } = ["codeql"];

    public static bool IsOptional(string engineId) => OptionalEngines.Contains(engineId, StringComparer.OrdinalIgnoreCase);

    /// <summary>Whether the user has the engine switched on (optional engines are off by default).</summary>
    public bool IsEngineEnabled(string engineId) => IsOptional(engineId)
        ? EnabledOptionalEngines.Contains(engineId, StringComparer.OrdinalIgnoreCase)
        : !DisabledEngines.Contains(engineId, StringComparer.OrdinalIgnoreCase);

    /// <summary>External threat-intelligence lookups are opt-in. Never sends source code.</summary>
    public bool AllowExternalIntelligence { get; init; }

    /// <summary>abuse.ch Auth-Key for MalwareBazaar hash lookups, stored in the per-user settings file.</summary>
    public string? AbuseChAuthKey { get; init; }

    /// <summary>AI analysis with a local OpenAI-compatible server (LM Studio, Ollama, llama.cpp).</summary>
    public bool AiEnabled { get; init; } = true;

    /// <summary>Loopback base URL of the local AI server.</summary>
    public string AiEndpoint { get; init; } = DefaultAiEndpoint;

    /// <summary>Model id; empty selects the first loaded chat model.</summary>
    public string? AiModel { get; init; }

    public const string DefaultAiEndpoint = "http://127.0.0.1:1234/v1";

    /// <summary>When Azura opens, start LM Studio's server and load the model (only for an LM Studio endpoint, port 1234).</summary>
    public bool LocalAiAutoStart { get; init; } = true;

    /// <summary>GPU share for loading the model: "auto", "off", "max" or a number from 0 to 1 (e.g. 0.75).</summary>
    public string LocalAiGpuOffload { get; init; } = Core.AI.LocalAiStartup.AutoGpu;

    /// <summary>Context window used when Azura loads the model.</summary>
    public int LocalAiContextLength { get; init; } = Core.AI.LocalAiStartup.DefaultContextLength;

    /// <summary>LM Studio serves on port 1234; other servers (Ollama) are not started by Azura.</summary>
    [JsonIgnore]
    public bool UsesLmStudio => Uri.TryCreate(AiEndpoint, UriKind.Absolute, out var uri) && uri.IsLoopback && uri.Port == 1234;

    /// <summary>Obsidian vault used as the Second Brain; empty disables recording.</summary>
    public string? SecondBrainVaultPath { get; init; }

    /// <summary>Record every scan and AI analysis automatically.</summary>
    public bool SecondBrainAutoRecord { get; init; } = true;

    /// <summary>
    /// Use the Second Brain before engines and AI: flag files identical to confirmed malicious ones, reuse verdicts of
    /// identical files, reuse applied fixes and earlier analyses, and give the AI earlier verdicts as hints.
    /// </summary>
    public bool SecondBrainFirst { get; init; } = true;

    /// <summary>Skip files that did not change since the previous scan of the folder and reuse their findings.</summary>
    public bool ReuseUnchangedScanResults { get; init; } = true;

    /// <summary>Look for a newer release on GitHub when the app starts (at most once a day).</summary>
    public bool CheckForUpdates { get; init; } = true;

    /// <summary>When the last update check finished.</summary>
    public DateTimeOffset? LastUpdateCheckUtc { get; init; }

    /// <summary>True once the first-run setup wizard was finished; until then the app shows only the wizard.</summary>
    public bool SetupCompleted { get; init; }

    /// <summary>AI fixing on the Fixing page is on (with the provider in <see cref="FixProvider"/>).</summary>
    public bool ClaudeFixEnabled { get; init; } = true;

    /// <summary>Which AI proposes fixes: Claude (Claude Code CLI) or the local model of the AI Analyst settings.</summary>
    public FixProvider FixProvider { get; init; } = FixProvider.Claude;

    /// <summary>Absolute path to claude.exe; empty = auto-detect.</summary>
    public string? ClaudeCliPath { get; init; }

    /// <summary>Claude model alias or id (sonnet, opus, …); empty = the CLI default.</summary>
    public string? ClaudeModel { get; init; }

    /// <summary>Engines that send data off the machine and therefore also require <see cref="AllowExternalIntelligence"/>.</summary>
    public static IReadOnlyCollection<string> NetworkEngines { get; } = ["osv-scanner"];

    public ScanOptions ToScanOptions() => new ScanOptions
    {
        ExcludedDirectories = ExcludedDirectories,
        MaxHashBytes = Math.Max(1, MaxHashMegabytes) * 1024L * 1024L,
        MaxDegreeOfParallelism = MaxDegreeOfParallelism,
        ReuseUnchangedResults = ReuseUnchangedScanResults,
    }.Normalize();

    public ExternalToolOptions ToolOptions(string engineId)
    {
        var path = EngineExecutables.TryGetValue(engineId, out var p) && !string.IsNullOrWhiteSpace(p) ? p : null;
        var rules = EngineRulePaths.TryGetValue(engineId, out var r) ? r : [];
        if (!IsEngineEnabled(engineId))
            return new ExternalToolOptions(engineId, path, false, rules, IsOptional(engineId)
                ? "Optional deep analysis (slow). Switch it on in Settings → Engines."
                : "Disabled in Settings.");
        if (!AllowExternalIntelligence && NetworkEngines.Contains(engineId, StringComparer.OrdinalIgnoreCase))
            return new ExternalToolOptions(engineId, path, false, rules,
                "Sends package names/versions to OSV.dev. Allow external lookups in Settings → Privacy to enable.");
        return new ExternalToolOptions(engineId, path, true, rules);
    }
}

/// <summary>Who proposes fixes on the Fixing page.</summary>
public enum FixProvider
{
    /// <summary>Claude Code CLI with the user's Claude login; the redacted file is sent to Anthropic.</summary>
    Claude,

    /// <summary>The local OpenAI-compatible server of the AI Analyst (LM Studio / Ollama); nothing leaves the PC.</summary>
    LocalModel,
}

public interface ISettingsStore
{
    AppSettings Load();
    void Save(AppSettings settings);
}

/// <summary>Stores settings as JSON under %LOCALAPPDATA%\WebGuardInspector\settings.json.</summary>
public sealed class JsonSettingsStore(string filePath) : ISettingsStore
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };

    /// <summary>
    /// %LOCALAPPDATA%\WebGuardInspector\settings.json, or the absolute path in AZURA_SETTINGS_FILE (a separate profile for
    /// demos and screenshots that leaves the everyday settings, vault and keys alone).
    /// </summary>
    public static string DefaultPath =>
        Environment.GetEnvironmentVariable("AZURA_SETTINGS_FILE") is { Length: > 0 } custom && Path.IsPathFullyQualified(custom)
            ? custom
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WebGuardInspector", "settings.json");

    public string FilePath { get; } = filePath;

    public AppSettings Load()
    {
        try
        {
            if (!File.Exists(FilePath)) return new AppSettings();
            return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(FilePath), Options) ?? new AppSettings();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return new AppSettings();
        }
    }

    public void Save(AppSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var directory = Path.GetDirectoryName(FilePath);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
        var temp = FilePath + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(settings, Options));
        File.Move(temp, FilePath, overwrite: true);
    }
}

/// <summary>Single source of truth for settings shared by all view models.</summary>
public sealed class SettingsService(ISettingsStore store)
{
    private AppSettings _current = store.Load();

    public event EventHandler? Changed;

    public AppSettings Current => _current;

    public void Update(Func<AppSettings, AppSettings> change)
    {
        ArgumentNullException.ThrowIfNull(change);
        _current = change(_current);
        store.Save(_current);
        Changed?.Invoke(this, EventArgs.Empty);
    }
}
