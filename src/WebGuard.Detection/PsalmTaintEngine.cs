using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using WebGuard.Core.Detection;
using WebGuard.Core.Findings;

namespace WebGuard.Detection;

/// <summary>
/// Psalm (MIT) in taint-analysis mode for PHP: follows user input ($_GET, Laravel's Request, …) through variables,
/// functions and files to dangerous sinks (SQL, shell, file paths, unserialize, HTML output, redirects, outgoing HTTP).
/// <para>
/// Psalm is a PHP program (psalm.phar), so php.exe is the executable. Azura keeps the scanned project from running code
/// or steering Psalm:
/// - Psalm gets a copy that holds only the project's .php files: no composer.json, no vendor folder (so no Composer
///   autoloader of the project is ever loaded) and no psalm.xml of the project. Azura writes its own psalm.xml.
/// - psalm/plugin-laravel is not used: it boots the scanned application. Azura's own stubs (rules\psalm) declare
///   Laravel's input sources and sinks instead, and classes the project extends from its vendor folder are declared
///   as empty stubs, because Psalm skips a class whose parent it does not know.
/// - PHP runs with Azura's php.ini (only the extensions Psalm needs), not the php.ini of the user's PHP stack, and
///   with a proxy that does not exist.
/// </para>
/// </summary>
public sealed partial class PsalmTaintEngine(
    IExternalProcessRunner runner,
    Func<string, ExternalToolOptions>? options = null,
    TimeProvider? timeProvider = null,
    string? home = null)
    : ExternalToolEngine(runner, options, timeProvider), IIncrementalSecurityEngine
{
    public const string Id = "psalm";
    public const string GitHubRepo = "vimeo/psalm";
    public const string PharName = "psalm.phar";

    private const long MaxFileBytes = 1024L * 1024;
    private const int MaxFiles = 20_000;
    private const int MaxFlowSteps = 12;

    private readonly string _home = home ?? ExecutableLocator.PsalmHome;

    public override SecurityEngineInfo Info { get; } = new(
        Id, "Psalm (taint)", EngineKind.CodeAnalysis,
        "Follows user input through PHP code to SQL queries, shell commands, file paths, unserialize and HTML output, " +
        "across functions and files; knows Laravel's Request, DB and query builder. Offline.",
        "Phase 3", "https://psalm.dev/docs/security_analysis/");

    public string Phar => Path.Combine(_home, PharName);

    protected override IReadOnlyList<string> ExecutableNames => ["php"];

    protected override string? BundledRulesFolder => "psalm";

    protected override string InstallHint =>
        "Psalm needs PHP 8.2 or later (Laravel Herd, XAMPP, Laragon or winget install PHP.PHP.NTS.8.4). " +
        "Then install Psalm from Setup or with install-deps.ps1 -Psalm.";

    protected override string? MissingTool() => File.Exists(Phar)
        ? null
        : "Psalm is not installed. Install it from Setup, with install-deps.ps1 -Psalm, or with Settings → Components → Repair.";

    protected override string ReadyMessage(string executablePath) => "PHP: " + executablePath;

    protected override IReadOnlyList<string> VersionArgumentsFor(string executablePath) =>
        ["-c", WriteIni(executablePath), Phar, "--version"];

    /// <summary>winget's php.exe in Links is a symbolic link; PHP needs its real folder for ext\ and the OpenSSL DLLs.</summary>
    protected override string ResolveExecutablePath(string path)
    {
        try
        {
            return File.ResolveLinkTarget(path, returnFinalTarget: true)?.FullName ?? path;
        }
        catch (IOException)
        {
            return path;
        }
    }

    protected override IReadOnlyDictionary<string, string> ToolEnvironment { get; } = new Dictionary<string, string>
    {
        ["HTTP_PROXY"] = TrivyConfigEngine.BlockedProxy,
        ["HTTPS_PROXY"] = TrivyConfigEngine.BlockedProxy,
        ["ALL_PROXY"] = TrivyConfigEngine.BlockedProxy,
        ["NO_PROXY"] = string.Empty,
        ["PHPRC"] = string.Empty,             // only Azura's php.ini (-c), no php.ini of the PHP stack
        ["PHP_INI_SCAN_DIR"] = string.Empty,  // and no additional .ini folder
        ["PATH"] = string.Empty,
    };

    /// <summary>A new psalm.phar changes the result although no file changed.</summary>
    protected override IEnumerable<string> AdditionalStampFiles() => [Phar];

    /// <summary>Data flows across files, so any change to a PHP file means analysing the copy again.</summary>
    public override IncrementalScanMode IncrementalMode => IncrementalScanMode.WholeProjectWhenChanged;

    public bool IsRelevantFile(string relativePath) =>
        relativePath.EndsWith(".php", StringComparison.OrdinalIgnoreCase) &&
        !relativePath.EndsWith(".blade.php", StringComparison.OrdinalIgnoreCase) &&
        !InVendor(relativePath);

    private static bool InVendor(string relativePath) =>
        relativePath.Split('/', '\\').SkipLast(1).Any(s => s.Equals("vendor", StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Azura's php.ini for this PHP: only the extensions Psalm needs (mbstring; openssl for its PHAR requirement check),
    /// errors to stderr so they cannot corrupt the JSON report. Kept next to psalm.phar, one per PHP folder.
    /// </summary>
    private string WriteIni(string php)
    {
        var folder = Path.GetDirectoryName(php) ?? string.Empty;
        var ext = Path.Combine(folder, "ext");
        var text = new StringBuilder()
            .Append("; Written by Azura - WebGuard Inspector for Psalm. Regenerated when needed.\n")
            .Append("extension_dir=\"").Append(ext).Append("\"\n");
        foreach (var name in new[] { "mbstring", "openssl" })
            if (File.Exists(Path.Combine(ext, $"php_{name}.dll"))) text.Append("extension=").Append(name).Append('\n');
        text.Append("memory_limit=-1\ndisplay_errors=stderr\nerror_reporting=E_ALL & ~E_DEPRECATED\nopcache.enable_cli=0\n");

        var id = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(folder.ToUpperInvariant())))[..12];
        var path = Path.Combine(_home, $"php-{id}.ini");
        var content = text.ToString();
        try
        {
            if (!File.Exists(path) || File.ReadAllText(path) != content) File.WriteAllText(path, content);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // A file that cannot be written now was written before with the same content, or the run reports the error.
        }
        return path;
    }

    protected override async Task<IReadOnlyList<SecurityFinding>> RunAsync(EngineInvocation invocation, CancellationToken cancellationToken)
    {
        var request = invocation.Request;
        var work = request.WorkingDirectory;
        var sources = Path.Combine(work, "src");
        var temp = Path.Combine(work, "tmp");
        try
        {
            var copied = await CopyPhpFilesAsync(request.RootFolder, sources, request.Files.Select(f => f.RelativePath), cancellationToken).ConfigureAwait(false);
            if (copied.Count == 0)
            {
                invocation.Notes.Add("No PHP files to analyse.");
                return [];
            }

            var stubs = invocation.RulePaths
                .SelectMany(p => Directory.Exists(p) ? Directory.EnumerateFiles(p, "*.phpstub", SearchOption.AllDirectories) : [p])
                .Order(StringComparer.OrdinalIgnoreCase)
                .ToList();
            var known = new List<string>();
            foreach (var stub in stubs) known.Add(await File.ReadAllTextAsync(stub, cancellationToken).ConfigureAwait(false));
            var projectSources = new List<string>();
            foreach (var file in copied)
                projectSources.Add(await File.ReadAllTextAsync(Path.Combine(sources, file), cancellationToken).ConfigureAwait(false));
            var missing = PhpDeclarations.MissingStub(projectSources, known);
            if (missing.Length > 0)
            {
                var generated = Path.Combine(work, "azura-vendor.phpstub");
                await File.WriteAllTextAsync(generated, missing, cancellationToken).ConfigureAwait(false);
                stubs.Add(generated);
            }

            var config = Path.Combine(work, "psalm.xml");
            await File.WriteAllTextAsync(config, Config(stubs), cancellationToken).ConfigureAwait(false);
            Directory.CreateDirectory(temp);
            var threads = Math.Clamp(Environment.ProcessorCount / 2, 1, 4);
            List<string> args =
            [
                "-c", WriteIni(invocation.ExecutablePath), Phar,
                "--config=" + config, "--root=" + work,
                "--taint-analysis", "--output-format=json", "--no-progress", "--no-cache", "--monochrome",
                "--threads=" + threads.ToString(CultureInfo.InvariantCulture),
            ];
            var result = await RunToolAsync(invocation, args, new Dictionary<string, string> { ["TEMP"] = temp, ["TMP"] = temp }, cancellationToken)
                .ConfigureAwait(false);
            EnsureComplete(result);
            // 0: no issues, 2: issues found. Anything else is a crash or a configuration error.
            if (result.ExitCode is not (0 or 2)) throw new EngineRunException("Psalm failed (" + Describe(result) + ").");
            return Parse(result.StandardOutput, sources, Time.GetUtcNow());
        }
        finally
        {
            TryDelete(sources);
            TryDelete(temp);
        }
    }

    private static string Config(IEnumerable<string> stubs)
    {
        XNamespace ns = "https://getpsalm.org/schema/config";
        var document = new XDocument(new XElement(ns + "psalm",
            new XAttribute("errorLevel", "8"),
            new XAttribute("resolveFromConfigFile", "true"),
            new XAttribute("findUnusedCode", "false"),
            new XAttribute("findUnusedBaselineEntry", "false"),
            new XAttribute("ensureOverrideAttribute", "false"),
            new XElement(ns + "projectFiles", new XElement(ns + "directory", new XAttribute("name", "src"))),
            new XElement(ns + "stubs", stubs.Select(s => new XElement(ns + "file", new XAttribute("name", s))))));
        return document.Declaration + document.ToString();
    }

    private static async Task<IReadOnlyList<string>> CopyPhpFilesAsync(string root, string target, IEnumerable<string> paths, CancellationToken cancellationToken)
    {
        TryDelete(target);
        Directory.CreateDirectory(target);
        var copied = new List<string>();
        foreach (var relative in paths.Order(StringComparer.OrdinalIgnoreCase))
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (copied.Count >= MaxFiles) break;
            if (!relative.EndsWith(".php", StringComparison.OrdinalIgnoreCase) || relative.EndsWith(".blade.php", StringComparison.OrdinalIgnoreCase) ||
                InVendor(relative))
                continue;
            var source = Path.GetFullPath(Path.Combine(root, relative));
            var destination = Path.GetFullPath(Path.Combine(target, relative));
            if (!destination.StartsWith(target + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) continue;
            var info = new FileInfo(source);
            if (!info.Exists || info.Length > MaxFileBytes || info.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
            Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
            await using (var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 81920, useAsync: true))
            await using (var copy = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, useAsync: true))
                await input.CopyToAsync(copy, cancellationToken).ConfigureAwait(false);
            copied.Add(relative);
        }
        return copied;
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (Directory.Exists(path)) Directory.Delete(path, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // A leftover copy in the scan's work folder is removed with it.
        }
    }

    /// <summary>What each Psalm taint issue means for the reader, how bad it is and what to do.</summary>
    private sealed record Kind(string Title, Severity Severity, string Remediation);

    private static readonly Dictionary<string, Kind> Kinds = new(StringComparer.Ordinal)
    {
        ["TaintedSql"] = new("User input reaches an SQL query", Severity.High,
            "Pass the value as a bound parameter (DB::select('… where id = ?', [$id]), where('id', $id)) instead of building the SQL string."),
        ["TaintedShell"] = new("User input reaches a shell command", Severity.High,
            "Avoid the shell; if a command is needed, pass a fixed program with an argument array (Process::run([...])) or escapeshellarg() each argument."),
        ["TaintedEval"] = new("User input reaches eval()", Severity.High, "Never evaluate input as code; map the input to fixed behaviour instead."),
        ["TaintedInclude"] = new("User input decides which file is included", Severity.High,
            "Map the input to a fixed list of files or views instead of building the path from it."),
        ["TaintedUnserialize"] = new("User input reaches unserialize()", Severity.High,
            "Use json_decode() for data from users, or unserialize() with ['allowed_classes' => false]."),
        ["TaintedCallable"] = new("User input decides which function is called", Severity.High,
            "Map the input to a fixed list of allowed callables."),
        ["TaintedExtract"] = new("User input reaches extract()", Severity.High,
            "Read the expected keys explicitly instead of extract() on input."),
        ["TaintedFile"] = new("User input reaches a file path (path traversal)", Severity.High,
            "Do not build paths from input: look the file up by an id, or use basename() and check the resolved path stays in the intended folder."),
        ["TaintedSSRF"] = new("User input decides which URL the server requests (SSRF)", Severity.High,
            "Allow only known hosts (an allow-list) and block internal addresses before making the request."),
        ["TaintedLdap"] = new("User input reaches an LDAP query", Severity.High, "Escape the value with ldap_escape() for the filter or DN."),
        ["TaintedXpath"] = new("User input reaches an XPath query", Severity.High, "Do not concatenate input into XPath; compare against fixed values."),
        ["TaintedNosql"] = new("User input reaches a NoSQL query", Severity.High, "Cast the value to the expected scalar type before it reaches the query."),
        ["TaintedHtml"] = new("User input is written to HTML without escaping (XSS)", Severity.Medium,
            "Escape output with e() / htmlspecialchars(), or render it through Blade {{ }}."),
        ["TaintedTextWithQuotes"] = new("User input with quotes is written to output (XSS)", Severity.Medium,
            "Escape output with e() / htmlspecialchars() (ENT_QUOTES)."),
        ["TaintedHtmlAttribute"] = new("User input is written into an HTML attribute (XSS)", Severity.Medium,
            "Escape with htmlspecialchars(..., ENT_QUOTES) and quote the attribute."),
        ["TaintedRedirect"] = new("User input decides where the user is redirected (open redirect)", Severity.Medium,
            "Redirect only to relative paths or known hosts; use redirect()->intended() or a route name."),
        ["TaintedHeader"] = new("User input reaches an HTTP header", Severity.Medium, "Validate the value and strip line breaks before setting a header."),
        ["TaintedCookie"] = new("User input reaches a cookie", Severity.Medium, "Validate the value before writing it to a cookie."),
        ["TaintedUrlComponent"] = new("User input is placed into a URL", Severity.Medium, "Encode the value with rawurlencode() for its part of the URL."),
        ["TaintedUrlPath"] = new("User input is placed into a URL path", Severity.Medium, "Encode the value with rawurlencode() for its part of the URL."),
        ["TaintedUrlScheme"] = new("User input decides the scheme of a URL", Severity.Medium, "Allow only http and https."),
        ["TaintedSleep"] = new("User input decides how long the server sleeps", Severity.Low, "Cap the value to a small maximum."),
        ["TaintedLlmPrompt"] = new("User input reaches an LLM prompt", Severity.Medium,
            "Keep user input out of system instructions and treat the model's answer as untrusted."),
        ["TaintedUserSecret"] = new("A user secret is written to output or logs", Severity.Medium, "Do not output or log passwords and tokens."),
        ["TaintedSystemSecret"] = new("A system secret is written to output or logs", Severity.Medium, "Do not output or log keys and credentials."),
        ["TaintedStackTrace"] = new("A stack trace is shown to the user", Severity.Low, "Log the exception and show a generic message."),
        ["TaintedTimingComparison"] = new("A secret is compared in a way that leaks timing", Severity.Low, "Compare secrets with hash_equals()."),
        ["TaintedInput"] = new("User input reaches a dangerous call", Severity.Medium, "Validate or escape the value for the place it is used."),
    };

    /// <summary>
    /// Maps Psalm's JSON report to findings: only taint issues (Tainted…); type errors of the copy without its vendor
    /// folder are ignored. Paths are made relative to the scanned copy, which mirrors the project. "Text with quotes"
    /// at the same place as an HTML issue is the same XSS and is dropped.
    /// </summary>
    public static IReadOnlyList<SecurityFinding> Parse(string json, string scannedFolder, DateTimeOffset detectedAtUtc)
    {
        if (string.IsNullOrWhiteSpace(json)) return [];
        using var document = JsonDocument.Parse(json);
        if (document.RootElement.ValueKind != JsonValueKind.Array) return [];
        var issues = document.RootElement.EnumerateArray()
            .Where(i => (i.GetString("type") ?? string.Empty).StartsWith("Tainted", StringComparison.Ordinal))
            .ToList();
        var htmlAt = issues
            .Where(i => i.GetString("type") is "TaintedHtml" or "TaintedHtmlAttribute")
            .Select(i => (i.GetString("file_path"), i.GetInt("line_from")))
            .ToHashSet();

        var findings = new List<SecurityFinding>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var issue in issues)
        {
            var type = issue.GetString("type")!;
            var file = issue.GetString("file_path") ?? issue.GetString("file_name");
            var line = issue.GetInt("line_from");
            if (type == "TaintedTextWithQuotes" && htmlAt.Contains((file, line))) continue;
            var path = EngineOutput.ToRelative(scannedFolder, file);
            if (path.Length == 0 || path.StartsWith("..", StringComparison.Ordinal) || Path.IsPathRooted(path)) continue;

            var trace = issue.Items("taint_trace").ToList();
            var source = trace.Select(t => t.GetString("label")).FirstOrDefault(l => !string.IsNullOrWhiteSpace(l)) ?? "user input";
            var sink = trace.Select(t => t.GetString("label")).LastOrDefault(l => !string.IsNullOrWhiteSpace(l)) ?? type;
            var selected = Whitespace().Replace(issue.GetString("selected_text") ?? string.Empty, " ").Trim();
            if (!seen.Add(string.Join('|', type, path, line, issue.GetInt("column_from")))) continue;

            var kind = Kinds.TryGetValue(type, out var known)
                ? known
                : new Kind(Humanize(type), Severity.Medium, "Validate or escape the value for the place it is used.");
            var link = issue.GetString("link");
            var description = $"{issue.GetString("message") ?? kind.Title}. Psalm followed the value from {Describe(source)} to {Describe(sink)}" +
                              (trace.Count > 2 ? $" through {trace.Count - 2} step(s)." : ".");
            var evidence = new List<Evidence>();
            if (issue.GetString("snippet") is { Length: > 0 } snippet)
                evidence.Add(new Evidence("code", "Sink", SourceRedactor.Redact(EngineOutput.Snippet(Dedent(snippet)), path), Id));
            if (Flow(trace, scannedFolder) is { } flow) evidence.Add(new Evidence("flow", "Data flow (source → sink)", flow, Id));

            findings.Add(EngineOutput.Create(
                Id, type, kind.Title, description,
                FindingCategory.Vulnerability, kind.Severity, Confidence.Medium,
                new SourceLocation(path, line, Math.Max(line, issue.GetInt("line_to")), Column(issue, "column_from"), Column(issue, "column_to")),
                string.Join('|', type, selected, source),
                evidence,
                issue.Items("cwe_ids").Where(c => c.ValueKind == JsonValueKind.Number).Select(c => "CWE-" + c.GetInt32().ToString(CultureInfo.InvariantCulture)).Distinct().ToArray(),
                [],
                kind.Remediation + (link is null ? string.Empty : " See " + link),
                detectedAtUtc));
        }
        return findings;
    }

    /// <summary>"path:line  label" for each step of the trace, repeated places merged, at most <see cref="MaxFlowSteps"/>.</summary>
    private static string? Flow(IReadOnlyList<JsonElement> trace, string root)
    {
        var steps = new List<string>();
        foreach (var step in trace)
        {
            var path = EngineOutput.ToRelative(root, step.GetString("file_path") ?? step.GetString("file_name"));
            var label = step.GetString("label") ?? string.Empty;
            string text;
            if (path.Length == 0 || path.StartsWith("..", StringComparison.Ordinal) || Path.IsPathRooted(path))
            {
                // A step in Azura's stubs (Laravel's Request, storage_path …): the source keeps its label, the rest is left out.
                if (steps.Count > 0) continue;
                text = label;
            }
            else
            {
                text = string.Create(CultureInfo.InvariantCulture, $"{path}:{step.GetInt("line_from")}  {label}").TrimEnd();
            }
            if (text.Length > 0 && (steps.Count == 0 || steps[^1] != text)) steps.Add(text);
        }
        if (steps.Count == 0) return null;
        if (steps.Count > MaxFlowSteps) steps = [.. steps.Take(MaxFlowSteps - 1), $"… {steps.Count - MaxFlowSteps} more step(s) …", steps[^1]];
        return string.Join('\n', steps.Select((s, i) => $"{i + 1}. {SourceRedactor.Redact(s, null)}"));
    }

    private static int? Column(JsonElement issue, string name) => issue.GetInt(name) is var column and > 0 ? column : null;

    private static string Describe(string label) => label.StartsWith("call to ", StringComparison.Ordinal) ? label[8..] : label;

    private static string Dedent(string snippet)
    {
        var lines = snippet.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        var indent = lines.Where(l => l.Trim().Length > 0).Select(l => l.Length - l.TrimStart().Length).DefaultIfEmpty(0).Min();
        return string.Join('\n', lines.Select(l => l.Length >= indent ? l[indent..] : l.TrimStart()));
    }

    /// <summary>"TaintedFooBar" → "Tainted foo bar" for issue types added by newer Psalm versions.</summary>
    private static string Humanize(string type) => UpperCase().Replace(type, m => " " + m.Value.ToLowerInvariant()).Trim();

    [GeneratedRegex(@"\s+")]
    private static partial Regex Whitespace();

    [GeneratedRegex(@"(?<!^)[A-Z]")]
    private static partial Regex UpperCase();
}
