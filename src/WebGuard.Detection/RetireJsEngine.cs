using System.Globalization;
using System.Text.Json;
using WebGuard.Core.Detection;
using WebGuard.Core.Findings;

namespace WebGuard.Detection;

/// <summary>
/// Retire.js (Apache-2.0): JavaScript libraries copied into a project (wwwroot/lib, Scripts, assets/js …) recognised by
/// file name, content and hash, and checked against Retire.js's vulnerability data. Lockfile scanners such as
/// OSV-Scanner do not see these copies. Runs offline: Azura keeps the data file next to the tool, so no request is
/// made during a scan. The tool is a Node.js script, so node.exe is the executable (Azura never runs .cmd shims).
/// </summary>
public sealed class RetireJsEngine(
    IExternalProcessRunner runner,
    Func<string, ExternalToolOptions>? options = null,
    TimeProvider? timeProvider = null,
    string? home = null)
    : ExternalToolEngine(runner, options, timeProvider), IReportsExcludedFolders
{
    public const string Id = "retire-js";

    /// <summary>Retire.js's own data file; the URL Retire.js itself uses by default.</summary>
    public const string RepositoryUrl = "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v5.json";

    public const string RepositoryFileName = "jsrepository-v5.json";

    private static readonly TimeSpan StaleAfter = TimeSpan.FromDays(30);

    private readonly string _home = home ?? ExecutableLocator.RetireJsHome;

    public override SecurityEngineInfo Info { get; } = new(
        Id, "Retire.js", EngineKind.DependencyAudit,
        "Vulnerable JavaScript libraries copied into the project (jQuery, Bootstrap, AngularJS …), found by name, content and hash. Offline.",
        "Phase 3", "https://retirejs.github.io/retire.js/");

    /// <summary>Where Azura installs the retire npm package (npm install --prefix).</summary>
    public string CliScript => Path.Combine(_home, "node_modules", "retire", "lib", "cli.js");

    public string RepositoryFile => Path.Combine(_home, RepositoryFileName);

    protected override IReadOnlyList<string> ExecutableNames => ["node"];

    protected override IReadOnlyList<string> VersionArguments => [CliScript, "--version"];

    protected override string InstallHint =>
        "Retire.js needs Node.js (winget install OpenJS.NodeJS.LTS). Then install Retire.js from Setup or with install-deps.ps1 -RetireJs.";

    protected override string? MissingTool() => File.Exists(CliScript)
        ? null
        : "Retire.js is not installed. Install it from Setup, with install-deps.ps1 -RetireJs, or with Settings → Components → Repair.";

    protected override string? MissingPrerequisite() => File.Exists(RepositoryFile)
        ? null
        : "Retire.js vulnerability data is missing. Use Settings → Components → Update for Retire.js to download it.";

    protected override string ReadyMessage(string executablePath)
    {
        var updated = File.GetLastWriteTimeUtc(RepositoryFile);
        var age = Time.GetUtcNow().UtcDateTime - updated;
        return "Vulnerability data from " + updated.ToLocalTime().ToString("d", CultureInfo.CurrentCulture) +
               (age > StaleAfter ? ". Older than 30 days: update it in Settings → Components." : ".");
    }

    /// <summary>Libraries ship in dist/build folders (wwwroot/lib/jquery/dist), which Azura excludes as build output otherwise.</summary>
    public IReadOnlyCollection<string> ReportedExcludedFolders { get; } = ["dist", "build"];

    /// <summary>
    /// Files in dist/build are not in the inventory, so changes there are not tracked: the whole project is checked on
    /// every scan (a few seconds), which also picks up new vulnerability data.
    /// </summary>
    public override IncrementalScanMode IncrementalMode => IncrementalScanMode.None;

    /// <summary>New data changes the result although no file changed.</summary>
    protected override IEnumerable<string> AdditionalStampFiles() => [RepositoryFile];

    protected override async Task<IReadOnlyList<SecurityFinding>> RunAsync(EngineInvocation invocation, CancellationToken cancellationToken)
    {
        var root = invocation.Request.RootFolder;
        var workDir = invocation.Request.WorkingDirectory;
        var output = Path.Combine(workDir, "retire.json");
        List<string> args =
        [
            CliScript, "--path", root,
            "--jsrepo", RepositoryFile,                          // local file: nothing is fetched
            "--cachedir", Path.Combine(workDir, "retire-cache"),
            "--outputformat", "json", "--outputpath", output,
            "--exitwith", "0",                                   // findings are not an error
        ];

        try
        {
            var result = await RunToolAsync(invocation, args, cancellationToken).ConfigureAwait(false);
            EnsureComplete(result);
            if (result.ExitCode != 0 || !File.Exists(output))
                throw new EngineRunException("Retire.js failed (" + Describe(result) + ").");
            var json = await File.ReadAllTextAsync(output, cancellationToken).ConfigureAwait(false);
            return Parse(json, root, Time.GetUtcNow());
        }
        finally
        {
            try { File.Delete(output); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    /// <summary>
    /// One finding per library copy (file + library + version) with all its advisories: the severity is the highest one,
    /// every GHSA/CVE id is kept (they feed the CISA KEV check), and the advice names the version that fixes them all.
    /// A copy keeps its fingerprint when new advisories are published, so a verdict in the Second Brain still applies.
    /// </summary>
    public static IReadOnlyList<SecurityFinding> Parse(string json, string rootFolder, DateTimeOffset detectedAtUtc)
    {
        if (string.IsNullOrWhiteSpace(json)) return [];
        using var document = JsonDocument.Parse(json);
        var data = document.RootElement.ValueKind == JsonValueKind.Array ? document.RootElement : document.RootElement.Child("data");
        var findings = new List<SecurityFinding>();
        if (data.ValueKind != JsonValueKind.Array) return findings;

        foreach (var file in data.EnumerateArray())
        {
            var path = EngineOutput.ToRelative(rootFolder, file.GetString("file"));
            foreach (var library in file.Items("results"))
            {
                var issues = library.Items("vulnerabilities").Select(Issue.From).ToList();
                if (issues.Count == 0) continue;
                var component = library.GetString("component") ?? "unknown";
                var version = library.GetString("version") ?? "?";
                var detection = library.GetString("detection") ?? "unknown";
                var coordinate = $"{component}@{version}";
                var worst = issues.MaxBy(i => i.Severity)!;
                var advisories = issues.SelectMany(i => i.Advisories).Distinct(StringComparer.Ordinal).ToArray();
                var title = issues.Count == 1
                    ? $"{component} {version}: {FirstLine(worst.Summary ?? "known vulnerability")}"
                    : $"{component} {version}: {issues.Count} known vulnerabilities";
                var description = $"Copy of {coordinate} in {path} (recognised by {DetectionText(detection)}). Known issues:\n" +
                                  string.Join("\n", issues.OrderByDescending(i => i.Severity).Take(MaxListedIssues).Select(i =>
                                      $"• {i.Severity}: {FirstLine(i.Summary ?? "known vulnerability")}" +
                                      (i.Advisories.Count > 0 ? $" ({string.Join(", ", i.Advisories)})" : string.Empty))) +
                                  (issues.Count > MaxListedIssues ? $"\n… and {issues.Count - MaxListedIssues} more." : string.Empty);

                findings.Add(EngineOutput.Create(
                    Id, "retire-" + component,
                    title,
                    description,
                    FindingCategory.VulnerableDependency,
                    worst.Severity,
                    detection is "filename" or "uri" ? Confidence.Medium : Confidence.High,
                    new SourceLocation(path, 0, 0),
                    coordinate,
                    [new Evidence("package", "Affected library", $"{coordinate} (by {DetectionText(detection)})", Id)],
                    EngineOutput.NormalizeCwe(issues.SelectMany(i => i.Cwe)),
                    advisories,
                    Remediation(component, version, issues, path, worst.Info),
                    detectedAtUtc));
            }
        }
        return findings;
    }

    private const int MaxListedIssues = 25;

    private sealed record Issue(Severity Severity, string? Summary, IReadOnlyList<string> Advisories, IReadOnlyList<string> Cwe, string? Below,
        IReadOnlyList<string> Info)
    {
        /// <summary>Retire.js marks "this whole major line is unmaintained" with a bound like 3.999.999.</summary>
        public bool EndOfLife => Below is not null && Below.Contains("999", StringComparison.Ordinal);

        public static Issue From(JsonElement vuln)
        {
            var ids = vuln.Child("identifiers");
            var cves = ids.Strings("CVE");
            var advisories = new[] { ids.GetString("githubID") }.Concat(cves).OfType<string>().Distinct(StringComparer.Ordinal).ToArray();
            return new Issue(EngineOutput.FromLabel(vuln.GetString("severity"), Severity.Medium), ids.GetString("summary")?.Trim(), advisories,
                vuln.Strings("cwe"), vuln.GetString("below"), vuln.Strings("info"));
        }
    }

    private static string Remediation(string component, string version, IReadOnlyList<Issue> issues, string path, IReadOnlyList<string> info)
    {
        var name = Path.GetFileName(path);
        var fixedIn = issues.Where(i => i.Below is not null && !i.EndOfLife).Select(i => i.Below!).MaxBy(VersionKey, VersionComparer.Instance);
        var endOfLife = issues.Any(i => i.EndOfLife);
        var text = fixedIn is null
            ? $"{component} {version} is no longer maintained. Move to a supported major version and replace {name}."
            : $"Upgrade {component} to {fixedIn} or later and replace the copied file {name}" +
              (issues.Count > 1 ? $"; that version fixes all {issues.Count(i => !i.EndOfLife)} listed vulnerabilities." : ".") +
              (endOfLife ? $" The {version} line is also no longer maintained; plan a move to a supported major version." : string.Empty);
        return info.Count > 0 ? text + " Guidance: " + info[0] : text;
    }

    /// <summary>"1.10.10" → [1, 10, 10]; letters end a part ("4.0.0-beta" → [4, 0, 0]).</summary>
    private static int[] VersionKey(string version) => version.Split('.', '-', '+')
        .Select(p => int.TryParse(new string(p.TakeWhile(char.IsAsciiDigit).ToArray()), NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : 0)
        .ToArray();

    private sealed class VersionComparer : IComparer<int[]>
    {
        public static readonly VersionComparer Instance = new();

        public int Compare(int[]? x, int[]? y)
        {
            x ??= [];
            y ??= [];
            for (var i = 0; i < Math.Max(x.Length, y.Length); i++)
            {
                var c = (i < x.Length ? x[i] : 0).CompareTo(i < y.Length ? y[i] : 0);
                if (c != 0) return c;
            }
            return 0;
        }
    }

    private static string DetectionText(string detection) => detection switch
    {
        "filecontent" => "file content",
        "filename" => "file name",
        "hash" => "file hash",
        "uri" => "path",
        "ast" => "code structure",
        _ => detection,
    };

    private static string FirstLine(string text)
    {
        var line = text.Split('\n', 2)[0].Trim();
        return line.Length > 160 ? line[..157] + "…" : line;
    }
}
