using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using WebGuard.Core.Detection;
using WebGuard.Core.Findings;

namespace WebGuard.Detection;

/// <summary>
/// Trivy in "config" mode: misconfigurations in infrastructure files of the project. It covers Dockerfiles, Kubernetes
/// manifests, Terraform, Helm charts, CloudFormation and Azure ARM templates, for example a container that runs as root,
/// a privileged pod, a storage bucket readable by everyone or a database port open to the internet. Trivy uses the
/// checks embedded in its executable and runs offline.
/// <para>
/// The scanned project cannot steer Trivy:
/// - Trivy gets a copy that holds only infrastructure files from the inventory, so a trivy.yaml or .trivyignore of the
///   project is never read (a project could otherwise hide its own findings), and excluded folders stay excluded.
/// - Terraform files may name remote modules (registry, Git, HTTP, S3). Trivy would download them while scanning, so
///   the project would decide which addresses Azura contacts. Trivy runs with a proxy that does not exist and a PATH
///   without git, so these downloads fail and only local modules are analysed. TEMP points to a folder of this scan,
///   so Trivy's module cache in %TEMP%\.aqua is neither read nor left behind.
/// </para>
/// </summary>
public sealed partial class TrivyConfigEngine(IExternalProcessRunner runner, Func<string, ExternalToolOptions>? options = null, TimeProvider? timeProvider = null)
    : ExternalToolEngine(runner, options, timeProvider), IIncrementalSecurityEngine
{
    public const string Id = "trivy-config";
    public const string WingetId = "AquaSecurity.Trivy";

    public override SecurityEngineInfo Info { get; } = new(
        Id, "Trivy (config)", EngineKind.ConfigurationAudit,
        "Misconfigurations in Dockerfiles, Kubernetes, Terraform, Helm, CloudFormation and Azure ARM files " +
        "(Medium and higher). Offline with the checks built into Trivy.",
        "Phase 2", "https://trivy.dev");

    protected override IReadOnlyList<string> ExecutableNames => ["trivy"];

    protected override string InstallHint => "Install Trivy with: winget install " + WingetId + " (or Setup / install-deps.ps1 -Trivy).";

    /// <summary>Terraform modules reference each other across folders, so any change means analysing the copy again.</summary>
    public override IncrementalScanMode IncrementalMode => IncrementalScanMode.WholeProjectWhenChanged;

    /// <summary>Low findings (CPU limits, health checks, descriptions) are best practice, not security; they would bury the rest.</summary>
    private const string ReportedSeverities = "MEDIUM,HIGH,CRITICAL";

    private const long MaxFileBytes = 2L * 1024 * 1024;
    private const int MaxFiles = 20_000;

    /// <summary>
    /// Proxy settings that send every request of Trivy and its download helpers to a closed local port, and a PATH that
    /// holds only Trivy's own folder (no git, hg or ssh). Applies to the version probe too.
    /// </summary>
    protected override IReadOnlyDictionary<string, string> ToolEnvironment { get; } = new Dictionary<string, string>
    {
        ["HTTP_PROXY"] = BlockedProxy,
        ["HTTPS_PROXY"] = BlockedProxy,
        ["ALL_PROXY"] = BlockedProxy,
        ["NO_PROXY"] = string.Empty,
        ["GIT_TERMINAL_PROMPT"] = "0",
        ["PATH"] = string.Empty,
    };

    /// <summary>Port 9 ("discard") on the loopback address: nothing listens, so connections fail at once.</summary>
    public const string BlockedProxy = "http://127.0.0.1:9";

    /// <summary>Files Trivy analyses as infrastructure configuration.</summary>
    public bool IsRelevantFile(string relativePath)
    {
        var name = Path.GetFileName(relativePath);
        if (name.Length == 0) return false;
        if (name.Equals("Dockerfile", StringComparison.OrdinalIgnoreCase) || name.Equals("Containerfile", StringComparison.OrdinalIgnoreCase) ||
            name.StartsWith("Dockerfile.", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".dockerfile", StringComparison.OrdinalIgnoreCase))
            return true;
        if (name.Equals(".helmignore", StringComparison.OrdinalIgnoreCase)) return true;
        if (name.EndsWith(".tf.json", StringComparison.OrdinalIgnoreCase)) return true;
        var extension = Path.GetExtension(name);
        return extension.ToLowerInvariant() is ".tf" or ".tfvars" or ".yaml" or ".yml" or ".json" or ".tpl";
    }

    /// <summary>File types Trivy does not check; a stable note says so when the project has them.</summary>
    private static readonly (string Display, Func<string, bool> Match)[] NotChecked =
    [
        ("Docker Compose", p => Path.GetFileName(p).ToLowerInvariant() is "docker-compose.yml" or "docker-compose.yaml" or "compose.yml" or "compose.yaml"
                                || Path.GetFileName(p).StartsWith("docker-compose.", StringComparison.OrdinalIgnoreCase) && p.EndsWith(".yml", StringComparison.OrdinalIgnoreCase)),
        ("GitHub Actions", p => p.Replace('\\', '/').Contains(".github/workflows/", StringComparison.OrdinalIgnoreCase)),
    ];

    /// <summary>Trivy's own settings and ignore files of the project: never copied, so the project cannot hide its findings.</summary>
    private static readonly HashSet<string> TrivySettings = new(StringComparer.OrdinalIgnoreCase)
    {
        "trivy.yaml", "trivy.yml", ".trivyignore", ".trivyignore.yaml", "trivy-secret.yaml",
    };

    /// <summary>JSON files that are certainly not infrastructure templates; skipping them keeps the copy small.</summary>
    private static readonly HashSet<string> NotTemplates = new(StringComparer.OrdinalIgnoreCase)
    {
        "package.json", "package-lock.json", "composer.json", "composer.lock", "tsconfig.json", "jsconfig.json", "appsettings.json",
        "launchSettings.json", "global.json", "nuget.config", ".eslintrc.json", "angular.json", "manifest.json",
    };

    protected override async Task<IReadOnlyList<SecurityFinding>> RunAsync(EngineInvocation invocation, CancellationToken cancellationToken)
    {
        var request = invocation.Request;
        var paths = request.Files.Select(f => f.RelativePath).ToArray();
        var notChecked = NotChecked.Where(n => paths.Any(n.Match)).Select(n => n.Display).ToArray();
        if (notChecked.Length > 0)
            invocation.Notes.Add($"{string.Join(" and ", notChecked)} files are not checked: Trivy has no checks for them.");

        var work = request.WorkingDirectory;
        var sources = Path.Combine(work, "src");
        var temp = Path.Combine(work, "tmp");
        var output = Path.Combine(work, "trivy.json");
        try
        {
            var copied = await CopyConfigurationFilesAsync(request.RootFolder, sources, paths, cancellationToken).ConfigureAwait(false);
            if (copied.Count == 0)
            {
                invocation.Notes.Add("No Dockerfile, Kubernetes, Terraform, Helm, CloudFormation or Azure ARM files to check.");
                return [];
            }
            if (await HasRemoteTerraformModuleAsync(sources, copied, cancellationToken).ConfigureAwait(false))
                invocation.Notes.Add("Terraform modules from a registry, Git or a URL are not downloaded; only local modules are analysed.");

            Directory.CreateDirectory(temp);
            var minutes = Math.Max(1, (int)Math.Ceiling(request.Timeout.TotalMinutes));
            List<string> args =
            [
                "config", "--format", "json", "--output", output, "--exit-code", "0", "--severity", ReportedSeverities,
                "--skip-check-update", "--skip-version-check", "--disable-telemetry", "--quiet",
                "--cache-dir", Path.Combine(work, "cache"), "--module-dir", Path.Combine(work, "modules"),
                "--timeout", minutes + "m", sources,
            ];
            var result = await RunToolAsync(invocation, args, new Dictionary<string, string> { ["TEMP"] = temp, ["TMP"] = temp }, cancellationToken)
                .ConfigureAwait(false);
            EnsureComplete(result);
            if (result.ExitCode != 0 || !File.Exists(output)) throw new EngineRunException("Trivy failed (" + Describe(result) + ").");
            var json = await File.ReadAllTextAsync(output, cancellationToken).ConfigureAwait(false);
            return Parse(json, sources, Time.GetUtcNow());
        }
        finally
        {
            TryDelete(sources);
            TryDelete(temp);
        }
    }

    private async Task<IReadOnlyList<string>> CopyConfigurationFilesAsync(string root, string target, IReadOnlyList<string> paths, CancellationToken cancellationToken)
    {
        TryDelete(target);
        Directory.CreateDirectory(target);
        var copied = new List<string>();
        foreach (var relative in paths.Where(IsRelevantFile).Order(StringComparer.OrdinalIgnoreCase))
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (copied.Count >= MaxFiles) break;
            var name = Path.GetFileName(relative);
            if (TrivySettings.Contains(name)) continue;
            if (name.EndsWith(".json", StringComparison.OrdinalIgnoreCase) && !name.EndsWith(".tf.json", StringComparison.OrdinalIgnoreCase) &&
                (NotTemplates.Contains(name) || name.EndsWith(".lock.json", StringComparison.OrdinalIgnoreCase)))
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

    private static async Task<bool> HasRemoteTerraformModuleAsync(string sources, IReadOnlyList<string> copied, CancellationToken cancellationToken)
    {
        foreach (var relative in copied.Where(p => p.EndsWith(".tf", StringComparison.OrdinalIgnoreCase)))
        {
            var text = await File.ReadAllTextAsync(Path.Combine(sources, relative), cancellationToken).ConfigureAwait(false);
            if (RemoteModuleSource().IsMatch(text)) return true;
        }
        return false;
    }

    /// <summary><c>source = "…"</c> inside a module block that is not a local path ("./" or "../").</summary>
    [GeneratedRegex(@"(?m)^\s*source\s*=\s*""(?!\.{1,2}[/\\])[^""]+""")]
    private static partial Regex RemoteModuleSource();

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

    /// <summary>
    /// Maps Trivy's JSON report (Results[].Misconfigurations[]) to findings. Paths in the report are relative to the
    /// scanned copy, which mirrors the project, so they are the project's relative paths. Results outside the copy
    /// (local modules that point above the project) are dropped.
    /// </summary>
    public static IReadOnlyList<SecurityFinding> Parse(string json, string scannedFolder, DateTimeOffset detectedAtUtc)
    {
        using var document = JsonDocument.Parse(json);
        var findings = new List<SecurityFinding>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var result in document.RootElement.Items("Results"))
        {
            var target = result.GetString("Target");
            if (string.IsNullOrWhiteSpace(target)) continue;
            var path = EngineOutput.ToRelative(scannedFolder, target);
            if (path.Length == 0 || path.StartsWith("..", StringComparison.Ordinal) || Path.IsPathRooted(path)) continue;

            foreach (var item in result.Items("Misconfigurations"))
            {
                if (!string.Equals(item.GetString("Status") ?? "FAIL", "FAIL", StringComparison.OrdinalIgnoreCase)) continue;
                var id = item.GetString("ID") ?? item.GetString("AVDID") ?? "trivy-config";
                var cause = item.Child("CauseMetadata");
                var start = cause.GetInt("StartLine");
                var end = Math.Max(start, cause.GetInt("EndLine"));
                var message = item.GetString("Message");
                var resource = cause.GetString("Resource");
                if (!seen.Add(string.Join('|', path, id, start, message, resource))) continue;

                var title = item.GetString("Title") ?? id;
                var description = string.Join("\n\n", new[] { message, item.GetString("Description")?.Trim() }
                    .Where(t => !string.IsNullOrWhiteSpace(t)).Distinct(StringComparer.Ordinal));
                var url = item.GetString("PrimaryURL");
                var resolution = item.GetString("Resolution");
                var remediation = string.Join(" ", new[] { resolution is null ? null : resolution.TrimEnd('.') + ".", url is null ? null : "See " + url }
                    .Where(t => t is not null));
                var code = CauseCode(cause);

                findings.Add(EngineOutput.Create(
                    Id, id, title,
                    description.Length > 0 ? description : title,
                    FindingCategory.Configuration,
                    EngineOutput.FromLabel(item.GetString("Severity"), Severity.Medium),
                    Confidence.High,
                    new SourceLocation(path, start, end),
                    string.Join('|', message, resource),
                    code is null ? [] : [new Evidence("code", resource is null ? "Configuration" : "Resource " + resource, SourceRedactor.Redact(code, path), "trivy")],
                    [],
                    [id],
                    remediation.Length > 0 ? remediation : null,
                    detectedAtUtc));
            }
        }
        return findings;
    }

    /// <summary>The lines Trivy marks as the cause ("12: privileged: true"), at most 12 of them.</summary>
    private static string? CauseCode(JsonElement cause)
    {
        var lines = cause.Child("Code").Items("Lines")
            .Where(l => l.TryGetProperty("IsCause", out var c) && c.ValueKind == JsonValueKind.True)
            .Select(l => (Number: l.GetInt("Number"), Content: l.GetString("Content") ?? string.Empty))
            .Take(12)
            .ToArray();
        if (lines.Length == 0) return null;
        var text = new StringBuilder();
        foreach (var (number, content) in lines) text.Append(number).Append(": ").AppendLine(content);
        // Kubernetes/Helm environment variables hold their secret in "value:", whose key does not look secret.
        return EngineOutput.Snippet(EnvironmentValue().Replace(text.ToString(), "${key}" + SourceRedactor.Mask));
    }

    [GeneratedRegex(@"(?<key>\bvalue\s*:\s*)(""[^""\r\n]*""|'[^'\r\n]*'|[^,}\s][^,}\r\n]*)", RegexOptions.IgnoreCase)]
    private static partial Regex EnvironmentValue();
}
