using WebGuard.Core.Detection;
using WebGuard.Core.Findings;
using WebGuard.Core.Scanning;

namespace WebGuard.Detection;

/// <summary>
/// Microsoft DevSkim (MIT): pattern rules for many languages (C#, JavaScript/TypeScript, Python, PHP, Java, C/C++, …),
/// e.g. weak cryptography, dangerous functions, hard-coded hosts. Works on the files as they are: nothing is built.
/// </summary>
public sealed class DevSkimEngine(IExternalProcessRunner runner, Func<string, ExternalToolOptions>? options = null, TimeProvider? timeProvider = null)
    : ExternalToolEngine(runner, options, timeProvider)
{
    public const string Id = "devskim";

    public override SecurityEngineInfo Info { get; } = new(
        Id, "DevSkim", EngineKind.StaticAnalysis,
        "Pattern-based security linter from Microsoft for C#, JS/TS, Python, PHP, Java, C/C++ and more (SARIF).",
        "Phase 3", "https://github.com/microsoft/DevSkim");

    protected override IReadOnlyList<string> ExecutableNames => ["devskim"];

    protected override string InstallHint =>
        "Install DevSkim with: dotnet tool install --global Microsoft.CST.DevSkim.CLI (or set its path in Settings).";

    private static readonly SarifOptions Sarif = new(
        SeverityOverride: rule => rule.Properties.TryGetValue("DevSkimSeverity", out var s) ? SeverityOf(s) : null,
        ConfidenceOverride: rule => rule.Properties.TryGetValue("DevSkimConfidence", out var c)
            ? EngineOutput.ConfidenceFromLabel(c, Confidence.Medium)
            : null);

    protected override async Task<IReadOnlyList<SecurityFinding>> RunAsync(EngineInvocation invocation, CancellationToken cancellationToken)
    {
        var root = invocation.Request.RootFolder;
        var output = Path.Combine(invocation.Request.WorkingDirectory, "devskim.sarif");
        List<string> args =
        [
            "analyze", "-I", root, "-O", output, "-f", "sarif", "--disable-console",
            // Excluded folders never reach the findings list; skipping them here only saves time.
            "-g", string.Join(',', ScanOptions.DefaultExcludedDirectories.Select(d => $"**/{d}/**")),
        ];
        var rules = invocation.RulePaths.Where(File.Exists).ToArray();
        if (rules.Length > 0) args.AddRange(["-r", string.Join(',', rules)]);

        try
        {
            var result = await RunToolAsync(invocation, args, cancellationToken).ConfigureAwait(false);
            EnsureComplete(result);
            if (result.ExitCode != 0 || !File.Exists(output))
                throw new EngineRunException("DevSkim failed (" + Describe(result) + ").");
            var json = await File.ReadAllTextAsync(output, cancellationToken).ConfigureAwait(false);
            return Parse(json, root, Time.GetUtcNow());
        }
        finally
        {
            try { File.Delete(output); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    public static IReadOnlyList<SecurityFinding> Parse(string json, string rootFolder, DateTimeOffset detectedAtUtc) =>
        SarifReader.Parse(json, Id, rootFolder, detectedAtUtc, Sarif);

    /// <summary>DevSkim's scale: Critical, Important, Moderate, BestPractice, ManualReview.</summary>
    public static Severity? SeverityOf(string devSkimSeverity) => devSkimSeverity.Trim().ToUpperInvariant() switch
    {
        "CRITICAL" => Severity.High,
        "IMPORTANT" or "MODERATE" => Severity.Medium,
        "BESTPRACTICE" or "MANUALREVIEW" => Severity.Low,
        _ => null,
    };
}
