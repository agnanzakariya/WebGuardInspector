using WebGuard.Core.Detection;
using WebGuard.Core.Findings;
using WebGuard.Core.Scanning;
using WebGuard.Detection;
using WebGuard.Scanner;

namespace WebGuard.Tests;

/// <summary>
/// Reuse of the previous scan's engine results: whole-project engines (CodeQL) only run again for files they analyse,
/// and a stable note (files Semgrep cannot parse) no longer forces a full rescan, while a warning still does.
/// </summary>
public static class IncrementalReuseTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 14, 9, 0, 0, TimeSpan.Zero);

    [Test]
    public static async Task Whole_project_engine_ignores_changes_to_files_it_does_not_analyse()
    {
        using var project = new TempFolder();
        using var cacheDir = new TempFolder();
        project.Write("src/app.py", "BAD()");
        project.Write("README.md", "# readme");
        project.Write("logo.png", "png");
        var engine = new NoteEngine("codeql-like", IncrementalScanMode.WholeProjectWhenChanged, relevant: p => p.EndsWith(".py", StringComparison.Ordinal));
        var scanner = new LocalFolderScanner([engine], resultCache: new FileScanResultCacheStore(cacheDir.Path));
        await scanner.ScanAsync(project.Path, ScanOptions.Default, null, CancellationToken.None);

        project.Write("README.md", "# readme, edited");
        project.Write("docs/new.md", "new");
        File.Delete(Path.Combine(project.Path, "logo.png"));
        var second = await scanner.ScanAsync(project.Path, ScanOptions.Default, null, CancellationToken.None);
        Assert.Equal(1, engine.Runs, "README, a new doc and a removed image do not start a new analysis");
        Assert.Equal(1, second.Findings.Count, "finding reused");
        Assert.True(second.Engines.Single().Message!.Contains("None of the 2 changed file(s)", StringComparison.Ordinal), second.Engines.Single().Message!);

        project.Write("src/other.py", "ok()");
        await scanner.ScanAsync(project.Path, ScanOptions.Default, null, CancellationToken.None);
        Assert.Equal(2, engine.Runs, "a new source file does");

        File.Delete(Path.Combine(project.Path, "src", "other.py"));
        await scanner.ScanAsync(project.Path, ScanOptions.Default, null, CancellationToken.None);
        Assert.Equal(3, engine.Runs, "so does a removed source file");
    }

    [Test]
    public static async Task Stable_note_is_cached_and_shown_again_but_a_warning_forces_a_rescan()
    {
        using var project = new TempFolder();
        using var cacheDir = new TempFolder();
        project.Write("a.py", "BAD()");
        var noted = new NoteEngine("noted", IncrementalScanMode.ChangedFilesList, remark: "1 file could not be parsed.", stable: true);
        var warned = new NoteEngine("warned", IncrementalScanMode.ChangedFilesList, remark: "Timed out on 1 file.", stable: false);
        var scanner = new LocalFolderScanner([noted, warned], resultCache: new FileScanResultCacheStore(cacheDir.Path));

        var first = await scanner.ScanAsync(project.Path, ScanOptions.Default, null, CancellationToken.None);
        Assert.True(first.Engines.Single(e => e.EngineId == "noted").Message!.Contains("Note: 1 file could not be parsed.", StringComparison.Ordinal), "note shown");
        Assert.True(first.Engines.Single(e => e.EngineId == "warned").Message!.Contains("Warning: Timed out", StringComparison.Ordinal), "warning shown");

        var second = await scanner.ScanAsync(project.Path, ScanOptions.Default, null, CancellationToken.None);
        Assert.Equal(1, noted.Runs, "a result with a stable note is reused");
        Assert.True(second.Engines.Single(e => e.EngineId == "noted").Message!.Contains("Note: 1 file could not be parsed.", StringComparison.Ordinal),
            "the note is shown again with the reused result");
        Assert.Equal(2, warned.Runs, "a result with a warning is not reused");
        Assert.Equal(2, second.Findings.Count, "both findings present");
    }

    [Test]
    public static void Semgrep_parse_errors_are_stable_and_timeouts_are_not()
    {
        var errors = SemgrepEngine.ReadErrorDetails("""
            {"results":[],"errors":[
              {"type":"Syntax error","message":"Syntax error at line 3","path":"a.js"},
              {"type":["PartialParsing",[{"path":"b.php"}]],"message":"Could not parse b.php","path":"b.php"},
              {"type":"Timeout","message":"Timeout when running rule x","path":"c.js"}]}
            """)!;
        Assert.True(errors[0].IsParseError && errors[1].IsParseError, "syntax and partial parsing");
        Assert.True(!errors[2].IsParseError, "timeout is not stable");
        Assert.Equal("Syntax error at line 3 (a.js)", errors[0].Message, "message with path");
    }

    [Test]
    public static void CodeQl_counts_only_its_sources_and_project_files_as_changes()
    {
        var engine = (IIncrementalSecurityEngine)new CodeQlEngine(new FakeProcessRunner(_ => throw new InvalidOperationException()));
        foreach (var path in new[] { "src/Home.cs", "Views/Index.cshtml", "web/app.tsx", "tools/x.py", "lib/a.rb", "Api/Api.csproj", "Directory.Packages.props", "native/x.cpp" })
            Assert.True(engine.IsRelevantFile(path), path + " counts");
        foreach (var path in new[] { "README.md", "wwwroot/logo.png", "appsettings.json", "styles/site.css", "data.sql" })
            Assert.True(!engine.IsRelevantFile(path), path + " does not");
    }

    /// <summary>Reports .py files containing BAD; optionally adds a remark (stable note or warning) to its result.</summary>
    private sealed class NoteEngine(string id, IncrementalScanMode mode, Func<string, bool>? relevant = null, string? remark = null, bool stable = false)
        : ISecurityEngine, IIncrementalSecurityEngine
    {
        public int Runs { get; private set; }
        public SecurityEngineInfo Info { get; } = new(id, id, EngineKind.StaticAnalysis, "test", "Phase 2", null);
        public IncrementalScanMode IncrementalMode => mode;
        public string? ConfigurationStamp(EngineStatus status) => "v1";
        public bool IsRelevantFile(string relativePath) => relevant?.Invoke(relativePath.Replace('\\', '/')) ?? true;

        public Task<EngineStatus> GetStatusAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new EngineStatus(EngineAvailability.Ready, "1.0", "x.exe", "ok"));

        public Task<EngineScanResult> ScanAsync(EngineScanRequest request, IProgress<EngineProgress>? progress, CancellationToken cancellationToken)
        {
            Runs++;
            var paths = mode == IncrementalScanMode.ChangedFilesList
                ? request.Files.Select(f => f.RelativePath)
                : Directory.EnumerateFiles(request.RootFolder, "*.py", SearchOption.AllDirectories).Select(p => Path.GetRelativePath(request.RootFolder, p));
            var findings = paths.Select(p => p.Replace('\\', '/'))
                .Where(p => p.EndsWith(".py", StringComparison.Ordinal) && File.ReadAllText(Path.Combine(request.RootFolder, p)).Contains("BAD", StringComparison.Ordinal))
                .Select(p => new SecurityFinding(Guid.NewGuid(), FindingFingerprint.Compute(id, "bad", p, "BAD"), id, "bad", "Bad call", "d",
                    FindingCategory.Vulnerability, Severity.Medium, Confidence.Medium, FindingOrigin.Engine, new SourceLocation(p, 1, 1), [], [], [], null,
                    ValidationStatus.New, Now))
                .ToArray();
            return Task.FromResult(new EngineScanResult(id, true, findings, TimeSpan.Zero, null, remark, ErrorIsStableNote: stable));
        }
    }
}
