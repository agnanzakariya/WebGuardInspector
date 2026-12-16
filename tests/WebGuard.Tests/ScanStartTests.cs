using WebGuard.Core.Detection;
using WebGuard.Core.Findings;
using WebGuard.Presentation.Services;
using WebGuard.Presentation.ViewModels;
using WebGuard.Scanner;

namespace WebGuard.Tests;

/// <summary>A new scan clears the previous scan's file inventory and findings until its own results arrive.</summary>
public static class ScanStartTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 14, 9, 0, 0, TimeSpan.Zero);

    [Test]
    public static async Task New_scan_clears_inventory_and_findings_until_its_results_arrive()
    {
        using var temp = new TempFolder();
        temp.Write("a.php", "<?php BAD();");
        temp.Write("b.php", "<?php ok();");
        var settings = new SettingsService(new MemorySettingsStore());
        var gate = new GateEngine();
        var history = new InMemoryScanHistoryStore();
        var workspace = new ScanWorkspaceViewModel(new LocalFolderScanner([gate]), new JsonReportExporter(), history, settings,
            new FakeFolderPicker(temp.Path), new FakeSaveDialog(null), new FakeClipboard(), new FakeDialogs());
        var catalog = new EngineCatalogViewModel([gate]);
        var findings = new FindingsViewModel(catalog);
        var theme = new FakeTheme();
        var shell = new ShellViewModel(workspace,
            new OverviewViewModel(workspace, findings, catalog),
            new LocalScannerViewModel(workspace, settings),
            findings,
            new FixingViewModel(findings, null, new WebGuard.Core.Fixing.FixApplier(temp.Path)),
            new AiAnalystViewModel(new WebGuard.AI.PlannedAiSecurityAnalyst(), new WebGuard.AI.PlannedMcpServerHost()),
            new SecondBrainViewModel(new WebGuard.Persistence.PlannedSecondBrainRepository()),
            new IntelligenceViewModel(new WebGuard.Intelligence.PlannedVulnerabilityIntelligence(), [new WebGuard.Intelligence.PlannedMalwareHashIntelligence()]),
            new ScanHistoryViewModel(history),
            new SettingsViewModel(settings, theme, catalog),
            catalog, settings, theme);
        var findingsNav = shell.NavItems.First(n => n.Key == PageKey.Findings);

        workspace.BrowseCommand.Execute(null);
        gate.Release();
        await workspace.StartScanAsync();
        Assert.Equal(2, workspace.Files.Count, "first scan: inventory");
        Assert.Equal(1, findings.Findings.Count, "first scan: finding");
        Assert.Equal(1, findingsNav.Badge, "badge");
        var lastScan = workspace.LastScanText;
        Assert.True(lastScan != "Never", "last scan recorded");

        gate.Hold();
        var second = workspace.StartScanAsync();
        await gate.Entered;
        Assert.True(workspace.IsScanning, "second scan running");
        Assert.Equal(0, workspace.Files.Count, "inventory of the previous scan cleared");
        Assert.True(!workspace.HasReport, "no report shown while scanning");
        Assert.True(findings.HasNoFindings && findings.EngineRuns.Count == 0 && findings.Summary.Total == 0, "findings cleared");
        Assert.Equal("Scanning…", findings.EmptyTitle, "says a scan is running");
        Assert.Equal(0, findingsNav.Badge, "badge cleared");
        Assert.Equal(lastScan, workspace.LastScanText, "last scan date kept while the new scan runs");

        gate.Release();
        await second;
        Assert.Equal(2, workspace.Files.Count, "new inventory");
        Assert.Equal(1, findings.Findings.Count, "new findings");
        Assert.True(!findings.IsScanInProgress, "scan state ends");

        gate.Hold();
        var canceled = workspace.StartScanAsync();
        await gate.Entered;
        workspace.CancelScanCommand.Execute(null);
        gate.Release();
        await canceled;
        Assert.True(!findings.IsScanInProgress && findings.HasNoFindings, "a canceled scan leaves an empty list, not a stuck 'Scanning…'");
        Assert.Equal("No scan yet", findings.EmptyTitle, "empty state after cancel");
        Assert.True(workspace.LastScanText != "Never", "last scan date kept after a canceled scan");
    }

    [Test]
    public static async Task Last_scan_card_shows_the_latest_stored_scan_at_startup()
    {
        using var temp = new TempFolder();
        temp.Write("a.php", "<?php ok();");
        var history = new InMemoryScanHistoryStore();
        var earlier = await new LocalFolderScanner([]).ScanAsync(temp.Path, new WebGuard.Core.Scanning.ScanOptions(), null, CancellationToken.None);
        await history.AddAsync(earlier);
        var workspace = new ScanWorkspaceViewModel(new LocalFolderScanner([]), new JsonReportExporter(), history, new SettingsService(new MemorySettingsStore()),
            new FakeFolderPicker(temp.Path), new FakeSaveDialog(null), new FakeClipboard(), new FakeDialogs());
        Assert.Equal("Never", workspace.LastScanText, "nothing before loading");

        await workspace.LoadLastScanAsync();
        Assert.Equal(WebGuard.Presentation.Formatting.DisplayFormat.DateTime(earlier.FinishedAtUtc), workspace.LastScanText, "date of the stored scan");
        Assert.True(workspace.LastScanCaption.EndsWith(Path.GetFileName(temp.Path), StringComparison.Ordinal), "caption names the folder");
        Assert.True(!workspace.HasReport, "only the card; the results stay empty");
    }

    /// <summary>Reports BAD in .php files; can be held inside ScanAsync to look at the UI state mid-scan.</summary>
    private sealed class GateEngine : ISecurityEngine
    {
        private TaskCompletionSource _open = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private TaskCompletionSource _entered = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task Entered => _entered.Task;
        public SecurityEngineInfo Info { get; } = new("gate", "Gate", EngineKind.StaticAnalysis, "test", "Phase 2", null);

        public void Hold()
        {
            _open = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        }

        public void Release() => _open.TrySetResult();

        public Task<EngineStatus> GetStatusAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new EngineStatus(EngineAvailability.Ready, "1.0", "gate.exe", "ok"));

        public async Task<EngineScanResult> ScanAsync(EngineScanRequest request, IProgress<EngineProgress>? progress, CancellationToken cancellationToken)
        {
            _entered.TrySetResult();
            await _open.Task.ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            var findings = request.Files.Where(f => File.ReadAllText(Path.Combine(request.RootFolder, f.RelativePath)).Contains("BAD", StringComparison.Ordinal))
                .Select(f => new SecurityFinding(Guid.NewGuid(), FindingFingerprint.Compute("gate", "bad", f.RelativePath, "BAD"), "gate", "bad", "Bad call", "d",
                    FindingCategory.Vulnerability, Severity.High, Confidence.Medium, FindingOrigin.Engine, new SourceLocation(f.RelativePath, 1, 1), [], [], [], null,
                    ValidationStatus.New, Now))
                .ToArray();
            return new EngineScanResult("gate", true, findings, TimeSpan.Zero, null, null);
        }
    }
}
