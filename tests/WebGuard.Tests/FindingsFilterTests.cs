using WebGuard.Core.Detection;
using WebGuard.Core.Findings;
using WebGuard.Core.Scanning;
using WebGuard.Presentation.Services;
using WebGuard.Presentation.ViewModels;

namespace WebGuard.Tests;

/// <summary>The severity filter of the Findings page and engine switches that apply without Save.</summary>
public static class FindingsFilterTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 14, 9, 0, 0, TimeSpan.Zero);

    [Test]
    public static void Severity_filter_lists_only_the_chosen_severity()
    {
        var findings = new FindingsViewModel(new EngineCatalogViewModel([]));
        findings.Load(Report([
            Finding(Severity.Critical, 1), Finding(Severity.High, 2), Finding(Severity.High, 3),
            Finding(Severity.Medium, 4), Finding(Severity.Low, 5), Finding(Severity.Info, 6),
        ]));
        Assert.Equal(6, findings.Findings.Count, "all by default");
        Assert.Equal(string.Empty, findings.FilterCaption, "no caption while nothing is hidden");

        findings.SeverityFilter = "High";
        Assert.Equal(2, findings.Findings.Count, "high only");
        Assert.True(findings.Findings.All(f => f.Finding.Severity == Severity.High), "nothing else");
        Assert.Equal("2 of 6 shown", findings.FilterCaption, "caption");

        findings.SeverityFilter = "Low";
        Assert.Equal(2, findings.Findings.Count, "low includes info");

        findings.SeverityFilter = "Critical";
        findings.SearchText = "no such issue";
        Assert.True(findings.HasNoFindings, "filter and search combine");
        Assert.Equal("No findings match the filter", findings.EmptyTitle, "empty state explains the filter");

        findings.SearchText = string.Empty;
        findings.SeverityFilter = "bogus";
        Assert.Equal("All", findings.SeverityFilter, "unknown value falls back to All");
        Assert.Equal(6, findings.Findings.Count, "all again");
    }

    [Test]
    public static void Engine_switch_is_saved_without_pressing_save()
    {
        var store = new MemorySettingsStore();
        var settings = new SettingsService(store);
        var vm = new SettingsViewModel(settings, new FakeTheme(), new EngineCatalogViewModel(TestEngines.Offline()));
        var saved = 0;
        vm.Saved += (_, _) => saved++;

        vm.EngineSettings.Single(e => e.Id == "codeql").Enabled = true;
        Assert.True(settings.Current.IsEngineEnabled("codeql"), "optional engine on at once");
        Assert.True(settings.Current.ToolOptions("codeql").Enabled, "the next scan runs it");
        Assert.Equal(1, saved, "engine statuses refresh");

        vm.EngineSettings.Single(e => e.Id == "devskim").Enabled = false;
        Assert.True(!settings.Current.IsEngineEnabled("devskim"), "regular engine off at once");

        vm.EngineSettings.Single(e => e.Id == "codeql").Enabled = false;
        vm.EngineSettings.Single(e => e.Id == "devskim").Enabled = true;
        Assert.True(!settings.Current.IsEngineEnabled("codeql") && settings.Current.IsEngineEnabled("devskim"), "switched back");
        Assert.Equal(0, settings.Current.EnabledOptionalEngines.Count + settings.Current.DisabledEngines.Count, "no duplicates left behind");
    }

    private static SecurityFinding Finding(Severity severity, int line) => new(
        Guid.NewGuid(), FindingFingerprint.Compute("devskim", "r", "a.cs", "t" + line), "devskim", "r", "Issue " + line, "d",
        FindingCategory.Vulnerability, severity, Confidence.Medium, FindingOrigin.Engine, new SourceLocation("a.cs", line, line), [], [], [], null,
        ValidationStatus.New, Now);

    private static ScanReport Report(IReadOnlyList<SecurityFinding> findings) => new(
        ScanReport.CurrentSchemaVersion, "1.3.1", Guid.NewGuid(), @"C:\p", "pc", Now, Now.AddSeconds(5), ScanOptions.Default,
        new ScanStatistics(1, 1, 0, 0, 100, 0),
        [new EngineRunSummary("devskim", "DevSkim", "Completed", "1.0", findings.Count, "ok")], [], findings);
}
