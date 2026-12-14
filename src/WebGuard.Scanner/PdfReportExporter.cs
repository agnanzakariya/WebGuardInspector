using System.Globalization;
using WebGuard.Core;
using WebGuard.Core.Findings;
using WebGuard.Core.Reporting;
using WebGuard.Core.Scanning;

namespace WebGuard.Scanner;

/// <summary>
/// PDF report of a scan session: session details, summary, engines, findings (redacted, by severity) and the activity
/// timeline, followed by the full AI analyses and fixes (explanation, diff, backup). Secrets are redacted; source code
/// appears only as the changed lines of fix diffs.
/// </summary>
public sealed class PdfReportExporter(TimeZoneInfo? timeZone = null, TimeProvider? timeProvider = null, bool compress = true)
    : IReportExporter, ISessionReportExporter
{
    private static readonly PdfColor Band = PdfColor.FromHex("#1E3A8A");
    private readonly TimeZoneInfo _zone = timeZone ?? TimeZoneInfo.Local;
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    public string FormatName => "PDF";
    public string FileExtension => ".pdf";

    public Task ExportAsync(ScanReport report, Stream destination, CancellationToken cancellationToken) =>
        ExportAsync(report, [], destination, cancellationToken);

    public Task ExportAsync(ScanReport report, IReadOnlyList<SessionActivity> activities, Stream destination, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(report);
        ArgumentNullException.ThrowIfNull(activities);
        ArgumentNullException.ThrowIfNull(destination);
        var pdf = Build(report, activities);
        pdf.Save(destination, "Azura security scan report — " + Path.GetFileName(report.RootFolder.TrimEnd('\\', '/')), _time.GetUtcNow(), compress);
        return Task.CompletedTask;
    }

    public static PdfColor SeverityColor(Severity severity) => severity switch
    {
        Severity.Critical => PdfColor.FromHex("#B91C1C"),
        Severity.High => PdfColor.FromHex("#C2410C"),
        Severity.Medium => PdfColor.FromHex("#A16207"),
        Severity.Low => PdfColor.FromHex("#1D4ED8"),
        _ => PdfColor.Gray,
    };

    private PdfDocumentBuilder Build(ScanReport report, IReadOnlyList<SessionActivity> activities)
    {
        var pdf = new PdfDocumentBuilder();
        var project = Path.GetFileName(report.RootFolder.TrimEnd('\\', '/'));
        var generated = Local(_time.GetUtcNow());
        pdf.FooterText = $"{AppInfo.Name} {AppInfo.Version} · {project} · generated {generated}";
        pdf.TitleBand("Security scan report", $"{AppInfo.Name} {AppInfo.Version} · {project}", Band);

        var st = report.Statistics;
        var sev = SeveritySummary.From(report.Findings);
        var completed = report.Engines.Count(e => e.Outcome == "Completed");
        var done = SessionActivitySummary.From(activities);

        pdf.Heading("Session");
        pdf.KeyValues(
        [
            ("Folder", report.RootFolder, null),
            ("Scan ID", report.ScanId.ToString("D", CultureInfo.InvariantCulture), null),
            ("Started", Local(report.StartedAtUtc), null),
            ("Finished", Local(report.FinishedAtUtc) + string.Create(CultureInfo.InvariantCulture, $" ({report.Duration.TotalSeconds:0.0} s)"), null),
            ("Machine", report.MachineName, null),
            ("Scanned with", $"{AppInfo.Name} {report.ToolVersion}", null),
            ("Result", report.Findings.Count > 0 ? $"{report.Findings.Count} finding(s)" : completed > 0 ? "Clean: no findings" : "Not analysed: no engine completed",
                report.Findings.Count > 0 ? SeverityColor(sev.Critical > 0 ? Severity.Critical : sev.High > 0 ? Severity.High : Severity.Medium) : PdfColor.FromHex("#15803D")),
        ]);

        pdf.Heading("Summary");
        pdf.StatTiles(
        [
            (Count(st.FileCount), "Files", Band),
            (Count(report.Findings.Count), "Findings", PdfColor.Black),
            (Count(sev.Critical), "Critical", SeverityColor(Severity.Critical)),
            (Count(sev.High), "High", SeverityColor(Severity.High)),
            (Count(sev.Medium), "Medium", SeverityColor(Severity.Medium)),
            (Count(sev.Low + sev.Info), "Low / Info", SeverityColor(Severity.Low)),
        ]);
        var statuses = report.Findings.GroupBy(f => f.Status).OrderBy(g => g.Key).Select(g => $"{g.Count()} {g.Key}");
        pdf.KeyValues(
        [
            ("Inventory", string.Create(CultureInfo.InvariantCulture,
                $"{st.FileCount:N0} files, {st.HashedCount:N0} hashed (SHA-256), {st.SkippedCount:N0} skipped, {st.ErrorCount:N0} errors, {Bytes(st.TotalBytes)}, {st.ExcludedDirectoryCount:N0} excluded folders"), null),
            ("Engines", $"{completed} of {report.Engines.Count} completed", null),
            ("Finding status", report.Findings.Count == 0 ? "—" : string.Join(", ", statuses), null),
            ("Activity", $"{done.Verdicts} verdict(s), {done.AiAnalyses} AI analysis(es), {done.FixesProposed} fix request(s), " +
                         $"{done.FixesApplied} fix(es) applied, {done.FixesUndone} undone, {done.Exports} export(s)", null),
        ]);
        pdf.Paragraph("Findings come from deterministic engines. AI analyses and AI fix proposals are hypotheses that a person reviewed; " +
                      "code was only changed where a fix is listed as applied. Evidence and secrets are redacted; source code appears only as the " +
                      "changed lines of fix diffs.",
            8, PdfColor.Gray);

        pdf.Heading("Security engines");
        pdf.Table(
            [new("Engine", 105), new("Outcome", 70), new("Version", 55), new("Findings", 48), new("Details", 0)],
            report.Engines.Select(e => (IReadOnlyList<PdfCell>)
            [
                new(e.DisplayName, Font: PdfFont.Bold),
                new(e.Outcome, e.Outcome switch { "Completed" => PdfColor.FromHex("#15803D"), "Failed" => SeverityColor(Severity.Critical), _ => PdfColor.Gray }),
                new(e.Version ?? "—"),
                new(e.FindingCount.ToString(CultureInfo.InvariantCulture)),
                new(e.Message ?? string.Empty, PdfColor.Gray),
            ]), maxLinesPerCell: 3);

        pdf.Heading(string.Create(CultureInfo.InvariantCulture, $"Findings ({report.Findings.Count})"));
        if (report.Findings.Count == 0)
        {
            pdf.Paragraph(completed > 0 ? "No findings." : "No security engine completed, so this scan does not show that the project is clean.");
        }
        else
        {
            var number = 0;
            pdf.Table(
                [new("#", 24), new("Severity", 52), new("Status", 62), new("Issue", 0), new("Location", 140), new("Engine", 58)],
                OrderFindings(report.Findings)
                    .Select(f => (IReadOnlyList<PdfCell>)
                    [
                        new((++number).ToString(CultureInfo.InvariantCulture), PdfColor.Gray),
                        new(f.Severity.ToString(), SeverityColor(f.Severity), PdfFont.Bold),
                        new(f.Status.ToString()),
                        new(SourceRedactor.Redact(f.Title), Note: Refs(f)),
                        new(f.Location.ToString()),
                        new(f.EngineId, PdfColor.Gray),
                    ]), maxLinesPerCell: 4);
        }

        pdf.Heading(string.Create(CultureInfo.InvariantCulture, $"Session activity ({activities.Count})"));
        if (activities.Count == 0)
        {
            pdf.Paragraph("No activity was recorded for this session.");
        }
        else
        {
            pdf.Table(
                [new("Time", 84), new("Activity", 72), new("What happened", 0)],
                activities.OrderBy(a => a.AtUtc).Select(a => (IReadOnlyList<PdfCell>)
                [
                    new(Local(a.AtUtc, "dd MMM HH:mm:ss"), PdfColor.Gray),
                    new(Label(a.Kind), KindColor(a.Kind), PdfFont.Bold),
                    new(a.Summary + (a.Sections is { Count: > 0 } ? "  (full result in the details)" : string.Empty),
                        Note: string.Join(" · ", new[] { a.Location, a.Detail }.Where(s => !string.IsNullOrWhiteSpace(s)))),
                ]), maxLinesPerCell: 5);
        }

        AddDetails(pdf, report, activities);
        return pdf;
    }

    /// <summary>Findings described in full; a larger scan lists the rest only in the table (the JSON export has everything).</summary>
    public const int MaxDetailedFindings = 400;

    /// <summary>
    /// One block per finding, numbered as in the findings table: what was found, the evidence (redacted), references, the
    /// recommended remediation, where the remediation stands, and every AI analysis and fix recorded for it in full.
    /// Activities with results that belong to no finding of the report follow at the end.
    /// </summary>
    private void AddDetails(PdfDocumentBuilder pdf, ScanReport report, IReadOnlyList<SessionActivity> activities)
    {
        var ordered = OrderFindings(report.Findings);
        var byFinding = activities.Where(a => a.Fingerprint is not null)
            .GroupBy(a => a.Fingerprint!, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.OrderBy(a => a.AtUtc).ToList(), StringComparer.Ordinal);

        if (ordered.Count > 0)
        {
            // Findings beyond the limit are still described when something was done with them.
            var detailed = ordered.Select((f, i) => (Finding: f, Number: i + 1))
                .Where(x => x.Number <= MaxDetailedFindings || byFinding.ContainsKey(x.Finding.Fingerprint))
                .ToList();
            pdf.NewPage();
            pdf.Heading(string.Create(CultureInfo.InvariantCulture, $"Finding details and remediation ({detailed.Count})"));
            pdf.Paragraph("Each finding as numbered in the findings table: what the engine found, the redacted evidence, references, the recommended " +
                          "remediation and what was done about it in this session, including the full AI analyses and fixes. AI output is a hypothesis; " +
                          "only changes listed as \"Fix applied\" were written to the project.", 8, PdfColor.Gray);
            if (detailed.Count < ordered.Count)
            {
                pdf.Paragraph(string.Create(CultureInfo.InvariantCulture,
                    $"{ordered.Count - detailed.Count} lower-ranked finding(s) without recorded activity are listed only in the findings table; the JSON export contains all of them."),
                    8, PdfColor.Gray);
            }
            foreach (var (finding, number) in detailed)
                AddFinding(pdf, finding, number, byFinding.TryGetValue(finding.Fingerprint, out var list) ? list : []);
        }

        var known = report.Findings.Select(f => f.Fingerprint).ToHashSet(StringComparer.Ordinal);
        var other = activities.Where(a => a.Sections is { Count: > 0 } && (a.Fingerprint is null || !known.Contains(a.Fingerprint))).OrderBy(a => a.AtUtc).ToList();
        if (other.Count == 0) return;
        pdf.Heading(string.Create(CultureInfo.InvariantCulture, $"Other AI results ({other.Count})"));
        foreach (var a in other)
        {
            pdf.EntryHeader(Label(a.Kind), TagColor(a.Kind), a.Summary,
                string.Join(" · ", new[] { Local(a.AtUtc), a.Location, a.Detail }.Where(s => !string.IsNullOrWhiteSpace(s))));
            AddSections(pdf, a);
            pdf.Divider();
        }
    }

    private void AddFinding(PdfDocumentBuilder pdf, SecurityFinding f, int number, List<SessionActivity> history)
    {
        var meta = string.Join(" · ", new[]
        {
            f.Location.ToString(),
            $"{f.EngineId} / {f.RuleId}",
            Spaced(f.Category.ToString()),
            $"{f.Confidence} confidence",
            "status " + f.Status,
        });
        pdf.EntryHeader(f.Severity.ToString(), SeverityColor(f.Severity), string.Create(CultureInfo.InvariantCulture, $"#{number}  {SourceRedactor.Redact(f.Title)}"), meta);

        if (!string.IsNullOrWhiteSpace(f.Description) && !string.Equals(f.Description.Trim(), f.Title.Trim(), StringComparison.Ordinal))
        {
            pdf.Label("What was found");
            pdf.Paragraph(SourceRedactor.Redact(f.Description), 8.5, indent: 8);
        }

        foreach (var e in f.Evidence.Take(5))
        {
            pdf.Label("Evidence · " + e.Summary);
            if (!string.IsNullOrWhiteSpace(e.RedactedSnippet)) pdf.CodeBlock(SourceRedactor.Redact(e.RedactedSnippet), maxLines: 30);
        }

        var references = f.CweIds.Concat(f.AdvisoryIds).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (references.Length > 0)
        {
            pdf.Label("References");
            pdf.Paragraph(string.Join(", ", references), 8.5, indent: 8);
        }

        var (advice, fromScanner) = string.IsNullOrWhiteSpace(f.Remediation) ? (GeneralGuidance(f.Category), false) : (f.Remediation, true);
        pdf.Label(fromScanner ? "Recommended remediation" : "Recommended remediation (general guidance)");
        pdf.Paragraph(SourceRedactor.Redact(advice), 8.5, indent: 8);

        pdf.Label("Remediation status");
        pdf.Paragraph(RemediationStatus(f, history), 8.5, StatusColor(f, history), PdfFont.Bold, indent: 8);

        foreach (var a in history.Where(a => a.Sections is { Count: > 0 }))
        {
            pdf.Paragraph($"{Label(a.Kind)} · {Local(a.AtUtc)} · {a.Summary}" + (string.IsNullOrWhiteSpace(a.Detail) ? string.Empty : " · " + a.Detail),
                8.5, TagColor(a.Kind), PdfFont.Bold, indent: 8);
            AddSections(pdf, a);
        }
        pdf.Divider();
    }

    private static void AddSections(PdfDocumentBuilder pdf, SessionActivity a)
    {
        foreach (var section in a.Sections ?? [])
        {
            pdf.Label(section.Title, indent: 16);
            switch (section.Style)
            {
                case ActivitySectionStyle.Diff:
                    pdf.CodeBlock(section.Text, diff: true, indent: 16);
                    break;
                case ActivitySectionStyle.Code:
                    pdf.CodeBlock(section.Text, indent: 16);
                    break;
                default:
                    pdf.Paragraph(section.Text, 8.5, indent: 16);
                    break;
            }
        }
    }

    /// <summary>Where the remediation of a finding stands, from its verdict and the fixes recorded in this session.</summary>
    private string RemediationStatus(SecurityFinding f, List<SessionActivity> history)
    {
        var lastFix = history.LastOrDefault(a => a.Kind is SessionActivityKind.FixApplied or SessionActivityKind.FixUndone);
        var proposals = history.Count(a => a.Kind == SessionActivityKind.FixProposed);
        var analyses = history.Count(a => a.Kind == SessionActivityKind.AiAnalysis);
        var parts = new List<string>();
        if (lastFix?.Kind == SessionActivityKind.FixApplied) parts.Add($"Fix applied on {Local(lastFix.AtUtc)}; scan again to confirm the finding is gone.");
        else if (lastFix?.Kind == SessionActivityKind.FixUndone) parts.Add($"A fix was applied and then undone on {Local(lastFix.AtUtc)}; the original code is back.");
        else if (proposals > 0) parts.Add($"{proposals} fix proposal(s) recorded, none applied.");
        if (analyses > 0) parts.Add($"{analyses} AI analysis(es) recorded.");
        parts.Add(f.Status switch
        {
            ValidationStatus.Fixed => "Verdict: Fixed.",
            ValidationStatus.FalsePositive => "Verdict: false positive, no change needed.",
            ValidationStatus.AcceptedRisk => "Verdict: risk accepted, no change planned.",
            ValidationStatus.Confirmed => "Verdict: confirmed, remediation needed.",
            ValidationStatus.NeedsReview => "Verdict: needs review.",
            _ => "Not reviewed yet.",
        });
        if (history.LastOrDefault(a => a.Kind == SessionActivityKind.Verdict && !string.IsNullOrWhiteSpace(a.Detail)) is { } note)
            parts.Add("Reviewer note: " + note.Detail);
        return string.Join(" ", parts);
    }

    private static PdfColor StatusColor(SecurityFinding f, List<SessionActivity> history) =>
        f.Status is ValidationStatus.Fixed or ValidationStatus.FalsePositive or ValidationStatus.AcceptedRisk ||
        history.LastOrDefault(a => a.Kind is SessionActivityKind.FixApplied or SessionActivityKind.FixUndone)?.Kind == SessionActivityKind.FixApplied
            ? PdfColor.FromHex("#15803D")
            : f.Status == ValidationStatus.Confirmed ? SeverityColor(Severity.High) : PdfColor.Black;

    /// <summary>Advice by kind of finding when the engine gave none.</summary>
    public static string GeneralGuidance(FindingCategory category) => category switch
    {
        FindingCategory.Secret =>
            "Remove the secret from the code and its history, revoke and rotate it at the provider, and load it at run time from an environment variable or a secret store.",
        FindingCategory.VulnerableDependency =>
            "Upgrade the package to a version that fixes the advisory (update the manifest, then regenerate the lockfile), or remove it if it is not needed.",
        FindingCategory.Malware =>
            "Do not open or run the file. Quarantine or delete it, restore the project from a trusted source, find out how it got there, and check the servers that ran it.",
        FindingCategory.SuspiciousPattern =>
            "Review the flagged code. Remove it when it is obfuscated, downloads or evaluates code, or was added by an unknown party; otherwise mark it as a false positive.",
        FindingCategory.Configuration =>
            "Change the configuration to a secure value (for example enable TLS verification, disable debug output, restrict access) and keep the setting out of production builds.",
        _ =>
            "Validate and encode untrusted input at the point where it is used, prefer safe APIs (parameterised queries, escaping, allow-lists), and apply the fix the rule describes.",
    };

    private static List<SecurityFinding> OrderFindings(IEnumerable<SecurityFinding> findings) => findings
        .OrderByDescending(f => f.Severity)
        .ThenBy(f => f.Location.RelativePath, StringComparer.OrdinalIgnoreCase)
        .ThenBy(f => f.Location.StartLine)
        .ToList();

    private static PdfColor TagColor(SessionActivityKind kind) => KindColor(kind) == PdfColor.Black ? PdfColor.FromHex("#475569") : KindColor(kind);

    private static string Spaced(string name) => System.Text.RegularExpressions.Regex.Replace(name, "(?<=[a-z])(?=[A-Z])", " ");

    private static string? Refs(SecurityFinding f)
    {
        var refs = f.CweIds.Concat(f.AdvisoryIds).ToArray();
        return refs.Length == 0 ? f.RuleId : f.RuleId + " · " + string.Join(", ", refs.Take(4));
    }

    public static string Label(SessionActivityKind kind) => kind switch
    {
        SessionActivityKind.Scan => "Scan",
        SessionActivityKind.Verdict => "Verdict",
        SessionActivityKind.AiAnalysis => "AI analysis",
        SessionActivityKind.FixProposed => "Fix proposal",
        SessionActivityKind.FixApplied => "Fix applied",
        SessionActivityKind.FixUndone => "Fix undone",
        SessionActivityKind.ReportExported => "Export",
        _ => kind.ToString(),
    };

    private static PdfColor KindColor(SessionActivityKind kind) => kind switch
    {
        SessionActivityKind.FixApplied => PdfColor.FromHex("#15803D"),
        SessionActivityKind.FixUndone => SeverityColor(Severity.High),
        SessionActivityKind.Scan => Band,
        _ => PdfColor.Black,
    };

    private string Local(DateTimeOffset value, string format = "yyyy-MM-dd HH:mm:ss") =>
        TimeZoneInfo.ConvertTime(value, _zone).ToString(format, CultureInfo.InvariantCulture);

    private static string Count(int value) => value.ToString("N0", CultureInfo.InvariantCulture);

    private static string Bytes(long bytes) => bytes switch
    {
        >= 1L << 30 => string.Create(CultureInfo.InvariantCulture, $"{bytes / (double)(1L << 30):0.0} GB"),
        >= 1L << 20 => string.Create(CultureInfo.InvariantCulture, $"{bytes / (double)(1L << 20):0.0} MB"),
        >= 1L << 10 => string.Create(CultureInfo.InvariantCulture, $"{bytes / 1024.0:0.0} KB"),
        _ => string.Create(CultureInfo.InvariantCulture, $"{bytes} B"),
    };
}
