using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using WebGuard.Core.Findings;

namespace WebGuard.Detection;

/// <summary>How a tool's SARIF output maps onto findings.</summary>
/// <param name="TitleFromRule">Use the rule's short description as title (CodeQL messages refer to other locations).</param>
/// <param name="SeverityOverride">Tool-specific severity from rule/result properties; null falls back to SARIF.</param>
public sealed record SarifOptions(
    bool TitleFromRule = false,
    Func<SarifRuleView, Severity?>? SeverityOverride = null,
    Func<SarifRuleView, Confidence?>? ConfidenceOverride = null);

/// <summary>Properties of a result and its rule, merged (result properties win).</summary>
public sealed record SarifRuleView(string RuleId, IReadOnlyDictionary<string, string> Properties, IReadOnlyList<string> Tags, string? Level);

/// <summary>
/// Reads SARIF 2.1.0 (DevSkim, CodeQL and other tools) into findings. Paths are mapped relative to the scan root,
/// code is read from the file itself (the tools often report only the matched token) and redacted, data-flow paths
/// become evidence, and suggested replacements become part of the remediation.
/// </summary>
public static partial class SarifReader
{
    private const int MaxEvidenceLines = 8;
    private const int MaxFlowSteps = 12;
    private const long MaxSourceBytes = 4L * 1024 * 1024;

    public static IReadOnlyList<SecurityFinding> Parse(string json, string engineId, string rootFolder, DateTimeOffset detectedAtUtc, SarifOptions? options = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(engineId);
        ArgumentException.ThrowIfNullOrEmpty(rootFolder);
        options ??= new SarifOptions();
        if (string.IsNullOrWhiteSpace(json)) return [];

        using var document = JsonDocument.Parse(json);
        var findings = new List<SecurityFinding>();
        var lineCache = new Dictionary<string, string[]?>(StringComparer.OrdinalIgnoreCase);
        foreach (var run in document.RootElement.Items("runs"))
        {
            var rules = ReadRules(run);
            foreach (var result in run.Items("results"))
            {
                if (result.GetString("kind") is { } kind && kind is not ("fail" or "open" or "review")) continue;
                if (result.Items("suppressions").Any()) continue;
                findings.Add(ToFinding(result, rules, engineId, rootFolder, detectedAtUtc, options, lineCache));
            }
        }
        return findings;
    }

    private sealed record Rule(string Id, string? Name, string? ShortDescription, string? FullDescription, string? Help, string? HelpUri,
        string? DefaultLevel, Dictionary<string, string> Properties, List<string> Tags);

    private static List<Rule> ReadRules(JsonElement run)
    {
        var list = new List<Rule>();
        var driver = run.Child("tool").Child("driver");
        var components = new[] { driver }.Concat(run.Child("tool").Items("extensions"));
        foreach (var component in components)
        {
            foreach (var r in component.Items("rules"))
            {
                var (properties, tags) = ReadProperties(r.Child("properties"));
                list.Add(new Rule(
                    r.GetString("id") ?? string.Empty,
                    r.GetString("name"),
                    r.Child("shortDescription").GetString("text"),
                    r.Child("fullDescription").GetString("text"),
                    r.Child("help").GetString("text"),
                    r.GetString("helpUri"),
                    r.Child("defaultConfiguration").GetString("level"),
                    properties, tags));
            }
        }
        return list;
    }

    private static (Dictionary<string, string> Properties, List<string> Tags) ReadProperties(JsonElement properties)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var tags = new List<string>();
        if (properties.ValueKind != JsonValueKind.Object) return (map, tags);
        foreach (var p in properties.EnumerateObject())
        {
            if (p.NameEquals("tags")) tags.AddRange(properties.Strings("tags"));
            else if (p.Value.ValueKind is JsonValueKind.String or JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False)
                map[p.Name] = p.Value.ValueKind == JsonValueKind.String ? p.Value.GetString()! : p.Value.GetRawText();
        }
        return (map, tags);
    }

    private static SecurityFinding ToFinding(JsonElement result, List<Rule> rules, string engineId, string root, DateTimeOffset now,
        SarifOptions options, Dictionary<string, string[]?> lineCache)
    {
        var ruleId = result.GetString("ruleId") ?? result.Child("rule").GetString("id");
        var ruleIndex = IntOrMissing(result, "ruleIndex") ?? IntOrMissing(result.Child("rule"), "index") ?? -1;
        var rule = ruleIndex >= 0 && ruleIndex < rules.Count && (ruleId is null || rules[ruleIndex].Id == ruleId)
            ? rules[ruleIndex]
            : rules.FirstOrDefault(r => r.Id == ruleId);
        ruleId ??= rule?.Id ?? engineId + ".unknown";

        var (resultProperties, resultTags) = ReadProperties(result.Child("properties"));
        var properties = new Dictionary<string, string>(rule?.Properties ?? [], StringComparer.OrdinalIgnoreCase);
        foreach (var (key, value) in resultProperties) properties[key] = value;
        var tags = (rule?.Tags ?? []).Concat(resultTags).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var level = result.GetString("level") ?? rule?.DefaultLevel;
        var view = new SarifRuleView(ruleId, properties, tags, level);

        var message = CleanMessage(result.Child("message").GetString("text") ?? rule?.ShortDescription ?? ruleId);
        var physical = result.Items("locations").Select(l => l.Child("physicalLocation")).FirstOrDefault();
        var path = ResolvePath(root, physical.Child("artifactLocation"));
        var region = physical.Child("region");
        var startLine = Math.Max(0, region.GetInt("startLine"));
        var endLine = Math.Max(startLine, region.GetInt("endLine"));
        int? startColumn = region.GetInt("startColumn") is > 0 and var sc ? sc : null;
        int? endColumn = region.GetInt("endColumn") is > 0 and var ec ? ec : null;
        var location = new SourceLocation(path, startLine, endLine, startColumn, endColumn);

        var code = ReadLines(root, path, startLine, endLine, lineCache)
                   ?? EngineOutput.Snippet(region.Child("snippet").GetString("text"));
        var redacted = code is null ? null : SourceRedactor.Redact(code, path);

        var evidence = new List<Evidence>();
        if (redacted is not null) evidence.Add(new Evidence("code", "Matched code", redacted, engineId));
        if (DataFlow(result, root) is { } flow) evidence.Add(new Evidence("flow", "Data flow (source → sink)", flow, engineId));

        var cwes = EngineOutput.NormalizeCwe(tags.Select(CweFromTag).OfType<string>()
            .Concat(properties.TryGetValue("cwe", out var cwe) ? [cwe] : []));
        var security = cwes.Count > 0 || tags.Any(t => t.Equals("security", StringComparison.OrdinalIgnoreCase)) ||
                       properties.ContainsKey("security-severity");

        var title = Title(options.TitleFromRule, message, rule, ruleId);
        // DevSkim's full description repeats the message ("Weak hash: A weak … was detected"); CodeQL's adds to it.
        var description = rule?.FullDescription is not { Length: > 0 } full || message.Contains(StripTrailingDot(full), StringComparison.OrdinalIgnoreCase)
            ? message
            : full.Contains(StripTrailingDot(message), StringComparison.OrdinalIgnoreCase)
                ? full
                : $"{EnsureDot(message)} {full}";

        var severity = options.SeverityOverride?.Invoke(view)
                       ?? (properties.TryGetValue("security-severity", out var score) ? EngineOutput.FromCvssScore(score) : FromLevel(level));
        var confidence = options.ConfidenceOverride?.Invoke(view)
                         ?? (properties.TryGetValue("precision", out var precision) ? FromPrecision(precision) : Confidence.Medium);
        var category = security || severity >= Severity.High ? FindingCategory.Vulnerability : FindingCategory.SuspiciousPattern;

        // Tools that report one location per finding: the code itself (redacted) keeps the fingerprint stable when
        // lines move. The column separates two hits of the same rule on one line.
        var material = result.Child("partialFingerprints").GetString("primaryLocationLineHash")
                       ?? string.Create(CultureInfo.InvariantCulture, $"{redacted ?? message}|{startColumn}");

        return EngineOutput.Create(engineId, ruleId, title, description, category, severity, confidence, location, material,
            evidence, cwes, [], Remediation(result, rule), now);
    }

    private static int? IntOrMissing(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.TryGetInt32(out var number) ? number : null;

    private static string Title(bool fromRule, string message, Rule? rule, string ruleId)
    {
        var first = message.Split(["\n", ". "], 2, StringSplitOptions.None)[0].Trim().TrimEnd('.');
        var fromMessage = first.Length is > 0 and <= 110 ? first : null;
        var ruleTitle = rule?.ShortDescription is { Length: > 0 and <= 110 } s ? s.TrimEnd('.')
            : rule?.Name is { Length: > 0 } n ? n : null;
        return (fromRule ? ruleTitle ?? fromMessage : fromMessage ?? ruleTitle) ?? ruleId;
    }

    private static string? Remediation(JsonElement result, Rule? rule)
    {
        var parts = new List<string>();
        if (rule?.Help is { Length: > 0 } help) parts.Add(Recommendation(help));
        var replacements = result.Items("fixes")
            .SelectMany(f => f.Items("artifactChanges"))
            .SelectMany(c => c.Items("replacements"))
            .Select(r => r.Child("insertedContent").GetString("text"))
            .Where(t => !string.IsNullOrWhiteSpace(t))
            .Select(t => t!.Trim())
            .Distinct(StringComparer.Ordinal)
            .Take(5)
            .ToArray();
        if (replacements.Length > 0) parts.Add("Suggested replacement: " + string.Join(" or ", replacements.Select(t => $"\"{t}\"")) + ".");
        if (rule?.HelpUri is { Length: > 0 } uri) parts.Add("Guidance: " + uri);
        return parts.Count == 0 ? null : string.Join(" ", parts);
    }

    /// <summary>
    /// CodeQL's query help is a whole article (Overview, Recommendation, Example, References); only its Recommendation
    /// section is remediation. Other tools' short help text is kept as it is.
    /// </summary>
    internal static string Recommendation(string help)
    {
        var text = help.Replace("\r\n", "\n", StringComparison.Ordinal);
        var match = RecommendationSection().Match(text);
        if (match.Success) text = match.Groups[1].Value;
        if (text.Length > MaxHelpLength) text = text[..MaxHelpLength].TrimEnd() + "…";
        return CleanMessage(MarkdownNoise().Replace(text, string.Empty)).Replace("\n\n", "\n", StringComparison.Ordinal).Trim();
    }

    private const int MaxHelpLength = 1200;

    [GeneratedRegex(@"(?ms)^#+\s*Recommendation\s*$(.*?)(?=^#+\s|\z)")]
    private static partial Regex RecommendationSection();

    [GeneratedRegex(@"`{3}[^\n]*|\*\*")]
    private static partial Regex MarkdownNoise();

    /// <summary>The first code flow as "path:line  message" steps (CodeQL path queries).</summary>
    private static string? DataFlow(JsonElement result, string root)
    {
        var steps = result.Items("codeFlows")
            .SelectMany(f => f.Items("threadFlows"))
            .Take(1)
            .SelectMany(t => t.Items("locations"))
            .Select(l => l.Child("location"))
            .Select(l =>
            {
                var physical = l.Child("physicalLocation");
                var file = ResolvePath(root, physical.Child("artifactLocation"));
                var line = physical.Child("region").GetInt("startLine");
                var text = CleanMessage(l.Child("message").GetString("text") ?? string.Empty);
                return string.Create(CultureInfo.InvariantCulture, $"{file}:{line}") + (text.Length > 0 ? "  " + text : string.Empty);
            })
            .ToList();
        if (steps.Count == 0) return null;
        if (steps.Count > MaxFlowSteps) steps = [.. steps.Take(MaxFlowSteps - 1), $"… {steps.Count - MaxFlowSteps} more step(s) …", steps[^1]];
        var lines = steps.Select((s, i) => $"{i + 1}. {SourceRedactor.Redact(s, null)}");
        return string.Join('\n', lines);
    }

    /// <summary>Maps an artifact location (relative, %SRCROOT%-based or file:// URI) to a path relative to the root.</summary>
    public static string ResolvePath(string root, JsonElement artifactLocation)
    {
        var uri = artifactLocation.GetString("uri");
        if (string.IsNullOrWhiteSpace(uri)) return string.Empty;
        string path;
        if (Uri.TryCreate(uri, UriKind.Absolute, out var absolute) && absolute.IsFile)
            path = absolute.LocalPath;
        else
            path = Uri.UnescapeDataString(uri).Replace('/', Path.DirectorySeparatorChar);
        return EngineOutput.ToRelative(root, path);
    }

    private static string? ReadLines(string root, string relativePath, int startLine, int endLine, Dictionary<string, string[]?> cache)
    {
        if (startLine <= 0 || relativePath.Length == 0 || relativePath.StartsWith("..", StringComparison.Ordinal) || Path.IsPathRooted(relativePath))
            return null;
        if (!cache.TryGetValue(relativePath, out var lines))
        {
            lines = null;
            try
            {
                var full = Path.Combine(root, relativePath);
                var info = new FileInfo(full);
                if (info.Exists && info.Length <= MaxSourceBytes) lines = File.ReadAllLines(full);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            cache[relativePath] = lines;
        }
        if (lines is null || startLine > lines.Length) return null;
        var last = Math.Min(Math.Min(endLine, lines.Length), startLine + MaxEvidenceLines - 1);
        var slice = lines[(startLine - 1)..last];
        var indent = slice.Where(l => l.Trim().Length > 0).Select(l => l.Length - l.TrimStart().Length).DefaultIfEmpty(0).Min();
        return EngineOutput.Snippet(string.Join('\n', slice.Select(l => l.Length >= indent ? l[indent..] : l.TrimStart())));
    }

    /// <summary>CodeQL tags CWEs as "external/cwe/cwe-089".</summary>
    private static string? CweFromTag(string tag)
    {
        var match = CweTag().Match(tag);
        return match.Success ? "CWE-" + int.Parse(match.Groups[1].Value, CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture) : null;
    }

    /// <summary>"[user-provided value](1)" → "user-provided value"; markdown links in messages refer to related locations.</summary>
    private static string CleanMessage(string text) => MessageLink().Replace(text, "$1").Trim();

    private static Severity FromLevel(string? level) => level?.ToLowerInvariant() switch
    {
        "error" => Severity.High,
        "warning" => Severity.Medium,
        "note" => Severity.Low,
        "none" => Severity.Info,
        _ => Severity.Medium,
    };

    private static Confidence FromPrecision(string precision) => precision.ToLowerInvariant() switch
    {
        "very-high" or "high" => Confidence.High,
        "low" => Confidence.Low,
        _ => Confidence.Medium,
    };

    private static string StripTrailingDot(string text) => text.Trim().TrimEnd('.');

    private static string EnsureDot(string text) => text.TrimEnd().EndsWith('.') ? text.TrimEnd() : text.TrimEnd() + ".";

    [GeneratedRegex(@"(?i)(?:^|/)cwe[-/](\d+)$")]
    private static partial Regex CweTag();

    [GeneratedRegex(@"\[([^\]]+)\]\((?:\d+|[^)\s]+)\)")]
    private static partial Regex MessageLink();
}
