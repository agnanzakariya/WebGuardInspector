using System.Text.Json;
using WebGuard.Core.Detection;
using WebGuard.Core.Findings;
using WebGuard.Core.Scanning;
using WebGuard.Core.Updates;
using WebGuard.Detection;
using WebGuard.Scanner;

namespace WebGuard.Tests;

/// <summary>Retire.js: vulnerable JavaScript libraries copied into a project, run offline with Azura's own data file.</summary>
public static class RetireJsTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 14, 9, 0, 0, TimeSpan.Zero);

    // Shape of real Retire.js 6.1 "--outputformat json" output (shortened).
    private static string Output(string root)
    {
        var jquery = JsonSerializer.Serialize(Path.Combine(root, "wwwroot", "lib", "jquery", "dist", "jquery.min.js"));
        var bootstrap = JsonSerializer.Serialize(Path.Combine(root, "Scripts", "bootstrap.js"));
        return $$"""
            {"version":"6.1.2","data":[
              {"file":{{jquery}},"results":[{"version":"3.4.1","component":"jquery","detection":"filecontent","vulnerabilities":[
                {"info":["https://blog.jquery.com/2020/04/10/jquery-3-5-0-released/"],"below":"3.5.0","atOrAbove":"1.2","severity":"medium",
                 "identifiers":{"summary":"Regex in its jQuery.htmlPrefilter sometimes may introduce XSS","CVE":["CVE-2020-11022"],"githubID":"GHSA-gxr4-xjj5-5px2"},
                 "cwe":["CWE-79"]},
                {"info":["https://github.com/jquery/jquery/issues/2432"],"below":"3.0.0","atOrAbove":"1.4.0","severity":"high",
                 "identifiers":{"summary":"3rd party CORS request may execute","CVE":["CVE-2015-9251"],"githubID":"GHSA-rmxg-73gg-4p98"},
                 "cwe":["CWE-79"]}]}]},
              {"file":{{bootstrap}},"results":[{"version":"3.3.7","component":"bootstrap","detection":"filename","vulnerabilities":[
                {"info":["https://github.com/twbs/bootstrap/issues/20631"],"below":"3.999.999","severity":"low",
                 "identifiers":{"summary":"Bootstrap before 4.0.0 is end-of-life and no longer maintained.","retid":"72"},"cwe":["CWE-1104"]}]}]}
            ]}
            """;
    }

    [Test]
    public static void Parse_maps_each_library_copy_and_advisory()
    {
        var root = @"C:\proj";
        var findings = RetireJsEngine.Parse(Output(root), root, Now);
        Assert.Equal(2, findings.Count, "one finding per copy and advisory");

        var jquery = findings.Single(f => f.RuleId == "retire-jquery");
        Assert.Equal(Path.Combine("wwwroot", "lib", "jquery", "dist", "jquery.min.js"), jquery.Location.RelativePath, "relative path");
        Assert.Equal(FindingCategory.VulnerableDependency, jquery.Category, "dependency category");
        Assert.Equal(Severity.High, jquery.Severity, "highest severity of the copy's advisories");
        Assert.Equal(Confidence.High, jquery.Confidence, "recognised by content");
        Assert.Equal("jquery 3.4.1: 2 known vulnerabilities", jquery.Title, "one finding per copy, not per advisory");
        Assert.True(jquery.AdvisoryIds.SequenceEqual(["GHSA-gxr4-xjj5-5px2", "CVE-2020-11022", "GHSA-rmxg-73gg-4p98", "CVE-2015-9251"]),
            "every advisory kept (CISA KEV check): " + string.Join(",", jquery.AdvisoryIds));
        Assert.True(jquery.Description.Contains("• High: 3rd party CORS", StringComparison.Ordinal), "issues listed, worst first: " + jquery.Description);
        Assert.True(jquery.CweIds.SequenceEqual(["CWE-79"]), "CWE");
        Assert.True(jquery.Remediation!.Contains("Upgrade jquery to 3.5.0 or later", StringComparison.Ordinal), "the version that fixes all: " + jquery.Remediation);
        Assert.True(jquery.Remediation!.Contains("jquery.min.js", StringComparison.Ordinal), "names the copied file");
        var again = RetireJsEngine.Parse(Output(root).Replace("CVE-2015-9251", "CVE-2099-1", StringComparison.Ordinal), root, Now)
            .Single(f => f.RuleId == "retire-jquery");
        Assert.Equal(jquery.Fingerprint, again.Fingerprint, "a copy keeps its fingerprint when advisories change (Second Brain verdicts stay)");

        var bootstrap = findings.Single(f => f.RuleId == "retire-bootstrap");
        Assert.Equal(Confidence.Medium, bootstrap.Confidence, "recognised by file name only");
        Assert.Equal(Severity.Low, bootstrap.Severity, "low");
        Assert.True(bootstrap.Remediation!.Contains("no longer maintained", StringComparison.Ordinal), "end-of-life advice, not 'upgrade to 3.999.999'");
        Assert.True(RetireJsEngine.Parse("""{"version":"6.1.2","data":[]}""", root, Now).Count == 0, "nothing found");
    }

    [Test]
    public static async Task Missing_tool_reads_as_not_installed_and_never_runs_node()
    {
        using var home = new TempFolder();
        var node = home.Write("node.exe", "fake");
        var runner = new FakeProcessRunner(_ => throw new InvalidOperationException("No process may start."));
        var engine = new RetireJsEngine(runner, id => new ExternalToolOptions(id, node, true, []), null, home.Path);
        var status = await engine.GetStatusAsync(CancellationToken.None);
        Assert.Equal(EngineAvailability.NotInstalled, status.Availability, "no retire package yet");
        Assert.True(status.Message!.Contains("install-deps.ps1 -RetireJs", StringComparison.Ordinal), status.Message);

        home.Write("node_modules/retire/lib/cli.js", "// cli");
        var withoutData = new RetireJsEngine(new FakeProcessRunner(r => FakeProcessRunner.Ok("6.1.2")),
            id => new ExternalToolOptions(id, node, true, []), null, home.Path);
        var noData = await withoutData.GetStatusAsync(CancellationToken.None);
        Assert.Equal(EngineAvailability.Error, noData.Availability, "data file missing");
        Assert.True(noData.Message!.Contains("Components", StringComparison.Ordinal), noData.Message);
    }

    [Test]
    public static async Task Scan_runs_node_with_the_local_data_file_and_reports_copies()
    {
        using var home = new TempFolder();
        var node = home.Write("node.exe", "fake");
        var cli = home.Write("node_modules/retire/lib/cli.js", "// cli");
        home.Write(RetireJsEngine.RepositoryFileName, "{}");
        using var project = new TempFolder();
        project.Write("wwwroot/lib/jquery/dist/jquery.min.js", "/*! jQuery v3.4.1 */");
        project.Write("Scripts/bootstrap.js", "/*! Bootstrap v3.3.7 */");
        project.Write("node_modules/jquery/dist/jquery.js", "/*! jQuery v3.4.1 */");

        var runner = new FakeProcessRunner(r =>
        {
            Assert.Equal(node, r.ExecutablePath, "node.exe runs the script; no .cmd shim");
            Assert.Equal(Path.GetFullPath(cli), r.Arguments[0], "Azura's copy of the CLI");
            if (FakeProcessRunner.IsVersionProbe(r)) return FakeProcessRunner.Ok("6.1.2");
            var args = r.Arguments.ToList();
            var jsrepo = args[args.IndexOf("--jsrepo") + 1];
            Assert.Equal(Path.Combine(home.Path, RetireJsEngine.RepositoryFileName), jsrepo, "local data file");
            Assert.True(!args.Any(a => a.StartsWith("http", StringComparison.OrdinalIgnoreCase)), "nothing fetched during a scan");
            Assert.True(!args.Contains("--includeOsv") && !args.Contains("--deep"), "no online lookups, no code parsing");
            Assert.True(!r.WorkingDirectory.StartsWith(project.Path, StringComparison.OrdinalIgnoreCase), "a .retireignore in the project is not picked up");
            var scanned = args[args.IndexOf("--path") + 1];
            // A copy inside node_modules (OSV-Scanner's job, via the lockfile) and one outside the root are dropped.
            var extra = string.Join(",", new[] { Path.Combine(scanned, "node_modules", "jquery", "dist", "jquery.js"), Path.Combine(scanned, "..", "outside.js") }
                .Select(f => $$$"""{"file":{{{JsonSerializer.Serialize(f)}}},"results":[{"version":"3.4.1","component":"jquery","detection":"filecontent","vulnerabilities":[{"below":"3.5.0","severity":"medium","identifiers":{"githubID":"GHSA-x"}}]}]}"""));
            File.WriteAllText(args[args.IndexOf("--outputpath") + 1], Output(scanned).Replace("\"data\":[", "\"data\":[" + extra + ",", StringComparison.Ordinal));
            return FakeProcessRunner.Ok(string.Empty);
        });
        var engine = new RetireJsEngine(runner, id => new ExternalToolOptions(id, node, true, []), new FixedTimeProvider(Now), home.Path);
        var report = await new LocalFolderScanner([engine]).ScanAsync(project.Path, ScanOptions.Default, null, CancellationToken.None);

        Assert.Equal("Completed", report.Engines.Single().Outcome, report.Engines.Single().Message ?? "");
        Assert.Equal(2, report.Findings.Count, "both copies reported, node_modules and outside paths dropped");
        Assert.True(report.Findings.Any(f => f.Location.RelativePath.Contains("dist", StringComparison.Ordinal)),
            "a library in wwwroot/lib/jquery/dist is kept although dist is excluded as build output");
        Assert.True(report.Findings.All(f => f.EngineId == RetireJsEngine.Id), "engine id");
    }

    [Test]
    public static void Data_file_must_look_like_retire_data_before_it_replaces_the_old_one()
    {
        var good = string.Join(",", Enumerable.Range(0, 12).Select(i => $"\"lib{i}\":{{\"vulnerabilities\":[]}}"));
        Assert.Equal(12, RetireJsDatabase.Validate(System.Text.Encoding.UTF8.GetBytes("{" + good + "}")), "libraries counted");
        Assert.True(Throws(() => RetireJsDatabase.Validate("[]"u8.ToArray())), "array rejected");
        Assert.True(Throws(() => RetireJsDatabase.Validate("{\"a\":{\"vulnerabilities\":[]}}"u8.ToArray())), "almost empty rejected");
        Assert.True(Throws(() => RetireJsDatabase.Validate("<html>"u8.ToArray())), "not JSON rejected");
    }

    [Test]
    public static void Npm_and_dotnet_tool_components_can_be_updated_and_repaired_from_the_app()
    {
        ComponentState State(ComponentSource source) => new("x", "X", "1.0.0", "2.0.0", @"C:\x.exe", source, true, null, NeedsRepair: true);
        Assert.True(State(ComponentSource.NpmLocal).CanUpdate && State(ComponentSource.NpmLocal).CanRepair, "Retire.js via npm");
        Assert.True(State(ComponentSource.DotnetTool).CanUpdate, "DevSkim update button shows");
        Assert.True(!State(ComponentSource.Manual).CanUpdate, "manual installs stay manual");
    }

    private static bool Throws(Action action)
    {
        try
        {
            action();
            return false;
        }
        catch (InvalidOperationException)
        {
            return true;
        }
    }
}
