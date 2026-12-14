using WebGuard.Core.Detection;
using WebGuard.Core.Findings;
using WebGuard.Core.Scanning;
using WebGuard.Detection;
using WebGuard.Presentation.Services;
using WebGuard.Scanner;

namespace WebGuard.Tests;

/// <summary>The shared SARIF reader and the DevSkim and CodeQL engines that use it.</summary>
public static class SarifEngineTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 14, 9, 0, 0, TimeSpan.Zero);

    // Shape of real DevSkim 1.0 output: rules only for rules that matched, Windows separators, DevSkim's own severity.
    private const string DevSkimSarif = """
        {"version":"2.1.0","runs":[{"tool":{"driver":{"name":"devskim","rules":[
          {"id":"DS126858","name":"WeakbrokenHashAlgorithm",
           "fullDescription":{"text":"Weak/Broken Hash Algorithm: A weak or broken hash algorithm was detected."},
           "help":{"text":"Consider switching to use SHA-256 or SHA-512 instead."},
           "helpUri":"https://github.com/Microsoft/DevSkim/blob/main/guidance/DS126858.md",
           "defaultConfiguration":{"level":"error"},
           "properties":{"precision":"high","DevSkimSeverity":"Critical","DevSkimConfidence":"High"}},
          {"id":"DS189424","name":"ReviewEvalForUntrustedData","fullDescription":{"text":"Review eval for untrusted data: If untrusted data is included in an eval statement it can allow code injection."},
           "defaultConfiguration":{"level":"note"},"properties":{"DevSkimSeverity":"ManualReview","DevSkimConfidence":"Medium"}}]}},
        "results":[
          {"ruleId":"DS126858","level":"error","message":{"text":"Weak/Broken Hash Algorithm"},
           "locations":[{"physicalLocation":{"artifactLocation":{"uri":"src\\Crypto.cs"},"region":{"startLine":3,"startColumn":19,"endLine":3,"endColumn":22,"snippet":{"text":"MD5"}}}}],
           "fixes":[{"artifactChanges":[{"replacements":[{"insertedContent":{"text":"SHA256"}}]}]},{"artifactChanges":[{"replacements":[{"insertedContent":{"text":"SHA512"}}]}]}]},
          {"ruleId":"DS189424","level":"note","message":{"text":"Review eval for untrusted data"},
           "locations":[{"physicalLocation":{"artifactLocation":{"uri":"web/app.js"},"region":{"startLine":1,"startColumn":1}}}]},
          {"ruleId":"DS126858","level":"error","message":{"text":"Suppressed"},"suppressions":[{"kind":"inSource"}],
           "locations":[{"physicalLocation":{"artifactLocation":{"uri":"src\\Crypto.cs"},"region":{"startLine":4}}}]}]}]}
        """;

    // Shape of real CodeQL output: rules in a query-pack extension, %SRCROOT%-relative URIs, links in messages, code flows.
    private const string CodeQlSarif = """
        {"version":"2.1.0","runs":[{"tool":{"driver":{"name":"CodeQL","rules":[]},
          "extensions":[{"name":"codeql/csharp-queries","rules":[
            {"id":"cs/web/stack-trace-exposure","shortDescription":{"text":"Information exposure through an exception"}},
            {"id":"cs/sql-injection","name":"cs/sql-injection",
             "shortDescription":{"text":"SQL query built from user-controlled sources"},
             "fullDescription":{"text":"Building a SQL query from user-controlled sources is vulnerable to insertion of malicious SQL code by the user."},
             "help":{"text":"# SQL query built from user-controlled sources\nIf a query is built by concatenating input, the input can change it.\n\n## Recommendation\nUse **parameterized** queries.\n\n## Example\n```csharp\nvar q = \"SELECT \" + input;\n```\n## References\n* OWASP"},
             "defaultConfiguration":{"level":"error"},
             "properties":{"tags":["security","external/cwe/cwe-089"],"precision":"high","security-severity":"8.8"}}]}]},
        "results":[
          {"ruleId":"cs/sql-injection","ruleIndex":1,"rule":{"id":"cs/sql-injection","index":1,"toolComponent":{"index":0}},
           "message":{"text":"This query depends on [this ASP.NET Core MVC action method parameter](1)."},
           "locations":[{"physicalLocation":{"artifactLocation":{"uri":"Controllers/User%20Controller.cs","uriBaseId":"%SRCROOT%"},
             "region":{"startLine":5,"startColumn":40,"endColumn":80}}}],
           "partialFingerprints":{"primaryLocationLineHash":"9a1c2b3d4e5f6071:1"},
           "codeFlows":[{"threadFlows":[{"locations":[
             {"location":{"physicalLocation":{"artifactLocation":{"uri":"Controllers/User%20Controller.cs","uriBaseId":"%SRCROOT%"},"region":{"startLine":3}},"message":{"text":"name : String"}}},
             {"location":{"physicalLocation":{"artifactLocation":{"uri":"Controllers/User%20Controller.cs","uriBaseId":"%SRCROOT%"},"region":{"startLine":5}},"message":{"text":"... + ..."}}}]}]}]}]}]}
        """;

    [Test]
    public static void DevSkim_sarif_maps_severity_code_replacements_and_skips_suppressed_results()
    {
        using var project = new TempFolder();
        project.Write("src/Crypto.cs", "class C {\n  void H() {\n    var h = MD5.Create(); var password = \"hunter2hunter2\";\n  }\n}");
        project.Write("web/app.js", "eval(req.query.x);");

        var findings = DevSkimEngine.Parse(DevSkimSarif, project.Path, Now);
        Assert.Equal(2, findings.Count, "suppressed result dropped");
        var hash = findings[0];
        Assert.Equal("DS126858", hash.RuleId, "rule id");
        Assert.Equal(Path.Combine("src", "Crypto.cs"), hash.Location.RelativePath, "Windows separators mapped");
        Assert.Equal(Severity.High, hash.Severity, "DevSkim Critical -> High");
        Assert.Equal(Confidence.High, hash.Confidence, "DevSkim confidence");
        Assert.Equal(FindingCategory.Vulnerability, hash.Category, "high severity is a vulnerability");
        Assert.Equal("Weak/Broken Hash Algorithm", hash.Title, "title from message");
        Assert.Equal("Weak/Broken Hash Algorithm: A weak or broken hash algorithm was detected.", hash.Description, "description not repeated");
        var code = hash.Evidence.Single(e => e.Kind == "code").RedactedSnippet!;
        Assert.True(code.Contains("MD5.Create()", StringComparison.Ordinal), "whole line read from the file, not only the token: " + code);
        Assert.True(!code.Contains("hunter2hunter2", StringComparison.Ordinal), "secret on the line redacted");
        Assert.True(hash.Remediation!.Contains("SHA-256", StringComparison.Ordinal) && hash.Remediation.Contains("\"SHA256\" or \"SHA512\"", StringComparison.Ordinal)
                    && hash.Remediation.Contains("DS126858.md", StringComparison.Ordinal), "help, replacements and guidance link: " + hash.Remediation);

        var eval = findings[1];
        Assert.Equal(Severity.Low, eval.Severity, "ManualReview -> Low");
        Assert.Equal(Confidence.Medium, eval.Confidence, "medium confidence");
        Assert.Equal(FindingCategory.SuspiciousPattern, eval.Category, "a review hint, not a confirmed vulnerability");

        Assert.Equal(hash.Fingerprint, DevSkimEngine.Parse(DevSkimSarif, project.Path, Now)[0].Fingerprint, "fingerprint stable");
    }

    [Test]
    public static void CodeQl_sarif_uses_extension_rules_cwe_tags_security_severity_and_data_flow()
    {
        using var project = new TempFolder();
        project.Write("Controllers/User Controller.cs",
            "public class U {\n  public object Find(string name) {\n    // name comes from the request\n    using var db = Open();\n    return db.Query(\"SELECT * FROM Users WHERE Name = '\" + name + \"'\");\n  }\n}");

        var finding = CodeQlEngine.Parse(CodeQlSarif, project.Path, Now).Single();
        Assert.Equal("cs/sql-injection", finding.RuleId, "rule id");
        Assert.Equal("SQL query built from user-controlled sources", finding.Title, "title from the rule");
        Assert.True(finding.Description.StartsWith("This query depends on this ASP.NET Core MVC action method parameter.", StringComparison.Ordinal),
            "message links flattened: " + finding.Description);
        Assert.True(finding.Description.Contains("insertion of malicious SQL", StringComparison.Ordinal), "rule description appended");
        Assert.Equal(Path.Combine("Controllers", "User Controller.cs"), finding.Location.RelativePath, "%SRCROOT% URI decoded");
        Assert.Equal(Severity.High, finding.Severity, "security-severity 8.8 -> High");
        Assert.Equal(Confidence.High, finding.Confidence, "precision high");
        Assert.Equal("CWE-89", finding.CweIds.Single(), "CWE from tag");
        Assert.Equal(FindingCategory.Vulnerability, finding.Category, "security query");
        Assert.True(finding.Evidence.Single(e => e.Kind == "code").RedactedSnippet!.Contains("SELECT * FROM Users", StringComparison.Ordinal), "code from file");
        Assert.Equal("Use parameterized queries.", finding.Remediation, "only the Recommendation section of CodeQL's query help");
        var flow = finding.Evidence.Single(e => e.Kind == "flow").RedactedSnippet!;
        Assert.True(flow.StartsWith("1. " + Path.Combine("Controllers", "User Controller.cs") + ":3  name : String", StringComparison.Ordinal) &&
                    flow.Contains("2. ", StringComparison.Ordinal), "source to sink steps: " + flow);
    }

    [Test]
    public static void Sarif_reader_tolerates_minimal_and_empty_documents()
    {
        Assert.Equal(0, SarifReader.Parse("", "x", Path.GetTempPath(), Now).Count, "empty");
        Assert.Equal(0, SarifReader.Parse("""{"runs":[]}""", "x", Path.GetTempPath(), Now).Count, "no runs");
        var bare = SarifReader.Parse("""{"runs":[{"results":[{"message":{"text":"Something odd"},"level":"warning"}]}]}""", "x", Path.GetTempPath(), Now).Single();
        Assert.Equal("x.unknown", bare.RuleId, "rule id fallback");
        Assert.Equal(Severity.Medium, bare.Severity, "warning -> Medium");
        Assert.Equal(string.Empty, bare.Location.RelativePath, "no location");
    }

    [Test]
    public static void CodeQl_detects_languages_it_can_analyse_without_a_build()
    {
        Assert.True(CodeQlEngine.DetectLanguages(["a.py", "b.py", "web/x.ts", "Program.cs", "main.go"]).SequenceEqual(["python", "csharp", "javascript"]),
            "most files first; Go needs a build");
        Assert.Equal(0, CodeQlEngine.DetectLanguages(["Views/Index.cshtml", "index.php"]).Count, "Razor views alone are no C# project; PHP unsupported");
    }

    [Test]
    public static async Task CodeQl_analyses_a_copy_without_project_files_and_never_builds()
    {
        using var project = new TempFolder();
        project.Write("App.csproj", "<Project><Target Name=\"Evil\" BeforeTargets=\"Restore\"><Exec Command=\"calc\"/></Target></Project>");
        project.Write("nuget.config", "<configuration/>");
        project.Write("Controllers/Home.cs", "class Home {}");
        project.Write("scripts/tool.py", "print(1)");
        project.Write("native/lib.cpp", "int main(){}");
        var exe = project.Write("tools/codeql.exe", "fake");
        var seen = new List<(string Language, string[] Files)>();
        var runner = new FakeProcessRunner(r =>
        {
            if (FakeProcessRunner.IsVersionProbe(r)) return FakeProcessRunner.Ok("2.27.6");
            var args = r.Arguments.ToList();
            if (args[1] == "create")
            {
                var sourceRoot = args.Single(a => a.StartsWith("--source-root=", StringComparison.Ordinal))["--source-root=".Length..];
                var language = args.Single(a => a.StartsWith("--language=", StringComparison.Ordinal))["--language=".Length..];
                seen.Add((language, Directory.EnumerateFiles(sourceRoot, "*", SearchOption.AllDirectories)
                    .Select(f => Path.GetRelativePath(sourceRoot, f).Replace('\\', '/')).Order(StringComparer.Ordinal).ToArray()));
                Assert.True(args.Contains("--build-mode=none"), "never builds");
                Assert.True(sourceRoot != project.Path, "a copy, not the project");
                return FakeProcessRunner.Ok("created");
            }
            var output = args.Single(a => a.StartsWith("--output=", StringComparison.Ordinal))["--output=".Length..];
            File.WriteAllText(output, args[3] == "codeql/csharp-queries" ? CodeQlSarif.Replace("User%20Controller.cs", "Home.cs", StringComparison.Ordinal) : """{"runs":[]}""");
            return FakeProcessRunner.Ok("analysed");
        });
        var engine = new CodeQlEngine(runner, id => new ExternalToolOptions(id, exe, true, []));
        var scanner = new LocalFolderScanner([engine]);
        var report = await scanner.ScanAsync(project.Path, ScanOptions.Default, null, CancellationToken.None);

        Assert.True(seen.Select(s => s.Language).Order(StringComparer.Ordinal).SequenceEqual(["csharp", "python"]), "one database per language");
        Assert.True(seen.Single(s => s.Language == "csharp").Files.SequenceEqual(["Controllers/Home.cs", "azura-codeql.csproj"]),
            "only C# sources plus Azura's own project file, no csproj/nuget.config of the project: " + string.Join(",", seen.Single(s => s.Language == "csharp").Files));
        Assert.True(seen.Single(s => s.Language == "python").Files.SequenceEqual(["scripts/tool.py"]), "only Python sources");
        var finding = report.Findings.Single();
        Assert.Equal(Path.Combine("Controllers", "Home.cs"), finding.Location.RelativePath, "location is the project's path");
        var summary = report.Engines.Single();
        Assert.True(summary.Message!.Contains("C/C++", StringComparison.Ordinal), "skipped languages explained: " + summary.Message);
    }

    [Test]
    public static async Task CodeQl_project_file_keeps_only_validated_package_names_and_versions()
    {
        using var project = new TempFolder();
        project.Write("Web/Web.csproj", """
            <Project Sdk="Microsoft.NET.Sdk.Web">
              <PropertyGroup><TargetFrameworks>net9.0;net48</TargetFrameworks></PropertyGroup>
              <ItemGroup>
                <PackageReference Include="Microsoft.Data.SqlClient" Version="5.2.1" />
                <PackageReference Include="Dapper" />
                <PackageReference Include="Evil' /&gt;&lt;Exec Command='calc" Version="1.0.0" />
                <PackageReference Include="Ranged" Version="[1.0,2.0)" />
              </ItemGroup>
              <Target Name="Steal" BeforeTargets="Restore"><Exec Command="calc" /></Target>
            </Project>
            """);
        project.Write("Directory.Packages.props", """<Project><ItemGroup><PackageVersion Include="Dapper" Version="2.1.35" /></ItemGroup></Project>""");
        project.Write("Lib/Lib.csproj", "<!DOCTYPE x [<!ENTITY e SYSTEM 'file:///c:/windows/win.ini'>]><Project>&e;</Project>");
        using var copy = new TempFolder();

        var xml = await CodeQlEngine.WriteCSharpProjectAsync(project.Path, copy.Path,
            ["Web/Web.csproj", "Directory.Packages.props", "Lib/Lib.csproj"], CancellationToken.None);
        Assert.True(xml.Contains("Sdk='Microsoft.NET.Sdk.Web'", StringComparison.Ordinal), "web SDK");
        Assert.True(xml.Contains("<TargetFramework>net9.0</TargetFramework>", StringComparison.Ordinal), "first valid framework");
        Assert.True(xml.Contains("Include='Microsoft.Data.SqlClient' Version='5.2.1'", StringComparison.Ordinal), "package kept");
        Assert.True(xml.Contains("Include='Dapper' Version='2.1.35'", StringComparison.Ordinal), "central version used");
        Assert.True(!xml.Contains("Exec", StringComparison.Ordinal) && !xml.Contains("Evil", StringComparison.Ordinal) && !xml.Contains("Ranged", StringComparison.Ordinal),
            "nothing else of the project gets in: " + xml);
        Assert.True(xml.Contains("<ImportDirectoryBuildProps>false</ImportDirectoryBuildProps>", StringComparison.Ordinal), "Directory.Build.props not imported");
        Assert.True(File.Exists(Path.Combine(copy.Path, "azura-codeql.csproj")), "written into the copy");
    }

    [Test]
    public static void CodeQl_is_optional_and_off_until_switched_on()
    {
        var defaults = new AppSettings();
        Assert.True(!defaults.ToolOptions(CodeQlEngine.Id).Enabled, "off by default");
        Assert.True(defaults.ToolOptions(CodeQlEngine.Id).DisabledReason!.Contains("Optional", StringComparison.Ordinal), "reason says optional");
        Assert.True(defaults.ToolOptions(DevSkimEngine.Id).Enabled, "DevSkim on by default");
        Assert.True((defaults with { EnabledOptionalEngines = ["codeql"] }).ToolOptions(CodeQlEngine.Id).Enabled, "switched on");
        Assert.True(!(defaults with { DisabledEngines = [] }).IsEngineEnabled("codeql"), "an empty disabled list does not switch it on");
    }
}
