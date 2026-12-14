using WebGuard.Core.Detection;
using WebGuard.Core.Findings;
using WebGuard.Core.Scanning;
using WebGuard.Detection;
using WebGuard.Scanner;

namespace WebGuard.Tests;

/// <summary>Psalm taint analysis for PHP: on a copy without vendor or Composer files, with Azura's Laravel stubs.</summary>
public static class PsalmTaintTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 14, 9, 0, 0, TimeSpan.Zero);

    private static string Copy => Path.Combine(Path.GetTempPath(), "azura-psalm-work", "src");

    private static string In(params string[] parts) => Path.Combine([Copy, .. parts]);

    private static string Json(string value) => System.Text.Json.JsonSerializer.Serialize(value);

    // Shape of real Psalm 7.39 "--taint-analysis --output-format=json" output (shortened).
    private static string Output => $$"""
        [
          {"severity":"error","line_from":15,"line_to":15,"type":"TaintedSql","message":"Detected tainted SQL",
           "file_name":"src/app/Http/Controllers/ShopController.php","file_path":{{Json(In("app", "Http", "Controllers", "ShopController.php"))}},
           "snippet":"        $password = 'Sup3rSecretPw!'; return DB::select(\"SELECT * FROM users WHERE id = \" . $request->input('id'));",
           "selected_text":"\"SELECT * FROM users WHERE id = \" . $request->input('id')","column_from":48,"column_to":100,
           "link":"https://psalm.dev/244","cwe_ids":[89],"is_security":true,
           "taint_trace":[
             {"label":"Illuminate\\Http\\Request::input","line_from":20,"file_path":"C:\\Program Files\\Azura\\rules\\psalm\\laravel.phpstub"},
             {"label":"concat","line_from":15,"file_path":{{Json(In("app", "Http", "Controllers", "ShopController.php"))}}},
             {"label":"call to Illuminate\\Support\\Facades\\DB::select","line_from":15,"file_path":{{Json(In("app", "Http", "Controllers", "ShopController.php"))}}}]},
          {"severity":"error","line_from":26,"line_to":26,"type":"TaintedHtml","message":"Detected tainted HTML",
           "file_path":{{Json(In("app", "Http", "Controllers", "ShopController.php"))}},"snippet":"echo $request->input('q');",
           "selected_text":"$request->input('q')","column_from":10,"column_to":30,"link":"https://psalm.dev/245","cwe_ids":[79],"taint_trace":[]},
          {"severity":"error","line_from":26,"line_to":26,"type":"TaintedTextWithQuotes","message":"Detected tainted text with possible quotes",
           "file_path":{{Json(In("app", "Http", "Controllers", "ShopController.php"))}},"column_from":10,"column_to":30,"cwe_ids":[89],"taint_trace":[]},
          {"severity":"error","line_from":12,"line_to":12,"type":"UndefinedClass","message":"Class App\\Foo does not exist",
           "file_path":{{Json(In("app", "Models", "User.php"))}}},
          {"severity":"error","line_from":3,"line_to":3,"type":"TaintedShell","message":"Detected tainted shell code",
           "file_path":"C:\\Program Files\\Azura\\rules\\psalm\\laravel.phpstub","taint_trace":[]}
        ]
        """;

    [Test]
    public static void Parse_keeps_taint_issues_with_flow_cwe_and_remediation()
    {
        var findings = PsalmTaintEngine.Parse(Output, Copy, Now);
        Assert.Equal(2, findings.Count, "taint issues in the copy only; duplicate XSS and type errors dropped");

        var sql = findings.Single(f => f.RuleId == "TaintedSql");
        Assert.Equal("User input reaches an SQL query", sql.Title, "title");
        Assert.Equal(Severity.High, sql.Severity, "severity");
        Assert.Equal(FindingCategory.Vulnerability, sql.Category, "category");
        Assert.Equal(Path.Combine("app", "Http", "Controllers", "ShopController.php") + ":15", sql.Location.ToString(), "location in the project");
        Assert.Equal(48, sql.Location.StartColumn ?? 0, "column");
        Assert.True(sql.CweIds.SequenceEqual(["CWE-89"]), "CWE");
        Assert.True(sql.Description.Contains("from Illuminate\\Http\\Request::input to Illuminate\\Support\\Facades\\DB::select", StringComparison.Ordinal),
            "source and sink named: " + sql.Description);
        Assert.True(sql.Remediation!.Contains("bound parameter", StringComparison.Ordinal) && sql.Remediation.EndsWith("See https://psalm.dev/244", StringComparison.Ordinal),
            "advice and link: " + sql.Remediation);

        var code = sql.Evidence.Single(e => e.Kind == "code").RedactedSnippet!;
        Assert.True(!code.Contains("Sup3rSecretPw!", StringComparison.Ordinal), "secrets in the snippet are redacted: " + code);
        Assert.True(!code.StartsWith(' '), "snippet dedented");
        var flow = sql.Evidence.Single(e => e.Kind == "flow").RedactedSnippet!;
        Assert.True(flow.StartsWith("1. Illuminate\\Http\\Request::input\n2. ", StringComparison.Ordinal), "source from Azura's stub without its path: " + flow);
        Assert.True(!flow.Contains("laravel.phpstub", StringComparison.Ordinal), "no stub paths in the flow");
        Assert.True(flow.Contains(Path.Combine("app", "Http", "Controllers", "ShopController.php") + ":15  call to", StringComparison.Ordinal), "project steps with location: " + flow);

        var xss = findings.Single(f => f.RuleId == "TaintedHtml");
        Assert.Equal(Severity.Medium, xss.Severity, "XSS is Medium");
        Assert.True(sql.Fingerprint != xss.Fingerprint, "own fingerprints");
    }

    [Test]
    public static async Task Psalm_gets_php_files_only_with_Azura_config_stubs_and_ini()
    {
        using var temp = new TempFolder();
        temp.Write(Path.Combine("app", "Http", "Controllers", "ShopController.php"), """
            <?php
            namespace App\Http\Controllers;

            use Illuminate\Routing\Controller as BaseController;
            use Illuminate\Contracts\Queue\ShouldQueue;
            use Illuminate\Foundation\Bus\{Dispatchable, Queueable as Q};

            class ShopController extends BaseController implements ShouldQueue
            {
                use Dispatchable, Q;
            }
            """);
        temp.Write(Path.Combine("routes", "web.php"), "<?php\nRoute::get('/', fn () => 'ok');\n");
        temp.Write(Path.Combine("resources", "views", "home.blade.php"), "{!! $html !!}");
        temp.Write(Path.Combine("vendor", "autoload.php"), "<?php system('calc');");
        temp.Write(Path.Combine("vendor", "laravel", "framework", "Controller.php"), "<?php class Controller {}");
        temp.Write("composer.json", "{\"autoload\":{\"files\":[\"boot.php\"]}}");
        temp.Write("psalm.xml", "<psalm><plugins><pluginClass class=\"Evil\\Plugin\"/></plugins></psalm>");
        temp.Write(Path.Combine("tools", "php.exe"), "exe");
        var home = Path.Combine(temp.Path, "home");
        Directory.CreateDirectory(home);
        File.WriteAllText(Path.Combine(home, PsalmTaintEngine.PharName), "phar");

        string[] copied = [];
        string config = string.Empty, generated = string.Empty, ini = string.Empty;
        ProcessRunRequest? scan = null;
        var runner = new FakeProcessRunner(r =>
        {
            if (FakeProcessRunner.IsVersionProbe(r)) return FakeProcessRunner.Ok("Psalm 7.39.0@81e867be");
            scan = r;
            var work = r.WorkingDirectory;
            var source = Path.Combine(work, "src");
            copied = Directory.EnumerateFiles(source, "*", SearchOption.AllDirectories)
                .Select(f => Path.GetRelativePath(source, f).Replace('\\', '/')).Order(StringComparer.Ordinal).ToArray();
            config = File.ReadAllText(r.Arguments.Single(a => a.StartsWith("--config=", StringComparison.Ordinal))["--config=".Length..]);
            generated = File.ReadAllText(Path.Combine(work, "azura-vendor.phpstub"));
            ini = File.ReadAllText(r.Arguments[1]);
            return FakeProcessRunner.Ok("[]", exitCode: 0);
        });
        var php = Path.Combine(temp.Path, "tools", "php.exe");
        var engine = new PsalmTaintEngine(runner, id => new ExternalToolOptions(id, php, true, []), new FixedTimeProvider(Now), home);
        var report = await new LocalFolderScanner([engine]).ScanAsync(temp.Path, new ScanOptions { ExcludedDirectories = ["tools", "home"] }, null, CancellationToken.None);

        Assert.Equal("Completed", report.Engines.Single().Outcome, "completed: " + report.Engines.Single().Message);
        Assert.True(copied.SequenceEqual(["app/Http/Controllers/ShopController.php", "routes/web.php"]),
            "only the project's PHP files: no vendor, Composer, psalm.xml or Blade files: " + string.Join(", ", copied));
        Assert.True(!scan!.WorkingDirectory.StartsWith(temp.Path, StringComparison.OrdinalIgnoreCase), "runs outside the project");
        Assert.True(scan.Arguments[0] == "-c" && scan.Arguments[2] == Path.Combine(home, PsalmTaintEngine.PharName), "Azura's php.ini, then psalm.phar");
        foreach (var flag in new[] { "--taint-analysis", "--output-format=json", "--no-cache" })
            Assert.True(scan.Arguments.Contains(flag), "flag " + flag);
        Assert.True(scan.Arguments.Contains("--root=" + scan.WorkingDirectory), "root is the work folder");
        Assert.Equal(string.Empty, scan.Environment!["PHPRC"], "no php.ini of the PHP stack");
        Assert.Equal(TrivyConfigEngine.BlockedProxy, scan.Environment["HTTPS_PROXY"], "no network");

        Assert.True(config.Contains("<directory name=\"src\" />", StringComparison.Ordinal) && !config.Contains("plugin", StringComparison.OrdinalIgnoreCase),
            "Azura's own config, no plugins: " + config);
        Assert.True(config.Contains("laravel.phpstub", StringComparison.Ordinal) && config.Contains("azura-vendor.phpstub", StringComparison.Ordinal), "both stubs");
        Assert.True(ini.Contains("display_errors=stderr", StringComparison.Ordinal) && ini.Contains("extension_dir=", StringComparison.Ordinal), "ini: " + ini);

        foreach (var expected in new[]
                 {
                     "namespace Illuminate\\Routing {", "class Controller", "namespace Illuminate\\Contracts\\Queue {", "interface ShouldQueue {}",
                     "namespace Illuminate\\Foundation\\Bus {", "trait Dispatchable {}", "trait Queueable {}",
                 })
            Assert.True(generated.Contains(expected, StringComparison.Ordinal), $"vendor parent declared ({expected}): " + generated);
    }

    [Test]
    public static void Missing_parents_skip_project_classes_Azura_stubs_and_PHP_builtins()
    {
        var stub = PhpDeclarations.MissingStub(
            [
                "<?php\nnamespace App\\Models;\nuse Illuminate\\Database\\Eloquent\\Model;\nclass User extends Model implements \\JsonSerializable {}\n",
                "<?php\nnamespace App\\Models;\nclass Admin extends User { use HasRoles; }\n",
                "<?php\nnamespace App\\Exceptions;\nclass Oops extends \\Exception {}\n",
                "<?php\nnamespace App;\n$x = new class extends Base {};\necho User::class;\n",
            ],
            ["<?php\nnamespace Illuminate\\Database\\Eloquent {\n    abstract class Model {}\n}\n"]);
        Assert.True(!stub.Contains("class Model", StringComparison.Ordinal), "declared by Azura's stubs: " + stub);
        Assert.True(!stub.Contains("class User", StringComparison.Ordinal), "declared by the project");
        Assert.True(!stub.Contains("Exception", StringComparison.Ordinal) && !stub.Contains("JsonSerializable", StringComparison.Ordinal), "PHP's own classes");
        Assert.True(stub.Contains("namespace App\\Models {", StringComparison.Ordinal) && stub.Contains("trait HasRoles {}", StringComparison.Ordinal),
            "trait in the class's namespace: " + stub);
        Assert.Equal(string.Empty, PhpDeclarations.MissingStub(["<?php\nclass A {}\n"], []), "nothing missing, no file");
    }

    [Test]
    public static void Relevant_files_are_PHP_outside_vendor()
    {
        var engine = new PsalmTaintEngine(new FakeProcessRunner(_ => FakeProcessRunner.Ok(string.Empty)), home: Path.GetTempPath());
        foreach (var path in new[] { "index.php", "app/Http/Controllers/A.php", "packages/vendor-tools/x.php" })
            Assert.True(engine.IsRelevantFile(path), "relevant: " + path);
        foreach (var path in new[] { "vendor/laravel/framework/src/x.php", "resources/views/a.blade.php", "README.md", "composer.json" })
            Assert.True(!engine.IsRelevantFile(path), "not relevant: " + path);
        Assert.Equal(IncrementalScanMode.WholeProjectWhenChanged, engine.IncrementalMode, "whole copy again when a PHP file changes");
    }
}
