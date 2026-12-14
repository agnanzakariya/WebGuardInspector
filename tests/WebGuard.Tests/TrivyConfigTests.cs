using WebGuard.Core.Detection;
using WebGuard.Core.Findings;
using WebGuard.Core.Scanning;
using WebGuard.Detection;
using WebGuard.Scanner;

namespace WebGuard.Tests;

/// <summary>Trivy in config mode: misconfigurations in infrastructure files, on a copy the project cannot steer.</summary>
public static class TrivyConfigTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 14, 9, 0, 0, TimeSpan.Zero);

    // Shape of real Trivy 0.77 "config --format json" output (shortened).
    private const string Output = """
        {"SchemaVersion":2,"ArtifactType":"filesystem","Results":[
          {"Target":"Dockerfile","Class":"config","Type":"dockerfile","Misconfigurations":[
            {"Type":"Dockerfile Security Check","ID":"DS-0002","Title":"Image user should not be 'root'",
             "Description":"Running containers with 'root' user can lead to a container escape situation.",
             "Message":"Last USER command in Dockerfile should not be 'root'","Resolution":"Add 'USER <non root user name>' line to the Dockerfile",
             "Severity":"HIGH","PrimaryURL":"https://avd.aquasec.com/misconfig/ds-0002","Status":"FAIL",
             "CauseMetadata":{"Provider":"Dockerfile","Service":"general","StartLine":2,"EndLine":2,
               "Code":{"Lines":[{"Number":2,"Content":"USER root","IsCause":true}]}}}]},
          {"Target":"deploy/app.yaml","Class":"config","Type":"kubernetes","Misconfigurations":[
            {"ID":"KSV-0017","Title":"Privileged","Description":"Privileged containers share namespaces with the host system.",
             "Message":"Container 'web' of Deployment 'shop' should set 'securityContext.privileged' to false",
             "Resolution":"Change 'containers[].securityContext.privileged' to 'false'.","Severity":"HIGH",
             "PrimaryURL":"https://avd.aquasec.com/misconfig/ksv-0017","Status":"FAIL",
             "CauseMetadata":{"StartLine":14,"EndLine":17,"Code":{"Lines":[
               {"Number":14,"Content":"        - name: web","IsCause":true},
               {"Number":15,"Content":"          env: [{name: DB_PASSWORD, value: \"Sup3rSecretPw!\"}]","IsCause":true},
               {"Number":16,"Content":"          securityContext:","IsCause":true},
               {"Number":17,"Content":"            privileged: true","IsCause":true}]}}},
            {"ID":"KSV-0017","Title":"Privileged","Message":"Container 'worker' of Deployment 'shop' should set 'securityContext.privileged' to false",
             "Severity":"HIGH","Status":"FAIL","CauseMetadata":{"StartLine":20,"EndLine":22}},
            {"ID":"KSV-0001","Title":"Can elevate its own privileges","Severity":"MEDIUM","Status":"PASS","CauseMetadata":{}}]},
          {"Target":"infra/main.tf","Class":"config","Type":"terraform","Misconfigurations":[
            {"ID":"AWS-0092","Title":"S3 Buckets not publicly accessible through ACL.","Message":"Bucket has a public ACL: \"public-read\"",
             "Resolution":"Don't use canned ACLs or switch to private acl","Severity":"HIGH","Status":"FAIL",
             "CauseMetadata":{"Resource":"aws_s3_bucket.logs","Provider":"AWS","Service":"s3","StartLine":3,"EndLine":3,
               "Code":{"Lines":[{"Number":3,"Content":"  acl    = \"public-read\"","IsCause":true}]}}}]},
          {"Target":"../outside/main.tf","Class":"config","Type":"terraform","Misconfigurations":[
            {"ID":"AWS-0086","Title":"S3 Access block","Severity":"HIGH","Status":"FAIL","CauseMetadata":{"StartLine":1}}]}
        ]}
        """;

    [Test]
    public static void Parse_maps_failed_checks_with_location_evidence_and_remediation()
    {
        var copy = Path.Combine(Path.GetTempPath(), "azura-trivy-copy");
        var findings = TrivyConfigEngine.Parse(Output, copy, Now);
        Assert.Equal(4, findings.Count, "failed checks only; nothing from outside the copy");

        var root = findings.Single(f => f.RuleId == "DS-0002");
        Assert.Equal(FindingCategory.Configuration, root.Category, "configuration category");
        Assert.Equal(Severity.High, root.Severity, "severity");
        Assert.Equal("Dockerfile:2", root.Location.ToString(), "location");
        Assert.True(root.Description.StartsWith("Last USER command", StringComparison.Ordinal), "specific message first: " + root.Description);
        Assert.Equal("Add 'USER <non root user name>' line to the Dockerfile. See https://avd.aquasec.com/misconfig/ds-0002", root.Remediation, "remediation");
        Assert.Equal("2: USER root", root.Evidence.Single().RedactedSnippet, "cause line as evidence");

        var privileged = findings.Where(f => f.RuleId == "KSV-0017").ToArray();
        Assert.Equal(2, privileged.Length, "one finding per container");
        Assert.True(privileged[0].Fingerprint != privileged[1].Fingerprint, "containers have their own fingerprints");
        Assert.Equal(Path.Combine("deploy", "app.yaml"), privileged[0].Location.RelativePath, "OS path separators");
        Assert.True(!privileged[0].Evidence.Single().RedactedSnippet!.Contains("Sup3rSecretPw!", StringComparison.Ordinal), "secrets in evidence are redacted: " + privileged[0].Evidence.Single().RedactedSnippet);

        var bucket = findings.Single(f => f.RuleId == "AWS-0092");
        Assert.Equal("Resource aws_s3_bucket.logs", bucket.Evidence.Single().Summary, "Terraform resource named");
        Assert.True(bucket.AdvisoryIds.SequenceEqual(["AWS-0092"]), "check id kept as reference");
    }

    [Test]
    public static async Task Trivy_gets_an_isolated_copy_without_project_settings_or_network()
    {
        using var temp = new TempFolder();
        temp.Write("Dockerfile", "FROM node:latest\nUSER root\n");
        temp.Write(Path.Combine("deploy", "app.yaml"), "apiVersion: v1\nkind: Pod\n");
        temp.Write(Path.Combine("infra", "main.tf"), "module \"vpc\" {\n  source = \"git::https://example.com/vpc.git\"\n}\n");
        temp.Write("trivy.yaml", "severity: [LOW]\n");
        temp.Write(".trivyignore", "DS-0002\n");
        temp.Write("package.json", "{}");
        temp.Write("index.php", "<?php echo 1;");
        temp.Write(Path.Combine(".github", "workflows", "ci.yml"), "on: push\n");

        string[] copied = [];
        IReadOnlyDictionary<string, string>? environment = null;
        string? workDir = null;
        var runner = new FakeProcessRunner(r =>
        {
            if (FakeProcessRunner.IsVersionProbe(r)) return FakeProcessRunner.Ok("Version: 0.77.0");
            var source = r.Arguments[^1];
            copied = Directory.EnumerateFiles(source, "*", SearchOption.AllDirectories)
                .Select(f => Path.GetRelativePath(source, f).Replace('\\', '/')).Order(StringComparer.Ordinal).ToArray();
            environment = r.Environment;
            workDir = r.WorkingDirectory;
            var output = r.Arguments[r.Arguments.ToList().IndexOf("--output") + 1];
            File.WriteAllText(output, Output);
            return FakeProcessRunner.Ok(string.Empty);
        });
        var trivy = Path.Combine(temp.Path, "tools", "trivy.exe");
        temp.Write(Path.Combine("tools", "trivy.exe"), "exe");
        var engine = new TrivyConfigEngine(runner, id => new ExternalToolOptions(id, trivy, true, []), new FixedTimeProvider(Now));
        var report = await new LocalFolderScanner([engine]).ScanAsync(temp.Path, new ScanOptions { ExcludedDirectories = ["tools"] }, null, CancellationToken.None);

        Assert.True(copied.SequenceEqual([".github/workflows/ci.yml", "Dockerfile", "deploy/app.yaml", "infra/main.tf"]),
            "only infrastructure files are copied, never Trivy settings of the project: " + string.Join(", ", copied));
        Assert.True(workDir is not null && !workDir.StartsWith(temp.Path, StringComparison.OrdinalIgnoreCase), "runs outside the project, so its trivy.yaml/.trivyignore are not read");
        var scan = runner.Requests.Single(r => !FakeProcessRunner.IsVersionProbe(r));
        foreach (var flag in new[] { "--skip-check-update", "--skip-version-check", "--disable-telemetry" })
            Assert.True(scan.Arguments.Contains(flag), "offline flag " + flag);
        Assert.Equal("MEDIUM,HIGH,CRITICAL", scan.Arguments[scan.Arguments.ToList().IndexOf("--severity") + 1], "Medium and higher");
        Assert.Equal(TrivyConfigEngine.BlockedProxy, environment!["HTTPS_PROXY"], "remote module downloads go nowhere");
        Assert.Equal(Path.GetDirectoryName(trivy) + Path.PathSeparator, environment["PATH"], "PATH holds only Trivy's folder (no git)");
        Assert.True(environment["TEMP"].StartsWith(workDir!, StringComparison.OrdinalIgnoreCase), "Trivy's module cache stays in the scan's folder");

        var run = report.Engines.Single();
        Assert.Equal("Completed", run.Outcome, "completed");
        Assert.True(run.Message!.Contains("GitHub Actions files are not checked", StringComparison.Ordinal), "unsupported files named: " + run.Message);
        Assert.True(run.Message.Contains("Terraform modules from a registry, Git or a URL are not downloaded", StringComparison.Ordinal), "remote modules explained");
        Assert.Equal(4, report.Findings.Count, "findings mapped");
    }

    [Test]
    public static void Relevant_files_decide_when_the_copy_is_analysed_again()
    {
        var engine = new TrivyConfigEngine(new FakeProcessRunner(_ => FakeProcessRunner.Ok(string.Empty)));
        foreach (var path in new[] { "Dockerfile", "docker/Dockerfile.prod", "api.dockerfile", "infra/main.tf", "infra/prod.tfvars", "k8s/app.yaml", "chart/templates/_helpers.tpl", "arm/template.json" })
            Assert.True(engine.IsRelevantFile(path), "relevant: " + path);
        foreach (var path in new[] { "index.php", "README.md", "src/app.ts", "logo.png" })
            Assert.True(!engine.IsRelevantFile(path), "not relevant: " + path);
        Assert.Equal(IncrementalScanMode.WholeProjectWhenChanged, engine.IncrementalMode, "whole copy again when an infrastructure file changes");
    }
}
