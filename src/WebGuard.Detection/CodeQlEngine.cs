using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using WebGuard.Core.Detection;
using WebGuard.Core.Findings;

namespace WebGuard.Detection;

/// <summary>
/// GitHub CodeQL (optional, off by default): builds a CodeQL database of the project and runs the standard security
/// queries, which follow data across functions and files (e.g. request input reaching a SQL query).
/// Only languages that CodeQL extracts without building the project are analysed (<c>--build-mode=none</c>). Even then
/// CodeQL would restore C# projects (dotnet restore, or a nuget.exe found in the repository) and ask Maven/Gradle for
/// Java dependencies, which runs code of the scanned project. CodeQL therefore gets a copy that holds only the source
/// files of the language: no project, solution, build or package-manager file, so nothing of the project is run.
/// For C# Azura writes its own minimal project file instead (SDK, target framework and the NuGet package names and
/// versions the project declares, read as data), so CodeQL recognises ASP.NET and library types; CodeQL then restores
/// those public packages from nuget.org.
/// CodeQL is not open source: it is free for open-source code and research; private code needs a GitHub licence.
/// It is therefore never bundled; the user installs the CodeQL bundle (CLI + query packs) themselves.
/// </summary>
public sealed partial class CodeQlEngine(IExternalProcessRunner runner, Func<string, ExternalToolOptions>? options = null, TimeProvider? timeProvider = null)
    : ExternalToolEngine(runner, options, timeProvider), IIncrementalSecurityEngine
{
    public const string Id = "codeql";

    /// <summary>Lower bound for each CodeQL step; database creation and analysis of a large project take many minutes.</summary>
    public static readonly TimeSpan MinimumStepTimeout = TimeSpan.FromMinutes(45);

    public override SecurityEngineInfo Info { get; } = new(
        Id, "CodeQL (optional)", EngineKind.CodeAnalysis,
        "Deep data-flow analysis for C#, Java, JavaScript/TypeScript, Python and Ruby without building the project. Slow; " +
        "free for open-source code and research, private code needs a GitHub Advanced Security licence.",
        "Phase 3", "https://codeql.github.com");

    protected override IReadOnlyList<string> ExecutableNames => ["codeql"];
    protected override IReadOnlyList<string> VersionArguments => ["version", "--format=terse"];

    protected override string InstallHint =>
        @"Download codeql-bundle-win64.tar.gz (github.com/github/codeql-action/releases) and extract it to %LOCALAPPDATA%\WebGuardInspector\codeql, or set the path of codeql.exe in Settings.";

    /// <summary>Data flows across files, so results of unchanged files cannot be reused once anything changed.</summary>
    public override IncrementalScanMode IncrementalMode => IncrementalScanMode.WholeProjectWhenChanged;

    private static readonly SarifOptions Sarif = new(TitleFromRule: true);

    /// <summary>
    /// Source files of the analysed languages, the languages that need a build (they change the note) and the project
    /// files Azura reads package names from. Other changes (README, images, JSON data) do not start a new analysis.
    /// </summary>
    public bool IsRelevantFile(string relativePath)
    {
        var extension = Path.GetExtension(relativePath);
        var name = Path.GetFileName(relativePath);
        return Languages.Any(l => l.Extensions.Contains(extension, StringComparer.OrdinalIgnoreCase)) ||
               NeedsBuild.Any(n => n.Extensions.Contains(extension, StringComparer.OrdinalIgnoreCase)) ||
               extension.Equals(".csproj", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("Directory.Packages.props", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Generated bundles and data files this large add time, not findings.</summary>
    private const long MaxSourceFileBytes = 5L * 1024 * 1024;

    protected override IReadOnlyDictionary<string, string> ToolEnvironment { get; } = new Dictionary<string, string>
    {
        // Without project files there is nothing to restore; do not probe NuGet feeds either.
        ["CODEQL_EXTRACTOR_CSHARP_BUILDLESS_NUGET_FEEDS_CHECK"] = "false",
    };

    /// <summary>CodeQL language → file extensions. Only languages with build-mode "none".</summary>
    private static readonly (string Language, string Display, string[] Extensions)[] Languages =
    [
        ("csharp", "C#", [".cs", ".cshtml", ".razor"]),
        ("java", "Java", [".java"]),
        ("javascript", "JavaScript/TypeScript", [".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue"]),
        ("python", "Python", [".py"]),
        ("ruby", "Ruby", [".rb", ".erb"]),
    ];

    /// <summary>Languages that need a build and are therefore not analysed.</summary>
    private static readonly (string Display, string[] Extensions)[] NeedsBuild =
    [
        ("C/C++", [".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"]),
        ("Go", [".go"]),
        ("Kotlin", [".kt"]),
        ("Swift", [".swift"]),
    ];

    /// <summary>The CodeQL languages present in the files, most files first.</summary>
    public static IReadOnlyList<string> DetectLanguages(IEnumerable<string> relativePaths)
    {
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var path in relativePaths)
        {
            var extension = Path.GetExtension(path);
            foreach (var (language, _, extensions) in Languages)
            {
                if (extensions.Contains(extension, StringComparer.OrdinalIgnoreCase))
                    counts[language] = counts.GetValueOrDefault(language) + 1;
            }
        }
        // Razor views alone are not a C# project.
        return counts.Where(c => c.Key != "csharp" || relativePaths.Any(p => p.EndsWith(".cs", StringComparison.OrdinalIgnoreCase)))
            .OrderByDescending(c => c.Value).ThenBy(c => c.Key, StringComparer.Ordinal).Select(c => c.Key).ToArray();
    }

    protected override async Task<IReadOnlyList<SecurityFinding>> RunAsync(EngineInvocation invocation, CancellationToken cancellationToken)
    {
        var request = invocation.Request;
        var paths = request.Files.Select(f => f.RelativePath).ToArray();
        var languages = DetectLanguages(paths);
        var skipped = NeedsBuild.Where(n => paths.Any(p => n.Extensions.Contains(Path.GetExtension(p), StringComparer.OrdinalIgnoreCase)))
            .Select(n => n.Display).ToArray();
        if (skipped.Length > 0)
            invocation.Notes.Add($"{string.Join(", ", skipped)} code is not analysed: CodeQL needs to build it, and Azura never builds scanned projects.");
        if (languages.Count == 0)
        {
            invocation.Notes.Add("No C#, Java, JavaScript/TypeScript, Python or Ruby files to analyse.");
            return [];
        }

        var timeout = request.Timeout > MinimumStepTimeout ? request.Timeout : MinimumStepTimeout;
        var findings = new List<SecurityFinding>();
        var failures = new List<string>();
        foreach (var language in languages)
        {
            var database = Path.Combine(request.WorkingDirectory, "db-" + language);
            var sarif = Path.Combine(request.WorkingDirectory, language + ".sarif");
            var sources = Path.Combine(request.WorkingDirectory, "src-" + language);
            try
            {
                var copied = await CopySourcesAsync(request.RootFolder, sources, paths, language, cancellationToken).ConfigureAwait(false);
                if (copied == 0) continue;
                if (language == "csharp") await WriteCSharpProjectAsync(request.RootFolder, sources, paths, cancellationToken).ConfigureAwait(false);
                var create = await RunStepAsync(invocation,
                    ["database", "create", database, "--language=" + language, "--source-root=" + sources,
                     "--build-mode=none", "--overwrite", "--threads=0"], timeout, cancellationToken).ConfigureAwait(false);
                if (create.ExitCode != 0)
                {
                    failures.Add($"{Display(language)}: database creation failed ({Describe(create)})");
                    continue;
                }

                var analyze = await RunStepAsync(invocation,
                    ["database", "analyze", database, $"codeql/{language}-queries", "--format=sarif-latest", "--output=" + sarif,
                     "--threads=0", "--no-sarif-add-snippets", "--sarif-include-query-help=always"], timeout, cancellationToken).ConfigureAwait(false);
                if (analyze.ExitCode != 0 || !File.Exists(sarif))
                {
                    failures.Add($"{Display(language)}: analysis failed ({Describe(analyze)})");
                    continue;
                }
                var json = await File.ReadAllTextAsync(sarif, cancellationToken).ConfigureAwait(false);
                // The copy has the same relative paths as the project, so locations need no mapping.
                findings.AddRange(Parse(json, sources, Time.GetUtcNow()));
            }
            finally
            {
                // A database is often hundreds of MB; do not keep it until the whole scan ends.
                try { if (Directory.Exists(database)) Directory.Delete(database, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
                try { File.Delete(sarif); } catch (IOException) { } catch (UnauthorizedAccessException) { }
                try { if (Directory.Exists(sources)) Directory.Delete(sources, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            }
        }

        if (failures.Count == languages.Count) throw new EngineRunException("CodeQL failed. " + string.Join(" ", failures));
        invocation.Warnings.AddRange(failures);
        return findings;
    }

    /// <summary>Copies the language's source files (only those) to <paramref name="target"/>, keeping relative paths.</summary>
    public static async Task<int> CopySourcesAsync(string root, string target, IEnumerable<string> relativePaths, string language, CancellationToken cancellationToken)
    {
        var extensions = SourceExtensions(language);
        var count = 0;
        foreach (var relative in relativePaths)
        {
            if (!extensions.Contains(Path.GetExtension(relative), StringComparer.OrdinalIgnoreCase)) continue;
            if (Path.IsPathRooted(relative) || relative.Split('/', '\\').Contains("..")) continue;
            var source = Path.Combine(root, relative);
            var info = new FileInfo(source);
            if (!info.Exists || info.Length > MaxSourceFileBytes || info.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
            var destination = Path.Combine(target, relative);
            Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
            try
            {
                await using var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 81920, useAsync: true);
                await using var output = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, useAsync: true);
                await input.CopyToAsync(output, cancellationToken).ConfigureAwait(false);
                count++;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        return count;
    }

    private const int MaxPackages = 200;
    private const long MaxProjectFileBytes = 1024 * 1024;

    /// <summary>
    /// Writes <c>azura-codeql.csproj</c> into the copy: Web SDK when the project is an ASP.NET app, its target framework, and
    /// its package references (central versions from Directory.Packages.props). Everything is validated against strict
    /// patterns; Directory.Build.* imports are switched off. Returns the file's content.
    /// </summary>
    public static async Task<string> WriteCSharpProjectAsync(string root, string target, IReadOnlyCollection<string> relativePaths, CancellationToken cancellationToken)
    {
        var projects = relativePaths.Where(p => p.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase) || Path.GetFileName(p).Equals("Directory.Packages.props", StringComparison.OrdinalIgnoreCase))
            .Select(p => Path.Combine(root, p)).ToArray();
        var web = false;
        string? framework = null;
        var references = new List<(string Id, string? Version)>();
        var central = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var file in projects)
        {
            var info = new FileInfo(file);
            if (!info.Exists || info.Length > MaxProjectFileBytes) continue;
            try
            {
                var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, Async = true };
                using var reader = XmlReader.Create(file, settings);
                while (await reader.ReadAsync().ConfigureAwait(false))
                {
                    if (reader.NodeType != XmlNodeType.Element) continue;
                    switch (reader.LocalName)
                    {
                        case "Project" when reader.GetAttribute("Sdk") is { } projectSdk && projectSdk.Contains("Microsoft.NET.Sdk.Web", StringComparison.OrdinalIgnoreCase):
                            web = true;
                            break;
                        case "TargetFramework" or "TargetFrameworks" when framework is null:
                            framework = (await reader.ReadElementContentAsStringAsync().ConfigureAwait(false)).Split(';')
                                .Select(f => f.Trim()).FirstOrDefault(f => TargetFrameworkPattern().IsMatch(f));
                            break;
                        case "FrameworkReference" when reader.GetAttribute("Include") is "Microsoft.AspNetCore.App":
                            web = true;
                            break;
                        case "PackageReference" when reader.GetAttribute("Include") is { } id:
                            references.Add((id, reader.GetAttribute("Version") ?? reader.GetAttribute("VersionOverride")));
                            break;
                        case "PackageVersion" when reader.GetAttribute("Include") is { } id && reader.GetAttribute("Version") is { } version:
                            central[id] = version;
                            break;
                    }
                }
            }
            catch (Exception ex) when (ex is XmlException or IOException or UnauthorizedAccessException) { }
        }
        if (!web)
        {
            web = Directory.Exists(target) && Directory.EnumerateFiles(target, "*.cs", SearchOption.AllDirectories).Take(500)
                .Any(f => new FileInfo(f).Length < MaxProjectFileBytes && File.ReadAllText(f).Contains("Microsoft.AspNetCore", StringComparison.Ordinal));
        }

        var packages = references
            .Select(r => (r.Id, Version: r.Version ?? central.GetValueOrDefault(r.Id)))
            .Where(r => r.Version is not null && PackageIdPattern().IsMatch(r.Id) && PackageVersionPattern().IsMatch(r.Version!))
            .DistinctBy(r => r.Id, StringComparer.OrdinalIgnoreCase)
            .Take(MaxPackages)
            .ToArray();
        var sdk = web ? "Microsoft.NET.Sdk.Web" : "Microsoft.NET.Sdk";
        var xml = new StringBuilder()
            .AppendLine("<Project>")
            .AppendLine("  <!-- Written by Azura for CodeQL; nothing from the scanned project's build is used. -->")
            .AppendLine("  <PropertyGroup>")
            .AppendLine("    <ImportDirectoryBuildProps>false</ImportDirectoryBuildProps>")
            .AppendLine("    <ImportDirectoryBuildTargets>false</ImportDirectoryBuildTargets>")
            .AppendLine("    <ImportDirectoryPackagesProps>false</ImportDirectoryPackagesProps>")
            .AppendLine("  </PropertyGroup>")
            .AppendLine(CultureInfo.InvariantCulture, $"  <Import Project='Sdk.props' Sdk='{sdk}' />")
            .AppendLine("  <PropertyGroup>")
            .AppendLine(CultureInfo.InvariantCulture, $"    <TargetFramework>{framework ?? "net8.0"}</TargetFramework>")
            .AppendLine("  </PropertyGroup>")
            .AppendLine("  <ItemGroup>");
        foreach (var (id, version) in packages)
            xml.AppendLine(CultureInfo.InvariantCulture, $"    <PackageReference Include='{id}' Version='{version}' />");
        xml.AppendLine("  </ItemGroup>")
            .AppendLine(CultureInfo.InvariantCulture, $"  <Import Project='Sdk.targets' Sdk='{sdk}' />")
            .AppendLine("</Project>");
        var content = xml.ToString();
        Directory.CreateDirectory(target);
        await File.WriteAllTextAsync(Path.Combine(target, "azura-codeql.csproj"), content, cancellationToken).ConfigureAwait(false);
        return content;
    }

    [GeneratedRegex(@"^net(\d+\.\d+|standard\d\.\d|\d{2,3})$")]
    private static partial Regex TargetFrameworkPattern();

    [GeneratedRegex(@"^[A-Za-z0-9_][A-Za-z0-9_.\-]{0,99}$")]
    private static partial Regex PackageIdPattern();

    [GeneratedRegex(@"^[0-9]{1,9}(\.[0-9]{1,9}){1,3}(-[A-Za-z0-9.\-]{1,40})?$")]
    private static partial Regex PackageVersionPattern();

    private static string[] SourceExtensions(string language) =>
        Languages.FirstOrDefault(l => l.Language == language).Extensions ?? [];

    private async Task<ProcessRunResult> RunStepAsync(EngineInvocation invocation, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken)
    {
        var result = await RunToolAsync(invocation with { Request = invocation.Request with { Timeout = timeout } }, arguments, cancellationToken).ConfigureAwait(false);
        EnsureComplete(result);
        return result;
    }

    private static string Display(string language) =>
        Languages.FirstOrDefault(l => l.Language == language).Display ?? language.ToUpper(CultureInfo.InvariantCulture);

    public static IReadOnlyList<SecurityFinding> Parse(string json, string rootFolder, DateTimeOffset detectedAtUtc) =>
        SarifReader.Parse(json, Id, rootFolder, detectedAtUtc, Sarif);
}
