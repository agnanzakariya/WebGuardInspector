using System.IO.Compression;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using WebGuard.Core.Detection;
using WebGuard.Core.Updates;

namespace WebGuard.Intelligence;

/// <summary>
/// Finds newer versions of the security engines and Claude Code and updates each one the way it was installed:
/// <list type="bullet">
/// <item>exe in the app's tools folder: the official GitHub release asset is downloaded, its SHA-256 checked against
/// the digest GitHub publishes for the asset, and the exe replaced;</item>
/// <item>installed with winget: <c>winget upgrade --id …</c>;</item>
/// <item>Semgrep installed with pip: <c>python -m pip install --upgrade semgrep</c> with the Python that owns it;</item>
/// <item>DevSkim (a .NET global tool): <c>dotnet tool update --global …</c>;</item>
/// <item>Retire.js (npm, in Azura's own folder): <c>node npm-cli.js install --prefix … retire@latest --ignore-scripts</c>;</item>
/// <item>Psalm (psalm.phar in Azura's own folder): the release asset, SHA-256 checked like a bundled exe;</item>
/// <item>Claude Code: <c>claude update</c>.</item>
/// </list>
/// Version lookups only read public metadata (GitHub releases, PyPI, npm); no project data is sent.
/// </summary>
public sealed partial class ComponentUpdateService(HttpClient http, IExternalProcessRunner runner, string bundledToolsFolder, Func<string?> locateWinget,
    IReadOnlyList<ISignatureDatabase>? signatureDatabases = null, TimeProvider? timeProvider = null)
    : IComponentUpdater
{
    /// <summary>A signature database older than this is offered (and at start-up applied) as an update.</summary>
    public static readonly TimeSpan SignatureMaxAge = TimeSpan.FromHours(20);
    private readonly IReadOnlyList<ISignatureDatabase> _databases = signatureDatabases ?? [];
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    private static readonly TimeSpan LookupTimeout = TimeSpan.FromSeconds(15);

    /// <summary>"winget show" may refresh its source catalog first.</summary>
    private static readonly TimeSpan WingetLookupTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan UpdateTimeout = TimeSpan.FromMinutes(10);
    private const long MaxDownloadBytes = 300L * 1024 * 1024;

    /// <param name="ProgramFilesFolder">Folder under Program Files used by the package's own installer (also a winget install).</param>
    /// <param name="NuGetTool">Package id of a .NET global tool.</param>
    /// <param name="ManualHint">How to install or update a component Azura cannot install itself.</param>
    private sealed record Spec(string Id, string ExeName, string? GitHubRepo = null, string? WingetId = null, Regex? Asset = null,
        string? PyPiPackage = null, string? NpmPackage = null, string? ProgramFilesFolder = null, string? NuGetTool = null, string? ManualHint = null);

    public const string DevSkimPackage = "Microsoft.CST.DevSkim.CLI";
    public const string RetireJsPackage = "retire";

    /// <summary>Azura's own copy of Retire.js (same folder as ExecutableLocator.RetireJsHome in WebGuard.Detection).</summary>
    private static string RetireJsHome => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WebGuardInspector", "retire");

    /// <summary>Azura's copy of psalm.phar (same folder as ExecutableLocator.PsalmHome in WebGuard.Detection).</summary>
    private static string PsalmPhar => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WebGuardInspector", "psalm", "psalm.phar");

    private static readonly Spec[] Specs =
    [
        new("semgrep", "semgrep.exe", PyPiPackage: "semgrep"),
        new("gitleaks", "gitleaks.exe", "gitleaks/gitleaks", "Gitleaks.Gitleaks", GitleaksAsset()),
        new("osv-scanner", "osv-scanner.exe", "google/osv-scanner", "Google.OSVScanner", OsvAsset()),
        new("yara-x", "yr.exe", "VirusTotal/yara-x", "VirusTotal.YARA-X", YaraAsset()),
        new("clamav", "clamscan.exe", "Cisco-Talos/clamav", "Cisco.ClamAV", ProgramFilesFolder: "ClamAV"),
        new("devskim", "devskim.exe", NuGetTool: DevSkimPackage,
            ManualHint: "Install it with: dotnet tool install --global " + DevSkimPackage),
        new("codeql", "codeql.exe", "github/codeql-cli-binaries",
            ManualHint: "Download codeql-bundle-win64.tar.gz from github.com/github/codeql-action/releases and extract it to " +
                        @"%LOCALAPPDATA%\WebGuardInspector\codeql (free for open-source code and research; private code needs a GitHub Advanced Security licence)"),
        new("trivy-config", "trivy.exe", "aquasecurity/trivy", "AquaSecurity.Trivy",
            ManualHint: "Install it with: winget install AquaSecurity.Trivy"),
        new("psalm", "php.exe", "vimeo/psalm", Asset: PsalmAsset(),
            ManualHint: "Install PHP 8.2 or later (Herd, XAMPP, Laragon or winget install PHP.PHP.NTS.8.4), then run install-deps.ps1 -Psalm or Setup again"),
        new("retire-js", "node.exe", NpmPackage: RetireJsPackage,
            ManualHint: "Install Node.js (winget install OpenJS.NodeJS.LTS), then run install-deps.ps1 -RetireJs or Setup again"),
        new("claude-code", "claude.exe", NpmPackage: "@anthropic-ai/claude-code"),
    ];

    /// <summary>Components this service knows how to check.</summary>
    public static IReadOnlyCollection<string> KnownIds { get; } = Specs.Select(s => s.Id).ToArray();

    public async Task<IReadOnlyList<ComponentState>> CheckAsync(IReadOnlyList<InstalledComponent> installed, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(installed);
        var tasks = installed.Select(c => CheckOneAsync(c, cancellationToken));
        var states = await Task.WhenAll(tasks).ConfigureAwait(false);
        return [.. states, .. _databases.Select(CheckDatabase)];
    }

    private ComponentState CheckDatabase(ISignatureDatabase database)
    {
        var state = database.Inspect();
        var age = state.UpdatedUtc is { } at ? _time.GetUtcNow() - at : (TimeSpan?)null;
        var due = !state.Present || age is null || age > SignatureMaxAge;
        var source = state.UpdaterAvailable ? ComponentSource.SignatureUpdater : ComponentSource.Missing;
        var note = !state.UpdaterAvailable ? database.UpdaterMissingNote
            : !state.Present ? database.NotDownloadedNote
            : null;
        return new ComponentState(database.Id, database.Name, state.Present ? state.Description : null,
            state.UpdatedUtc?.ToString("yyyy-MM-dd HH:mm 'UTC'", System.Globalization.CultureInfo.InvariantCulture),
            null, source, state.UpdaterAvailable && due, note);
    }

    private async Task<ComponentState> CheckOneAsync(InstalledComponent component, CancellationToken cancellationToken)
    {
        var spec = Specs.FirstOrDefault(s => s.Id == component.Id);
        var source = DetectSource(component, spec);
        if (spec is null) return new ComponentState(component.Id, component.Name, component.Version, null, component.ExecutablePath, source, false, "Not checked.");
        string? latest = null;
        string? note = null;
        try
        {
            latest = await LatestVersionAsync(spec, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException && !cancellationToken.IsCancellationRequested)
        {
            note = "Latest version unknown: " + (ex is TaskCanceledException ? "no answer in time." : ex.Message);
        }
        // A disabled engine reports where it is but not its version; do not call that outdated.
        var newer = latest is not null && source != ComponentSource.Missing && component.Version is not null && AppVersion.IsNewer(latest, component.Version);
        // GitHub releases come first; the winget catalog follows a few days later. Only offer what winget can install.
        if (newer && source == ComponentSource.Winget && await WingetVersionAsync(spec, cancellationToken).ConfigureAwait(false) is { } inWinget &&
            !AppVersion.IsNewer(inWinget, component.Version ?? "0"))
        {
            newer = false;
            note = $"Version {latest} is out but winget still offers {inWinget}; the update appears here once winget publishes it (usually within a few days).";
        }
        note ??= source switch
        {
            ComponentSource.Missing => "Not installed. " + (spec.ManualHint is { } hint ? hint + "." : "Install it (see README) or set its path in Settings."),
            ComponentSource.Manual when newer => spec.ManualHint is { } hint ? "To update: " + hint + "." : "Installed outside Azura's known locations; update it the way you installed it.",
            _ when component.Version is null => "Version not checked while the engine is disabled in Settings.",
            _ => null,
        };
        if (component.Problem is { } problem && source is not (ComponentSource.Missing or ComponentSource.Manual))
        {
            var how = source switch
            {
                ComponentSource.Winget => "Repair reinstalls it with winget (Windows may ask for administrator permission).",
                ComponentSource.Pip => "Repair reinstalls it with pip.",
                ComponentSource.DotnetTool => "Repair reinstalls it with dotnet tool.",
                ComponentSource.NpmLocal => "Repair reinstalls it with npm in Azura's folder.",
                ComponentSource.GitHubFile => "Repair downloads it again from its official GitHub release (SHA-256 checked).",
                ComponentSource.Bundled => "Repair downloads it again from its official GitHub release (SHA-256 checked).",
                _ => "Reinstall it the way you installed it.",
            };
            return new ComponentState(component.Id, component.Name, component.Version, latest, component.ExecutablePath, source, false,
                problem + " " + how, NeedsRepair: true);
        }
        return new ComponentState(component.Id, component.Name, component.Version, latest, component.ExecutablePath, source, newer, note);
    }

    private async Task<string?> LatestVersionAsync(Spec spec, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(LookupTimeout);
        if (spec.GitHubRepo is not null)
        {
            using var doc = await GitHubReleaseAsync(spec.GitHubRepo, timeout.Token).ConfigureAwait(false);
            return Normalise(doc.RootElement.GetProperty("tag_name").GetString());
        }
        if (spec.PyPiPackage is not null)
        {
            using var doc = JsonDocument.Parse(await http.GetStringAsync(new Uri($"https://pypi.org/pypi/{spec.PyPiPackage}/json"), timeout.Token).ConfigureAwait(false));
            return Normalise(doc.RootElement.GetProperty("info").GetProperty("version").GetString());
        }
        if (spec.NuGetTool is not null)
        {
            using var doc = JsonDocument.Parse(await http.GetStringAsync(
                new Uri($"https://api.nuget.org/v3-flatcontainer/{spec.NuGetTool.ToLowerInvariant()}/index.json"), timeout.Token).ConfigureAwait(false));
            // The list is ordered oldest first and also holds pre-releases ("1.1.0-beta").
            return doc.RootElement.GetProperty("versions").EnumerateArray()
                .Select(v => v.GetString())
                .Where(v => v is not null && !v.Contains('-', StringComparison.Ordinal))
                .Select(Normalise)
                .LastOrDefault(v => v is not null);
        }
        if (spec.NpmPackage is not null)
        {
            using var doc = JsonDocument.Parse(await http.GetStringAsync(new Uri($"https://registry.npmjs.org/{spec.NpmPackage}/latest"), timeout.Token).ConfigureAwait(false));
            return Normalise(doc.RootElement.GetProperty("version").GetString());
        }
        return null;
    }

    public async Task<string> UpdateAsync(ComponentState component, IProgress<string>? progress, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(component);
        if (!component.CanUpdate) throw new InvalidOperationException($"No update to install for {component.Name}.");
        if (component.Source == ComponentSource.SignatureUpdater)
        {
            var database = _databases.FirstOrDefault(d => d.Id == component.Id) ?? throw new InvalidOperationException($"{component.Name} is not managed by Azura.");
            progress?.Report($"Updating {component.Name} with freshclam…");
            return await database.UpdateAsync(cancellationToken).ConfigureAwait(false);
        }
        var spec = Specs.FirstOrDefault(s => s.Id == component.Id) ?? throw new InvalidOperationException($"{component.Name} cannot be updated from Azura.");
        return component.Source switch
        {
            ComponentSource.Bundled => await UpdateBundledAsync(spec, component, progress, cancellationToken).ConfigureAwait(false),
            ComponentSource.Winget => await UpdateWithWingetAsync(spec, component, progress, cancellationToken).ConfigureAwait(false),
            ComponentSource.Pip => await UpdateWithPipAsync(spec, component, progress, cancellationToken).ConfigureAwait(false),
            ComponentSource.DotnetTool => await DotnetToolAsync(spec, component, ["update", "--global", spec.NuGetTool!], "updated", progress, cancellationToken).ConfigureAwait(false),
            ComponentSource.NpmLocal => await NpmLocalAsync(component, "latest", false, progress, cancellationToken).ConfigureAwait(false),
            ComponentSource.GitHubFile => await UpdateGitHubFileAsync(spec, component, progress, cancellationToken).ConfigureAwait(false),
            ComponentSource.ClaudeUpdater => await UpdateClaudeAsync(component, progress, cancellationToken).ConfigureAwait(false),
            _ => throw new InvalidOperationException($"{component.Name} was not installed by a method Azura can update."),
        };
    }

    /// <summary>
    /// Reinstalls a broken component the way it was installed: "winget install --force", "pip install --force-reinstall",
    /// or the bundled tool downloaded again from its GitHub release with the SHA-256 checked.
    /// </summary>
    public async Task<string> RepairAsync(ComponentState component, IProgress<string>? progress, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(component);
        var spec = Specs.FirstOrDefault(s => s.Id == component.Id) ?? throw new InvalidOperationException($"{component.Name} cannot be repaired from Azura.");
        switch (component.Source)
        {
            case ComponentSource.Bundled:
                await UpdateBundledAsync(spec, component, progress, cancellationToken).ConfigureAwait(false);
                return $"{component.Name} was downloaded again and replaced.";
            case ComponentSource.Winget when spec.WingetId is not null:
            {
                var winget = locateWinget() ?? throw new InvalidOperationException("winget was not found. Install \"App Installer\" from the Microsoft Store.");
                progress?.Report($"Reinstalling {component.Name} with winget… Windows may ask for administrator permission.");
                var result = await RunAsync(winget, ["install", "--id", spec.WingetId, "--exact", "--force", "--silent", "--accept-package-agreements",
                    "--accept-source-agreements", "--disable-interactivity"], Path.GetTempPath(), cancellationToken).ConfigureAwait(false);
                if (result.ExitCode != 0)
                    throw new InvalidOperationException($"winget could not reinstall {component.Name} (exit code {result.ExitCode}): {LastLine(result.StandardOutput + result.StandardError)}");
                return $"{component.Name} was reinstalled with winget.";
            }
            case ComponentSource.Pip when spec.PyPiPackage is not null:
            {
                var (python, prefix, user) = FindPythonFor(component.ExecutablePath!)
                                             ?? throw new InvalidOperationException($"The Python that owns {component.Name} was not found; run \"python -m pip install --force-reinstall {spec.PyPiPackage}\" yourself.");
                progress?.Report($"Reinstalling {spec.PyPiPackage} with pip…");
                string[] args = [.. prefix, "-m", "pip", "install", .. (user ? new[] { "--user" } : []), "--force-reinstall", "--no-deps",
                    "--disable-pip-version-check", spec.PyPiPackage];
                var result = await RunAsync(python, args, Path.GetTempPath(), cancellationToken).ConfigureAwait(false);
                if (result.ExitCode != 0)
                    throw new InvalidOperationException($"pip could not reinstall {component.Name} (exit code {result.ExitCode}): {LastLine(result.StandardError.Length > 0 ? result.StandardError : result.StandardOutput)}");
                return $"{component.Name} was reinstalled with pip.";
            }
            case ComponentSource.DotnetTool when spec.NuGetTool is not null:
                await DotnetToolAsync(spec, component, ["uninstall", "--global", spec.NuGetTool], "removed", progress, cancellationToken).ConfigureAwait(false);
                return await DotnetToolAsync(spec, component, ["install", "--global", spec.NuGetTool], "reinstalled", progress, cancellationToken).ConfigureAwait(false);
            case ComponentSource.NpmLocal:
                return await NpmLocalAsync(component, component.InstalledVersion ?? "latest", true, progress, cancellationToken).ConfigureAwait(false);
            case ComponentSource.GitHubFile:
                await UpdateGitHubFileAsync(spec, component, progress, cancellationToken).ConfigureAwait(false);
                return $"{component.Name} was downloaded again and replaced.";
            default:
                throw new InvalidOperationException($"{component.Name} was not installed by a method Azura can repair; reinstall it by hand.");
        }
    }

    // ---- Bundled exe ---------------------------------------------------------------------------------------------

    private async Task<string> UpdateBundledAsync(Spec spec, ComponentState component, IProgress<string>? progress, CancellationToken cancellationToken)
    {
        var target = component.ExecutablePath ?? throw new InvalidOperationException("The executable path is unknown.");
        var (name, bytes) = await DownloadReleaseAssetAsync(spec, component, progress, cancellationToken).ConfigureAwait(false);

        byte[] exe;
        if (name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
        {
            using var zip = new ZipArchive(new MemoryStream(bytes), ZipArchiveMode.Read);
            var entry = zip.Entries.FirstOrDefault(e => e.Name.Equals(spec.ExeName, StringComparison.OrdinalIgnoreCase))
                        ?? throw new InvalidOperationException($"{spec.ExeName} was not found in {name}.");
            using var ms = new MemoryStream();
            await using (var s = entry.Open()) await s.CopyToAsync(ms, cancellationToken).ConfigureAwait(false);
            exe = ms.ToArray();
        }
        else
        {
            exe = bytes;
        }

        progress?.Report($"Replacing {Path.GetFileName(target)}…");
        var staged = target + ".new";
        try
        {
            await File.WriteAllBytesAsync(staged, exe, cancellationToken).ConfigureAwait(false);
            var backup = target + ".old";
            File.Copy(target, backup, overwrite: true);
            File.Move(staged, target, overwrite: true);
            File.Delete(backup);
        }
        catch (UnauthorizedAccessException)
        {
            if (File.Exists(staged)) File.Delete(staged);
            throw new InvalidOperationException("The app folder is read-only (installed for all users). Run Azura once as administrator to update, " +
                                                "or install the tool with winget and Azura will use that copy.");
        }
        var version = await RunAsync(target, ["--version"], Path.GetDirectoryName(target)!, cancellationToken).ConfigureAwait(false);
        return $"{component.Name} updated: {FirstLine(version.StandardOutput)}";
    }

    /// <summary>Psalm: psalm.phar from the latest release replaces Azura's copy (php.exe, the component's executable, is not touched).</summary>
    private async Task<string> UpdateGitHubFileAsync(Spec spec, ComponentState component, IProgress<string>? progress, CancellationToken cancellationToken)
    {
        var (_, bytes) = await DownloadReleaseAssetAsync(spec, component, progress, cancellationToken).ConfigureAwait(false);
        var target = PsalmPhar;
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        var staged = target + ".new";
        await File.WriteAllBytesAsync(staged, bytes, cancellationToken).ConfigureAwait(false);
        File.Move(staged, target, overwrite: true);
        return $"{component.Name} updated to the latest release.";
    }

    private async Task<(string Name, byte[] Bytes)> DownloadReleaseAssetAsync(Spec spec, ComponentState component, IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        progress?.Report($"Looking up the {component.Name} release on GitHub…");
        using var release = await GitHubReleaseAsync(spec.GitHubRepo!, cancellationToken).ConfigureAwait(false);
        var asset = release.RootElement.GetProperty("assets").EnumerateArray()
            .FirstOrDefault(a => spec.Asset!.IsMatch(a.GetProperty("name").GetString() ?? string.Empty));
        if (asset.ValueKind != JsonValueKind.Object) throw new InvalidOperationException($"The latest {component.Name} release has no Windows x64 download.");
        var name = asset.GetProperty("name").GetString()!;
        var url = new Uri(asset.GetProperty("browser_download_url").GetString()!);
        if (!IsReleaseDownload(url, spec.GitHubRepo!)) throw new InvalidOperationException("The download URL is not an official release asset.");
        var digest = asset.TryGetProperty("digest", out var d) && d.GetString() is { } dg && dg.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase)
            ? dg["sha256:".Length..].ToLowerInvariant()
            : throw new InvalidOperationException("GitHub published no SHA-256 for this download, so it is not installed automatically.");

        progress?.Report($"Downloading {name}…");
        var bytes = await DownloadAsync(url, cancellationToken).ConfigureAwait(false);
        var actual = Convert.ToHexStringLower(SHA256.HashData(bytes));
        if (actual != digest) throw new InvalidOperationException($"The download does not match GitHub's SHA-256 (expected {digest}, got {actual}); nothing was changed.");
        return (name, bytes);
    }

    private async Task<byte[]> DownloadAsync(Uri url, CancellationToken cancellationToken)
    {
        using var response = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentLength > MaxDownloadBytes) throw new InvalidOperationException("The download is unexpectedly large.");
        var bytes = await response.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
        return bytes.Length > MaxDownloadBytes ? throw new InvalidOperationException("The download is unexpectedly large.") : bytes;
    }

    // ---- winget, pip, claude update ------------------------------------------------------------------------------

    private async Task<string> UpdateWithWingetAsync(Spec spec, ComponentState component, IProgress<string>? progress, CancellationToken cancellationToken)
    {
        var winget = locateWinget() ?? throw new InvalidOperationException("winget was not found. Install \"App Installer\" from the Microsoft Store.");
        progress?.Report($"winget upgrade {spec.WingetId}…");
        var result = await RunAsync(winget, ["upgrade", "--id", spec.WingetId!, "--exact", "--silent", "--accept-package-agreements",
            "--accept-source-agreements", "--disable-interactivity"], Path.GetTempPath(), cancellationToken).ConfigureAwait(false);
        if (result.ExitCode == WingetNoNewerVersion)
            return $"winget does not offer a newer {component.Name} yet (the new release is not in the winget catalog). Try again in a few days.";
        if (result.ExitCode != 0)
            throw new InvalidOperationException($"winget could not update {component.Name} (exit code {result.ExitCode}): {LastLine(result.StandardOutput + result.StandardError)}");
        return $"{component.Name} updated with winget.";
    }

    /// <summary>APPINSTALLER_CLI_ERROR_UPDATE_NOT_APPLICABLE (0x8A15002B): the catalog has no newer version.</summary>
    private const int WingetNoNewerVersion = unchecked((int)0x8A15002B);

    /// <summary>Version the winget catalog offers for the package, or null when winget is missing or does not answer.</summary>
    private async Task<string?> WingetVersionAsync(Spec spec, CancellationToken cancellationToken)
    {
        if (spec.WingetId is null || locateWinget() is not { } winget) return null;
        try
        {
            var result = await runner.RunAsync(new ProcessRunRequest(winget,
                ["show", "--id", spec.WingetId, "--exact", "--accept-source-agreements", "--disable-interactivity"],
                Path.GetTempPath(), WingetLookupTimeout, 256 * 1024), cancellationToken).ConfigureAwait(false);
            if (result.ExitCode != 0 || result.TimedOut) return null;
            var line = result.StandardOutput.Split('\n').Select(l => l.Trim())
                .FirstOrDefault(l => l.StartsWith("Version:", StringComparison.OrdinalIgnoreCase));
            return line is null ? null : Normalise(line["Version:".Length..].Trim());
        }
        catch (Exception ex) when (ex is IOException or System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            return null;
        }
    }

    private async Task<string> UpdateWithPipAsync(Spec spec, ComponentState component, IProgress<string>? progress, CancellationToken cancellationToken)
    {
        var (python, prefix, user) = FindPythonFor(component.ExecutablePath!)
                                     ?? throw new InvalidOperationException("The Python that owns Semgrep was not found; run \"python -m pip install --upgrade semgrep\" yourself.");
        progress?.Report($"pip install --upgrade {spec.PyPiPackage}…");
        string[] args = [.. prefix, "-m", "pip", "install", .. (user ? new[] { "--user" } : []), "--upgrade", "--disable-pip-version-check", spec.PyPiPackage!];
        var result = await RunAsync(python, args, Path.GetTempPath(), cancellationToken).ConfigureAwait(false);
        if (result.ExitCode != 0)
            throw new InvalidOperationException($"pip could not update {component.Name} (exit code {result.ExitCode}): {LastLine(result.StandardError.Length > 0 ? result.StandardError : result.StandardOutput)}");
        return $"{component.Name} updated with pip.";
    }

    private async Task<string> DotnetToolAsync(Spec spec, ComponentState component, string[] args, string done, IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        var dotnet = FindDotnet() ?? throw new InvalidOperationException($"dotnet was not found; run \"dotnet tool {string.Join(' ', args)}\" yourself.");
        progress?.Report($"dotnet tool {args[0]} {spec.NuGetTool}…");
        var result = await RunAsync(dotnet, ["tool", .. args], Path.GetTempPath(), cancellationToken).ConfigureAwait(false);
        if (result.ExitCode != 0)
            throw new InvalidOperationException($"dotnet tool {args[0]} failed for {component.Name} (exit code {result.ExitCode}): {LastLine(result.StandardError.Length > 0 ? result.StandardError : result.StandardOutput)}");
        return $"{component.Name} {done} with dotnet tool.";
    }

    /// <summary>
    /// Installs Retire.js into Azura's own folder with the npm that comes with node.exe (npm-cli.js, never npm.cmd).
    /// Install scripts are not run; Retire.js has none.
    /// </summary>
    private async Task<string> NpmLocalAsync(ComponentState component, string version, bool force, IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        var node = component.ExecutablePath ?? throw new InvalidOperationException("node.exe was not found. Install Node.js first.");
        var npm = Path.Combine(Path.GetDirectoryName(node)!, "node_modules", "npm", "bin", "npm-cli.js");
        if (!File.Exists(npm)) throw new InvalidOperationException($"npm was not found next to {node}. Reinstall Node.js.");
        var home = RetireJsHome;
        Directory.CreateDirectory(home);
        progress?.Report($"npm install {RetireJsPackage}@{version}…");
        string[] args = [npm, "install", "--prefix", home, "--ignore-scripts", "--no-fund", "--no-audit", .. (force ? new[] { "--force" } : []),
            $"{RetireJsPackage}@{version}"];
        var result = await RunAsync(node, args, home, cancellationToken).ConfigureAwait(false);
        if (result.ExitCode != 0)
            throw new InvalidOperationException($"npm could not install {component.Name} (exit code {result.ExitCode}): {LastLine(result.StandardError.Length > 0 ? result.StandardError : result.StandardOutput)}");
        return $"{component.Name} {(force ? "reinstalled" : "updated")} with npm.";
    }

    /// <summary>dotnet.exe from DOTNET_ROOT, Program Files or PATH (absolute paths only).</summary>
    internal static string? FindDotnet()
    {
        var candidates = new List<string?>
        {
            Environment.GetEnvironmentVariable("DOTNET_ROOT"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet"),
        };
        candidates.AddRange((Environment.GetEnvironmentVariable("PATH") ?? string.Empty).Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
        return candidates
            .Where(d => !string.IsNullOrWhiteSpace(d) && Path.IsPathFullyQualified(d!))
            .Select(d => Path.Combine(d!, OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet"))
            .FirstOrDefault(File.Exists);
    }

    private async Task<string> UpdateClaudeAsync(ComponentState component, IProgress<string>? progress, CancellationToken cancellationToken)
    {
        progress?.Report("claude update…");
        var result = await RunAsync(component.ExecutablePath!, ["update"], Path.GetTempPath(), cancellationToken).ConfigureAwait(false);
        if (result.ExitCode != 0)
            throw new InvalidOperationException($"claude update failed (exit code {result.ExitCode}): {LastLine(result.StandardOutput + result.StandardError)}");
        return "Claude Code: " + LastLine(result.StandardOutput);
    }

    /// <summary>
    /// The Python whose Scripts folder holds semgrep.exe: "…\Python313\Scripts" next to python.exe (machine install), or a
    /// per-user "%APPDATA%\Python\Python313\Scripts" whose interpreter lives under %LOCALAPPDATA%\Programs\Python or is
    /// reached through the py launcher (pip then needs --user).
    /// </summary>
    internal static (string Exe, string[] Prefix, bool User)? FindPythonFor(string semgrepPath)
    {
        var scripts = Path.GetDirectoryName(semgrepPath);
        // A virtual environment (such as Azura's own for Semgrep) keeps python.exe next to the scripts.
        if (scripts is not null && File.Exists(Path.Combine(scripts, "python.exe")) && File.Exists(Path.Combine(Path.GetDirectoryName(scripts)!, "pyvenv.cfg")))
            return (Path.Combine(scripts, "python.exe"), [], false);
        var home = scripts is null ? null : Path.GetDirectoryName(scripts);
        if (home is null) return null;
        var inPlace = Path.Combine(home, "python.exe");
        if (File.Exists(inPlace)) return (inPlace, [], false);

        var version = Path.GetFileName(home);   // e.g. Python313
        var m = PythonFolder().Match(version);
        if (!m.Success) return null;
        foreach (var root in new[]
                 {
                     Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "Python"),
                     Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                 })
        {
            var candidate = Path.Combine(root, version, "python.exe");
            if (File.Exists(candidate)) return (candidate, [], true);
        }
        var py = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "py.exe");
        return File.Exists(py) ? (py, [$"-{m.Groups[1].Value}.{m.Groups[2].Value}"], true) : null;
    }

    // ---- Helpers -------------------------------------------------------------------------------------------------

    private ComponentSource DetectSource(InstalledComponent component, Spec? spec)
    {
        var path = component.ExecutablePath;
        if (string.IsNullOrEmpty(path) || !File.Exists(path)) return ComponentSource.Missing;
        if (component.Id == "claude-code") return ComponentSource.ClaudeUpdater;
        if (component.Id == "retire-js")
            return File.Exists(Path.Combine(RetireJsHome, "node_modules", "retire", "lib", "cli.js"))
                ? ComponentSource.NpmLocal
                : ComponentSource.Missing;
        // Psalm runs with whatever PHP is installed; what Azura manages is its own psalm.phar.
        if (component.Id == "psalm") return File.Exists(PsalmPhar) ? ComponentSource.GitHubFile : ComponentSource.Missing;
        if (spec is { NuGetTool: not null } && path.Contains(@"\.dotnet\tools\", StringComparison.OrdinalIgnoreCase)) return ComponentSource.DotnetTool;
        if (spec is { Asset: not null } && IsUnder(path, bundledToolsFolder)) return ComponentSource.Bundled;
        if (spec is { WingetId: not null } && path.Contains(@"\Microsoft\WinGet\", StringComparison.OrdinalIgnoreCase)) return ComponentSource.Winget;
        if (spec is { WingetId: not null, ProgramFilesFolder: { } folder } &&
            (IsUnder(path, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), folder)) ||
             IsUnder(path, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", folder))))
            return ComponentSource.Winget;
        if (spec is { PyPiPackage: not null } && path.Contains(@"\Scripts\", StringComparison.OrdinalIgnoreCase) &&
            path.Contains(@"\Python", StringComparison.OrdinalIgnoreCase)) return ComponentSource.Pip;
        return ComponentSource.Manual;
    }

    private static bool IsUnder(string path, string folder) =>
        Path.GetFullPath(path).StartsWith(Path.GetFullPath(folder).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);

    private async Task<JsonDocument> GitHubReleaseAsync(string repo, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, $"https://api.github.com/repos/{repo}/releases/latest");
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        using var response = await http.SendAsync(request, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false));
    }

    internal static bool IsReleaseDownload(Uri url, string repo) =>
        url.Scheme == Uri.UriSchemeHttps && url.Host.Equals("github.com", StringComparison.OrdinalIgnoreCase) &&
        url.AbsolutePath.StartsWith($"/{repo}/releases/download/", StringComparison.OrdinalIgnoreCase);

    private Task<ProcessRunResult> RunAsync(string exe, IReadOnlyList<string> args, string workingDirectory, CancellationToken cancellationToken) =>
        runner.RunAsync(new ProcessRunRequest(exe, args, workingDirectory, UpdateTimeout, 1024 * 1024), cancellationToken);

    /// <summary>"v8.30.1", "8.30.1" or a tag such as "clamav-1.5.4" → "8.30.1" / "1.5.4".</summary>
    private static string? Normalise(string? version)
    {
        if (AppVersion.Parse(version) is { } v) return $"{v.Major}.{v.Minor}.{v.Build}";
        return version is not null && NumericVersion().Match(version) is { Success: true } m && AppVersion.Parse(m.Value) is { } w
            ? $"{w.Major}.{w.Minor}.{w.Build}"
            : null;
    }

    private static string FirstLine(string text) => text.Trim().Split('\n')[0].Trim();

    private static string LastLine(string text)
    {
        var lines = text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return lines.Length == 0 ? "(no output)" : lines[^1];
    }

    [GeneratedRegex(@"^gitleaks_[\d.]+_windows_x64\.zip$", RegexOptions.IgnoreCase)]
    private static partial Regex GitleaksAsset();

    [GeneratedRegex(@"^osv-scanner_windows_amd64\.exe$", RegexOptions.IgnoreCase)]
    private static partial Regex OsvAsset();

    [GeneratedRegex(@"^yara-x-v[\d.]+-x86_64-pc-windows-msvc\.zip$", RegexOptions.IgnoreCase)]
    private static partial Regex YaraAsset();

    [GeneratedRegex(@"^psalm\.phar$", RegexOptions.IgnoreCase)]
    private static partial Regex PsalmAsset();

    [GeneratedRegex(@"^Python(\d)(\d+)$", RegexOptions.IgnoreCase)]
    private static partial Regex PythonFolder();

    [GeneratedRegex(@"\d+\.\d+(\.\d+)?")]
    private static partial Regex NumericVersion();
}
