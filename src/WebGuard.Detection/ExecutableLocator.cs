namespace WebGuard.Detection;

/// <summary>
/// Finds an engine executable when none is configured. Only fully qualified PATH entries and well-known install
/// folders are searched, only .exe files are accepted on Windows (no .cmd/.bat), and the result is an absolute path.
/// </summary>
public static class ExecutableLocator
{
    public static string? Find(IEnumerable<string> names, IEnumerable<string>? searchDirectories = null)
    {
        ArgumentNullException.ThrowIfNull(names);
        var fileNames = names
            .Select(n => OperatingSystem.IsWindows() && !n.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? n + ".exe" : n)
            .ToArray();

        foreach (var directory in searchDirectories ?? DefaultSearchDirectories())
        {
            if (string.IsNullOrWhiteSpace(directory) || !Path.IsPathFullyQualified(directory)) continue;
            foreach (var name in fileNames)
            {
                var candidate = Path.Combine(directory, name);
                if (File.Exists(candidate)) return Path.GetFullPath(candidate);
            }
        }
        return null;
    }

    /// <summary>
    /// Azura's own Python environment for Semgrep (%LOCALAPPDATA%\WebGuardInspector\python\semgrep). Isolated, so
    /// packages other programs add to the shared Python (e.g. a newer "mcp") cannot break Semgrep.
    /// </summary>
    public static string SemgrepEnvironment => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WebGuardInspector", "python", "semgrep");

    /// <summary>Where Azura looks for the CodeQL bundle (extracted, it holds codeql\codeql.exe and the query packs).</summary>
    public static string CodeQlHome => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WebGuardInspector", "codeql");

    /// <summary>Azura's copy of Psalm (psalm.phar from the official GitHub release, SHA-256 checked) and its php.ini.</summary>
    public static string PsalmHome => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WebGuardInspector", "psalm");

    /// <summary>Azura's own copy of Retire.js (npm install --prefix) and its vulnerability data file.</summary>
    public static string RetireJsHome => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WebGuardInspector", "retire");

    public static IEnumerable<string> DefaultSearchDirectories()
    {
        // First: tools in Azura's own isolated environments win over copies in shared installations.
        yield return Path.Combine(SemgrepEnvironment, "Scripts");
        yield return Path.Combine(CodeQlHome, "codeql");
        yield return CodeQlHome;

        // The persisted User/Machine PATH is read as well, so a tool installed while the app is running
        // (e.g. winget adds its package folder to the User PATH) is found without restarting.
        var paths = new List<string?> { Environment.GetEnvironmentVariable("PATH") };
        if (OperatingSystem.IsWindows())
        {
            paths.Add(Environment.GetEnvironmentVariable("PATH", EnvironmentVariableTarget.User));
            paths.Add(Environment.GetEnvironmentVariable("PATH", EnvironmentVariableTarget.Machine));
        }
        foreach (var path in paths)
        {
            foreach (var entry in (path ?? string.Empty).Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                yield return Environment.ExpandEnvironmentVariables(entry.Trim('"'));
        }

        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        yield return Path.Combine(local, "Microsoft", "WinGet", "Links");
        yield return Path.Combine(home, "scoop", "shims");
        yield return Path.Combine(home, "go", "bin");
        yield return Path.Combine(home, ".cargo", "bin");
        yield return Path.Combine(home, ".local", "bin");
        yield return Path.Combine(home, ".dotnet", "tools");   // .NET global tools (DevSkim)

        // "pip install --user" (e.g. Semgrep) puts scripts under %APPDATA%\Python\PythonXY\Scripts, which is often not on PATH.
        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        foreach (var pythonRoot in new[] { Path.Combine(appData, "Python"), Path.Combine(local, "Programs", "Python") })
        {
            if (!Directory.Exists(pythonRoot)) continue;
            foreach (var version in Directory.EnumerateDirectories(pythonRoot, "Python3*").OrderDescending(StringComparer.OrdinalIgnoreCase))
                yield return Path.Combine(version, "Scripts");
        }
        yield return Path.Combine(programFiles, "ClamAV");   // ClamAV's MSI (winget Cisco.ClamAV)
        yield return Path.Combine(programFiles, "nodejs");   // Node.js MSI (winget OpenJS.NodeJS.LTS), runs Retire.js
        foreach (var php in PhpFolders(home)) yield return php;   // PHP for Psalm
        yield return Path.Combine(programFiles, "WebGuardInspector", "tools");
        yield return Path.Combine(AppContext.BaseDirectory, "tools");
    }

    /// <summary>
    /// PHP of the usual Windows PHP stacks, newest first: Laravel Herd (its PATH entry holds only php.bat), Laragon and
    /// XAMPP. A php.exe on PATH or from winget (Links) is found before these.
    /// </summary>
    private static IEnumerable<string> PhpFolders(string home)
    {
        var drive = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows)) ?? @"C:\";
        foreach (var (root, pattern) in new[]
                 {
                     (Path.Combine(home, ".config", "herd", "bin"), "php*"),
                     (Path.Combine(drive, "laragon", "bin", "php"), "php-*"),
                 })
        {
            if (!Directory.Exists(root)) continue;
            foreach (var folder in Directory.EnumerateDirectories(root, pattern).OrderDescending(StringComparer.OrdinalIgnoreCase))
                yield return folder;
        }
        yield return Path.Combine(drive, "xampp", "php");
    }
}
