using System.Collections.ObjectModel;
using System.Windows.Input;
using WebGuard.Core;
using WebGuard.Core.Scanning;
using WebGuard.Presentation.Mvvm;
using WebGuard.Presentation.Services;

namespace WebGuard.Presentation.ViewModels;

public sealed class NavItemViewModel(PageKey key, string title, string glyph, string? phase = null) : ObservableObject
{
    private int _badge;

    public PageKey Key { get; } = key;
    public string Title { get; } = title;

    /// <summary>Segoe Fluent Icons / MDL2 code point.</summary>
    public string Glyph { get; } = glyph;

    /// <summary>"Phase 3" style tag for features that are still interface-only.</summary>
    public string? Phase { get; } = phase;
    public bool HasPhase => Phase is not null;

    public int Badge
    {
        get => _badge;
        set { if (SetProperty(ref _badge, value)) OnPropertyChanged(nameof(HasBadge)); }
    }

    public bool HasBadge => Badge > 0;
}

public sealed class ShellViewModel : ObservableObject, IDisposable
{
    private readonly Dictionary<PageKey, PageViewModel> _pages;
    private readonly SettingsService _settings;
    private readonly IThemeService _theme;
    private NavItemViewModel? _selectedNav;
    private PageViewModel _currentPage;

    public ShellViewModel(
        ScanWorkspaceViewModel workspace,
        OverviewViewModel overview,
        LocalScannerViewModel scanner,
        FindingsViewModel findings,
        FixingViewModel fixing,
        AiAnalystViewModel ai,
        SecondBrainViewModel secondBrain,
        IntelligenceViewModel intelligence,
        ScanHistoryViewModel history,
        SettingsViewModel settingsPage,
        EngineCatalogViewModel engines,
        SettingsService settings,
        IThemeService theme,
        SetupWizardViewModel? setup = null,
        Core.AI.ILocalAiLauncher? localAi = null)
    {
        _localAi = localAi;
        StartLocalAiCommand = new AsyncRelayCommand(() => StartLocalAiAsync(manual: true), () => CanStartLocalAi);
        ArgumentNullException.ThrowIfNull(workspace);
        ArgumentNullException.ThrowIfNull(settingsPage);
        Workspace = workspace;
        Engines = engines;
        _settings = settings;
        _theme = theme;
        _pages = new PageViewModel[] { overview, scanner, findings, fixing, ai, secondBrain, intelligence, history, settingsPage }
            .ToDictionary(p => p.Key);

        NavItems =
        [
            new(PageKey.Overview, "Overview", ""),
            new(PageKey.LocalScanner, "Local Scanner", ""),
            new(PageKey.Findings, "Findings", ""),
            new(PageKey.Fixing, "Fixing", ""),
            new(PageKey.AiAnalyst, "AI Analyst", ""),
            new(PageKey.SecondBrain, "Second Brain", ""),
            new(PageKey.Intelligence, "Intelligence", ""),
            new(PageKey.ScanHistory, "Scan History", ""),
            new(PageKey.Settings, "Settings", ""),
        ];

        _currentPage = overview;
        _selectedNav = NavItems[0];
        NavigateCommand = new RelayCommand<object>(p => { if (p is PageKey k) Navigate(k); else if (p is string s && Enum.TryParse<PageKey>(s, out var key)) Navigate(key); });
        ToggleThemeCommand = new RelayCommand(ToggleTheme);

        workspace.ScanCompleted += async (_, report) => await OnScanCompletedAsync(report, findings, history).ConfigureAwait(true);
        workspace.ScanStarted += (_, _) =>
        {
            findings.Clear();
            NavItems.First(n => n.Key == PageKey.Findings).Badge = 0;
        };
        workspace.PropertyChanged += (_, e) =>
        {
            // A canceled or failed scan loads nothing: leave the "Scanning…" state.
            if (e.PropertyName == nameof(ScanWorkspaceViewModel.IsScanning) && !workspace.IsScanning) findings.IsScanInProgress = false;
            if (e.PropertyName is nameof(ScanWorkspaceViewModel.IsScanning) or nameof(ScanWorkspaceViewModel.StatusMessage))
                OnPropertyChanged(nameof(EngineStateText));
        };
        settingsPage.Saved += async (_, _) =>
        {
            OnPropertyChanged(nameof(CanStartLocalAi));
            StartLocalAiCommand.RaiseCanExecuteChanged();
            scanner.RefreshPolicy();
            // Intelligence statuses are instant; engine statuses run a version probe per CLI tool, so they go last.
            await intelligence.RefreshAsync().ConfigureAwait(true);
            await ai.RefreshAsync().ConfigureAwait(true);
            await fixing.RefreshAsync().ConfigureAwait(true);
            await secondBrain.RefreshAsync().ConfigureAwait(true);
            await Engines.RefreshAsync().ConfigureAwait(true);
        };
        settings.Changed += (_, _) => OnPropertyChanged(nameof(IsDarkTheme));
        About = settingsPage.About;
        OpenUpdateCommand = new RelayCommand(() => Navigate(PageKey.Settings));

        Setup = setup;
        if (setup is not null)
        {
            setup.Completed += async (_, _) =>
            {
                OnPropertyChanged(nameof(IsSetupRequired));
                settingsPage.Reload();
                _theme.Apply(_settings.Current.Theme);
                OnPropertyChanged(nameof(IsDarkTheme));
                scanner.RefreshPolicy();
                await intelligence.RefreshAsync().ConfigureAwait(true);
                await ai.RefreshAsync().ConfigureAwait(true);
                await fixing.RefreshAsync().ConfigureAwait(true);
                await secondBrain.RefreshAsync().ConfigureAwait(true);
                await Engines.RefreshAsync().ConfigureAwait(true);
                await CheckForUpdatesOnStartupAsync().ConfigureAwait(true);
            };
            settingsPage.SetupRequested += (_, _) =>
            {
                _settings.Update(s => s with { SetupCompleted = false });
                setup.Reset();
                OnPropertyChanged(nameof(IsSetupRequired));
            };
        }
    }

    /// <summary>Updates/About (shared with the Settings page); the top bar shows its update notice.</summary>
    public AboutViewModel? About { get; }
    public ICommand OpenUpdateCommand { get; }

    /// <summary>First-run setup wizard; null when the host does not use one (tests).</summary>
    public SetupWizardViewModel? Setup { get; }

    /// <summary>The wizard covers the whole window until it is finished.</summary>
    public bool IsSetupRequired => Setup is not null && !_settings.Current.SetupCompleted;

    public string AppName => AppInfo.Name;
    public string AppBrand => AppInfo.Brand;
    public string AppProduct => AppInfo.Product;
    public string AppTagline => AppInfo.Tagline;
    public string VersionText => "v" + AppInfo.Version;
    public ScanWorkspaceViewModel Workspace { get; }
    public EngineCatalogViewModel Engines { get; }
    public ObservableCollection<NavItemViewModel> NavItems { get; }
    public ICommand NavigateCommand { get; }
    public ICommand ToggleThemeCommand { get; }

    public bool IsDarkTheme => _theme.Current == AppTheme.Dark;
    public string EngineStateText => Workspace.IsScanning ? "Scanning…" : "Ready";

    private readonly Core.AI.ILocalAiLauncher? _localAi;
    private string _localAiStatusText = string.Empty;
    private bool _isStartingLocalAi;

    /// <summary>Starts LM Studio and loads the model on request (the sidebar's "Start local AI").</summary>
    public AsyncRelayCommand StartLocalAiCommand { get; }

    /// <summary>What the local AI start did, shown in the sidebar status card; empty when nothing was attempted.</summary>
    public string LocalAiStatusText
    {
        get => _localAiStatusText;
        private set { if (SetProperty(ref _localAiStatusText, value)) OnPropertyChanged(nameof(HasLocalAiStatus)); }
    }

    public bool HasLocalAiStatus => LocalAiStatusText.Length > 0;

    public bool IsStartingLocalAi
    {
        get => _isStartingLocalAi;
        private set
        {
            if (!SetProperty(ref _isStartingLocalAi, value)) return;
            OnPropertyChanged(nameof(CanStartLocalAi));
            StartLocalAiCommand.RaiseCanExecuteChanged();
        }
    }

    /// <summary>LM Studio's CLI is installed, AI analysis is on and the endpoint is LM Studio's.</summary>
    public bool CanStartLocalAi => _localAi is { IsAvailable: true } && _settings.Current is { AiEnabled: true, UsesLmStudio: true } && !IsStartingLocalAi;

    /// <summary>
    /// Starts LM Studio's server and loads the model in the background, then refreshes the AI Analyst and Fixing statuses.
    /// At launch only when enabled in Settings and the first-run setup is done; never blocks the window.
    /// </summary>
    internal async Task StartLocalAiAsync(bool manual)
    {
        var s = _settings.Current;
        if (!CanStartLocalAi || (!manual && (!s.LocalAiAutoStart || IsSetupRequired))) return;
        IsStartingLocalAi = true;
        LocalAiStatusText = "Starting local AI…";
        var progress = new Progress<string>(m => LocalAiStatusText = m);
        try
        {
            var options = new Core.AI.LocalAiStartup(s.AiModel, s.LocalAiGpuOffload, s.LocalAiContextLength);
            var result = await Task.Run(() => _localAi!.EnsureRunningAsync(options, progress, CancellationToken.None)).ConfigureAwait(true);
            LocalAiStatusText = result.Message;
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            LocalAiStatusText = "Local AI did not start: " + ex.Message;
        }
        finally
        {
            IsStartingLocalAi = false;
        }
        await Page<AiAnalystViewModel>().RefreshAsync().ConfigureAwait(true);
        await Page<FixingViewModel>().RefreshAsync().ConfigureAwait(true);
    }

    public NavItemViewModel? SelectedNav
    {
        get => _selectedNav;
        set
        {
            if (value is null || !SetProperty(ref _selectedNav, value)) return;
            CurrentPage = _pages[value.Key];
        }
    }

    public PageViewModel CurrentPage
    {
        get => _currentPage;
        private set => SetProperty(ref _currentPage, value);
    }

    public T Page<T>() where T : PageViewModel => _pages.Values.OfType<T>().Single();

    public void Navigate(PageKey key) => SelectedNav = NavItems.First(n => n.Key == key);

    public async Task InitializeAsync()
    {
        _theme.Apply(_settings.Current.Theme);
        OnPropertyChanged(nameof(IsDarkTheme));
        // In the background: loading a large model takes minutes and must not hold up the window.
        _ = StartLocalAiAsync(manual: false);
        // Started together: engine statuses probe each CLI tool's version and must not hold up the others.
        await Task.WhenAll(
            Engines.RefreshAsync(),
            Page<AiAnalystViewModel>().RefreshAsync(),
            Page<FixingViewModel>().RefreshAsync(),
            Page<SecondBrainViewModel>().RefreshAsync(),
            Page<IntelligenceViewModel>().RefreshAsync(),
            Page<ScanHistoryViewModel>().RefreshAsync(),
            Workspace.LoadLastScanAsync()).ConfigureAwait(true);
        if (About is not null)
        {
            await About.RefreshComponentsAsync().ConfigureAwait(true);
            // Not during first-run setup: the person has not yet decided whether update checks are allowed.
            if (!IsSetupRequired) await CheckForUpdatesOnStartupAsync().ConfigureAwait(true);
        }
    }

    /// <summary>Daily app update check, then the component check; offers to open Settings → Components when needed.</summary>
    private async Task CheckForUpdatesOnStartupAsync()
    {
        if (About is null || !await About.CheckOnStartupAsync().ConfigureAwait(true)) return;
        var settingsPage = Page<SettingsViewModel>();
        if (settingsPage.Components is { } components && await components.CheckOnStartupAsync().ConfigureAwait(true))
        {
            Navigate(PageKey.Settings);
            settingsPage.ShowComponents();
        }
    }

    public void Dispose()
    {
        Workspace.Dispose();
        Page<FindingsViewModel>().Dispose();
        Page<FixingViewModel>().Dispose();
    }

    private async Task OnScanCompletedAsync(ScanReport report, FindingsViewModel findings, ScanHistoryViewModel history)
    {
        findings.Load(report);
        NavItems.First(n => n.Key == PageKey.Findings).Badge = report.Findings.Count;
        await history.RefreshAsync().ConfigureAwait(true);
        await Page<SecondBrainViewModel>().RefreshAsync().ConfigureAwait(true);
    }

    private void ToggleTheme()
    {
        var next = _theme.Current == AppTheme.Dark ? AppTheme.Light : AppTheme.Dark;
        _theme.Apply(next);
        _settings.Update(s => s with { Theme = next });
        OnPropertyChanged(nameof(IsDarkTheme));
    }
}
