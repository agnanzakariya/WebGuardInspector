<#
.SYNOPSIS
  Installs the optional dependencies of Azura - WebGuard Inspector. Run by Setup for the components the user ticked;
  can also be run by hand later (e.g. from the Start Menu folder of the app).
.DESCRIPTION
  Gitleaks, OSV-Scanner and YARA-X ship inside the app (tools\), so they are not installed here.
  Everything is installed for the current user only (no administrator rights needed):
    -Semgrep     Python 3 (winget, if missing) + Semgrep in Azura's own Python environment
                 (%LOCALAPPDATA%\WebGuardInspector\python\semgrep), isolated from other Python packages
    -DevSkim     DevSkim (Microsoft, MIT) as a .NET global tool; the .NET SDK is installed with winget if missing
    -RetireJs    Retire.js (Apache-2.0) with npm into %LOCALAPPDATA%\WebGuardInspector\retire, plus its vulnerability data;
                 Node.js LTS is installed with winget if missing
    -Trivy       Trivy (Aqua Security, Apache-2.0) with winget, for misconfigurations in Dockerfiles, Kubernetes,
                 Terraform, Helm, CloudFormation and Azure ARM files
    -Psalm       Psalm (MIT) for PHP taint analysis: psalm.phar from Psalm's GitHub release, SHA-256 checked, into
                 %LOCALAPPDATA%\WebGuardInspector\psalm. Needs PHP 8.2 or later: an existing PHP (PATH, Herd, Laragon,
                 XAMPP) is used, otherwise PHP 8.4 is installed with winget
    -CodeQL      CodeQL bundle (CLI + query packs, about 700 MB) from GitHub's codeql-action releases, SHA-256 checked,
                 extracted to %LOCALAPPDATA%\WebGuardInspector\codeql. CodeQL is free for open-source code and academic
                 research; analysing private or commercial code needs a GitHub Advanced Security licence.
    -ClamAV      ClamAV (winget Cisco.ClamAV, asks for administrator rights) + its signature database, kept by Azura in
                 %LOCALAPPDATA%\WebGuardInspector\clamav\db (about 110 MB)
    -ClaudeCode  Claude Code CLI via Anthropic's official installer (sign in afterwards with: claude, then /login)
    -Obsidian    Obsidian (winget)
    -LMStudio    LM Studio (winget; download a chat model inside LM Studio afterwards)
  A log is written to %LOCALAPPDATA%\WebGuardInspector\logs\install-deps.log.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File install-deps.ps1 -Semgrep -ClaudeCode
#>
[CmdletBinding()]
param(
  [switch]$Semgrep,
  [switch]$DevSkim,
  [switch]$RetireJs,
  [switch]$Trivy,
  [switch]$Psalm,
  [switch]$CodeQL,
  [switch]$ClamAV,
  [switch]$ClaudeCode,
  [switch]$Obsidian,
  [switch]$LMStudio,
  [switch]$NoPause
)
$ErrorActionPreference = 'Continue'
$logDir = Join-Path $env:LOCALAPPDATA 'WebGuardInspector\logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log = Join-Path $logDir 'install-deps.log'
$results = [ordered]@{}

function Write-Step([string]$text) {
  Write-Host ''
  Write-Host "== $text ==" -ForegroundColor Cyan
  Add-Content -Path $log -Value "[$(Get-Date -Format s)] == $text" -Encoding utf8
}

function Write-Log([string]$text) {
  Write-Host $text
  Add-Content -Path $log -Value "[$(Get-Date -Format s)] $text" -Encoding utf8
}

function Update-SessionPath {
  # Tools installed a moment ago add themselves to the persisted PATH; pick that up without a new console.
  $env:PATH = [Environment]::GetEnvironmentVariable('PATH', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('PATH', 'User')
}

function Test-Winget {
  if (Get-Command winget -ErrorAction SilentlyContinue) { return $true }
  Write-Log 'winget (App Installer) was not found. Install "App Installer" from the Microsoft Store, then run this script again.'
  return $false
}

function Install-WingetPackage([string]$id, [string]$name) {
  if (-not (Test-Winget)) { return $false }
  $listed = winget list --id $id --exact --accept-source-agreements 2>$null | Out-String
  if ($listed -match [regex]::Escape($id)) {
    Write-Log "$name is already installed."
    return $true
  }
  Write-Log "Installing $name with winget ($id)..."
  winget install --id $id --exact --scope user --silent --accept-package-agreements --accept-source-agreements --disable-interactivity
  if ($LASTEXITCODE -ne 0) {
    # Some packages have no per-user installer; try the default scope (may ask for administrator rights).
    winget install --id $id --exact --silent --accept-package-agreements --accept-source-agreements --disable-interactivity
  }
  Update-SessionPath
  $ok = $LASTEXITCODE -eq 0
  Write-Log ($(if ($ok) { "$name installed." } else { "$name could not be installed (winget exit code $LASTEXITCODE)." }))
  return $ok
}

function Find-Php {
  # The PHP Azura would use (PATH or winget first, then Herd, Laragon, XAMPP), if it is 8.2 or later.
  $candidates = @()
  $cmd = Get-Command php.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1
  if ($cmd) { $candidates += $cmd }
  $candidates += Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Links\php.exe'
  foreach ($root in @((Join-Path $env:USERPROFILE '.config\herd\bin'), (Join-Path $env:SystemDrive 'laragon\bin\php'))) {
    if (Test-Path $root) {
      $candidates += Get-ChildItem $root -Directory -Filter 'php*' | Sort-Object Name -Descending | ForEach-Object { Join-Path $_.FullName 'php.exe' }
    }
  }
  $candidates += Join-Path $env:SystemDrive 'xampp\php\php.exe'
  foreach ($candidate in $candidates) {
    if (-not (Test-Path $candidate)) { continue }
    $version = & $candidate -n -r 'echo PHP_VERSION_ID;' 2>$null
    if ($LASTEXITCODE -eq 0 -and [int]"0$version" -ge 80200) { return $candidate }
  }
  return $null
}

function Find-Python {
  foreach ($candidate in @('py', 'python')) {
    $cmd = Get-Command $candidate -ErrorAction SilentlyContinue
    if (-not $cmd -or $cmd.Source -like '*\WindowsApps\*') { continue }   # skip the Store alias stub
    $versionArgs = if ($candidate -eq 'py') { @('-3', '--version') } else { @('--version') }
    $out = & $cmd.Source @versionArgs 2>&1 | Out-String
    if ($LASTEXITCODE -eq 0 -and $out -match 'Python 3\.(\d+)' -and [int]$Matches[1] -ge 9) {
      return @{ Exe = $cmd.Source; Prefix = $(if ($candidate -eq 'py') { @('-3') } else { @() }) }
    }
  }
  return $null
}

Add-Content -Path $log -Value "`n[$(Get-Date -Format s)] ===== install-deps.ps1 $($PSBoundParameters.Keys -join ' ')" -Encoding utf8

if ($Semgrep) {
  Write-Step 'Semgrep (static analysis)'
  $python = Find-Python
  if (-not $python) {
    Write-Log 'Python 3.9+ not found.'
    if (Install-WingetPackage 'Python.Python.3.13' 'Python 3.13') { $python = Find-Python }
  }
  if ($python) {
    Write-Log "Using Python: $($python.Exe)"
    # A separate environment: packages other programs install into the shared Python (e.g. a newer "mcp")
    # must not break Semgrep, which pins its own versions.
    $venv = Join-Path $env:LOCALAPPDATA 'WebGuardInspector\python\semgrep'
    if (-not (Test-Path (Join-Path $venv 'Scripts\python.exe'))) {
      & $python.Exe @($python.Prefix) -m venv $venv
    }
    $venvPython = Join-Path $venv 'Scripts\python.exe'
    if (Test-Path $venvPython) {
      & $venvPython -m pip install --upgrade --disable-pip-version-check semgrep
      $results['Semgrep'] = $(if ($LASTEXITCODE -eq 0) { "installed in $venv" } else { "failed (pip exit code $LASTEXITCODE)" })
    } else {
      $results['Semgrep'] = 'failed: could not create the Python environment'
    }
  } else {
    $results['Semgrep'] = 'skipped: Python is not available'
  }
  Write-Log "Semgrep: $($results['Semgrep'])"
}

if ($DevSkim) {
  Write-Step 'DevSkim (security linter)'
  $dotnet = Get-Command dotnet -ErrorAction SilentlyContinue
  $sdks = if ($dotnet) { & $dotnet.Source --list-sdks 2>$null | Out-String } else { '' }
  if (-not $sdks.Trim()) {
    Write-Log 'No .NET SDK found (needed for "dotnet tool install").'
    if (Install-WingetPackage 'Microsoft.DotNet.SDK.10' '.NET SDK 10') { $dotnet = Get-Command dotnet -ErrorAction SilentlyContinue }
  }
  if ($dotnet) {
    $listed = & $dotnet.Source tool list --global 2>$null | Out-String
    $verb = if ($listed -match 'microsoft\.cst\.devskim\.cli') { 'update' } else { 'install' }
    & $dotnet.Source tool $verb --global Microsoft.CST.DevSkim.CLI
    $results['DevSkim'] = $(if ($LASTEXITCODE -eq 0) { "$(if ($verb -eq 'update') { 'updated' } else { 'installed' }) (dotnet tool)" } else { "failed (dotnet tool exit code $LASTEXITCODE)" })
  } else {
    $results['DevSkim'] = 'skipped: .NET SDK is not available'
  }
  Write-Log "DevSkim: $($results['DevSkim'])"
}

if ($RetireJs) {
  Write-Step 'Retire.js (vulnerable JavaScript libraries)'
  $node = Get-Command node -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1
  if (-not $node) {
    Write-Log 'Node.js not found.'
    if (Install-WingetPackage 'OpenJS.NodeJS.LTS' 'Node.js LTS') { $node = Join-Path $env:ProgramFiles 'nodejs\node.exe' }
  }
  $npmCli = if ($node) { Join-Path (Split-Path $node) 'node_modules\npm\bin\npm-cli.js' } else { $null }
  if ($node -and (Test-Path $node) -and (Test-Path $npmCli)) {
    $retireHome = Join-Path $env:LOCALAPPDATA 'WebGuardInspector\retire'
    New-Item -ItemType Directory -Force -Path $retireHome | Out-Null
    # npm-cli.js through node.exe (no .cmd shim); install scripts are not run.
    & $node $npmCli install --prefix $retireHome --ignore-scripts --no-fund --no-audit retire@latest
    if ($LASTEXITCODE -eq 0) {
      try {
        Invoke-WebRequest -Uri 'https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v5.json' `
          -OutFile (Join-Path $retireHome 'jsrepository-v5.json') -UseBasicParsing
        $results['Retire.js'] = "installed in $retireHome"
      } catch {
        $results['Retire.js'] = "installed, but the vulnerability data could not be downloaded (use Settings > Components > Update): $($_.Exception.Message)"
      }
    } else {
      $results['Retire.js'] = "failed (npm exit code $LASTEXITCODE)"
    }
  } else {
    $results['Retire.js'] = 'skipped: Node.js is not available'
  }
  Write-Log "Retire.js: $($results['Retire.js'])"
}

if ($Trivy) {
  Write-Step 'Trivy (configuration checks)'
  $ok = Install-WingetPackage 'AquaSecurity.Trivy' 'Trivy'
  $results['Trivy'] = $(if ($ok) { 'installed (winget)' } else { 'failed: winget could not install AquaSecurity.Trivy' })
  Write-Log "Trivy: $($results['Trivy'])"
}

if ($Psalm) {
  Write-Step 'Psalm (PHP taint analysis)'
  $php = Find-Php
  if (-not $php) {
    Write-Log 'PHP 8.2 or later not found.'
    if (Install-WingetPackage 'PHP.PHP.NTS.8.4' 'PHP 8.4') { $php = Find-Php }
  }
  if ($php) {
    Write-Log "Using PHP: $php"
    $psalmHome = Join-Path $env:LOCALAPPDATA 'WebGuardInspector\psalm'
    New-Item -ItemType Directory -Force -Path $psalmHome | Out-Null
    $target = Join-Path $psalmHome 'psalm.phar'
    $staged = "$target.new"
    try {
      $ProgressPreference = 'SilentlyContinue'
      $release = Invoke-RestMethod -Uri 'https://api.github.com/repos/vimeo/psalm/releases/latest' -Headers @{ Accept = 'application/vnd.github+json' } -UseBasicParsing
      $asset = $release.assets | Where-Object { $_.name -eq 'psalm.phar' } | Select-Object -First 1
      if (-not $asset) { throw 'the latest release has no psalm.phar' }
      if (-not ($asset.browser_download_url -like 'https://github.com/vimeo/psalm/releases/download/*')) { throw 'unexpected download URL' }
      if (-not ($asset.digest -like 'sha256:*')) { throw 'GitHub published no SHA-256 for psalm.phar' }
      Write-Log "Downloading psalm.phar $($release.tag_name) (about $([math]::Round($asset.size / 1MB)) MB)..."
      Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $staged -UseBasicParsing
      $expected = $asset.digest.Substring(7).ToLowerInvariant()
      $actual = (Get-FileHash $staged -Algorithm SHA256).Hash.ToLowerInvariant()
      if ($expected -ne $actual) { throw "SHA-256 mismatch (expected $expected, got $actual)" }
      Move-Item -Force $staged $target
      $results['Psalm'] = "installed in $psalmHome (Psalm $($release.tag_name), PHP $php)"
    } catch {
      $results['Psalm'] = "failed: $($_.Exception.Message)"
    } finally {
      Remove-Item $staged -Force -ErrorAction SilentlyContinue
    }
  } else {
    $results['Psalm'] = 'skipped: PHP 8.2 or later is not available'
  }
  Write-Log "Psalm: $($results['Psalm'])"
}

if ($CodeQL) {
  Write-Step 'CodeQL (optional deep analysis)'
  Write-Log 'CodeQL is free for open-source code and academic research; private or commercial code needs a GitHub Advanced Security licence.'
  $codeqlHome = Join-Path $env:LOCALAPPDATA 'WebGuardInspector\codeql'
  $archive = Join-Path $env:TEMP 'codeql-bundle-win64.tar.gz'
  $base = 'https://github.com/github/codeql-action/releases/latest/download'
  try {
    $ProgressPreference = 'SilentlyContinue'   # the progress bar makes Invoke-WebRequest many times slower
    Write-Log 'Downloading codeql-bundle-win64.tar.gz (about 700 MB)...'
    Invoke-WebRequest -Uri "$base/codeql-bundle-win64.tar.gz.checksum.txt" -OutFile "$archive.checksum.txt" -UseBasicParsing
    Invoke-WebRequest -Uri "$base/codeql-bundle-win64.tar.gz" -OutFile $archive -UseBasicParsing
    $expected = ((Get-Content "$archive.checksum.txt" -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
    $actual = (Get-FileHash $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($expected -ne $actual) { throw "SHA-256 mismatch (expected $expected, got $actual)" }
    Write-Log 'Checksum OK. Extracting (a few minutes)...'
    if (Test-Path (Join-Path $codeqlHome 'codeql')) { Remove-Item (Join-Path $codeqlHome 'codeql') -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $codeqlHome | Out-Null
    & tar.exe -xzf $archive -C $codeqlHome
    if ($LASTEXITCODE -ne 0) { throw "tar exit code $LASTEXITCODE" }
    $results['CodeQL'] = "installed in $codeqlHome\codeql (switch it on in Settings > Engines)"
  } catch {
    $results['CodeQL'] = "failed: $($_.Exception.Message)"
  } finally {
    Remove-Item $archive, "$archive.checksum.txt" -Force -ErrorAction SilentlyContinue
  }
  Write-Log "CodeQL: $($results['CodeQL'])"
}

if ($ClamAV) {
  Write-Step 'ClamAV (antivirus engine)'
  $clamDir = Join-Path $env:ProgramFiles 'ClamAV'
  if (-not (Test-Path (Join-Path $clamDir 'clamscan.exe'))) {
    if (Test-Winget) {
      Write-Log 'Installing ClamAV with winget (Cisco.ClamAV); Windows may ask for administrator rights...'
      winget install --id Cisco.ClamAV --exact --silent --accept-package-agreements --accept-source-agreements --disable-interactivity
    }
  }
  $freshclam = Join-Path $clamDir 'freshclam.exe'
  if (Test-Path $freshclam) {
    # Same layout and settings as Azura's own updater (ClamAvDatabase): a per-user database folder.
    $root = Join-Path $env:LOCALAPPDATA 'WebGuardInspector\clamav'
    $db = Join-Path $root 'db'
    New-Item -ItemType Directory -Force -Path $db | Out-Null
    $conf = Join-Path $root 'freshclam.conf'
    $lines = @('# Written by Azura - WebGuard Inspector. Regenerated before every update; edits are overwritten.',
               "DatabaseDirectory $db", 'DatabaseMirror database.clamav.net', 'ConnectTimeout 30', 'ReceiveTimeout 600')
    [IO.File]::WriteAllText($conf, ($lines -join "`n") + "`n")
    Write-Log 'Downloading the ClamAV signature database (about 110 MB)...'
    & $freshclam "--config-file=$conf" --stdout
    $results['ClamAV'] = $(if ($LASTEXITCODE -eq 0) { 'installed, signatures downloaded' } else { "installed; signature download failed (exit code $LASTEXITCODE), retry in Settings > Components" })
  } else {
    $results['ClamAV'] = 'not installed (see log)'
  }
  Write-Log "ClamAV: $($results['ClamAV'])"
}

if ($ClaudeCode) {
  Write-Step 'Claude Code CLI (Fixing)'
  $claude = Join-Path $env:USERPROFILE '.local\bin\claude.exe'
  if (Test-Path $claude) {
    $results['Claude Code'] = 'already installed'
  } else {
    Write-Log 'Running the official installer from https://claude.ai/install.ps1 ...'
    try {
      Invoke-RestMethod -Uri 'https://claude.ai/install.ps1' -UseBasicParsing | Invoke-Expression
      $results['Claude Code'] = $(if (Test-Path $claude) { 'installed' } else { 'installer finished, claude.exe not found' })
    } catch {
      $results['Claude Code'] = "failed: $($_.Exception.Message)"
    }
  }
  Write-Log "Claude Code: $($results['Claude Code'])"
  Write-Log 'Sign in once before using Fixing: open a terminal, run "claude" and type /login.'
}

if ($Obsidian) {
  Write-Step 'Obsidian (Second Brain)'
  $results['Obsidian'] = $(if (Install-WingetPackage 'Obsidian.Obsidian' 'Obsidian') { 'installed' } else { 'failed (see log)' })
}

if ($LMStudio) {
  Write-Step 'LM Studio (local AI analyst)'
  $results['LM Studio'] = $(if (Install-WingetPackage 'ElementLabs.LMStudio' 'LM Studio') { 'installed' } else { 'failed (see log)' })
  Write-Log 'In LM Studio: download a chat model (e.g. a small Qwen), then Developer -> Start Server.'
}

Write-Step 'Summary'
foreach ($k in $results.Keys) { Write-Log ("{0,-12} {1}" -f $k, $results[$k]) }
Write-Log "Log: $log"
Write-Host ''
Write-Host 'Azura checks every engine again when it starts; the setup wizard shows what is ready.' -ForegroundColor Green
if (-not $NoPause) {
  Write-Host 'This window closes in 15 seconds...'
  Start-Sleep -Seconds 15
}
