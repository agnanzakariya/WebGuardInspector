# Azura — WebGuard Inspector v1.6.1

**Homepage:** <https://agnanzakariya.github.io/WebGuardInspector/> · **Unduh:** [rilis terbaru](https://github.com/agnanzakariya/WebGuardInspector/releases/latest)

*Local Source Security Workspace.* Logo: `assets/icon.png` (asli) dan `assets/azura-logo.png` (dibersihkan, persegi);
ikon aplikasi `src/WebGuard.Desktop/Assets/azura.ico` (16–256 px).

Aplikasi desktop Windows (WPF, .NET 10) untuk inspeksi keamanan source code secara lokal.
Setelah inventory + SHA-256, aplikasi menjalankan engine deteksi (Semgrep, Gitleaks, OSV-Scanner, YARA-X, ClamAV, DevSkim, Retire.js, Trivy, Psalm, dan CodeQL opsional) dan lookup
threat intelligence (OSV.dev, CISA KEV, MalwareBazaar, ThreatFox), lalu menampilkan hasilnya di halaman Findings (Phase 2).
Phase 3 menambahkan AI Analyst dengan model lokal dan server **MCP** lokal untuk agen AI (Claude Code, LM Studio, Cursor, …).
v0.5 menambahkan **Phase 4 — Second Brain**: setiap scan (termasuk yang aman), temuan, analisis AI dan keputusan validasi
dicatat sebagai catatan Markdown yang saling terhubung di vault **Obsidian**.
v0.6 menambahkan **Fixing**: Claude (lewat Claude Code CLI dengan login Anda) mengusulkan perbaikan per temuan, Anda meninjau
diff-nya, lalu Apply dengan backup dan Undo. Temuan yang dinilai false positive hanya diusulkan sampai Anda konfirmasi.

> **Catatan:** engine adalah tool CLI eksternal yang harus di-install sendiri (lihat *Engine Phase 2*).
> Engine yang tidak ter-install dilaporkan sebagai *Not installed* dan scan tetap berjalan.
> AI Analyst butuh server model lokal (LM Studio/Ollama) — lihat *AI Analyst dan MCP*. Second Brain butuh vault Obsidian — lihat *Second Brain (Phase 4)*.

## Screenshot

**Overview** — pilih folder, scan (inventory + SHA-256 + engine), lalu lihat file dan temuan sekaligus:

![Azura — Overview setelah scan proyek demo](docs/screenshots/overview.png)

**Findings** — temuan per tingkat keparahan dengan bukti, referensi CWE, saran perbaikan, validasi dan AI Analyst:

![Azura — halaman Findings](docs/screenshots/findings.png)

*Proyek demo fiktif (`demo-shop`) dengan celah PHP yang disengaja.*

Alur proses bisnis lengkap (flowchart, tahapan, aturan, peran): [docs/business-process.md](docs/business-process.md).

## Fitur

| Fitur | Status |
| --- | --- |
| Browse folder lokal (Ctrl+O), validasi path, folder terakhir diingat | Implemented |
| Inventory rekursif, exclusion folder dependency/build (bisa diubah di Settings) | Implemented |
| SHA-256 streaming, paralel (1–8 reader), batas ukuran hash bisa diatur | Implemented |
| Tidak mengikuti symlink/junction (scan tidak bisa keluar dari folder terpilih) | Implemented |
| Progress berbasis byte, elapsed time, cancel (Esc) | Implemented |
| Dashboard: alur 3 langkah, stat cards, delta jumlah file vs scan sebelumnya | Implemented |
| File Inventory: search (Ctrl+F) nama/hash, filter status, sort, copy hash/path | Implemented |
| File Details panel: path, ukuran, last modified, SHA-256 + copy, durasi hash | Implemented |
| Inventory hints (berdasarkan nama file saja, bukan finding): .env, key, config, lockfile, binary | Implemented |
| Ekspor laporan JSON schema 1.1 (Ctrl+E) | Implemented |
| Scan History (sesi aktif) | Implemented |
| Dark theme default + Light theme, title bar Windows 11 ikut tema | Implemented |
| Settings tersimpan di `%LOCALAPPDATA%\WebGuardInspector\settings.json` | Implemented |
| Engine Semgrep (SAST, rule lokal, `--metrics=off`), Gitleaks (secret, `--redact`), OSV-Scanner (dependency), YARA-X (signature) | Implemented (Phase 2) |
| DevSkim (linter keamanan Microsoft, banyak bahasa) dan CodeQL opsional (analisis aliran data) lewat pembaca **SARIF** bersama | Implemented (1.3.0) |
| Retire.js: library JavaScript rentan yang disalin ke proyek (`wwwroot/lib`, `Scripts`, vendor), offline | Implemented (1.4.0) |
| Trivy (mode config): salah konfigurasi di Dockerfile, Kubernetes, Terraform, Helm, CloudFormation dan Azure ARM, offline | Implemented (1.5.0) |
| Psalm (taint analysis): input pengguna PHP/Laravel yang mengalir ke SQL, shell, path file, unserialize, HTML, redirect dan request keluar, lintas fungsi dan file | Implemented (1.6.0) |
| `ExternalProcessRunner`: path absolut .exe saja, tanpa shell, timeout, batas output; cancel/timeout menghentikan semua proses turunan (Windows Job Object) | Implemented (Phase 2) |
| Rule bawaan `rules\semgrep` dan `rules\yara`; rule kustom lewat `EngineRulePaths` di settings.json | Implemented (Phase 2) |
| Finding di luar inventory (folder dikecualikan, path keluar root) dibuang; dedupe per fingerprint | Implemented (Phase 2) |
| Findings: evidence ter-redaksi, CWE/CVE/GHSA, remediasi, status per engine | Implemented (Phase 2) |
| OSV.dev package lookup, MalwareBazaar + ThreatFox hash lookup, cache lokal `intel-cache` | Implemented (Phase 2, opt-in) |
| CISA KEV: finding dependency yang CVE-nya dieksploitasi aktif ditandai **KEV** dan dinaikkan ke Critical | Implemented (Phase 2, opt-in) |
| AI Analyst lokal (OpenAI-compatible: LM Studio, Ollama, llama.cpp): ringkasan, alasan risiko, usulan perbaikan per finding | Implemented (Phase 3) |
| Konteks AI: cuplikan kode bernomor baris, secret diredaksi (`SourceRedactor`), hanya endpoint localhost | Implemented (Phase 3) |
| Server MCP stdio `WebGuard.Mcp.exe`: 7 tool, scope satu folder, tool berisiko hanya dengan `--allow`, audit log | Implemented (Phase 3) |
| Second Brain di vault Obsidian: Dashboard, Projects, Scans (termasuk scan aman), Findings, Rules | Implemented (Phase 4) |
| Validasi temuan (Confirmed, FalsePositive, AcceptedRisk, Fixed, …) di aplikasi atau properti `status` di Obsidian; dipakai lagi di scan berikutnya | Implemented (Phase 4) |
| Temuan yang hilang di scan berikutnya ditandai `present: false` ("likely fixed"); muncul lagi = regresi | Implemented (Phase 4) |
| Pencarian kata kunci + semantik (embedding lokal nomic-embed via LM Studio) | Implemented (Phase 4) |
| Tool MCP `search_similar_findings`, `save_security_finding` | Implemented (Phase 4) |
| Fixing: usulan perbaikan dari Claude Code CLI, diff, Apply dengan backup, Undo, saran false positive | Implemented (v0.6) |
| Model `SecurityFinding`, `FindingFingerprint`, `SecretRedactor`, `ValidationStatus` | Implemented |

## Instalasi (Setup.exe)

Unduh/jalankan `Azura-WebGuard-Inspector-Setup-<versi>.exe` (~70 MB). Installer:

- memasang aplikasi **self-contained** (runtime .NET 10 ikut; PC tujuan tidak perlu .NET) ke
  `%LOCALAPPDATA%\Programs\Azura WebGuard Inspector` tanpa hak administrator (dialog Setup juga menawarkan *all users*);
- menyertakan **Gitleaks, OSV-Scanner dan YARA-X** (`tools\`, lisensi di `tools\licenses`) sehingga langsung jalan offline;
- menawarkan centang untuk memasang secara online: **Semgrep** (Python 3 via winget bila belum ada, lalu `pip install --user
  semgrep`; tercentang default), **DevSkim** (`dotnet tool`, memasang .NET SDK bila belum ada; tercentang default),
  **Retire.js** (npm ke folder Azura, memasang Node.js LTS bila belum ada; tercentang default),
  **Trivy** (winget `AquaSecurity.Trivy`; tercentang default),
  **Psalm** (`psalm.phar` dari GitHub Releases, SHA-256 dicek; memakai PHP 8.2+ yang sudah ada, atau memasang PHP 8.4 lewat winget; tercentang default),
  **CodeQL** (opsional, ±700 MB, tidak tercentang), **Claude Code CLI**, **Obsidian**, **LM Studio**. Prosesnya tampil di jendela konsol dan
  dicatat di `%LOCALAPPDATA%\WebGuardInspector\logs\install-deps.log`; bisa diulang lewat Start Menu →
  *Install or repair dependencies*;
- membuat shortcut Start Menu (dan Desktop bila dipilih) serta uninstaller di Apps & Features. Uninstall tidak menghapus
  settings, backup Fixing maupun vault.

### Wizard first-run (wajib)

Saat pertama dibuka, Azura hanya menampilkan wizard 8 langkah sampai selesai: Welcome → Security engines (status tiap
engine) → Privacy (lookup online atau offline saja, abuse.ch key) → Local AI → Claude fixing → Second Brain → Preferences
(tema, paralelisme, folder yang dikecualikan) → ringkasan. Setiap fitur opsional harus dijawab *Use it* / *Don't use*;
isian divalidasi (endpoint AI harus lokal, vault harus ada, path claude.exe harus .exe). Nilai tiap langkah disimpan saat
lanjut, dan wizard dianggap selesai hanya setelah **Finish** — menutup aplikasi di tengah jalan akan menampilkannya lagi.
Wizard bisa diulang dari **Settings → Run setup wizard**.

### Updates dan About (Settings)

- **Updates**: Azura mengecek rilis terbaru di GitHub (`api.github.com/repos/agnanzakariya/WebGuardInspector/releases/latest`)
  saat start, maksimal sekali sehari, bila diizinkan (ditanyakan di wizard, bisa diubah di Settings), atau lewat **Check now**.
  Hanya metadata rilis publik yang diminta; tidak ada data proyek yang dikirim. Bila ada versi baru, top bar menampilkan
  *Update x.y.z available* dan Settings menampilkan catatan rilis.
- **Download & install** mengunduh `Azura-WebGuard-Inspector-Setup-<versi>.exe` hanya dari
  `github.com/agnanzakariya/WebGuardInspector/releases/download/…`, mencocokkan SHA-256 dengan yang dipublikasikan di rilis
  (digest aset GitHub, file `<setup>.sha256`, atau baris `SHA-256: …` di catatan rilis), lalu menjalankannya setelah
  dikonfirmasi; Azura menutup diri agar file bisa diganti. Tanpa checksum, installer tidak dijalankan otomatis.
- **About**: identitas aplikasi (logo, versi, pembuat, link GitHub dan laporan masalah), komponen dan versinya (aplikasi,
  MCP server, runtime .NET, Windows, Claude Code, AI lokal, semua engine), lokasi data dengan tombol **Open** (instalasi,
  settings, log, backup Fixing, unduhan update, cache intelijen, vault) dan lisensi pihak ketiga.

### Components (Settings)

Kartu **Components** menampilkan versi terpasang dan versi terbaru Semgrep, Gitleaks, OSV-Scanner, YARA-X, ClamAV (beserta database signature-nya), DevSkim, Retire.js (beserta data kerentanannya), Trivy, Psalm, CodeQL dan Claude Code
(versi terbaru dari GitHub Releases, PyPI, NuGet dan npm; hanya metadata publik yang diminta). Setiap komponen di-update sesuai
cara pemasangannya, sehingga yang diperbarui selalu salinan yang benar-benar dipakai Azura:

| Sumber | Cara update |
| --- | --- |
| Bawaan installer (`<app>\tools`) | Unduh aset rilis resmi GitHub, cocokkan SHA-256 dengan digest GitHub, ganti exe |
| winget | `winget upgrade --id <paket>` |
| pip (Semgrep) | `python -m pip install --upgrade semgrep` dengan Python pemilik `semgrep.exe` |
| ClamAV | `winget upgrade --id Cisco.ClamAV` (MSI di Program Files; minta hak admin) |
| ClamAV signatures | freshclam dengan konfigurasi Azura; diperbarui otomatis saat start bila lebih dari sehari, unduhan pertama (~110 MB) lewat tombol Update |
| DevSkim | `dotnet tool update --global Microsoft.CST.DevSkim.CLI` (Repair: uninstall lalu install ulang) |
| Retire.js | `node npm-cli.js install --prefix %LOCALAPPDATA%\WebGuardInspector\retire --ignore-scripts retire@latest` (npm milik Node.js, bukan `npm.cmd`; Repair: install ulang dengan `--force`) |
| Psalm | `psalm.phar` terbaru dari GitHub Releases `vimeo/psalm`, SHA-256 dicek terhadap digest GitHub, menggantikan salinan di `%LOCALAPPDATA%\WebGuardInspector\psalm` (PHP-nya tidak disentuh) |
| Trivy | `winget upgrade AquaSecurity.Trivy` (Repair: `winget install --force`); check misconfiguration ikut ter-update bersama Trivy |
| Retire.js data | `jsrepository-v5.json` dari repositori Retire.js di GitHub, divalidasi sebelum menggantikan file lama; diperbarui otomatis saat start bila lebih dari sehari |
| CodeQL | Manual: unduh bundle terbaru dan ekstrak ke `%LOCALAPPDATA%\WebGuardInspector\codeql` (atau jalankan `install-deps.ps1 -CodeQL`) |
| Claude Code | `claude update` |
| Lainnya | Ditandai *installed manually*; update dengan cara Anda memasangnya |

Pengecekan berjalan bersama cek update aplikasi (saat start, maks. sekali sehari, bila diizinkan) atau lewat
**Check components**. Bila ada versi baru, muncul popup yang menawarkan membuka **Settings → Components**; di sana tersedia
tombol **Update** per komponen dan **Update all**. Bila aplikasi dipasang untuk semua user (Program Files), folder `tools`
hanya bisa diganti dengan hak administrator.

### Merilis versi baru

1. Naikkan `<Version>` di `Directory.Build.props` dan `AppInfo.Version`.
2. `.\installer\build-installer.ps1` → `installer\out\Azura-WebGuard-Inspector-Setup-<versi>.exe` + `.sha256`.
3. Buat GitHub Release dengan tag `v<versi>` dan lampirkan kedua file. Pengguna mendapat pemberitahuan saat start berikutnya.

### Membangun installer

```powershell
winget install JRSoftware.InnoSetup      # sekali saja
.\installer\build-installer.ps1           # tests, publish self-contained, bundel engine, compile azura.iss
# hasil: installer\out\Azura-WebGuard-Inspector-Setup-<versi>.exe
```

Engine bawaan diambil dari PATH/WinGet di PC build (atau `-ToolsDir <folder>`).

## Persyaratan

- Windows 11, Visual Studio Community 2026 dengan workload **.NET desktop development**
- .NET 10 SDK (`global.json` menerima 10.0.100 ke atas)
- **Tidak ada paket NuGet pihak ketiga** — build berjalan offline.
- Opsional (Phase 2): satu atau lebih engine CLI, lihat di bawah.

## Build dan jalankan

Visual Studio 2026: buka `WebGuardInspector.slnx`, set **WebGuard.Desktop** sebagai startup project, tekan **F5**.

PowerShell:

```powershell
Set-Location C:\Dev\WebGuardInspector
.\build.ps1          # restore + build + 95 tests
.\build.ps1 -Run     # ... lalu jalankan aplikasi
```

Expected output:

```text
== Build (Debug) ==
Build succeeded.
== Tests ==
  PASS  CoreTests.Byte_formatting_is_human_readable (1 ms)
  ...
PASS: 95 tests
PASS: build and tests completed
```

Uji cepat: Browse ke `samples\demo-project`, tekan **Start Scan** (F5). Hasil yang diharapkan:
5 file (README, Program.cs, appsettings.json, .env.example, package-lock.json), folder `node_modules`
dikecualikan, dan panel AI Analyst menampilkan hint *Possible secret containers*, *Configuration files*,
dan *Dependency manifests*.

## Shortcut

| Tombol | Aksi |
| --- | --- |
| Ctrl+O | Browse folder |
| F5 | Start scan |
| Esc | Cancel scan |
| Ctrl+F | Fokus ke kotak search di halaman aktif |
| Ctrl+E | Ekspor JSON |

## Struktur solution

```text
src/
  WebGuard.Core          Domain model + semua kontrak (Scanning, Findings, Detection, Intelligence, AI, Knowledge, Reporting)
  WebGuard.Scanner       LocalFolderScanner, JsonReportExporter, InMemoryScanHistoryStore
  WebGuard.Detection     SemgrepEngine, GitleaksEngine, OsvScannerEngine, YaraXEngine, ClamAvEngine, DevSkimEngine,
                         RetireJsEngine, CodeQlEngine, SarifReader + rule bawaan
  WebGuard.Intelligence  OSV.dev, CISA KEV, MalwareBazaar, ThreatFox, cache intelligence
  WebGuard.AI            LocalAiSecurityAnalyst, LocalEmbeddingService, OpenAiCompatibleClient, StdioMcpServerHost, ClaudeCodeFixer
  WebGuard.Mcp           Server MCP stdio (WebGuard.Mcp.exe): McpServer, McpToolset, McpAuditLog
  WebGuard.Persistence   ObsidianSecondBrain (vault Markdown), MarkdownNote
  WebGuard.Presentation  ViewModels (net10.0, tanpa WPF) — dapat diuji di mana saja
  WebGuard.Desktop       WPF views, tema, layanan dialog/clipboard, composition root (App.xaml.cs)
tests/
  WebGuard.Tests         Test runner tanpa dependency (95 tests)
```

Aturan dependency: library hanya bergantung ke `WebGuard.Core`; `WebGuard.Desktop` (`App.Compose`) dan `WebGuard.Mcp`
(`Program.cs`) adalah composition root yang merangkai implementasi. ViewModel tidak mereferensikan WPF, sehingga logika UI diuji
oleh `WebGuard.Tests`.

## Engine Phase 2

Install engine yang diinginkan; aplikasi mendeteksi .exe otomatis dari PATH, WinGet Links, Scoop shims,
`%USERPROFILE%\go\bin` dan `%USERPROFILE%\.cargo\bin`, atau isi path absolut di **Settings → Engine executables**.

| Engine | Install (contoh) | Catatan |
| --- | --- | --- |
| Semgrep CE | `pip install --user semgrep` | Rule bawaan di `rules\semgrep`; tidak memakai registry/login. Folder Scripts Python ikut dicari otomatis; file yang terkunci antivirus dilewati dan dilaporkan |
| Gitleaks | `winget install Gitleaks.Gitleaks` | `gitleaks dir` (≥ 8.19) atau `detect --no-git` untuk versi lama |
| OSV-Scanner | `winget install Google.OSVScanner` | Mengirim nama/versi package ke OSV.dev, jadi hanya aktif bila *external lookups* diizinkan |
| YARA-X | `winget install VirusTotal.YARA-X` | Rule bawaan di `rules\yara` (web shell, loader obfuscated, downloader, obfuscation PHP) |
| ClamAV | `winget install Cisco.ClamAV` (atau centang di Setup) | Antivirus Cisco Talos atas semua file hasil inventory: clamd sementara (127.0.0.1, port acak, DB dimuat sekali) dengan satu klien `clamdscan` per inti CPU (maks. 8), fallback ke `clamscan`. Database signature dikelola Azura di `%LOCALAPPDATA%\WebGuardInspector\clamav\db` (freshclam, tanpa admin) |
| DevSkim | `dotnet tool install --global Microsoft.CST.DevSkim.CLI` (atau centang di Setup) | Linter keamanan Microsoft (MIT) untuk C#, JS/TS, Python, PHP, Java, C/C++ dan lainnya: kripto lemah, fungsi berbahaya, dll. Output SARIF; Azura membaca baris kode dari file (teredaksi), saran pengganti dan tautan panduan menjadi remediasi |
| Retire.js | Centang di Setup atau `install-deps.ps1 -RetireJs` (butuh Node.js) | Mengenali library JavaScript yang **disalin langsung** ke proyek (jQuery, jQuery UI, Bootstrap, DataTables, CKEditor, moment.js, …) dari nama file, isi dan hash, lalu mencocokkannya dengan data kerentanan Retire.js. OSV-Scanner hanya membaca lockfile, jadi salinan ini tidak terlihat olehnya. Berjalan **offline**: data disimpan Azura di `%LOCALAPPDATA%\WebGuardInspector\retire` dan diberikan lewat `--jsrepo`, tanpa `--includeOsv`/`--deep`. Satu temuan per salinan library berisi semua advisory (GHSA/CVE ikut dicek ke CISA KEV), severity tertinggi dan versi yang memperbaiki semuanya. Temuan di folder `dist`/`build` tetap dilaporkan (library biasanya ada di `wwwroot/lib/<paket>/dist`), sedangkan `node_modules` tidak (bagian OSV-Scanner) |
| Trivy (config) | Centang di Setup, `install-deps.ps1 -Trivy` atau `winget install AquaSecurity.Trivy` | Salah konfigurasi di **Dockerfile** (root, tag `:latest`, `ADD` dari URL), **Kubernetes** (container privileged, root, tanpa batasan privilege), **Terraform** (bucket publik, port database terbuka ke internet, enkripsi), **Helm**, **CloudFormation** dan **Azure ARM**. Hanya Medium ke atas (temuan Low berupa saran best-practice seperti batas CPU). Offline dengan check bawaan Trivy. Trivy hanya menerima **salinan file infrastruktur** dari inventory, dijalankan di folder kerja Azura, sehingga `trivy.yaml`/`.trivyignore` milik proyek tidak terbaca dan tidak bisa menyembunyikan temuan. Modul Terraform remote (registry, Git, URL) **tidak diunduh**: Trivy berjalan dengan proxy yang sengaja mati dan PATH tanpa git, jadi proyek yang dipindai tidak bisa membuat Azura menghubungi alamat mana pun. Nilai `env` Kubernetes di bukti diredaksi. Docker Compose dan GitHub Actions tidak diperiksa Trivy |
| Psalm (taint) | Centang di Setup atau `install-deps.ps1 -Psalm` (butuh PHP 8.2+: Herd, XAMPP, Laragon, PHP di PATH, atau `winget install PHP.PHP.NTS.8.4`) | Mengikuti **input pengguna** PHP (`$_GET`, `$_POST`, dan untuk Laravel `$request->input()`, `query()`, `all()`, `validated()`, `request()`, `$request->email`) melewati variabel, method dan file sampai ke **sink berbahaya**: SQL (`DB::select`, `whereRaw`, `orderByRaw`, `PDO::query`), shell (`shell_exec`, `Process::run`), path file (`Storage::get`, `response()->download`, `include`), `unserialize`, HTML (`echo`, `response()`), redirect (`redirect()->away`) dan request keluar (`Http::get`, SSRF). Escape seperti `e()`, `htmlspecialchars`, cast `(int)` dan binding `?` dikenali. Psalm hanya menerima **salinan file `.php` proyek** tanpa `vendor`, `composer.json`, `psalm.xml` proyek dan template Blade, sehingga autoloader Composer dan kode proyek **tidak pernah dijalankan**. Plugin Laravel resmi Psalm sengaja tidak dipakai karena mem-boot aplikasi; sebagai gantinya Azura membawa stub Laravel sendiri (`rules\psalm\laravel.phpstub`) dan menulis deklarasi kosong untuk kelas induk dari `vendor` (mis. `Illuminate\Routing\Controller`, `Livewire\Component`), karena Psalm melewati kelas yang induknya tidak ia kenal. PHP berjalan dengan `php.ini` milik Azura (hanya mbstring dan openssl) dan proxy yang sengaja mati. ±20–25 detik per proyek Laravel |
| CodeQL (opsional) | Ekstrak `codeql-bundle-win64.tar.gz` ke `%LOCALAPPDATA%\WebGuardInspector\codeql` (atau `install-deps.ps1 -CodeQL`), lalu nyalakan di *Settings → Engines* | Analisis aliran data lintas fungsi/file untuk C#, Java, JavaScript/TypeScript, Python dan Ruby dengan `--build-mode=none`. CodeQL hanya diberi **salinan berisi file source** (tanpa `.csproj`, `.sln`, `nuget.config`, `pom.xml`, `gradlew`, …), sehingga tidak ada restore/build/skrip proyek yang berjalan. C/C++, Go, Kotlin dan Swift dilewati karena butuh build. Lambat (beberapa menit per bahasa); dilewati bila tidak ada file yang berubah. **Lisensi:** gratis untuk kode open source dan riset; kode privat/komersial butuh lisensi GitHub Advanced Security; tidak dibundel |
| MalwareBazaar + ThreatFox | Auth-Key gratis dari auth.abuse.ch (satu key untuk keduanya) | Hanya SHA-256 file executable/arsip/script, maks. 200 per scan |
| CISA KEV | Tidak perlu install | Katalog publik diunduh (tanpa data proyek), cache 24 jam; menandai finding OSV-Scanner |

### Rule PHP (v0.6.1)

Untuk aplikasi PHP, plugin/tema WordPress dan paket pihak ketiga ("nulled"):

- `rules\semgrep\webguard-php.yaml` — 13 rule. Mode *taint* (dalam satu fungsi) dari input request (`$_GET`, `$_POST`,
  `$_REQUEST`, `$_COOKIE`, `$_FILES`, header, `php://input`) ke: SQL injection (mysqli, PDO, `$wpdb`), command injection,
  code injection (`eval`, `assert`, callback dinamis), file inclusion, path traversal, `unserialize`, XSS. Ditambah pola:
  `extract`/`parse_str`, `preg_replace` /e, kode yang diunduh lalu dieksekusi, kredensial hardcoded, hash password MD5/SHA-1,
  verifikasi TLS dimatikan. Sanitizer umum (`intval`, `htmlspecialchars`, `esc_*`, `$wpdb->prepare`, `escapeshellarg`,
  `basename`) dikenali.
- `rules\yara\webguard-php.yar` — 7 rule obfuscation/backdoor: nama fungsi berbahaya dalam escape hex/oktal atau `strrev`,
  parameter request dipanggil sebagai fungsi, eval/include dari URL, rantai `chr()`, tabel `$GLOBALS` ter-obfuscate,
  pembuatan akun administrator WordPress. Semua butuh tag `<?php`, jadi dokumentasi/rule tidak ikut cocok.
- `rules\yara\php-malware-finder.yar` — 6 rule web shell dari [php-malware-finder](https://github.com/jvoisin/php-malware-finder)
  (LGPL-3.0, teks lisensi di `php-malware-finder.LICENSE`), di-port ke YARA-X dan dikurasi: kode yang dilindungi password
  hash dari parameter request, eksekusi ter-obfuscate (b374k, weevely3, c99, nano), data request/decode yang diteruskan ke
  `eval`/`system`/`include`/callback, PHP di dalam file gambar, nama fungsi yang di-encode (base64/hex/terbalik) dan bypass
  Cloudflare. Pattern yang berisik di proyek Laravel (karakter non-ASCII, hitungan nama fungsi, rangkaian `.` variabel,
  kata/URL di komentar) dibuang, begitu juga whitelist hash CMS lama. Hasil uji di 6 proyek Laravel: dari ±120 temuan
  palsu per proyek menjadi 1–2 (runner PHPT PHPUnit, `ServeCommand` Laravel), sekitar 1 detik per proyek.
- Diuji dengan Semgrep 1.183 dan YARA-X 1.22: setiap baris rentan di sampel terdeteksi, varian aman tidak.

Setiap engine berjalan berurutan setelah hashing dengan timeout 10 menit. Engine yang gagal dicatat di ringkasan
(halaman Findings dan laporan JSON) tanpa membatalkan scan.

## AI Analyst dan MCP (Phase 3)

**AI Analyst** — menjelaskan satu finding: ringkasan, kenapa berisiko (atau kenapa mungkin false positive), dan usulan
perbaikan. Hasil selalu ditandai *AI hypothesis — not verified*; tidak ada file yang diubah.

1. Install [LM Studio](https://lmstudio.ai), unduh model chat, muat, lalu nyalakan server lokal. Lewat CLI:
   `lms get qwen/qwen3.5-9b`, `lms load qwen/qwen3.5-9b -c 8192`, `lms server start --port 1234`
   (atau **Developer → Start Server**). Ollama juga bisa: `http://127.0.0.1:11434/v1`.
2. Settings → *AI Analyst (local)*: endpoint dan model (kosong = model chat pertama yang dimuat).
3. Findings → pilih finding → **Analyze with AI**.

Untuk model *reasoning* (Qwen3.5/3.6, gpt-oss) WebGuard mengirim `reasoning_effort: "none"`; tanpa itu model di CPU
menghabiskan seluruh jatah token untuk "berpikir" dan tidak memberi jawaban. Diuji live dengan Qwen3.5 9B (Q4_K_M) di CPU
i7-1185G7 tanpa GPU: ±30–60 detik per finding.

Hanya endpoint localhost yang diterima. Model menerima cuplikan kode di sekitar finding yang **sudah diredaksi**
(token, password, private key, connection string) dan diberi instruksi bahwa kode adalah data tak tepercaya
(pertahanan terhadap prompt injection di dalam kode yang dipindai). File biner tidak pernah dikirim.

**Server MCP** — `WebGuard.Mcp.exe` (ikut di folder aplikasi) dijalankan oleh klien MCP lewat stdio:

```text
WebGuard.Mcp.exe --root <folder proyek> [--allow run_security_rules,lookup_vulnerability,lookup_malware_hash] [--audit-log <file>]
```

Halaman **AI Analyst** membuat konfigurasi `mcpServers` dan perintah `claude mcp add` untuk folder aktif.

| Tool | Akses | Default |
| --- | --- | --- |
| `list_project_files`, `read_source_context`, `get_dependency_manifest`, `propose_remediation` | Read-only (konten diredaksi) | Aktif |
| `run_security_rules` | Menjalankan engine yang di-allow-list | Hanya dengan `--allow` |
| `lookup_vulnerability`, `lookup_malware_hash` | Lookup jaringan (juga butuh izin di Settings) | Hanya dengan `--allow` |
| `search_similar_findings` | Read-only: cari di Second Brain | Aktif (butuh vault) |
| `save_security_finding` | Menulis temuan sebagai hipotesis (`NeedsReview`) | Hanya dengan `--allow` |

Semua path dibatasi ke `--root` (`..`, path absolut lain, dan symlink/junction ditolak). Setiap panggilan — termasuk
yang ditolak — dicatat di `%LOCALAPPDATA%\WebGuardInspector\mcp-audit.jsonl`.

## Second Brain (Phase 4)

Atur folder vault di **Settings → Second Brain (Obsidian)** (mis. `D:\2nd Brain\WebGuard`) lalu buka folder itu di Obsidian
(*Open folder as vault*). Dengan pencatatan otomatis aktif, setiap scan dan analisis AI langsung dicatat:

```text
Dashboard.md                       ringkasan: proyek, temuan Critical/High yang masih terbuka, scan terbaru
Projects/<proyek>.md               riwayat scan proyek + temuan saat ini
Scans/<tanggal jam> <proyek>.md    satu scan: engine, hasil (clean / findings / not-analyzed), inventaris
Findings/<judul> (<id>).md         satu temuan unik (fingerprint): bukti teredaksi, kemunculan, analisis AI, riwayat validasi
Rules/<engine> — <rule>.md         semua temuan sebuah aturan + catatan tim tentang cara memperbaikinya
```

- Catatan memakai *properties* (severity, status, CWE, present, first/last seen, tags) dan wiki link, jadi bisa dipakai
  di Search, Graph view, Bases/Dataview Obsidian.
- WebGuard hanya menulis properti miliknya dan blok `<!-- webguard:... -->`; teks Anda (bagian **My notes** dan di luar
  blok) serta properti tambahan Anda tidak pernah ditimpa. Properti `status` hanya diubah oleh keputusan validasi.
- Scan tanpa engine yang berjalan dicatat sebagai `not-analyzed`, bukan "aman".
- Secret selalu diredaksi sebelum ditulis; embedding untuk pencarian disimpan di `.webguard/` (diabaikan Obsidian).

### Second Brain lebih dulu

Second Brain bukan hanya catatan: pengetahuan di dalamnya dipakai sebelum engine dan AI, supaya analisis berikutnya lebih cepat
(**Settings → Second Brain**, keduanya aktif secara bawaan):

- **Skip unchanged files when scanning again** — setiap folder punya cache hasil scan (`%LOCALAPPDATA%\WebGuardInspector\scan-cache`,
  hanya hash file dan temuan teredaksi). File dengan SHA-256 yang sama seperti scan sebelumnya tidak dikirim lagi ke Semgrep,
  YARA-X, Gitleaks dan ClamAV; temuannya dipakai ulang. ClamAV hanya menerima daftar file yang berubah; engine lain memindai
  salinan sementara yang berisi file yang berubah saja. Versi engine, rule atau signature ClamAV yang baru membuat semua
  file di-scan ulang; OSV-Scanner dan Retire.js selalu penuh (advisory baru terbit setiap hari). CodeQL menganalisis seluruh
  proyek, tetapi hanya bila file source bahasanya berubah (README, gambar atau JSON tidak dihitung); Trivy juga, bila file
  infrastruktur (Dockerfile, `.tf`, YAML, JSON) berubah; Psalm juga, bila file `.php` di luar `vendor` berubah. Hasil dengan *Note* yang
  stabil (file yang tidak bisa di-parse Semgrep) tetap dipakai ulang; hasil dengan *Warning* (timeout, file terkunci) tidak.
  Cache ini terpisah dari vault Obsidian: vault menyimpan keputusan, analisis dan fix, cache menyimpan hasil mentah engine.
- **Use the Second Brain first**:
  - engine **Second Brain memory** (berjalan paling awal) menandai file yang identik (SHA-256) dengan file yang pernah Anda
    tandai *Confirmed* sebagai malware/pola mencurigakan, di proyek atau path mana pun, tanpa signature engine atau lookup online;
  - keputusan Anda (mis. *FalsePositive*) ikut berlaku untuk rule dan baris yang sama di file identik di proyek lain;
  - Fixing memakai ulang fix yang pernah Anda *Apply* untuk rule yang sama bila edit-nya cocok dengan file baru di sekitar
    temuan (tanpa memanggil AI; tombol **Ask AI instead** untuk usulan baru);
  - AI Analyst menampilkan analisis lama untuk temuan yang sama atau file identik (tombol **Ask AI again** untuk analisis baru);
  - permintaan baru ke AI menyertakan keputusan Anda pada temuan serupa (pencarian semantik) sebagai petunjuk.

Indeksnya disimpan di `.webguard/` vault (`known-files.json`, `fixes.json`, `analyses.json`); status selalu dibaca dari
catatan, jadi status yang diubah di Obsidian ikut dipakai.

## Fixing dengan AI (Claude atau model lokal)

Di **Settings → AI fixing** (dan langkah *AI fixing* di wizard) pilih siapa yang mengusulkan perbaikan:

| Provider | Data | Batas yang dikirim |
| --- | --- | --- |
| **Claude** (Claude Code CLI, login Claude Anda) | File yang diredaksi dikirim ke Anthropic | File utuh s.d. 200.000 karakter, lalu cuplikan ±200 baris (maks. 60.000) |
| **Local model** (LM Studio / Ollama, endpoint dan model AI Analyst) | Tidak ada yang keluar dari PC | File utuh s.d. 12.000 karakter, lalu cuplikan ±40 baris (maks. 8.000), jawaban maks. 2.500 token, agar muat di context 8.192 token bawaan LM Studio |

Keduanya memakai prompt dan format jawaban yang sama; setiap edit tetap dicocokkan dengan file dan ditinjau sebagai diff. Model kecil kadang perlu dicoba ulang atau diganti model yang lebih besar; naikkan *context length* di LM Studio untuk file besar.

### Claude Code CLI

Butuh Claude Code CLI yang sudah login dengan akun Claude Anda:

```powershell
irm https://claude.ai/install.ps1 | iex          # memasang %USERPROFILE%\.local\bin\claude.exe
& "$env:USERPROFILE\.local\bin\claude.exe"      # sekali saja: pilih login akun Claude (/login)
```

Lalu buka halaman **Fixing** (di bawah Findings) setelah scan: **Fix with Claude** untuk satu temuan atau
**Fix all open findings** untuk semua yang belum dijawab. Path `claude.exe` dan model (mis. `sonnet`, `opus`) bisa diatur di
**Settings → Fixing with Claude**.

- Yang dikirim ke Anthropic hanya file tempat temuan berada, sudah diredaksi. Claude dijalankan dengan `--tools ""`,
  `--strict-mcp-config`, `--setting-sources ""`, dari folder sementara yang kosong: ia tidak bisa membaca proyek, menjalankan
  perintah, atau mengubah file. Jawabannya JSON (dicek dengan `--json-schema`) berisi edit teks yang persis.
- Edit diterapkan semua atau tidak sama sekali; setiap `old_text` harus cocok tepat satu kali. `[REDACTED]` dicocokkan
  sebagai wildcard dan nilai aslinya dikembalikan, jadi teks `[REDACTED]` tidak pernah tertulis ke kode.
- **Apply** menyalin file asli byte-per-byte ke `%LOCALAPPDATA%\WebGuardInspector\fix-backups` (untuk Undo), menjaga BOM dan
  CRLF, lalu mencatat status `Fixed` di Second Brain. **Undo** mengembalikan file asli (ditolak bila file sudah berubah lagi).
- Versi lama yang rentan juga disimpan di **`<proyek>\wreck\`** (sub-folder asli dipertahankan) sebagai
  `nama.ext.yyyyMMdd-HHmmss.wreck`: setiap baris dikomentari sesuai bahasanya (`//`, `#`, `<!-- -->`, …; tag PHP `<?`/`?>`
  dipatahkan), dengan header berisi file asal, waktu, alasan dan lokasi backup. Ekstensi `.wreck` membuatnya tidak dieksekusi
  server, dan folder `wreck` selalu dikecualikan dari scan. Jangan ikut men-deploy folder ini. Undo menghapus salinan wreck-nya.
- **File besar** (> 200.000 karakter): yang dikirim hanya cuplikan ±200 baris di sekitar temuan (maks. 60.000 karakter); edit tetap
  dicocokkan dengan file utuh dan harus unik di seluruh file.
- **Dependency di lockfile** (`composer.lock`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Pipfile.lock`,
  `uv.lock`, `Gemfile.lock`, `Cargo.lock`, `go.sum`, `mix.lock`, `pubspec.lock`): lockfile tidak pernah diedit. Claude mengubah
  constraint di manifest di sebelahnya (`composer.json`, `package.json`, …) bila perlu, dan memberi perintah untuk membuat ulang
  lockfile (mis. `composer update <paket> --with-all-dependencies`) yang ditampilkan dengan tombol **Copy**. Azura tidak menjalankan
  package manager sendiri, karena script instalasi paket pihak ketiga ikut berjalan.
- Verdict `false_positive` hanya saran; **Confirm false positive** mencatat `FalsePositive`. File biner, non-UTF-8 atau
  lebih dari 1 MB tidak dikirim dan ditandai *Needs manual action*.

## Prinsip keamanan

- Read-only: aplikasi tidak pernah mengeksekusi, memodifikasi, atau mengunggah file yang dipindai.
- Berjalan sebagai user biasa (`asInvoker`), tanpa elevasi.
- Lookup threat intelligence bersifat opt-in dan hanya boleh mengirim koordinat package atau SHA-256.
- Output AI selalu ditandai sebagai hipotesis sampai divalidasi manusia; AI hanya memakai model lokal.
- Server MCP read-only secara default, dibatasi ke satu folder, dan diaudit.

## Lisensi

Azura WebGuard Inspector dirilis di bawah [lisensi MIT](LICENSE). Tool pihak ketiga yang dibundel memakai lisensinya
masing-masing: Gitleaks (MIT), OSV-Scanner (Apache-2.0) dan YARA-X (BSD-3-Clause), lihat `installer/licenses/`.
Rule `rules\yara\php-malware-finder.yar` adalah turunan php-malware-finder dan tetap berlisensi LGPL-3.0
(teks lisensi di sebelahnya).
ClamAV (GPL-2.0), Semgrep, DevSkim (MIT), Retire.js (Apache-2.0), Trivy (Apache-2.0), Psalm (MIT), CodeQL (GitHub CodeQL Terms), Claude Code, Obsidian dan LM Studio tidak dibundel;
dipasang terpisah sesuai lisensinya.

## Changelog

**1.6.1** — Kartu *Last scan* di Overview tetap menampilkan tanggal scan terakhir yang selesai: tidak lagi kosong saat scan baru dimulai atau dibatalkan, dan saat aplikasi dibuka diambil dari Scan History. Keterangannya kini menyebut nama folder yang di-scan. 141 tests.

**1.6.0** — Engine baru **Psalm (taint analysis)** (MIT) untuk PHP dan Laravel: mengikuti input pengguna lintas fungsi dan file sampai ke SQL, shell, path file, `unserialize`, HTML, redirect dan request keluar, dengan jejak aliran data di bukti temuan. Psalm hanya menerima salinan file `.php` proyek (tanpa `vendor`, Composer dan `psalm.xml` proyek), jadi kode proyek tidak pernah dijalankan; stub Laravel milik Azura menggantikan plugin Laravel yang mem-boot aplikasi. Dipasang dari Setup atau `install-deps.ps1 -Psalm` (memakai PHP 8.2+ yang sudah ada, termasuk Herd, XAMPP dan Laragon, atau memasang PHP 8.4 lewat winget); `psalm.phar` di-update dari *Settings → Components* dengan SHA-256 dicek. 140 tests.

**1.5.0** — Engine baru **Trivy (mode config)** (Apache-2.0) untuk salah konfigurasi di Dockerfile, Kubernetes, Terraform, Helm, CloudFormation dan Azure ARM (Medium ke atas), offline dengan check bawaan Trivy. Trivy hanya menerima salinan file infrastruktur sehingga `trivy.yaml`/`.trivyignore` proyek tidak terbaca, dan modul Terraform remote tidak pernah diunduh (proxy mati, PATH tanpa git, TEMP milik scan). Dipasang dari Setup atau `install-deps.ps1 -Trivy` (winget), di-update dari *Settings → Components*. Rule YARA **php-malware-finder** (LGPL-3.0) untuk web shell dan backdoor PHP, di-port ke YARA-X dan dikurasi supaya tidak berisik di proyek Laravel. Bersama rule bawaan, YARA-X kini menangkap 7 dari 10 sampel web shell uji (sebelumnya 4): kode berpassword hash, PHP di dalam file gambar, `preg_replace` /e, `extract($_REQUEST)`, nama fungsi yang di-encode, dan launcher b374k/weevely3/c99. Dua rule YARA bawaan tidak lagi berisik: `powershell_download_execute` mengabaikan dokumen dengan blok kode Markdown (perintah instalasi seperti php.new di `AGENTS.md`/`CLAUDE.md`), dan `php_chr_obfuscation` hanya menghitung kode ASCII yang bisa dicetak (32–126) sehingga tabel transliterasi seperti `doctrine/inflector` tidak lagi ditandai. Variabel lingkungan `AZURA_SETTINGS_FILE` memilih file settings terpisah (untuk demo dan screenshot). 136 tests.

**1.4.0** — Engine baru **Retire.js** (Apache-2.0) untuk library JavaScript rentan yang disalin ke proyek (`wwwroot/lib`, `Scripts`, folder vendor), yang tidak terlihat oleh OSV-Scanner. Dijalankan dengan `node.exe` (bukan skrip `.cmd`) dari folder milik Azura, offline dengan data kerentanan lokal yang diperbarui harian seperti signature ClamAV. Satu temuan per salinan library berisi semua advisory dan versi upgrade yang menutup semuanya (proyek uji: 1.719 advisory menjadi 356 temuan, sekitar 9 detik). Temuan di folder `dist`/`build` tetap dilaporkan. Dipasang dari Setup atau `install-deps.ps1 -RetireJs`, di-update/di-repair dari *Settings → Components*. Scan ulang lebih hemat: **CodeQL** hanya menganalisis ulang bila file source bahasanya (atau `.csproj`/`Directory.Packages.props`) ditambah, diubah atau dihapus; perubahan README, gambar atau JSON tidak lagi memicu analisis penuh (sebelumnya bisa ±28 menit). **Semgrep** kini memakai ulang hasil file yang tidak berubah walaupun ada file yang tidak bisa di-parse: catatan yang stabil seperti itu ditampilkan sebagai *Note* dan tetap disimpan, sedangkan peringatan seperti timeout atau file terkunci tetap memaksa scan penuh berikutnya. Saat scan baru dimulai, *File Inventory* dan *Findings* dikosongkan (Findings menampilkan "Scanning…") sampai hasil scan baru masuk, sehingga daftar file dan temuan scan sebelumnya tidak lagi terlihat seolah milik scan yang sedang berjalan; scan lama tetap ada di *Scan History*. Perbaikan: tombol Update untuk DevSkim (dotnet tool) kini muncul di *Components*. Homepage dan screenshot README diperbarui ke tampilan 1.4.0. 132 tests.

**1.3.1** — Filter severity (All, Critical, High, Medium, Low) di bawah judul *Security Findings*, bisa digabung dengan pencarian dan menampilkan jumlah temuan yang terlihat. Tombol engine di *Settings → Engines* kini langsung tersimpan tanpa menekan Save, sehingga CodeQL yang dinyalakan langsung ikut di scan berikutnya. 122 tests.

**1.3.0** — Dua engine baru lewat pembaca **SARIF** bersama (`SarifReader`: path relatif/`%SRCROOT%`/`file://`, baris kode dibaca dari file dan diredaksi, CWE dari tag, `security-severity`, langkah aliran data source → sink sebagai bukti, saran pengganti dan tautan panduan sebagai remediasi). **DevSkim** (Microsoft, MIT) aktif secara default; **CodeQL** opsional dan mati secara default (lambat, lisensi terbatas), menganalisis salinan berisi file source saja sehingga tidak ada `dotnet restore`, Maven/Gradle atau skrip proyek yang berjalan, dan dilewati bila tidak ada file yang berubah. Keduanya tampil di *Settings → Components* (DevSkim di-update/di-repair lewat `dotnet tool`) dan bisa dipasang dari Setup atau `install-deps.ps1 -DevSkim -CodeQL`. Laporan PDF memuat bagian **Finding details and remediation**: satu blok per temuan (bernomor sama dengan tabel) berisi deskripsi, bukti teredaksi, referensi CWE/advisory, **rekomendasi remediation** (dari engine, atau panduan umum sesuai kategori bila engine tidak memberi), **status remediation** (fix diterapkan/dibatalkan/diusulkan, verdict, catatan reviewer) serta analisis AI dan fix lengkap dengan diff. Maksimal 400 temuan dirinci (temuan dengan aktivitas selalu dirinci); sisanya tetap di tabel dan ekspor JSON. 120 tests.

**1.2.2** — Semgrep dijalankan dari lingkungan Python milik Azura (`%LOCALAPPDATA%\WebGuardInspector\python\semgrep`), terpisah dari paket Python lain: paket seperti `mcp` 2.x yang dipasang program lain (mis. ComfyUI) tidak lagi membuat Semgrep gagal start. Azura mencari Semgrep di sana lebih dulu; Update dan Repair memakai Python lingkungan itu; `install-deps.ps1` memasang Semgrep ke lingkungan tersebut. `global.json` kini mengizinkan SDK .NET versi mayor yang lebih baru. 112 tests.

**1.2.1** — Perbaikan instalasi rusak dari *Settings → Components*: engine yang tidak bisa start karena file yang dibutuhkan hilang atau rusak (mis. ClamAV tanpa `libcrypto-3-x64.dll`, kode 0xC0000135) ditandai *Needs repair* dengan tombol **Repair** yang memasang ulang sesuai cara pemasangannya (`winget install --force`, `pip install --force-reinstall`, atau unduh ulang alat bawaan dengan cek SHA-256); pemberitahuan saat start juga menyebutnya. Dialog sistem Windows "The code execution cannot proceed" tidak lagi muncul untuk program yang dijalankan Azura. 111 tests.

**1.2.0** — AI lokal ikut dinyalakan saat Azura dibuka: lewat `lms` (CLI LM Studio) Azura menyalakan server lokal dan memuat model AI Analyst (atau model chat pertama yang sudah diunduh) bila belum ada yang termuat, di background tanpa menahan jendela. Pengaturan baru di *Settings → AI Analyst*: nyalakan otomatis, GPU offload (`auto`, `off`, `max` atau 0–1, mis. `0.75` untuk GPU terintegrasi) dan panjang konteks. Status dan tombol *Start local AI* di panel kiri bawah. Hanya untuk endpoint LM Studio (port 1234); tidak ada yang diunduh. 109 tests.

**1.1.2** — Batas waktu AI lokal diperpanjang untuk model besar di CPU (mis. Qwen 27B, sekitar 1 token/detik): AI Analyst 30 menit (sebelumnya 5), Fixing dengan model lokal 60 menit (sebelumnya 10). Batas waktu yang habis kini dilaporkan sebagai "model tidak menjawab dalam N menit" (sebelumnya terbaca "canceled"), dan pesan progres menjelaskan lamanya.

**1.1.1** — Lookup online (MalwareBazaar, ThreatFox, OSV.dev, CISA KEV) dicoba ulang otomatis hingga 2 kali bila layanan sedang bermasalah (408, 429, 5xx seperti 502 Bad Gateway, koneksi putus, timeout), dengan jeda 1 dan 3 detik atau sesuai Retry-After (maks. 10 detik); error permanen seperti kunci salah tidak diulang. Peringatan Malware hash lookup kini menyebut layanan, jumlah dan alasan kegagalan, serta bahwa file tersebut dicek ulang pada scan berikutnya. 106 tests.

**1.1.0** — Scan History permanen: setiap sesi scan dan fixing disimpan di `%LOCALAPPDATA%\WebGuardInspector\history` (bertahan setelah restart, maks. 200 sesi) beserta aktivitasnya (scan, verdict, analisis AI, usulan fix, Apply, Undo, export). Klik sebuah sesi untuk resume: angka per severity, status temuan, jumlah aktivitas dan linimasa. Setiap kegiatan dicatat lengkap: analisis AI (ringkasan, alasan risiko, usulan remediation; juga yang diambil dari Second Brain, gagal atau dibatalkan), usulan fix (penjelasan, diff, perintah lanjutan) dan fix yang diterapkan (remediation, diff, lokasi backup dan salinan wreck); di linimasa lewat *Show details*. Export laporan **PDF** (tanpa dependency: sesi, ringkasan, engine, temuan, linimasa, lalu bagian *AI analyses and remediation* dengan teks lengkap dan diff berwarna; secret diredaksi) atau JSON. 104 tests.

**1.0.1** — Settings → Components: komponen yang dipasang lewat winget hanya ditawari update bila katalog winget sudah memuat versi baru (rilis GitHub biasanya lebih dulu); jawaban winget "tidak ada versi baru" ditampilkan sebagai info, bukan error. 101 tests.

**1.0.0** — Rilis produksi pertama. Second Brain lebih dulu: scan ulang hanya mengirim file yang berubah ke engine (cache per folder, `IIncrementalSecurityEngine`, `FileScanResultCacheStore`); engine *Second Brain memory* untuk file identik yang sudah dikonfirmasi berbahaya; keputusan berlaku untuk file identik di proyek lain; fix yang pernah diterapkan dan analisis AI lama dipakai ulang; keputusan serupa disertakan di prompt AI. Diuji dengan engine asli: scan ulang tanpa perubahan 26,7 s → 3,9 s. 100 tests.

**0.11.0** — Pilihan provider untuk Fixing: Claude (Claude Code CLI) atau model lokal (LM Studio/Ollama) di Settings dan wizard; `LocalModelCodeFixer` + `SelectableCodeFixer`; batas ukuran per provider (`FixLimits`); teks halaman Fixing netral. Diuji live dengan qwen/qwen3.5-9b di LM Studio. 95 tests.

**0.10.3** — Fixing untuk file besar dan lockfile: cuplikan di sekitar temuan untuk file > 200.000 karakter; temuan dependency di lockfile diperbaiki lewat manifest + perintah regenerasi lockfile (ditampilkan, bisa disalin, tidak dijalankan). Diuji live dengan Claude pada `laravel/framework` 11.51.0 (`composer.lock` 464 KB). 92 tests.

**0.10.2** — ClamAV cepat untuk proyek besar: clamd sementara + klien `clamdscan` paralel (49.695 file dalam ~6 menit, sebelumnya timeout 10 menit); fallback ke `clamscan` bila clamd tidak bisa start; hasil yang sudah ada dipertahankan bila waktu habis. 88 tests.

**0.10.1** — Shortcut *Install or repair dependencies* kini juga memasang ClamAV (+ signature); langkah Security engines di wizard menjelaskan Semgrep dan ClamAV.

**0.10.0** — ClamAV
- Engine `ClamAvEngine`: ClamAV memindai semua file hasil inventory (`--file-list` tanpa BOM, batas 100 MB per file); deteksi menjadi
  finding Malware (Critical), PUA/heuristik Medium, signature tidak resmi High. Engine siap hanya bila database signature ada.
- `ClamAvDatabase`/`ClamAvSignatureDatabase`: freshclam dengan konfigurasi Azura ke folder per-user, versi daily/main dari header CVD,
  penanda update terakhir. Komponen *ClamAV* (winget) dan *ClamAV signatures* (diperbarui otomatis saat start bila sudah ada).
- Setup: opsi ClamAV (winget + unduh signature). About mencantumkan lisensi ClamAV (GPL-2.0, tidak dibundel). 86 tests.

**0.9.0** — Update komponen
- `ComponentUpdateService`: versi terbaru Semgrep (PyPI), Gitleaks/OSV-Scanner/YARA-X (GitHub) dan Claude Code (npm); update sesuai
  sumber instalasi (aset GitHub dengan verifikasi SHA-256, winget, pip, `claude update`).
- Settings → Components dengan Update per komponen dan Update all; popup saat start bila ada versi baru, membuka Components.
- About menampilkan Environment (aplikasi, MCP server, .NET, Windows, AI lokal). 82 tests.

**0.8.0** — Updates dan About
- `GitHubUpdateService`: cek GitHub Releases (harian saat start bila diizinkan, atau manual), unduh installer hanya dari rilis repo
  ini, verifikasi SHA-256, jalankan setelah konfirmasi. Pemberitahuan update di top bar; opsi update di wizard (langkah Privacy).
- Settings → Updates dan About: identitas, komponen dan versi, lokasi data dengan tombol Open, lisensi pihak ketiga.
- `build-installer.ps1` menulis `<setup>.sha256`. 78 tests.

**0.7.0** — Installer dan wizard first-run
- `installer\build-installer.ps1` + `azura.iss` (Inno Setup 6): Setup.exe self-contained win-x64, engine Gitleaks/OSV-Scanner/YARA-X
  dibundel beserta lisensinya, dependencies opsional (Semgrep, Claude Code, Obsidian, LM Studio) lewat `install-deps.ps1`.
- Wizard first-run wajib 8 langkah (`SetupWizardViewModel`), bisa diulang dari Settings; shortcut aplikasi diblokir selama wizard tampil.
- Diuji: install silent per-user, aplikasi terpasang berjalan (5/5 engine siap), uninstall bersih. 73 tests.

**0.6.1** — Rule PHP, nama dan ikon Azura
- Aplikasi bernama **Azura** (sub: WebGuard Inspector) dengan logo ksatria; ikon dipakai untuk exe, jendela, taskbar dan `WebGuard.Mcp.exe`.
- 13 rule Semgrep PHP (taint dari input request: SQLi, command/code injection, file inclusion, path traversal, unserialize, XSS;
  serta kredensial hardcoded, hash password lemah, TLS off, `preg_replace` /e, remote code load, `extract`).
- 7 rule YARA-X untuk obfuscation/backdoor PHP dan admin WordPress tersembunyi.
- Evidence Semgrep kini diredaksi; redactor juga menangkap `define('KEY', '…')` dan `'password' => '…'`. 70 tests.
- Fixing: versi lama file yang diperbaiki disimpan sebagai salinan berkomentar `*.wreck` di folder `wreck` proyek (tidak di-scan).
- Catatan Second Brain ditulis langsung (tanpa file sementara + rename): Obsidian melewatkan event rename saat scan menulis
  banyak catatan sekaligus, sehingga sebagian catatan "not found" sampai Obsidian di-reload.

**0.6.0** — Fixing dengan Claude
- Halaman Fixing: usulan perbaikan per temuan lewat Claude Code CLI (tanpa tool, tanpa akses proyek), diff, Apply dengan backup, Undo.
- `FixPatcher` (edit persis, sadar redaksi, all-or-nothing) dan `FixApplier` (backup di luar proyek, BOM/CRLF dijaga).
- Saran false positive dengan konfirmasi; usulan disimpan sebagai analisis AI di Second Brain (diff diredaksi).
- `ExternalProcessRunner` dapat mengirim stdin. 67 tests; diuji live dengan Claude Code 2.1.317.

**0.5.0** — Phase 4 (Second Brain)
- `ObsidianSecondBrain`: catatan Markdown di vault Obsidian untuk setiap scan (termasuk yang aman), temuan, proyek, aturan, dashboard.
- Validasi dua arah (aplikasi ↔ properti `status` Obsidian) dan diterapkan ke scan berikutnya; temuan yang hilang ditandai `present: false`.
- Analisis AI tersimpan sebagai hipotesis; tombol *Open in Obsidian*; halaman Second Brain dengan pencarian kata kunci + semantik.
- Tool MCP `search_similar_findings` dan `save_security_finding`. 59 tests; diuji live di vault pengguna.

**0.4.0** — Phase 3
- `LocalAiSecurityAnalyst` + `OpenAiCompatibleClient` (LM Studio/Ollama/llama.cpp, hanya localhost), tombol *Analyze with AI* di Findings.
- `FindingContextBuilder`, `SourceRedactor`, `ProjectScope` di Core: konteks bernomor baris, redaksi secret, scope folder.
- Server MCP stdio `WebGuard.Mcp` (JSON-RPC 2.0, MCP 2025-06-18): 7 tool, approval via `--allow`, anotasi tool, audit log.
- Halaman AI Analyst: status runtime, katalog tool, konfigurasi klien MCP + perintah Claude Code.
- Status engine, AI dan intelligence dicek bersamaan saat aplikasi dibuka. 53 tests.
- Diuji live dengan LM Studio + Qwen3.5 9B: analisis RCE `eval` dan secret Stripe benar, secret tidak terkirim ke model.

**0.3.0** — Phase 2
- Adapter Semgrep, Gitleaks, OSV-Scanner, YARA-X di atas `ExternalToolEngine` + `ExternalProcessRunner`.
- `LocalFolderScanner` menjalankan engine (fase *Analyzing*), memfilter finding di luar inventory, dedupe per fingerprint.
- Intelligence: OSV.dev, MalwareBazaar + ThreatFox, `FileIntelligenceCache`; semua opt-in.
- `IFindingEnricher` + `KnownExploitedEnricher`: CVE di katalog CISA KEV ditandai KEV dan dinaikkan ke Critical setelah engine selesai.
- UI: path engine dan Auth-Key di Settings, lookup package di Intelligence, detail finding (evidence, referensi, remediasi).
- 42 tests (parser, orkestrasi, process runner, privasi intelligence, enricher KEV, ThreatFox).
- Diuji dengan tool asli: Semgrep 1.183, Gitleaks 8.30, OSV-Scanner 2.7, YARA-X 1.22 (rule ID Semgrep tanpa path instalasi, retry saat file terkunci, redaksi parsial Gitleaks); KEV diuji live: Log4Shell CVE-2021-44228 ditandai.

**0.2.0**
- Desain baru: sidebar 8 halaman, alur Select Folder → Scan → Investigate, stat cards, inventory + detail panel, dark/light theme.
- Scanner: hashing paralel, progress berbasis byte, `ScanOptions` yang bisa dikonfigurasi, `LastModified`, durasi hash, jumlah folder dikecualikan.
- Report JSON schema 1.1 (camelCase, enum sebagai string, ringkasan engine, daftar findings).
- Kontrak Phase 2–4 dan stub *Planned*.
- ViewModel dipindah ke `WebGuard.Presentation`; 23 tests (v0.1: 1 smoke test).

**0.1.0** — Inventory folder lokal, SHA-256, dashboard WPF, cancel, ekspor JSON.
