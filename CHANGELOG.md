# Changelog

All notable changes to **WinLock** are documented in this file.

## [1.0.2] — Repair Mode Hardening: Auto-Close Open Apps & Zero Background Log Spam

### Improved & Fixed
- **Automatic closure of already-open disallowed apps on Repair Mode activation:**
  - Enabling Repair / Guest Mode now immediately hides and closes all already-open disallowed desktop apps (including multi-process browser/Electron child processes), configured locked tray apps, and open restricted admin tools (`Task Manager`, `PowerShell`, `CMD`, `Registry Editor`, `Windows Settings`, etc.) — while preserving allowed apps, Windows OS plumbing, and WinLock itself.
  - Added fast cross-session visible desktop window PID enumeration (`--session-visible-pids`) so Session 0 `LocalSystem` accurately detects open GUI windows in Session 1.
- **Eliminated Repair Mode audit log spam from Windows background processes:**
  - Repair Mode now ignores non-interactive Session 0 background services/daemons (e.g. `SearchProtocolHost.exe`, third-party backup/driver helpers) and genuine `%SystemRoot%` OS infrastructure (`conhost.exe`, `dllhost.exe`, `sihost.exe`, `taskhostw.exe`, `msedgewebview2.exe`, etc.) while keeping all 27 interactive admin tools (including renamed copies) strictly blocked.
  - Added 5-second per-application audit & report deduplication so multi-process launch bursts (e.g. Chrome spawning 15 helper processes) still terminate every process immediately while recording a single clean entry in the Audit Log and "While you were away" report.

## [1.0.1] — Hotfix: Instant Already-Running Locking & Embedded Windows Icon

### Fixed
- **Eliminated 30s+ freeze when locking already-running / System-Tray apps (e.g., Auto Dark Mode):**
  - `park_running_instances_for_app` now matches running processes instantly without SHA-256 hashing unrelated processes on disk (uses fast PE VersionInfo checks and only computes SHA-256 when file size matches).
  - Moved `inspect_pe_identity` off the async Tokio executor via `spawn_blocking`.
  - Switched window hide/restore calls from synchronous `ShowWindow` to asynchronous `ShowWindowAsync`, hide windows *before* `NtSuspendProcess`, and force-terminate timed-out cross-session helper processes so `ReadFile` can never block.
  - Added graceful `resume_all_on_shutdown()` when `WinLockService` stops/upgrades so parked processes are never stranded suspended.
  - Added per-app in-flight click guard in `AppsManager` and increased Windows Hello first-paint settle delay in `AppLockGate` to prevent WebView2 D3D11 startup race conditions.
- **Fixed stale icon on Windows Desktop & Start Menu shortcuts:**
  - Added explicit `cargo:rerun-if-changed=icons/icon.ico` directives in `apps/winlock-ui/src-tauri/build.rs` so `winlock-ui.exe` always embeds the new **Window-Core Seal** `.ico` resource.
  - Added `SHChangeNotify(SHCNE_ASSOCCHANGED)` + `ie4uinit.exe -show` in Inno Setup `CurStepChanged(ssPostInstall)` and clean `/IM` -> `/F /T` pre-upgrade shutdown so Windows Explorer immediately refreshes shortcut icons.

## [1.0.0] — Initial Public Release

### Added
- **Hardened LocalSystem Guard Service (`winlock-service`):**
  - Real-time `Microsoft-Windows-Kernel-Process` ETW monitoring paired with a 12ms fast-path accelerator for sub-15ms interception of Win32, UWP/MSIX, and UAC-elevated applications.
  - Cross-session Session 0 → Session 1 `LocalSystem` window hiding/restoration and minimized-state detection.
  - Upgrade-safe `--install`, `--stop`, and `--uninstall` SCM lifecycle commands with hardened DACL and automatic crash recovery (`1s / 5s / 10s`).
- **Cryptographic Vault & Multi-Factor Authentication (`winlock-core`):**
  - Argon2id credential hashing, AES-256-GCM encrypted SQLite vault with per-row AAD, and Windows DPAPI master key wrapping.
  - Windows Hello (default one-tap unlock), Master Password, PIN (with optional Scramble), Pattern Lock (3×3 / 4×4 / 5×5 with optional Stealth Mode), RFC 6238 Authenticator (TOTP 2FA), and 8 single-use Recovery Keys.
  - PE `SHA-256` + `OriginalFilename` anti-rename fingerprinting.
  - SHA-256 hash-chained tamper-evident Audit Log with chain verification and Excel-safe CSV export.
  - Encrypted portable `WLBK1` vault backup export and import.
- **Unique Privacy Modes:**
  - **Stream Guard & Panic Veil (`Ctrl+Shift+H`):** Auto-arms when OBS, Zoom, Teams, Discord, or Slack runs; hides/locks private apps and suppresses Windows Toast notifications without DLL injection.
  - **1-Click Repair & Guest Mode:** Strict allowlist lockdown blocking 28 administrative tools (including renamed copies), BitLocker pre-flight check, and post-session "While you were away" blocked-attempt report.
- **Native Windows 11 Fluent 2 / WinUI 3 Desktop App (`apps/winlock-ui`):**
  - Live Windows Light/Dark Mode sync, live Windows Accent Color ramp, and focus-invariant Wallpaper Mica / Mica Alt / Acrylic backdrops.
  - Full bilingual English (LTR) and Persian / فارسی (RTL) localization.
  - Self-locking WinLock App Gate + capture-excluded (`WDA_EXCLUDEFROMCAPTURE`) topmost Lock Overlay.
  - Guided 4-step First-Run Setup Wizard (Language/Theme, Master Password, PIN/Pattern, Windows Hello & Authenticator 2FA, Recovery Keys) + animated 7-step Interactive Spotlight Tour (with Skip & Replay).
  - Standard Windows app integration: Start with Windows toggle, configurable Close button behavior, silent `--minimized` Windows startup (no auto-popping Windows Hello), immediate lock & hide for already-running/tray apps, on-demand GitHub Releases update check, System Tray menu, and standalone Inno Setup 6 installers (`x64` & `ARM64`).
