<div align="center">

<p>
  <strong>English</strong> · <a href="README.fa.md">فارسی (Persian)</a>
</p>

<img src="apps/winlock-ui/src/assets/winlock-logo.png" alt="WinLock — Window-Core Seal Logo" width="128" />

<h1>WinLock</h1>

<p>
  <strong>Open-source, native Windows 10 &amp; 11 application locker built with Rust, Tauri v2, and authentic Fluent 2 / WinUI 3 design.</strong>
</p>

<p>
  <a href="https://github.com/nexu3s/winlock/releases/latest">
    <img src="https://img.shields.io/github/v/release/nexu3s/winlock?display_name=tag&style=flat-square&color=0078D4" alt="Latest Release" />
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/License-GPL--3.0--or--later-blue.svg?style=flat-square" alt="License: GPL-3.0-or-later" />
  </a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20(x64%20%26%20ARM64)-0078D4?style=flat-square&logo=windows11&logoColor=white" alt="Windows 10/11 x64 & ARM64" />
  <img src="https://img.shields.io/badge/Built%20with-Rust%20%2B%20Tauri%20v2-orange?style=flat-square&logo=rust&logoColor=white" alt="Rust + Tauri v2" />
  <img src="https://img.shields.io/badge/Privacy-100%25%20Offline%20%E2%80%A2%20Zero%20Telemetry-107C10?style=flat-square" alt="100% Offline, Zero Telemetry" />
</p>

<p>
  <a href="https://nexu3s.github.io/winlock/"><strong>Website &amp; Guides</strong></a> ·
  <a href="https://github.com/nexu3s/winlock/releases/latest"><strong>Download WinLock v1.0.4</strong></a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#features">Features</a> ·
  <a href="#architecture--security-model">Security Model</a> ·
  <a href="#build-from-source">Build From Source</a>
</p>

<br />

<img src="docs/assets/winlock-demo.gif" alt="WinLock Interactive Showcase — Dashboard, Windows Hello Lock Gate, Stream Guard, Repair Mode, and Persian RTL" width="900" />

</div>

---

## Why WinLock?

Most Windows app lockers either rely on sluggish polling loops that expose your app's splash screen before locking, use dated UIs that clash with Windows 11, or ship closed-source binaries you cannot audit.

**WinLock** combines a hardened **`LocalSystem` Rust Windows Service** with a **pure Windows 11 Fluent 2 / WinUI 3 interface** — locking classic **Win32 `.exe`**, **Microsoft Store (UWP/MSIX)**, **already-running / System-Tray apps**, and even **Administrator / UAC-elevated apps** in **under 15 milliseconds**, with **zero telemetry** and **100% local cryptography**.

---

## Screenshots

<table>
  <tr>
    <td width="50%">
      <strong>Sub-15ms App Lock Overlay (Windows Hello Default)</strong><br />
      <img src="docs/screenshots/lock-overlay-dark.png" alt="WinLock Sub-15ms App Lock Overlay" />
    </td>
    <td width="50%">
      <strong>Stream Guard &amp; Panic Veil (<code>Ctrl+Shift+H</code>)</strong><br />
      <img src="docs/screenshots/stream-guard-dark.png" alt="WinLock Stream Guard" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>1-Click Repair &amp; Guest / Lend My PC Mode</strong><br />
      <img src="docs/screenshots/repair-mode-dark.png" alt="WinLock Repair and Guest Mode" />
    </td>
    <td width="50%">
      <strong>Self-Locking App Gate (Windows Hello Default)</strong><br />
      <img src="docs/screenshots/lock-gate-dark.png" alt="WinLock Self-Locking App Gate" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>Interactive First-Run Spotlight Tour</strong><br />
      <img src="docs/screenshots/spotlight-tour-dark.png" alt="WinLock Interactive Spotlight Tour" />
    </td>
    <td width="50%">
      <strong>Light Mode &amp; Wallpaper Mica Settings (EN)</strong><br />
      <img src="docs/screenshots/settings-light-en.png" alt="WinLock Light Mode Settings" />
    </td>
  </tr>
  <tr>
    <td colspan="2" align="center">
      <strong>Native Persian (فارسی) RTL Support — Windows 11 Light Mode</strong><br />
      <img src="docs/screenshots/home-light-fa.png" alt="WinLock Persian RTL Light Mode" width="760" />
    </td>
  </tr>
</table>

---

## Features

### Real-Time Sub-15ms Process Interception
- **Dual-Engine Guard (`WinLockService`):** Combines **ETW (`Microsoft-Windows-Kernel-Process`)** with a **12ms Toolhelp32 fast-path accelerator** to suspend (`NtSuspendProcess`) locked apps before their splash screen or main window paints.
- **Instant Lock for Already-Running &amp; System-Tray Apps:** The moment you add an app that is already open (or minimized in the System Tray), WinLock immediately suspends and hides its windows and resumes/restores them cleanly upon unlock.
- **Cross-Session Elevated App Protection:** Session 0 → Session 1 `LocalSystem` window hiding cleanly locks **UAC / Administrator** apps (such as device utilities or system tools) without UIPI blocks.
- **Multi-Process Grouping:** Browsers (Chrome, Edge, Brave, Firefox) and Electron apps trigger a single unified unlock prompt instead of spamming multiple popups.
- **Anti-Rename Cryptographic Identity:** Fingerprints every Win32 app by **PE `SHA-256` hash + `OriginalFilename`**, so renaming or copying an `.exe` to another directory cannot bypass the lock.

### Multi-Layer Authentication &amp; Encrypted Vault
- **Windows Hello (One-Tap Default):** Uses native fingerprint, facial recognition, or Windows PIN bound directly to the lock window.
- **Flexible Fallback Methods:** **Master Password**, **4–12 digit PIN** (with optional Keypad Scramble), **Pattern Lock** (3×3 / 4×4 / 5×5 with optional Stealth Mode), **RFC 6238 Authenticator (TOTP 2FA)** with live QR enrollment, and **8 Single-Use Recovery Keys**.
- **Hardened Cryptography:** **Argon2id** (`m=65536, t=3, p=4`), **AES-256-GCM** encrypted SQLite vault with per-row AAD, Windows **DPAPI** key wrapping, persistent exponential brute-force lockout, and zeroized in-memory secrets.
- **Self-Locking WinLock App Gate &amp; Silent Boot:** Opening WinLock from the System Tray or shortcut always requires authentication — while launching minimized at Windows startup (`--minimized`) stays completely silent without interrupting your sign-in.
- **Tamper-Evident Audit Chain:** Every lock, unlock, failed attempt, and settings change is sealed into a **SHA-256 hash-chained Audit Log** with integrity verification and Excel-safe CSV export.

### Signature Privacy Modes
- **Stream Guard &amp; Panic Veil (`Ctrl+Shift+H`):** Automatically hides &amp; locks private apps and mutes Windows corner Toast notifications whenever **OBS Studio, Zoom, Microsoft Teams, Discord, or Slack** starts — zero DLL injection, antivirus-clean. Lock prompts enforce `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` so they stay invisible in screen shares and recordings.
- **1-Click Repair &amp; Guest / Lend My PC Mode:** Strict allowlist lockdown (`Repair Diagnostic`, `Guest`, or `Custom`) that blocks personal apps and **28 administrative tools** (including renamed copies), includes a **BitLocker pre-flight check**, and shows a **"While you were away"** report of blocked attempts when you exit.

### Authentic Windows 11 Experience
- **Live System Theme Sync:** Mirrors Windows **Light / Dark Mode** (including *Auto Dark Mode*), live **Windows Accent Color**, and focus-invariant **Wallpaper Mica / Mica Alt / Acrylic** backdrops.
- **Full Bilingual Localization:** Instant switching between **English (LTR)** and **Persian / فارسی (RTL)** with full layout mirroring.
- **Guided Setup Wizard &amp; Spotlight Tour:** 4-step first-run onboarding (Preferences → Master Password → PIN &amp; Pattern → Windows Hello &amp; TOTP 2FA → Recovery Keys) followed by an animated 7-step Interactive Spotlight Tour (with Skip &amp; Replay).
- **Standard Windows Integration:** Start-with-Windows toggle, configurable Close button (`Minimize to Tray` vs `Quit`), encrypted portable vault backups (`WLBK1`), and **automatic SHA-256 verified GitHub update popup** (checks at most once per 12h when opened, with a 1-click opt-out toggle in Settings).

---

## Installation

### Download Installer (Recommended)

Grab the latest standalone installer from [**GitHub Releases**](https://github.com/nexu3s/winlock/releases/latest):

| Architecture | Installer | Verification |
| :--- | :--- | :--- |
| **x64 (64-bit)** | [`WinLock-Setup-1.0.4-x64.exe`](https://github.com/nexu3s/winlock/releases/latest/download/WinLock-Setup-1.0.4-x64.exe) | Verified via [`SHA256SUMS.txt`](https://github.com/nexu3s/winlock/releases/latest/download/SHA256SUMS.txt) &amp; [Download Hub](https://nexu3s.github.io/winlock/#/download) |
| **ARM64** | [`WinLock-Setup-1.0.4-arm64.exe`](https://github.com/nexu3s/winlock/releases/latest/download/WinLock-Setup-1.0.4-arm64.exe) | Verified via [`SHA256SUMS.txt`](https://github.com/nexu3s/winlock/releases/latest/download/SHA256SUMS.txt) &amp; [Download Hub](https://nexu3s.github.io/winlock/#/download) |

1. Download the installer for your architecture (and optionally verify its hash against [`SHA256SUMS.txt`](https://github.com/nexu3s/winlock/releases/latest/download/SHA256SUMS.txt)).
2. Run the setup and approve UAC elevation. It installs to `C:\Program Files\WinLock\`, registers &amp; starts **`WinLockService`** (`LocalSystem`, `AutoStart`), and launches the guided Setup Wizard.
3. Uninstall cleanly anytime from **Windows Settings → Apps → Installed apps**.

> **About Windows SmartScreen:** WinLock is an independent open-source project and its installer is not yet signed with a paid EV certificate, so Windows SmartScreen may show a notice on first run until reputation builds or open-source code signing is enabled. Every release asset is built directly from this repository by GitHub Actions — verify via `SHA256SUMS.txt`, inspect the VirusTotal scan, or build from source below.

---

## Build From Source

### Prerequisites
- Windows 10 (2004+) or Windows 11 (x64 or ARM64)
- Rust toolchain (`rustup`, MSVC target) + Visual Studio 2022 C++ Build Tools (Windows 10/11 SDK)
- Node.js 22+ &amp; npm
- [Inno Setup 6](https://jrsoftware.org/isinfo.php) *(only needed to compile the `.exe` installer)*

```powershell
# 1. Run all 70 Rust unit, cryptographic, IPC & live E2E tests
cargo test --workspace

# 2. Build frontend + Release binaries + standalone Inno Setup installer
powershell -ExecutionPolicy Bypass -File .\installer\build-installer.ps1
```

To run locally in unprivileged `--dev` mode without installing the Windows Service:

```powershell
powershell -ExecutionPolicy Bypass -File .\run-winlock.ps1
```

---

## Architecture &amp; Security Model

WinLock cleanly isolates its unprivileged desktop UI from its privileged `LocalSystem` enforcement engine across four Rust crates and a Tauri v2 desktop host:

| Component | Responsibility |
| :--- | :--- |
| `crates/winlock-core` | Pure-Rust Argon2id, AES-256-GCM, TOTP, policy engine, SQLite encrypted vault, and SHA-256 audit chain |
| `crates/winlock-ipc` | Typed JSON protocol over SDDL-hardened Windows Named Pipes (`\\.\pipe\winlock-ipc`) with peer identity checks |
| `crates/winlock-windows` | ETW + 12ms process monitor, `NtSuspendProcess`, cross-session window hiding, PE SHA-256, Windows Hello, DPAPI, and Wallpaper Mica |
| `crates/winlock-service` | Hardened `LocalSystem` SCM Windows Service (`--service`) and local dev daemon (`--dev`) |
| `apps/winlock-ui` | Tauri v2 + React 19 + TypeScript + Tailwind CSS v4 WinUI 3 app, System Tray, and `WDA_EXCLUDEFROMCAPTURE` Lock Overlay |

See [ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY.md](SECURITY.md), and [SECURITY_CHECKLIST.md](SECURITY_CHECKLIST.md) for the complete architecture and threat model.

---

## Contributing &amp; License

Contributions, bug reports, translations, and security reviews are warmly welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY_CHECKLIST.md](SECURITY_CHECKLIST.md) before opening a pull request.

WinLock is licensed under the **GNU General Public License v3.0 or later** ([`GPL-3.0-or-later`](LICENSE)).
- Free and open-source for personal use, security auditing, and community contributions.
- Strong copyleft protects the project against closed-source commercial rebranding while keeping the core transparent and trustworthy. For commercial / enterprise licensing inquiries, please open a discussion or contact the maintainer.
