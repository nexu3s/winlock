# WinLock Security Gate & Pentest Checklist

Every new feature or pull request in WinLock **MUST** pass this defensive security checklist before release.

## 1. Authentication & Authorization
- [ ] Every mutating IPC handler (`IpcRequest`) enforces `verify_auth_proof` and rejects unauthenticated/expired `admin_token`s.
- [ ] Sensitive credential changes (`UpdateAuthMethod`, `DisableAuthMethod`, `ResetCredentialsWithRecoveryKey`, `ImportEncryptedBackup`), `LockAllNow`, and `WorkstationLocked`/`SystemSuspend` immediately revoke all active `admin_tokens`.
- [ ] Failed authentication attempts (including App Lock Gate / `VerifyAuth`) increment `BruteForceGuard` exponential backoff and append to the tamper-evident SHA-256 Audit Log.
- [ ] `WindowsHello` IPC verification validates BOTH `ui_session_nonce` AND `peer.exe_path` against the trusted `winlock-ui.exe` binary.
- [ ] Opening or restoring `winlock-ui.exe` from the system tray requires authentication via `AppLockGate` when the vault is initialized.

## 2. Anti-Bypass & Process Enforcement
- [ ] Process matching uses cryptographic `SHA-256` and PE `OriginalFilename` (`PolicyEvaluator::matches_process_with_identity`) in BOTH real-time monitoring AND `LockAllNow`.
- [ ] Repair / Guest Allowlist Mode cross-checks PE `OriginalFilename` (`PolicyEvaluator::is_allowed_in_repair_mode_with_identity`) so renamed admin tools (`cmd.exe` -> `notepad.exe`) cannot bypass the allowlist.
- [ ] Core OS / self-process exclusions (`is_excluded_process_with_path`) validate `%SystemRoot%` or WinLock's verified directory so spoofed binaries (`C:\Temp\svchost.exe`, `C:\Temp\winlock-ui.exe`) are never excluded.
- [ ] Service process DACL hardening (`harden_current_process_dacl`) prevents non-admin `PROCESS_TERMINATE` and memory injection.

## 3. UI, WebView2 & Cryptography
- [ ] Strict Content Security Policy (`csp`) is enabled in `tauri.conf.json` (never `null`).
- [ ] Zero `dangerouslySetInnerHTML` or unsanitized HTML injection sinks in React components.
- [ ] Lock overlay enforces `WDA_EXCLUDEFROMCAPTURE` (`0x00000011`) against screen capture / streaming leaks.
- [ ] Offline `WLBK1` backups require a minimum 8-character passphrase and Argon2id + AES-256-GCM encryption.
- [ ] All secret buffers use `Zeroizing` and never leak into logs or IPC error strings.

## 4. Documentation & In-App Guide
- [ ] Every newly added feature or security setting is documented in both English and Persian inside `apps/winlock-ui/src/pages/Guide.tsx` and indexed in `TitleBar` search (`App.tsx`).
