# WinLock Architecture

WinLock uses a layered architecture that isolates cryptographic state and Windows process enforcement from the unprivileged desktop user interface.

---

## 1. Four-Layer Crate Split & Desktop UI

```text
+-----------------------------------------------------------------------+
|  apps/winlock-ui  (Interactive User Session / Tauri v2 + React 19)    |
|  - Dashboard, Apps Manager, Security, Audit Logs, Settings, Tray      |
|  - Topmost Lock Overlay (WDA_EXCLUDEFROMCAPTURE)                      |
+-----------------------------------+-----------------------------------+
                                    | Named Pipe (\\.\pipe\winlock-ipc)
                                    | Length-prefixed JSON + SDDL ACL
+-----------------------------------v-----------------------------------+
|  crates/winlock-service  (LocalSystem Windows Service or --dev mode)  |
|  - Guard engine, PID challenge grouping, 2FA, orphan safety, SCM      |
+-----------------+---------------------------------+-------------------+
                  |                                 |
+-----------------v-----------------+ +-------------v-------------------+
|  crates/winlock-core              | |  crates/winlock-windows         |
|  - Argon2id, AES-256-GCM          | |  - ETW/WMI process monitor      |
|  - Auth verifiers & policies      | |  - NtSuspend/Resume/Terminate   |
|  - SQLite encrypted vault         | |  - Win32 + UWP window hide/show |
|  - SHA-256 hash-chained audit log | |  - Windows Hello, DPAPI, DACL   |
+-----------------------------------+ +---------------------------------+
        ^
        | shared protocol & domain types
+-------+---------------------------+
|  crates/winlock-ipc               |
|  - Typed IpcEnvelope/Request/Event|
|  - Overlapped Named Pipe framing  |
+-----------------------------------+
```

### Layer Responsibilities

1. **`winlock-core`** — Platform-independent core security engine. Contains no Windows service or UI coupling, enabling fast deterministic unit testing of Argon2id hashing, AES-256-GCM sealing, PIN/Pattern/TOTP/Recovery Key verification, brute-force backoff, policy evaluation, encrypted SQLite vault operations, encrypted backup (`WLBK1`), and audit hash-chain verification.
2. **`winlock-ipc`** — Typed IPC schema (`IpcEnvelope`, `IpcRequest`, `IpcResponse`, `IpcEvent`) and dual-connection Windows Named Pipe transport. Enforces strict framing (`[u32 LE length][UTF-8 JSON]`, 4 MiB max), SDDL security descriptors, and peer process inspection.
3. **`winlock-windows`** — Native Win32/NT/WinRT OS abstraction layer for process discovery, monitoring, suspension, window hiding, DPAPI wrapping, DACL hardening, capture exclusion, and HWND-bound Windows Hello verification.
4. **`winlock-service`** — The enforcement daemon (`winlock-service.exe`). Supports both `--service` (Windows SCM `LocalSystem`, `%ProgramData%\WinLock\vault.db`) and `--dev` (foreground interactive session, `%LOCALAPPDATA%\WinLock\vault.db`).
5. **`apps/winlock-ui`** — Tauri v2 host (`winlock-ui-tauri`) + React 19 / TypeScript / Tailwind CSS frontend. Maintains a persistent `SubscribeEvents` connection for real-time lock prompts and short-lived RPC connections for user actions.

---

## 2. Cryptographic Design

### Key Hierarchy

1. **Master Data Encryption Key (`MasterKey`):**
   - 256-bit (`[u8; 32]`) random key generated from `OsRng` on vault initialization and wrapped in `Zeroize`/`ZeroizeOnDrop`.
   - Protected at rest by **Windows DPAPI** (`CryptProtectData` / `CryptUnprotectData`) with domain entropy `b"winlock-vault-v1"`:
     - `--service` mode uses `DpapiScope::LocalMachine`.
     - `--dev` mode uses `DpapiScope::CurrentUser`.
   - Startup checks `vault_meta["dpapi_scope"]` against the active runtime mode and fails closed on mismatch.
2. **Credential Verification (`Argon2id`):**
   - Production parameters: `Algorithm::Argon2id`, `Version::V0x13`, `m_cost = 65536` (64 MiB), `t_cost = 3`, `p_cost = 4`, 16-byte CSPRNG salt, 32-byte output stored as a PHC string.
   - Used for Master Password, 4–12 digit PIN, canonicalized Pattern (`"{dim}x{dim}:{n0}-{n1}-..."`), and one-time Recovery Keys (`XXXX-XXXX-XXXX-XXXX` in Base32).
3. **Record Encryption (`AES-256-GCM` with AAD):**
   - Binary SQLite BLOB envelope: `[0x01 version][12-byte CSPRNG nonce][ciphertext + 16-byte GCM tag]`.
   - Every encrypted record binds table and row identity via Associated Authenticated Data (`"winlock:v1:{table}:{record_id}"`), preventing row-swapping attacks across tables or records.
4. **Recovery Key Password Reset:**
   - Consuming a one-time Recovery Key updates `used_at` atomically in a SQLite transaction, replaces the Master Password Argon2id hash (and optionally clears PIN/Pattern), and preserves the existing `MasterKey` so all existing sealed records remain readable.
5. **Encrypted Backups (`WLBK1`):**
   - Exports vault configuration using a user-supplied passphrase stretched via Argon2id into a Key Encryption Key (KEK) and sealed with AES-256-GCM.
6. **Tamper-Evident Audit Log (`audit_logs`):**
   - Sequential hash chain anchored at `GENESIS_HASH` (`64` hex `'0'` chars).
   - Each entry computes `SHA-256(seq || timestamp || prev_hash || event_kind || target || outcome || details_canonical_json)` and seals `details` with `MasterKey`. `verify_chain` detects deleted, reordered, or altered entries.

---

## 3. Named Pipe SDDL & Windows Hello Trust Boundary

### Dual-Connection Named Pipe (`\\.\pipe\winlock-ipc`)

- **RPC Connections:** Short-lived request/response exchanges (`IpcEnvelope::Request` -> `IpcEnvelope::Response`).
- **Event Stream:** Long-lived connection sending `IpcRequest::SubscribeEvents`, receiving `IpcResponse::Subscribed { session_nonce }`, and streaming `IpcEnvelope::Event`.
- **Overlapped Multi-Instance Loop:** Upon accepting a connection, the server immediately allocates the next `CreateNamedPipeW(..., PIPE_REJECT_REMOTE_CLIENTS)` instance before dispatching the peer task, ensuring concurrent RPC calls never block behind the event stream.

### SDDL Access Control

- `PipeSecurityMode::ServiceLocalSystem`: `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)` (System, Built-in Administrators, Interactive Users).
- `PipeSecurityMode::CurrentUserOnly` (`--dev`): `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;<USER_SID>)`.

### Windows Hello Peer Verification

Because any interactive user process (`IU`) can open the service pipe in `ServiceLocalSystem` mode, `CredentialInput::WindowsHello { ui_session_nonce }` is **never** trusted solely by payload:
1. `ui_session_nonce` must match an active `SubscribeEvents` session.
2. `GetNamedPipeClientProcessId` + `QueryFullProcessImageNameW` on the pipe handle must match the trusted `winlock-ui.exe` executable path. Any untrusted caller attempting to assert Windows Hello verification is rejected and recorded in the audit log.

Windows Hello prompts inside `winlock-ui` are invoked via `IUserConsentVerifierInterop::RequestVerificationForWindowAsync` bound to the `lock-overlay` HWND on a dedicated MTA `spawn_blocking` thread (`RO_INIT_MULTITHREADED`) so the system dialog attaches cleanly above the topmost overlay without deadlocking the UI STA thread.

---

## 4. Process Monitoring, `NtSuspendProcess` & UWP Handling

### Real-Time Process Monitor

- **Primary:** ETW (`StartTraceW` with fixed session `"WinLockProcessMonitor"`) or WMI process trace. On `ERROR_ALREADY_EXISTS`, the monitor issues `ControlTraceW(..., EVENT_TRACE_CONTROL_STOP)` to clean up any orphaned session from a prior crash before retrying.
- **Dev Fallback:** When running unprivileged (`--dev`) and ETW returns `ERROR_ACCESS_DENIED`, falls back to WMI `__InstanceCreationEvent` / `__InstanceDeletionEvent` (`WITHIN 0.25`).

### Suspension, Window Hiding & Grouping

1. **System & Self Exclusions:** `winlock-service.exe`, `winlock-ui.exe`, PID `<= 4`, `applicationframehost.exe`, `runtimebroker.exe`, and core Windows system processes (`csrss.exe`, `wininit.exe`, `services.exe`, `lsass.exe`, `smss.exe`, `dwm.exe`, `svchost.exe`, `explorer.exe`) are never intercepted.
2. **Immediate Freeze:** Matching launches are suspended via `NtSuspendProcess` and their visible windows hidden immediately.
3. **UWP `ApplicationFrameWindow` Handling:** Modern UWP/MSIX apps host their `Windows.UI.Core.CoreWindow` inside a top-level `ApplicationFrameWindow` owned by `ApplicationFrameHost.exe`. `hide_process_windows(pid)` enumerates child windows via `EnumChildWindows` to locate any `ApplicationFrameWindow` hosting the target `pid` and hides/restores that parent frame alongside the app's own windows.
4. **Multi-Process Grouping & Orphan Safety:** Concurrent helper spawns for the same `app_id` attach to the existing `PendingChallenge` (`pids`, `hidden_hwnds`). Unlocking with optional 2FA resumes all grouped PIDs and restores all hidden windows; wrong attempts (when `terminate_on_wrong_attempt` is set), cancellations, timeouts (`120s` default), or missing UI subscribers terminate the entire suspended group.
5. **Anti-Capture Overlay:** The `lock-overlay` window applies `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)` (`0x11`) so screenshots and snipping tools black out the lock screen.

---

## 5. Version 1 vs. Phase 4 Scope Boundary

| Capability | Version 1 (Phases 0–3) | Phase 4 (Deferred) |
| :--- | :--- | :--- |
| Process interception | Real-time ETW/WMI + `NtSuspendProcess` | Strict IFEO `winlock-shim` pre-launch proxy |
| Authentication | Password, PIN (+Scramble), Pattern (+Stealth), Windows Hello, TOTP 2FA, Recovery Keys | Intruder webcam selfie (`camera.rs`) |
| Lock UX | Topmost `WDA_EXCLUDEFROMCAPTURE` Lock Overlay | Decoy fake crash dialog (`0xC0000005`) |
| Policies | App/Group policies, Profiles, auto-relock (close/idle/minimize/session lock), backoff | Cron-style time Schedules / Focus Lock |
| Distribution | `cargo build` / `npx tauri build --no-bundle` / `--install` service CLI | Signed MSI / NSIS installer bundling |
