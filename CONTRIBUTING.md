# Contributing to WinLock

Thank you for your interest in contributing to **WinLock**! This document outlines the workspace structure, coding standards, test expectations, and pull request checklist.

---

## Workspace Layout

```text
winlock/
├── Cargo.toml                  # Root workspace (crates/*; excludes apps/winlock-ui/src-tauri)
├── crates/
│   ├── winlock-core/           # Cryptography, auth verifiers, policy engine, SQLite vault, audit log
│   ├── winlock-ipc/            # SDDL Named Pipe transport & typed Serde IPC protocol
│   ├── winlock-windows/        # Native Win32/WinRT process monitor, suspension, apps, Hello, DPAPI
│   └── winlock-service/        # Windows Service / --dev guard daemon
└── apps/
    └── winlock-ui/             # Standalone Tauri v2 host + React 19 + TypeScript + Tailwind CSS UI
```

Note that `apps/winlock-ui/src-tauri/Cargo.toml` defines its own `[workspace]` table and imports `crates/winlock-*` via relative path dependencies. Do not add `apps/winlock-ui/src-tauri` to the root `Cargo.toml` workspace members.

---

## Coding Standards

### Rust (`crates/*` and `apps/winlock-ui/src-tauri`)

- **Formatting:** All Rust code must be formatted with `cargo fmt --all`.
- **Linting:** Zero warnings allowed under `cargo clippy --workspace --all-targets -- -D warnings`.
- **Error Handling:** Use typed `thiserror` errors (`CoreError`, `IpcError`, `WinError`). Avoid `.unwrap()` / `.expect()` in production paths.
- **Secrets & Memory Hygiene:** Zeroize sensitive key material and passphrases (`zeroize::Zeroize` / `Zeroizing<T>`). Never log plaintext credentials, recovery keys, or TOTP secrets.
- **Windows API Safety:** Document `unsafe` blocks with explicit `// SAFETY:` comments explaining pointer validity, handle ownership, and lifetime guarantees.

### Frontend (`apps/winlock-ui`)

- **TypeScript:** Strict mode (`npm run typecheck`) must pass with zero errors. Keep `src/types/ipc.ts` synchronized with `winlock-ipc` and `winlock-core` Serde schemas.
- **Localization:** Every user-facing string must be added to both `src/i18n/en.ts` (LTR) and `src/i18n/fa.ts` (RTL). Avoid hardcoded English strings or physical `left`/`right` directional assumptions where RTL mirroring applies.
- **Accessibility & Styling:** Maintain WCAG AA contrast (`>= 4.5:1`), support both Dark Obsidian and Clean Frost themes, and respect `prefers-reduced-motion: reduce`.

---

## Test Requirements

Before submitting a PR, verify all checks locally:

```powershell
# 1. Rust formatting, linting, and unit/integration tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 2. Frontend typecheck and production build
Push-Location apps\winlock-ui
npm install
npm run typecheck
npm run build
Pop-Location

# 3. Tauri host compilation check
cargo check --manifest-path apps\winlock-ui\src-tauri\Cargo.toml
```

New features in `winlock-core` and `winlock-ipc` must include unit or integration tests covering both success paths and failure/tamper/lockout edge cases.

---

## Pull Request Checklist

- [ ] Changes are scoped cleanly to a single issue or milestone.
- [ ] `cargo fmt --all -- --check` passes.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes.
- [ ] `cargo test --workspace` passes.
- [ ] `npm run typecheck` and `npm run build` pass in `apps/winlock-ui`.
- [ ] `cargo check --manifest-path apps/winlock-ui/src-tauri/Cargo.toml` passes.
- [ ] Bilingual `en` and `fa` translations are updated for any UI changes.
- [ ] Documentation (`README.md`, `ARCHITECTURE.md`) is updated if public behavior or architecture changed.
- [ ] Contributions are submitted under the repository's **GNU GPL-3.0-or-later** license ([LICENSE](LICENSE)).
