# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.0.x` | Yes |

## Threat Model & Security Boundaries

WinLock is designed to provide **maximum practical user-mode and Windows Service (`LocalSystem`) protection** without shipping fragile unsigned kernel drivers:

- **Protected against:** unauthorized casual/physical users, renamed or relocated `.exe` copies (PE `SHA-256` + `OriginalFilename`), screenshot/screen-share leakage (`WDA_EXCLUDEFROMCAPTURE`), brute-force guessing (persistent exponential lockout + Argon2id), unauthenticated UI reopening (self-locking App Gate + token revocation on sensitive changes), and audit log tampering/truncation (sealed SHA-256 chain head).
- **Out of scope:** an attacker who already holds local Windows Administrator / `SYSTEM` privileges (or physical access to an unencrypted drive without BitLocker) can stop any user-mode service or inspect kernel memory. WinLock includes a built-in BitLocker pre-flight reminder in Repair Mode for physical handoff scenarios.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories** (*Security → Advisories → Report a vulnerability*) on this repository, including:
1. A clear description of the vulnerability and reproduction steps.
2. Affected Windows version, WinLock version, and whether WinLock was running in `--service` or `--dev` mode.
3. Suggested mitigation or proof-of-concept (if available).

We aim to acknowledge reports within 48 hours and publish coordinated fixes with credit to the reporter.
