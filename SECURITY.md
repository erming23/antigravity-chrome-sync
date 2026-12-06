# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Security Model Overview

`antigravity-chrome-sync` (`acsync`) handles Google Drive OAuth credentials, local Git worktrees, untrusted cloud return archives, and an optional localhost Web dashboard (`127.0.0.1`). Key built-in protections include:

- **Outbound secret preflight scanning** before any capsule is uploaded (`security.py`).
- **Two-pass inbound archive validation** blocking path traversal (`..`), symlinks, special device nodes, Windows reserved device names, and zip bombs (`safe_extract_zip`), plus Git bundle entry checks (`core.symlinks=false` and `120000`/`160000` tree-mode rejection).
- **Strict loopback & DNS-rebinding defenses** on `acsync web` (`127.0.0.1` binding, `Host` / `Origin` / `Sec-Fetch-Site` validation, and `X-ACSync-Token` CSRF tokens).
- **Private credential storage** (`0600` permissions on POSIX for `rclone.conf` and `config.json`) and automatic secret redaction across CLI outputs and `stderr` logs.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities (such as path traversal, secret scanner bypasses, credential leaks, or localhost CSRF/DNS-rebinding bypasses).

Instead, report vulnerabilities privately via **[GitHub Private Vulnerability Reporting](https://github.com/kingmissh/antigravity-chrome-sync/security/advisories/new)** on this repository, including:

1. Affected version / commit SHA and operating system.
2. Minimal reproduction steps or proof-of-concept script.
3. Expected impact and suggested remediation (if any).

We aim to acknowledge reports within **72 hours** and coordinate a fix and advisory before public disclosure.
