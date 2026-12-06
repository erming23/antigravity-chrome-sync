# antigravity-chrome-sync (`acsync`)

**English** | [简体中文](README.zh-CN.md) · [Architecture & Security](docs/architecture.md) · [AI Agent Skill](skills/antigravity-chrome-sync/SKILL.md)

[![CI](https://github.com/erming23/antigravity-chrome-sync/actions/workflows/ci.yml/badge.svg)](.github/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![Dependencies](https://img.shields.io/badge/dependencies-zero%20(stdlib%20%2B%20rclone)-brightgreen.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Minimalist, zero-dependency, **CLI-first** Git capsule relay between local coding environments (**Antigravity**, **Cursor**, **Claude Code**, **Codex**, **Orca / Git worktrees**) and multi-account Chrome / Web AI sandboxes (**Web Gemini**, etc.) over a single shared Google Drive folder.

> **Zero background overhead by default:** `acsync` runs strictly on-demand when you invoke a CLI command. No background daemons, no 3-second file watchers, and no local ports are started unless you explicitly opt in.

---

## Why `antigravity-chrome-sync` Exists

### Real-World Daily Scenarios

1. **Quota Exhaustion & Multi-Account Chrome Relay (Without Zip-File Chaos)**
   You are deep into fixing an authentication edge case locally in Antigravity, Cursor, or Claude Code when your active model quota runs out—or you want to hand the repository to Web Gemini across several isolated Chrome profiles (`chrome-worker-1@example.com`, `chrome-worker-2@example.com`).
   - *Without `acsync`*: You manually zip source files, accidentally bundle `.env` secrets or `node_modules`, upload to Drive, re-explain your git diff in chat, download modified files, and risk overwriting uncommitted work in your local editor.
   - *With `acsync`*: One `acsync push` scans for secrets, packages a full offline Git history (plus optional uncommitted WIP edits without touching your working tree), uploads `<project>-latest.zip` to Google Drive, and prints a ready-to-paste relay prompt.

2. **Away-From-Desk & Mobile Relay (Even When Your Workstation Is Asleep)**
   Before closing your laptop lid, run `acsync push --project my-app --include-wip`. Later—from your phone, tablet, or another browser session—paste the single relay prompt into Web Gemini. It reads `<project>-latest.zip` directly from Google Drive, clones the repository offline inside its sandbox, commits fixes, and uploads `<project>-from-gemini-<timestamp>.zip` back to the same Drive folder. Even if you switch from Chrome Account A to Chrome Account B while your laptop is still off, Account B automatically continues from Account A's newest unarchived return package. When you return to your desk, `acsync pull` lands the cloud commits into an **isolated local Git Worktree** so you can run `pytest` or `npm test` before `acsync merge`.

### Why Not Direct GitHub Push/Pull or Plain Google Drive Folder Sync?

- **Web AI sandboxes block SSH keys and GitHub PATs (`POLICY_DECISION_DENY`)**: Browser-hosted Linux sandboxes enforce outbound credential policies that block SSH clones and Personal Access Tokens—and pasting a GitHub PAT into a browser chat exposes repository credentials in plain text.
- **Syncing hundreds of loose files on Google Drive is slow and lossy**: Uploading raw source trees requires hundreds of Drive API requests, loses Git commit history, corrupts `CRLF`/`LF` line endings across Windows/macOS/Linux, strips executable bits (`100755`), and overwrites local edits without three-way merge protection.

| Capability | Ordinary Web AI Chat | Raw Drive Sync / Manual Zip | `antigravity-chrome-sync` (`acsync`) |
| :--- | :--- | :--- | :--- |
| **Full Git history (`git log` / `git diff`) in cloud** | No (paste snippets manually) | No (loses `.git` or corrupts index) | **Yes** (100% offline `git bundle` capsule) |
| **Works inside strict sandboxes (`POLICY_DECISION_DENY`)** | Manual copy-paste only | Manual upload/download | **Yes** (zero SSH keys or GitHub PATs in cloud) |
| **Multi-account Chrome switching** | Re-upload files per account | Re-share links & spam emails | **Silent `1 Master + N Sub-Accounts` ACL sync** |
| **Secret leak protection** | Easy to paste `.env` by mistake | Easy to zip `.env` / `*.pem` | **Preflight `.gitignore` + token regex scanner** |
| **Safe local landing & verification** | Manual file overwrite | Overwrites dirty local files | **Isolated `git worktree` → run tests → `merge`** |

---

## How It Works

```mermaid
flowchart LR
    subgraph Local["Local Workstation (Source of Truth)"]
        IDE["IDE / Agent (Antigravity, Cursor, Claude Code, Codex)"]
        PUSH["acsync push (Secret Scan + git bundle)"]
        PULL["acsync pull (Safe Zip Check + git fetch)"]
        WT["Isolated Git Worktree (Run Local Tests)"]
        MERGE["acsync merge (3-Way Merge + Cleanup)"]
    end

    subgraph Drive["Shared Google Drive (1 Master + N Workers)"]
        FOLDER["antigravity-sync/<project>/"]
        APPLIED["applied/ (Archived Returns)"]
    end

    subgraph Cloud["Chrome / Mobile Web AI Sandbox"]
        GEMINI["Web Gemini (worker1@example.com ... workerN@example.com)"]
    end

    IDE -->|"1. Package HEAD + optional WIP"| PUSH
    PUSH -->|"2. Upload <project>-latest.zip"| FOLDER
    FOLDER -->|"3. Read capsule & git clone offline"| GEMINI
    GEMINI -->|"4. Upload <project>-from-gemini-*.zip"| FOLDER
    FOLDER -->|"5. Download return capsule"| PULL
    PULL -->|"6. Archive processed zip"| APPLIED
    PULL -->|"7. Checkout gemini/<branch>-<ts>"| WT
    WT -->|"8. Verify & merge into target branch"| MERGE
    MERGE --> IDE
```

### Core Architectural Highlights

- **Pure Python Stdlib + `rclone`**: Requires Python `>= 3.10`, `git`, and `rclone`. Zero `pip` runtime dependencies—easy to audit and portable across Windows, macOS, and Linux.
- **`1 Master + N Sub-Accounts` Drive Topology**: Authorize a single master Google Drive account (`master-drive@example.com`) once on your machine. Add any number of worker Gmail accounts (`worker1@example.com`, `worker2@example.com`) to the whitelist and run `acsync accounts sync-perms` to grant Drive `writer` permissions silently (`sendNotificationEmail=false`).
- **Offline Git Capsule (`repo.bundle` + `HANDOFF.md` + `.handoff_context/`)**: Every capsule carries the Git object database (`repo.bundle`), relay instructions (`HANDOFF.md`), and lightweight context snapshots (`PROJECT_TREE.txt`, `GIT_LOG.txt`, `GIT_STATUS.txt`, `MANIFEST.json`, plus `WIP_DIFF.patch` when `--include-wip` is enabled). Non-Git directories automatically fall back to sanitized file snapshots.
- **Isolated Worktree Landing & Baton Lease State Machine**: Returned capsules never overwrite `main` or your active branch. `acsync pull` lands commits onto a dedicated `gemini/<branch>-<timestamp>` worktree (via Orca CLI if managed by Orca, or standard `git worktree add`) and tracks baton state across `local_active` → `cloud_in_progress` → `pending_review` / `diverged`.

For a deep dive into capsule internals, Drive ACL mechanics, and security controls, see [`docs/architecture.md`](docs/architecture.md).

---

## Prerequisites & Installation

### Prerequisites

1. **Python `>= 3.10`**
2. **Git** (`git --version`)
3. **`rclone`** — either let `acsync` download and SHA-256 verify the official binary automatically (`acsync install-rclone` or `acsync init --install-rclone`), or install via your OS package manager ([rclone.org/downloads](https://rclone.org/downloads/)):
   - **Auto-install (any OS, no admin/PATH setup required)**: `acsync install-rclone`
   - **Windows**: `winget install Rclone.Rclone`
   - **macOS**: `brew install rclone`
   - **Linux**: `sudo apt install rclone` (or `curl https://rclone.org/install.sh | sudo bash`)

### Install

```bash
git clone https://github.com/erming23/antigravity-chrome-sync.git
cd antigravity-chrome-sync

# Recommended: isolated CLI installation via pipx or uv
pipx install .
# or: uv tool install .

# Or editable install inside a virtual environment
pip install -e .
```

Both `acsync` (short primary command), `antigravity-chrome-sync` (full alias), and `python -m antigravity_chrome_sync` are available. Run `acsync --version` to verify the installation.

---

## Quick Start (CLI-First Workflow)

### 1. Initialize Configuration & Authorize Master Google Drive

```bash
# Initialize user config directory (add --install-rclone to auto-download official rclone if missing)
acsync init --install-rclone

# Run one-time OAuth for your master Google Drive account
# (Pass --open-browser to launch your browser automatically, or open the printed local auth URL)
acsync auth --open-browser

# Verify git, rclone, network proxy, and OAuth token health
acsync doctor
```

### 2. Whitelist Chrome / Web AI Worker Accounts

Grant silent `writer` access (`sendNotificationEmail=false`) on the `antigravity-sync/` Drive folder to the Google accounts you use in Chrome or on mobile:

```bash
acsync accounts add --email worker1@example.com
acsync accounts add --email worker2@example.com
acsync accounts sync-perms
```

### 3. Register a Local Project

```bash
acsync projects add --name my-app --path ~/code/my-app
```

### 4. Push a Capsule & Copy the Relay Prompt

Package your repository (optionally capturing uncommitted local edits via `--include-wip` without modifying your working tree), scan for accidental secrets, upload `my-app-latest.zip`, and print the ready-to-paste Web Gemini prompt:

```bash
acsync push --project my-app --note "Fix token refresh race condition and add unit tests" --include-wip
```

Need the relay prompt again later? Generate or copy it to your clipboard anytime:

```bash
acsync prompt --project my-app --copy
```

### 5. Continue in Web Gemini, Then Pull, Test & Merge Locally

Paste the generated prompt into Web Gemini (logged into `worker1@example.com` or on your phone). Ensure the **Google Drive** extension/connector is enabled in Gemini so it can read `my-app-latest.zip`, commit its changes inside the sandbox, and upload `my-app-from-gemini-<YYYYMMDD-HHMMSS>.zip` back to the same Drive folder.

Back at your workstation:

```bash
# 1. Download pending cloud capsules into an isolated local Git worktree
#    (Processed cloud zips are automatically archived into applied/)
acsync pull --project my-app

# 2. Inspect the diff and run your test suite inside the isolated worktree
cd ~/code/my-app-worktrees/my-app-gemini-20261206-093000
git log -n 3 --stat
pytest

# 3. Merge the verified worktree into your target branch and clean up
acsync merge --project my-app \
  --worktree ~/code/my-app-worktrees/my-app-gemini-20261206-093000 \
  --cleanup
```

Check overall baton lease states, pending worktrees, and token health at any time:

```bash
acsync status
# Or emit machine-readable JSON for AI coding agents and scripts:
acsync status --json
```

---

## CLI Command Reference

All commands support human-readable output by default and deterministic single-line JSON output when `--json` is passed (with redacted structured logs written to `stderr`). Global flags `--data-dir <dir>` and `--config <path>` override default storage paths.

| Command | Description |
| :--- | :--- |
| `acsync --version` (`-V`) | Print the installed `acsync` version (`--json` supported) |
| `acsync init [--install-rclone]` | Initialize `config.json` and optionally install SHA-256 verified official `rclone` |
| `acsync install-rclone` | Auto-download and SHA-256 verify the official `rclone` binary into `<data_dir>/bin/` |
| `acsync auth` | Run one-time OAuth authorization for the master Google Drive account via `rclone` (`--open-browser`, `--proxy-url`) |
| `acsync doctor [--offline]` | Diagnose `git`, `rclone`, proxy configuration, and Google Drive OAuth token health |
| `acsync status` | Show baton lease states, pending worktrees, accounts, daemon status, and token health |
| `acsync accounts add --email <addr>` | Add a worker Google account email to the local whitelist |
| `acsync accounts remove --email <addr>` | Remove a worker Google account email from the whitelist |
| `acsync accounts list` | List whitelisted worker Google accounts and sync timestamps |
| `acsync accounts sync-perms [--project <name>]` | Silently grant/revoke Drive folder `writer` permissions (`sendNotificationEmail=false`) |
| `acsync projects add --name <name> --path <dir>` | Register a local Git repository or folder (`--trigger`, `--include-wip`, `--bundle-all`, `--exclude`, `--default-worktree`) |
| `acsync projects list` | List registered projects, baton states, and post-commit hook status |
| `acsync projects toggle --name <name> ...` | Update `--enabled <true\|false>`, `--trigger <manual\|post-commit>`, `--include-wip <true\|false>`, `--bundle-all <true\|false>`, or `--default-worktree` |
| `acsync projects remove --name <name>` | Unregister a project (and cleanly remove any managed `post-commit` hook block) |
| `acsync push --project <name> [options]` | Scan secrets, build `git bundle` capsule (`--note`, `--include-wip`, `--bundle-all`, `--worktree`, `--lang zh\|en`), upload `<project>-latest.zip`, and print prompt |
| `acsync prompt --project <name> [options]` | Generate the Web Gemini relay prompt (`--task <text>`, `--lang zh\|en`, `--copy`) |
| `acsync pull [--project <name>] [--dry-run]` | Download `<project>-from-gemini-*.zip`, land into isolated worktree, and move cloud zip to `applied/` |
| `acsync merge --project <name> --worktree <path>` | Merge verified worktree into `--target-branch` (or source branch) with optional `--cleanup` |
| `acsync cleanup-worktree --project <name> --worktree <path>` | Discard an unmerged return worktree (`--delete-branch` to remove its temporary branch) |
| `acsync web [--port 8765] [--no-browser]` | *(Opt-in)* Start local loopback (`127.0.0.1`) Web dashboard |
| `acsync daemon start\|stop\|status` | *(Opt-in)* Manage detached background poller (`--interval <sec>`) |

---

## Optional Web Console & Opt-In Automation

Nothing runs in the background unless you ask for it. When you want visual management or automatic sync, three opt-in tools are built in:

### 1. Local Loopback Web Console (`acsync web`)

```bash
acsync web --port 8765
```

Starts a lightweight, zero-dependency HTTP console bound strictly to `127.0.0.1:8765` (never exposed to LAN). From your browser you can:
- Inspect baton lease states (`local_active`, `cloud_in_progress`, `pending_review`, `diverged`) and pending worktree diff summaries.
- Copy ready-to-paste Web Gemini prompts in one click.
- Trigger `push`, `pull`, `merge`, and `cleanup-worktree` actions visually.
- Toggle background cloud return polling on or off.

### 2. Detached Background Return Poller (`acsync daemon`)

```bash
# Poll Google Drive every 30 seconds in the background and auto-land new returns into isolated worktrees
acsync daemon start --interval 30
acsync daemon status
acsync daemon stop
```

Even with the daemon running, cloud returns **never** touch your active working tree—they only stage isolated worktrees in `pending_review` state waiting for your verification.

### 3. Git Post-Commit Auto-Push (`--trigger post-commit`)

```bash
# Install on project creation:
acsync projects add --name my-app --path ~/code/my-app --trigger post-commit

# Or toggle on an existing project:
acsync projects toggle --name my-app --trigger post-commit
```

Installs a delimited, non-blocking block inside `.git/hooks/post-commit` that refreshes `<project>-latest.zip` in the background whenever you make a clean `git commit`—never scanning half-saved edits while you type. Switch back anytime with `--trigger manual`.

---

## Best Practices: Custom OAuth Client & Network Proxy

### Custom Google Cloud OAuth `client_id` / `client_secret` (Recommended)

By default, `rclone` uses a global shared OAuth `client_id` across all `rclone` users worldwide, which frequently hits Google Drive per-minute quota limits (`403 rateLimitExceeded` / `userRateLimitExceeded`). Creating your own free Desktop OAuth client takes two minutes and isolates your API quota completely:

1. Open the [Google Cloud Console](https://console.cloud.google.com/), create or select a project, and enable the **Google Drive API**.
2. Under **Google Auth Platform / OAuth consent screen**, configure an External (Testing) or Internal app and add your master Drive email (`master-drive@example.com`) under **Test users**.
3. Under **Credentials → Create Credentials → OAuth client ID**, choose **Desktop app** and copy the generated `Client ID` and `Client Secret`.
4. Pass both credentials during authorization:

```bash
acsync auth \
  --client-id "1234567890-example.apps.googleusercontent.com" \
  --client-secret "GOCSPX-example-secret-value"
```

*(If your OAuth app stays in "Testing" publishing status, Google expires refresh tokens after 7 days; publishing the personal app to "In production" without sensitive-scope verification keeps personal refresh tokens long-lived, or simply re-run `acsync auth` when `acsync doctor` reports a token refresh error / `DRIVE_AUTH_FAILED`.)*

### Network Proxy Configuration (`--proxy-url` vs Direct Connection)

- **Default (Direct Connection)**: Out of the box, `proxy_url` is `""` (direct connection to Google APIs). Ambient `ALL_PROXY` variables are stripped so unexpected shell proxies never break stdlib HTTP calls.
- **Explicit HTTP / HTTPS / SOCKS5 Proxy**: If your workstation accesses Google Drive through a local proxy (for example `http://127.0.0.1:7890` or `socks5://127.0.0.1:1080`), pass `--proxy-url` during `init` or `auth` (persisted automatically when `config.json` exists):

```bash
acsync auth --proxy-url http://127.0.0.1:7890 --open-browser
```

- **Automatic Localhost Bypass**: `acsync` enforces localhost bypass (`127.0.0.1`, `localhost`, `::1`) across both `urllib` and `rclone` subprocesses so local OAuth loopback callbacks (`http://127.0.0.1:53682/`) and `acsync web` (`http://127.0.0.1:8765/`) never route through your proxy.

---

## AI Coding Agent Integration (`SKILL.md`)

`antigravity-chrome-sync` ships with a ready-to-use universal agent skill at [`skills/antigravity-chrome-sync/SKILL.md`](skills/antigravity-chrome-sync/SKILL.md) compatible with **Antigravity**, **Claude Code**, **Codex**, and **Cursor**.

Install or symlink `skills/antigravity-chrome-sync/` into your agent's skills directory so your local AI assistant can autonomously run `acsync push --json`, hand you the Web Gemini prompt, land returned capsules via `acsync pull --json`, execute tests inside the isolated worktree, and complete `acsync merge --json`.

---

## Development & Testing

```bash
pip install -e ".[dev]"
pytest tests/unit tests/integration tests/e2e -q
```

An example zero-dependency web mini-game ([`examples/parkour-demo/`](examples/parkour-demo/README.md)) is included for practicing end-to-end local ↔ Web Gemini relays—copy it into a standalone folder and run `git init` to try a full round-trip safely. See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md) for contributor guidelines and vulnerability reporting.

---

## License

Released under the [MIT License](LICENSE).
