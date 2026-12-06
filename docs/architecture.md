# Architecture & Security Deep-Dive

This document explains the internal design, capsule format, state machine, Google Drive ACL protocol, and defense-in-depth security controls of `antigravity-chrome-sync` (`acsync`).

---

## 1. Design Principles & Threat Model

`antigravity-chrome-sync` bridges two fundamentally different environments:

1. **Local Workstation (Trusted Source of Truth)**: Full filesystem access, private `.env` files, SSH keys, Git worktrees, local databases, and full test runners (`pytest`, `npm test`, etc.).
2. **Browser / Mobile Web AI Sandboxes (Untrusted External Workers)**: Ephemeral Linux containers (such as Web Gemini) logged into one or more Google accounts (`chrome-worker-1@example.com`, `chrome-worker-2@example.com`). These sandboxes enforce strict egress and credential rules (`POLICY_DECISION_DENY` on SSH keys and GitHub Personal Access Tokens) and cannot run private local integration tests.

### Architectural Invariants

- **Zero Background Footprint by Default**: Every core workflow (`init`, `auth`, `doctor`, `push`, `prompt`, `pull`, `merge`, `status`) is an atomic CLI invocation that exits immediately. The loopback dashboard (`acsync web`), background poller (`acsync daemon`), and `post-commit` Git hook are strictly opt-in.
- **Zero Third-Party Python Dependencies**: Implemented purely with the Python `>= 3.10` standard library (`urllib.request`, `zipfile`, `configparser`, `subprocess`, `http.server`, `fcntl`/`msvcrt`, `ctypes`), paired with external `git` and `rclone` binaries.
- **Never Overwrite Active Local Work**: Inbound cloud packages never extract over `main` or an active working tree. Every cloud return is quarantined inside a fresh Git branch + isolated `git worktree` (or `_gemini_return/<timestamp>/` for non-Git folders) until explicitly verified and merged.
- **Fail-Closed Outbound & Inbound Security**: Outbound packaging aborts immediately if any secret filename or token pattern is detected; inbound extraction validates every zip entry in a pre-pass before touching disk.

---

## 2. Shared Google Drive Topology (`1 Master + N Workers`)

Instead of authenticating `rclone` separately for every Chrome profile, `acsync` uses a single master Google Drive account (`master-drive@example.com`) as the storage hub and grants folder-level `writer` access to whitelisted worker accounts.

### Cloud Directory Layout

```text
antigravity-sync/                                   # Master-owned root folder (writer-shared with whitelist)
└── my-app/                                         # Per-project relay folder
    ├── my-app-latest.zip                           # Baseline Git capsule uploaded by local `acsync push`
    ├── my-app-from-gemini-20261206-093000.zip      # Pending return capsule uploaded by Web AI worker
    └── applied/                                    # Processed return capsules archived by `acsync pull`
        └── my-app-from-gemini-20261205-181500.zip
```

### Silent Permission Reconciliation (`accounts sync-perms`)

When `acsync accounts sync-perms` runs:
1. `DriveClient.sync_folder_permissions` lists existing user permissions on `antigravity-sync/` (and registered project folders) via Google Drive REST API v3.
2. Newly whitelisted emails receive `role: "writer"` via `POST /drive/v3/files/{folderId}/permissions?sendNotificationEmail=false`—suppressing email notifications and making the shared folder immediately accessible in each worker's Google Drive connector.
3. Removed emails have their `writer` permission revoked (`DELETE`), while `owner` permissions are always preserved (`skipped_owners`).

### Non-Destructive Archiving (`move_to_applied`)

Files uploaded by a sub-account (`worker1@example.com`) into a master-owned shared folder are owned by that sub-account. In Google Drive API v3, a non-owner folder organizer cannot permanently `DELETE` another user's file (`403 insufficientFilePermissions`), nor should relay history be destroyed silently.

Instead, `acsync pull` archives processed return zips atomically via parent-folder reassignment:

```http
PATCH https://www.googleapis.com/drive/v3/files/{fileId}?addParents={appliedFolderId}&removeParents={projectFolderId}
```

If an interrupted run leaves multi-parent state (returning HTTP `400`), `DriveClient.move_to_applied` inspects current `parents` metadata and reconciles idempotently. Dual deduplication (`applied_file_ids` + SHA-256 `applied_hashes` in `state.json`, bounded to 1,000 entries) ensures no return capsule is ever applied twice.

### Continuous Cloud-to-Cloud Multi-Round Relay (Workstation Offline)

When your local workstation is powered off or asleep, you may complete Round 1 in Chrome Account A (`my-app-from-gemini-20261206-100000.zip`) and later open Chrome Account B on mobile for Round 2:

1. Both `HANDOFF.md` and `acsync prompt` instruct the cloud AI to inspect `antigravity-sync/<project>/` before unpacking `<project>-latest.zip`: if a newer, unarchived `<project>-from-gemini-*.zip` exists, the cloud AI continues from that newest return capsule instead of the older baseline.
2. When the workstation wakes up and runs `acsync pull`, `select_pending_return_files` sorts all unarchived returns chronologically `(modified_time, filename_timestamp, name, id)`.
3. For sequential Git bundle returns where Round 2 is a descendant commit (`git merge-base --is-ancestor`), `_try_chain_pending_worktree` cleanly fast-forwards the unedited pending worktree (`git merge --ff-only`) rather than littering duplicate worktrees, then archives every processed zip into `applied/`.

---

## 3. Offline Git Capsule Format & Non-Destructive WIP Capture

### Capsule Archive Layout (`<project>-latest.zip`)

```text
<project>-latest.zip
├── repo.bundle                     # Offline Git object pack (`git bundle create`)
├── HANDOFF.md                      # Human + AI relay protocol & task note
└── .handoff_context/
    ├── MANIFEST.json               # Structured metadata (branch, base_commit, wip_ref, timestamp)
    ├── PROJECT_TREE.txt            # Filtered POSIX file list
    ├── GIT_LOG.txt                 # Recent 20 commits (`git log --oneline --decorate`)
    ├── GIT_STATUS.txt              # Working tree porcelain status at push time
    └── WIP_DIFF.patch              # Present when `--include-wip` captured uncommitted edits
```

### Zero-Touch WIP Packaging (`--include-wip`)

Developers frequently switch to Web AI mid-task with uncommitted edits in their working tree. Rather than running `git stash` or creating noisy WIP commits on your real branch, `_create_wip_commit_ref` in `git_capsule.py` builds an ephemeral commit off-index:

1. Allocates a temporary `GIT_INDEX_FILE` inside a staging directory (`wip.index`).
2. Populates it via `git read-tree HEAD` and `git add -A`, then strips any `DEFAULT_IGNORE_DIRS`, `extra_excludes`, or blocked sensitive paths via `git update-index --force-remove -z --stdin`.
3. Writes a tree object (`git write-tree`), creates a parented commit (`git commit-tree <tree> -p HEAD`), and binds a temporary ref `refs/handoff/wip-<timestamp>-<rand>`.
4. Bundles `HEAD`, the active branch ref, and `refs/handoff/wip-*` into `repo.bundle`, then deletes the temporary ref in a `finally` block.

Your local working tree, staging index, and `HEAD` remain **byte-for-byte untouched**.

### Non-Git Directory Fallback (`snapshot` Mode)

If a registered project directory is not a Git repository:
- `acsync push` packages filtered regular files directly alongside `HANDOFF.md` and `.handoff_context/MANIFEST.json` (`mode: "snapshot"`).
- `acsync pull` extracts sanitized return files into `<project>/_gemini_return/<timestamp>/` for side-by-side inspection.
- `acsync merge` creates an automatic pre-merge backup zip in `<project>/.sync_backup/pre-merge-<timestamp>.zip` (retaining the 10 most recent backups) before copying files into `<project>/`.

---

## 4. Baton Lease State Machine & Worktree Isolation

To prevent silent split-brain edits when switching between local IDE sessions and cloud Chrome sessions, `config_store.py` maintains a per-project baton lease state in `state.json`:

```mermaid
stateDiagram-v2
    [*] --> local_active
    local_active --> cloud_in_progress : acsync push
    local_active --> pending_review : acsync pull (out-of-band return)
    cloud_in_progress --> pending_review : acsync pull (local HEAD unchanged)
    cloud_in_progress --> diverged : acsync pull (local HEAD advanced since push)
    pending_review --> diverged : local commit detected during pull
    pending_review --> local_active : acsync merge / cleanup-worktree (all resolved)
    diverged --> local_active : acsync merge / cleanup-worktree (all resolved)
```

### State Definitions

| Lease State | Meaning | Allowed Next Actions |
| :--- | :--- | :--- |
| `local_active` | Local workstation holds the baton; no unmerged cloud worktrees pending | Normal local coding, `acsync push`, `acsync pull` |
| `cloud_in_progress` | Capsule pushed to Drive; waiting for cloud worker return | `acsync pull`, `acsync push` (re-push updated capsule) |
| `pending_review` | Cloud return landed in an isolated worktree awaiting local test verification | Run tests in worktree → `acsync merge` or `acsync cleanup-worktree` |
| `diverged` | Both local branch `HEAD` and cloud worker advanced independently after `last_push_commit` | `acsync push` is blocked (`LEASE_DIVERGED`) until pending worktrees are merged (3-way Git merge) or cleaned up |

### Isolated Worktree Landing (`OrcaBridge` + `git worktree`)

When `land_return_capsule` processes an inbound bundle:
1. Fetches the bundle ref into a temporary `refs/handoff/incoming/<ts>-<id>` ref (deleted in `finally`) and verifies shared Git ancestry via `git merge-base` (rejecting unrelated repositories with `UNRELATED_HISTORY`).
2. Allocates a unique branch `gemini/<source-branch>-<YYYYMMDD-HHMMSS>`.
3. Checks `OrcaBridge`: if the repository is managed by a running Orca workspace (`orca status --json` ready and `orca repo list --json` matches), creates an Orca-visible child worktree (`orca worktree create ... --setup skip --json`); otherwise falls back deterministically to `git worktree add` inside `<repo-parent>/<repo-name>-worktrees/`.
4. During `acsync merge`, performs `git merge --no-edit --end-of-options <branch>` on a clean target worktree. If a merge conflict occurs, `acsync` captures conflicting file paths, executes `git merge --abort` immediately so the main worktree is never left dirty, and returns structured `MERGE_CONFLICT` details.

---

## 5. Defense-in-Depth Security Controls

### 5.1 Outbound Preflight Secret Scanner (`security.py`)

Every `acsync push` runs two mandatory gates before creating a zip archive:

1. **Ignore & Symlink Filtering (`collect_project_files`)**:
   - Git repositories use `git -c core.quotepath=false ls-files -z --cached --others --exclude-standard`; non-Git directories use a pure-stdlib `GitIgnoreMatcher` supporting nested `.gitignore` files, `**` globs, directory rules, and `!` negations.
   - Always excludes `.git`, `.secrets`, `bin`, `.runtime`, `node_modules`, `.venv`, `venv`, `.sync_backup`, `dist`, `build`, and any symlink or Windows NTFS directory junction (`_is_reparse_point`).
2. **Filename & Content Secret Rules (`scan_sensitive_files`)**:
   - **Blocked paths**: `.env` and `.env.*` (explicitly allowing `.env.example`, `.env.sample`, `.env.template`), anything under `.secrets/`, plus `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*credentials*`, `rclone.conf`, `id_rsa`, `id_ed25519`, `id_dsa`, `id_ecdsa`.
   - **Content regex inspection** (all non-binary files up to `1 MiB`):
     - PEM private key headers (`-----BEGIN ... PRIVATE KEY-----`)
     - Google API keys (`AIza...`) & Google OAuth access tokens (`ya29....`)
     - OpenAI / Anthropic API keys (`sk-...`)
     - GitHub PATs (`ghp_...`, `gho_...`, `ghu_...`, `ghs_...`, `ghr_...`, `github_pat_...`)
     - OAuth `"refresh_token"` JSON fields
     - AWS Access Key IDs (`AKIA...`)
   - Any match raises `SecurityError` (`SECRET_DETECTED`) with redacted snippets and aborts upload before network I/O.

### 5.2 Inbound Zip-Slip & Git Option-Injection Hardening

Cloud return archives originate from an untrusted browser environment and are treated as adversarial inputs:

- **Two-Pass Safe Zip Extraction (`safe_extract_zip`)**:
  - *Pass 1 (Validation)* inspects every `ZipInfo` header before creating a single directory or file on disk: rejects NUL bytes, leading `/`, Windows drive specifiers (`C:`), UNC paths, `..` traversal components, POSIX symlink mode bits (`stat.S_ISLNK`), and existing symlink/junction escape targets.
  - *Pass 2 (Extraction)* streams validated regular files in 64 KiB chunks while re-verifying `Path.is_relative_to(dest_root)`.
- **Git Subprocess Isolation**:
  - `clean_git_env` strips inherited `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`, and `GIT_COMMON_DIR` so running `acsync` inside a Git hook or nested worktree never cross-contaminates repositories.
  - `GIT_TERMINAL_PROMPT=0` prevents hanging credential prompts.
  - Branch and ref names are validated via `is_valid_branch_name` (`git check-ref-format --branch`, rejecting leading `-`) and passed after `--end-of-options` to block Git argument injection.

### 5.3 Credential Storage, Atomic Persistence & Secret Redaction

- **OS-Standard User Storage**: When installed as a CLI package, runtime state defaults to:
  - Linux: `${XDG_CONFIG_HOME:-~/.config}/antigravity-chrome-sync/`
  - macOS: `~/Library/Application Support/antigravity-chrome-sync/`
  - Windows: `%APPDATA%\antigravity-chrome-sync\`
  - Overrideable via `--data-dir` or `ACSYNC_DATA_DIR`.
- **OAuth Token Lifecycle**: `rclone.conf` is written atomically (`0600` permissions on POSIX) inside `secrets/rclone.conf`. `DriveClient` refreshes expiring access tokens automatically (with a 120-second buffer) via direct HTTPS POST to `https://oauth2.googleapis.com/token` when custom `oauth_client` credentials are present, or via `rclone` otherwise.
- **Cross-Process Locking**: Concurrent CLI, Git hook, web console, and daemon invocations coordinate via re-entrant thread locks paired with OS file locks (`msvcrt.locking` on Windows, `fcntl.flock` on POSIX) plus `fsync` and retry-backed `os.replace`.
- **Redacted Telemetry (`redact_secrets` & `StderrLogger`)**: Known `client_secret`, `access_token`, and `refresh_token` values loaded from `config.json` and `rclone.conf`—plus regex token patterns—are scrubbed (`***REDACTED***`) across all CLI JSON error payloads and `stderr` JSONL logs.

### 5.4 Network Proxy & Loopback Isolation (`proxy_env.py`)

- `BypassLocalProxyHandler` passes an explicit proxy dictionary (never `None`, avoiding silent fallback to mutated `os.environ` or Windows registry proxy settings) and forces `127.0.0.1`, `localhost`, and `[::1]` connections direct—even if the caller's shell has `ALL_PROXY` or `NO_PROXY=*` set.
- `acsync web` binds strictly to `127.0.0.1` so local management endpoints are unreachable from external networks.

---

## 6. Package Module Map

| Module | Responsibility |
| :--- | :--- |
| `src/antigravity_chrome_sync/__main__.py` | Module entrypoint enabling `python -m antigravity_chrome_sync` |
| `src/antigravity_chrome_sync/cli.py` | CLI parser, human & `--json` output envelopes, secret scrubbing, error code mapping |
| `src/antigravity_chrome_sync/auth.py` | Master Google Drive OAuth flow via `rclone authorize`, custom `client_id`/`client_secret` & proxy persistence |
| `src/antigravity_chrome_sync/doctor.py` | Offline & online diagnostic checks for `git`, `rclone`, proxy connectivity, and OAuth token health |
| `src/antigravity_chrome_sync/engine.py` | High-level orchestration (`status`, `projects`, `accounts`, `push`, `pull`, `merge`, `cleanup-worktree`, `post-commit` hooks) |
| `src/antigravity_chrome_sync/git_capsule.py` | `git bundle` creation, temporary-index WIP capture, `HANDOFF.md` rendering, return inspection & worktree landing |
| `src/antigravity_chrome_sync/drive_client.py` | Pure-stdlib Google Drive REST API v3 client (multipart/resumable upload, download, `move_to_applied`, silent ACL sync, OAuth refresh) + `rclone` transport |
| `src/antigravity_chrome_sync/security.py` | `.gitignore` matcher, sensitive path & content regex scanner, two-pass `safe_extract_zip` (with zip-bomb & device guards), `clean_git_env` |
| `src/antigravity_chrome_sync/config_store.py` | Data directory resolution, cross-process file locks, atomic JSON persistence, dedup ring, baton `LeaseState` transitions |
| `src/antigravity_chrome_sync/prompt_gen.py` | Bilingual (`zh`/`en`) Web Gemini relay prompt generator (`git-bundle` & `snapshot` modes) and cross-platform clipboard helper |
| `src/antigravity_chrome_sync/web.py` | Opt-in localhost (`127.0.0.1`) Web dashboard with `Host`/`Origin` DNS-rebinding protection and `X-ACSync-Token` CSRF validation |
| `src/antigravity_chrome_sync/orca_bridge.py` | Optional Orca CLI child-worktree integration with seamless fallback to `git worktree` |
| `src/antigravity_chrome_sync/daemon.py` | Opt-in detached background poller with OS instance lock, PID creation-time guard & graceful stop |
| `src/antigravity_chrome_sync/proxy_env.py` | Subprocess proxy normalization and HTTP/HTTPS/SOCKS5 localhost-bypassing `urllib` opener |
| `src/antigravity_chrome_sync/models.py` | Dataclasses, `LeaseState` / `ErrorCode` enums, `CliResult` JSON contract, `StderrLogger`, `redact_secrets` |
