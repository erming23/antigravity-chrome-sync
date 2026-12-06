---
name: antigravity-chrome-sync
description: Relay local Git repositories and uncommitted WIP capsules between local coding agents (Antigravity, Claude Code, Codex, Cursor) and multi-account Chrome / Web AI sandboxes (such as Web Gemini) via Google Drive using the `acsync` CLI. Use when the user asks to push/hand off a project to Web Gemini or Google Drive, generate a Chrome/Gemini relay prompt, pull returned cloud capsules into an isolated worktree, verify cloud edits with local tests, merge a verified relay worktree, or inspect `acsync` status, projects, and whitelisted accounts.
---

# `antigravity-chrome-sync` (`acsync`) Agent Skill

`acsync` (alias: `antigravity-chrome-sync`) packages a local Git repository (or non-Git folder) into an offline `git bundle` capsule (`<project>-latest.zip`), scans for accidental secrets before uploading to a shared Google Drive folder, prints a ready-to-paste Web Gemini relay prompt, and lands returned cloud capsules (`<project>-from-gemini-*.zip`) into an **isolated local Git Worktree** for test verification prior to merging.

## Core Rules for AI Agents

1. **Always use `--json` for programmatic calls**: Every `acsync <command> ... --json` invocation emits a single-line UTF-8 JSON object on `stdout` (`{"ok": true, "command": "...", "data": {...}, "warnings": [...]}` or `{"ok": false, "command": "...", "code": "...", "message": "...", "details": {...}}`). Diagnostic logs are written to `stderr`.
2. **Zero background processes unless requested**: Never start `acsync daemon start` or `acsync web` unless the user explicitly asks for background polling or the local web console.
3. **Never bypass secret scanning**: If `acsync push` fails with `"code": "SECRET_DETECTED"`, inspect `details.findings`, help the user move secrets to environment variables / `.gitignore` / `--exclude`, and re-run `acsync push`.
4. **Always verify before merging**: After `acsync pull`, **never** run `acsync merge` blindly. Inspect the diff/commits and run the project's test suite inside the landed isolated `worktree_path` first.

---

## Standard Agent Workflows

### 1. Check Status & Diagnose Environment

Before pushing or pulling, inspect registered projects, baton lease states, pending worktrees, and Drive token health:

```bash
acsync status --json
```

Key fields in `data`:
- `token_health.valid`: `true` if master Google Drive OAuth credentials are healthy.
- `projects[]`: Each entry includes `name`, `path`, `lease_state` (`local_active` | `cloud_in_progress` | `pending_review` | `diverged`), and `pending_worktrees[]`.

If `status` or `doctor` reports missing config or expired credentials:

```bash
acsync init --install-rclone --json
acsync doctor --json
```

If OAuth authorization is required (`MISSING_CREDENTIALS` or `DRIVE_AUTH_FAILED`), ask the user to run `acsync auth` (optionally with `--client-id` / `--client-secret` and `--proxy-url` if needed) so they can complete the one-time browser consent flow.

### 2. Register a Project or Whitelist Worker Accounts (If Not Yet Configured)

```bash
# Register the current repository under a clean project slug
acsync projects add --name my-app --path ~/projects/my-app --json

# Add Chrome / Web Gemini worker Google accounts and silently grant Drive writer access
acsync accounts add --email chrome-worker-1@example.com --json
acsync accounts sync-perms --json
```

### 3. Push a Capsule & Deliver the Web Gemini Relay Prompt

1. Check `git status --short` in the target project.
   - If the user has uncommitted local edits that should travel with the handoff, pass `--include-wip` (`acsync` uses a temporary Git index and leaves the local working tree and staging area untouched).
   - If the user works inside a specific linked worktree, pass `--worktree <path>`.
2. Always include a clear, specific `--note` summarizing what the cloud AI should implement or fix, relevant files, and how to validate.
3. Run `push` and `prompt`:

```bash
acsync push \
  --project my-app \
  --note "Fix token expiry race in src/auth.py and add regression tests in tests/test_auth.py" \
  --include-wip \
  --lang en \
  --json

# `data.relay_prompt` is already included in the `push --json` response!
# You can also regenerate or copy the prompt anytime (defaults to the last push --note):
acsync prompt --project my-app --lang en --copy --json
```

4. Present the generated relay prompt to the user so they can paste it into Web Gemini (in any whitelisted Chrome profile or on mobile with the Google Drive extension enabled).

### 4. Pull Cloud Returns, Run Tests in the Isolated Worktree, and Merge

When the user says cloud edits are ready on Google Drive:

1. **Pull into an isolated worktree** (use `--dry-run` first only if previewing pending files):

```bash
acsync pull --project my-app --json
```

2. **Inspect landed worktrees** from `data.processed[]` (or `status --json` → `projects[].pending_worktrees[]`):
   - `worktree_path`: Absolute path to the isolated local Git worktree (e.g., `~/projects/my-app-worktrees/my-app-gemini-20261206-093000`).
   - `branch`: Temporary local branch (e.g., `gemini/main-20261206-093000`).
   - `worktree.summary`: `files_changed`, `insertions`, `deletions`, and `commits[]`.

3. **Verify inside `worktree_path`** without touching the user's main working tree:

```bash
git -C "<worktree_path>" log -n 5 --stat
git -C "<worktree_path>" diff "<base_commit>..HEAD"
# Run the project's test / lint suite inside <worktree_path> (e.g., pytest, npm test, cargo test)
```

4. **Merge after verification passes**:

```bash
acsync merge \
  --project my-app \
  --worktree "<worktree_path>" \
  --cleanup \
  --json
```

*(Pass `--target-branch <branch>` if merging into a specific branch other than the recorded source branch. Omit `--cleanup` if the user wants to keep the temporary worktree directory after merging.)*

5. **Discard an unwanted cloud return** (if verification fails and the user wants to drop the cloud attempt):

```bash
acsync cleanup-worktree \
  --project my-app \
  --worktree "<worktree_path>" \
  --delete-branch \
  --json
```

---

## Error Code Recovery Guide

| `code` in JSON Failure | Cause | Agent Action |
| :--- | :--- | :--- |
| `CONFIG_NOT_FOUND` / `INVALID_CONFIG` | `acsync` not initialized or malformed `config.json` | Run `acsync init --json` or inspect `details.path`. |
| `MISSING_CREDENTIALS` / `DRIVE_AUTH_FAILED` | Master Drive OAuth token missing, expired, or revoked | Run `acsync doctor --json` and instruct the user to run `acsync auth`. |
| `SECRET_DETECTED` | Sensitive file (`.env`, `*.pem`, `*.key`) or API token matched during `push` | Read `details.findings` (`path`, `line`, `reason`), help remove/ignore the secret, then retry `acsync push`. |
| `LEASE_DIVERGED` | Local branch `HEAD` moved after `push` while cloud worktrees are still pending | Inspect `pending_worktrees`, verify and `acsync merge` (3-way merge) or `acsync cleanup-worktree` before pushing again. |
| `DIRTY_WORKTREE` | Target branch worktree has uncommitted changes blocking `acsync merge` | Ask user whether to commit or stash local changes in the main worktree before re-running `acsync merge`. |
| `MERGE_CONFLICT` | Git 3-way merge hit conflicting lines (`acsync` automatically ran `git merge --abort`) | Read `details.conflicts`, inspect diffs between `<target_branch>` and `<branch>`, help resolve conflicts manually on a branch or in the worktree, then complete merge. |
| `UNSAFE_ARCHIVE` / `UNRELATED_HISTORY` | Cloud return zip failed traversal checks or bundle shares no Git ancestry | Alert the user, do not merge, and inspect the cloud return package in Google Drive. |
