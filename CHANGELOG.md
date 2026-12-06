# Changelog

All notable changes to `antigravity-chrome-sync` (`acsync`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-06

### Added
- **CLI-first capsule relay (`acsync` / `python -m antigravity_chrome_sync`)** with human-readable output and deterministic `--json` envelopes for AI coding agents.
- **Offline Git capsule packaging (`push`)**: bundles `repo.bundle`, `HANDOFF.md`, and `.handoff_context/` metadata, supporting zero-touch uncommitted WIP capture (`--include-wip`) and non-Git snapshot fallback.
- **Shared Google Drive `1 Master + N Sub-Accounts` topology**: one-time `rclone` OAuth authorization (`auth`), silent `writer` ACL synchronization (`accounts sync-perms`), and HTTP/HTTPS/SOCKS5 proxy support with automatic localhost bypass.
- **Safe isolated return landing (`pull`, `merge`, `cleanup-worktree`)**: extracts cloud returns into isolated `git worktree` checkouts (with optional Orca child-worktree integration) and enforces baton lease state tracking (`local_active`, `cloud_in_progress`, `pending_review`, `diverged`).
- **Defense-in-depth security**: preflight secret/filename scanner, two-pass safe zip extraction with zip-bomb and symlink/device guards, `0600` POSIX credential permissions, and automatic token redaction.
- **Opt-in local Web dashboard (`acsync web`)**, **detached return poller (`acsync daemon`)**, **`post-commit` auto-push hook**, and **universal AI Agent skill (`skills/antigravity-chrome-sync/SKILL.md`)**.
