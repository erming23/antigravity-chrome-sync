# Contributing to `antigravity-chrome-sync`

Thank you for your interest in improving `antigravity-chrome-sync` (`acsync`)!

## Core Engineering Guardrails

Before proposing changes, please keep these project invariants in mind:

1. **Zero runtime Python dependencies**: `dependencies = []` in `pyproject.toml` is intentional. Runtime code under `src/antigravity_chrome_sync/` must use only the **Python 3.10+ standard library** plus external `git` and `rclone` CLI binaries.
2. **Zero background processes by default**: Core commands (`init`, `auth`, `doctor`, `push`, `prompt`, `pull`, `merge`, `status`) must remain one-shot operations. Background polling (`daemon`) and the local dashboard (`web`) are strictly opt-in.
3. **Dual-mode CLI contract**: Every command must support clear human output by default and deterministic **single-line UTF-8 JSON** on `stdout` when `--json` is passed (with redacted diagnostic logs written only to `stderr`).
4. **Never overwrite user working trees**: Returned cloud capsules must always land in an isolated Git worktree (or `_gemini_return/<timestamp>/` in snapshot mode) so users or AI agents can run tests before merging.

## Local Development Setup

```bash
git clone https://github.com/kingmissh/antigravity-chrome-sync.git
cd antigravity-chrome-sync

python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
# .\.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
```

## Running the Test Suite

```bash
# Fast unit & local integration tests
pytest tests/unit tests/integration -q

# Full hermetic end-to-end suite (uses local FakeDrive TLS server & stub rclone; no real Google account required)
pytest tests/e2e -q

# Everything
pytest -q
```

## Pull Request Checklist

- [ ] Runtime code uses Python `>= 3.10` stdlib only (`dependencies = []`).
- [ ] Both human output and `--json` single-line output contracts are preserved.
- [ ] Sensitive values (`access_token`, `refresh_token`, `client_secret`, API keys) remain redacted in `stdout` and `stderr`.
- [ ] Unit and/or hermetic E2E tests cover new behavior or bug fixes on Windows, macOS, and Linux.
- [ ] Documentation (`README.md`, `README.zh-CN.md`, `docs/architecture.md`, `skills/antigravity-chrome-sync/SKILL.md`) is updated if CLI flags or workflows changed.
