"""Subprocess runner for scripts/acsync.py enforcing deterministic JSON CLI contracts."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

DEFAULT_CLI_TIMEOUT_MS = 10_000
MAX_CLI_TIMEOUT_MS = 60_000
DEFAULT_CLI_MAX_BYTES = 262_144
ANSI_ESCAPE_RE = re.compile(
    r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
)
DEFAULT_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_-]{20,}")),
    ("sk- token", re.compile(r"\bsk-[0-9A-Za-z][0-9A-Za-z_-]{15,}")),
    ("GitHub token", re.compile(r"\bghp_[0-9A-Za-z]{20,}")),
    ("Google OAuth token", re.compile(r"\bya29\.[0-9A-Za-z._-]{15,}")),
    ("Private key PEM", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
)


def get_repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def resolve_acsync_path() -> Path:
    override = (
        os.environ.get("ACSYNC_PATH", "").strip()
        or os.environ.get("HANDOFFCTL_PATH", "").strip()
    )
    if override:
        return Path(override).resolve()
    return (get_repo_root() / "scripts" / "acsync.py").resolve()


resolve_handoffctl_path = resolve_acsync_path


@dataclass
class CliRunResult:
    returncode: int
    stdout_bytes: bytes
    stderr_bytes: bytes
    stdout_text: str
    stderr_text: str
    elapsed_ms: float
    payload: dict | None


def run_cli(
    args: Sequence[str],
    *,
    data_dir: Path | None = None,
    config_path: Path | None = None,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
    timeout_ms: int = DEFAULT_CLI_TIMEOUT_MS,
    max_bytes: int = DEFAULT_CLI_MAX_BYTES,
    expect_ok: bool | None = True,
    expected_command: str | None = None,
    forbidden_secrets: Iterable[str] = (),
    enforce_budget: bool = True,
    enforce_envelope: bool = True,
) -> CliRunResult:
    """Execute acsync.py hermetically and enforce CLI JSON envelope invariants."""
    launcher = resolve_acsync_path()
    assert launcher.is_file(), f"acsync.py not found at {launcher}"

    cmd: list[str] = [sys.executable, str(launcher)]
    if data_dir is not None:
        cmd.extend(["--data-dir", str(data_dir)])
    if config_path is not None:
        cmd.extend(["--config", str(config_path)])
    cmd.extend(args)

    run_env = os.environ.copy() if env is None else env.copy()
    start = time.perf_counter()
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd is not None else str(get_repo_root()),
        env=run_env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        shell=False,
        timeout=timeout_ms / 1000.0,
    )
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    stdout_bytes = proc.stdout or b""
    stderr_bytes = proc.stderr or b""

    if enforce_budget:
        assert len(stdout_bytes) <= max_bytes, (
            f"stdout exceeded {max_bytes} bytes: {len(stdout_bytes)}"
        )
        assert len(stderr_bytes) <= max_bytes, (
            f"stderr exceeded {max_bytes} bytes: {len(stderr_bytes)}"
        )
        assert elapsed_ms <= timeout_ms, (
            f"CLI exceeded timeout budget {timeout_ms}ms: {elapsed_ms:.1f}ms"
        )

    stdout_text = stdout_bytes.decode("utf-8")
    stderr_text = stderr_bytes.decode("utf-8")

    assert not ANSI_ESCAPE_RE.search(stdout_text), f"ANSI escape found on stdout: {stdout_text!r}"

    for secret in forbidden_secrets:
        if secret:
            assert secret not in stdout_text, f"Secret leaked in stdout: {secret!r}"
            assert secret not in stderr_text, f"Secret leaked in stderr: {secret!r}"

    for label, pattern in DEFAULT_SECRET_PATTERNS:
        assert not pattern.search(stdout_text), f"Secret pattern ({label}) leaked in stdout"
        assert not pattern.search(stderr_text), f"Secret pattern ({label}) leaked in stderr"

    payload: dict | None = None
    if enforce_envelope:
        stripped = stdout_text.strip()
        assert stripped, f"Empty stdout (returncode={proc.returncode}, stderr={stderr_text!r})"
        parsed = json.loads(stripped)
        assert isinstance(parsed, dict), f"stdout JSON must be an object, got {type(parsed)}"
        payload = parsed

        assert isinstance(payload.get("ok"), bool), f"Missing bool 'ok' in {payload}"
        assert isinstance(payload.get("command"), str) and payload["command"], (
            f"Missing non-empty 'command' in {payload}"
        )
        if expected_command is not None:
            assert payload["command"] == expected_command, (
                f"Expected command={expected_command!r}, got {payload['command']!r}"
            )

        if proc.returncode == 0:
            assert payload["ok"] is True, f"Exit 0 must have ok=true, got {payload}"
            assert isinstance(payload.get("data"), dict), f"Missing dict 'data' in {payload}"
            assert isinstance(payload.get("warnings"), list), f"Missing list 'warnings' in {payload}"
        else:
            assert payload["ok"] is False, f"Non-zero exit must have ok=false, got {payload}"
            code = payload.get("code")
            assert isinstance(code, str) and code and code == code.upper(), (
                f"Failure must include UPPER_SNAKE_CASE 'code', got {payload}"
            )
            assert isinstance(payload.get("message"), str) and payload["message"], (
                f"Failure must include non-empty 'message', got {payload}"
            )
            assert isinstance(payload.get("details"), dict), (
                f"Failure must include dict 'details', got {payload}"
            )

    if expect_ok is True:
        assert proc.returncode == 0, (
            f"Expected exit 0, got {proc.returncode}. stdout={stdout_text!r}, stderr={stderr_text!r}"
        )
    elif expect_ok is False:
        assert proc.returncode != 0, (
            f"Expected non-zero exit, got 0. stdout={stdout_text!r}, stderr={stderr_text!r}"
        )

    return CliRunResult(
        returncode=proc.returncode,
        stdout_bytes=stdout_bytes,
        stderr_bytes=stderr_bytes,
        stdout_text=stdout_text,
        stderr_text=stderr_text,
        elapsed_ms=elapsed_ms,
        payload=payload,
    )
