"""Environment, configuration, rclone, and Google Drive health diagnostics."""

from __future__ import annotations

import configparser
import io
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import antigravity_chrome_sync.config_store as _config_store
from antigravity_chrome_sync.config_store import (
    ConfigStoreError,
    default_config,
    is_source_checkout,
    load_config,
    resolve_default_rclone_conf,
    resolve_default_rclone_exe,
    resolve_repo_root,
    validate_proxy_url,
)
from antigravity_chrome_sync.drive_client import DriveClient
from antigravity_chrome_sync.models import Config, StderrLogger, redact_secrets
from antigravity_chrome_sync.proxy_env import detect_env_proxy
from antigravity_chrome_sync.security import clean_git_env


_detect_source_root = _config_store.detect_source_root
_normalize_effective_repo_root = _config_store.normalize_effective_repo_root
_is_default_bundled_rclone_path = _config_store.is_default_bundled_rclone_path
_which_system_rclone = _config_store.which_system_rclone


def _resolve_rclone_exe(
    raw_exe: str,
    repo_root: Path | None,
    *,
    data_dir: Path | None = None,
) -> Path | None:
    return _config_store.resolve_rclone_exe(raw_exe, repo_root, data_dir=data_dir, explicit=False)


def _resolve_rclone_conf_path(
    raw_conf: str,
    *,
    data_dir: Path,
    config_path: Path,
    repo_root: Path | None,
) -> Path:
    stripped = (raw_conf or "").strip()
    if stripped:
        candidate = Path(stripped).expanduser()
        if not candidate.is_absolute():
            base_dir = repo_root if repo_root is not None else config_path.parent
            candidate = base_dir / candidate
        return candidate.resolve(strict=False)
    return resolve_default_rclone_conf(data_dir=data_dir, repo_root=repo_root)


def _check_git() -> dict[str, Any]:
    try:
        proc = subprocess.run(
            ["git", "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            env=clean_git_env(),
            timeout=10.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "name": "git",
            "ok": False,
            "detail": f"git not available: {redact_secrets(str(exc))}",
            "fix": "Install Git (https://git-scm.com/) and ensure 'git' is on your PATH.",
        }

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip() or f"exit status {proc.returncode}"
        return {
            "name": "git",
            "ok": False,
            "detail": f"git --version failed: {redact_secrets(err)}",
            "fix": "Verify your Git installation and PATH configuration.",
        }

    lines = [ln.strip() for ln in (proc.stdout or proc.stderr or "").splitlines() if ln.strip()]
    version_line = lines[0] if lines else "git available"
    return {
        "name": "git",
        "ok": True,
        "detail": version_line,
        "fix": "",
    }


def _check_rclone(cfg: Config, repo_root: Path | None, *, data_dir: Path | None = None) -> dict[str, Any]:
    resolved_exe = _resolve_rclone_exe(cfg.rclone_exe, repo_root, data_dir=data_dir)
    if resolved_exe is None or not resolved_exe.is_file():
        configured_hint = (cfg.rclone_exe or "rclone").strip()
        return {
            "name": "rclone",
            "ok": False,
            "detail": f"rclone executable not found ({configured_hint})",
            "fix": "Run 'acsync install-rclone' (auto-downloads SHA-256 verified official binary), or install via 'winget install Rclone.Rclone' / 'brew install rclone'.",
        }

    try:
        proc = subprocess.run(
            [str(resolved_exe), "version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            timeout=10.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "name": "rclone",
            "ok": False,
            "detail": f"Failed to run rclone at {resolved_exe}: {redact_secrets(str(exc))}",
            "fix": "Ensure the rclone binary is executable or update via 'acsync init --rclone-exe <path>'.",
        }

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip() or f"exit status {proc.returncode}"
        return {
            "name": "rclone",
            "ok": False,
            "detail": f"rclone version failed ({resolved_exe}): {redact_secrets(err)}",
            "fix": "Reinstall rclone or pass a working binary to 'acsync init --rclone-exe <path>'.",
        }

    lines = [ln.strip() for ln in (proc.stdout or proc.stderr or "").splitlines() if ln.strip()]
    first_line = lines[0] if lines else "rclone available"
    return {
        "name": "rclone",
        "ok": True,
        "detail": f"{first_line} ({resolved_exe})",
        "fix": "",
    }


def _load_and_check_config(
    *,
    config_path: Path,
    data_dir: Path,
    repo_root: Path | None,
) -> tuple[Config, dict[str, Any], list[str]]:
    known_secrets: list[str] = []
    env_proxy = detect_env_proxy()
    env_hint = f"; env proxy detected: {redact_secrets(env_proxy)}" if env_proxy else ""

    try:
        cfg = load_config(config_path, repo_root=repo_root)
        validate_proxy_url(cfg.proxy_url, path=config_path)
    except ConfigStoreError as exc:
        fallback_cfg = default_config(repo_root, data_dir=data_dir)
        return (
            fallback_cfg,
            {
                "name": "config",
                "ok": False,
                "detail": redact_secrets(exc.message),
                "fix": f"Fix {config_path} or reset configuration via 'acsync init --force'.",
            },
            known_secrets,
        )

    if cfg.oauth_client.client_secret.strip():
        known_secrets.append(cfg.oauth_client.client_secret.strip())

    cfg_state = "present" if config_path.is_file() else "using defaults (not yet saved)"
    proxy_label = redact_secrets(cfg.proxy_url, known_secrets) if cfg.proxy_url else "direct"
    fix_hint = "" if config_path.is_file() else "Run 'acsync init' to write config.json."

    return (
        cfg,
        {
            "name": "config",
            "ok": True,
            "detail": f"config={config_path} ({cfg_state}), data_dir={data_dir}, proxy={proxy_label}{env_hint}",
            "fix": fix_hint,
        },
        known_secrets,
    )


def _check_credentials(
    cfg: Config,
    *,
    data_dir: Path,
    config_path: Path,
    repo_root: Path | None,
    known_secrets: list[str],
) -> dict[str, Any]:
    rclone_conf = _resolve_rclone_conf_path(
        cfg.rclone_conf,
        data_dir=data_dir,
        config_path=config_path,
        repo_root=repo_root,
    )
    remote_name = (cfg.remote_name or "").strip() or "gdrive_master"

    if not rclone_conf.is_file():
        return {
            "name": "credentials",
            "ok": False,
            "detail": f"rclone.conf not found at {rclone_conf}",
            "fix": "Run 'acsync auth' to authorize your master Google Drive account.",
        }

    cp = configparser.ConfigParser(interpolation=None)
    cp.optionxform = str
    try:
        with rclone_conf.open("r", encoding="utf-8") as fh:
            cp.read_file(fh)
    except (OSError, configparser.Error, UnicodeDecodeError) as exc:
        return {
            "name": "credentials",
            "ok": False,
            "detail": f"Failed to parse {rclone_conf}: {redact_secrets(str(exc), known_secrets)}",
            "fix": "Run 'acsync auth' to regenerate valid rclone credentials.",
        }

    if not cp.has_section(remote_name):
        return {
            "name": "credentials",
            "ok": False,
            "detail": f"Section [{remote_name}] missing in {rclone_conf}",
            "fix": f"Run 'acsync auth --remote-name {remote_name}' to authorize Google Drive.",
        }

    csec = cp.get(remote_name, "client_secret", fallback="").strip()
    if csec and len(csec) >= 4 and csec not in known_secrets:
        known_secrets.append(csec)

    raw_token = cp.get(remote_name, "token", fallback="").strip()
    if not raw_token:
        return {
            "name": "credentials",
            "ok": False,
            "detail": f"Option 'token' missing in [{remote_name}] ({rclone_conf})",
            "fix": "Run 'acsync auth' to store a Google Drive OAuth token.",
        }

    if len(raw_token) >= 4 and raw_token not in known_secrets:
        known_secrets.append(raw_token)

    try:
        token_obj = json.loads(raw_token)
    except json.JSONDecodeError:
        return {
            "name": "credentials",
            "ok": False,
            "detail": f"Malformed JSON token in [{remote_name}] ({rclone_conf})",
            "fix": "Run 'acsync auth' to refresh master Google Drive credentials.",
        }

    if not isinstance(token_obj, dict):
        return {
            "name": "credentials",
            "ok": False,
            "detail": f"Expected JSON object in [{remote_name}].token ({rclone_conf})",
            "fix": "Run 'acsync auth' to refresh master Google Drive credentials.",
        }

    for key in ("access_token", "refresh_token"):
        val = str(token_obj.get(key, "") or "").strip()
        if len(val) >= 4 and val not in known_secrets:
            known_secrets.append(val)

    has_tok_fields = bool(
        str(token_obj.get("access_token", "") or "").strip()
        or str(token_obj.get("refresh_token", "") or "").strip()
    )
    if not has_tok_fields:
        return {
            "name": "credentials",
            "ok": False,
            "detail": f"Token in [{remote_name}] is missing access_token/refresh_token ({rclone_conf})",
            "fix": "Run 'acsync auth' to re-authorize Google Drive.",
        }

    return {
        "name": "credentials",
        "ok": True,
        "detail": f"[{remote_name}] token configured in {rclone_conf}",
        "fix": "",
    }


def _check_drive_token(
    cfg: Config,
    *,
    data_dir: Path,
    repo_root: Path | None,
    credentials_ok: bool,
    check_remote: bool,
    known_secrets: list[str],
) -> dict[str, Any]:
    if not credentials_ok:
        mode_note = " (--offline)" if not check_remote else ""
        return {
            "name": "drive_token",
            "ok": False,
            "detail": f"Skipped Drive token probe{mode_note}: credentials are not configured",
            "fix": "Run 'acsync auth' to authorize Google Drive.",
        }

    if not check_remote:
        return {
            "name": "drive_token",
            "ok": True,
            "detail": "Skipped live Drive API token probe (--offline)",
            "fix": "",
        }

    quiet_logger = StderrLogger(
        component="doctor",
        stream=io.StringIO(),
        extra_secrets=known_secrets,
    )
    try:
        client = DriveClient(cfg, logger=quiet_logger, repo_root=repo_root, data_dir=data_dir)
        health = client.check_token_health()
    except Exception as exc:
        return {
            "name": "drive_token",
            "ok": False,
            "detail": redact_secrets(str(exc), known_secrets),
            "fix": "Run 'acsync auth' to re-authorize Google Drive or check proxy settings.",
        }

    if health.valid:
        return {
            "name": "drive_token",
            "ok": True,
            "detail": f"Drive OAuth token valid (checked at {health.checked_at})",
            "fix": "",
        }

    return {
        "name": "drive_token",
        "ok": False,
        "detail": redact_secrets(health.error or "Drive token validation failed", known_secrets),
        "fix": "Run 'acsync auth' to refresh expired/revoked credentials or verify '--proxy-url'.",
    }


def _check_projects(cfg: Config) -> dict[str, Any]:
    total = len(cfg.projects)
    if total == 0:
        return {
            "name": "projects",
            "ok": True,
            "detail": "0 project(s) configured",
            "fix": "Register a project with 'acsync projects add --name <name> --path <dir>'.",
        }

    missing: list[str] = []
    for proj in cfg.projects:
        proj_dir = Path(proj.path).expanduser()
        if not proj_dir.is_dir():
            missing.append(f"{proj.name} ({proj.path})")

    if missing:
        return {
            "name": "projects",
            "ok": False,
            "detail": f"{total} project(s) configured; {len(missing)} missing local directory: {', '.join(missing)}",
            "fix": "Restore missing project directory or run 'acsync projects remove --name <name>'.",
        }

    enabled_count = sum(1 for p in cfg.projects if p.enabled)
    return {
        "name": "projects",
        "ok": True,
        "detail": f"{total} project(s) configured ({enabled_count} enabled); all local paths exist",
        "fix": "",
    }


def run_doctor(
    *,
    config_path: Path,
    data_dir: Path,
    repo_root: Path | None = None,
    check_remote: bool = True,
) -> dict[str, Any]:
    """Run diagnostic checks across git, rclone, config, credentials, Drive token, and projects."""
    resolved_root = _normalize_effective_repo_root(repo_root)
    resolved_data = Path(data_dir).expanduser().resolve()
    resolved_cfg = Path(config_path).expanduser().resolve()

    cfg, config_check, known_secrets = _load_and_check_config(
        config_path=resolved_cfg,
        data_dir=resolved_data,
        repo_root=resolved_root,
    )
    git_check = _check_git()
    rclone_check = _check_rclone(cfg, resolved_root, data_dir=resolved_data)
    credentials_check = _check_credentials(
        cfg,
        data_dir=resolved_data,
        config_path=resolved_cfg,
        repo_root=resolved_root,
        known_secrets=known_secrets,
    )
    drive_token_check = _check_drive_token(
        cfg,
        data_dir=resolved_data,
        repo_root=resolved_root,
        credentials_ok=bool(credentials_check["ok"]) and bool(config_check["ok"]),
        check_remote=check_remote,
        known_secrets=known_secrets,
    )
    projects_check = _check_projects(cfg)

    checks = [
        git_check,
        rclone_check,
        config_check,
        credentials_check,
        drive_token_check,
        projects_check,
    ]
    healthy = all(bool(item["ok"]) for item in checks)

    return {
        "healthy": healthy,
        "checks": checks,
        "data_dir": str(resolved_data),
        "config_path": str(resolved_cfg),
    }


__all__ = ["run_doctor"]
