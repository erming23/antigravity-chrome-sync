#!/usr/bin/env python3
"""Master Google Drive OAuth authorization helper for antigravity-chrome-sync."""

from __future__ import annotations

import argparse
import base64
import configparser
import io
import json
import os
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Iterable, Mapping

from antigravity_chrome_sync.config_store import (
    load_json_dict,
    resolve_data_dir,
    resolve_default_rclone_conf,
    resolve_default_rclone_exe,
    resolve_repo_root,
)
from antigravity_chrome_sync.models import Config, redact_secrets
from antigravity_chrome_sync.proxy_env import (
    DEFAULT_PROXY_URL,
    build_proxy_env as _build_proxy_env,
    detect_env_proxy,
)

PROJECT_ROOT = resolve_repo_root()
REMOTE_NAME = "gdrive_master"


def build_proxy_env(
    base_env: Mapping[str, str] | None = None,
    proxy_url: str | None = DEFAULT_PROXY_URL,
) -> dict[str, str]:
    """Normalize proxy environment variables while bypassing localhost callbacks."""
    return _build_proxy_env(base_env=base_env, proxy_url=proxy_url)


def mask_value(value: str) -> str:
    """Partially mask non-secret identifiers like client_id for display."""
    stripped = value.strip()
    if not stripped:
        return ""
    if len(stripped) <= 8:
        return "***REDACTED***"
    return f"{stripped[:4]}...{stripped[-4:]}"


def validate_oauth_pair(client_id: str, client_secret: str) -> tuple[str, str]:
    """Ensure custom OAuth client_id and client_secret are provided together or both omitted."""
    cid = client_id.strip()
    csec = client_secret.strip()
    if bool(cid) != bool(csec):
        raise ValueError("Custom OAuth credentials require both client_id and client_secret.")
    return cid, csec


def decode_rclone_token(secret_lines: list[str]) -> str:
    """Decode rclone authorize output (raw JSON or urlsafe base64 JSON) into compact JSON."""
    blob = "".join(secret_lines).strip()
    if not blob:
        raise ValueError("No OAuth token payload captured from rclone authorize.")

    try:
        parsed = json.loads(blob)
    except json.JSONDecodeError:
        padded = blob + "=" * (-len(blob) % 4)
        decoded = base64.urlsafe_b64decode(padded).decode("utf-8")
        parsed = json.loads(decoded)

    if isinstance(parsed, dict) and "token" in parsed and "access_token" not in parsed:
        token_val = parsed["token"]
        if isinstance(token_val, str):
            return token_val
        return json.dumps(token_val, separators=(",", ":"), ensure_ascii=False)

    return json.dumps(parsed, separators=(",", ":"), ensure_ascii=False)


def write_rclone_config(
    token_str: str,
    *,
    client_id: str = "",
    client_secret: str = "",
    rclone_conf: Path,
    remote_name: str = REMOTE_NAME,
) -> None:
    """Atomically write master Drive section to rclone.conf while preserving other sections."""
    cid, csec = validate_oauth_pair(client_id, client_secret)
    target = Path(rclone_conf)
    target.parent.mkdir(parents=True, exist_ok=True)

    cp = configparser.ConfigParser(interpolation=None)
    cp.optionxform = str
    if target.exists():
        cp.read(target, encoding="utf-8")

    if not cp.has_section(remote_name):
        cp.add_section(remote_name)

    cp.set(remote_name, "type", "drive")
    cp.set(remote_name, "scope", "drive")
    if cid and csec:
        cp.set(remote_name, "client_id", cid)
        cp.set(remote_name, "client_secret", csec)
    else:
        cp.remove_option(remote_name, "client_id")
        cp.remove_option(remote_name, "client_secret")
    cp.set(remote_name, "token", token_str)

    buf = io.StringIO()
    cp.write(buf, space_around_delimiters=True)
    rendered = buf.getvalue()

    tmp_path = target.parent / f".{target.name}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    try:
        with tmp_path.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(rendered)
            fh.flush()
            os.fsync(fh.fileno())
        if os.name != "nt":
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
        for attempt in range(6):
            try:
                os.replace(tmp_path, target)
                return
            except OSError:
                if attempt >= 5:
                    raise
                time.sleep(0.1 * (attempt + 1))
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _resolve_rclone_binary(raw_value: str | Path | None, repo_root: Path) -> Path | None:
    if raw_value is not None and str(raw_value).strip():
        text = str(raw_value).strip()
        candidate = Path(text).expanduser()
        if candidate.is_absolute():
            return candidate.resolve() if candidate.is_file() else None
        if "/" in text or "\\" in text:
            rel = (repo_root / candidate).resolve()
            return rel if rel.is_file() else None
        which_hit = shutil.which(text)
        if which_hit:
            return Path(which_hit).resolve(strict=False)
        rel = (repo_root / candidate).resolve()
        return rel if rel.is_file() else None

    default_exe = resolve_default_rclone_exe(repo_root)
    def_path = Path(default_exe).expanduser()
    if def_path.is_absolute() and def_path.is_file():
        return def_path.resolve()
    which_hit = shutil.which(default_exe) or shutil.which("rclone")
    if which_hit:
        return Path(which_hit).resolve(strict=False)
    return None


def run_authorize(
    env: Mapping[str, str],
    *,
    rclone_exe: Path,
    client_id: str = "",
    client_secret: str = "",
    open_browser: bool = False,
) -> list[str]:
    """Run rclone authorize drive, print callback URL, and capture token lines without echoing."""
    cid, csec = validate_oauth_pair(client_id, client_secret)
    exe_str = str(rclone_exe)
    extra_flags = [] if open_browser else ["--auth-no-open-browser"]
    if cid and csec:
        cmd = [exe_str, "authorize", "drive", cid, csec, *extra_flags]
        display_cmd = [
            exe_str,
            "authorize",
            "drive",
            mask_value(cid),
            "***REDACTED***",
            *extra_flags,
        ]
    else:
        cmd = [exe_str, "authorize", "drive", *extra_flags]
        display_cmd = cmd

    print(f"[INFO] Starting Google Drive OAuth listener: {' '.join(display_cmd)}", flush=True)

    extra_secrets: tuple[str, ...] = (csec,) if csec else ()
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
        env=dict(env),
    )

    secret_lines: list[str] = []
    capturing_secret = False

    if proc.stdout is not None:
        for raw_line in proc.stdout:
            line = raw_line.rstrip("\r\n")
            if "Paste the following into your remote machine --->" in line:
                capturing_secret = True
                print("[INFO] Browser callback received; persisting encrypted token locally...", flush=True)
                continue
            if "<---End paste" in line:
                capturing_secret = False
                continue

            if capturing_secret:
                secret_lines.append(line)
            else:
                print(redact_secrets(line, extra_secrets), flush=True)

    returncode = proc.wait()
    if returncode != 0:
        raise RuntimeError(f"rclone authorize exited with status {returncode}")

    return secret_lines


def verify_master_drive(
    env: Mapping[str, str],
    *,
    rclone_exe: Path,
    rclone_conf: Path,
    remote_name: str = REMOTE_NAME,
) -> str:
    """Run rclone about to verify master Drive connectivity and return summary text."""
    cmd = [str(rclone_exe), "--config", str(rclone_conf), "about", f"{remote_name}:"]
    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=dict(env),
        check=True,
    )
    summary = redact_secrets(result.stdout.strip())
    print(f"[AUTH_SUCCESS] Master Google Drive authorized and saved to {rclone_conf}", flush=True)
    if summary:
        print(summary, flush=True)
    return summary


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Authorize master Google Drive account via OAuth (supports custom client_id/client_secret)",
    )
    parser.add_argument("--client-id", default=None, help="Custom Google Cloud OAuth client_id")
    parser.add_argument("--client-secret", default=None, help="Custom Google Cloud OAuth client_secret")
    parser.add_argument("--config", type=Path, default=None, help="Explicit config.json path")
    parser.add_argument("--data-dir", type=Path, default=None, help="Runtime data directory")
    parser.add_argument("--rclone-conf", type=Path, default=None, help="Output rclone.conf path")
    parser.add_argument("--rclone-exe", type=Path, default=None, help="Explicit rclone executable path")
    parser.add_argument("--remote-name", default=None, help="rclone remote section name (default: gdrive_master)")
    parser.add_argument("--proxy-url", default=None, help="HTTP(S) proxy URL (pass empty string for direct)")
    parser.add_argument("--open-browser", action="store_true", default=False, help="Allow rclone to open default browser")
    return parser.parse_args(argv)


def _load_optional_config(
    *,
    config_path: Path | None,
    data_dir: Path | None,
    repo_root: Path = PROJECT_ROOT,
) -> tuple[dict[str, object] | None, Config | None]:
    if config_path is not None:
        explicit_path = config_path.expanduser().resolve()
        if not explicit_path.exists():
            raise FileNotFoundError(f"Specified config file does not exist: {explicit_path}")
        raw = load_json_dict(explicit_path)
        if raw is None:
            raise FileNotFoundError(f"Specified config file does not exist: {explicit_path}")
        return raw, Config.from_dict(raw)

    resolved_data_dir = resolve_data_dir(data_dir, repo_root=repo_root)
    default_cfg_path = resolved_data_dir / "config.json"
    if not default_cfg_path.exists():
        return None, None
    raw = load_json_dict(default_cfg_path)
    if raw is None:
        return None, None
    return raw, Config.from_dict(raw)


def _scrub_error(exc: Exception, extra_secrets: Iterable[str]) -> str:
    return redact_secrets(str(exc), extra_secrets)


def _resolve_config_path_val(raw_value: str, base_dir: Path) -> Path:
    candidate = Path(raw_value.strip()).expanduser()
    if not candidate.is_absolute():
        candidate = base_dir / candidate
    return candidate.resolve()


def main(argv: list[str] | None = None, *, repo_root: Path | None = None) -> int:
    effective_root = resolve_repo_root(repo_root) if repo_root is not None else PROJECT_ROOT
    args = parse_args(argv)
    known_secrets: list[str] = []
    if args.client_secret:
        known_secrets.append(args.client_secret.strip())

    try:
        raw_cfg, cfg = _load_optional_config(
            config_path=args.config,
            data_dir=args.data_dir,
            repo_root=effective_root,
        )
        if cfg and cfg.oauth_client.client_secret.strip():
            known_secrets.append(cfg.oauth_client.client_secret.strip())

        if args.client_id is not None or args.client_secret is not None:
            raw_cid = args.client_id or ""
            raw_csec = args.client_secret or ""
        elif cfg is not None:
            raw_cid = cfg.oauth_client.client_id
            raw_csec = cfg.oauth_client.client_secret
        else:
            raw_cid = ""
            raw_csec = ""
        client_id, client_secret = validate_oauth_pair(raw_cid, raw_csec)
        if client_secret:
            known_secrets.append(client_secret)

        raw_rclone_exe: str | Path | None
        if args.rclone_exe is not None:
            raw_rclone_exe = args.rclone_exe
        elif cfg and cfg.rclone_exe.strip():
            raw_rclone_exe = cfg.rclone_exe.strip()
        else:
            raw_rclone_exe = None

        rclone_exe = _resolve_rclone_binary(raw_rclone_exe, effective_root)
        if rclone_exe is None or not rclone_exe.is_file():
            hint = str(raw_rclone_exe or "rclone")
            print(
                f"[ERROR] rclone executable not found ({hint}). Install rclone (e.g. winget install Rclone.Rclone / brew install rclone) or pass --rclone-exe.",
                file=sys.stderr,
                flush=True,
            )
            return 1

        resolved_data = resolve_data_dir(args.data_dir, repo_root=effective_root)
        rclone_conf = (
            args.rclone_conf.expanduser().resolve()
            if args.rclone_conf is not None
            else (
                _resolve_config_path_val(cfg.rclone_conf, effective_root)
                if (cfg and cfg.rclone_conf.strip())
                else resolve_default_rclone_conf(data_dir=resolved_data, repo_root=effective_root)
            )
        )
        remote_name = (
            args.remote_name
            if args.remote_name is not None
            else (cfg.remote_name if (cfg and cfg.remote_name.strip()) else REMOTE_NAME)
        ).strip()

        if args.proxy_url is not None:
            proxy_url: str | None = args.proxy_url
        elif raw_cfg is not None and "proxy_url" in raw_cfg:
            proxy_url = cfg.proxy_url if cfg is not None else DEFAULT_PROXY_URL
        else:
            proxy_url = detect_env_proxy() or DEFAULT_PROXY_URL

        env = build_proxy_env(proxy_url=proxy_url)
        secret_lines = run_authorize(
            env,
            rclone_exe=rclone_exe,
            client_id=client_id,
            client_secret=client_secret,
            open_browser=bool(args.open_browser),
        )
        known_secrets.extend(line.strip() for line in secret_lines if line.strip())
        token_str = decode_rclone_token(secret_lines)
        known_secrets.append(token_str)

        write_rclone_config(
            token_str,
            client_id=client_id,
            client_secret=client_secret,
            rclone_conf=rclone_conf,
            remote_name=remote_name,
        )
        verify_master_drive(
            env,
            rclone_exe=rclone_exe,
            rclone_conf=rclone_conf,
            remote_name=remote_name,
        )
    except Exception as exc:
        print(f"[ERROR] Master Drive authorization failed: {_scrub_error(exc, known_secrets)}", file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
