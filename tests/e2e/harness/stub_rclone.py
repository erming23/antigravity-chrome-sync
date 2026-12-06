"""Hermetic stub rclone CLI speaking to FakeDriveServer over plain HTTP /_rclone/* RPCs."""

from __future__ import annotations

import base64
import configparser
import datetime as dt
import io
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any


def _no_proxy_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _http_json(
    base_url: str,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
) -> Any:
    url = base_url.rstrip("/") + path
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with _no_proxy_opener().open(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _http_bytes(base_url: str, path: str) -> bytes:
    url = base_url.rstrip("/") + path
    req = urllib.request.Request(url, method="GET")
    with _no_proxy_opener().open(req, timeout=10) as resp:
        return resp.read()


def _log_invocation(argv: list[str]) -> None:
    log_path = os.environ.get("FAKE_RCLONE_LOG", "").strip()
    if not log_path:
        return
    entry = {
        "timestamp": time.time(),
        "argv": argv,
        "cwd": os.getcwd(),
        "env": {
            k: os.environ.get(k)
            for k in (
                "HTTP_PROXY",
                "http_proxy",
                "HTTPS_PROXY",
                "https_proxy",
                "ALL_PROXY",
                "all_proxy",
                "NO_PROXY",
                "no_proxy",
            )
            if k in os.environ
        },
    }
    p = Path(log_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")


NETWORK_COMMANDS = frozenset({"about", "mkdir", "lsd", "lsjson", "copyto", "moveto", "authorize"})

# Known rclone flags that consume the following argv token as their value
VALUE_FLAGS = frozenset({
    "--config",
    "--retries",
    "--low-level-retries",
    "--transfers",
    "--checkers",
    "--contimeout",
    "--timeout",
    "--tpslimit",
    "--tpslimit-burst",
    "--drive-chunk-size",
    "--max-depth",
    "--user-agent",
    "--log-level",
    "--log-file",
    "--stats",
    "--retries-sleep",
    "--buffer-size",
    "--bwlimit",
    "--drive-root-folder-id",
    "--drive-scope",
    "--drive-client-id",
    "--drive-client-secret",
    "--filter",
    "--exclude",
    "--include",
    "--files-from",
    "--exclude-from",
    "--include-from",
    "--min-size",
    "--max-size",
    "--max-age",
    "--min-age",
    "--order-by",
})


def _parse_config_and_args(raw_args: list[str]) -> tuple[Path | None, list[str]]:
    config_path: Path | None = None
    positional: list[str] = []
    i = 0
    seen_double_dash = False
    while i < len(raw_args):
        arg = raw_args[i]
        if seen_double_dash:
            positional.append(arg)
            i += 1
            continue
        if arg == "--":
            seen_double_dash = True
            i += 1
            continue
        if arg == "--config" and i + 1 < len(raw_args):
            config_path = Path(raw_args[i + 1])
            i += 2
            continue
        if arg.startswith("--config="):
            config_path = Path(arg.split("=", 1)[1])
            i += 1
            continue
        if arg in VALUE_FLAGS and i + 1 < len(raw_args):
            i += 2
            continue
        if any(arg.startswith(f + "=") for f in VALUE_FLAGS):
            i += 1
            continue
        if not positional and arg.startswith("-") and arg not in ("--version", "-V"):
            i += 1
            continue
        positional.append(arg)
        i += 1
    if config_path is None:
        env_cfg = os.environ.get("RCLONE_CONFIG", "").strip()
        if env_cfg:
            config_path = Path(env_cfg)
    return config_path, positional


def _extract_positional_and_flags(rest: list[str]) -> tuple[list[str], list[str]]:
    flags: list[str] = []
    pos: list[str] = []
    i = 0
    seen_double_dash = False
    while i < len(rest):
        arg = rest[i]
        if seen_double_dash:
            pos.append(arg)
            i += 1
            continue
        if arg == "--":
            seen_double_dash = True
            i += 1
            continue
        if arg in VALUE_FLAGS and i + 1 < len(rest):
            flags.append(arg)
            flags.append(f"{arg}={rest[i + 1]}")
            i += 2
            continue
        if arg.startswith("-"):
            flags.append(arg)
            i += 1
            continue
        pos.append(arg)
        i += 1
    return pos, flags


def _check_proxy_env() -> str | None:
    if "ALL_PROXY" in os.environ or "all_proxy" in os.environ:
        return "Error: forbidden ALL_PROXY/all_proxy environment variable is set for rclone"
    no_proxy = os.environ.get("NO_PROXY", "")
    if no_proxy != "127.0.0.1,localhost":
        return f"Error: NO_PROXY must be '127.0.0.1,localhost', got {no_proxy!r}"
    allow_direct = os.environ.get("STUB_RCLONE_ALLOW_DIRECT", "").strip() == "1"
    if not allow_direct:
        http_p = os.environ.get("HTTP_PROXY", "").strip()
        https_p = os.environ.get("HTTPS_PROXY", "").strip()
        if not http_p or not https_p:
            return "Error: HTTP_PROXY and HTTPS_PROXY must be set for rclone network commands"
    return None


def _validate_config(config_path: Path | None) -> configparser.ConfigParser:
    if config_path is None or not config_path.is_file():
        raise FileNotFoundError(f"rclone config missing: {config_path}")
    cp = configparser.ConfigParser(interpolation=None)
    cp.optionxform = str
    cp.read(config_path, encoding="utf-8")
    if not cp.sections():
        raise ValueError("rclone config has no sections")
    sec = cp.sections()[0]
    if cp.get(sec, "type", fallback="") != "drive" or not cp.get(sec, "token", fallback=""):
        raise ValueError(f"invalid drive section [{sec}] in rclone.conf")
    return cp


def _parse_expiry(raw: Any) -> dt.datetime | None:
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def _resolve_remote_section(cp: configparser.ConfigParser, pos: list[str]) -> str:
    for arg in pos:
        if ":" in arg and not (len(arg) >= 2 and arg[0].isalpha() and arg[1] == ":"):
            candidate = arg.split(":", 1)[0].strip()
            if candidate and cp.has_section(candidate):
                return candidate
    return cp.sections()[0]


def _extract_flag_value(raw_args: list[str], flag_name: str) -> str:
    prefix = f"{flag_name}="
    for i, arg in enumerate(raw_args):
        if arg == "--":
            break
        if arg == flag_name and i + 1 < len(raw_args):
            return raw_args[i + 1].strip()
        if arg.startswith(prefix):
            return arg[len(prefix) :].strip()
    return ""


def _atomic_write_config(config_path: Path, cp: configparser.ConfigParser) -> None:
    buf = io.StringIO()
    cp.write(buf, space_around_delimiters=True)
    rendered = buf.getvalue()
    tmp_path = config_path.parent / f".{config_path.name}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    try:
        with tmp_path.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(rendered)
            fh.flush()
            os.fsync(fh.fileno())
        for attempt in range(6):
            try:
                os.replace(tmp_path, config_path)
                return
            except OSError:
                if attempt >= 5:
                    raise
                time.sleep(0.05 * (attempt + 1))
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _post_oauth_token(base_url: str, form_params: dict[str, str]) -> dict[str, Any]:
    url = base_url.rstrip("/") + "/oauth2/token"
    body = urllib.parse.urlencode(form_params).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with _no_proxy_opener().open(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace") if exc.fp is not None else ""
        raise RuntimeError(f"oauth2: cannot fetch token: {exc.code} {exc.reason}: {err_body}") from exc


def _maybe_refresh_token(
    base_url: str,
    config_path: Path,
    cp: configparser.ConfigParser,
    remote_name: str,
    raw_args: list[str],
) -> None:
    token_raw = cp.get(remote_name, "token", fallback="").strip()
    if not token_raw:
        raise ValueError(f"Option 'token' missing in [{remote_name}]")
    token_data = json.loads(token_raw)
    if not isinstance(token_data, dict):
        raise ValueError(f"Expected JSON object in [{remote_name}].token")

    access_token = str(token_data.get("access_token", "") or "").strip()
    needs_refresh = not access_token
    if not needs_refresh:
        expiry_dt = _parse_expiry(token_data.get("expiry"))
        if expiry_dt is not None and expiry_dt <= dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=120):
            needs_refresh = True
    if not needs_refresh:
        check_res = _http_json(base_url, "POST", "/_rclone/check_token", {"access_token": access_token})
        if bool(check_res.get("expired", False)):
            needs_refresh = True

    if not needs_refresh:
        return

    refresh_token = str(token_data.get("refresh_token", "") or "").strip()
    if not refresh_token:
        raise RuntimeError("oauth2: cannot fetch token: invalid_grant: refresh_token is missing")

    form_params: dict[str, str] = {
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
    }
    client_id = cp.get(remote_name, "client_id", fallback="").strip() or _extract_flag_value(
        raw_args, "--drive-client-id"
    )
    client_secret = cp.get(remote_name, "client_secret", fallback="").strip() or _extract_flag_value(
        raw_args, "--drive-client-secret"
    )
    if client_id:
        form_params["client_id"] = client_id
    if client_secret:
        form_params["client_secret"] = client_secret

    payload = _post_oauth_token(base_url, form_params)
    new_access = str(payload.get("access_token", "") or "").strip()
    if not new_access:
        raise RuntimeError("oauth2: cannot fetch token: response missing access_token")

    updated = dict(token_data)
    updated["access_token"] = new_access
    if payload.get("token_type"):
        updated["token_type"] = str(payload["token_type"])
    else:
        updated.setdefault("token_type", "Bearer")
    if payload.get("refresh_token"):
        new_refresh = str(payload["refresh_token"]).strip()
        if new_refresh:
            updated["refresh_token"] = new_refresh
    expires_in = int(payload.get("expires_in", 3600) or 3600)
    if expires_in > 0:
        updated["expires_in"] = expires_in
        expiry_dt = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=expires_in)
        updated["expiry"] = expiry_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")

    cp.set(remote_name, "token", json.dumps(updated, separators=(",", ":"), ensure_ascii=False))
    _atomic_write_config(config_path, cp)


def main(argv: list[str] | None = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)
    _log_invocation(raw_args)

    mode = os.environ.get("FAKE_RCLONE_MODE", "").strip()
    base_url = os.environ.get("FAKE_DRIVE_URL", "").strip()
    config_path, args = _parse_config_and_args(raw_args)

    if not args or args[0] in ("version", "--version", "-V"):
        print("rclone v1.76.0")
        print("- os/version: Microsoft Windows 10 Pro 22H2 (stub)")
        return 0

    cmd = args[0]
    rest = args[1:]

    if cmd in NETWORK_COMMANDS:
        proxy_err = _check_proxy_env()
        if proxy_err is not None:
            print(proxy_err, file=sys.stderr)
            return 1

    if cmd == "authorize":
        if mode == "authorize_fail":
            print("Error: simulated authorize failure", file=sys.stderr)
            return 1
        if mode == "authorize_empty":
            print("Paste the following into your remote machine --->")
            print("<---End paste")
            return 0
        if mode == "authorize_bad_token":
            print("Paste the following into your remote machine --->")
            print("!!!not-valid-base64-or-json!!!")
            print("<---End paste")
            return 0
        tok = os.environ.get("FAKE_RCLONE_TOKEN", "").strip()
        if not tok:
            raw_tok = json.dumps(
                {
                    "access_token": "fake_access_token_initial",
                    "token_type": "Bearer",
                    "refresh_token": "fake_refresh_token_1",
                    "expiry": "2099-01-01T00:00:00Z",
                },
                separators=(",", ":"),
            )
            tok = base64.urlsafe_b64encode(raw_tok.encode("utf-8")).decode("ascii").rstrip("=")
        print("NOTICE: Make sure your Redirect URL is set to http://127.0.0.1:53682/")
        print("Paste the following into your remote machine --->")
        print(tok)
        print("<---End paste")
        return 0

    if cmd == "config" and rest and rest[0] == "show":
        try:
            cp = _validate_config(config_path)
        except Exception as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        target = rest[1].rstrip(":") if len(rest) > 1 else None
        for sec in cp.sections():
            if target and sec != target:
                continue
            print(f"[{sec}]")
            for k, v in cp.items(sec):
                print(f"{k} = {v}")
        return 0

    try:
        cp = _validate_config(config_path)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if not base_url:
        print("Error: FAKE_DRIVE_URL not set for stub_rclone", file=sys.stderr)
        return 1

    try:
        if cmd in ("about", "mkdir", "lsd", "lsjson", "copyto", "moveto"):
            pos, _ = _extract_positional_and_flags(rest)
            remote_name = _resolve_remote_section(cp, pos)
            assert config_path is not None
            _maybe_refresh_token(base_url, config_path, cp, remote_name, raw_args)

        if cmd == "about":
            if mode == "about_fail":
                print("Error: simulated rclone about network error", file=sys.stderr)
                return 1
            data = _http_json(base_url, "GET", "/_rclone/about")
            if "--json" in rest:
                print(json.dumps(data))
            else:
                print(f"Total:   5 TiB\nUsed:    1 KiB\nFree:    5 TiB")
            return 0

        if cmd == "mkdir":
            pos, _ = _extract_positional_and_flags(rest)
            _http_json(base_url, "POST", "/_rclone/mkdir", {"path": pos[0]})
            return 0

        if cmd in ("lsd", "lsjson"):
            pos, flags = _extract_positional_and_flags(rest)
            remote_path = pos[0] if pos else ""
            dirs_only = "1" if (cmd == "lsd" or "--dirs-only" in flags) else "0"
            files_only = "1" if "--files-only" in flags else "0"
            recursive = "1" if ("-R" in flags or "--recursive" in flags) else "0"
            qs = urllib.parse.urlencode(
                {
                    "path": remote_path,
                    "dirs_only": dirs_only,
                    "files_only": files_only,
                    "recursive": recursive,
                }
            )
            res = _http_json(base_url, "GET", f"/_rclone/ls?{qs}")
            items = res.get("items", [])
            if cmd == "lsjson":
                print(json.dumps(items))
            else:
                for it in items:
                    print(f"          -1 {it['ModTime']}        -1 {it['Name']}")
            return 0

        if cmd == "copyto":
            if mode == "upload_fail":
                print("Error: simulated upload failure", file=sys.stderr)
                return 1
            pos, _ = _extract_positional_and_flags(rest)
            src, dst = pos[0], pos[1]
            if ":" in src and not (len(src) >= 2 and src[1] == ":"):
                # Remote -> local
                if mode == "download_fail":
                    print("Error: simulated download failure", file=sys.stderr)
                    return 1
                qs = urllib.parse.urlencode({"path": src})
                raw = _http_bytes(base_url, f"/_rclone/download?{qs}")
                dst_p = Path(dst)
                dst_p.parent.mkdir(parents=True, exist_ok=True)
                dst_p.write_bytes(raw)
                return 0
            # Local -> remote
            raw = Path(src).read_bytes()
            b64 = base64.b64encode(raw).decode("ascii")
            _http_json(base_url, "POST", "/_rclone/upload", {"path": dst, "data_b64": b64})
            return 0

        if cmd == "moveto":
            pos, _ = _extract_positional_and_flags(rest)
            _http_json(base_url, "POST", "/_rclone/moveto", {"src": pos[0], "dst": pos[1]})
            return 0

    except urllib.error.HTTPError as exc:
        print(f"HTTP Error {exc.code}: {exc.read().decode('utf-8', errors='replace')}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"stub_rclone error: {exc}", file=sys.stderr)
        return 1

    print(f"Unsupported stub_rclone command: {cmd}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
