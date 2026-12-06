"""Optional zero-dependency localhost web console for antigravity-chrome-sync."""

from __future__ import annotations

import configparser
import contextlib
import inspect
import io
import json
import os
import secrets
import socket
import sys
import threading
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from antigravity_chrome_sync.config_store import (
    ConfigStoreError,
    collect_known_secrets as _cs_collect_known_secrets,
    load_config,
    mutate_config,
    mutate_state,
    normalize_effective_repo_root,
    resolve_config_path,
    resolve_data_dir,
    resolve_default_rclone_conf,
    resolve_repo_root,
    validate_proxy_url,
)
from antigravity_chrome_sync.daemon import DaemonError, start_daemon, stop_daemon
from antigravity_chrome_sync.drive_client import DriveClient, DriveError
from antigravity_chrome_sync.engine import EngineError, HandoffEngine
from antigravity_chrome_sync.git_capsule import CapsuleError
from antigravity_chrome_sync.models import (
    Config,
    ErrorCode,
    StderrLogger,
    TokenHealth,
    redact_secrets,
    utc_now_iso,
)
from antigravity_chrome_sync.orca_bridge import OrcaBridge, OrcaError
from antigravity_chrome_sync.proxy_env import detect_system_proxy, probe_google_connectivity
from antigravity_chrome_sync.security import SecurityError, ZipTraversalError

_ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_LOOPBACK_ERROR_MSG = (
    "Web console only binds to loopback (127.0.0.1 / localhost) for local credential safety"
)
_CSRF_HEADER = "X-ACSync-Token"
_MAX_REQUEST_BODY_BYTES = 1_048_576  # 1 MiB
_CONSOLE_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'"
)


class _NullTextStream(io.TextIOBase):
    """Zero-allocation text sink preventing unbounded StringIO memory growth."""

    def writable(self) -> bool:
        return True

    def write(self, s: str) -> int:
        return len(s)

    def flush(self) -> None:
        return


class _WebRequestError(Exception):
    """Structured HTTP-layer request error."""

    def __init__(
        self,
        http_status: int,
        code: str,
        message: str,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.http_status = http_status
        self.code = code
        self.message = message
        self.details: dict[str, Any] = dict(details) if details else {}


class _LocalThreadingHTTPServer(ThreadingHTTPServer):
    """Loopback ThreadingHTTPServer with daemon worker threads and IPv6 support when needed."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        request_handler_class: Callable[..., BaseHTTPRequestHandler],
        *,
        csrf_token: str,
        engine: HandoffEngine,
        logger: StderrLogger,
    ) -> None:
        host_str = server_address[0]
        if ":" in host_str:
            self.address_family = socket.AF_INET6
        else:
            self.address_family = socket.AF_INET
        self.csrf_token = csrf_token
        self.engine = engine
        self.web_logger = logger
        self.auth_lock = threading.Lock()
        self._auth_cancel_event: threading.Event | None = None
        self._auth_job_id: int = 0
        self._auth_job: dict[str, Any] = {
            "running": False,
            "job_id": 0,
            "phase": "idle",
            "auth_url": "",
            "error": "",
            "started_at": "",
            "finished_at": "",
        }
        super().__init__(server_address, request_handler_class)

    def get_auth_job_snapshot(self) -> dict[str, Any]:
        with self.auth_lock:
            return dict(self._auth_job)

    def update_auth_job(self, job_id: int, **fields: Any) -> None:
        with self.auth_lock:
            if self._auth_job.get("job_id") == job_id:
                self._auth_job.update(fields)

    def cancel_auth_job(self) -> dict[str, Any]:
        with self.auth_lock:
            if self._auth_cancel_event is not None:
                self._auth_cancel_event.set()
            if self._auth_job.get("running"):
                self._auth_job["running"] = False
                self._auth_job["phase"] = "cancelled"
                self._auth_job["auth_url"] = ""
                self._auth_job["error"] = ""
                self._auth_job["finished_at"] = utc_now_iso()
            return dict(self._auth_job)

    def server_close(self) -> None:
        with self.auth_lock:
            if self._auth_cancel_event is not None:
                self._auth_cancel_event.set()
        super().server_close()


def _validate_loopback_host(host: str) -> str:
    if not isinstance(host, str):
        raise ValueError(_LOOPBACK_ERROR_MSG)
    cleaned = host.strip()
    if cleaned.lower() not in _ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(_LOOPBACK_ERROR_MSG)
    return cleaned.lower()


def _validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not (0 <= port <= 65535):
        raise ValueError(f"Invalid port {port!r}: expected integer between 0 and 65535")
    return port


def _resolve_optional_repo_root(repo_root: Path | str | None) -> Path | None:
    if repo_root is not None and str(repo_root).strip():
        return resolve_repo_root(Path(repo_root))
    return normalize_effective_repo_root(None)


def _collect_known_secrets(
    config_path: Path,
    repo_root: Path | None,
    *,
    data_dir: Path | None = None,
) -> list[str]:
    return _cs_collect_known_secrets(config_path, repo_root=repo_root, data_dir=data_dir)


def _sanitize_data(value: Any, extra_secrets: Sequence[str]) -> Any:
    if isinstance(value, str):
        return redact_secrets(value, extra_secrets)
    if isinstance(value, Mapping):
        return {str(k): _sanitize_data(v, extra_secrets) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_data(item, extra_secrets) for item in value]
    return value


def _has_drive_credentials(cfg: Config, *, data_dir: Path, repo_root: Path | None) -> bool:
    raw_conf = (cfg.rclone_conf or "").strip()
    if raw_conf:
        cand = Path(raw_conf).expanduser()
        if not cand.is_absolute():
            base_dir = repo_root if repo_root is not None else data_dir
            cand = base_dir / cand
        conf_path = cand.resolve(strict=False)
    else:
        conf_path = resolve_default_rclone_conf(data_dir=data_dir, repo_root=repo_root)

    if not conf_path.is_file():
        return False
    try:
        cp = configparser.ConfigParser(interpolation=None)
        cp.optionxform = str
        with conf_path.open("r", encoding="utf-8") as fh:
            cp.read_file(fh)
        remote = (cfg.remote_name or "gdrive_master").strip() or "gdrive_master"
        if not cp.has_section(remote):
            return False
        return bool(cp.get(remote, "token", fallback="").strip())
    except Exception:
        return False


def _coerce_optional_bool(raw: Any, field_name: str) -> bool | None:
    if raw is None:
        return None
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, int) and raw in (0, 1):
        return bool(raw)
    if isinstance(raw, str):
        norm = raw.strip().lower()
        if norm in {"true", "1", "yes", "on"}:
            return True
        if norm in {"false", "0", "no", "off"}:
            return False
    raise _WebRequestError(
        400,
        ErrorCode.INVALID_ARGS.value,
        f"Invalid boolean for '{field_name}': {raw!r}",
    )


def _coerce_bool(raw: Any, field_name: str, *, default: bool = False) -> bool:
    parsed = _coerce_optional_bool(raw, field_name)
    return default if parsed is None else parsed


def _normalize_user_proxy_input(raw_proxy: str) -> str:
    """Allow beginner-friendly bare host:port (e.g. 127.0.0.1:7890 -> http://127.0.0.1:7890)."""
    if raw_proxy and raw_proxy == raw_proxy.strip() and "://" not in raw_proxy:
        cand = f"http://{raw_proxy}"
        parsed = urllib.parse.urlsplit(cand)
        try:
            port = parsed.port
        except ValueError:
            port = None
        if parsed.hostname and port is not None and 1 <= port <= 65535:
            return cand
    return raw_proxy


def _friendly_auth_error_message(
    raw_err: str,
    *,
    proxy_url: str,
    detected_proxy: str,
) -> str:
    lowered = raw_err.lower()
    if "cancelled" in lowered or "canceled" in lowered:
        return "已取消等待浏览器登录。你可以核对代理地址后重新点击登录。"
    if any(
        kw in lowered
        for kw in (
            "timed out",
            "oauth2.googleapis.com",
            "googleapis.com",
            "dial tcp",
            "connectex",
            "i/o timeout",
            "connection refused",
        )
    ):
        if not proxy_url:
            if detected_proxy:
                hint = f"（已检测到本机系统代理 {detected_proxy}，请确认输入框保留该地址后再试）"
            else:
                hint = "（若电脑需开 Clash / v2rayN 才能访问谷歌，请先在左侧填好本地代理地址，如 http://127.0.0.1:7890）"
            return (
                f"连接谷歌服务器超时：浏览器虽然完成了点击授权，但后台没能连上谷歌换取登录凭证{hint}。"
                f" 详情：{raw_err}"
            )
        return (
            f"通过代理 {proxy_url} 连接谷歌超时，请检查代理软件是否已启动且端口填写正确。"
            f" 详情：{raw_err}"
        )
    return raw_err


def _execute_drive_auth(
    srv: _LocalThreadingHTTPServer,
    *,
    cancel_event: threading.Event | None = None,
    job_id: int | None = None,
    fallback_proxy: str = "",
) -> tuple[int, ErrorCode | None, str]:
    from antigravity_chrome_sync import auth as auth_mod
    from antigravity_chrome_sync.doctor import _resolve_rclone_exe
    from antigravity_chrome_sync.rclone_installer import install_managed_rclone

    eng = srv.engine
    cfg_now = load_config(eng.config_path, repo_root=eng.repo_root)
    effective_proxy = (cfg_now.proxy_url or fallback_proxy or "").strip()

    sig = inspect.signature(auth_mod.run_auth_flow)
    supports_streams = "out_stream" in sig.parameters and "err_stream" in sig.parameters

    # 3-stage smart connectivity probe when no explicit proxy was provided:
    # 1) Try direct connection -> 2) Try detected system proxy -> 3) Require user proxy
    if not effective_proxy and supports_streams:
        if job_id is not None:
            srv.update_auth_job(job_id, phase="probing_network")
        probe = probe_google_connectivity(configured_proxy="")
        if not probe.get("reachable"):
            return (
                1,
                ErrorCode.NETWORK_ERROR,
                str(probe.get("message") or "无法连接谷歌服务器，请填写可用的本地代理地址。"),
            )
        effective_proxy = str(probe.get("proxy_url") or "").strip()

    resolved_rclone = _resolve_rclone_exe(
        cfg_now.rclone_exe,
        eng.repo_root,
        data_dir=eng.data_dir,
    )
    if resolved_rclone is None or not resolved_rclone.is_file():
        if job_id is not None:
            srv.update_auth_job(job_id, phase="installing_rclone")
        inst = install_managed_rclone(
            data_dir=eng.data_dir,
            proxy_url=effective_proxy,
            version="latest",
            force=False,
        )
        installed_exe = str(inst["rclone_exe"])

        def _save_installed_exe(cfg: Config) -> None:
            cfg.rclone_exe = installed_exe

        cfg_now, _ = mutate_config(
            eng.config_path,
            _save_installed_exe,
            repo_root=eng.repo_root,
        )

    if job_id is not None:
        srv.update_auth_job(job_id, phase="waiting_browser")

    auth_argv = [
        f"--data-dir={eng.data_dir}",
        f"--config={eng.config_path}",
        "--open-browser",
    ]
    if effective_proxy and not cfg_now.proxy_url:
        auth_argv.append(f"--proxy-url={effective_proxy}")

    out_buf = io.StringIO()
    err_buf = io.StringIO()

    def _on_auth_url(url: str) -> None:
        if job_id is not None and url.startswith(("http://127.0.0.1:", "http://localhost:", "http://[::1]:")):
            srv.update_auth_job(job_id, auth_url=url)

    def _on_callback() -> None:
        if job_id is not None:
            srv.update_auth_job(job_id, phase="verifying", auth_url="")

    call_kwargs: dict[str, Any] = {"repo_root": eng.repo_root}
    if "cancel_event" in sig.parameters:
        call_kwargs["cancel_event"] = cancel_event
    if "timeout_sec" in sig.parameters:
        call_kwargs["timeout_sec"] = 120.0
    if "on_auth_url" in sig.parameters:
        call_kwargs["on_auth_url"] = _on_auth_url
    if "on_callback_received" in sig.parameters:
        call_kwargs["on_callback_received"] = _on_callback

    if supports_streams:
        call_kwargs["out_stream"] = out_buf
        call_kwargs["err_stream"] = err_buf
        auth_rc, auth_code = auth_mod.run_auth_flow(auth_argv, **call_kwargs)
    else:
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            auth_rc, auth_code = auth_mod.run_auth_flow(auth_argv, **call_kwargs)

    known = _collect_known_secrets(eng.config_path, eng.repo_root, data_dir=eng.data_dir)
    for s in known:
        srv.web_logger.add_secret(s)

    if auth_rc != 0:
        raw_err = err_buf.getvalue().strip() or out_buf.getvalue().strip() or "Google Drive sign-in failed"
        clean_err = redact_secrets(raw_err, known)
        friendly_err = _friendly_auth_error_message(
            clean_err,
            proxy_url=effective_proxy,
            detected_proxy=detect_system_proxy(),
        )
        return auth_rc, (auth_code or ErrorCode.AUTH_ERROR), friendly_err

    if effective_proxy and not cfg_now.proxy_url:
        def _persist_detected_proxy(cfg: Config) -> None:
            if not cfg.proxy_url:
                cfg.proxy_url = effective_proxy

        mutate_config(eng.config_path, _persist_detected_proxy, repo_root=eng.repo_root)

    def _mark_healthy(st: Any) -> None:
        st.token_health = TokenHealth(valid=True, checked_at=utc_now_iso(), error="")

    mutate_state(eng.data_dir / "state.json", _mark_healthy)
    return 0, None, ""


def _require_str(body: Mapping[str, Any], key: str, *, fallback_key: str = "") -> str:
    val = body.get(key)
    if (val is None or val == "") and fallback_key:
        val = body.get(fallback_key)
    if not isinstance(val, str) or not val.strip():
        raise _WebRequestError(
            400,
            ErrorCode.INVALID_ARGS.value,
            f"Field '{key}' is required and must be a non-empty string",
        )
    return val.strip()


def _optional_str(body: Mapping[str, Any], key: str, *, fallback_key: str = "") -> str | None:
    val = body.get(key)
    if val is None and fallback_key:
        val = body.get(fallback_key)
    if val is None:
        return None
    if not isinstance(val, str):
        raise _WebRequestError(
            400,
            ErrorCode.INVALID_ARGS.value,
            f"Field '{key}' must be a string",
        )
    return val


def _fallback_relay_prompt(
    *,
    project_name: str,
    drive_root_folder: str,
    bundle_name: str = "",
    source_branch: str = "",
    base_commit: str = "",
    wip_included: bool = False,
    mode: str = "git-bundle",
    note: str = "",
) -> str:
    root_clean = (drive_root_folder or "antigravity-sync").strip("/")
    archive_name = bundle_name or f"{project_name}-latest.zip"
    drive_folder_path = f"{root_clean}/{project_name}/"
    branch_info = source_branch or ("snapshot" if mode == "snapshot" else "main")
    sha_short = base_commit[:12] if base_commit else "n/a"
    note_line = note.strip() or "Inspect the capsule, complete the requested changes, and package a return archive."
    wip_hint = (
        "WIP changes are included under `refs/handoff/wip-*` (check `git bundle list-heads ../repo.bundle` and check out the WIP ref before editing)."
        if wip_included
        else "Start from the bundled HEAD branch."
    )

    if mode == "snapshot":
        return (
            f"# Relay Baton Handoff — {project_name}\n\n"
            f"## Shared Google Drive Location\n"
            f"- Folder: `{drive_folder_path}`\n"
            f"- Base Capsule: `{archive_name}` (mode: `snapshot`)\n"
            f"- Task Note: {note_line}\n\n"
            f"## 1. Continuous Multi-Round Check (Check First)\n"
            f"Before unpacking `{archive_name}`, list `{drive_folder_path}` in Google Drive:\n"
            f"- If a newer unarchived `{project_name}-from-gemini-*.zip` exists from an earlier cloud round, continue from that newest `{project_name}-from-gemini-*.zip` instead of `{archive_name}`.\n"
            f"- Otherwise, unpack `{archive_name}`.\n\n"
            f"## 2. Inspect & Edit Snapshot Files\n"
            f"- Read `HANDOFF.md` and `.handoff_context/` (`MANIFEST.json`, `PROJECT_TREE.txt`).\n"
            f"- Edit the extracted project files directly (directory snapshot mode — no Git bundle).\n\n"
            f"## 3. Return Capsule Packaging Rules\n"
            f"1. Ensure no secrets or credentials (`.env`, `.secrets/`, private keys, tokens) are included.\n"
            f"2. Package the updated project files + updated `HANDOFF.md` into:\n"
            f"   `{project_name}-from-gemini-<YYYYMMDD-HHMMSS>.zip`\n"
            f"3. Upload `{project_name}-from-gemini-<YYYYMMDD-HHMMSS>.zip` to `{drive_folder_path}`.\n"
            f"4. Never overwrite `{archive_name}` and never delete or trash existing files in Google Drive.\n"
        )

    return (
        f"# Relay Baton Handoff — {project_name}\n\n"
        f"## Shared Google Drive Location\n"
        f"- Folder: `{drive_folder_path}`\n"
        f"- Base Capsule: `{archive_name}` (mode: `{mode}`, branch: `{branch_info}`, base: `{sha_short}`)\n"
        f"- Task Note: {note_line}\n\n"
        f"## 1. Continuous Multi-Round Check (Check First)\n"
        f"Before unpacking `{archive_name}`, list `{drive_folder_path}` in Google Drive:\n"
        f"- If a newer unarchived `{project_name}-from-gemini-*.zip` exists from an earlier cloud round, continue from that newest `{project_name}-from-gemini-*.zip` instead of `{archive_name}`.\n"
        f"- Otherwise, unpack `{archive_name}`.\n\n"
        f"## 2. Unpack & Inspect\n"
        f"- Read `HANDOFF.md` and `.handoff_context/` (`MANIFEST.json`, `PROJECT_TREE.txt`, `GIT_LOG.txt`, `GIT_STATUS.txt`).\n"
        f"- For Git bundle capsules:\n"
        f"  ```bash\n"
        f"  git clone repo.bundle workspace\n"
        f"  cd workspace\n"
        f"  git bundle list-heads ../repo.bundle\n"
        f"  ```\n"
        f"- {wip_hint}\n\n"
        f"## 3. Return Capsule Packaging Rules\n"
        f"1. Commit all edits cleanly inside `workspace` (`git add -A && git commit -m \"...\"`), then run:\n"
        f"   ```bash\n"
        f"   git bundle create ../return.bundle HEAD\n"
        f"   ```\n"
        f"2. Package `return.bundle` (or updated workspace files in snapshot mode) + updated `HANDOFF.md` into:\n"
        f"   `{project_name}-from-gemini-<YYYYMMDD-HHMMSS>.zip`\n"
        f"3. Upload `{project_name}-from-gemini-<YYYYMMDD-HHMMSS>.zip` to `{drive_folder_path}`.\n"
        f"4. Never overwrite `{archive_name}` and never delete or trash existing files in Google Drive.\n"
    )


def _generate_relay_prompt(
    *,
    project_name: str,
    drive_root_folder: str,
    bundle_name: str = "",
    source_branch: str = "",
    base_commit: str = "",
    wip_included: bool = False,
    mode: str = "git-bundle",
    note: str = "",
    lang: str = "zh",
) -> str:
    clean_lang = "en" if (lang or "").strip().lower().startswith("en") else "zh"
    try:
        from antigravity_chrome_sync import prompt_gen  # type: ignore[attr-defined]

        render_fn = getattr(prompt_gen, "render_relay_prompt", None)
        if callable(render_fn):
            sig = inspect.signature(render_fn)
            candidate_kwargs: dict[str, Any] = {
                "project_name": project_name,
                "project": project_name,
                "drive_root_folder": drive_root_folder,
                "root_folder": drive_root_folder,
                "bundle_name": bundle_name or f"{project_name}-latest.zip",
                "source_branch": source_branch,
                "branch": source_branch,
                "base_commit": base_commit,
                "wip_included": wip_included,
                "include_wip": wip_included,
                "mode": mode,
                "note": note,
                "task": note,
                "lang": clean_lang,
            }
            has_var_kw = any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
            )
            if has_var_kw:
                call_kwargs = {
                    "project_name": project_name,
                    "drive_root_folder": drive_root_folder,
                    "bundle_name": bundle_name or f"{project_name}-latest.zip",
                    "branch": source_branch,
                    "task": note,
                    "lang": clean_lang,
                }
            else:
                call_kwargs = {
                    name: candidate_kwargs[name]
                    for name in sig.parameters
                    if name in candidate_kwargs
                }
            rendered = render_fn(**call_kwargs)
            if isinstance(rendered, str) and rendered.strip():
                return rendered
    except Exception:
        pass

    return _fallback_relay_prompt(
        project_name=project_name,
        drive_root_folder=drive_root_folder,
        bundle_name=bundle_name,
        source_branch=source_branch,
        base_commit=base_commit,
        wip_included=wip_included,
        mode=mode,
        note=note,
    )


def _http_status_for_error_code(code: ErrorCode | str) -> int:
    code_str = code.value if isinstance(code, ErrorCode) else str(code)
    if code_str in {
        ErrorCode.INVALID_ARGS.value,
        ErrorCode.CONFIG_ERROR.value,
        ErrorCode.GIT_ERROR.value,
    }:
        return 400
    if code_str in {ErrorCode.AUTH_ERROR.value, ErrorCode.TOKEN_EXPIRED.value}:
        return 401
    if code_str in {
        ErrorCode.PROJECT_NOT_FOUND.value,
        ErrorCode.ACCOUNT_NOT_FOUND.value,
        ErrorCode.WORKTREE_NOT_FOUND.value,
    }:
        return 404
    if code_str in {
        ErrorCode.PROJECT_EXISTS.value,
        ErrorCode.ACCOUNT_EXISTS.value,
        ErrorCode.LEASE_CONFLICT.value,
        ErrorCode.DIVERGED_STATE.value,
        ErrorCode.MERGE_CONFLICT.value,
        ErrorCode.DUPLICATE_BUNDLE.value,
    }:
        return 409
    if code_str in {ErrorCode.SECURITY_BLOCKED.value, ErrorCode.PATH_TRAVERSAL.value}:
        return 422
    if code_str == ErrorCode.INTERNAL_ERROR.value:
        return 500
    return 400


def _render_console_html(csrf_token: str) -> str:
    boot_json = (
        json.dumps({"csrfToken": csrf_token}, ensure_ascii=False)
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )
    return _CONSOLE_HTML_TEMPLATE.replace("__ACSYNC_BOOT_JSON__", boot_json)


class _ConsoleRequestHandler(BaseHTTPRequestHandler):
    """HTTP handler serving the Precision Relay Telemetry Console and local REST API."""

    server_version = "ACSyncLocalConsole/0.1"
    timeout = 30

    @property
    def _local_server(self) -> _LocalThreadingHTTPServer:
        return self.server  # type: ignore[return-value]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Keep stdout/stderr clean during normal polling and automated tests.
        return

    def _send_bytes(
        self,
        status_code: int,
        body: bytes,
        *,
        content_type: str,
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        try:
            self.send_response(status_code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            if content_type.startswith("text/html"):
                self.send_header("Content-Security-Policy", _CONSOLE_CSP)
            if extra_headers:
                for hdr_k, hdr_v in extra_headers.items():
                    self.send_header(hdr_k, hdr_v)
            self.end_headers()
            if body:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            return

    def _send_json(self, status_code: int, payload: Mapping[str, Any]) -> None:
        srv = self._local_server
        secrets_list = _collect_known_secrets(
            srv.engine.config_path,
            srv.engine.repo_root,
            data_dir=srv.engine.data_dir,
        )
        safe_payload = _sanitize_data(dict(payload), secrets_list)
        encoded = json.dumps(safe_payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(
            status_code,
            encoded,
            content_type="application/json; charset=utf-8",
        )

    def _send_ok(self, result_data: Mapping[str, Any]) -> None:
        clean_dict = dict(result_data)
        envelope: dict[str, Any] = {
            **clean_dict,
            "ok": True,
            "data": clean_dict,
        }
        self._send_json(200, envelope)

    def _send_error_json(
        self,
        status_code: int,
        code: ErrorCode | str,
        message: str,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        code_str = code.value if isinstance(code, ErrorCode) else str(code)
        srv = self._local_server
        secrets_list = _collect_known_secrets(
            srv.engine.config_path,
            srv.engine.repo_root,
            data_dir=srv.engine.data_dir,
        )
        safe_msg = redact_secrets(str(message), secrets_list)
        safe_details = _sanitize_data(dict(details) if details else {}, secrets_list)
        self._send_json(
            status_code,
            {
                "ok": False,
                "code": code_str,
                "message": safe_msg,
                "details": safe_details,
            },
        )

    def _verify_host_and_origin(self, *, is_mutation: bool) -> bool:
        server_port = int(self._local_server.server_address[1])
        host_headers = self.headers.get_all("Host") or []
        raw_host = host_headers[0].strip().lower() if len(host_headers) == 1 else ""

        allowed_hosts = {
            f"127.0.0.1:{server_port}",
            f"localhost:{server_port}",
            f"[::1]:{server_port}",
        }
        if server_port == 80:
            allowed_hosts.update({"127.0.0.1", "localhost", "[::1]"})

        if not raw_host or raw_host not in allowed_hosts:
            self._send_error_json(
                403,
                "HOST_FORBIDDEN",
                "Missing or forbidden Host header for loopback web console",
            )
            return False

        route = urllib.parse.urlsplit(self.path).path
        if is_mutation or route.startswith("/api/"):
            sec_fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
            if sec_fetch_site == "cross-site":
                self._send_error_json(
                    403,
                    "ORIGIN_FORBIDDEN",
                    "Cross-site request rejected by Sec-Fetch-Site policy",
                )
                return False

            raw_origin = self.headers.get("Origin")
            if raw_origin is not None:
                origin_norm = raw_origin.strip().lower()
                allowed_origins = {
                    f"http://127.0.0.1:{server_port}",
                    f"http://localhost:{server_port}",
                    f"http://[::1]:{server_port}",
                }
                if server_port == 80:
                    allowed_origins.update({
                        "http://127.0.0.1",
                        "http://localhost",
                        "http://[::1]",
                    })
                if origin_norm not in allowed_origins:
                    self._send_error_json(
                        403,
                        "ORIGIN_FORBIDDEN",
                        "Missing or non-loopback Origin header rejected",
                    )
                    return False

        return True

    def _verify_csrf(self) -> bool:
        provided = (self.headers.get(_CSRF_HEADER) or "").strip()
        expected = self._local_server.csrf_token
        if not provided or not secrets.compare_digest(provided, expected):
            self._send_error_json(
                403,
                "CSRF_FORBIDDEN",
                "Missing or invalid X-ACSync-Token header for local state mutation",
            )
            return False
        return True

    def _read_json_body(self) -> dict[str, Any]:
        raw_len = (self.headers.get("Content-Length") or "").strip()
        if not raw_len:
            return {}
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise _WebRequestError(
                400,
                ErrorCode.INVALID_ARGS.value,
                f"Invalid Content-Length header: {raw_len!r}",
            ) from exc
        if length < 0:
            raise _WebRequestError(
                400,
                ErrorCode.INVALID_ARGS.value,
                "Negative Content-Length header is not allowed",
            )
        if length > _MAX_REQUEST_BODY_BYTES:
            raise _WebRequestError(
                413,
                ErrorCode.INVALID_ARGS.value,
                f"Request body exceeds {_MAX_REQUEST_BODY_BYTES} bytes",
            )
        if length == 0:
            return {}
        raw_bytes = self.rfile.read(length)
        if not raw_bytes.strip():
            return {}
        try:
            parsed = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise _WebRequestError(
                400,
                ErrorCode.INVALID_ARGS.value,
                f"Malformed JSON request body: {exc}",
            ) from exc
        if not isinstance(parsed, dict):
            raise _WebRequestError(
                400,
                ErrorCode.INVALID_ARGS.value,
                "Request JSON body must be an object",
            )
        return parsed

    def do_GET(self) -> None:  # noqa: N802
        if not self._verify_host_and_origin(is_mutation=False):
            return

        parsed = urllib.parse.urlsplit(self.path)
        route = parsed.path

        try:
            if route in {"/", "/index.html"}:
                html_bytes = _render_console_html(self._local_server.csrf_token).encode("utf-8")
                self._send_bytes(200, html_bytes, content_type="text/html; charset=utf-8")
                return

            if route == "/favicon.ico":
                self._send_bytes(204, b"", content_type="image/x-icon")
                return

            if route == "/api/status":
                qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                raw_check = (qs.get("check_token", ["0"])[0] or "0").strip().lower()
                check_token = raw_check in {"1", "true", "yes", "on"}
                eng = self._local_server.engine
                status_data = eng.get_status(check_token=check_token)
                cfg = load_config(eng.config_path, repo_root=eng.repo_root)
                status_data["proxy_url"] = cfg.proxy_url
                status_data["detected_system_proxy"] = detect_system_proxy()
                status_data["poll_interval_sec"] = cfg.daemon.poll_interval_sec
                status_data["remote_name"] = cfg.remote_name
                status_data["credentials_configured"] = _has_drive_credentials(
                    cfg,
                    data_dir=eng.data_dir,
                    repo_root=eng.repo_root,
                )
                status_data["custom_oauth_configured"] = cfg.oauth_client.is_configured()
                status_data["oauth_client_id"] = cfg.oauth_client.client_id
                status_data["auth_job"] = self._local_server.get_auth_job_snapshot()
                self._send_ok(status_data)
                return

            if route == "/api/network/probe":
                eng = self._local_server.engine
                cfg = load_config(eng.config_path, repo_root=eng.repo_root)
                probe_data = probe_google_connectivity(configured_proxy=cfg.proxy_url)
                self._send_ok(probe_data)
                return

            if route.startswith("/api/"):
                self._send_error_json(404, "NOT_FOUND", f"Unknown API endpoint: {route}")
                return

            self._send_error_json(404, "NOT_FOUND", f"Not found: {route}")
        except Exception as exc:
            self._handle_exception(exc)

    def do_POST(self) -> None:  # noqa: N802
        if not self._verify_host_and_origin(is_mutation=True):
            return

        parsed = urllib.parse.urlsplit(self.path)
        route = parsed.path

        if not self._verify_csrf():
            return

        try:
            body = self._read_json_body()
            result = self._dispatch_post(route, body)
            self._send_ok(result)
        except Exception as exc:
            self._handle_exception(exc)

    def _dispatch_post(self, route: str, body: dict[str, Any]) -> dict[str, Any]:
        eng = self._local_server.engine

        if route == "/api/projects/add":
            name = _require_str(body, "name")
            path = _require_str(body, "path")
            trigger_mode = _optional_str(body, "trigger_mode") or "manual"
            default_wt = _optional_str(body, "default_worktree") or ""
            include_wip = _coerce_bool(body.get("include_wip"), "include_wip", default=False)
            bundle_all = _coerce_bool(
                body.get("bundle_all_branches"),
                "bundle_all_branches",
                default=False,
            )
            raw_excludes = body.get("extra_excludes")
            extra_excludes: list[str] = []
            if raw_excludes is not None:
                if not isinstance(raw_excludes, list):
                    raise _WebRequestError(
                        400,
                        ErrorCode.INVALID_ARGS.value,
                        "Field 'extra_excludes' must be a list of strings",
                    )
                extra_excludes = [str(item) for item in raw_excludes if str(item).strip()]
            return eng.projects_add(
                name,
                path,
                trigger_mode=trigger_mode,
                default_worktree=default_wt,
                bundle_all_branches=bundle_all,
                include_wip=include_wip,
                extra_excludes=extra_excludes,
            )

        if route == "/api/projects/toggle":
            name = _require_str(body, "name")
            enabled = _coerce_optional_bool(body.get("enabled"), "enabled")
            trigger_mode = _optional_str(body, "trigger_mode")
            include_wip = _coerce_optional_bool(body.get("include_wip"), "include_wip")
            bundle_all = _coerce_optional_bool(
                body.get("bundle_all_branches"),
                "bundle_all_branches",
            )
            default_wt = _optional_str(body, "default_worktree")
            return eng.projects_toggle(
                name,
                enabled=enabled,
                trigger_mode=trigger_mode,
                bundle_all_branches=bundle_all,
                include_wip=include_wip,
                default_worktree=default_wt,
            )

        if route == "/api/projects/remove":
            name = _require_str(body, "name")
            return eng.projects_remove(name)

        if route == "/api/accounts/add":
            email = _require_str(body, "email")
            return eng.accounts_add(email)

        if route == "/api/accounts/remove":
            email = _require_str(body, "email")
            return eng.accounts_remove(email)

        if route == "/api/accounts/sync-perms":
            raw_proj = _optional_str(body, "project_name", fallback_key="project")
            proj_name = raw_proj.strip() if raw_proj and raw_proj.strip() else None
            return eng.accounts_sync_perms(project_name=proj_name)

        if route == "/api/push":
            proj_name = _require_str(body, "project", fallback_key="project_name")
            note = _optional_str(body, "note") or ""
            lang = _optional_str(body, "lang") or "zh"
            include_wip = _coerce_optional_bool(body.get("include_wip"), "include_wip")
            bundle_all = _coerce_optional_bool(
                body.get("bundle_all_branches"),
                "bundle_all_branches",
            )
            worktree_path = _optional_str(body, "worktree", fallback_key="worktree_path")
            push_res = eng.push(
                proj_name,
                note=note,
                include_wip=include_wip,
                worktree_path=worktree_path,
                bundle_all_branches=bundle_all,
            )
            cfg = load_config(eng.config_path, repo_root=eng.repo_root)
            prompt_text = _generate_relay_prompt(
                project_name=str(push_res.get("project", proj_name)),
                drive_root_folder=cfg.drive_root_folder,
                bundle_name=str(push_res.get("bundle_name", f"{proj_name}-latest.zip")),
                source_branch=str(push_res.get("source_branch", "")),
                base_commit=str(push_res.get("base_commit", "")),
                wip_included=bool(push_res.get("wip_included", False)),
                mode=str(push_res.get("mode", "git-bundle")),
                note=note,
                lang=lang,
            )
            push_res["prompt"] = prompt_text
            push_res["relay_prompt"] = prompt_text
            return push_res

        if route == "/api/prompt":
            proj_name = _require_str(body, "project", fallback_key="project_name")
            raw_note = _optional_str(body, "note")
            lang = _optional_str(body, "lang") or "zh"
            status_snapshot = eng.get_status(check_token=False)
            matched = next(
                (p for p in status_snapshot.get("projects", []) if p.get("name") == proj_name),
                None,
            )
            if matched is None:
                raise EngineError(
                    ErrorCode.PROJECT_NOT_FOUND,
                    f"Project '{proj_name}' not found",
                    details={"name": proj_name},
                )
            note = str(matched.get("last_push_note", "") or "") if raw_note is None else raw_note
            wip_override = _coerce_optional_bool(body.get("include_wip"), "include_wip")
            wip_flag = bool(matched.get("include_wip", False)) if wip_override is None else wip_override
            mode_str = "git-bundle" if matched.get("is_git") else "snapshot"
            prompt_text = _generate_relay_prompt(
                project_name=proj_name,
                drive_root_folder=str(status_snapshot.get("drive_root_folder", "antigravity-sync")),
                bundle_name=f"{proj_name}-latest.zip",
                source_branch=str(matched.get("last_push_branch", "")),
                base_commit=str(matched.get("last_push_commit", "")),
                wip_included=wip_flag,
                mode=mode_str,
                note=note,
                lang=lang,
            )
            return {
                "project": proj_name,
                "prompt": prompt_text,
                "relay_prompt": prompt_text,
            }

        if route == "/api/pull":
            raw_proj = _optional_str(body, "project", fallback_key="project_name")
            proj_name = raw_proj.strip() if raw_proj and raw_proj.strip() else None
            dry_run = _coerce_bool(body.get("dry_run"), "dry_run", default=False)
            return eng.pull(project_name=proj_name, dry_run=dry_run)

        if route == "/api/merge":
            proj_name = _require_str(body, "project", fallback_key="project_name")
            worktree = _require_str(body, "worktree", fallback_key="worktree_path")
            target_branch = _optional_str(body, "target_branch") or ""
            cleanup = _coerce_bool(body.get("cleanup"), "cleanup", default=False)
            return eng.merge_worktree(
                proj_name,
                worktree,
                target_branch=target_branch,
                cleanup=cleanup,
            )

        if route == "/api/cleanup-worktree":
            proj_name = _require_str(body, "project", fallback_key="project_name")
            worktree = _require_str(body, "worktree", fallback_key="worktree_path")
            delete_branch = _coerce_bool(
                body.get("delete_branch"),
                "delete_branch",
                default=False,
            )
            return eng.cleanup_worktree(
                proj_name,
                worktree,
                delete_branch=delete_branch,
            )

        if route == "/api/daemon/start":
            raw_interval = body.get("interval_sec", body.get("interval"))
            interval_val: int | None = None
            if raw_interval is not None and raw_interval != "":
                if isinstance(raw_interval, bool):
                    raise _WebRequestError(
                        400,
                        ErrorCode.INVALID_ARGS.value,
                        "Field 'interval_sec' must be a positive integer",
                    )
                try:
                    interval_val = int(raw_interval)
                except (TypeError, ValueError) as exc:
                    raise _WebRequestError(
                        400,
                        ErrorCode.INVALID_ARGS.value,
                        f"Field 'interval_sec' must be a positive integer: {raw_interval!r}",
                    ) from exc
                if interval_val <= 0:
                    raise _WebRequestError(
                        400,
                        ErrorCode.INVALID_ARGS.value,
                        "Field 'interval_sec' must be >= 1",
                    )
            return start_daemon(
                eng.data_dir,
                config_path=eng.config_path,
                interval_sec=interval_val,
                repo_root=eng.repo_root,
            )

        if route == "/api/daemon/stop":
            return stop_daemon(
                eng.data_dir,
                config_path=eng.config_path,
                repo_root=eng.repo_root,
            )

        if route == "/api/auth/cancel":
            cancelled_job = self._local_server.cancel_auth_job()
            return {
                "cancelled": True,
                "auth_job": cancelled_job,
            }

        if route == "/api/auth/login":
            srv = self._local_server
            async_mode = _coerce_bool(body.get("async"), "async", default=False)
            has_login_proxy = "proxy_url" in body and body["proxy_url"] is not None
            validated_login_proxy: str | None = None
            if has_login_proxy:
                if not isinstance(body["proxy_url"], str):
                    raise _WebRequestError(
                        400,
                        ErrorCode.INVALID_ARGS.value,
                        "Field 'proxy_url' must be a string",
                    )
                normalized_raw = _normalize_user_proxy_input(body["proxy_url"])
                validated_login_proxy = validate_proxy_url(normalized_raw, path=eng.config_path)

                def _save_login_proxy(cfg: Config) -> None:
                    cfg.proxy_url = validated_login_proxy or ""

                mutate_config(eng.config_path, _save_login_proxy, repo_root=eng.repo_root)

            fallback_proxy = ""

            if async_mode:
                cancel_ev = threading.Event()
                with srv.auth_lock:
                    if srv._auth_cancel_event is not None:
                        srv._auth_cancel_event.set()
                    srv._auth_job_id += 1
                    job_id = srv._auth_job_id
                    srv._auth_cancel_event = cancel_ev
                    srv._auth_job = {
                        "running": True,
                        "job_id": job_id,
                        "phase": "starting",
                        "auth_url": "",
                        "error": "",
                        "started_at": utc_now_iso(),
                        "finished_at": "",
                    }
                    initial_snapshot = dict(srv._auth_job)

                def _bg_auth_worker() -> None:
                    try:
                        rc, _code, err_msg = _execute_drive_auth(
                            srv,
                            cancel_event=cancel_ev,
                            job_id=job_id,
                            fallback_proxy=fallback_proxy,
                        )
                        if cancel_ev.is_set():
                            srv.update_auth_job(
                                job_id,
                                running=False,
                                phase="cancelled",
                                auth_url="",
                                error="",
                                finished_at=utc_now_iso(),
                            )
                        elif rc == 0:
                            srv.update_auth_job(
                                job_id,
                                running=False,
                                phase="succeeded",
                                auth_url="",
                                error="",
                                finished_at=utc_now_iso(),
                            )
                        else:
                            srv.update_auth_job(
                                job_id,
                                running=False,
                                phase="failed",
                                auth_url="",
                                error=err_msg,
                                finished_at=utc_now_iso(),
                            )
                    except Exception as bg_exc:
                        known_bg = _collect_known_secrets(
                            eng.config_path,
                            eng.repo_root,
                            data_dir=eng.data_dir,
                        )
                        safe_bg = redact_secrets(str(bg_exc), known_bg)
                        srv.update_auth_job(
                            job_id,
                            running=False,
                            phase="failed",
                            auth_url="",
                            error=safe_bg,
                            finished_at=utc_now_iso(),
                        )

                threading.Thread(
                    target=_bg_auth_worker,
                    name=f"acsync-web-auth-{job_id}",
                    daemon=True,
                ).start()
                return {
                    "started": True,
                    "authorized": False,
                    "auth_job": initial_snapshot,
                }

            srv.cancel_auth_job()
            auth_rc, auth_code, err_msg = _execute_drive_auth(
                srv,
                cancel_event=None,
                job_id=None,
                fallback_proxy=fallback_proxy,
            )
            if auth_rc != 0:
                raise _WebRequestError(
                    401,
                    (auth_code or ErrorCode.AUTH_ERROR).value,
                    err_msg,
                )
            return {
                "authorized": True,
                "credentials_configured": True,
            }

        if route == "/api/settings":
            has_proxy = "proxy_url" in body and body["proxy_url"] is not None
            has_root = "drive_root_folder" in body and body["drive_root_folder"] is not None
            has_interval = "poll_interval_sec" in body and body["poll_interval_sec"] is not None
            has_cid = "client_id" in body and body["client_id"] is not None
            has_csec = "client_secret" in body and body["client_secret"] is not None

            validated_oauth: tuple[str, str] | None = None
            if has_cid or has_csec:
                from antigravity_chrome_sync.auth import validate_oauth_pair

                raw_cid = str(body.get("client_id") or "").strip()
                raw_csec = str(body.get("client_secret") or "").strip()
                try:
                    validated_oauth = validate_oauth_pair(raw_cid, raw_csec)
                except ValueError as exc:
                    raise _WebRequestError(
                        400,
                        ErrorCode.INVALID_ARGS.value,
                        str(exc),
                    ) from exc

            validated_proxy: str | None = None
            if has_proxy:
                if not isinstance(body["proxy_url"], str):
                    raise _WebRequestError(
                        400,
                        ErrorCode.INVALID_ARGS.value,
                        "Field 'proxy_url' must be a string",
                    )
                validated_proxy = validate_proxy_url(
                    _normalize_user_proxy_input(body["proxy_url"]),
                    path=eng.config_path,
                )

            validated_root: str | None = None
            if has_root:
                if not isinstance(body["drive_root_folder"], str):
                    raise _WebRequestError(
                        400,
                        ErrorCode.INVALID_ARGS.value,
                        "Field 'drive_root_folder' must be a string",
                    )
                cand_root = body["drive_root_folder"].strip()
                if (
                    not cand_root
                    or "/" in cand_root
                    or "\\" in cand_root
                    or cand_root in {".", ".."}
                ):
                    raise _WebRequestError(
                        400,
                        ErrorCode.INVALID_ARGS.value,
                        "Field 'drive_root_folder' must be a valid single folder name without path separators",
                    )
                validated_root = cand_root

            validated_interval: int | None = None
            if has_interval:
                raw_int = body["poll_interval_sec"]
                if isinstance(raw_int, bool):
                    raise _WebRequestError(
                        400,
                        ErrorCode.INVALID_ARGS.value,
                        "Field 'poll_interval_sec' must be a positive integer",
                    )
                try:
                    parsed_int = int(raw_int)
                except (TypeError, ValueError) as exc:
                    raise _WebRequestError(
                        400,
                        ErrorCode.INVALID_ARGS.value,
                        f"Field 'poll_interval_sec' must be a positive integer: {raw_int!r}",
                    ) from exc
                if parsed_int <= 0:
                    raise _WebRequestError(
                        400,
                        ErrorCode.INVALID_ARGS.value,
                        "Field 'poll_interval_sec' must be >= 1",
                    )
                validated_interval = parsed_int

            def _apply_settings(cfg: Config) -> None:
                if validated_proxy is not None:
                    cfg.proxy_url = validated_proxy
                if validated_root is not None and cfg.drive_root_folder != validated_root:
                    cfg.drive_root_folder = validated_root
                    cfg.drive_root_folder_id = ""
                if validated_interval is not None:
                    cfg.daemon.poll_interval_sec = validated_interval
                if validated_oauth is not None:
                    cfg.oauth_client.client_id = validated_oauth[0]
                    cfg.oauth_client.client_secret = validated_oauth[1]

            updated_cfg, _ = mutate_config(
                eng.config_path,
                _apply_settings,
                repo_root=eng.repo_root,
            )
            if updated_cfg.oauth_client.client_secret:
                self._local_server.web_logger.add_secret(updated_cfg.oauth_client.client_secret)
            return {
                "proxy_url": updated_cfg.proxy_url,
                "drive_root_folder": updated_cfg.drive_root_folder,
                "drive_root_folder_id": updated_cfg.drive_root_folder_id,
                "poll_interval_sec": updated_cfg.daemon.poll_interval_sec,
                "custom_oauth_configured": updated_cfg.oauth_client.is_configured(),
            }

        raise _WebRequestError(404, "NOT_FOUND", f"Unknown API endpoint: {route}")

    def _handle_exception(self, exc: Exception) -> None:
        if isinstance(exc, _WebRequestError):
            self._send_error_json(exc.http_status, exc.code, exc.message, exc.details)
            return

        if isinstance(exc, SecurityError):
            self._send_error_json(
                422,
                exc.code,
                exc.message,
                {"findings": [f.to_dict() for f in exc.findings]},
            )
            return

        if isinstance(exc, ZipTraversalError):
            self._send_error_json(422, ErrorCode.PATH_TRAVERSAL, str(exc))
            return

        if isinstance(
            exc,
            (EngineError, ConfigStoreError, DaemonError, DriveError, CapsuleError, OrcaError),
        ):
            status = _http_status_for_error_code(exc.code)
            self._send_error_json(status, exc.code, exc.message, getattr(exc, "details", None))
            return

        self._local_server.web_logger.log(
            "web_unhandled_error",
            status="error",
            level="ERROR",
            message=str(exc),
        )
        self._send_error_json(500, ErrorCode.INTERNAL_ERROR, str(exc))


def create_web_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    data_dir: Path | str | None = None,
    config_path: Path | str | None = None,
    repo_root: Path | str | None = None,
    drive_client: DriveClient | None = None,
    orca_bridge: OrcaBridge | None = None,
) -> tuple[ThreadingHTTPServer, str]:
    """Create a loopback-bound ThreadingHTTPServer and per-instance CSRF token."""
    clean_host = _validate_loopback_host(host)
    clean_port = _validate_port(port)

    resolved_repo = _resolve_optional_repo_root(repo_root)
    resolved_data = resolve_data_dir(data_dir, repo_root=resolved_repo)
    resolved_cfg = resolve_config_path(
        config_path,
        data_dir=resolved_data,
        repo_root=resolved_repo,
    )

    null_stream = _NullTextStream()
    logger = StderrLogger(component="web", stream=null_stream)
    engine = HandoffEngine(
        config_path=resolved_cfg,
        data_dir=resolved_data,
        repo_root=resolved_repo,
        logger=logger,
        drive_client=drive_client,
        orca_bridge=orca_bridge,
    )
    csrf_token = secrets.token_urlsafe(24)
    server = _LocalThreadingHTTPServer(
        (clean_host, clean_port),
        _ConsoleRequestHandler,
        csrf_token=csrf_token,
        engine=engine,
        logger=logger,
    )
    return server, csrf_token


def run_web_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    open_browser: bool = True,
    data_dir: Path | str | None = None,
    config_path: Path | str | None = None,
    repo_root: Path | str | None = None,
    out_stream: Any = None,
    on_listening: Callable[[dict[str, Any]], None] | None = None,
) -> int:
    """Start the local web console, optionally open browser, and stop cleanly on Ctrl+C."""
    server, _ = create_web_server(
        host=host,
        port=port,
        data_dir=data_dir,
        config_path=config_path,
        repo_root=repo_root,
    )
    clean_host = _validate_loopback_host(host)
    actual_port = int(server.server_address[1])
    url_host = f"[{clean_host}]" if ":" in clean_host else clean_host
    url = f"http://{url_host}:{actual_port}"

    if callable(on_listening):
        on_listening({"host": clean_host, "port": actual_port, "url": url})

    stream = sys.stdout if out_stream is None else out_stream
    stream.write(
        f"[WEB] Optional local console listening on {url} (Press Ctrl+C to stop)\n"
    )
    stream.flush()

    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

    return 0


_CONSOLE_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>acsync · 本地与网页 AI 代码接力台</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%231D4ED8' stroke-width='2.2' stroke-linecap='round' stroke-linejoin='round'%3E%3Ccircle cx='6' cy='12' r='3'/%3E%3Ccircle cx='18' cy='12' r='3'/%3E%3Cpath d='M9 12h6'/%3E%3Cpath d='M13 9l3 3-3 3'/%3E%3C/svg%3E">
<style>
:root {
  --bg-canvas: #F6F8FB;
  --bg-panel: #FFFFFF;
  --bg-subtle: #EEF2F7;
  --bg-hover: #E6ECF5;
  --border-line: #D5DEE8;
  --border-strong: #B4C3D4;
  --ink-primary: #0F172A;
  --ink-secondary: #475569;
  --ink-muted: #64748B;

  --cobalt: #1D4ED8;
  --cobalt-hover: #1E40AF;
  --cobalt-soft: #EFF6FF;
  --cobalt-border: #BFDBFE;

  --emerald: #047857;
  --emerald-soft: #ECFDF5;
  --emerald-border: #A7F3D0;

  --amber: #B45309;
  --amber-soft: #FFFBEB;
  --amber-border: #FDE68A;

  --crimson: #BE123C;
  --crimson-soft: #FFF1F2;
  --crimson-border: #FECDD3;

  --font-sans: "Segoe UI Variable Text", "Inter", -apple-system, BlinkMacSystemFont, "PingFang SC", "Microsoft YaHei UI", system-ui, sans-serif;
  --font-mono: "Cascadia Mono", "JetBrains Mono", "SFMono-Regular", Consolas, "Liberation Mono", monospace;
}

*, *::before, *::after {
  box-sizing: border-box;
}

html, body {
  margin: 0;
  padding: 0;
  background-color: var(--bg-canvas);
  background-image: radial-gradient(#CBD5E1 0.65px, transparent 0.65px);
  background-size: 24px 24px;
  color: var(--ink-primary);
  font-family: var(--font-sans);
  font-size: 14px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}

button, input, select, textarea {
  font-family: inherit;
  font-size: inherit;
  color: inherit;
}

:focus-visible {
  outline: 2px solid var(--cobalt);
  outline-offset: 2px;
}

.mono {
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
}

/* Top Masthead */
.masthead {
  background: var(--bg-panel);
  border-bottom: 1px solid var(--border-line);
  position: sticky;
  top: 0;
  z-index: 30;
}

.masthead-inner {
  max-width: 1320px;
  margin: 0 auto;
  padding: 12px 24px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  flex-wrap: wrap;
}

.brand {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}

.brand-mark {
  width: 34px;
  height: 34px;
  border: 1px solid var(--cobalt-border);
  background: var(--cobalt-soft);
  border-radius: 6px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  color: var(--cobalt);
  flex-shrink: 0;
}

.brand-text {
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.brand-title-row {
  display: flex;
  align-items: baseline;
  gap: 8px;
  flex-wrap: wrap;
}

.brand-name {
  font-family: var(--font-mono);
  font-weight: 700;
  font-size: 16px;
  letter-spacing: -0.02em;
  color: var(--ink-primary);
}

.brand-subtitle {
  font-weight: 600;
  font-size: 15px;
  color: var(--ink-primary);
}

.brand-caption {
  font-size: 12px;
  color: var(--ink-secondary);
}

.masthead-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

/* Buttons */
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  height: 34px;
  padding: 0 12px;
  border-radius: 4px;
  border: 1px solid var(--border-line);
  background: var(--bg-panel);
  color: var(--ink-primary);
  font-weight: 600;
  font-size: 13px;
  cursor: pointer;
  white-space: nowrap;
  transition: background-color 120ms ease, border-color 120ms ease, color 120ms ease;
}

.btn:hover:not(:disabled) {
  background: var(--bg-subtle);
  border-color: var(--border-strong);
}

.btn:disabled {
  opacity: 0.55;
  cursor: not-allowed;
}

.btn-sm {
  height: 28px;
  padding: 0 10px;
  font-size: 12px;
}

.btn-primary {
  background: var(--cobalt);
  border-color: var(--cobalt);
  color: #FFFFFF;
}

.btn-primary:hover:not(:disabled) {
  background: var(--cobalt-hover);
  border-color: var(--cobalt-hover);
}

.btn-emerald {
  background: var(--emerald);
  border-color: var(--emerald);
  color: #FFFFFF;
}

.btn-emerald:hover:not(:disabled) {
  background: #065F46;
  border-color: #065F46;
}

.btn-danger-outline {
  color: var(--crimson);
  border-color: var(--crimson-border);
  background: var(--bg-panel);
}

.btn-danger-outline:hover:not(:disabled) {
  background: var(--crimson-soft);
  border-color: var(--crimson);
}

.btn-danger-solid {
  background: var(--crimson);
  border-color: var(--crimson);
  color: #FFFFFF;
}

.btn-danger-solid:hover:not(:disabled) {
  background: #9F1239;
}

.lang-switch {
  display: inline-flex;
  border: 1px solid var(--border-line);
  border-radius: 4px;
  overflow: hidden;
  background: var(--bg-subtle);
}

.lang-opt {
  border: 0;
  background: transparent;
  padding: 0 10px;
  height: 32px;
  font-size: 12px;
  font-weight: 600;
  color: var(--ink-secondary);
  cursor: pointer;
}

.lang-opt.active {
  background: var(--bg-panel);
  color: var(--cobalt);
  box-shadow: inset 0 0 0 1px var(--cobalt-border);
}

/* Main container */
.shell {
  max-width: 1320px;
  margin: 0 auto;
  padding: 20px 24px 48px;
  display: flex;
  flex-direction: column;
  gap: 18px;
}

/* Notice / Toast Banner */
.notice-banner {
  display: none;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  padding: 10px 14px;
  border-radius: 6px;
  border: 1px solid var(--border-line);
  background: var(--bg-panel);
  font-size: 13px;
}

.notice-banner.visible {
  display: flex;
}

.notice-banner.ok {
  background: var(--emerald-soft);
  border-color: var(--emerald-border);
  color: var(--emerald);
}

.notice-banner.warn {
  background: var(--amber-soft);
  border-color: var(--amber-border);
  color: var(--amber);
}

.notice-banner.error {
  background: var(--crimson-soft);
  border-color: var(--crimson-border);
  color: var(--crimson);
}

.notice-close {
  border: 0;
  background: transparent;
  cursor: pointer;
  font-weight: 700;
  padding: 0 4px;
  color: currentColor;
}

/* Telemetry Status Strip */
.telemetry-strip {
  background: var(--bg-panel);
  border: 1px solid var(--border-line);
  border-radius: 6px;
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
}

.telemetry-cell {
  padding: 14px 18px;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 8px;
  min-width: 0;
}

.telemetry-cell + .telemetry-cell {
  border-left: 1px solid var(--border-line);
}

.telemetry-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}

.telemetry-label {
  font-size: 12px;
  font-weight: 600;
  color: var(--ink-secondary);
}

.telemetry-main {
  display: flex;
  align-items: center;
  gap: 8px;
  font-weight: 600;
  font-size: 14px;
  color: var(--ink-primary);
  min-width: 0;
}

.status-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex-shrink: 0;
  background: var(--ink-muted);
}

.status-dot.emerald { background: var(--emerald); }
.status-dot.cobalt { background: var(--cobalt); }
.status-dot.amber { background: var(--amber); }
.status-dot.crimson { background: var(--crimson); }

.telemetry-meta {
  font-size: 12px;
  color: var(--ink-secondary);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

/* Settings Drawer */
.settings-drawer {
  display: none;
  background: var(--bg-panel);
  border: 1px solid var(--border-line);
  border-radius: 6px;
  padding: 18px 20px;
}

.settings-drawer.open {
  display: block;
}

.drawer-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 14px;
  padding-bottom: 10px;
  border-bottom: 1px solid var(--border-line);
}

.drawer-title {
  margin: 0;
  font-size: 15px;
  font-weight: 600;
}

.form-grid-3 {
  display: grid;
  grid-template-columns: 1.4fr 1fr 0.8fr;
  gap: 14px;
  align-items: start;
}

.field {
  display: flex;
  flex-direction: column;
  gap: 5px;
}

.field label {
  font-size: 12px;
  font-weight: 600;
  color: var(--ink-secondary);
}

.field input[type="text"],
.field input[type="email"],
.field input[type="number"],
.field select,
.inline-input {
  height: 34px;
  padding: 0 10px;
  border: 1px solid var(--border-line);
  border-radius: 4px;
  background: var(--bg-panel);
  color: var(--ink-primary);
  width: 100%;
}

.field input:focus,
.field select:focus,
.inline-input:focus {
  border-color: var(--cobalt);
  outline: none;
  box-shadow: 0 0 0 2px rgba(29, 78, 216, 0.14);
}

.field-hint {
  font-size: 11.5px;
  color: var(--ink-muted);
}

.drawer-footer {
  margin-top: 14px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

/* Two-Column Workspace */
.workspace-grid {
  display: grid;
  grid-template-columns: minmax(0, 1.85fr) minmax(320px, 1fr);
  gap: 20px;
  align-items: start;
}

.panel {
  background: var(--bg-panel);
  border: 1px solid var(--border-line);
  border-radius: 6px;
}

.panel-header {
  padding: 14px 18px;
  border-bottom: 1px solid var(--border-line);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.panel-title-group {
  display: flex;
  align-items: center;
  gap: 10px;
}

.panel-title {
  margin: 0;
  font-size: 16px;
  font-weight: 600;
  color: var(--ink-primary);
}

.count-pill {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 22px;
  height: 20px;
  padding: 0 7px;
  border-radius: 4px;
  background: var(--bg-subtle);
  border: 1px solid var(--border-line);
  font-family: var(--font-mono);
  font-size: 12px;
  font-weight: 600;
  color: var(--ink-secondary);
}

.panel-body {
  padding: 18px;
}

/* Add Project Subform */
.add-project-box {
  display: none;
  margin-bottom: 18px;
  padding: 16px;
  background: var(--bg-subtle);
  border: 1px solid var(--border-line);
  border-radius: 6px;
}

.add-project-box.open {
  display: block;
}

.form-grid-2 {
  display: grid;
  grid-template-columns: 1fr 1.5fr;
  gap: 12px;
}

.checkbox-row {
  display: flex;
  align-items: center;
  gap: 16px;
  flex-wrap: wrap;
  margin-top: 12px;
}

.check-label {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 13px;
  color: var(--ink-primary);
  cursor: pointer;
  user-select: none;
}

/* Project Card */
.project-list {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.project-card {
  border: 1px solid var(--border-line);
  border-radius: 6px;
  background: var(--bg-panel);
  overflow: hidden;
}

.project-card.disabled-card {
  opacity: 0.72;
}

.project-top {
  padding: 14px 16px 12px;
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.project-ident {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

.project-name-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.project-name {
  font-size: 16px;
  font-weight: 700;
  color: var(--ink-primary);
}

.tag {
  display: inline-flex;
  align-items: center;
  height: 20px;
  padding: 0 7px;
  border-radius: 4px;
  font-size: 11.5px;
  font-weight: 600;
  border: 1px solid var(--border-line);
  background: var(--bg-subtle);
  color: var(--ink-secondary);
}

.tag.hook-on {
  background: var(--cobalt-soft);
  border-color: var(--cobalt-border);
  color: var(--cobalt);
}

/* Lease Pill */
.lease-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 26px;
  padding: 0 10px;
  border-radius: 4px;
  font-size: 12.5px;
  font-weight: 600;
  border: 1px solid var(--border-line);
}

.lease-local_active {
  background: var(--emerald-soft);
  border-color: var(--emerald-border);
  color: var(--emerald);
}

.lease-cloud_in_progress {
  background: var(--cobalt-soft);
  border-color: var(--cobalt-border);
  color: var(--cobalt);
}

.lease-pending_review {
  background: var(--amber-soft);
  border-color: var(--amber-border);
  color: var(--amber);
}

.lease-diverged {
  background: var(--crimson-soft);
  border-color: var(--crimson-border);
  color: var(--crimson);
}

/* Signature Element: 4-Node Baton Relay Schematic Track */
.baton-track {
  margin: 0 16px 12px;
  padding: 8px 12px;
  background: var(--bg-subtle);
  border: 1px solid var(--border-line);
  border-radius: 4px;
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 6px;
}

.baton-step {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  color: var(--ink-muted);
  padding: 4px 8px;
  border-radius: 3px;
  min-width: 0;
}

.baton-node {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  border: 1.5px solid var(--border-strong);
  background: var(--bg-panel);
  flex-shrink: 0;
}

.baton-step.active {
  background: var(--bg-panel);
  font-weight: 600;
  color: var(--ink-primary);
  box-shadow: inset 0 0 0 1px var(--border-line);
}

.baton-step.active.local_active { color: var(--emerald); box-shadow: inset 0 0 0 1px var(--emerald-border); }
.baton-step.active.local_active .baton-node { background: var(--emerald); border-color: var(--emerald); }

.baton-step.active.cloud_in_progress { color: var(--cobalt); box-shadow: inset 0 0 0 1px var(--cobalt-border); }
.baton-step.active.cloud_in_progress .baton-node { background: var(--cobalt); border-color: var(--cobalt); }

.baton-step.active.pending_review { color: var(--amber); box-shadow: inset 0 0 0 1px var(--amber-border); }
.baton-step.active.pending_review .baton-node { background: var(--amber); border-color: var(--amber); }

.baton-step.active.diverged { color: var(--crimson); box-shadow: inset 0 0 0 1px var(--crimson-border); }
.baton-step.active.diverged .baton-node { background: var(--crimson); border-color: var(--crimson); }

.project-meta-line {
  padding: 0 16px 10px;
  display: flex;
  flex-wrap: wrap;
  gap: 8px 16px;
  font-size: 12px;
  color: var(--ink-secondary);
}

.meta-kv {
  display: inline-flex;
  align-items: baseline;
  gap: 6px;
  min-width: 0;
}

.meta-kv strong {
  white-space: nowrap;
  flex-shrink: 0;
}

.meta-path {
  word-break: break-all;
}

.diverged-callout {
  margin: 0 16px 12px;
  padding: 8px 12px;
  background: var(--crimson-soft);
  border: 1px solid var(--crimson-border);
  border-radius: 4px;
  color: var(--crimson);
  font-size: 12.5px;
}

.project-config-bar {
  padding: 8px 16px;
  border-top: 1px solid var(--border-line);
  background: #FAFBFD;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  font-size: 12.5px;
}

.config-toggles {
  display: flex;
  align-items: center;
  gap: 14px;
  flex-wrap: wrap;
}

.mini-select {
  height: 26px;
  padding: 0 6px;
  border: 1px solid var(--border-line);
  border-radius: 4px;
  background: var(--bg-panel);
  font-size: 12px;
}

.relay-action-bar {
  padding: 12px 16px;
  border-top: 1px solid var(--border-line);
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.note-input {
  flex: 1 1 200px;
  min-width: 160px;
  height: 34px;
  padding: 0 10px;
  border: 1px solid var(--border-line);
  border-radius: 4px;
  font-size: 13px;
}

/* Pending Worktrees Drawer inside Project Card */
.worktrees-section {
  border-top: 1px solid var(--amber-border);
  background: var(--amber-soft);
}

.worktrees-details > summary {
  list-style: none;
  cursor: pointer;
  padding: 10px 16px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-weight: 600;
  font-size: 13px;
  color: var(--amber);
}

.worktrees-details > summary::-webkit-details-marker {
  display: none;
}

.wt-list {
  padding: 0 16px 14px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.wt-card {
  background: var(--bg-panel);
  border: 1px solid var(--border-line);
  border-radius: 4px;
  padding: 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.wt-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.diff-stat {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-family: var(--font-mono);
  font-size: 12px;
  font-weight: 600;
}

.diff-ins { color: var(--emerald); }
.diff-del { color: var(--crimson); }

.wt-commits {
  margin: 0;
  padding-left: 18px;
  font-size: 12px;
  color: var(--ink-secondary);
}

.wt-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  padding-top: 6px;
  border-top: 1px solid var(--bg-subtle);
}

.wt-branch-input {
  width: 150px;
  height: 28px;
  padding: 0 8px;
  border: 1px solid var(--border-line);
  border-radius: 4px;
  font-size: 12px;
}

/* Accounts Whitelist Panel */
.account-add-row {
  display: flex;
  gap: 8px;
  margin-bottom: 14px;
}

.account-list {
  display: flex;
  flex-direction: column;
  border: 1px solid var(--border-line);
  border-radius: 4px;
  overflow: hidden;
}

.account-item {
  padding: 10px 12px;
  background: var(--bg-panel);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.account-item + .account-item {
  border-top: 1px solid var(--border-line);
}

.account-info {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.account-email {
  font-size: 13px;
  font-weight: 600;
  color: var(--ink-primary);
  overflow: hidden;
  text-overflow: ellipsis;
}

.account-sub {
  font-size: 11.5px;
  color: var(--ink-secondary);
}

.empty-state {
  padding: 28px 18px;
  border: 1px dashed var(--border-strong);
  border-radius: 6px;
  background: #FAFBFD;
  text-align: left;
}

.empty-title {
  margin: 0 0 6px;
  font-size: 15px;
  font-weight: 600;
  color: var(--ink-primary);
}

.empty-desc {
  margin: 0 0 14px;
  font-size: 13px;
  color: var(--ink-secondary);
  max-width: 62ch;
}

.cli-note-card {
  margin-top: 16px;
  padding: 12px 14px;
  background: var(--bg-subtle);
  border: 1px solid var(--border-line);
  border-radius: 6px;
  font-size: 12px;
  color: var(--ink-secondary);
}

.cli-note-card code {
  font-family: var(--font-mono);
  background: var(--bg-panel);
  padding: 1px 5px;
  border-radius: 3px;
  border: 1px solid var(--border-line);
  color: var(--ink-primary);
}

/* Prompt Modal */
.modal-backdrop {
  display: none;
  position: fixed;
  inset: 0;
  background: rgba(15, 23, 42, 0.48);
  z-index: 60;
  align-items: center;
  justify-content: center;
  padding: 16px;
}

.modal-backdrop.open {
  display: flex;
}

.modal-panel {
  width: 100%;
  max-width: 760px;
  max-height: 90vh;
  background: var(--bg-panel);
  border: 1px solid var(--border-line);
  border-radius: 6px;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

.modal-header {
  padding: 14px 18px;
  border-bottom: 1px solid var(--border-line);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.modal-title {
  margin: 0;
  font-size: 16px;
  font-weight: 600;
}

.modal-body {
  padding: 16px 18px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.prompt-textarea {
  width: 100%;
  min-height: 300px;
  padding: 12px;
  border: 1px solid var(--border-line);
  border-radius: 4px;
  background: #F8FAFC;
  color: var(--ink-primary);
  font-family: var(--font-mono);
  font-size: 12.5px;
  line-height: 1.55;
  resize: vertical;
}

.modal-footer {
  padding: 12px 18px;
  border-top: 1px solid var(--border-line);
  background: var(--bg-subtle);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}

@media (max-width: 1024px) {
  .workspace-grid {
    grid-template-columns: 1fr;
  }
  .telemetry-strip {
    grid-template-columns: 1fr;
  }
  .telemetry-cell + .telemetry-cell {
    border-left: 0;
    border-top: 1px solid var(--border-line);
  }
  .form-grid-3 {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 680px) {
  .masthead-inner, .shell {
    padding-left: 14px;
    padding-right: 14px;
  }
  .form-grid-2 {
    grid-template-columns: 1fr;
  }
  .baton-track {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

.onboarding-card {
  display: none;
  background: #EFF6FF;
  border: 1px solid #BFDBFE;
  border-radius: 8px;
  padding: 16px 20px;
  gap: 14px;
  flex-direction: column;
}

.onboarding-card.visible {
  display: flex;
}

.onboarding-title {
  margin: 0 0 4px;
  font-size: 15px;
  font-weight: 600;
  color: #1E3A8A;
}

.onboarding-desc {
  margin: 0;
  font-size: 13px;
  color: #334155;
  line-height: 1.55;
}

.onboarding-actions {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.onboarding-proxy-input {
  flex: 1 1 320px;
  max-width: 440px;
  height: 36px;
  padding: 0 12px;
  border: 1px solid #93C5FD;
  border-radius: 6px;
  background: #FFFFFF;
  font-size: 13px;
}

.onboarding-hint {
  display: none;
  margin: 0;
  font-size: 12.5px;
  color: #1E40AF;
}

.onboarding-hint.visible {
  display: block;
}

.onboarding-hint.warn {
  color: var(--crimson);
  font-weight: 600;
}

.compact-status-bar {
  background: var(--bg-panel);
  border: 1px solid var(--border-line);
  border-radius: 6px;
  padding: 10px 16px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  font-size: 13px;
}

.compact-status-left {
  display: flex;
  align-items: center;
  gap: 10px 16px;
  flex-wrap: wrap;
  color: var(--ink-secondary);
}

.compact-status-pill {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  font-weight: 600;
  color: var(--ink-primary);
}

.compact-status-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.adv-oauth-details {
  margin-top: 14px;
  padding-top: 12px;
  border-top: 1px dashed var(--border-line);
}

.adv-oauth-details > summary {
  cursor: pointer;
  font-size: 12.5px;
  font-weight: 600;
  color: var(--ink-secondary);
  user-select: none;
}

.adv-oauth-body {
  margin-top: 12px;
  padding: 12px 14px;
  background: var(--bg-subtle);
  border-radius: 6px;
  border: 1px solid var(--border-line);
}

@media (prefers-reduced-motion: reduce) {
  * {
    transition: none !important;
  }
}
</style>
</head>
<body>
<header class="masthead">
  <div class="masthead-inner">
    <div class="brand">
      <span class="brand-mark" aria-hidden="true">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
          <circle cx="6" cy="12" r="3"></circle>
          <circle cx="18" cy="12" r="3"></circle>
          <path d="M9 12h6"></path>
          <path d="M13 9l3 3-3 3"></path>
        </svg>
      </span>
      <div class="brand-text">
        <div class="brand-title-row">
          <span class="brand-name">acsync</span>
          <span class="brand-subtitle" id="hdr-title">本地与网页 AI 代码接力台</span>
        </div>
        <span class="brand-caption" id="hdr-caption">把本地代码打包存进谷歌网盘，让网页版 Gemini 接着写；改完拉回预览文件夹，满意再合并</span>
      </div>
    </div>

    <div class="masthead-actions">
      <button type="button" class="btn" id="btn-dry-pull">查看网盘新修改</button>
      <button type="button" class="btn btn-primary" id="btn-pull-all">拉回云端修改</button>
      <button type="button" class="btn" id="btn-toggle-settings" aria-expanded="false">设置与高级选项</button>
      <div class="lang-switch" role="group" aria-label="Language toggle">
        <button type="button" class="lang-opt active" data-lang="zh" id="lang-zh">中文</button>
        <button type="button" class="lang-opt" data-lang="en" id="lang-en">EN</button>
      </div>
    </div>
  </div>
</header>

<main class="shell">
  <div class="notice-banner" id="notice-banner" role="status" aria-live="polite">
    <span id="notice-text"></span>
    <button type="button" class="notice-close" id="notice-close" aria-label="Close">×</button>
  </div>

  <!-- First-Time Friendly Sign-In Guide (Shown only before Google Drive is connected) -->
  <section class="onboarding-card" id="onboarding-card" aria-labelledby="lbl-onboard-title">
    <div>
      <h2 class="onboarding-title" id="lbl-onboard-title">👋 第一步：连接你的主谷歌网盘（普通账号登录即可，无需申请任何开发者凭证）</h2>
      <p class="onboarding-desc" id="lbl-onboard-desc">代码压缩包会通过你的谷歌网盘传给网页版 AI。如果电脑需要开代理才能打开谷歌，请先在下方填好代理地址（如 http://127.0.0.1:7890），再点右侧按钮在浏览器登录。</p>
    </div>
    <div class="onboarding-actions">
      <input type="text" id="inp-onboard-proxy" class="onboarding-proxy-input mono" aria-label="上网代理地址" placeholder="本地代理地址（直连可留空，如 http://127.0.0.1:7890）">
      <button type="button" class="btn btn-primary" id="btn-drive-login">在浏览器登录谷歌网盘</button>
      <a class="btn btn-sm" id="lnk-open-auth-url" href="#" target="_blank" rel="noopener noreferrer" style="display:none;text-decoration:none;">没弹出窗口？点此打开登录页</a>
      <button type="button" class="btn btn-sm btn-danger-outline" id="btn-cancel-login" style="display:none;">取消等待</button>
    </div>
    <p class="onboarding-hint" id="txt-onboard-proxy-hint"></p>
  </section>

  <!-- Quiet 1-Line Status Summary Bar -->
  <section class="compact-status-bar" id="compact-status-bar" aria-label="Connection Summary">
    <div class="compact-status-left">
      <span class="compact-status-pill">
        <span class="status-dot" id="dot-token"></span>
        <span id="lbl-token-cell" style="display:none;">主谷歌网盘</span>
        <span id="txt-token-state">正在读取状态...</span>
      </span>
      <span id="txt-token-meta" style="font-size:12px;"></span>
      <span>· <span id="lbl-channel-cell">网盘文件夹</span>: <strong class="mono" id="txt-drive-root">antigravity-sync/</strong></span>
      <span id="txt-channel-meta"></span>
      <span>· <span id="lbl-daemon-cell">自动检查云端</span>: <span class="status-dot" id="dot-daemon" style="display:inline-block;vertical-align:middle;margin-right:4px;"></span><strong id="txt-daemon-state">未开启（手动拉回）</strong> <span id="txt-daemon-meta" style="font-size:12px;"></span></span>
    </div>
    <div class="compact-status-actions">
      <button type="button" class="btn btn-sm" id="btn-verify-token">测试网盘连接</button>
      <button type="button" class="btn btn-sm" id="btn-daemon-toggle">开启自动检查</button>
      <button type="button" class="btn btn-sm" id="btn-open-settings-inline">修改设置</button>
    </div>
  </section>

  <!-- Collapsible Settings & Optional Advanced Features -->
  <section class="settings-drawer" id="settings-drawer">
    <div class="drawer-header">
      <h2 class="drawer-title" id="lbl-settings-title">连接设置与可选高级项</h2>
      <div style="display:flex; gap:8px; flex-wrap:wrap;">
        <button type="button" class="btn btn-sm" id="btn-relogin-drive">切换 / 重新登录谷歌网盘</button>
        <button type="button" class="btn btn-sm btn-danger-outline" id="btn-cancel-relogin" style="display:none;">取消等待</button>
        <button type="button" class="btn btn-sm" id="btn-close-settings">收起</button>
      </div>
    </div>
    <form id="form-settings">
      <div class="form-grid-3">
        <div class="field">
          <label for="inp-proxy-url" id="lbl-proxy-url">上网代理地址（连不上谷歌时填写）</label>
          <input type="text" id="inp-proxy-url" class="mono" placeholder="例如 http://127.0.0.1:7890（直连留空）">
          <span class="field-hint" id="hint-proxy">如果平时开 Clash / v2rayN 访问谷歌，填本地代理地址；直连留空即可。</span>
        </div>
        <div class="field">
          <label for="inp-drive-root" id="lbl-drive-root">谷歌网盘里的存放文件夹名</label>
          <input type="text" id="inp-drive-root" class="mono" placeholder="antigravity-sync" required>
          <span class="field-hint" id="hint-drive-root">所有打包的代码都会整齐放在你网盘的这个文件夹下面。</span>
        </div>
        <div class="field">
          <label for="inp-poll-interval" id="lbl-poll-interval">自动检查间隔（秒）</label>
          <input type="number" id="inp-poll-interval" class="mono" min="1" max="86400" step="1" value="30" required>
          <span class="field-hint" id="hint-poll-interval">仅在你开启「自动检查云端」时生效，每隔几秒看一次网盘有没有改好的包。</span>
        </div>
      </div>

      <details class="adv-oauth-details" id="adv-oauth-details">
        <summary id="lbl-adv-oauth-summary">可选进阶：自定义 Google Cloud OAuth 独立配额（99% 普通用户无需填写，保持留空即可）</summary>
        <div class="adv-oauth-body">
          <p class="field-hint" id="hint-adv-oauth" style="margin:0 0 10px;">默认直接点「登录谷歌网盘」即可正常使用，完全不需要申请开发者凭证！只有当你高频上传遇到公共通道限流时，才需要填写自己申请的桌面应用 Client ID 与 Client Secret。</p>
          <div class="form-grid-2">
            <div class="field">
              <label for="inp-oauth-cid" id="lbl-oauth-cid">自定义 Client ID（选填）</label>
              <input type="text" id="inp-oauth-cid" class="mono" placeholder="留空使用默认通道">
            </div>
            <div class="field">
              <label for="inp-oauth-csec" id="lbl-oauth-csec">自定义 Client Secret（选填）</label>
              <input type="password" id="inp-oauth-csec" class="mono" autocomplete="off" placeholder="留空不修改 / 与 Client ID 同时清空可恢复默认">
            </div>
          </div>
        </div>
      </details>

      <div class="drawer-footer">
        <span class="field-hint mono" id="txt-config-path"></span>
        <div style="display:flex; gap:8px;">
          <button type="button" class="btn btn-sm" id="btn-clear-proxy">清空代理</button>
          <button type="submit" class="btn btn-primary" id="btn-save-settings">保存设置</button>
        </div>
      </div>
    </form>
  </section>

  <!-- Main Workspace -->
  <div class="workspace-grid">
    <!-- Left Column: Local Projects -->
    <section class="panel" aria-labelledby="lbl-projects-heading">
      <div class="panel-header">
        <div class="panel-title-group">
          <h2 class="panel-title" id="lbl-projects-heading">我的代码项目</h2>
          <span class="count-pill" id="projects-count">0</span>
        </div>
        <button type="button" class="btn btn-primary" id="btn-toggle-add-project">+ 添加项目</button>
      </div>

      <div class="panel-body">
        <div class="add-project-box" id="add-project-box">
          <form id="form-add-project">
            <div class="form-grid-2">
              <div class="field">
                <label for="inp-proj-name" id="lbl-proj-name">给项目起个英文短名字（如 my-app）</label>
                <input type="text" id="inp-proj-name" class="mono" placeholder="my-webapp" required>
              </div>
              <div class="field">
                <label for="inp-proj-path" id="lbl-proj-path">项目在电脑上的文件夹路径</label>
                <input type="text" id="inp-proj-path" class="mono" placeholder="/path/to/my-webapp" required>
              </div>
            </div>
            <div class="checkbox-row">
              <label class="check-label">
                <span id="lbl-proj-trigger">上传时机:</span>
                <select id="sel-proj-trigger" class="mini-select">
                  <option value="manual" id="opt-trigger-manual">手动点按钮上传（推荐）</option>
                  <option value="post-commit" id="opt-trigger-hook">每次 git commit 后自动上传</option>
                </select>
              </label>
              <label class="check-label">
                <input type="checkbox" id="chk-proj-wip">
                <span id="lbl-proj-wip">顺便带上还没 git commit 的草稿修改</span>
              </label>
              <label class="check-label">
                <input type="checkbox" id="chk-proj-all-branches">
                <span id="lbl-proj-all">同时带上所有 Git 分支（默认只带当前分支）</span>
              </label>
              <div style="margin-left:auto; display:flex; gap:8px;">
                <button type="button" class="btn btn-sm" id="btn-cancel-add-project">取消</button>
                <button type="submit" class="btn btn-sm btn-primary" id="btn-submit-add-project">确认添加</button>
              </div>
            </div>
          </form>
        </div>

        <div id="projects-container"></div>
      </div>
    </section>

    <!-- Right Column: Optional Sub-Account Sharing -->
    <aside class="panel" aria-labelledby="lbl-accounts-heading">
      <div class="panel-header">
        <div class="panel-title-group">
          <h2 class="panel-title" id="lbl-accounts-heading">共享给其他谷歌小号（可选）</h2>
          <span class="count-pill" id="accounts-count">0</span>
        </div>
        <button type="button" class="btn btn-sm" id="btn-sync-perms">更新共享权限</button>
      </div>

      <div class="panel-body">
        <form id="form-add-account" class="account-add-row">
          <input type="email" id="inp-account-email" class="inline-input mono" aria-label="其他谷歌小号邮箱" placeholder="其他谷歌小号邮箱（如 xxx@gmail.com）" required>
          <button type="submit" class="btn btn-primary" id="btn-add-account">添加小号</button>
        </form>

        <div id="accounts-container"></div>

        <div class="cli-note-card" id="cli-note-box">
          <strong id="lbl-cli-note-title">💡 安心保护机制：</strong>
          <span id="lbl-cli-note-body">上传网盘前会自动扫描并拦截 <code>.env</code> 密码与私钥文件；从网盘拉回的修改永远先放在旁边的<strong>临时预览文件夹</strong>，等你检查满意点「合并」后才会合入原项目，绝不覆盖你正在写的代码。</span>
        </div>
      </div>
    </aside>
  </div>
</main>

<!-- Web AI Prompt Modal -->
<div class="modal-backdrop" id="prompt-modal" role="dialog" aria-modal="true" aria-labelledby="modal-prompt-title">
  <div class="modal-panel">
    <div class="modal-header">
      <h3 class="modal-title" id="modal-prompt-title">网页端 AI 接力提示词</h3>
      <button type="button" class="btn btn-sm" id="btn-close-modal">关闭</button>
    </div>
    <div class="modal-body">
      <div class="field">
        <label for="inp-modal-note" id="lbl-modal-note">交接备注 (修改后可刷新提示词)</label>
        <div style="display:flex; gap:8px;">
          <input type="text" id="inp-modal-note" class="inline-input" placeholder="例如：请修复登录超时并补充单元测试">
          <button type="button" class="btn btn-sm" id="btn-refresh-prompt">刷新内容</button>
        </div>
      </div>
      <textarea id="txt-relay-prompt" class="prompt-textarea" readonly></textarea>
    </div>
    <div class="modal-footer">
      <span class="field-hint mono" id="txt-modal-meta"></span>
      <div style="display:flex; gap:8px;">
        <button type="button" class="btn" id="btn-modal-done">完成</button>
        <button type="button" class="btn btn-primary" id="btn-copy-prompt">一键复制提示词</button>
      </div>
    </div>
  </div>
</div>

<script>
window.__ACSYNC_BOOT__ = __ACSYNC_BOOT_JSON__;
(function () {
  "use strict";

  var CSRF_TOKEN = (window.__ACSYNC_BOOT__ && window.__ACSYNC_BOOT__.csrfToken) || "";

  var I18N = {
    zh: {
      hdrTitle: "本地与网页 AI 代码接力台",
      hdrCaption: "把本地代码打包存进谷歌网盘，让网页版 Gemini 接着写；改完拉回预览文件夹，满意再合并",
      dryPull: "查看网盘新修改",
      pullAll: "拉回云端修改",
      settingsBtn: "设置与高级选项",
      onboardTitle: "👋 第一步：连接你的主谷歌网盘（普通账号登录即可，无需申请任何开发者凭证）",
      onboardDesc: "代码压缩包会通过你的谷歌网盘传给网页版 AI。如果电脑需要开代理才能打开谷歌，请先在下方填好代理地址（如 http://127.0.0.1:7890），再点右侧按钮在浏览器登录。",
      onboardProxyPlaceholder: "本地代理地址（直连可留空，如 http://127.0.0.1:7890）",
      onboardProbingHint: "正在自动探测网络：优先尝试直连谷歌，连不上再自动检测系统代理...",
      onboardDirectOkHint: "✓ 已自动探测：当前网络可直接连接谷歌（无需填写代理），直接点右侧登录即可。",
      onboardAutoProxyHint: "✓ 直连谷歌不通，已自动探测并填入可用系统代理（{proxy}）。",
      onboardProxyRequiredHint: "⚠️ 当前网络无法直连谷歌，且未检测到可用系统代理——必须先填写可用的本地代理地址（如 http://127.0.0.1:7890）才能登录！",
      driveLoginBtn: "在浏览器登录谷歌网盘",
      driveProbingNetwork: "正在探测谷歌网络连通性...",
      driveInstallingRclone: "正在准备网盘传输组件...",
      driveLoggingIn: "请在弹出的浏览器完成登录...",
      driveVerifying: "已收到授权，正在连接谷歌验证...",
      openAuthUrlBtn: "没弹出窗口？点此打开登录页",
      cancelLoginBtn: "取消等待",
      loginCancelledToast: "已取消等待，核对代理地址后可重新点击登录",
      reloginBtn: "切换 / 重新登录谷歌网盘",
      tokenCell: "主谷歌网盘",
      verifyToken: "测试网盘连接",
      tokenNotSetup: "尚未登录谷歌网盘",
      tokenNotSetupHint: "（请在上方引导框点击登录）",
      tokenValid: "主谷歌网盘已连接",
      tokenInvalid: "网盘登录已过期，请重新登录",
      tokenUnchecked: "主谷歌网盘已绑定",
      checkedAt: "上次检测 ",
      neverChecked: "",
      daemonCell: "自动检查云端",
      daemonRunning: "已开启（后台自动拉回）",
      daemonStopped: "未开启（手动点上方拉回）",
      daemonStart: "开启自动检查",
      daemonStop: "关闭自动检查",
      pollEvery: "每 ",
      lastPoll: " · 上次检查 ",
      noPollYet: "",
      channelCell: "网盘文件夹",
      configureBtn: "修改设置",
      proxyDirect: "· 网络: 直连",
      proxySet: "· 代理: ",
      orcaReady: " · Orca 工作树联动",
      orcaGitFallback: "",
      settingsTitle: "连接设置与可选高级项",
      collapseBtn: "收起",
      proxyLabel: "上网代理地址（连不上谷歌时填写）",
      proxyHint: "如果平时开 Clash / v2rayN 访问谷歌，填本地代理地址（如 http://127.0.0.1:7890）；直连留空即可。",
      driveRootLabel: "谷歌网盘里的存放文件夹名",
      driveRootHint: "所有打包的代码都会整齐放在你网盘的这个文件夹下面。",
      pollIntervalLabel: "自动检查间隔（秒）",
      pollIntervalHint: "仅在你开启「自动检查云端」时生效，每隔多少秒去网盘看一次有没有新修改。",
      advOauthSummary: "可选进阶：自定义 Google Cloud OAuth 独立配额（99% 普通用户无需填写，保持留空即可）",
      advOauthHint: "默认直接点「登录谷歌网盘」即可正常使用，完全不需要申请开发者凭证！只有当你高频上传遇到公共通道限流时，才需要填自己申请的桌面端 Client ID 与 Client Secret。",
      oauthCidLabel: "自定义 Client ID（选填）",
      oauthCsecLabel: "自定义 Client Secret（选填）",
      clearProxy: "清空代理",
      saveSettings: "保存设置",
      projectsHeading: "我的代码项目",
      addProjectBtn: "+ 添加项目",
      projNameLabel: "给项目起个英文短名字（如 my-app）",
      projPathLabel: "项目在电脑上的文件夹路径",
      projPathPlaceholder: "~/code/my-webapp 或 D:\\\\code\\\\my-webapp",
      accountEmailAria: "其他谷歌小号邮箱",
      accountEmailPlaceholder: "其他谷歌小号邮箱（如 xxx@gmail.com）",
      projTriggerLabel: "上传时机:",
      triggerManual: "手动点按钮上传（推荐）",
      triggerHook: "每次 git commit 后自动上传",
      projWipLabel: "顺便带上还没 git commit 的草稿修改",
      projAllLabel: "同时带上所有 Git 分支（默认只带当前分支）",
      cancelBtn: "取消",
      confirmAddProj: "确认添加",
      accountsHeading: "共享给其他谷歌小号（可选）",
      syncPermsBtn: "更新共享权限",
      addAccountBtn: "添加小号",
      cliNoteTitle: "💡 安心保护机制：",
      cliNoteBody: "上传网盘前会自动扫描并拦截 <code>.env</code> 密码与私钥文件；从网盘拉回的修改永远先放在旁边的<strong>临时预览文件夹</strong>，等你检查满意点「合并」后才会合入原项目，绝不覆盖你正在写的代码。",
      lease_local_active: "① 在本地写代码",
      lease_cloud_in_progress: "② 已发给网页 AI 改",
      lease_pending_review: "③ 云端改好了，待检查合并",
      lease_diverged: "⚠️ 两边同时改过（先处理下方修改）",
      tagGit: "Git 项目",
      tagSnapshot: "普通文件夹",
      tagHook: "commit 自动上传已开",
      tagDisabled: "已暂停",
      lblEnabled: "启用该项目",
      lblTriggerShort: "上传:",
      lblDefaultWip: "默认带未提交草稿",
      lblAllBranches: "带上全部分支",
      optManualShort: "手动点按钮",
      optHookShort: "commit 后自动",
      pathPrefix: "本地文件夹:",
      lastPushPrefix: "上次发到网盘:",
      noPushYet: "还没发过代码包",
      notePlaceholder: "写一句给网页 AI 的任务交代（例如：帮我修复登录按钮报错）...",
      pushWipCheck: "带上未保存草稿",
      pushBtn: "打包发到网盘",
      pullBtn: "拉回云端修改",
      promptBtn: "复制 AI 提示词",
      removeBtn: "移除",
      confirmRemoveBtn: "确认移除",
      divergedNotice: "你在把代码发给网页 AI 后，本地也有了新提交。不用担心！云端改好的代码已经安全放在下方的独立预览文件夹里，请先检查并点「确认无误，合并回原项目」或「直接丢弃」。",
      pendingWtHeader: "云端改好的代码（存放在独立预览文件夹，原项目未受影响）",
      filesChanged: " 个文件有改动",
      targetBranchPlaceholder: "合并到哪个分支（默认原分支）",
      cleanupAfterMerge: "合并后顺手删掉临时预览文件夹",
      mergeBtn: "确认无误，合并回原项目",
      cleanupWtBtn: "不满意，直接丢弃",
      emptyProjectsTitle: "还没有添加项目",
      emptyProjectsDesc: "把电脑上正在写的代码文件夹加进来：点一下「打包发到网盘」就会自动避开密码文件上传代码，并生成一段现成提示词——粘进网页版 Gemini 就能接着帮你写代码。",
      emptyProjectsCta: "+ 添加第一个项目",
      emptyAccountsTitle: "网页版 Gemini 用同一个谷歌号？那这里不用填！",
      emptyAccountsDesc: "只有当你在 Chrome 分身里切换别的谷歌小号用 Gemini 时，才需要把小号邮箱加进来并点「更新共享权限」，让小号也能直接读写网盘里的代码包（不会发骚扰邮件）。",
      syncedPrefix: "已开通共享 · ",
      unsyncedAccount: "点右上角「更新共享权限」生效",
      modalTitle: "复制这段话发给网页版 AI（如 Gemini）",
      closeBtn: "关闭",
      doneBtn: "完成",
      modalNoteLabel: "给网页 AI 的任务要求（修改后点右侧更新）",
      modalNotePlaceholder: "例如：请修复登录超时问题并补充单元测试",
      refreshPromptBtn: "更新提示词",
      copyPromptBtn: "一键复制提示词",
      copiedToast: "已复制提示词！去网页版 Gemini（开启 Google Drive 扩展）直接粘贴即可",
      savedSettingsToast: "设置已保存",
      loginSuccessToast: "谷歌网盘登录成功！现在可以添加项目并发往网盘了",
      pushSuccessToast: "代码包已上传到谷歌网盘！请复制弹窗里的提示词发给网页 AI",
      pullDoneToast: "拉回完成！新增待检查预览文件夹数: ",
      dryPullToast: "检查完成！网盘里待拉回的新修改包数量: ",
      mergeDoneToast: "已成功合并回分支: ",
      cleanupDoneToast: "已丢弃并清理临时预览文件夹",
      syncPermsToast: "谷歌小号网盘共享权限已更新"
    },
    en: {
      hdrTitle: "Local ↔ Web AI Code Relay",
      hdrCaption: "Send local code safely to Google Drive for Web Gemini, then preview cloud edits before merging",
      dryPull: "Check Cloud Updates",
      pullAll: "Pull Cloud Edits",
      settingsBtn: "Settings & Advanced",
      onboardTitle: "👋 Step 1: Sign in to your main Google Drive (ordinary Google sign-in — no developer OAuth keys needed)",
      onboardDesc: "Code packages are relayed through your Google Drive. If you use a local proxy to reach Google, enter it below first, then click Sign In.",
      onboardProxyPlaceholder: "Optional proxy URL (e.g. http://127.0.0.1:7890)",
      onboardProbingHint: "Checking connectivity: trying direct connection first, then system proxy...",
      onboardDirectOkHint: "✓ Direct connection to Google works — no proxy needed.",
      onboardAutoProxyHint: "✓ Direct connection unreachable; auto-detected working system proxy ({proxy}).",
      onboardProxyRequiredHint: "⚠️ Cannot reach Google directly and no working system proxy found — you must enter a local proxy URL above.",
      driveLoginBtn: "Sign in to Google Drive in Browser",
      driveProbingNetwork: "Checking Google connectivity...",
      driveInstallingRclone: "Preparing Drive transfer helper...",
      driveLoggingIn: "Complete sign-in in your browser...",
      driveVerifying: "Authorization received, verifying Drive...",
      openAuthUrlBtn: "Open Sign-In Page Manually",
      cancelLoginBtn: "Cancel",
      loginCancelledToast: "Sign-in cancelled. Check your proxy URL and try again.",
      reloginBtn: "Switch / Re-sign in Google Drive",
      tokenCell: "Google Drive",
      verifyToken: "Test Connection",
      tokenNotSetup: "Google Drive not signed in yet",
      tokenNotSetupHint: "(Use the sign-in button above)",
      tokenValid: "Google Drive connected",
      tokenInvalid: "Google Drive session expired — please sign in again",
      tokenUnchecked: "Google Drive linked",
      checkedAt: "Checked ",
      neverChecked: "",
      daemonCell: "Auto-check cloud",
      daemonRunning: "On (auto-pulling in background)",
      daemonStopped: "Off (manual pull)",
      daemonStart: "Turn On Auto-Check",
      daemonStop: "Turn Off Auto-Check",
      pollEvery: "Every ",
      lastPoll: " · Last check ",
      noPollYet: "",
      channelCell: "Drive folder",
      configureBtn: "Settings",
      proxyDirect: "· Network: Direct",
      proxySet: "· Proxy: ",
      orcaReady: " · Orca linked",
      orcaGitFallback: "",
      settingsTitle: "Connection & Optional Advanced Settings",
      collapseBtn: "Close",
      proxyLabel: "Proxy URL (only if needed to reach Google)",
      proxyHint: "Leave blank for direct connection; supports http / https / socks5.",
      driveRootLabel: "Google Drive Folder Name",
      driveRootHint: "Folder in your Google Drive where code packages are stored.",
      pollIntervalLabel: "Auto-Check Interval (sec)",
      pollIntervalHint: "How often to check Google Drive when Auto-Check is turned on.",
      advOauthSummary: "Optional Advanced: Custom Google Cloud OAuth Quota (not needed for normal use — leave blank)",
      advOauthHint: "Normal sign-in works out of the box without developer keys. Only fill this if you hit shared per-minute API quota limits and created your own Desktop OAuth client.",
      oauthCidLabel: "Custom Client ID (Optional)",
      oauthCsecLabel: "Custom Client Secret (Optional)",
      clearProxy: "Clear Proxy",
      saveSettings: "Save Settings",
      projectsHeading: "My Code Projects",
      addProjectBtn: "+ Add Project",
      projNameLabel: "Short Project Nickname (e.g. my-app)",
      projPathLabel: "Project Folder Path on Your Computer",
      projPathPlaceholder: "/path/to/my-webapp",
      accountEmailAria: "Extra Google account email",
      accountEmailPlaceholder: "Extra Chrome Gmail (e.g. worker@gmail.com)",
      projTriggerLabel: "When to upload:",
      triggerManual: "When I click Upload (Recommended)",
      triggerHook: "Automatically after every git commit",
      projWipLabel: "Also include uncommitted draft edits",
      projAllLabel: "Include all Git branches (default: current branch only)",
      cancelBtn: "Cancel",
      confirmAddProj: "Add Project",
      accountsHeading: "Share with Extra Google Accounts (Optional)",
      syncPermsBtn: "Update Sharing",
      addAccountBtn: "Add Account",
      cliNoteTitle: "💡 Built-in Safety:",
      cliNoteBody: "<code>.env</code> secrets and private keys are blocked before upload; cloud edits always land in a separate <strong>preview folder</strong> first so your working files are never overwritten.",
      lease_local_active: "① Coding locally",
      lease_cloud_in_progress: "② Sent to Web AI",
      lease_pending_review: "③ Cloud edits ready to review",
      lease_diverged: "⚠️ Edited on both sides (review below)",
      tagGit: "Git Repo",
      tagSnapshot: "Plain Folder",
      tagHook: "Auto-upload on commit",
      tagDisabled: "Paused",
      lblEnabled: "Active",
      lblTriggerShort: "Upload:",
      lblDefaultWip: "Include drafts by default",
      lblAllBranches: "All branches",
      optManualShort: "Manual click",
      optHookShort: "On git commit",
      pathPrefix: "Folder:",
      lastPushPrefix: "Last sent:",
      noPushYet: "Not uploaded yet",
      notePlaceholder: "Tell Web AI what to build or fix (optional)...",
      pushWipCheck: "Include unsaved drafts",
      pushBtn: "Send to Google Drive",
      pullBtn: "Pull Cloud Edits",
      promptBtn: "Copy AI Prompt",
      removeBtn: "Remove",
      confirmRemoveBtn: "Confirm Remove",
      divergedNotice: "Both your local branch and cloud AI made new commits. Cloud edits are safely isolated in the preview folder below — review and merge or discard first.",
      pendingWtHeader: "Cloud Edits Ready for Review (isolated preview folder — original files untouched)",
      filesChanged: " files changed",
      targetBranchPlaceholder: "Target branch (auto)",
      cleanupAfterMerge: "Delete temporary preview folder after merge",
      mergeBtn: "Looks Good — Merge into Project",
      cleanupWtBtn: "Discard Edits",
      emptyProjectsTitle: "No projects added yet",
      emptyProjectsDesc: "Add a code folder from your computer, click Send to Google Drive, and paste the generated prompt into Web Gemini to continue coding in the cloud.",
      emptyProjectsCta: "+ Add First Project",
      emptyAccountsTitle: "Using the same Google account in Gemini? Skip this!",
      emptyAccountsDesc: "Only add emails here if you switch between extra Chrome Google accounts in Web Gemini and want to share the Drive folder with them silently.",
      syncedPrefix: "Shared · ",
      unsyncedAccount: "Click Update Sharing to apply",
      modalTitle: "Copy & Paste This Prompt into Web AI (Gemini)",
      closeBtn: "Close",
      doneBtn: "Done",
      modalNoteLabel: "Task instructions for Web AI (edit & click Update)",
      modalNotePlaceholder: "e.g., Fix login timeout and add unit tests",
      refreshPromptBtn: "Update Prompt",
      copyPromptBtn: "Copy Prompt",
      copiedToast: "Prompt copied! Paste it into Web Gemini (with Google Drive enabled)",
      savedSettingsToast: "Settings saved",
      loginSuccessToast: "Google Drive connected! You can now add a project and send it to Drive",
      pushSuccessToast: "Uploaded to Google Drive! Copy the prompt to continue in Web AI",
      pullDoneToast: "Pull complete! Preview folders ready: ",
      dryPullToast: "Check complete! Pending cloud packages on Drive: ",
      mergeDoneToast: "Merged cleanly into branch: ",
      cleanupDoneToast: "Discarded temporary preview folder",
      syncPermsToast: "Updated Google Drive sharing permissions"
    }
  };

  var detectedLang = (
    typeof navigator !== "undefined" &&
    typeof navigator.language === "string" &&
    navigator.language.toLowerCase().indexOf("zh") === 0
  ) ? "zh" : "en";

  var state = {
    lang: detectedLang,
    status: null,
    confirmRemoveProject: "",
    modalProject: "",
    noteDrafts: {},
    prefilledOnboardProxy: false,
    userEditedOnboardProxy: false,
    networkProbeState: null,
    networkProbeStarted: false,
    authPollTimer: null,
    awaitingLoginJobId: 0
  };

  try {
    var savedLang = window.localStorage.getItem("acsync_lang");
    if (savedLang === "en" || savedLang === "zh") {
      state.lang = savedLang;
    }
  } catch (_e) {}

  function t(key) {
    var pack = I18N[state.lang] || I18N.zh;
    return pack[key] !== undefined ? pack[key] : key;
  }

  function esc(val) {
    return String(val === null || val === undefined ? "" : val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function shortSha(sha) {
    if (!sha) return "";
    return String(sha).slice(0, 8);
  }

  function fmtTime(iso) {
    if (!iso) return "";
    return String(iso).replace("T", " ").replace("Z", " UTC");
  }

  function showNotice(kind, message) {
    var box = document.getElementById("notice-banner");
    var txt = document.getElementById("notice-text");
    box.className = "notice-banner visible " + kind;
    txt.textContent = message;
  }

  function hideNotice() {
    var box = document.getElementById("notice-banner");
    box.className = "notice-banner";
  }

  async function apiGet(path) {
    var res = await fetch(path, {
      method: "GET",
      headers: { "Accept": "application/json" }
    });
    var data = await res.json();
    if (!res.ok || !data.ok) {
      var err = new Error(data.message || ("HTTP " + res.status));
      err.code = data.code || "HTTP_ERROR";
      throw err;
    }
    return data;
  }

  async function apiPost(path, payload) {
    var res = await fetch(path, {
      method: "POST",
      headers: {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "X-ACSync-Token": CSRF_TOKEN
      },
      body: JSON.stringify(payload || {})
    });
    var data = await res.json();
    if (!res.ok || !data.ok) {
      var err = new Error(data.message || ("HTTP " + res.status));
      err.code = data.code || "HTTP_ERROR";
      throw err;
    }
    return data;
  }

  function applyStaticTranslations() {
    document.documentElement.lang = state.lang === "zh" ? "zh-CN" : "en";
    document.title = "acsync · " + t("hdrTitle");
    document.getElementById("lang-zh").classList.toggle("active", state.lang === "zh");
    document.getElementById("lang-en").classList.toggle("active", state.lang === "en");

    document.getElementById("hdr-title").textContent = t("hdrTitle");
    document.getElementById("hdr-caption").textContent = t("hdrCaption");
    document.getElementById("btn-dry-pull").textContent = t("dryPull");
    document.getElementById("btn-pull-all").textContent = t("pullAll");
    document.getElementById("btn-toggle-settings").textContent = t("settingsBtn");

    document.getElementById("lbl-onboard-title").textContent = t("onboardTitle");
    document.getElementById("lbl-onboard-desc").textContent = t("onboardDesc");
    document.getElementById("inp-onboard-proxy").placeholder = t("onboardProxyPlaceholder");
    document.getElementById("lnk-open-auth-url").textContent = t("openAuthUrlBtn");
    document.getElementById("btn-cancel-login").textContent = t("cancelLoginBtn");
    document.getElementById("btn-cancel-relogin").textContent = t("cancelLoginBtn");
    var authRunning = Boolean(state.status && state.status.auth_job && state.status.auth_job.running);
    if (!authRunning) {
      document.getElementById("btn-drive-login").textContent = t("driveLoginBtn");
      document.getElementById("btn-relogin-drive").textContent = t("reloginBtn");
    }

    document.getElementById("lbl-token-cell").textContent = t("tokenCell");
    document.getElementById("btn-verify-token").textContent = t("verifyToken");
    document.getElementById("lbl-daemon-cell").textContent = t("daemonCell");
    document.getElementById("lbl-channel-cell").textContent = t("channelCell");
    document.getElementById("btn-open-settings-inline").textContent = t("configureBtn");

    document.getElementById("lbl-settings-title").textContent = t("settingsTitle");
    document.getElementById("btn-close-settings").textContent = t("collapseBtn");
    document.getElementById("lbl-proxy-url").textContent = t("proxyLabel");
    document.getElementById("hint-proxy").textContent = t("proxyHint");
    document.getElementById("lbl-drive-root").textContent = t("driveRootLabel");
    document.getElementById("hint-drive-root").textContent = t("driveRootHint");
    document.getElementById("lbl-poll-interval").textContent = t("pollIntervalLabel");
    document.getElementById("hint-poll-interval").textContent = t("pollIntervalHint");
    document.getElementById("lbl-adv-oauth-summary").textContent = t("advOauthSummary");
    document.getElementById("hint-adv-oauth").textContent = t("advOauthHint");
    document.getElementById("lbl-oauth-cid").textContent = t("oauthCidLabel");
    document.getElementById("lbl-oauth-csec").textContent = t("oauthCsecLabel");
    document.getElementById("btn-clear-proxy").textContent = t("clearProxy");
    document.getElementById("btn-save-settings").textContent = t("saveSettings");

    document.getElementById("lbl-projects-heading").textContent = t("projectsHeading");
    document.getElementById("btn-toggle-add-project").textContent = t("addProjectBtn");
    document.getElementById("lbl-proj-name").textContent = t("projNameLabel");
    document.getElementById("lbl-proj-path").textContent = t("projPathLabel");
    document.getElementById("inp-proj-path").placeholder = t("projPathPlaceholder");
    document.getElementById("inp-account-email").setAttribute("aria-label", t("accountEmailAria"));
    document.getElementById("inp-account-email").placeholder = t("accountEmailPlaceholder");
    document.getElementById("lbl-proj-trigger").textContent = t("projTriggerLabel");
    document.getElementById("opt-trigger-manual").textContent = t("triggerManual");
    document.getElementById("opt-trigger-hook").textContent = t("triggerHook");
    document.getElementById("lbl-proj-wip").textContent = t("projWipLabel");
    document.getElementById("lbl-proj-all").textContent = t("projAllLabel");
    document.getElementById("btn-cancel-add-project").textContent = t("cancelBtn");
    document.getElementById("btn-submit-add-project").textContent = t("confirmAddProj");

    document.getElementById("lbl-accounts-heading").textContent = t("accountsHeading");
    document.getElementById("btn-sync-perms").textContent = t("syncPermsBtn");
    document.getElementById("btn-add-account").textContent = t("addAccountBtn");
    document.getElementById("lbl-cli-note-title").textContent = t("cliNoteTitle");
    document.getElementById("lbl-cli-note-body").innerHTML = t("cliNoteBody");

    document.getElementById("modal-prompt-title").textContent = t("modalTitle");
    document.getElementById("btn-close-modal").textContent = t("closeBtn");
    document.getElementById("btn-modal-done").textContent = t("doneBtn");
    document.getElementById("lbl-modal-note").textContent = t("modalNoteLabel");
    document.getElementById("inp-modal-note").placeholder = t("modalNotePlaceholder");
    document.getElementById("btn-refresh-prompt").textContent = t("refreshPromptBtn");
    document.getElementById("btn-copy-prompt").textContent = t("copyPromptBtn");
  }
  var applyI18n = applyStaticTranslations;

  function updateOnboardProxyHint(s) {
    var hintEl = document.getElementById("txt-onboard-proxy-hint");
    var onboardProxy = document.getElementById("inp-onboard-proxy");
    hintEl.classList.remove("warn");
    var probe = state.networkProbeState;
    if (!probe) {
      if (state.networkProbeStarted && !(s && s.proxy_url)) {
        hintEl.textContent = t("onboardProbingHint");
        hintEl.classList.add("visible");
      } else {
        hintEl.textContent = "";
        hintEl.classList.remove("visible");
      }
      return;
    }
    if (probe.mode === "direct" && !onboardProxy.value.trim()) {
      hintEl.textContent = t("onboardDirectOkHint");
      hintEl.classList.add("visible");
    } else if (probe.mode === "system_proxy" && probe.proxy_url && onboardProxy.value.trim() === probe.proxy_url) {
      hintEl.textContent = t("onboardAutoProxyHint").replace("{proxy}", probe.proxy_url);
      hintEl.classList.add("visible");
    } else if (!probe.reachable && !state.userEditedOnboardProxy) {
      hintEl.textContent = probe.message || t("onboardProxyRequiredHint");
      hintEl.classList.add("visible", "warn");
    } else {
      hintEl.textContent = "";
      hintEl.classList.remove("visible");
    }
  }

  async function runOnboardingNetworkProbe() {
    if (state.networkProbeStarted) return;
    state.networkProbeStarted = true;
    updateOnboardProxyHint(state.status);
    try {
      var probe = await apiGet("/api/network/probe");
      state.networkProbeState = probe;
      var onboardProxy = document.getElementById("inp-onboard-proxy");
      if (!state.userEditedOnboardProxy) {
        if (probe.mode === "direct") {
          onboardProxy.value = "";
        } else if (probe.mode === "system_proxy" && probe.proxy_url) {
          onboardProxy.value = probe.proxy_url;
        }
      }
      updateOnboardProxyHint(state.status);
    } catch (_err) {
      state.networkProbeStarted = false;
    }
  }

  function authPhaseLabel(phase) {
    if (phase === "probing_network") return t("driveProbingNetwork");
    if (phase === "installing_rclone") return t("driveInstallingRclone");
    if (phase === "verifying") return t("driveVerifying");
    return t("driveLoggingIn");
  }

  function stopAuthPolling() {
    if (state.authPollTimer) {
      window.clearInterval(state.authPollTimer);
      state.authPollTimer = null;
    }
  }

  function ensureAuthPolling() {
    if (state.authPollTimer) return;
    state.authPollTimer = window.setInterval(function () {
      refreshStatus(false);
    }, 1000);
  }

  function renderTelemetry(s) {
    var th = s.token_health || {};
    var credsReady = Boolean(s.credentials_configured) || Boolean(th.valid);
    var onboardCard = document.getElementById("onboarding-card");
    var compactBar = document.getElementById("compact-status-bar");
    var onboardProxy = document.getElementById("inp-onboard-proxy");

    onboardCard.classList.toggle("visible", !credsReady);
    compactBar.style.display = credsReady ? "flex" : "none";
    if (!credsReady && !state.prefilledOnboardProxy) {
      state.prefilledOnboardProxy = true;
      if (s.proxy_url && !onboardProxy.value) {
        onboardProxy.value = s.proxy_url;
      }
      if (!s.proxy_url) {
        runOnboardingNetworkProbe();
      }
    } else if (!credsReady && document.activeElement !== onboardProxy && !onboardProxy.value && s.proxy_url && !state.userEditedOnboardProxy) {
      onboardProxy.value = s.proxy_url;
    }
    updateOnboardProxyHint(s);

    var aj = s.auth_job || {};
    var btnLogin = document.getElementById("btn-drive-login");
    var btnRelogin = document.getElementById("btn-relogin-drive");
    var btnCancelLogin = document.getElementById("btn-cancel-login");
    var btnCancelRelogin = document.getElementById("btn-cancel-relogin");
    var lnkAuthUrl = document.getElementById("lnk-open-auth-url");

    if (aj.running) {
      var phaseTxt = authPhaseLabel(aj.phase);
      btnLogin.disabled = true;
      btnLogin.textContent = phaseTxt;
      btnRelogin.disabled = true;
      btnRelogin.textContent = phaseTxt;
      btnCancelLogin.style.display = "inline-flex";
      btnCancelRelogin.style.display = "inline-flex";
      var rawAuthUrl = String(aj.auth_url || "");
      var safeLocalUrl = (
        rawAuthUrl.indexOf("http://127.0.0.1:") === 0 ||
        rawAuthUrl.indexOf("http://localhost:") === 0 ||
        rawAuthUrl.indexOf("http://[::1]:") === 0
      );
      if (safeLocalUrl) {
        lnkAuthUrl.href = rawAuthUrl;
        lnkAuthUrl.style.display = "inline-flex";
      } else {
        lnkAuthUrl.style.display = "none";
      }
      ensureAuthPolling();
    } else {
      stopAuthPolling();
      btnLogin.disabled = false;
      btnLogin.textContent = t("driveLoginBtn");
      btnRelogin.disabled = false;
      btnRelogin.textContent = t("reloginBtn");
      btnCancelLogin.style.display = "none";
      btnCancelRelogin.style.display = "none";
      lnkAuthUrl.style.display = "none";

      if (state.awaitingLoginJobId && aj.job_id === state.awaitingLoginJobId) {
        state.awaitingLoginJobId = 0;
        if (aj.phase === "succeeded" || credsReady) {
          showNotice("ok", t("loginSuccessToast"));
        } else if (aj.phase === "failed" && aj.error) {
          showNotice("error", aj.error);
        } else if (aj.phase === "cancelled") {
          showNotice("warn", t("loginCancelledToast"));
        }
      }
    }

    var dotToken = document.getElementById("dot-token");
    var txtToken = document.getElementById("txt-token-state");
    var metaToken = document.getElementById("txt-token-meta");

    if (!credsReady) {
      dotToken.className = "status-dot amber";
      txtToken.textContent = t("tokenNotSetup");
      metaToken.textContent = t("tokenNotSetupHint");
    } else if (th.checked_at) {
      if (th.valid) {
        dotToken.className = "status-dot emerald";
        txtToken.textContent = t("tokenValid");
        metaToken.textContent = "(" + t("checkedAt") + fmtTime(th.checked_at) + ")";
      } else {
        dotToken.className = "status-dot crimson";
        txtToken.textContent = t("tokenInvalid");
        metaToken.textContent = th.error ? ("(" + th.error + ")") : "";
      }
    } else {
      dotToken.className = "status-dot emerald";
      txtToken.textContent = t("tokenUnchecked");
      metaToken.textContent = t("neverChecked");
    }

    var dm = s.daemon || {};
    var dotDaemon = document.getElementById("dot-daemon");
    var txtDaemon = document.getElementById("txt-daemon-state");
    var metaDaemon = document.getElementById("txt-daemon-meta");
    var btnDaemon = document.getElementById("btn-daemon-toggle");

    if (dm.running && dm.pid > 0) {
      dotDaemon.className = "status-dot emerald";
      txtDaemon.textContent = t("daemonRunning");
      btnDaemon.textContent = t("daemonStop");
      btnDaemon.className = "btn btn-sm btn-danger-outline";
      var pollInfo = "(" + t("pollEvery") + (dm.poll_interval_sec || s.poll_interval_sec || 30) + "s";
      pollInfo += (dm.last_poll_at ? (t("lastPoll") + fmtTime(dm.last_poll_at)) : t("noPollYet")) + ")";
      metaDaemon.textContent = pollInfo;
    } else {
      dotDaemon.className = "status-dot";
      txtDaemon.textContent = t("daemonStopped");
      btnDaemon.textContent = t("daemonStart");
      btnDaemon.className = "btn btn-sm";
      metaDaemon.textContent = dm.last_error ? ("(" + dm.last_error + ")") : "";
    }

    document.getElementById("txt-drive-root").textContent = (s.drive_root_folder || "antigravity-sync") + "/";
    var proxyTxt = s.proxy_url ? (t("proxySet") + s.proxy_url) : t("proxyDirect");
    var orcaTxt = s.orca_available ? t("orcaReady") : t("orcaGitFallback");
    document.getElementById("txt-channel-meta").textContent = proxyTxt + orcaTxt;

    var drawer = document.getElementById("settings-drawer");
    if (!drawer.classList.contains("dirty")) {
      document.getElementById("inp-proxy-url").value = s.proxy_url || "";
      document.getElementById("inp-drive-root").value = s.drive_root_folder || "antigravity-sync";
      document.getElementById("inp-poll-interval").value = s.poll_interval_sec || (dm.poll_interval_sec || 30);
      document.getElementById("inp-oauth-cid").value = s.oauth_client_id || "";
    }
    document.getElementById("txt-config-path").textContent = s.config_path || "";
  }

  function renderBatonTrack(lease) {
    var steps = ["local_active", "cloud_in_progress", "pending_review", "diverged"];
    var html = '<div class="baton-track">';
    for (var i = 0; i < steps.length; i++) {
      var st = steps[i];
      var isActive = (lease === st);
      html += '<div class="baton-step' + (isActive ? (" active " + st) : "") + '">' +
        '<span class="baton-node"></span>' +
        '<span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">' + esc(t("lease_" + st)) + '</span>' +
        '</div>';
    }
    html += '</div>';
    return html;
  }

  function renderWorktrees(proj) {
    var wts = proj.pending_worktrees || [];
    if (!wts.length) return "";

    var html = '<div class="worktrees-section">' +
      '<details class="worktrees-details" open>' +
      '<summary>' +
      '<span>' + esc(t("pendingWtHeader")) + ' (' + wts.length + ')</span>' +
      '<span class="mono" style="font-size:12px;">▾</span>' +
      '</summary>' +
      '<div class="wt-list">';

    for (var i = 0; i < wts.length; i++) {
      var wt = wts[i];
      var sum = wt.summary || {};
      var commits = sum.commits || [];
      var targetHint = wt.source_branch || proj.last_push_branch || "";

      html += '<div class="wt-card" data-project="' + esc(proj.name) + '" data-worktree="' + esc(wt.path) + '">' +
        '<div class="wt-header">' +
          '<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">' +
            '<span class="mono" style="font-weight:700;font-size:13px;">' + esc(wt.branch || wt.mode || "snapshot") + '</span>' +
            (wt.via_orca ? '<span class="tag hook-on">Orca</span>' : '') +
            (wt.bundle_name ? '<span class="tag mono">' + esc(wt.bundle_name) + '</span>' : '') +
          '</div>' +
          '<div class="diff-stat">' +
            '<span>' + Number(sum.files_changed || 0) + esc(t("filesChanged")) + '</span>' +
            '<span class="diff-ins">+' + Number(sum.insertions || 0) + '</span>' +
            '<span class="diff-del">-' + Number(sum.deletions || 0) + '</span>' +
          '</div>' +
        '</div>' +
        '<div class="mono" style="font-size:12px;color:var(--ink-secondary);word-break:break-all;">' + esc(wt.path) + '</div>';

      if (commits.length > 0) {
        html += '<ul class="wt-commits mono">';
        for (var c = 0; c < Math.min(commits.length, 5); c++) {
          html += '<li>' + esc(commits[c]) + '</li>';
        }
        html += '</ul>';
      }

      html += '<div class="wt-actions">' +
          '<input type="text" class="wt-branch-input mono js-wt-target" aria-label="' + esc(t("targetBranchPlaceholder")) + '" value="' + esc(targetHint) + '" placeholder="' + esc(t("targetBranchPlaceholder")) + '">' +
          '<label class="check-label" style="font-size:12px;">' +
            '<input type="checkbox" class="js-wt-cleanup" checked>' +
            '<span>' + esc(t("cleanupAfterMerge")) + '</span>' +
          '</label>' +
          '<div style="margin-left:auto;display:flex;gap:6px;">' +
            '<button type="button" class="btn btn-sm btn-emerald" data-action="merge-wt" data-project="' + esc(proj.name) + '" data-worktree="' + esc(wt.path) + '">' + esc(t("mergeBtn")) + '</button>' +
            '<button type="button" class="btn btn-sm btn-danger-outline" data-action="cleanup-wt" data-project="' + esc(proj.name) + '" data-worktree="' + esc(wt.path) + '">' + esc(t("cleanupWtBtn")) + '</button>' +
          '</div>' +
        '</div>' +
      '</div>';
    }

    html += '</div></details></div>';
    return html;
  }

  function renderProjects(s) {
    var list = s.projects || [];
    document.getElementById("projects-count").textContent = String(list.length);
    var container = document.getElementById("projects-container");

    if (!list.length) {
      container.innerHTML = '<div class="empty-state">' +
        '<h3 class="empty-title">' + esc(t("emptyProjectsTitle")) + '</h3>' +
        '<p class="empty-desc">' + esc(t("emptyProjectsDesc")) + '</p>' +
        '<button type="button" class="btn btn-primary" data-action="open-add-project">' + esc(t("emptyProjectsCta")) + '</button>' +
      '</div>';
      return;
    }

    var html = '<div class="project-list">';
    for (var i = 0; i < list.length; i++) {
      var p = list[i];
      var lease = p.lease_state || "local_active";
      var noteVal = state.noteDrafts[p.name] || "";
      var pushMeta = p.last_push_at
        ? ((p.last_push_branch ? (p.last_push_branch + " @ ") : "") +
           (p.last_push_commit ? (shortSha(p.last_push_commit) + " · ") : "") +
           fmtTime(p.last_push_at))
        : t("noPushYet");

      var confirmingRemove = (state.confirmRemoveProject === p.name);

      html += '<article class="project-card' + (p.enabled ? '' : ' disabled-card') + '" data-project-card="' + esc(p.name) + '">' +
        '<div class="project-top">' +
          '<div class="project-ident">' +
            '<div class="project-name-row">' +
              '<span class="project-name mono">' + esc(p.name) + '</span>' +
              '<span class="tag">' + esc(p.is_git ? t("tagGit") : t("tagSnapshot")) + '</span>' +
              (p.hook_installed ? ('<span class="tag hook-on">' + esc(t("tagHook")) + '</span>') : '') +
              (!p.enabled ? ('<span class="tag">' + esc(t("tagDisabled")) + '</span>') : '') +
            '</div>' +
          '</div>' +
          '<span class="lease-pill lease-' + esc(lease) + '">' +
            '<span class="status-dot ' + (lease === "local_active" ? "emerald" : (lease === "cloud_in_progress" ? "cobalt" : (lease === "pending_review" ? "amber" : "crimson"))) + '"></span>' +
            esc(t("lease_" + lease)) +
          '</span>' +
        '</div>' +

        renderBatonTrack(lease) +

        '<div class="project-meta-line">' +
          '<span class="meta-kv"><strong>' + esc(t("pathPrefix")) + '</strong> <span class="mono meta-path">' + esc(p.path) + '</span></span>' +
          '<span class="meta-kv"><strong>' + esc(t("lastPushPrefix")) + '</strong> <span class="mono">' + esc(pushMeta) + '</span></span>' +
        '</div>' +

        (lease === "diverged" ? ('<div class="diverged-callout">' + esc(t("divergedNotice")) + '</div>') : '') +

        '<div class="project-config-bar">' +
          '<div class="config-toggles">' +
            '<label class="check-label">' +
              '<input type="checkbox" data-action="toggle-proj-field" data-project="' + esc(p.name) + '" data-field="enabled"' + (p.enabled ? ' checked' : '') + '>' +
              '<span>' + esc(t("lblEnabled")) + '</span>' +
            '</label>' +
            '<label class="check-label">' +
              '<span>' + esc(t("lblTriggerShort")) + '</span>' +
              '<select class="mini-select" data-action="toggle-proj-trigger" data-project="' + esc(p.name) + '">' +
                '<option value="manual"' + (p.trigger_mode === "manual" ? ' selected' : '') + '>' + esc(t("optManualShort")) + '</option>' +
                '<option value="post-commit"' + (p.trigger_mode === "post-commit" ? ' selected' : '') + '>' + esc(t("optHookShort")) + '</option>' +
              '</select>' +
            '</label>' +
            '<label class="check-label">' +
              '<input type="checkbox" data-action="toggle-proj-field" data-project="' + esc(p.name) + '" data-field="include_wip"' + (p.include_wip ? ' checked' : '') + '>' +
              '<span>' + esc(t("lblDefaultWip")) + '</span>' +
            '</label>' +
            '<label class="check-label">' +
              '<input type="checkbox" data-action="toggle-proj-field" data-project="' + esc(p.name) + '" data-field="bundle_all_branches"' + (p.bundle_all_branches ? ' checked' : '') + '>' +
              '<span>' + esc(t("lblAllBranches")) + '</span>' +
            '</label>' +
          '</div>' +
          '<div>' +
            (confirmingRemove
              ? ('<button type="button" class="btn btn-sm btn-danger-solid" data-action="confirm-remove-proj" data-project="' + esc(p.name) + '">' + esc(t("confirmRemoveBtn")) + '</button> ' +
                 '<button type="button" class="btn btn-sm" data-action="cancel-remove-proj">' + esc(t("cancelBtn")) + '</button>')
              : ('<button type="button" class="btn btn-sm btn-danger-outline" data-action="ask-remove-proj" data-project="' + esc(p.name) + '">' + esc(t("removeBtn")) + '</button>')) +
          '</div>' +
        '</div>' +

        '<div class="relay-action-bar">' +
          '<input type="text" class="note-input js-push-note" aria-label="' + esc(t("notePlaceholder")) + '" data-project="' + esc(p.name) + '" value="' + esc(noteVal) + '" placeholder="' + esc(t("notePlaceholder")) + '">' +
          '<label class="check-label" style="font-size:12.5px;">' +
            '<input type="checkbox" class="js-push-wip"' + (p.include_wip ? ' checked' : '') + '>' +
            '<span>' + esc(t("pushWipCheck")) + '</span>' +
          '</label>' +
          '<button type="button" class="btn btn-primary" data-action="push-proj" data-project="' + esc(p.name) + '"' + (!p.enabled ? ' disabled' : '') + '>' + esc(t("pushBtn")) + '</button>' +
          '<button type="button" class="btn" data-action="pull-proj" data-project="' + esc(p.name) + '">' + esc(t("pullBtn")) + '</button>' +
          '<button type="button" class="btn" data-action="prompt-proj" data-project="' + esc(p.name) + '">' + esc(t("promptBtn")) + '</button>' +
        '</div>' +

        renderWorktrees(p) +
      '</article>';
    }
    html += '</div>';
    container.innerHTML = html;
  }

  function renderAccounts(s) {
    var list = s.accounts || [];
    document.getElementById("accounts-count").textContent = String(list.length);
    var container = document.getElementById("accounts-container");

    if (!list.length) {
      container.innerHTML = '<div class="empty-state" style="padding:18px 14px;">' +
        '<h3 class="empty-title" style="font-size:14px;">' + esc(t("emptyAccountsTitle")) + '</h3>' +
        '<p class="empty-desc" style="margin-bottom:0;font-size:12.5px;">' + esc(t("emptyAccountsDesc")) + '</p>' +
      '</div>';
      return;
    }

    var html = '<div class="account-list">';
    for (var i = 0; i < list.length; i++) {
      var a = list[i];
      var subText = a.synced_at ? (t("syncedPrefix") + fmtTime(a.synced_at)) : t("unsyncedAccount");
      html += '<div class="account-item">' +
        '<div class="account-info">' +
          '<span class="account-email mono">' + esc(a.email) + '</span>' +
          '<span class="account-sub">' + esc(a.role || "writer") + ' · ' + esc(subText) + '</span>' +
        '</div>' +
        '<button type="button" class="btn btn-sm btn-danger-outline" data-action="remove-account" data-email="' + esc(a.email) + '">' + esc(t("removeBtn")) + '</button>' +
      '</div>';
    }
    html += '</div>';
    container.innerHTML = html;
  }

  function renderAll() {
    applyStaticTranslations();
    if (!state.status) return;
    renderTelemetry(state.status);
    renderProjects(state.status);
    renderAccounts(state.status);
  }

  async function refreshStatus(checkToken) {
    try {
      var qs = checkToken ? "?check_token=1" : "?check_token=0";
      var res = await apiGet("/api/status" + qs);
      state.status = res;
      renderAll();
    } catch (err) {
      showNotice("error", err.message);
    }
  }

  function openPromptModal(projectName, promptText, noteVal) {
    state.modalProject = projectName;
    document.getElementById("inp-modal-note").value = noteVal || "";
    document.getElementById("txt-relay-prompt").value = promptText || "";
    var rootName = (state.status && state.status.drive_root_folder) || "antigravity-sync";
    document.getElementById("txt-modal-meta").textContent = rootName + "/" + projectName + "/" + projectName + "-latest.zip";
    document.getElementById("prompt-modal").classList.add("open");
  }

  function closePromptModal() {
    document.getElementById("prompt-modal").classList.remove("open");
  }

  async function copyTextToClipboard(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      try {
        await navigator.clipboard.writeText(text);
        return;
      } catch (_e) {}
    }
    var area = document.getElementById("txt-relay-prompt");
    area.focus();
    area.select();
    document.execCommand("copy");
  }

  function setLanguage(lang) {
    state.lang = lang;
    try {
      window.localStorage.setItem("acsync_lang", lang);
    } catch (_e) {}
    renderAll();
  }

  /* Event Wiring */
  document.getElementById("lang-zh").addEventListener("click", function () { setLanguage("zh"); });
  document.getElementById("lang-en").addEventListener("click", function () { setLanguage("en"); });
  document.getElementById("notice-close").addEventListener("click", hideNotice);

  function toggleSettings(forceOpen) {
    var drawer = document.getElementById("settings-drawer");
    var btn = document.getElementById("btn-toggle-settings");
    var willOpen = typeof forceOpen === "boolean" ? forceOpen : !drawer.classList.contains("open");
    drawer.classList.toggle("open", willOpen);
    btn.setAttribute("aria-expanded", willOpen ? "true" : "false");
  }

  document.getElementById("btn-toggle-settings").addEventListener("click", function () { toggleSettings(); });
  document.getElementById("btn-open-settings-inline").addEventListener("click", function () { toggleSettings(true); });
  document.getElementById("btn-close-settings").addEventListener("click", function () { toggleSettings(false); });

  document.getElementById("form-settings").addEventListener("input", function () {
    document.getElementById("settings-drawer").classList.add("dirty");
  });

  document.getElementById("btn-clear-proxy").addEventListener("click", function () {
    document.getElementById("inp-proxy-url").value = "";
    document.getElementById("settings-drawer").classList.add("dirty");
  });

  document.getElementById("form-settings").addEventListener("submit", async function (ev) {
    ev.preventDefault();
    try {
      var settingsPayload = {
        proxy_url: document.getElementById("inp-proxy-url").value.trim(),
        drive_root_folder: document.getElementById("inp-drive-root").value.trim(),
        poll_interval_sec: Number(document.getElementById("inp-poll-interval").value)
      };
      var cidVal = document.getElementById("inp-oauth-cid").value.trim();
      var csecVal = document.getElementById("inp-oauth-csec").value.trim();
      if (cidVal && csecVal) {
        settingsPayload.client_id = cidVal;
        settingsPayload.client_secret = csecVal;
      } else if (!cidVal && !csecVal && state.status && state.status.custom_oauth_configured) {
        settingsPayload.client_id = "";
        settingsPayload.client_secret = "";
      } else if (Boolean(cidVal) !== Boolean(csecVal)) {
        settingsPayload.client_id = cidVal;
        settingsPayload.client_secret = csecVal;
      }
      await apiPost("/api/settings", settingsPayload);
      document.getElementById("inp-oauth-csec").value = "";
      document.getElementById("settings-drawer").classList.remove("dirty");
      showNotice("ok", t("savedSettingsToast"));
      await refreshStatus(false);
    } catch (err) {
      showNotice("error", err.message);
    }
  });

  async function triggerBrowserDriveLogin(proxyOverride, btnEl) {
    btnEl.disabled = true;
    btnEl.textContent = t("driveLoggingIn");
    hideNotice();
    try {
      var body = { async: true };
      if (typeof proxyOverride === "string") {
        body.proxy_url = proxyOverride;
      }
      var res = await apiPost("/api/auth/login", body);
      if (res.auth_job && res.auth_job.job_id) {
        state.awaitingLoginJobId = res.auth_job.job_id;
      }
      ensureAuthPolling();
      await refreshStatus(false);
    } catch (err) {
      btnEl.disabled = false;
      btnEl.textContent = (btnEl.id === "btn-relogin-drive") ? t("reloginBtn") : t("driveLoginBtn");
      showNotice("error", err.message);
    }
  }

  async function cancelBrowserDriveLogin() {
    try {
      state.awaitingLoginJobId = 0;
      stopAuthPolling();
      await apiPost("/api/auth/cancel", {});
      showNotice("warn", t("loginCancelledToast"));
      await refreshStatus(false);
    } catch (err) {
      showNotice("error", err.message);
    }
  }

  document.getElementById("inp-onboard-proxy").addEventListener("input", function () {
    state.userEditedOnboardProxy = true;
    updateOnboardProxyHint(state.status);
  });

  document.getElementById("btn-drive-login").addEventListener("click", async function (ev) {
    var proxyVal = document.getElementById("inp-onboard-proxy").value.trim();
    await triggerBrowserDriveLogin(proxyVal, ev.currentTarget);
  });

  document.getElementById("btn-relogin-drive").addEventListener("click", async function (ev) {
    var proxyVal = document.getElementById("inp-proxy-url").value.trim();
    await triggerBrowserDriveLogin(proxyVal, ev.currentTarget);
  });

  document.getElementById("btn-cancel-login").addEventListener("click", cancelBrowserDriveLogin);
  document.getElementById("btn-cancel-relogin").addEventListener("click", cancelBrowserDriveLogin);

  document.getElementById("btn-verify-token").addEventListener("click", async function (ev) {
    var btn = ev.currentTarget;
    btn.disabled = true;
    try {
      await refreshStatus(true);
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("btn-daemon-toggle").addEventListener("click", async function (ev) {
    var btn = ev.currentTarget;
    btn.disabled = true;
    try {
      var running = state.status && state.status.daemon && state.status.daemon.running;
      if (running) {
        await apiPost("/api/daemon/stop", {});
      } else {
        var intervalSec = Number(document.getElementById("inp-poll-interval").value) || undefined;
        await apiPost("/api/daemon/start", { interval_sec: intervalSec });
      }
      await refreshStatus(false);
    } catch (err) {
      showNotice("error", err.message);
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("btn-pull-all").addEventListener("click", async function (ev) {
    var btn = ev.currentTarget;
    btn.disabled = true;
    try {
      var res = await apiPost("/api/pull", { dry_run: false });
      var count = (res.applied || []).length;
      showNotice("ok", t("pullDoneToast") + count);
      await refreshStatus(false);
    } catch (err) {
      showNotice("error", err.message);
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("btn-dry-pull").addEventListener("click", async function (ev) {
    var btn = ev.currentTarget;
    btn.disabled = true;
    try {
      var res = await apiPost("/api/pull", { dry_run: true });
      var count = (res.pending_files || []).length;
      showNotice(count > 0 ? "warn" : "ok", t("dryPullToast") + count);
    } catch (err) {
      showNotice("error", err.message);
    } finally {
      btn.disabled = false;
    }
  });

  function toggleAddProjectBox(forceOpen) {
    var box = document.getElementById("add-project-box");
    var willOpen = typeof forceOpen === "boolean" ? forceOpen : !box.classList.contains("open");
    box.classList.toggle("open", willOpen);
    if (willOpen) {
      document.getElementById("inp-proj-name").focus();
    }
  }

  document.getElementById("btn-toggle-add-project").addEventListener("click", function () { toggleAddProjectBox(); });
  document.getElementById("btn-cancel-add-project").addEventListener("click", function () { toggleAddProjectBox(false); });

  document.getElementById("form-add-project").addEventListener("submit", async function (ev) {
    ev.preventDefault();
    var btn = document.getElementById("btn-submit-add-project");
    btn.disabled = true;
    try {
      await apiPost("/api/projects/add", {
        name: document.getElementById("inp-proj-name").value.trim(),
        path: document.getElementById("inp-proj-path").value.trim(),
        trigger_mode: document.getElementById("sel-proj-trigger").value,
        include_wip: document.getElementById("chk-proj-wip").checked,
        bundle_all_branches: document.getElementById("chk-proj-all-branches").checked
      });
      document.getElementById("form-add-project").reset();
      toggleAddProjectBox(false);
      await refreshStatus(false);
    } catch (err) {
      showNotice("error", err.message);
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("form-add-account").addEventListener("submit", async function (ev) {
    ev.preventDefault();
    var btn = document.getElementById("btn-add-account");
    btn.disabled = true;
    try {
      var emailInput = document.getElementById("inp-account-email");
      await apiPost("/api/accounts/add", { email: emailInput.value.trim() });
      emailInput.value = "";
      await refreshStatus(false);
    } catch (err) {
      showNotice("error", err.message);
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("btn-sync-perms").addEventListener("click", async function (ev) {
    var btn = ev.currentTarget;
    btn.disabled = true;
    try {
      await apiPost("/api/accounts/sync-perms", {});
      showNotice("ok", t("syncPermsToast"));
      await refreshStatus(false);
    } catch (err) {
      showNotice("error", err.message);
    } finally {
      btn.disabled = false;
    }
  });

  /* Delegated Events for Dynamic Project & Account Cards */
  document.getElementById("projects-container").addEventListener("input", function (ev) {
    var target = ev.target;
    if (target && target.classList.contains("js-push-note")) {
      var proj = target.getAttribute("data-project");
      if (proj) {
        state.noteDrafts[proj] = target.value;
      }
    }
  });

  document.getElementById("projects-container").addEventListener("change", async function (ev) {
    var el = ev.target;
    if (!el) return;
    var action = el.getAttribute("data-action");
    var proj = el.getAttribute("data-project");
    if (!action || !proj) return;

    try {
      if (action === "toggle-proj-field") {
        var field = el.getAttribute("data-field");
        var payload = { name: proj };
        payload[field] = el.checked;
        await apiPost("/api/projects/toggle", payload);
        await refreshStatus(false);
      } else if (action === "toggle-proj-trigger") {
        await apiPost("/api/projects/toggle", { name: proj, trigger_mode: el.value });
        await refreshStatus(false);
      }
    } catch (err) {
      showNotice("error", err.message);
      await refreshStatus(false);
    }
  });

  document.getElementById("projects-container").addEventListener("click", async function (ev) {
    var btn = ev.target.closest("button[data-action]");
    if (!btn) return;
    var action = btn.getAttribute("data-action");
    var proj = btn.getAttribute("data-project") || "";

    if (action === "open-add-project") {
      toggleAddProjectBox(true);
      return;
    }
    if (action === "ask-remove-proj") {
      state.confirmRemoveProject = proj;
      renderProjects(state.status);
      return;
    }
    if (action === "cancel-remove-proj") {
      state.confirmRemoveProject = "";
      renderProjects(state.status);
      return;
    }

    btn.disabled = true;
    try {
      if (action === "confirm-remove-proj") {
        state.confirmRemoveProject = "";
        await apiPost("/api/projects/remove", { name: proj });
        await refreshStatus(false);
      } else if (action === "push-proj") {
        var card = btn.closest("[data-project-card]");
        var noteEl = card ? card.querySelector(".js-push-note") : null;
        var wipEl = card ? card.querySelector(".js-push-wip") : null;
        var noteText = noteEl ? noteEl.value.trim() : "";
        var includeWip = wipEl ? wipEl.checked : false;
        var pushRes = await apiPost("/api/push", {
          project: proj,
          note: noteText,
          include_wip: includeWip,
          lang: state.lang
        });
        state.noteDrafts[proj] = "";
        showNotice("ok", t("pushSuccessToast"));
        await refreshStatus(false);
        openPromptModal(proj, pushRes.prompt || pushRes.relay_prompt || "", noteText);
      } else if (action === "pull-proj") {
        var pullRes = await apiPost("/api/pull", { project: proj, dry_run: false });
        showNotice("ok", t("pullDoneToast") + (pullRes.applied || []).length);
        await refreshStatus(false);
      } else if (action === "prompt-proj") {
        var pCard = btn.closest("[data-project-card]");
        var pNoteEl = pCard ? pCard.querySelector(".js-push-note") : null;
        var pWipEl = pCard ? pCard.querySelector(".js-push-wip") : null;
        var pNote = pNoteEl ? pNoteEl.value.trim() : "";
        var promptRes = await apiPost("/api/prompt", {
          project: proj,
          note: pNote,
          include_wip: pWipEl ? pWipEl.checked : undefined,
          lang: state.lang
        });
        openPromptModal(proj, promptRes.prompt || "", pNote);
      } else if (action === "merge-wt") {
        var wtPath = btn.getAttribute("data-worktree") || "";
        var wtCard = btn.closest(".wt-card");
        var targetInput = wtCard ? wtCard.querySelector(".js-wt-target") : null;
        var cleanupChk = wtCard ? wtCard.querySelector(".js-wt-cleanup") : null;
        var mergeRes = await apiPost("/api/merge", {
          project: proj,
          worktree: wtPath,
          target_branch: targetInput ? targetInput.value.trim() : "",
          cleanup: cleanupChk ? cleanupChk.checked : false
        });
        showNotice("ok", t("mergeDoneToast") + (mergeRes.target_branch || "HEAD"));
        await refreshStatus(false);
      } else if (action === "cleanup-wt") {
        var cleanPath = btn.getAttribute("data-worktree") || "";
        await apiPost("/api/cleanup-worktree", {
          project: proj,
          worktree: cleanPath,
          delete_branch: true
        });
        showNotice("ok", t("cleanupDoneToast"));
        await refreshStatus(false);
      }
    } catch (err) {
      showNotice("error", err.message);
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("accounts-container").addEventListener("click", async function (ev) {
    var btn = ev.target.closest("button[data-action='remove-account']");
    if (!btn) return;
    var email = btn.getAttribute("data-email") || "";
    btn.disabled = true;
    try {
      await apiPost("/api/accounts/remove", { email: email });
      await refreshStatus(false);
    } catch (err) {
      showNotice("error", err.message);
    } finally {
      btn.disabled = false;
    }
  });

  /* Modal Events */
  document.getElementById("btn-close-modal").addEventListener("click", closePromptModal);
  document.getElementById("btn-modal-done").addEventListener("click", closePromptModal);
  document.getElementById("prompt-modal").addEventListener("click", function (ev) {
    if (ev.target === ev.currentTarget) closePromptModal();
  });
  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape") closePromptModal();
  });

  document.getElementById("btn-refresh-prompt").addEventListener("click", async function () {
    if (!state.modalProject) return;
    try {
      var noteVal = document.getElementById("inp-modal-note").value.trim();
      var res = await apiPost("/api/prompt", {
        project: state.modalProject,
        note: noteVal,
        lang: state.lang
      });
      document.getElementById("txt-relay-prompt").value = res.prompt || "";
    } catch (err) {
      showNotice("error", err.message);
    }
  });

  document.getElementById("btn-copy-prompt").addEventListener("click", async function () {
    var text = document.getElementById("txt-relay-prompt").value;
    await copyTextToClipboard(text);
    showNotice("ok", t("copiedToast"));
  });

  renderAll();
  refreshStatus(false);
})();
</script>
</body>
</html>
"""


__all__ = [
    "create_web_server",
    "run_web_server",
]
