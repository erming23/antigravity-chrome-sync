"""Optional zero-dependency localhost web console for antigravity-chrome-sync."""

from __future__ import annotations

import configparser
import inspect
import io
import json
import os
import secrets
import socket
import sys
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from antigravity_chrome_sync.config_store import (
    ConfigStoreError,
    load_config,
    mutate_config,
    resolve_config_path,
    resolve_data_dir,
    resolve_repo_root,
    validate_proxy_url,
)
from antigravity_chrome_sync.daemon import DaemonError, start_daemon, stop_daemon
from antigravity_chrome_sync.drive_client import DriveClient, DriveError
from antigravity_chrome_sync.engine import EngineError, HandoffEngine
from antigravity_chrome_sync.git_capsule import CapsuleError
from antigravity_chrome_sync.models import Config, ErrorCode, StderrLogger, redact_secrets
from antigravity_chrome_sync.orca_bridge import OrcaBridge, OrcaError
from antigravity_chrome_sync.security import SecurityError, ZipTraversalError

_ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_LOOPBACK_ERROR_MSG = (
    "Web console only binds to loopback (127.0.0.1 / localhost) for local credential safety"
)
_CSRF_HEADER = "X-ACSync-Token"
_MAX_REQUEST_BODY_BYTES = 1_048_576  # 1 MiB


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
        super().__init__(server_address, request_handler_class)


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


def _collect_known_secrets(config_path: Path, repo_root: Path) -> list[str]:
    found: list[str] = []
    rclone_candidates: list[Path] = [repo_root / ".secrets" / "rclone.conf"]
    remote_name = "gdrive_master"

    if config_path.is_file():
        try:
            raw_cfg = json.loads(config_path.read_text(encoding="utf-8"))
        except Exception:
            raw_cfg = None
        if isinstance(raw_cfg, dict):
            oauth = raw_cfg.get("oauth_client")
            if isinstance(oauth, dict):
                csec = str(oauth.get("client_secret", "") or "").strip()
                if csec:
                    found.append(csec)
            raw_rconf = str(raw_cfg.get("rclone_conf", "") or "").strip()
            if raw_rconf:
                cand = Path(raw_rconf).expanduser()
                if not cand.is_absolute():
                    cand = repo_root / cand
                rclone_candidates.insert(0, cand)
            raw_remote = str(raw_cfg.get("remote_name", "") or "").strip()
            if raw_remote:
                remote_name = raw_remote

    for rconf in rclone_candidates:
        if not rconf.is_file():
            continue
        try:
            cp = configparser.ConfigParser(interpolation=None)
            cp.optionxform = str
            with rconf.open("r", encoding="utf-8") as fh:
                cp.read_file(fh)
            sections = [remote_name] if cp.has_section(remote_name) else cp.sections()
            for sec in sections:
                csec = cp.get(sec, "client_secret", fallback="").strip()
                if csec:
                    found.append(csec)
                raw_tok = cp.get(sec, "token", fallback="").strip()
                if raw_tok:
                    found.append(raw_tok)
                    try:
                        tok_obj = json.loads(raw_tok)
                    except Exception:
                        tok_obj = None
                    if isinstance(tok_obj, dict):
                        for key in ("access_token", "refresh_token"):
                            val = str(tok_obj.get(key, "") or "").strip()
                            if val:
                                found.append(val)
        except Exception:
            continue
        break

    return [item for item in found if len(item) >= 4]


def _sanitize_data(value: Any, extra_secrets: Sequence[str]) -> Any:
    if isinstance(value, str):
        return redact_secrets(value, extra_secrets)
    if isinstance(value, Mapping):
        return {str(k): _sanitize_data(v, extra_secrets) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_data(item, extra_secrets) for item in value]
    return value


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
        f"   git bundle create return.bundle HEAD\n"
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
    ) -> None:
        try:
            self.send_response(status_code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            if body:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            return

    def _send_json(self, status_code: int, payload: Mapping[str, Any]) -> None:
        srv = self._local_server
        secrets_list = _collect_known_secrets(srv.engine.config_path, srv.engine.repo_root)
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
        secrets_list = _collect_known_secrets(srv.engine.config_path, srv.engine.repo_root)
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
                status_data["poll_interval_sec"] = cfg.daemon.poll_interval_sec
                status_data["remote_name"] = cfg.remote_name
                self._send_ok(status_data)
                return

            if route.startswith("/api/"):
                self._send_error_json(404, "NOT_FOUND", f"Unknown API endpoint: {route}")
                return

            self._send_error_json(404, "NOT_FOUND", f"Not found: {route}")
        except Exception as exc:
            self._handle_exception(exc)

    def do_POST(self) -> None:  # noqa: N802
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
            note = _optional_str(body, "note") or ""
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

        if route == "/api/settings":
            has_proxy = "proxy_url" in body and body["proxy_url"] is not None
            has_root = "drive_root_folder" in body and body["drive_root_folder"] is not None
            has_interval = "poll_interval_sec" in body and body["poll_interval_sec"] is not None

            validated_proxy: str | None = None
            if has_proxy:
                if not isinstance(body["proxy_url"], str):
                    raise _WebRequestError(
                        400,
                        ErrorCode.INVALID_ARGS.value,
                        "Field 'proxy_url' must be a string",
                    )
                validated_proxy = validate_proxy_url(
                    body["proxy_url"],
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

            updated_cfg, _ = mutate_config(
                eng.config_path,
                _apply_settings,
                repo_root=eng.repo_root,
            )
            return {
                "proxy_url": updated_cfg.proxy_url,
                "drive_root_folder": updated_cfg.drive_root_folder,
                "drive_root_folder_id": updated_cfg.drive_root_folder_id,
                "poll_interval_sec": updated_cfg.daemon.poll_interval_sec,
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

    resolved_repo = resolve_repo_root(Path(repo_root) if repo_root else None)
    resolved_data = resolve_data_dir(data_dir, repo_root=resolved_repo)
    resolved_cfg = resolve_config_path(
        config_path,
        data_dir=resolved_data,
        repo_root=resolved_repo,
    )

    silent_stream = io.StringIO()
    logger = StderrLogger(component="web", stream=silent_stream)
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

    sys.stdout.write(
        f"[WEB] Optional local console listening on {url} (Press Ctrl+C to stop)\n"
    )
    sys.stdout.flush()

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
<title>acsync · Relay Telemetry Console</title>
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
          <span class="brand-subtitle" id="hdr-title">本地接力控制台</span>
        </div>
        <span class="brand-caption" id="hdr-caption">CLI 优先的 Git 胶囊云盘接力台 · 仅绑定本机回环地址</span>
      </div>
    </div>

    <div class="masthead-actions">
      <button type="button" class="btn" id="btn-dry-pull">预检远端回传</button>
      <button type="button" class="btn btn-primary" id="btn-pull-all">拉取全部回传</button>
      <button type="button" class="btn" id="btn-toggle-settings" aria-expanded="false">网络与目录设置</button>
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

  <!-- Top Telemetry Strip -->
  <section class="telemetry-strip" aria-label="System Telemetry">
    <div class="telemetry-cell">
      <div class="telemetry-top">
        <span class="telemetry-label" id="lbl-token-cell">Google Drive OAuth 凭证</span>
        <button type="button" class="btn btn-sm" id="btn-verify-token">验证凭证</button>
      </div>
      <div class="telemetry-main">
        <span class="status-dot" id="dot-token"></span>
        <span id="txt-token-state">读取中...</span>
      </div>
      <div class="telemetry-meta mono" id="txt-token-meta">—</div>
    </div>

    <div class="telemetry-cell">
      <div class="telemetry-top">
        <span class="telemetry-label" id="lbl-daemon-cell">可选后台自动拉取守护进程</span>
        <button type="button" class="btn btn-sm" id="btn-daemon-toggle">启动守护</button>
      </div>
      <div class="telemetry-main">
        <span class="status-dot" id="dot-daemon"></span>
        <span id="txt-daemon-state">已停止 — 手动 CLI 模式</span>
      </div>
      <div class="telemetry-meta mono" id="txt-daemon-meta">—</div>
    </div>

    <div class="telemetry-cell">
      <div class="telemetry-top">
        <span class="telemetry-label" id="lbl-channel-cell">云盘根目录与网络通道</span>
        <button type="button" class="btn btn-sm" id="btn-open-settings-inline">配置</button>
      </div>
      <div class="telemetry-main mono" id="txt-drive-root">antigravity-sync</div>
      <div class="telemetry-meta mono" id="txt-channel-meta">—</div>
    </div>
  </section>

  <!-- Collapsible Settings Panel -->
  <section class="settings-drawer" id="settings-drawer">
    <div class="drawer-header">
      <h2 class="drawer-title" id="lbl-settings-title">通道与轮询设置</h2>
      <button type="button" class="btn btn-sm" id="btn-close-settings">收起</button>
    </div>
    <form id="form-settings">
      <div class="form-grid-3">
        <div class="field">
          <label for="inp-proxy-url" id="lbl-proxy-url">代理地址 (Proxy URL)</label>
          <input type="text" id="inp-proxy-url" class="mono" placeholder="http://127.0.0.1:7890 / socks5://127.0.0.1:1080">
          <span class="field-hint" id="hint-proxy">留空表示直连；仅支持 http / https / socks5 / socks5h。</span>
        </div>
        <div class="field">
          <label for="inp-drive-root" id="lbl-drive-root">Google Drive 根目录名</label>
          <input type="text" id="inp-drive-root" class="mono" placeholder="antigravity-sync" required>
          <span class="field-hint" id="hint-drive-root">主账号云盘下存放各项目胶囊的顶层文件夹名。</span>
        </div>
        <div class="field">
          <label for="inp-poll-interval" id="lbl-poll-interval">守护轮询间隔 (秒)</label>
          <input type="number" id="inp-poll-interval" class="mono" min="5" max="86400" step="1" value="30" required>
          <span class="field-hint" id="hint-poll-interval">仅在开启后台自动拉取守护进程时生效。</span>
        </div>
      </div>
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
    <!-- Left Column: Managed Projects & Baton Relay -->
    <section class="panel" aria-labelledby="lbl-projects-heading">
      <div class="panel-header">
        <div class="panel-title-group">
          <h2 class="panel-title" id="lbl-projects-heading">受管项目与接力棒调度</h2>
          <span class="count-pill" id="projects-count">0</span>
        </div>
        <button type="button" class="btn btn-primary" id="btn-toggle-add-project">+ 添加项目</button>
      </div>

      <div class="panel-body">
        <div class="add-project-box" id="add-project-box">
          <form id="form-add-project">
            <div class="form-grid-2">
              <div class="field">
                <label for="inp-proj-name" id="lbl-proj-name">项目标识名</label>
                <input type="text" id="inp-proj-name" class="mono" placeholder="my-webapp" required>
              </div>
              <div class="field">
                <label for="inp-proj-path" id="lbl-proj-path">本地目录绝对路径</label>
                <input type="text" id="inp-proj-path" class="mono" placeholder="E:\\CODE_LEARN\\Projects\\my-webapp" required>
              </div>
            </div>
            <div class="checkbox-row">
              <label class="check-label">
                <span id="lbl-proj-trigger">触发方式:</span>
                <select id="sel-proj-trigger" class="mini-select">
                  <option value="manual" id="opt-trigger-manual">手动推送 (Manual)</option>
                  <option value="post-commit" id="opt-trigger-hook">提交后自动推送 (Post-commit)</option>
                </select>
              </label>
              <label class="check-label">
                <input type="checkbox" id="chk-proj-wip">
                <span id="lbl-proj-wip">默认附带未提交改动 (WIP)</span>
              </label>
              <label class="check-label">
                <input type="checkbox" id="chk-proj-all-branches">
                <span id="lbl-proj-all">打包全部分支 (--all)</span>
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

    <!-- Right Column: Sub-Account Whitelist -->
    <aside class="panel" aria-labelledby="lbl-accounts-heading">
      <div class="panel-header">
        <div class="panel-title-group">
          <h2 class="panel-title" id="lbl-accounts-heading">子账号白名单 (Google Drive 共享)</h2>
          <span class="count-pill" id="accounts-count">0</span>
        </div>
        <button type="button" class="btn btn-sm" id="btn-sync-perms">同步云盘权限</button>
      </div>

      <div class="panel-body">
        <form id="form-add-account" class="account-add-row">
          <input type="email" id="inp-account-email" class="inline-input mono" placeholder="chrome-sub@gmail.com" required>
          <button type="submit" class="btn btn-primary" id="btn-add-account">添加账号</button>
        </form>

        <div id="accounts-container"></div>

        <div class="cli-note-card" id="cli-note-box">
          <strong id="lbl-cli-note-title">CLI 优先说明：</strong>
          <span id="lbl-cli-note-body">本页面为可选本地辅助视图，所有操作均直接对应 <code>acsync push</code>、<code>acsync pull</code>、<code>acsync merge</code> 与 <code>config.json</code> 状态机。</span>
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
      hdrTitle: "本地接力控制台",
      hdrCaption: "CLI 优先的 Git 胶囊云盘接力台 · 仅绑定本机回环地址",
      dryPull: "预检远端回传",
      pullAll: "拉取全部回传",
      settingsBtn: "网络与目录设置",
      tokenCell: "Google Drive OAuth 凭证",
      verifyToken: "验证凭证",
      tokenValid: "凭证有效",
      tokenInvalid: "凭证异常 / 已过期",
      tokenUnchecked: "未在线校验 (快速加载)",
      checkedAt: "上次检测: ",
      neverChecked: "点击「验证凭证」检测远端连通性",
      daemonCell: "可选后台自动拉取守护进程",
      daemonRunning: "运行中 PID ",
      daemonStopped: "已停止 — 手动 CLI 模式",
      daemonStart: "启动守护",
      daemonStop: "停止守护",
      pollEvery: "轮询间隔 ",
      lastPoll: " · 最近拉取 ",
      noPollYet: " · 尚未执行轮询",
      channelCell: "云盘根目录与网络通道",
      configureBtn: "配置",
      proxyDirect: "代理: 直连",
      proxySet: "代理: ",
      orcaReady: " · Orca 已连接",
      orcaGitFallback: " · Git 原生工作树",
      settingsTitle: "通道与轮询设置",
      collapseBtn: "收起",
      proxyLabel: "代理地址 (Proxy URL)",
      proxyHint: "留空表示直连；仅支持 http / https / socks5 / socks5h。",
      driveRootLabel: "Google Drive 根目录名",
      driveRootHint: "主账号云盘下存放各项目胶囊的顶层文件夹名。",
      pollIntervalLabel: "守护轮询间隔 (秒)",
      pollIntervalHint: "仅在开启后台自动拉取守护进程时生效。",
      clearProxy: "清空代理",
      saveSettings: "保存设置",
      projectsHeading: "受管项目与接力棒调度",
      addProjectBtn: "+ 添加项目",
      projNameLabel: "项目标识名",
      projPathLabel: "本地目录绝对路径",
      projTriggerLabel: "触发方式:",
      triggerManual: "手动推送 (Manual)",
      triggerHook: "提交后自动推送 (Post-commit)",
      projWipLabel: "默认附带未提交改动 (WIP)",
      projAllLabel: "打包全部分支 (--all)",
      cancelBtn: "取消",
      confirmAddProj: "确认添加",
      accountsHeading: "子账号白名单 (Google Drive 共享)",
      syncPermsBtn: "同步云盘权限",
      addAccountBtn: "添加账号",
      cliNoteTitle: "CLI 优先说明：",
      cliNoteBody: "本页面为可选本地辅助视图，所有操作均直接对应 <code>acsync push</code>、<code>acsync pull</code>、<code>acsync merge</code> 与 <code>config.json</code> 状态机。",
      lease_local_active: "本地持有",
      lease_cloud_in_progress: "云端接力中",
      lease_pending_review: "待验收合并",
      lease_diverged: "双端分叉",
      tagGit: "Git 仓库",
      tagSnapshot: "目录快照",
      tagHook: "Post-commit 钩子已装",
      tagDisabled: "已停用",
      lblEnabled: "启用接力",
      lblTriggerShort: "触发:",
      lblDefaultWip: "默认含 WIP",
      lblAllBranches: "全分支",
      optManualShort: "手动",
      optHookShort: "提交后自动",
      pathPrefix: "路径:",
      lastPushPrefix: "最近推送:",
      noPushYet: "尚未推送胶囊",
      notePlaceholder: "交接备注 (可选，写入 HANDOFF.md 与提示词)...",
      pushWipCheck: "本次含 WIP",
      pushBtn: "推送胶囊",
      pullBtn: "拉取回传",
      promptBtn: "复制网页端提示词",
      removeBtn: "移除",
      confirmRemoveBtn: "确认移除",
      divergedNotice: "检测到本地分支在推送后又有新提交，云端回传已安全隔离在下方独立工作树中。请先审阅合并或清理工作树后再推送新一轮胶囊。",
      pendingWtHeader: "待验收回传工作树",
      filesChanged: " 个文件变更",
      targetBranchPlaceholder: "目标分支 (默认原分支)",
      cleanupAfterMerge: "合并后清理工作树",
      mergeBtn: "合并变更",
      cleanupWtBtn: "丢弃并清理",
      emptyProjectsTitle: "尚未注册受管项目",
      emptyProjectsDesc: "添加一个本地 Git 仓库或文件夹，即可一键打包安全胶囊上传至 Google Drive，并生成供多账号 Chrome / Web Gemini 接力的提示词。",
      emptyProjectsCta: "+ 添加第一个项目",
      emptyAccountsTitle: "暂无授权子账号",
      emptyAccountsDesc: "添加 Chrome / Gemini 子账号的 Gmail 地址并点击「同步云盘权限」，即可将该账号设为云盘项目目录协作者 (writer)。",
      syncedPrefix: "已同步权限 · ",
      unsyncedAccount: "待同步云盘权限",
      modalTitle: "网页端 AI 接力提示词",
      closeBtn: "关闭",
      doneBtn: "完成",
      modalNoteLabel: "交接备注 (修改后可刷新提示词)",
      modalNotePlaceholder: "例如：请修复登录超时并补充单元测试",
      refreshPromptBtn: "刷新内容",
      copyPromptBtn: "一键复制提示词",
      copiedToast: "已复制网页端 AI 接力提示词到剪贴板",
      savedSettingsToast: "设置已保存到 config.json",
      pushSuccessToast: "胶囊已推送至 Google Drive，请复制接力提示词",
      pullDoneToast: "拉取完成: 新增落地工作树 ",
      dryPullToast: "远端预检完成: 待拉取回传包数量 ",
      mergeDoneToast: "工作树已成功合并至分支 ",
      cleanupDoneToast: "待审工作树已清理",
      syncPermsToast: "Google Drive 目录共享权限同步完成"
    },
    en: {
      hdrTitle: "Local Relay Console",
      hdrCaption: "CLI-first Git capsule relay via Google Drive · Loopback-only binding",
      dryPull: "Dry-Run Check",
      pullAll: "Pull All Returns",
      settingsBtn: "Settings",
      tokenCell: "Google Drive OAuth Token",
      verifyToken: "Verify Token",
      tokenValid: "Token Valid",
      tokenInvalid: "Token Invalid / Expired",
      tokenUnchecked: "Unchecked (Fast Load)",
      checkedAt: "Checked: ",
      neverChecked: "Click Verify Token to probe Drive OAuth health",
      daemonCell: "Optional Auto-Pull Background Daemon",
      daemonRunning: "Running PID ",
      daemonStopped: "Stopped — Manual CLI Mode",
      daemonStart: "Start",
      daemonStop: "Stop",
      pollEvery: "Every ",
      lastPoll: " · Last poll ",
      noPollYet: " · No poll recorded yet",
      channelCell: "Drive Root & Network Channel",
      configureBtn: "Configure",
      proxyDirect: "Proxy: Direct",
      proxySet: "Proxy: ",
      orcaReady: " · Orca Connected",
      orcaGitFallback: " · Native Git Worktrees",
      settingsTitle: "Network & Polling Settings",
      collapseBtn: "Close",
      proxyLabel: "Proxy URL",
      proxyHint: "Leave blank for direct connection; supports http / https / socks5 / socks5h.",
      driveRootLabel: "Drive Root Folder",
      driveRootHint: "Top-level folder in master Google Drive storing project capsules.",
      pollIntervalLabel: "Poll Interval (sec)",
      pollIntervalHint: "Applies when the optional background auto-pull daemon is running.",
      clearProxy: "Clear Proxy",
      saveSettings: "Save Settings",
      projectsHeading: "Managed Projects & Baton Relay",
      addProjectBtn: "+ Add Project",
      projNameLabel: "Project Name",
      projPathLabel: "Local Absolute Path",
      projTriggerLabel: "Trigger:",
      triggerManual: "Manual Push",
      triggerHook: "Auto Post-commit Hook",
      projWipLabel: "Include WIP by default",
      projAllLabel: "Bundle all branches (--all)",
      cancelBtn: "Cancel",
      confirmAddProj: "Add Project",
      accountsHeading: "Sub-Account Whitelist (Google Drive Sharing)",
      syncPermsBtn: "Sync Drive Permissions",
      addAccountBtn: "Add Email",
      cliNoteTitle: "CLI-First Architecture:",
      cliNoteBody: "This local console is an optional companion over <code>acsync push</code>, <code>acsync pull</code>, <code>acsync merge</code>, and <code>config.json</code>.",
      lease_local_active: "Local Active",
      lease_cloud_in_progress: "Cloud In Progress",
      lease_pending_review: "Pending Review",
      lease_diverged: "Diverged",
      tagGit: "Git Repo",
      tagSnapshot: "Snapshot",
      tagHook: "Post-commit Hook",
      tagDisabled: "Disabled",
      lblEnabled: "Enabled",
      lblTriggerShort: "Trigger:",
      lblDefaultWip: "Default WIP",
      lblAllBranches: "All Branches",
      optManualShort: "Manual",
      optHookShort: "Post-commit",
      pathPrefix: "Path:",
      lastPushPrefix: "Last push:",
      noPushYet: "No capsule pushed yet",
      notePlaceholder: "Handoff note for Web AI (optional)...",
      pushWipCheck: "Include WIP",
      pushBtn: "Push Capsule",
      pullBtn: "Pull Returns",
      promptBtn: "Copy Web AI Prompt",
      removeBtn: "Remove",
      confirmRemoveBtn: "Confirm Remove",
      divergedNotice: "Local branch advanced after the last push. Cloud return changes are safely isolated in the worktree below — merge or clean up before pushing a new capsule.",
      pendingWtHeader: "Pending Return Worktrees",
      filesChanged: " files changed",
      targetBranchPlaceholder: "Target branch (auto)",
      cleanupAfterMerge: "Cleanup after merge",
      mergeBtn: "Merge",
      cleanupWtBtn: "Cleanup",
      emptyProjectsTitle: "No managed projects yet",
      emptyProjectsDesc: "Register a local Git repository or folder to push sanitized capsules to Google Drive and copy Web AI relay prompts.",
      emptyProjectsCta: "+ Add First Project",
      emptyAccountsTitle: "No authorized sub-accounts",
      emptyAccountsDesc: "Add Chrome / Gemini Gmail addresses and click Sync Drive Permissions to grant Drive writer access.",
      syncedPrefix: "Synced · ",
      unsyncedAccount: "Pending permission sync",
      modalTitle: "Web AI Relay Prompt",
      closeBtn: "Close",
      doneBtn: "Done",
      modalNoteLabel: "Handoff note (edit & refresh prompt)",
      modalNotePlaceholder: "e.g., Fix login timeout and add unit tests",
      refreshPromptBtn: "Refresh",
      copyPromptBtn: "Copy Prompt",
      copiedToast: "Copied Web AI relay prompt to clipboard",
      savedSettingsToast: "Settings saved to config.json",
      pushSuccessToast: "Capsule pushed to Google Drive — prompt ready to copy",
      pullDoneToast: "Pull complete: landed worktrees: ",
      dryPullToast: "Dry-run complete: pending return archives: ",
      mergeDoneToast: "Merged return worktree into ",
      cleanupDoneToast: "Cleaned up pending return worktree",
      syncPermsToast: "Synced Google Drive folder permissions"
    }
  };

  var state = {
    lang: "zh",
    status: null,
    confirmRemoveProject: "",
    modalProject: "",
    noteDrafts: {}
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
    document.getElementById("lang-zh").classList.toggle("active", state.lang === "zh");
    document.getElementById("lang-en").classList.toggle("active", state.lang === "en");

    document.getElementById("hdr-title").textContent = t("hdrTitle");
    document.getElementById("hdr-caption").textContent = t("hdrCaption");
    document.getElementById("btn-dry-pull").textContent = t("dryPull");
    document.getElementById("btn-pull-all").textContent = t("pullAll");
    document.getElementById("btn-toggle-settings").textContent = t("settingsBtn");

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
    document.getElementById("btn-clear-proxy").textContent = t("clearProxy");
    document.getElementById("btn-save-settings").textContent = t("saveSettings");

    document.getElementById("lbl-projects-heading").textContent = t("projectsHeading");
    document.getElementById("btn-toggle-add-project").textContent = t("addProjectBtn");
    document.getElementById("lbl-proj-name").textContent = t("projNameLabel");
    document.getElementById("lbl-proj-path").textContent = t("projPathLabel");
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

  function renderTelemetry(s) {
    var th = s.token_health || {};
    var dotToken = document.getElementById("dot-token");
    var txtToken = document.getElementById("txt-token-state");
    var metaToken = document.getElementById("txt-token-meta");

    if (th.checked_at) {
      if (th.valid) {
        dotToken.className = "status-dot emerald";
        txtToken.textContent = t("tokenValid");
        metaToken.textContent = t("checkedAt") + fmtTime(th.checked_at);
      } else {
        dotToken.className = "status-dot crimson";
        txtToken.textContent = t("tokenInvalid");
        metaToken.textContent = (th.error ? th.error + " · " : "") + fmtTime(th.checked_at);
      }
    } else {
      dotToken.className = "status-dot amber";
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
      txtDaemon.textContent = t("daemonRunning") + dm.pid;
      btnDaemon.textContent = t("daemonStop");
      btnDaemon.className = "btn btn-sm btn-danger-outline";
      var pollInfo = t("pollEvery") + (dm.poll_interval_sec || s.poll_interval_sec || 30) + "s";
      pollInfo += dm.last_poll_at ? (t("lastPoll") + fmtTime(dm.last_poll_at)) : t("noPollYet");
      metaDaemon.textContent = pollInfo;
    } else {
      dotDaemon.className = "status-dot";
      txtDaemon.textContent = t("daemonStopped");
      btnDaemon.textContent = t("daemonStart");
      btnDaemon.className = "btn btn-sm";
      var baseInterval = dm.poll_interval_sec || s.poll_interval_sec || 30;
      metaDaemon.textContent = t("pollEvery") + baseInterval + "s" + (dm.last_error ? (" · " + dm.last_error) : "");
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
          '<input type="text" class="wt-branch-input mono js-wt-target" value="' + esc(targetHint) + '" placeholder="' + esc(t("targetBranchPlaceholder")) + '">' +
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
          '<input type="text" class="note-input js-push-note" data-project="' + esc(p.name) + '" value="' + esc(noteVal) + '" placeholder="' + esc(t("notePlaceholder")) + '">' +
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
      await apiPost("/api/settings", {
        proxy_url: document.getElementById("inp-proxy-url").value.trim(),
        drive_root_folder: document.getElementById("inp-drive-root").value.trim(),
        poll_interval_sec: Number(document.getElementById("inp-poll-interval").value)
      });
      document.getElementById("settings-drawer").classList.remove("dirty");
      showNotice("ok", t("savedSettingsToast"));
      await refreshStatus(false);
    } catch (err) {
      showNotice("error", err.message);
    }
  });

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
