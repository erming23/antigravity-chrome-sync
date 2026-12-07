"""Offline unit tests for antigravity_chrome_sync.drive_client and AKIA secret redaction."""

from __future__ import annotations

import ast
import configparser
import io
import json
import os
import re
import subprocess
import sys
import threading
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

import pytest

import antigravity_chrome_sync.drive_client as drive_client_mod
from antigravity_chrome_sync.drive_client import (
    DRIVE_FOLDER_MIME,
    DriveClient,
    DriveError,
    DriveFile,
    SyncPermsResult,
)
from antigravity_chrome_sync.models import (
    Config,
    ErrorCode,
    OAuthClientConfig,
    ProjectConfig,
    StderrLogger,
    redact_secrets,
)
from antigravity_chrome_sync.proxy_env import DEFAULT_NO_PROXY
from antigravity_chrome_sync.security import scan_sensitive_files


@dataclass
class RecordedRequest:
    method: str
    path: str
    query: dict[str, list[str]]
    headers: dict[str, str]
    body: bytes


@dataclass
class MockDriveServer:
    server: ThreadingHTTPServer
    thread: threading.Thread
    base_url: str
    requests: list[RecordedRequest] = field(default_factory=list)

    @property
    def drive_api_base(self) -> str:
        return f"{self.base_url}/drive/v3"

    @property
    def drive_upload_base(self) -> str:
        return f"{self.base_url}/upload/drive/v3"

    @property
    def oauth_token_url(self) -> str:
        return f"{self.base_url}/oauth2/token"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)


def _start_mock_server(
    handler_fn: Callable[[RecordedRequest], tuple[int, dict[str, str], bytes]],
) -> MockDriveServer:
    requests_log: list[RecordedRequest] = []

    class _Handler(BaseHTTPRequestHandler):
        def _handle(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            content_len = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(content_len) if content_len > 0 else b""
            rec = RecordedRequest(
                method=self.command,
                path=parsed.path,
                query=urllib.parse.parse_qs(parsed.query, keep_blank_values=True),
                headers={k: v for k, v in self.headers.items()},
                body=body,
            )
            requests_log.append(rec)
            status, resp_headers, resp_body = handler_fn(rec)
            self.send_response(status)
            for hk, hv in resp_headers.items():
                self.send_header(hk, hv)
            if "Content-Length" not in {k.title(): k for k in resp_headers}:
                self.send_header("Content-Length", str(len(resp_body)))
            self.end_headers()
            if resp_body:
                self.wfile.write(resp_body)

        def do_GET(self) -> None:  # noqa: N802
            self._handle()

        def do_POST(self) -> None:  # noqa: N802
            self._handle()

        def do_PATCH(self) -> None:  # noqa: N802
            self._handle()

        def do_PUT(self) -> None:  # noqa: N802
            self._handle()

        def do_DELETE(self) -> None:  # noqa: N802
            self._handle()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return MockDriveServer(
        server=server,
        thread=thread,
        base_url=f"http://127.0.0.1:{port}",
        requests=requests_log,
    )


def _json_resp(status: int, payload: Any, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
    hdrs = {"Content-Type": "application/json; charset=utf-8"}
    if headers:
        hdrs.update(headers)
    return status, hdrs, json.dumps(payload).encode("utf-8")


def _write_rclone_conf(
    path: Path,
    *,
    remote_name: str = "gdrive_master",
    access_token: str = "ya29.valid_access_token_123456",
    refresh_token: str = "1//0g_valid_refresh_token_12345",
    expiry_offset_sec: int | None = 3600,
    client_id: str = "",
    client_secret: str = "",
    extra_sections: dict[str, dict[str, str]] | None = None,
) -> Path:
    cp = configparser.ConfigParser(interpolation=None)
    cp.optionxform = str
    if extra_sections:
        for sec_name, kv in extra_sections.items():
            cp.add_section(sec_name)
            for k, v in kv.items():
                cp.set(sec_name, k, v)
    cp.add_section(remote_name)
    cp.set(remote_name, "type", "drive")
    cp.set(remote_name, "scope", "drive")
    if client_id:
        cp.set(remote_name, "client_id", client_id)
    if client_secret:
        cp.set(remote_name, "client_secret", client_secret)
    token_obj: dict[str, Any] = {
        "access_token": access_token,
        "token_type": "Bearer",
        "refresh_token": refresh_token,
    }
    if expiry_offset_sec is not None:
        exp_dt = datetime.now(timezone.utc) + timedelta(seconds=expiry_offset_sec)
        token_obj["expiry"] = exp_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    cp.set(remote_name, "token", json.dumps(token_obj, separators=(",", ":")))

    buf = io.StringIO()
    cp.write(buf, space_around_delimiters=True)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(buf.getvalue(), encoding="utf-8", newline="\n")
    return path


def _make_config(
    tmp_path: Path,
    *,
    rclone_conf: Path | str | None = None,
    rclone_exe: Path | str | None = None,
    proxy_url: str = "http://127.0.0.1:7890",
    oauth_client: OAuthClientConfig | None = None,
    projects: list[ProjectConfig] | None = None,
) -> Config:
    conf_path = rclone_conf if rclone_conf is not None else (tmp_path / ".secrets" / "rclone.conf")
    exe_path = rclone_exe if rclone_exe is not None else (tmp_path / "bin" / "rclone.exe")
    return Config(
        rclone_exe=str(exe_path),
        rclone_conf=str(conf_path),
        remote_name="gdrive_master",
        drive_root_folder="antigravity-sync",
        proxy_url=proxy_url,
        oauth_client=oauth_client or OAuthClientConfig(),
        projects=projects or [],
    )


def _assert_zero_file_deletes_or_trash(requests: list[RecordedRequest]) -> None:
    file_delete_re = re.compile(r"/drive/v3/files/[^/]+$")
    for req in requests:
        if req.method.upper() == "DELETE":
            assert not file_delete_re.search(req.path), f"Forbidden file DELETE request: {req.path}"
            assert "/permissions/" in req.path, f"Unexpected DELETE path: {req.path}"
        if req.body and b"application/json" in req.headers.get("Content-Type", "").encode("utf-8", errors="ignore"):
            text = req.body.decode("utf-8", errors="replace")
            assert '"trashed": true' not in text.lower()
            assert '"trashed":true' not in text.lower()


def test_redact_secrets_masks_aws_akia_and_security_findings(tmp_path: Path) -> None:
    raw_akia = "AKIAIOSFODNN7EXAMPLE"
    redacted = redact_secrets(f"aws_key={raw_akia} other=ok")
    assert raw_akia not in redacted
    assert "AKIA***REDACTED***" in redacted

    # Verify security.py snippet redaction also masks AKIA via models.redact_secrets
    repo = tmp_path / "repo"
    repo.mkdir()
    secret_file = repo / "aws.txt"
    secret_file.write_text(f"AWS_ACCESS_KEY_ID={raw_akia}\n", encoding="utf-8")
    findings = scan_sensitive_files([secret_file], repo)
    assert len(findings) == 1
    assert raw_akia not in findings[0].snippet
    assert "AKIA***REDACTED***" in findings[0].snippet


def test_proxy_normalization_in_urllib_rclone_and_relative_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ALL_PROXY", "socks5://127.0.0.1:9999")
    monkeypatch.setenv("HTTP_PROXY", "http://10.9.9.9:3128")

    # Relative paths should resolve against repo_root
    rel_conf = _write_rclone_conf(
        tmp_path / ".secrets" / "rclone.conf",
        expiry_offset_sec=-10,
    )
    fake_exe = tmp_path / "bin" / "rclone.exe"
    fake_exe.parent.mkdir(parents=True, exist_ok=True)
    fake_exe.write_bytes(b"stub")

    cfg = Config(
        rclone_exe="bin/rclone.exe",
        rclone_conf=".secrets/rclone.conf",
        remote_name="gdrive_master",
        proxy_url="http://127.0.0.1:7890",
    )

    seen_opener_proxy_urls: list[str | None] = []
    real_build_opener = drive_client_mod.build_urllib_opener

    def spy_build_opener(proxy_url: str | None = None):
        seen_opener_proxy_urls.append(proxy_url)
        return real_build_opener(proxy_url=proxy_url)

    monkeypatch.setattr(drive_client_mod, "build_urllib_opener", spy_build_opener)

    captured_rclone_calls: list[dict[str, Any]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured_rclone_calls.append({"cmd": cmd, "kwargs": kwargs})
        _write_rclone_conf(rel_conf, access_token="ya29.refreshed_by_rclone_999", expiry_offset_sec=3600)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    srv = _start_mock_server(
        lambda rec: _json_resp(200, {"user": {"emailAddress": "master@example.com"}})
    )
    try:
        client_inherited = DriveClient(
            cfg,
            proxy_url=None,
            repo_root=tmp_path,
            drive_api_base=srv.drive_api_base,
            drive_upload_base=srv.drive_upload_base,
            oauth_token_url=srv.oauth_token_url,
        )
        health = client_inherited.check_token_health()
        assert health.valid is True
        assert seen_opener_proxy_urls == ["http://127.0.0.1:7890"]
        assert len(captured_rclone_calls) == 1
        rclone_kwargs = captured_rclone_calls[0]["kwargs"]
        assert rclone_kwargs["stdin"] is subprocess.DEVNULL
        rclone_env = rclone_kwargs["env"]
        assert "ALL_PROXY" not in rclone_env
        assert "all_proxy" not in rclone_env
        assert rclone_env["HTTP_PROXY"] == "http://127.0.0.1:7890"
        assert rclone_env["HTTPS_PROXY"] == "http://127.0.0.1:7890"
        assert rclone_env["NO_PROXY"] == DEFAULT_NO_PROXY

        # Explicit proxy_url="" disables proxy on both opener and rclone env
        _write_rclone_conf(rel_conf, expiry_offset_sec=-10)
        seen_opener_proxy_urls.clear()
        captured_rclone_calls.clear()
        client_disabled = DriveClient(
            cfg,
            proxy_url="",
            repo_root=tmp_path,
            drive_api_base=srv.drive_api_base,
            drive_upload_base=srv.drive_upload_base,
            oauth_token_url=srv.oauth_token_url,
        )
        assert client_disabled.check_token_health().valid is True
        assert seen_opener_proxy_urls == [""]
        disabled_env = captured_rclone_calls[0]["kwargs"]["env"]
        assert "HTTP_PROXY" not in disabled_env
        assert "HTTPS_PROXY" not in disabled_env
        assert disabled_env["NO_PROXY"] == DEFAULT_NO_PROXY
    finally:
        srv.close()


def test_oauth_config_errors_and_check_token_health_no_leak(tmp_path: Path) -> None:
    log_buf = io.StringIO()
    logger = StderrLogger(component="drive_test", stream=log_buf)

    # 1. Missing rclone.conf -> TokenHealth(valid=False) without raising
    cfg_missing = _make_config(tmp_path, rclone_conf=tmp_path / "missing.conf")
    client_missing = DriveClient(cfg_missing, logger=logger)
    h1 = client_missing.check_token_health()
    assert h1.valid is False
    assert "not found" in h1.error.lower()

    # 2. Missing remote section
    bad_sec_conf = tmp_path / "bad_sec.conf"
    bad_sec_conf.write_text("[other_remote]\ntype = drive\n", encoding="utf-8")
    client_bad_sec = DriveClient(_make_config(tmp_path, rclone_conf=bad_sec_conf), logger=logger)
    h2 = client_bad_sec.check_token_health()
    assert h2.valid is False
    assert "gdrive_master" in h2.error

    # 3. Malformed token JSON
    bad_json_conf = tmp_path / "bad_json.conf"
    bad_json_conf.write_text("[gdrive_master]\ntype = drive\ntoken = {not-json\n", encoding="utf-8")
    client_bad_json = DriveClient(_make_config(tmp_path, rclone_conf=bad_json_conf), logger=logger)
    h3 = client_bad_json.check_token_health()
    assert h3.valid is False
    assert "Malformed JSON" in h3.error

    # 4. API error containing secrets must be redacted in TokenHealth.error & stderr logs
    secret_access = "ya29.super_secret_access_token_XYZ99"
    secret_refresh = "1//0g_super_secret_refresh_token_XYZ99"
    secret_client = "GOCSPX-super_secret_client_XYZ99"
    secret_akia = "AKIA1234567890ABCDEF"
    good_conf = _write_rclone_conf(
        tmp_path / "good.conf",
        access_token=secret_access,
        refresh_token=secret_refresh,
        client_id="cid-1",
        client_secret=secret_client,
        expiry_offset_sec=3600,
    )

    def fail_with_secrets(_rec: RecordedRequest) -> tuple[int, dict[str, str], bytes]:
        return _json_resp(
            403,
            {
                "error": {
                    "message": (
                        f"Denied for Bearer {secret_access} refresh={secret_refresh} "
                        f"secret={secret_client} aws={secret_akia}"
                    )
                }
            },
        )

    srv = _start_mock_server(fail_with_secrets)
    try:
        client = DriveClient(
            _make_config(
                tmp_path,
                rclone_conf=good_conf,
                oauth_client=OAuthClientConfig(client_id="cid-1", client_secret=secret_client),
            ),
            logger=logger,
            drive_api_base=srv.drive_api_base,
        )
        h4 = client.check_token_health()
        assert h4.valid is False
        all_output = h4.error + "\n" + log_buf.getvalue()
        for leaked in (secret_access, secret_refresh, secret_client, secret_akia):
            assert leaked not in all_output
    finally:
        srv.close()


def test_oauth_custom_client_refresh_and_atomic_persist(tmp_path: Path) -> None:
    # Near-expiry (< 120s) with custom INI client_id/client_secret containing '%' and extra section
    old_access = "ya29.old_access_token_0001"
    new_access = "ya29.fresh_access_token_0002"
    existing_refresh = "1//0g_keep_this_refresh_token"
    ini_secret = "sec%percent%Value123"
    conf_path = _write_rclone_conf(
        tmp_path / "rclone.conf",
        access_token=old_access,
        refresh_token=existing_refresh,
        expiry_offset_sec=60,  # within TOKEN_EXPIRY_BUFFER_SEC=120
        client_id="ini-client-id",
        client_secret=ini_secret,
        extra_sections={"other_remote": {"type": "s3", "CustomCaseKey": "keep%value"}},
    )

    def handler(rec: RecordedRequest) -> tuple[int, dict[str, str], bytes]:
        if rec.path == "/oauth2/token":
            form = urllib.parse.parse_qs(rec.body.decode("utf-8"))
            assert form["grant_type"] == ["refresh_token"]
            assert form["client_id"] == ["ini-client-id"]
            assert form["client_secret"] == [ini_secret]
            assert form["refresh_token"] == [existing_refresh]
            # Deliberately omit refresh_token to verify preservation
            return _json_resp(200, {"access_token": new_access, "expires_in": 3600, "token_type": "Bearer"})
        if rec.path == "/drive/v3/about":
            assert rec.headers.get("Authorization") == f"Bearer {new_access}"
            return _json_resp(200, {"user": {"emailAddress": "master@example.com"}})
        return _json_resp(404, {"error": {"message": "not found"}})

    srv = _start_mock_server(handler)
    try:
        client = DriveClient(
            _make_config(tmp_path, rclone_conf=conf_path),
            drive_api_base=srv.drive_api_base,
            oauth_token_url=srv.oauth_token_url,
        )
        assert client.check_token_health().valid is True

        # Verify atomic INI persistence preserved other sections and refresh_token
        cp = configparser.ConfigParser(interpolation=None)
        cp.optionxform = str
        cp.read(conf_path, encoding="utf-8")
        assert cp.has_section("other_remote")
        assert cp.get("other_remote", "CustomCaseKey") == "keep%value"
        assert cp.get("gdrive_master", "client_secret") == ini_secret
        persisted_token = json.loads(cp.get("gdrive_master", "token"))
        assert persisted_token["access_token"] == new_access
        assert persisted_token["refresh_token"] == existing_refresh
        assert list(conf_path.parent.glob("*.tmp-*")) == []
    finally:
        srv.close()

    # invalid_grant -> ErrorCode.TOKEN_EXPIRED
    expired_conf = _write_rclone_conf(tmp_path / "expired.conf", expiry_offset_sec=-50)
    srv_bad = _start_mock_server(
        lambda rec: _json_resp(400, {"error": "invalid_grant", "error_description": "Token has been expired or revoked."})
    )
    try:
        bad_client = DriveClient(
            _make_config(
                tmp_path,
                rclone_conf=expired_conf,
                oauth_client=OAuthClientConfig(client_id="cid", client_secret="csec"),
            ),
            drive_api_base=srv_bad.drive_api_base,
            oauth_token_url=srv_bad.oauth_token_url,
        )
        with pytest.raises(DriveError) as exc_info:
            bad_client.list_files("root")
        assert exc_info.value.code == ErrorCode.TOKEN_EXPIRED
    finally:
        srv_bad.close()


def test_oauth_rclone_fallback_refresh_and_401_retry_once(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    conf_path = _write_rclone_conf(
        tmp_path / "rclone.conf",
        access_token="ya29.stale_but_future_expiry",
        expiry_offset_sec=3600,
    )
    # Missing rclone.exe when refresh needed -> RCLONE_NOT_FOUND
    missing_exe_client = DriveClient(
        _make_config(tmp_path, rclone_conf=conf_path, rclone_exe=tmp_path / "no-rclone.exe"),
        oauth_token_url="http://127.0.0.1:1/unused",
    )
    srv_401_only = _start_mock_server(lambda rec: _json_resp(401, {"error": {"message": "Invalid Credentials"}}))
    try:
        missing_exe_client.drive_api_base = srv_401_only.drive_api_base
        with pytest.raises(DriveError) as exc_info:
            missing_exe_client.list_files("folder-1")
        assert exc_info.value.code == ErrorCode.RCLONE_NOT_FOUND
    finally:
        srv_401_only.close()

    # Valid rclone.exe + 401 retry once succeeds
    exe_path = tmp_path / "bin" / "rclone.exe"
    exe_path.parent.mkdir(parents=True, exist_ok=True)
    exe_path.write_bytes(b"stub")

    rclone_calls: list[list[str]] = []

    def fake_run_ok(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        rclone_calls.append(cmd)
        _write_rclone_conf(conf_path, access_token="ya29.refreshed_after_401", expiry_offset_sec=3600)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run_ok)

    def auth_retry_handler(rec: RecordedRequest) -> tuple[int, dict[str, str], bytes]:
        if rec.headers.get("Authorization") == "Bearer ya29.refreshed_after_401":
            return _json_resp(200, {"files": []})
        return _json_resp(401, {"error": {"message": "Expired"}})

    srv_retry = _start_mock_server(auth_retry_handler)
    try:
        client = DriveClient(
            _make_config(tmp_path, rclone_conf=conf_path, rclone_exe=exe_path),
            drive_api_base=srv_retry.drive_api_base,
        )
        assert client.list_files("folder-1") == []
        assert len(rclone_calls) == 1
        assert rclone_calls[0][1:] == ["--config", str(conf_path.resolve()), "lsd", "gdrive_master:", "--max-depth", "1"]
        assert len(srv_retry.requests) == 2
    finally:
        srv_retry.close()

    # Persistent 401 must stop after 1 refresh retry (no infinite loop)
    srv_always_401 = _start_mock_server(lambda rec: _json_resp(401, {"error": {"message": "Still unauthorized"}}))
    try:
        rclone_calls.clear()
        client_fail = DriveClient(
            _make_config(tmp_path, rclone_conf=conf_path, rclone_exe=exe_path),
            drive_api_base=srv_always_401.drive_api_base,
        )
        with pytest.raises(DriveError) as exc_info:
            client_fail.list_files("folder-1")
        assert exc_info.value.code == ErrorCode.AUTH_ERROR
        assert len(rclone_calls) == 1
        assert len(srv_always_401.requests) == 2
    finally:
        srv_always_401.close()


def test_ensure_project_folders_escaping_and_id_reuse(tmp_path: Path) -> None:
    conf_path = _write_rclone_conf(tmp_path / "rclone.conf")
    created_bodies: list[dict[str, Any]] = []
    queries_seen: list[str] = []

    def handler(rec: RecordedRequest) -> tuple[int, dict[str, str], bytes]:
        if rec.method == "GET" and rec.path == "/drive/v3/files/reuse-root":
            return _json_resp(200, {"id": "reuse-root", "name": "antigravity-sync", "mimeType": DRIVE_FOLDER_MIME, "trashed": False})
        if rec.method == "GET" and rec.path == "/drive/v3/files/trashed-proj":
            return _json_resp(200, {"id": "trashed-proj", "name": "bob's\\repo", "mimeType": DRIVE_FOLDER_MIME, "trashed": True})
        if rec.method == "GET" and rec.path == "/drive/v3/files":
            q = rec.query.get("q", [""])[0]
            queries_seen.append(q)
            if "bob\\'s\\\\repo" in q:
                return _json_resp(200, {"files": []})
            if "name = 'applied'" in q:
                return _json_resp(200, {"files": [{"id": "existing-applied", "name": "applied", "mimeType": DRIVE_FOLDER_MIME}]})
            return _json_resp(200, {"files": []})
        if rec.method == "POST" and rec.path == "/drive/v3/files":
            payload = json.loads(rec.body.decode("utf-8"))
            created_bodies.append(payload)
            return _json_resp(200, {"id": "created-proj-id", "name": payload["name"], "mimeType": DRIVE_FOLDER_MIME})
        return _json_resp(404, {"error": {"message": "not found"}})

    srv = _start_mock_server(handler)
    try:
        cfg = _make_config(
            tmp_path,
            rclone_conf=conf_path,
            projects=[
                ProjectConfig(
                    name="bob's\\repo",
                    path=str(tmp_path / "repo"),
                    drive_folder_id="trashed-proj",
                )
            ],
        )
        cfg.drive_root_folder_id = "reuse-root"
        client = DriveClient(cfg, drive_api_base=srv.drive_api_base)
        ids = client.ensure_project_folders("bob's\\repo")
        assert ids == {
            "root_id": "reuse-root",
            "project_id": "created-proj-id",
            "applied_id": "existing-applied",
        }
        assert any("bob\\'s\\\\repo" in q for q in queries_seen)
        assert created_bodies == [
            {"name": "bob's\\repo", "mimeType": DRIVE_FOLDER_MIME, "parents": ["reuse-root"]}
        ]
        _assert_zero_file_deletes_or_trash(srv.requests)
    finally:
        srv.close()


def test_list_files_pagination_loop_guard_and_folder_exclusion(tmp_path: Path) -> None:
    conf_path = _write_rclone_conf(tmp_path / "rclone.conf")

    def handler(rec: RecordedRequest) -> tuple[int, dict[str, str], bytes]:
        if rec.path == "/drive/v3/files":
            tok = rec.query.get("pageToken", [""])[0]
            q = rec.query.get("q", [""])[0]
            if not tok:
                return _json_resp(
                    200,
                    {
                        "nextPageToken": "page-2",
                        "files": [
                            {
                                "id": "f1",
                                "name": "a.zip",
                                "mimeType": "application/zip",
                                "size": "1024",
                                "modifiedTime": "2026-12-05T10:00:00Z",
                                "owners": [{"emailAddress": "sub@example.com", "me": False}],
                                "parents": ["fld-1"],
                            },
                            {
                                "id": "sub-dir",
                                "name": "applied",
                                "mimeType": DRIVE_FOLDER_MIME,
                                "parents": ["fld-1"],
                            },
                        ],
                    },
                )
            if tok == "page-2":
                # Emit duplicate token if query includes folders to test loop guard
                next_tok = "page-2" if "mimeType !=" not in q else ""
                payload: dict[str, Any] = {
                    "files": [
                        {
                            "id": "f2",
                            "name": "b.zip",
                            "mimeType": "application/zip",
                            "size": 2048,
                            "modifiedTime": "2026-12-05T10:05:00Z",
                            "owners": [{"emailAddress": "master@example.com", "me": True}],
                            "parents": ["fld-1"],
                        }
                    ]
                }
                if next_tok:
                    payload["nextPageToken"] = next_tok
                return _json_resp(200, payload)
        return _json_resp(404, {"error": {"message": "not found"}})

    srv = _start_mock_server(handler)
    try:
        client = DriveClient(_make_config(tmp_path, rclone_conf=conf_path), drive_api_base=srv.drive_api_base)
        files_only = client.list_files("fld-1")
        assert [f.id for f in files_only] == ["f1", "f2"]
        assert files_only[0].size == 1024
        assert files_only[0].owned_by_me is False
        assert files_only[1].owned_by_me is True

        with_folders = client.list_files("fld-1", include_folders=True)
        assert [f.id for f in with_folders] == ["f1", "sub-dir", "f2"]
        assert with_folders[1].is_folder is True
    finally:
        srv.close()


def test_upload_file_create_overwrite_multipart_and_resumable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    conf_path = _write_rclone_conf(tmp_path / "rclone.conf")
    small_file = tmp_path / "demo.zip"
    small_file.write_bytes(b"PK\x03\x04hello-zip-payload")

    large_file = tmp_path / "large.zip"
    large_payload = b"X" * 1100
    large_file.write_bytes(large_payload)

    state = {"existing_small": False, "resumable_chunks": []}

    def handler(rec: RecordedRequest) -> tuple[int, dict[str, str], bytes]:
        if rec.method == "GET" and rec.path == "/drive/v3/files":
            if state["existing_small"]:
                return _json_resp(200, {"files": [{"id": "existing-zip-id", "name": "demo-latest.zip"}]})
            return _json_resp(200, {"files": []})

        if rec.path == "/upload/drive/v3/files" and rec.method == "POST":
            utype = rec.query.get("uploadType", [""])[0]
            if utype == "multipart":
                assert b"hello-zip-payload" in rec.body
                return _json_resp(200, {"id": "created-zip-id", "name": "demo-latest.zip", "size": str(len(small_file.read_bytes())), "parents": ["fld-p"]})
            if utype == "resumable":
                return _json_resp(
                    200,
                    {},
                    headers={"Location": f"{srv.base_url}/upload/session/abc"},
                )

        if rec.path == "/upload/drive/v3/files/existing-zip-id" and rec.method == "PATCH":
            assert rec.query.get("uploadType", [""])[0] == "multipart"
            return _json_resp(200, {"id": "existing-zip-id", "name": "demo-latest.zip", "size": str(len(small_file.read_bytes())), "parents": ["fld-p"]})

        if rec.path == "/upload/session/abc" and rec.method == "PUT":
            state["resumable_chunks"].append((rec.headers.get("Content-Range", ""), rec.body))
            cr = rec.headers.get("Content-Range", "")
            # Chunk 1 & 2 -> 308, final chunk -> 200
            if cr.startswith("bytes 0-511/"):
                return 308, {"Range": "bytes=0-511"}, b""
            if cr.startswith("bytes 512-1023/"):
                return 308, {"Range": "bytes=0-1023"}, b""
            return _json_resp(200, {"id": "resumable-id", "name": "big.zip", "size": str(len(large_payload)), "parents": ["fld-p"]})

        return _json_resp(404, {"error": {"message": "not found"}})

    srv = _start_mock_server(handler)
    try:
        client = DriveClient(
            _make_config(tmp_path, rclone_conf=conf_path),
            drive_api_base=srv.drive_api_base,
            drive_upload_base=srv.drive_upload_base,
        )

        # Missing file -> IO_ERROR
        with pytest.raises(DriveError) as exc_info:
            client.upload_file(tmp_path / "missing.zip", "fld-p", "demo-latest.zip")
        assert exc_info.value.code == ErrorCode.IO_ERROR

        # 1. New multipart create
        df1 = client.upload_file(small_file, "fld-p", "demo-latest.zip", project_name="demo")
        assert isinstance(df1, DriveFile)
        assert df1.id == "created-zip-id"

        # 2. Existing file -> in-place PATCH overwrite
        state["existing_small"] = True
        df2 = client.upload_file(small_file, "fld-p", "demo-latest.zip", project_name="demo")
        assert df2.id == "existing-zip-id"

        # 3. Resumable upload with 308 chunking (small thresholds for offline unit test)
        state["existing_small"] = False
        monkeypatch.setattr(drive_client_mod, "MULTIPART_UPLOAD_MAX_BYTES", 500)
        monkeypatch.setattr(drive_client_mod, "RESUMABLE_CHUNK_BYTES", 512)
        df3 = client.upload_file(large_file, "fld-p", "big.zip")
        assert df3.id == "resumable-id"
        assert df3.size == len(large_payload)
        assert b"".join(chunk for _, chunk in state["resumable_chunks"]) == large_payload
        _assert_zero_file_deletes_or_trash(srv.requests)
    finally:
        srv.close()


def test_download_file_atomic_empty_guard_and_rclone_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    conf_path = _write_rclone_conf(tmp_path / "rclone.conf")
    exe_path = tmp_path / "bin" / "rclone.exe"
    exe_path.parent.mkdir(parents=True, exist_ok=True)
    exe_path.write_bytes(b"stub")

    def handler(rec: RecordedRequest) -> tuple[int, dict[str, str], bytes]:
        if rec.path == "/drive/v3/files/good-id" and rec.query.get("alt") == ["media"]:
            return 200, {"Content-Type": "application/octet-stream"}, b"zip-payload-bytes"
        if rec.path == "/drive/v3/files/empty-id" and rec.query.get("alt") == ["media"]:
            return 200, {"Content-Type": "application/octet-stream"}, b""
        return _json_resp(404, {"error": {"message": "not found"}})

    srv = _start_mock_server(handler)
    try:
        client = DriveClient(
            _make_config(tmp_path, rclone_conf=conf_path, rclone_exe=exe_path),
            drive_api_base=srv.drive_api_base,
        )

        # 1. Atomic replace with simulated Windows PermissionError lock retry
        real_replace = os.replace
        attempts = {"n": 0}

        def flaky_replace(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
            attempts["n"] += 1
            if attempts["n"] == 1:
                raise PermissionError("WinError 32 simulated lock")
            real_replace(src, dst)

        monkeypatch.setattr(os, "replace", flaky_replace)
        monkeypatch.setattr(drive_client_mod.time, "sleep", lambda _s: None)
        dest = tmp_path / "downloads" / "out.zip"
        out = client.download_file("good-id", dest)
        assert out == dest
        assert dest.read_bytes() == b"zip-payload-bytes"
        assert attempts["n"] == 2
        assert list(dest.parent.glob("*.tmp-*")) == []

        # 2. Zero-byte download rejected with IO_ERROR and no file left behind
        empty_dest = tmp_path / "downloads" / "empty.zip"
        with pytest.raises(DriveError) as exc_info:
            client.download_file("empty-id", empty_dest)
        assert exc_info.value.code == ErrorCode.IO_ERROR
        assert not empty_dest.exists()
        assert list(empty_dest.parent.glob("*.tmp-*")) == []

        # 3. rclone copyto fallback when Drive API fails (404) and remote_path is given
        def fake_rclone_copyto(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            assert kwargs["stdin"] is subprocess.DEVNULL
            assert cmd[3] == "copyto"
            assert cmd[4] == "gdrive_master:antigravity-sync/demo/ret.zip"
            Path(cmd[5]).write_bytes(b"fallback-rclone-bytes")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setattr(subprocess, "run", fake_rclone_copyto)
        fb_dest = tmp_path / "downloads" / "fallback.zip"
        client.download_file("missing-id", fb_dest, remote_path="antigravity-sync/demo/ret.zip")
        assert fb_dest.read_bytes() == b"fallback-rclone-bytes"
    finally:
        srv.close()


def test_move_to_applied_and_idempotent_multiparent_recovery(tmp_path: Path) -> None:
    conf_path = _write_rclone_conf(tmp_path / "rclone.conf")
    mode = {"case": "normal"}

    def handler(rec: RecordedRequest) -> tuple[int, dict[str, str], bytes]:
        if rec.path == "/drive/v3/files/ret-1" and rec.method == "PATCH":
            if mode["case"] == "normal":
                assert rec.query["addParents"] == ["applied-1"]
                assert rec.query["removeParents"] == ["proj-1"]
                return _json_resp(200, {"id": "ret-1", "name": "ret.zip", "parents": ["applied-1"]})
            if mode["case"] in {"already_moved", "other_parent"} and "removeParents" in rec.query and rec.query["removeParents"] == ["proj-1"]:
                return _json_resp(400, {"error": {"message": "Invalid parent"}})
            return _json_resp(200, {"id": "ret-1", "name": "ret.zip", "parents": ["applied-1"]})

        if rec.path == "/drive/v3/files/ret-1" and rec.method == "GET":
            if mode["case"] == "already_moved":
                return _json_resp(200, {"id": "ret-1", "name": "ret.zip", "parents": ["applied-1"]})
            return _json_resp(200, {"id": "ret-1", "name": "ret.zip", "parents": ["some-other-parent"]})

        return _json_resp(404, {"error": {"message": "not found"}})

    srv = _start_mock_server(handler)
    try:
        client = DriveClient(_make_config(tmp_path, rclone_conf=conf_path), drive_api_base=srv.drive_api_base)

        with pytest.raises(DriveError) as exc_info:
            client.move_to_applied("ret-1", "same-id", "same-id")
        assert exc_info.value.code == ErrorCode.INVALID_ARGS

        r1 = client.move_to_applied("ret-1", "proj-1", "applied-1")
        assert r1["parents"] == ["applied-1"]

        mode["case"] = "already_moved"
        r2 = client.move_to_applied("ret-1", "proj-1", "applied-1")
        assert r2["already_moved"] is True
        assert r2["parents"] == ["applied-1"]

        mode["case"] = "other_parent"
        r3 = client.move_to_applied("ret-1", "proj-1", "applied-1")
        assert r3["parents"] == ["applied-1"]
        _assert_zero_file_deletes_or_trash(srv.requests)
    finally:
        srv.close()


def test_sync_folder_permissions_diff_and_owner_safety(tmp_path: Path) -> None:
    conf_path = _write_rclone_conf(tmp_path / "rclone.conf")
    state = {"fail_post": False}

    def handler(rec: RecordedRequest) -> tuple[int, dict[str, str], bytes]:
        if rec.path == "/drive/v3/files/fld-root/permissions" and rec.method == "GET":
            tok = rec.query.get("pageToken", [""])[0]
            if not tok:
                return _json_resp(
                    200,
                    {
                        "nextPageToken": "p2",
                        "permissions": [
                            {"id": "p-owner", "type": "user", "role": "owner", "emailAddress": "Master@Example.com"},
                            {"id": "p-keep", "type": "user", "role": "writer", "emailAddress": "keep@example.com"},
                            {"id": "p-domain", "type": "domain", "role": "reader", "emailAddress": ""},
                        ],
                    },
                )
            return _json_resp(
                200,
                {
                    "permissions": [
                        {"id": "p-upgrade", "type": "user", "role": "reader", "emailAddress": "upgrade@example.com"},
                        {"id": "p-remove", "type": "user", "role": "writer", "emailAddress": "remove@example.com"},
                    ]
                },
            )
        if rec.path == "/drive/v3/files/fld-root/permissions/p-upgrade" and rec.method == "PATCH":
            assert json.loads(rec.body.decode("utf-8")) == {"role": "writer"}
            return _json_resp(200, {"id": "p-upgrade", "type": "user", "role": "writer", "emailAddress": "upgrade@example.com"})
        if rec.path == "/drive/v3/files/fld-root/permissions/p-remove" and rec.method == "DELETE":
            return 204, {}, b""
        if rec.path == "/drive/v3/files/fld-root/permissions" and rec.method == "POST":
            if state["fail_post"]:
                return _json_resp(403, {"error": {"message": "Permission denied"}})
            assert rec.query.get("sendNotificationEmail") == ["false"]
            body = json.loads(rec.body.decode("utf-8"))
            assert body["role"] == "writer"
            assert body["type"] == "user"
            return _json_resp(200, {"id": "p-new", "type": "user", "role": "writer", "emailAddress": body["emailAddress"]})
        return _json_resp(404, {"error": {"message": "not found"}})

    srv = _start_mock_server(handler)
    try:
        client = DriveClient(_make_config(tmp_path, rclone_conf=conf_path), drive_api_base=srv.drive_api_base)

        with pytest.raises(DriveError) as exc_bad_email:
            client.sync_folder_permissions("fld-root", ["not-an-email"])
        assert exc_bad_email.value.code == ErrorCode.INVALID_ARGS

        res = client.sync_folder_permissions(
            "fld-root",
            ["master@example.com", "KEEP@example.com", "keep@example.com", "upgrade@example.com", "new@example.com"],
        )
        assert isinstance(res, SyncPermsResult)
        assert res.skipped_owners == ["master@example.com"]
        assert res.unchanged == ["keep@example.com"]
        assert res.removed == ["remove@example.com"]
        assert res.added == ["upgrade@example.com", "new@example.com"]
        assert res.permission_ids == {
            "keep@example.com": "p-keep",
            "upgrade@example.com": "p-upgrade",
            "new@example.com": "p-new",
        }
        # Owner and domain permissions must never be deleted
        delete_paths = [r.path for r in srv.requests if r.method == "DELETE"]
        assert delete_paths == ["/drive/v3/files/fld-root/permissions/p-remove"]
        _assert_zero_file_deletes_or_trash(srv.requests)

        state["fail_post"] = True
        with pytest.raises(DriveError) as exc_perm:
            client.sync_folder_permissions("fld-root", ["another@example.com"])
        assert exc_perm.value.code == ErrorCode.PERMISSION_SYNC_ERROR
    finally:
        srv.close()


def test_drive_client_stdlib_only_and_zero_file_delete_in_source() -> None:
    src_path = Path(drive_client_mod.__file__).resolve()
    source_text = src_path.read_text(encoding="utf-8")
    tree = ast.parse(source_text)

    allowed_roots = set(sys.stdlib_module_names) | {"antigravity_chrome_sync"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".", 1)[0]
                assert root in allowed_roots, f"Non-stdlib import detected: {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".", 1)[0]
            assert root in allowed_roots, f"Non-stdlib import detected: {node.module}"

    assert '"trashed": true' not in source_text.lower()
    assert '"trashed":true' not in source_text.lower()
    assert "'trashed': true" not in source_text.lower()


def test_transient_http_retry_and_rclone_error_mapping(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    conf_path = _write_rclone_conf(tmp_path / "rclone.conf")
    exe_path = tmp_path / "bin" / "rclone.exe"
    exe_path.parent.mkdir(parents=True, exist_ok=True)
    exe_path.write_bytes(b"stub")

    monkeypatch.setattr(drive_client_mod.time, "sleep", lambda _s: None)
    attempts = {"count": 0}

    def transient_handler(_rec: RecordedRequest) -> tuple[int, dict[str, str], bytes]:
        attempts["count"] += 1
        if attempts["count"] <= 2:
            return _json_resp(503, {"error": {"message": "Service Unavailable"}})
        return _json_resp(200, {"files": []})

    srv = _start_mock_server(transient_handler)
    try:
        client = DriveClient(
            _make_config(tmp_path, rclone_conf=conf_path, rclone_exe=exe_path),
            drive_api_base=srv.drive_api_base,
        )
        assert client.list_files("fld-1") == []
        assert attempts["count"] == 3
    finally:
        srv.close()

    # rclone error mapping (expired -> TOKEN_EXPIRED, proxy/network -> NETWORK_ERROR, generic -> RCLONE_ERROR)
    expired_conf = _write_rclone_conf(tmp_path / "expired.conf", expiry_offset_sec=-10)
    client_rclone = DriveClient(_make_config(tmp_path, rclone_conf=expired_conf, rclone_exe=exe_path))

    for stderr_msg, expected_code in (
        ("oauth2: cannot fetch token: 400 Bad Request invalid_grant", ErrorCode.TOKEN_EXPIRED),
        ("proxyconnect tcp: connection refused", ErrorCode.NETWORK_ERROR),
        ("unexpected rclone failure", ErrorCode.RCLONE_ERROR),
    ):
        monkeypatch.setattr(
            subprocess,
            "run",
            lambda cmd, msg=stderr_msg, **_kw: subprocess.CompletedProcess(cmd, 1, stdout="", stderr=msg),
        )
        with pytest.raises(DriveError) as exc_info:
            client_rclone.list_files("fld-1")
        assert exc_info.value.code == expected_code


def test_resumable_upload_308_missing_range_raises_instead_of_skipping(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    conf_path = _write_rclone_conf(tmp_path / "rclone.conf")
    payload_file = tmp_path / "multi_chunk.zip"
    # Exceeds minimum 256 KiB resumable chunk size so a skipped chunk would move to chunk 2
    payload_file.write_bytes(b"A" * 300_000)

    put_ranges: list[str] = []

    def handler(rec: RecordedRequest) -> tuple[int, dict[str, str], bytes]:
        if rec.method == "GET" and rec.path == "/drive/v3/files":
            return _json_resp(200, {"files": []})
        if rec.method == "POST" and rec.path == "/upload/drive/v3/files":
            return _json_resp(200, {}, headers={"Location": f"{srv.base_url}/upload/session/no-range"})
        if rec.method == "PUT" and rec.path == "/upload/session/no-range":
            put_ranges.append(rec.headers.get("Content-Range", ""))
            # Google Drive 308 without Range header means 0 bytes persisted
            return 308, {}, b""
        return _json_resp(404, {"error": {"message": "not found"}})

    srv = _start_mock_server(handler)
    try:
        monkeypatch.setattr(drive_client_mod, "MULTIPART_UPLOAD_MAX_BYTES", 500)
        monkeypatch.setattr(drive_client_mod, "RESUMABLE_CHUNK_BYTES", 256 * 1024)
        client = DriveClient(
            _make_config(tmp_path, rclone_conf=conf_path),
            drive_api_base=srv.drive_api_base,
            drive_upload_base=srv.drive_upload_base,
        )
        with pytest.raises(DriveError) as exc_info:
            client.upload_file(payload_file, "fld-p", "multi_chunk.zip")
        assert exc_info.value.code == ErrorCode.DRIVE_API_ERROR
        assert "did not advance" in exc_info.value.message
        assert len(put_ranges) == 1
        assert put_ranges[0] == "bytes 0-262143/300000"
    finally:
        srv.close()


def test_download_rclone_missing_conf_raises_config_error_and_cleans_partial_tmp(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Empty rclone_conf must raise DriveError(CONFIG_ERROR), not AssertionError
    client_empty = DriveClient(Config(rclone_conf="", rclone_exe="", proxy_url=""))
    with pytest.raises(DriveError) as exc_empty:
        client_empty.download_file("", tmp_path / "x.bin", remote_path="proj/x.bin")
    assert exc_empty.value.code == ErrorCode.CONFIG_ERROR

    # 2. Missing rclone.conf file on disk must also raise DriveError(CONFIG_ERROR)
    client_missing_file = DriveClient(
        Config(rclone_conf=str(tmp_path / "missing.conf"), rclone_exe="", proxy_url="")
    )
    with pytest.raises(DriveError) as exc_missing:
        client_missing_file.download_file("", tmp_path / "y.bin", remote_path="proj/y.bin")
    assert exc_missing.value.code == ErrorCode.CONFIG_ERROR

    # 3. Partial tmp_path written before API failure must be unlinked prior to rclone fallback
    conf_path = _write_rclone_conf(tmp_path / "rclone.conf")
    exe_path = tmp_path / "bin" / "rclone.exe"
    exe_path.parent.mkdir(parents=True, exist_ok=True)
    exe_path.write_bytes(b"stub")

    client = DriveClient(_make_config(tmp_path, rclone_conf=conf_path, rclone_exe=exe_path))

    def fail_with_partial_write(*_args: Any, **kwargs: Any) -> tuple[int, dict[str, str], bytes]:
        stream_to_path: Path = kwargs["stream_to_path"]
        stream_to_path.write_bytes(b"stale-partial-bytes")
        raise DriveError(ErrorCode.NETWORK_ERROR, "Simulated mid-stream drop")

    monkeypatch.setattr(client, "_execute_with_auth_retry", fail_with_partial_write)

    saw_clean_tmp = {"unlinked_before_rclone": False}

    def fake_rclone_copyto(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        target_tmp = Path(cmd[5])
        saw_clean_tmp["unlinked_before_rclone"] = not target_tmp.exists()
        target_tmp.write_bytes(b"clean-rclone-bytes")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_rclone_copyto)
    dest = tmp_path / "downloads" / "recovered.bin"
    client.download_file("file-123", dest, remote_path="proj/recovered.bin")
    assert saw_clean_tmp["unlinked_before_rclone"] is True
    assert dest.read_bytes() == b"clean-rclone-bytes"


def test_sync_folder_permissions_rejects_malformed_email_domains(tmp_path: Path) -> None:
    conf_path = _write_rclone_conf(tmp_path / "rclone.conf")
    client = DriveClient(_make_config(tmp_path, rclone_conf=conf_path))

    malformed_emails = [
        "user@localhost",
        "user@bad..domain",
        "user@domain,com",
        "user@.com",
        "user@example.com.",
        ".user@example.com",
        "user.@example.com",
        "user@-bad.com",
        "user@bad-.com",
        "user@example.12",
    ]
    for bad_email in malformed_emails:
        with pytest.raises(DriveError) as exc_info:
            client.sync_folder_permissions("fld-root", [bad_email])
        assert exc_info.value.code == ErrorCode.INVALID_ARGS, f"Expected INVALID_ARGS for {bad_email!r}"


def test_parse_expiry_lowercase_z_and_dotted_oauth_redaction(tmp_path: Path) -> None:
    # Lowercase 'z' RFC3339Nano timestamp parses into UTC datetime
    parsed = drive_client_mod._parse_expiry("2026-12-05T12:00:00.123456789z")
    assert parsed == datetime(2026, 12, 5, 12, 0, 0, 123456, tzinfo=timezone.utc)

    conf_path = _write_rclone_conf(tmp_path / "rclone.conf")
    client = DriveClient(_make_config(tmp_path, rclone_conf=conf_path))
    past_z = (datetime.now(timezone.utc) - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%S.123456z")
    future_z = (datetime.now(timezone.utc) + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%S.123456z")
    assert client._is_token_expiring({"access_token": "ya29.token", "expiry": past_z}) is True
    assert client._is_token_expiring({"access_token": "ya29.token", "expiry": future_z}) is False

    # Dotted ya29. OAuth token fully redacted without swallowing trailing sentence period
    dotted_token = "ya29.a0AfB_byD.dotted.segment_12345"
    redacted = redact_secrets(f"Failed with {dotted_token}.")
    assert redacted == "Failed with ya29.***REDACTED***."
    assert "a0AfB_byD" not in redacted
    assert "dotted" not in redacted
    assert "segment_12345" not in redacted


def test_download_partial_content_length_raises_and_falls_back_cleanly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    conf_path = _write_rclone_conf(tmp_path / "rclone.conf")
    exe_path = tmp_path / "bin" / "rclone.exe"
    exe_path.parent.mkdir(parents=True, exist_ok=True)
    exe_path.write_bytes(b"stub")

    request_paths: list[str] = []

    class _PartialContentLengthHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:  # noqa: N802
            request_paths.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", "1000")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"PARTIAL_CONTENTL")
            self.wfile.flush()
            self.close_connection = True

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _PartialContentLengthHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        client = DriveClient(
            _make_config(tmp_path, rclone_conf=conf_path, rclone_exe=exe_path),
            drive_api_base=f"http://127.0.0.1:{port}/drive/v3",
        )

        # (a) When remote_path is omitted: must fail with NETWORK_ERROR and leave no truncated or temp files
        dest_no_fallback = tmp_path / "downloads" / "truncated.bin"
        with pytest.raises(DriveError) as exc_info:
            client.download_file("fid_cl", dest_no_fallback)
        assert exc_info.value.code == ErrorCode.NETWORK_ERROR
        assert not dest_no_fallback.exists()
        assert list(dest_no_fallback.parent.glob("*.tmp-*")) == []

        # (b) When remote_path is provided: must delete partial tmp_path, fall back to rclone copyto, and write complete file
        rclone_events: list[tuple[list[str], bool]] = []
        complete_bytes = b"COMPLETE_RCLONE_FALLBACK_PAYLOAD"

        def fake_rclone_copyto(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            assert kwargs["stdin"] is subprocess.DEVNULL
            target_tmp = Path(cmd[5])
            existed_before_rclone = target_tmp.exists()
            rclone_events.append((list(cmd), existed_before_rclone))
            target_tmp.write_bytes(complete_bytes)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setattr(subprocess, "run", fake_rclone_copyto)
        dest_fallback = tmp_path / "downloads" / "recovered_cl.bin"
        out = client.download_file("fid_cl", dest_fallback, remote_path="proj/recovered_cl.bin")

        assert out == dest_fallback
        assert len(rclone_events) == 1
        cmd, existed_before_rclone = rclone_events[0]
        assert existed_before_rclone is False
        assert cmd[3] == "copyto"
        assert cmd[4] == "gdrive_master:proj/recovered_cl.bin"
        assert dest_fallback.read_bytes() == complete_bytes
        assert list(dest_fallback.parent.glob("*.tmp-*")) == []
        assert len(request_paths) == 2
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_check_token_health_uses_bounded_probe_timeout_across_refresh(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert drive_client_mod.TOKEN_HEALTH_PROBE_TIMEOUT_SEC == 8.0

    # 1. OAuth HTTP refresh + /about probe receive min(timeout_sec, 8.0)
    conf_oauth = _write_rclone_conf(
        tmp_path / "oauth.conf",
        access_token="ya29.expired_access",
        refresh_token="1//0g_refresh",
        expiry_offset_sec=-10,
        client_id="cid-t",
        client_secret="csec-t",
    )

    def handler(rec: RecordedRequest) -> tuple[int, dict[str, str], bytes]:
        if rec.path == "/oauth2/token":
            return _json_resp(200, {"access_token": "ya29.fresh", "expires_in": 3600, "token_type": "Bearer"})
        if rec.path == "/drive/v3/about":
            return _json_resp(200, {"user": {"emailAddress": "m@example.com"}})
        return _json_resp(404, {"error": {"message": "not found"}})

    srv = _start_mock_server(handler)
    try:
        recorded_open_timeouts: list[float | None] = []
        client = DriveClient(
            _make_config(tmp_path, rclone_conf=conf_oauth),
            timeout_sec=30.0,
            drive_api_base=srv.drive_api_base,
            oauth_token_url=srv.oauth_token_url,
        )
        orig_opener = client._opener

        def spy_opener() -> Any:
            opener = orig_opener()
            orig_open = opener.open

            def wrapped_open(req: Any, *args: Any, **kwargs: Any) -> Any:
                recorded_open_timeouts.append(kwargs.get("timeout"))
                return orig_open(req, *args, **kwargs)

            opener.open = wrapped_open  # type: ignore[method-assign]
            return opener

        monkeypatch.setattr(client, "_opener", spy_opener)
        h1 = client.check_token_health()
        assert h1.valid is True
        assert recorded_open_timeouts == [8.0, 8.0]

        # Smaller client.timeout_sec (< 8.0) is respected
        recorded_open_timeouts.clear()
        client.timeout_sec = 3.0
        h2 = client.check_token_health()
        assert h2.valid is True
        assert recorded_open_timeouts == [3.0]
    finally:
        srv.close()

    # 2. rclone fallback refresh triggered inside check_token_health also uses probe timeout (8.0s)
    conf_rclone = _write_rclone_conf(
        tmp_path / "rclone.conf",
        access_token="ya29.expired_rclone",
        expiry_offset_sec=-10,
    )
    exe_path = tmp_path / "bin" / "rclone.exe"
    exe_path.parent.mkdir(parents=True, exist_ok=True)
    exe_path.write_bytes(b"stub")

    rclone_timeouts: list[float | None] = []

    def fake_rclone_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        rclone_timeouts.append(kwargs.get("timeout"))
        _write_rclone_conf(conf_rclone, access_token="ya29.refreshed_rclone", expiry_offset_sec=3600)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    srv2 = _start_mock_server(handler)
    try:
        monkeypatch.setattr(subprocess, "run", fake_rclone_run)
        client_rc = DriveClient(
            _make_config(tmp_path, rclone_conf=conf_rclone, rclone_exe=exe_path),
            timeout_sec=30.0,
            drive_api_base=srv2.drive_api_base,
        )
        h3 = client_rc.check_token_health()
        assert h3.valid is True
        assert rclone_timeouts == [8.0]
    finally:
        srv2.close()


def test_download_via_rclone_passes_custom_oauth_flags_and_redacts_secret(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    conf_path = _write_rclone_conf(tmp_path / "rclone.conf")
    exe_path = tmp_path / "bin" / "rclone.exe"
    exe_path.parent.mkdir(parents=True, exist_ok=True)
    exe_path.write_bytes(b"stub")

    cid = "custom-cid-789"
    csec = "GOCSPX-custom-csec-secret-789"
    client = DriveClient(
        _make_config(
            tmp_path,
            rclone_conf=conf_path,
            rclone_exe=exe_path,
            oauth_client=OAuthClientConfig(client_id=cid, client_secret=csec),
        )
    )

    seen_cmds: list[list[str]] = []

    def fake_ok_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen_cmds.append(list(cmd))
        Path(cmd[5]).write_bytes(b"rclone-custom-oauth-payload")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_ok_run)
    dest = tmp_path / "dl" / "custom.zip"
    client.download_file("", dest, remote_path="antigravity-sync/proj/ret.zip")
    assert dest.read_bytes() == b"rclone-custom-oauth-payload"
    assert len(seen_cmds) == 1
    cmd = seen_cmds[0]
    assert "--drive-client-id" in cmd
    assert cmd[cmd.index("--drive-client-id") + 1] == cid
    assert "--drive-client-secret" in cmd
    assert cmd[cmd.index("--drive-client-secret") + 1] == csec

    # Failure stderr echoing client_secret must be redacted in DriveError
    def fake_fail_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr=f"failed with secret {csec}")

    monkeypatch.setattr(subprocess, "run", fake_fail_run)
    with pytest.raises(DriveError) as exc_info:
        client.download_file("", tmp_path / "dl" / "fail.zip", remote_path="antigravity-sync/proj/ret.zip")
    assert exc_info.value.code == ErrorCode.RCLONE_ERROR
    assert csec not in exc_info.value.message
    assert csec not in json.dumps(exc_info.value.details)


def test_http_403_rate_limit_retries_while_permission_denied_fails_fast(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    conf_path = _write_rclone_conf(tmp_path / "rclone.conf")
    sleeps: list[float] = []
    monkeypatch.setattr(drive_client_mod.time, "sleep", lambda sec: sleeps.append(float(sec)))

    mode = {"case": "rate_limit_then_ok", "attempts": 0}

    def handler(_rec: RecordedRequest) -> tuple[int, dict[str, str], bytes]:
        mode["attempts"] += 1
        case = mode["case"]
        if case == "rate_limit_then_ok":
            if mode["attempts"] <= 2:
                return _json_resp(
                    403,
                    {
                        "error": {
                            "code": 403,
                            "message": (
                                "Quota exceeded for quota metric 'Queries' and limit "
                                "'Previous quota: Requests per minute' of service 'drive.googleapis.com' "
                                "for consumer 'project_number:202264815644'."
                            ),
                            "errors": [{"reason": "rateLimitExceeded", "domain": "usageLimits"}],
                        }
                    },
                )
            return _json_resp(200, {"files": []})
        if case == "permission_denied":
            return _json_resp(
                403,
                {
                    "error": {
                        "code": 403,
                        "message": "Permission denied",
                        "errors": [{"reason": "insufficientFilePermissions"}],
                    }
                },
            )
        if case == "storage_quota":
            return _json_resp(
                403,
                {
                    "error": {
                        "code": 403,
                        "message": "The user's Drive storage quota has been exceeded.",
                        "errors": [{"reason": "storageQuotaExceeded"}],
                    }
                },
            )
        return _json_resp(404, {"error": {"message": "not found"}})

    srv = _start_mock_server(handler)
    try:
        client = DriveClient(_make_config(tmp_path, rclone_conf=conf_path), drive_api_base=srv.drive_api_base)

        # 1. Transient 403 Query/RateLimit retries with exponential backoff and succeeds
        assert client.list_files("fld-1") == []
        assert mode["attempts"] == 3
        assert len(sleeps) == 2
        assert all(delay > 0 for delay in sleeps)

        # 2. Permission denied 403 fails immediately without sleep/retry
        mode["case"] = "permission_denied"
        mode["attempts"] = 0
        sleeps.clear()
        with pytest.raises(DriveError) as exc_perm:
            client.list_files("fld-1")
        assert exc_perm.value.code == ErrorCode.DRIVE_API_ERROR
        assert exc_perm.value.status_code == 403
        assert mode["attempts"] == 1
        assert sleeps == []

        # 3. storageQuotaExceeded 403 fails immediately without sleep/retry
        mode["case"] = "storage_quota"
        mode["attempts"] = 0
        sleeps.clear()
        with pytest.raises(DriveError) as exc_storage:
            client.list_files("fld-1")
        assert exc_storage.value.code == ErrorCode.DRIVE_API_ERROR
        assert exc_storage.value.status_code == 403
        assert mode["attempts"] == 1
        assert sleeps == []
    finally:
        srv.close()


def test_write_rclone_token_preserves_0600_and_bundled_rclone_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    conf_path = _write_rclone_conf(tmp_path / "secrets" / "rclone.conf")

    # 1. Verify 0o600 creation mode in os.open (and stat mode 0o600 on POSIX)
    import stat

    seen_open_modes: list[int] = []
    real_os_open = os.open

    def spy_os_open(path: str, flags: int, mode: int = 0o777) -> int:
        if ".tmp-" in str(path):
            seen_open_modes.append(mode)
        return real_os_open(path, flags, mode)

    monkeypatch.setattr(drive_client_mod.os, "open", spy_os_open)
    if os.name != "nt":
        os.chmod(conf_path, 0o644)

    client = DriveClient(_make_config(tmp_path, rclone_conf=conf_path))
    cp, tok = client._read_rclone_section()
    tok["access_token"] = "ya29.updated_mode_0600_token"
    client._write_rclone_token(cp, tok)

    assert seen_open_modes == [0o600]
    if os.name != "nt":
        assert stat.S_IMODE(conf_path.stat().st_mode) == 0o600

    # 2. Non-existent bin/rclone(.exe) falls back to system PATH rclone
    sys_bin = tmp_path / "sys_rclone_dir"
    sys_bin.mkdir()
    sys_exe = sys_bin / ("rclone.exe" if os.name == "nt" else "rclone")
    sys_exe.write_bytes(b"stub")
    if os.name != "nt":
        sys_exe.chmod(0o755)
    monkeypatch.setenv("PATH", str(sys_bin))

    fb_client = DriveClient(
        _make_config(
            tmp_path,
            rclone_conf=conf_path,
            rclone_exe=tmp_path / "nonexistent_checkout" / "bin" / "rclone.exe",
        )
    )
    assert fb_client._rclone_exe_path.resolve() == sys_exe.resolve()

    # 3. _upload_via_rclone with project_name=None and folder_id uses --drive-root-folder-id
    local_zip = tmp_path / "cap.zip"
    local_zip.write_bytes(b"PK\x03\x04test")
    captured_argv: list[list[str]] = []

    def fake_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        captured_argv.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    fb_client._upload_via_rclone(local_zip, None, "cap.zip", folder_id="fld-direct-123")
    assert len(captured_argv) == 1
    assert "--drive-root-folder-id" in captured_argv[0]
    idx = captured_argv[0].index("--drive-root-folder-id")
    assert captured_argv[0][idx + 1] == "fld-direct-123"
    assert captured_argv[0][-1] == "gdrive_master:cap.zip"

    # 4. Inherited permissions on project subfolders are skipped without DELETE (preventing HTTP 403)
    def inherited_handler(rec: RecordedRequest) -> tuple[int, dict[str, str], bytes]:
        if rec.path == "/drive/v3/files/fld-sub/permissions" and rec.method == "GET":
            assert "permissionDetails(inherited)" in rec.query.get("fields", [""])[0]
            return _json_resp(
                200,
                {
                    "permissions": [
                        {
                            "id": "p-inherited",
                            "type": "user",
                            "role": "writer",
                            "emailAddress": "inherited-parent@example.com",
                            "permissionDetails": [{"inherited": True}],
                        }
                    ]
                },
            )
        if rec.method == "DELETE":
            return _json_resp(403, {"error": {"message": "Cannot remove inherited permissions"}})
        return _json_resp(404, {"error": {"message": "not found"}})

    inh_srv = _start_mock_server(inherited_handler)
    try:
        inh_client = DriveClient(_make_config(tmp_path, rclone_conf=conf_path), drive_api_base=inh_srv.drive_api_base)
        inh_res = inh_client.sync_folder_permissions("fld-sub", [])
        assert inh_res.removed == []
        assert not any(r.method == "DELETE" for r in inh_srv.requests)
    finally:
        inh_srv.close()






