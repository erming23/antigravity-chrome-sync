"""Unit tests for the optional localhost web console (antigravity_chrome_sync.web)."""

from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import sys
import threading
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

import pytest

from antigravity_chrome_sync.config_store import load_config, load_state
from antigravity_chrome_sync.drive_client import DriveError, DriveFile, SyncPermsResult
from antigravity_chrome_sync.engine import HandoffEngine
from antigravity_chrome_sync.models import ErrorCode, LeaseState, TokenHealth, utc_now_iso
from antigravity_chrome_sync.orca_bridge import OrcaBridge
from antigravity_chrome_sync.prompt_gen import copy_to_clipboard, render_relay_prompt
from antigravity_chrome_sync.web import create_web_server, run_web_server


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return proc.stdout.strip()


def _init_git_repo(repo: Path) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Web Console Tester")
    _git(repo, "config", "user.email", "tester@example.com")
    (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "initial commit")
    return _git(repo, "rev-parse", "HEAD")


def _offline_orca() -> OrcaBridge:
    return OrcaBridge(
        runner=lambda cmd, timeout: subprocess.CompletedProcess(cmd, 1, '{"ok": false}', ""),
    )


@dataclass
class FakeDriveClient:
    storage_dir: Path
    files_by_folder: dict[str, list[DriveFile]] = field(default_factory=dict)
    moved_calls: list[tuple[str, str, str]] = field(default_factory=list)
    sync_perm_calls: list[tuple[str, list[str]]] = field(default_factory=list)
    upload_calls: list[tuple[str, str, str]] = field(default_factory=list)
    token_checks: int = 0
    fail_with_secret: str = ""
    _seq: int = 0

    def _next_id(self, prefix: str = "fid") -> str:
        self._seq += 1
        return f"{prefix}-{self._seq}"

    def check_token_health(self) -> TokenHealth:
        self.token_checks += 1
        if self.fail_with_secret:
            raise DriveError(ErrorCode.AUTH_ERROR, self.fail_with_secret)
        return TokenHealth(valid=True, checked_at=utc_now_iso(), error="")

    def _verify_folder_id(self, folder_id: str) -> bool:
        return folder_id.startswith("folder-")

    def _find_or_create_folder(self, name: str, parent_id: str) -> str:
        if self.fail_with_secret:
            raise DriveError(ErrorCode.AUTH_ERROR, self.fail_with_secret)
        return f"folder-{parent_id}-{name}"

    def ensure_project_folders(self, project_name: str) -> dict[str, str]:
        if self.fail_with_secret:
            raise DriveError(ErrorCode.AUTH_ERROR, self.fail_with_secret)
        return {
            "root_id": "folder-root",
            "project_id": f"folder-proj-{project_name}",
            "applied_id": f"folder-applied-{project_name}",
        }

    def list_files(self, folder_id: str, *, include_folders: bool = False) -> list[DriveFile]:
        return list(self.files_by_folder.get(folder_id, []))

    def upload_file(
        self,
        local_path: str | Path,
        folder_id: str,
        remote_name: str,
        project_name: str | None = None,
    ) -> DriveFile:
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        fid = self._next_id("up")
        dest = self.storage_dir / f"{fid}_{remote_name}"
        shutil.copy2(local_path, dest)
        df = DriveFile(
            id=fid,
            name=remote_name,
            modified_time=utc_now_iso(),
            size=dest.stat().st_size,
            parents=[folder_id],
        )
        self.files_by_folder.setdefault(folder_id, [])
        self.files_by_folder[folder_id] = [
            item for item in self.files_by_folder[folder_id] if item.name != remote_name
        ] + [df]
        self.upload_calls.append((folder_id, remote_name, str(dest)))
        return df

    def add_remote_return(self, folder_id: str, zip_path: Path, *, file_id: str = "ret-1") -> DriveFile:
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        dest = self.storage_dir / f"{file_id}_{zip_path.name}"
        shutil.copy2(zip_path, dest)
        df = DriveFile(
            id=file_id,
            name=zip_path.name,
            modified_time=utc_now_iso(),
            size=dest.stat().st_size,
            parents=[folder_id],
        )
        self.files_by_folder.setdefault(folder_id, []).append(df)
        return df

    def download_file(
        self,
        file_id: str,
        dest_path: str | Path,
        remote_path: str | None = None,
    ) -> Path:
        for match in self.storage_dir.glob(f"{file_id}_*"):
            dest = Path(dest_path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(match, dest)
            return dest
        raise FileNotFoundError(f"Missing fake file {file_id}")

    def move_to_applied(
        self,
        file_id: str,
        project_folder_id: str,
        applied_folder_id: str,
    ) -> dict[str, Any]:
        self.moved_calls.append((file_id, project_folder_id, applied_folder_id))
        items = self.files_by_folder.get(project_folder_id, [])
        moved = [f for f in items if f.id == file_id]
        self.files_by_folder[project_folder_id] = [f for f in items if f.id != file_id]
        self.files_by_folder.setdefault(applied_folder_id, []).extend(moved)
        return {"id": file_id, "parents": [applied_folder_id]}

    def sync_folder_permissions(self, folder_id: str, emails: list[str]) -> SyncPermsResult:
        self.sync_perm_calls.append((folder_id, list(emails)))
        return SyncPermsResult(
            folder_id=folder_id,
            added=list(emails),
            permission_ids={email.lower(): f"perm-{i}" for i, email in enumerate(emails, 1)},
        )


class _ConsoleHttpClient:
    """Direct loopback HTTP helper bypassing any ambient environment proxy."""

    def __init__(self, base_url: str, csrf_token: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.csrf_token = csrf_token
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        token: str | None = "USE_DEFAULT",
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        headers: dict[str, str] = {}
        body_bytes: bytes | None = None
        if json_body is not None:
            body_bytes = json.dumps(json_body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token == "USE_DEFAULT":
            if method.upper() == "POST":
                headers["X-ACSync-Token"] = self.csrf_token
        elif token is not None:
            headers["X-ACSync-Token"] = token
        if extra_headers:
            headers.update(extra_headers)

        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=body_bytes,
            headers=headers,
            method=method.upper(),
        )
        try:
            with self._opener.open(req, timeout=15.0) as resp:
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, hdrs, resp.read()
        except urllib.error.HTTPError as exc:
            hdrs = {k.lower(): v for k, v in exc.headers.items()}
            return exc.code, hdrs, exc.read()

    def get_json(self, path: str) -> tuple[int, dict[str, Any]]:
        status, _, raw = self.request("GET", path, token=None)
        return status, json.loads(raw.decode("utf-8"))

    def post_json(
        self,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        token: str | None = "USE_DEFAULT",
    ) -> tuple[int, dict[str, Any]]:
        status, _, raw = self.request(
            "POST",
            path,
            json_body={} if payload is None else payload,
            token=token,
        )
        return status, json.loads(raw.decode("utf-8"))


@pytest.fixture()
def running_console(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[tuple[_ConsoleHttpClient, FakeDriveClient, Path, str]]:
    data_dir = tmp_path / "runtime"
    repo_root = tmp_path / "app_root"
    repo_root.mkdir(parents=True, exist_ok=True)
    fake_drive = FakeDriveClient(tmp_path / "fake_drive")

    monkeypatch.setattr(HandoffEngine, "_get_drive_client", lambda self, cfg: fake_drive)
    monkeypatch.setattr(OrcaBridge, "is_available", lambda self: False)

    server, csrf_token = create_web_server(
        host="127.0.0.1",
        port=0,
        data_dir=data_dir,
        repo_root=repo_root,
    )
    actual_port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    client = _ConsoleHttpClient(f"http://127.0.0.1:{actual_port}", csrf_token)
    try:
        yield client, fake_drive, data_dir, csrf_token
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)


def test_web_module_stdlib_only_and_zero_asserts() -> None:
    web_file = Path(__file__).resolve().parents[2] / "src" / "antigravity_chrome_sync" / "web.py"
    tree = ast.parse(web_file.read_text(encoding="utf-8"), filename="web.py")

    allowed_roots = set(sys.stdlib_module_names) | {"__future__", "antigravity_chrome_sync"}

    for node in ast.walk(tree):
        assert not isinstance(node, ast.Assert), f"Forbidden assert statement at line {node.lineno}"
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".")[0]
                assert root_mod in allowed_roots, f"Non-stdlib import '{alias.name}' in web.py"
        elif isinstance(node, ast.ImportFrom) and node.module:
            root_mod = node.module.split(".")[0]
            assert root_mod in allowed_roots, f"Non-stdlib import '{node.module}' in web.py"


@pytest.mark.parametrize("bad_host", ["0.0.0.0", "192.168.1.20", "10.0.0.1", "*", ""])
def test_non_loopback_host_rejected(tmp_path: Path, bad_host: str) -> None:
    with pytest.raises(ValueError, match="loopback"):
        create_web_server(
            host=bad_host,
            port=0,
            data_dir=tmp_path / "runtime",
            repo_root=tmp_path / "root",
        )

    with pytest.raises(ValueError, match="loopback"):
        run_web_server(
            host=bad_host,
            port=0,
            open_browser=False,
            data_dir=tmp_path / "runtime",
            repo_root=tmp_path / "root",
        )


def test_get_console_html_and_status_endpoints(
    running_console: tuple[_ConsoleHttpClient, FakeDriveClient, Path, str],
) -> None:
    client, fake_drive, _, csrf_token = running_console

    status_code, headers, raw_html = client.request("GET", "/", token=None)
    html_text = raw_html.decode("utf-8")
    assert status_code == 200
    assert "text/html" in headers.get("content-type", "")
    assert csrf_token in html_text
    assert "acsync" in html_text
    assert "#F6F8FB" in html_text
    assert "#1D4ED8" in html_text
    assert "中文" in html_text

    # Fast load does NOT call check_token_health by default
    st_code, st_body = client.get_json("/api/status")
    assert st_code == 200
    assert st_body["ok"] is True
    assert fake_drive.token_checks == 0
    assert st_body["proxy_url"] == ""
    assert st_body["projects"] == []

    # Explicit ?check_token=1 verifies token health
    st_code2, st_body2 = client.get_json("/api/status?check_token=1")
    assert st_code2 == 200
    assert st_body2["ok"] is True
    assert fake_drive.token_checks == 1
    assert st_body2["token_health"]["valid"] is True


def test_csrf_protection_blocks_missing_or_wrong_token(
    running_console: tuple[_ConsoleHttpClient, FakeDriveClient, Path, str],
    tmp_path: Path,
) -> None:
    client, _, data_dir, _ = running_console
    proj_dir = tmp_path / "CsrfRepo"
    proj_dir.mkdir()

    # Missing X-ACSync-Token header
    code_missing, body_missing = client.post_json(
        "/api/projects/add",
        {"name": "CsrfRepo", "path": str(proj_dir)},
        token=None,
    )
    assert code_missing == 403
    assert body_missing["ok"] is False
    assert body_missing["code"] == "CSRF_FORBIDDEN"

    # Mismatched X-ACSync-Token header
    code_wrong, body_wrong = client.post_json(
        "/api/projects/add",
        {"name": "CsrfRepo", "path": str(proj_dir)},
        token="forged-wrong-token-value",
    )
    assert code_wrong == 403
    assert body_wrong["ok"] is False
    assert body_wrong["code"] == "CSRF_FORBIDDEN"

    # Verify nothing was persisted
    cfg = load_config(data_dir / "config.json")
    assert cfg.projects == []


def test_projects_accounts_settings_push_pull_merge_and_cleanup_workflow(
    running_console: tuple[_ConsoleHttpClient, FakeDriveClient, Path, str],
    tmp_path: Path,
) -> None:
    client, fake_drive, data_dir, _ = running_console

    repo = tmp_path / "RelayService"
    base_sha = _init_git_repo(repo)

    # 1. Add project
    code, add_proj = client.post_json(
        "/api/projects/add",
        {
            "name": "RelayService",
            "path": str(repo),
            "trigger_mode": "manual",
            "include_wip": False,
            "bundle_all_branches": False,
        },
    )
    assert code == 200
    assert add_proj["ok"] is True
    assert add_proj["project"]["name"] == "RelayService"
    assert add_proj["project"]["lease_state"] == LeaseState.LOCAL_ACTIVE.value

    # Toggle project settings
    code, toggled = client.post_json(
        "/api/projects/toggle",
        {
            "name": "RelayService",
            "include_wip": True,
            "bundle_all_branches": True,
        },
    )
    assert code == 200
    assert toggled["project"]["include_wip"] is True
    assert toggled["project"]["bundle_all_branches"] is True

    # 2. Add & sync sub-account whitelist
    code, acc_res = client.post_json(
        "/api/accounts/add",
        {"email": "GeminiSub@Example.com"},
    )
    assert code == 200
    assert acc_res["ok"] is True
    assert acc_res["account"]["email"] == "geminisub@example.com"

    code, sync_res = client.post_json(
        "/api/accounts/sync-perms",
        {"project_name": "RelayService"},
    )
    assert code == 200
    assert sync_res["ok"] is True
    assert fake_drive.sync_perm_calls[-1] == ("folder-proj-RelayService", ["geminisub@example.com"])

    # 3. Update settings & reject malformed proxy URL
    bad_code, bad_settings = client.post_json(
        "/api/settings",
        {"proxy_url": "ftp://unsupported-proxy:21"},
    )
    assert bad_code == 400
    assert bad_settings["ok"] is False
    assert bad_settings["code"] == ErrorCode.CONFIG_ERROR.value

    ok_code, ok_settings = client.post_json(
        "/api/settings",
        {
            "proxy_url": "http://127.0.0.1:7890",
            "drive_root_folder": "custom-relay-root",
            "poll_interval_sec": 45,
        },
    )
    assert ok_code == 200
    assert ok_settings["ok"] is True
    assert ok_settings["proxy_url"] == "http://127.0.0.1:7890"
    assert ok_settings["drive_root_folder"] == "custom-relay-root"
    assert ok_settings["poll_interval_sec"] == 45

    persisted_cfg = load_config(data_dir / "config.json")
    assert persisted_cfg.proxy_url == "http://127.0.0.1:7890"
    assert persisted_cfg.drive_root_folder == "custom-relay-root"
    assert persisted_cfg.daemon.poll_interval_sec == 45
    assert len(persisted_cfg.projects) == 1
    assert len(persisted_cfg.accounts) == 1

    # 4. Push capsule -> uploads zip, updates lease, returns relay prompt
    push_code, push_res = client.post_json(
        "/api/push",
        {
            "project": "RelayService",
            "note": "Implement VALUE = 2 in app.py",
            "include_wip": False,
        },
    )
    assert push_code == 200
    assert push_res["ok"] is True
    assert push_res["base_commit"] == base_sha
    assert push_res["lease_state"] == LeaseState.CLOUD_IN_PROGRESS.value
    assert "RelayService-latest.zip" in push_res["prompt"]
    assert "custom-relay-root/RelayService/" in push_res["prompt"]
    assert "Implement VALUE = 2 in app.py" in push_res["prompt"]
    assert len(fake_drive.upload_calls) == 1

    # 5. Simulate Web Gemini return bundle -> pull lands pending worktree
    pushed_zip = Path(fake_drive.upload_calls[0][2])
    stage_dir = tmp_path / "cloud_stage"
    with zipfile.ZipFile(pushed_zip, "r") as zf:
        zf.extract("repo.bundle", stage_dir)
    cloud_clone = tmp_path / "cloud_clone"
    subprocess.run(
        ["git", "clone", str(stage_dir / "repo.bundle"), str(cloud_clone)],
        check=True,
        capture_output=True,
    )
    _git(cloud_clone, "config", "user.name", "Cloud Gemini")
    _git(cloud_clone, "config", "user.email", "cloud@example.com")
    (cloud_clone / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
    _git(cloud_clone, "add", "app.py")
    _git(cloud_clone, "commit", "-m", "feat: update VALUE to 2")
    ret_bundle = tmp_path / "return.bundle"
    _git(cloud_clone, "bundle", "create", str(ret_bundle), "HEAD")

    ret_zip = tmp_path / "RelayService-from-gemini-20261206-090000.zip"
    with zipfile.ZipFile(ret_zip, "w") as zf:
        zf.write(ret_bundle, arcname="return.bundle")
    fake_drive.add_remote_return("folder-proj-RelayService", ret_zip, file_id="ret-cloud-1")

    pull_code, pull_res = client.post_json(
        "/api/pull",
        {"project": "RelayService", "dry_run": False},
    )
    assert pull_code == 200
    assert pull_res["ok"] is True
    assert len(pull_res["applied"]) == 1
    wt_path = pull_res["applied"][0]["worktree"]["path"]
    assert pull_res["projects"]["RelayService"]["lease_state"] == LeaseState.PENDING_REVIEW.value

    persisted_state = load_state(data_dir / "state.json")
    assert persisted_state.projects["RelayService"].lease_state == LeaseState.PENDING_REVIEW
    assert len(persisted_state.projects["RelayService"].pending_worktrees) == 1

    # 6. Merge return worktree cleanly with cleanup=True -> back to LOCAL_ACTIVE
    merge_code, merge_res = client.post_json(
        "/api/merge",
        {
            "project": "RelayService",
            "worktree": wt_path,
            "target_branch": "main",
            "cleanup": True,
        },
    )
    assert merge_code == 200
    assert merge_res["ok"] is True
    assert merge_res["lease_state"] == LeaseState.LOCAL_ACTIVE.value
    assert merge_res["cleaned_up"] is True
    assert (repo / "app.py").read_text(encoding="utf-8") == "VALUE = 2\n"
    assert not Path(wt_path).exists()

    # 7. Cleanup endpoint on a second unmerged return archive
    (cloud_clone / "app.py").write_text("VALUE = 3\n", encoding="utf-8")
    _git(cloud_clone, "add", "app.py")
    _git(cloud_clone, "commit", "-m", "feat: experimental 3")
    ret_bundle2 = tmp_path / "return2.bundle"
    _git(cloud_clone, "bundle", "create", str(ret_bundle2), "HEAD")
    ret_zip2 = tmp_path / "RelayService-from-gemini-20261206-091500.zip"
    with zipfile.ZipFile(ret_zip2, "w") as zf:
        zf.write(ret_bundle2, arcname="return.bundle")
    fake_drive.add_remote_return("folder-proj-RelayService", ret_zip2, file_id="ret-cloud-2")

    _, pull_res2 = client.post_json("/api/pull", {"project": "RelayService"})
    wt_path2 = pull_res2["applied"][0]["worktree"]["path"]

    clean_code, clean_res = client.post_json(
        "/api/cleanup-worktree",
        {"project": "RelayService", "worktree": wt_path2, "delete_branch": True},
    )
    assert clean_code == 200
    assert clean_res["ok"] is True
    assert clean_res["lease_state"] == LeaseState.LOCAL_ACTIVE.value
    assert not Path(wt_path2).exists()

    # 8. Remove account & project cleanly
    rem_acc_code, rem_acc = client.post_json(
        "/api/accounts/remove",
        {"email": "geminisub@example.com"},
    )
    assert rem_acc_code == 200
    assert rem_acc["accounts"] == []

    rem_proj_code, rem_proj = client.post_json(
        "/api/projects/remove",
        {"name": "RelayService"},
    )
    assert rem_proj_code == 200
    assert rem_proj["projects_count"] == 0


def test_daemon_endpoints_and_secret_redaction(
    running_console: tuple[_ConsoleHttpClient, FakeDriveClient, Path, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, fake_drive, _, _ = running_console

    monkeypatch.setattr(
        "antigravity_chrome_sync.web.start_daemon",
        lambda data_dir, *, config_path=None, interval_sec=None, repo_root=None: {
            "running": True,
            "started": True,
            "pid": 42424,
            "poll_interval_sec": interval_sec or 30,
        },
    )
    monkeypatch.setattr(
        "antigravity_chrome_sync.web.stop_daemon",
        lambda data_dir, *, config_path=None, repo_root=None: {
            "running": False,
            "stopped": True,
            "pid": 0,
        },
    )

    start_code, start_res = client.post_json("/api/daemon/start", {"interval_sec": 20})
    assert start_code == 200
    assert start_res["ok"] is True
    assert start_res["running"] is True
    assert start_res["pid"] == 42424

    stop_code, stop_res = client.post_json("/api/daemon/stop", {})
    assert stop_code == 200
    assert stop_res["ok"] is True
    assert stop_res["running"] is False

    # Error messages must scrub OAuth tokens via redact_secrets
    fake_drive.fail_with_secret = "OAuth failed with Bearer ya29.a0AfH6SMBxSecretTokenValue123456"
    sync_code, sync_err = client.post_json("/api/accounts/sync-perms", {})
    assert sync_code == 401
    assert sync_err["ok"] is False
    assert "ya29.a0AfH6SMBxSecretTokenValue123456" not in json.dumps(sync_err)
    assert "REDACTED" in sync_err["message"]


def test_run_web_server_banner_and_keyboard_interrupt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    opened_urls: list[str] = []
    monkeypatch.setattr("webbrowser.open", lambda url: opened_urls.append(url) or True)

    def _interrupt_serve_forever(self: Any) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(
        "http.server.ThreadingHTTPServer.serve_forever",
        _interrupt_serve_forever,
    )

    rc = run_web_server(
        host="127.0.0.1",
        port=0,
        open_browser=True,
        data_dir=tmp_path / "runtime",
        repo_root=tmp_path / "root",
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert "[WEB] Optional local console listening on http://127.0.0.1:" in captured.out
    assert "(Press Ctrl+C to stop)" in captured.out
    assert len(opened_urls) == 1
    assert opened_urls[0].startswith("http://127.0.0.1:")


def test_dns_rebinding_host_origin_sec_fetch_site_csp_and_oss_ui_polish(
    running_console: tuple[_ConsoleHttpClient, FakeDriveClient, Path, str],
) -> None:
    client, _, _, _ = running_console
    port_str = client.base_url.rsplit(":", 1)[-1]

    # 1. HTML CSP, neutral placeholder, poll min="1", aria-labels, and navigator.language detection
    st_html, hdrs_html, raw_html = client.request("GET", "/", token=None)
    html_text = raw_html.decode("utf-8")
    assert st_html == 200
    csp = hdrs_html.get("content-security-policy", "")
    assert "default-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert 'placeholder="/path/to/my-webapp"' in html_text
    assert "CODE_LEARN" not in html_text
    assert 'id="inp-poll-interval" class="mono" min="1"' in html_text
    assert 'id="inp-account-email"' in html_text and 'aria-label=' in html_text
    assert "navigator.language" in html_text
    assert "js-push-note\" aria-label=" in html_text
    assert "js-wt-target\" aria-label=" in html_text

    # 2. DNS Rebinding: forged Host header rejected on both GET / and GET /api/status and POST /api/*
    for bad_host in (f"evil.rebind.attacker:{port_str}", "evil.com", "127.0.0.1:9", ""):
        c_root, _, raw_root = client.request(
            "GET", "/", token=None, extra_headers={"Host": bad_host}
        )
        assert c_root == 403
        assert json.loads(raw_root.decode("utf-8"))["code"] == "HOST_FORBIDDEN"

        c_api, _, raw_api = client.request(
            "GET", "/api/status", token=None, extra_headers={"Host": bad_host}
        )
        assert c_api == 403
        assert json.loads(raw_api.decode("utf-8"))["code"] == "HOST_FORBIDDEN"

        c_post, _, raw_post = client.request(
            "POST", "/api/pull", json_body={}, extra_headers={"Host": bad_host}
        )
        assert c_post == 403
        assert json.loads(raw_post.decode("utf-8"))["code"] == "HOST_FORBIDDEN"

    # 3. Sec-Fetch-Site: cross-site rejected on /api/* and POST
    c_sfs_get, _, raw_sfs_get = client.request(
        "GET", "/api/status", token=None, extra_headers={"Sec-Fetch-Site": "cross-site"}
    )
    assert c_sfs_get == 403
    assert json.loads(raw_sfs_get.decode("utf-8"))["code"] == "ORIGIN_FORBIDDEN"

    c_sfs_post, _, raw_sfs_post = client.request(
        "POST", "/api/pull", json_body={}, extra_headers={"Sec-Fetch-Site": "cross-site"}
    )
    assert c_sfs_post == 403
    assert json.loads(raw_sfs_post.decode("utf-8"))["code"] == "ORIGIN_FORBIDDEN"

    # 4. Bad Origin rejected; matching loopback Origin succeeds
    for bad_origin in ("https://evil.example", "http://127.0.0.1:9", f"https://127.0.0.1:{port_str}", "null"):
        c_org_g, _, raw_org_g = client.request(
            "GET", "/api/status", token=None, extra_headers={"Origin": bad_origin}
        )
        assert c_org_g == 403
        assert json.loads(raw_org_g.decode("utf-8"))["code"] == "ORIGIN_FORBIDDEN"

        c_org_p, _, raw_org_p = client.request(
            "POST", "/api/pull", json_body={}, extra_headers={"Origin": bad_origin}
        )
        assert c_org_p == 403
        assert json.loads(raw_org_p.decode("utf-8"))["code"] == "ORIGIN_FORBIDDEN"

    c_ok, _, raw_ok = client.request(
        "POST",
        "/api/pull",
        json_body={"dry_run": True},
        extra_headers={
            "Host": f"localhost:{port_str}",
            "Origin": f"http://localhost:{port_str}",
            "Sec-Fetch-Site": "same-origin",
        },
    )
    assert c_ok == 200
    assert json.loads(raw_ok.decode("utf-8"))["ok"] is True


def test_windows_utf16le_clipboard_linux_wayland_and_snapshot_prompt_rendering(
    running_console: tuple[_ConsoleHttpClient, FakeDriveClient, Path, str],
    tmp_path: Path,
) -> None:
    # 1. Windows UTF-16LE BOM clipboard encoding prevents mojibake in clip.exe
    captured_calls: list[tuple[list[str], bytes]] = []

    def _fake_run(cmd: list[str], *, input: bytes = b"", **kwargs: Any) -> subprocess.CompletedProcess[bytes]:  # noqa: A002
        captured_calls.append((list(cmd), input))
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr("antigravity_chrome_sync.prompt_gen.os.name", "nt")
        mp.setattr("antigravity_chrome_sync.prompt_gen.sys.platform", "win32")
        mp.setattr("antigravity_chrome_sync.prompt_gen.subprocess.run", _fake_run)

        zh_text = "接力任务：修复中文剪贴板乱码 🚀"
        assert copy_to_clipboard(zh_text) is True
        assert len(captured_calls) == 1
        assert captured_calls[0][0] == ["clip"]
        assert captured_calls[0][1] == b"\xff\xfe" + zh_text.encode("utf-16-le")

    # 2. Linux clipboard command selection honors WAYLAND_DISPLAY and falls back to xclip -> xsel
    captured_linux: list[list[str]] = []

    def _fake_linux_run(cmd: list[str], *, input: bytes = b"", **kwargs: Any) -> subprocess.CompletedProcess[bytes]:  # noqa: A002
        captured_linux.append(list(cmd))
        rc = 0 if cmd[0] == "xsel" else 1
        return subprocess.CompletedProcess(cmd, rc, b"", b"")

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr("antigravity_chrome_sync.prompt_gen.os.name", "posix")
        mp.setattr("antigravity_chrome_sync.prompt_gen.sys.platform", "linux")
        mp.delenv("WAYLAND_DISPLAY", raising=False)
        mp.setattr("antigravity_chrome_sync.prompt_gen.subprocess.run", _fake_linux_run)
        assert copy_to_clipboard("hello") is True
        assert captured_linux == [
            ["xclip", "-selection", "clipboard"],
            ["xsel", "--clipboard", "--input"],
        ]

        captured_linux.clear()
        mp.setenv("WAYLAND_DISPLAY", "wayland-0")
        assert copy_to_clipboard("hello") is True
        assert captured_linux[0] == ["wl-copy"]

    # 3. Snapshot mode prompt rendering (direct & via /api/prompt) omits git clone / git bundle create
    zh_snap = render_relay_prompt(
        project_name="PlainNotes",
        drive_root_folder="antigravity-sync",
        task="更新架构说明",
        lang="zh",
        mode="snapshot",
    )
    assert "PlainNotes" in zh_snap
    assert "更新架构说明" in zh_snap
    assert "git clone" not in zh_snap
    assert "git bundle create" not in zh_snap

    en_snap = render_relay_prompt(
        project_name="PlainNotes",
        drive_root_folder="antigravity-sync",
        task="Update docs",
        lang="en",
        mode="snapshot",
    )
    assert "PlainNotes" in en_snap
    assert "Update docs" in en_snap
    assert "git clone" not in en_snap
    assert "git bundle create" not in en_snap

    client, _, _, _ = running_console
    plain_dir = tmp_path / "PlainWebProj"
    plain_dir.mkdir()
    (plain_dir / "readme.md").write_text("# Doc\n", encoding="utf-8")
    add_code, _ = client.post_json(
        "/api/projects/add",
        {"name": "PlainWebProj", "path": str(plain_dir)},
    )
    assert add_code == 200
    pr_code, pr_body = client.post_json(
        "/api/prompt",
        {"project": "PlainWebProj", "note": "Review markdown", "lang": "en"},
    )
    assert pr_code == 200
    assert "git clone" not in pr_body["prompt"]
    assert "git bundle create" not in pr_body["prompt"]
    assert "Review markdown" in pr_body["prompt"]


def test_beginner_friendly_onboarding_login_and_hidden_custom_oauth(
    running_console: tuple[_ConsoleHttpClient, FakeDriveClient, Path, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, _, data_dir, _ = running_console

    # 1. Before Google Drive sign-in, credentials_configured is False and home HTML has no scary OAuth jargon
    st0_code, st0 = client.get_json("/api/status")
    assert st0_code == 200
    assert st0["credentials_configured"] is False
    assert st0["custom_oauth_configured"] is False

    _, _, raw_html = client.request("GET", "/", token=None)
    html_text = raw_html.decode("utf-8")
    assert "Google Drive OAuth 凭证" not in html_text
    assert 'id="onboarding-card"' in html_text
    assert 'id="btn-drive-login"' in html_text
    assert '<details class="adv-oauth-details" id="adv-oauth-details">' in html_text

    # 2. One-click /api/auth/login saves proxy, installs rclone if missing, and marks credentials ready
    fake_bin = data_dir / "bin" / ("rclone.exe" if os.name == "nt" else "rclone")

    def _fake_install(*, data_dir: Path, proxy_url: str = "", version: str = "latest", force: bool = False) -> dict:
        fake_bin.parent.mkdir(parents=True, exist_ok=True)
        fake_bin.write_bytes(b"fake-rclone")
        return {"installed": True, "already_present": False, "rclone_exe": str(fake_bin), "version": "rclone v1.76.0"}

    def _fake_auth(argv: list[str] | None = None, *, repo_root: Path | None = None) -> tuple[int, None]:
        rconf = data_dir / "secrets" / "rclone.conf"
        rconf.parent.mkdir(parents=True, exist_ok=True)
        rconf.write_text("[gdrive_master]\ntype = drive\ntoken = {\"access_token\":\"tok\"}\n", encoding="utf-8")
        return 0, None

    monkeypatch.setattr("antigravity_chrome_sync.rclone_installer.install_managed_rclone", _fake_install)
    monkeypatch.setattr("antigravity_chrome_sync.doctor._resolve_rclone_exe", lambda *a, **kw: None)
    monkeypatch.setattr("antigravity_chrome_sync.auth.run_auth_flow", _fake_auth)

    login_code, login_res = client.post_json("/api/auth/login", {"proxy_url": "http://127.0.0.1:7890"})
    assert login_code == 200
    assert login_res["authorized"] is True
    assert login_res["credentials_configured"] is True

    st1_code, st1 = client.get_json("/api/status")
    assert st1_code == 200
    assert st1["credentials_configured"] is True
    assert st1["proxy_url"] == "http://127.0.0.1:7890"
    assert st1["token_health"]["valid"] is True

    # 3. Advanced optional OAuth saves cleanly and NEVER leaks client_secret in /api/status
    set_code, set_res = client.post_json(
        "/api/settings",
        {
            "proxy_url": "http://127.0.0.1:7890",
            "drive_root_folder": "antigravity-sync",
            "poll_interval_sec": 30,
            "client_id": "custom-cid.apps.googleusercontent.com",
            "client_secret": "GOCSPX-SuperSecretValue123456",
        },
    )
    assert set_code == 200
    assert set_res["custom_oauth_configured"] is True

    _, st2 = client.get_json("/api/status")
    assert st2["custom_oauth_configured"] is True
    assert st2["oauth_client_id"] == "custom-cid.apps.googleusercontent.com"
    assert "GOCSPX-SuperSecretValue123456" not in json.dumps(st2)


def test_async_drive_login_polling_bare_proxy_normalization_and_cancel(
    running_console: tuple[_ConsoleHttpClient, FakeDriveClient, Path, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import time

    client, _, data_dir, _ = running_console
    fake_bin = data_dir / "bin" / ("rclone.exe" if os.name == "nt" else "rclone")
    fake_bin.parent.mkdir(parents=True, exist_ok=True)
    fake_bin.write_bytes(b"fake-rclone")

    monkeypatch.setattr("antigravity_chrome_sync.web.detect_system_proxy", lambda: "http://127.0.0.1:7890")
    monkeypatch.setattr("antigravity_chrome_sync.doctor._resolve_rclone_exe", lambda *a, **kw: fake_bin)

    st_init_code, st_init = client.get_json("/api/status")
    assert st_init_code == 200
    assert st_init["detected_system_proxy"] == "http://127.0.0.1:7890"
    assert st_init["auth_job"]["running"] is False

    # 1. Start async login that blocks until cancelled -> /api/auth/cancel aborts cleanly
    started_ev = threading.Event()

    def _blocking_auth(
        argv: list[str] | None = None,
        *,
        repo_root: Path | None = None,
        cancel_event: threading.Event | None = None,
        timeout_sec: float | None = None,
        on_auth_url: Any = None,
        on_callback_received: Any = None,
        out_stream: Any = None,
        err_stream: Any = None,
    ) -> tuple[int, ErrorCode | None]:
        if callable(on_auth_url):
            on_auth_url("http://127.0.0.1:53682/auth?state=test123")
        started_ev.set()
        if cancel_event is not None:
            cancel_event.wait(timeout=5.0)
        return 1, ErrorCode.AUTH_ERROR

    monkeypatch.setattr("antigravity_chrome_sync.auth.run_auth_flow", _blocking_auth)

    # Bare host:port "127.0.0.1:7890" is normalized to "http://127.0.0.1:7890"
    c_start, r_start = client.post_json(
        "/api/auth/login",
        {"proxy_url": "127.0.0.1:7890", "async": True},
    )
    assert c_start == 200
    assert r_start["started"] is True
    assert started_ev.wait(timeout=3.0)

    _, st_running = client.get_json("/api/status")
    assert st_running["proxy_url"] == "http://127.0.0.1:7890"
    assert st_running["auth_job"]["running"] is True
    assert st_running["auth_job"]["auth_url"] == "http://127.0.0.1:53682/auth?state=test123"

    c_cancel, r_cancel = client.post_json("/api/auth/cancel", {})
    assert c_cancel == 200
    assert r_cancel["cancelled"] is True
    assert r_cancel["auth_job"]["running"] is False
    assert r_cancel["auth_job"]["phase"] == "cancelled"

    # 2. Subsequent async login completes and flips credentials_configured + auth_job.phase == "succeeded"
    def _succeeding_auth(
        argv: list[str] | None = None,
        *,
        repo_root: Path | None = None,
        cancel_event: threading.Event | None = None,
        timeout_sec: float | None = None,
        on_auth_url: Any = None,
        on_callback_received: Any = None,
        out_stream: Any = None,
        err_stream: Any = None,
    ) -> tuple[int, ErrorCode | None]:
        if callable(on_callback_received):
            on_callback_received()
        rconf = data_dir / "secrets" / "rclone.conf"
        rconf.parent.mkdir(parents=True, exist_ok=True)
        rconf.write_text("[gdrive_master]\ntype = drive\ntoken = {\"access_token\":\"tok2\"}\n", encoding="utf-8")
        return 0, None

    monkeypatch.setattr("antigravity_chrome_sync.auth.run_auth_flow", _succeeding_auth)
    c_ok, r_ok = client.post_json("/api/auth/login", {"proxy_url": "http://127.0.0.1:7890", "async": True})
    assert c_ok == 200
    job_id = r_ok["auth_job"]["job_id"]

    deadline = time.monotonic() + 5.0
    final_status: dict[str, Any] = {}
    while time.monotonic() < deadline:
        _, final_status = client.get_json("/api/status")
        if (
            not final_status["auth_job"]["running"]
            and final_status["auth_job"]["job_id"] == job_id
            and final_status["auth_job"]["phase"] == "succeeded"
            and final_status["credentials_configured"] is True
            and final_status["token_health"]["valid"] is True
        ):
            break
        time.sleep(0.05)

    assert final_status["auth_job"]["phase"] == "succeeded"
    assert final_status["credentials_configured"] is True
    assert final_status["token_health"]["valid"] is True
