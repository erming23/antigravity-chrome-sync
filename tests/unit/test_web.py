"""Unit tests for the optional localhost web console (antigravity_chrome_sync.web)."""

from __future__ import annotations

import ast
import json
import shutil
import subprocess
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

    allowed_roots = {
        "__future__",
        "antigravity_chrome_sync",
        "configparser",
        "http",
        "inspect",
        "io",
        "json",
        "os",
        "pathlib",
        "secrets",
        "socket",
        "sys",
        "typing",
        "urllib",
        "webbrowser",
    }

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
