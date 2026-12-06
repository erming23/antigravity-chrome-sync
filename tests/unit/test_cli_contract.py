"""Unit and subprocess contract tests for antigravity_chrome_sync.cli and M4 integration fixes."""

from __future__ import annotations

import ast
import configparser
import io
import json
import os
import subprocess
import sys
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

import pytest

import antigravity_chrome_sync.cli as cli_mod
from antigravity_chrome_sync.config_store import load_config, load_state, save_config, save_state
from antigravity_chrome_sync.drive_client import DriveError, DriveFile, SyncPermsResult
from antigravity_chrome_sync.engine import HandoffEngine
from antigravity_chrome_sync.git_capsule import build_capsule
from antigravity_chrome_sync.models import (
    AppState,
    Config,
    ErrorCode,
    LeaseState,
    OAuthClientConfig,
    ProjectRuntimeState,
    TokenHealth,
    utc_now_iso,
)
from antigravity_chrome_sync.orca_bridge import OrcaBridge
from antigravity_chrome_sync.proxy_env import build_urllib_proxy_handler

REPO_ROOT = Path(__file__).resolve().parents[2]
HANDOFFCTL = REPO_ROOT / "scripts" / "acsync.py"


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        stdin=subprocess.DEVNULL,
        check=True,
    )
    return proc.stdout.strip()


def _init_repo(repo: Path, files: dict[str, str] | None = None) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")
    for rel, content in (files or {"app.py": "print('v1')\n"}).items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8", newline="\n")
        _git(repo, "add", rel)
    _git(repo, "commit", "-m", "init")
    return _git(repo, "rev-parse", "HEAD")


def _run_subprocess_cli(
    args: list[str],
    *,
    env: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any], str, str]:
    proc = subprocess.run(
        [sys.executable, str(HANDOFFCTL), *args],
        cwd=str(REPO_ROOT),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
    )
    stdout_text = proc.stdout.decode("utf-8")
    stderr_text = proc.stderr.decode("utf-8")
    lines = [ln for ln in stdout_text.strip().splitlines() if ln.strip()]
    assert len(lines) == 1, f"Expected single JSON line on stdout, got: {stdout_text!r}"
    assert "Traceback" not in stdout_text
    assert "Traceback" not in stderr_text
    payload = json.loads(lines[0])
    return proc.returncode, payload, stdout_text, stderr_text


def _run_inproc_cli(
    argv: list[str],
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[int, dict[str, Any], str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out_buf)
    monkeypatch.setattr(sys, "stderr", err_buf)
    rc = cli_mod.main(argv)
    lines = [ln for ln in out_buf.getvalue().strip().splitlines() if ln.strip()]
    assert len(lines) == 1, f"Expected single JSON line, got: {out_buf.getvalue()!r}"
    return rc, json.loads(lines[0]), err_buf.getvalue()


def test_cli_and_handoffctl_stdlib_only_and_zero_asserts() -> None:
    allowed_roots = set(sys.stdlib_module_names) | {"antigravity_chrome_sync"}
    pkg_dir = REPO_ROOT / "src" / "antigravity_chrome_sync"
    checked_paths = (
        pkg_dir / "__init__.py",
        pkg_dir / "__main__.py",
        pkg_dir / "auth.py",
        pkg_dir / "daemon.py",
        pkg_dir / "doctor.py",
        pkg_dir / "drive_client.py",
        pkg_dir / "orca_bridge.py",
        pkg_dir / "cli.py",
        HANDOFFCTL,
    )
    for path in checked_paths:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            assert not isinstance(node, ast.Assert), f"assert found in {path}:{node.lineno}"
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".", 1)[0] in allowed_roots
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".", 1)[0] in allowed_roots


def test_subprocess_utf8_hostile_codepage_and_global_flag_positions(tmp_path: Path) -> None:
    data_dir = tmp_path / "data_cli"
    env_dir = tmp_path / "env_data_ignored"
    repo = tmp_path / "中文仓库"
    _init_repo(repo)

    env = os.environ.copy()
    env.pop("PYTHONUTF8", None)
    env["PYTHONIOENCODING"] = ""
    env["HANDOFF_DATA_DIR"] = str(env_dir)

    # Global flags BEFORE subcommand; --data-dir overrides HANDOFF_DATA_DIR
    rc, p_add, _, stderr_add = _run_subprocess_cli(
        ["--data-dir", str(data_dir), "projects", "add", "--name", "中文项目", "--path", str(repo), "--json"],
        env=env,
    )
    assert rc == 0
    assert p_add["ok"] is True
    assert p_add["command"] == "projects add"
    assert (data_dir / "config.json").is_file()
    assert not env_dir.exists()
    assert all(json.loads(line)["component"] == "cli" for line in stderr_add.strip().splitlines() if line.strip())

    # Global flags AFTER subcommand
    rc2, p_list, _, _ = _run_subprocess_cli(
        ["projects", "list", "--data-dir", str(data_dir), "--json"],
        env=env,
    )
    assert rc2 == 0
    assert p_list["command"] == "projects list"
    assert p_list["data"]["projects"][0]["name"] == "中文项目"

    # Toggle with valid and invalid booleans
    rc3, p_tog, _, _ = _run_subprocess_cli(
        ["projects", "toggle", "--name", "中文项目", "--enabled", "false", "--data-dir", str(data_dir), "--json"],
        env=env,
    )
    assert rc3 == 0
    assert p_tog["data"]["project"]["enabled"] is False

    rc4, p_bad_bool, _, _ = _run_subprocess_cli(
        ["projects", "toggle", "--name", "中文项目", "--enabled", "maybe", "--data-dir", str(data_dir), "--json"],
        env=env,
    )
    assert rc4 == 2
    assert p_bad_bool["ok"] is False
    assert p_bad_bool["code"] == "INVALID_ARGUMENT"


def test_subprocess_arg_errors_and_daemon_interval_validation(tmp_path: Path) -> None:
    data_dir = tmp_path / "daemon_arg_test"

    for bad_interval in ("0", "-5"):
        rc, payload, _, _ = _run_subprocess_cli(
            ["--data-dir", str(data_dir), "daemon", "start", "--interval", bad_interval, "--json"]
        )
        assert rc != 0
        assert payload["ok"] is False
        assert payload["command"] == "daemon start"
        assert payload["code"] == "INVALID_ARGUMENT"
        assert not (data_dir / "daemon.json").exists()

    for bad_args in (
        ["--data-dir", str(data_dir), "unknown-cmd", "--json"],
        ["--data-dir", str(data_dir), "projects", "add", "--json"],
        ["--data-dir", str(data_dir), "status", "--unknown-flag", "--json"],
    ):
        rc, payload, _, _ = _run_subprocess_cli(bad_args)
        assert rc == 2
        assert payload["ok"] is False
        assert payload["code"] == "INVALID_ARGUMENT"


def test_all_16_subcommands_contract_inproc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data_dir = tmp_path / "rt16"
    repo = tmp_path / "repo16"
    _init_repo(repo, files={"main.py": "v1\n"})
    drive_dir = tmp_path / "fake_drive_files"

    class _FakeDrive:
        def __init__(self) -> None:
            self.files: dict[str, list[DriveFile]] = {}
            self.seq = 0
            self.blobs: dict[str, bytes] = {}
            self.moved: list[tuple[str, str, str]] = []

        def check_token_health(self) -> TokenHealth:
            return TokenHealth(valid=True, checked_at=utc_now_iso(), error="")

        def ensure_project_folders(self, project_name: str) -> dict[str, str]:
            return {
                "root_id": "fld-root",
                "project_id": f"fld-{project_name}",
                "applied_id": f"fld-{project_name}-applied",
            }

        def _verify_folder_id(self, folder_id: str) -> bool:
            return True

        def _find_or_create_folder(self, name: str, parent_id: str) -> str:
            return f"fld-{name}"

        def sync_folder_permissions(self, folder_id: str, emails: list[str]) -> SyncPermsResult:
            return SyncPermsResult(
                folder_id=folder_id,
                added=list(emails),
                permission_ids={e.lower(): f"perm-{e}" for e in emails},
            )

        def upload_file(self, local_path: Path, folder_id: str, remote_name: str, project_name: str | None = None) -> DriveFile:
            self.seq += 1
            fid = f"up-{self.seq}"
            raw = Path(local_path).read_bytes()
            self.blobs[fid] = raw
            return DriveFile(id=fid, name=remote_name, size=len(raw), parents=[folder_id], modified_time=utc_now_iso())

        def list_files(self, folder_id: str) -> list[DriveFile]:
            return list(self.files.get(folder_id, []))

        def download_file(self, file_id: str, dest_path: Path, remote_path: str | None = None) -> Path:
            Path(dest_path).parent.mkdir(parents=True, exist_ok=True)
            Path(dest_path).write_bytes(self.blobs[file_id])
            return Path(dest_path)

        def move_to_applied(self, file_id: str, project_folder_id: str, applied_folder_id: str) -> dict[str, Any]:
            self.moved.append((file_id, project_folder_id, applied_folder_id))
            self.files[project_folder_id] = [f for f in self.files.get(project_folder_id, []) if f.id != file_id]
            return {"id": file_id, "parents": [applied_folder_id]}

    fake_drive = _FakeDrive()
    offline_orca = OrcaBridge(runner=lambda c, t: subprocess.CompletedProcess(c, 1, '{"ok": false}', ""))
    monkeypatch.setattr(
        cli_mod,
        "HandoffEngine",
        lambda **kw: HandoffEngine(
            config_path=kw["config_path"],
            data_dir=kw["data_dir"],
            repo_root=kw["repo_root"],
            logger=kw["logger"],
            drive_client=fake_drive,  # type: ignore[arg-type]
            orca_bridge=offline_orca,
        ),
    )

    rc, st, _ = _run_inproc_cli(["--data-dir", str(data_dir), "status", "--json"], monkeypatch)
    assert rc == 0 and st["command"] == "status"
    assert {"projects", "daemon", "token_health"} <= set(st["data"])

    rc, pa, _ = _run_inproc_cli(["--data-dir", str(data_dir), "projects", "add", "--name", "p1", "--path", str(repo), "--json"], monkeypatch)
    assert rc == 0 and pa["command"] == "projects add" and "project" in pa["data"]

    rc, pl, _ = _run_inproc_cli(["--data-dir", str(data_dir), "projects", "list", "--json"], monkeypatch)
    assert rc == 0 and pl["command"] == "projects list" and len(pl["data"]["projects"]) == 1

    rc, pt, _ = _run_inproc_cli(["--data-dir", str(data_dir), "projects", "toggle", "--name", "p1", "--enabled", "true", "--json"], monkeypatch)
    assert rc == 0 and pt["command"] == "projects toggle"

    rc, aa, _ = _run_inproc_cli(["--data-dir", str(data_dir), "accounts", "add", "--email", "u@example.com", "--json"], monkeypatch)
    assert rc == 0 and aa["command"] == "accounts add" and aa["data"]["account"]["email"] == "u@example.com"

    rc, al, _ = _run_inproc_cli(["--data-dir", str(data_dir), "accounts", "list", "--json"], monkeypatch)
    assert rc == 0 and al["command"] == "accounts list" and len(al["data"]["accounts"]) == 1

    rc, sp, _ = _run_inproc_cli(["--data-dir", str(data_dir), "accounts", "sync-perms", "--json"], monkeypatch)
    assert rc == 0 and sp["command"] == "accounts sync-perms"
    assert "synced_folders" in sp["data"] and "fld-root" in sp["data"]["synced_folders"] and "fld-p1" in sp["data"]["synced_folders"]

    rc, pu, _ = _run_inproc_cli(["--data-dir", str(data_dir), "push", "--project", "p1", "--json"], monkeypatch)
    assert rc == 0 and pu["command"] == "push" and pu["data"]["bundle_name"] == "p1-latest.zip" and pu["data"]["branch"] == "main"

    # Seed two return bundles for merge and cleanup-worktree
    def _seed_return(tag: str, fname: str, content: str) -> None:
        stage = drive_dir / tag
        stage.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(io.BytesIO(fake_drive.blobs[pu["data"]["drive_file"]["id"]])) as zf:
            zf.extract("repo.bundle", stage)
        cl = stage / "ws"
        subprocess.run(["git", "clone", str(stage / "repo.bundle"), str(cl)], check=True, capture_output=True)
        _git(cl, "config", "user.name", "Gemini")
        _git(cl, "config", "user.email", "gem@example.com")
        (cl / fname).write_text(content, encoding="utf-8")
        _git(cl, "add", fname)
        _git(cl, "commit", "-m", f"add {fname}")
        _git(cl, "bundle", "create", str(stage / "ret.bundle"), "HEAD")
        rz = stage / f"p1-from-gemini-{tag}.zip"
        with zipfile.ZipFile(rz, "w") as zf:
            zf.write(stage / "ret.bundle", arcname="return.bundle")
        fid = f"ret-{tag}"
        fake_drive.blobs[fid] = rz.read_bytes()
        fake_drive.files["fld-p1"] = [DriveFile(id=fid, name=rz.name, modified_time=utc_now_iso(), parents=["fld-p1"])]

    _seed_return("20261205-100000", "f1.py", "x = 1\n")
    rc, dr, _ = _run_inproc_cli(["--data-dir", str(data_dir), "pull", "--project", "p1", "--dry-run", "--json"], monkeypatch)
    assert rc == 0 and dr["data"]["dry_run"] is True and len(dr["data"]["pending_files"]) == 1

    rc, pl1, _ = _run_inproc_cli(["--data-dir", str(data_dir), "pull", "--project", "p1", "--json"], monkeypatch)
    assert rc == 0 and pl1["command"] == "pull"
    wt1 = pl1["data"]["processed"][0]["worktree_path"]
    assert pl1["data"]["lease_states"]["p1"] == "pending_review"

    rc, mg, _ = _run_inproc_cli(["--data-dir", str(data_dir), "merge", "--project", "p1", "--worktree", wt1, "--cleanup", "--json"], monkeypatch)
    assert rc == 0 and mg["command"] == "merge" and mg["data"]["merged_commit"] and mg["data"]["cleaned_up"] is True

    _seed_return("20261205-100500", "f2.py", "y = 2\n")
    rc, pl2, _ = _run_inproc_cli(["--data-dir", str(data_dir), "pull", "--project", "p1", "--json"], monkeypatch)
    wt2 = pl2["data"]["processed"][0]["worktree_path"]
    rc, cw, _ = _run_inproc_cli(["--data-dir", str(data_dir), "cleanup-worktree", "--project", "p1", "--worktree", wt2, "--delete-branch", "--json"], monkeypatch)
    assert rc == 0 and cw["command"] == "cleanup-worktree" and cw["data"]["removed"] is True

    try:
        rc, ds, _ = _run_inproc_cli(["--data-dir", str(data_dir), "daemon", "start", "--interval", "2", "--json"], monkeypatch)
        assert rc == 0 and ds["command"] == "daemon start" and ds["data"]["running"] is True
        rc, dst, _ = _run_inproc_cli(["--data-dir", str(data_dir), "daemon", "status", "--json"], monkeypatch)
        assert rc == 0 and dst["command"] == "daemon status" and dst["data"]["running"] is True
    finally:
        rc, dstop, _ = _run_inproc_cli(["--data-dir", str(data_dir), "daemon", "stop", "--json"], monkeypatch)
        assert rc == 0 and dstop["command"] == "daemon stop" and dstop["data"]["stopped"] is True

    rc, ar, _ = _run_inproc_cli(["--data-dir", str(data_dir), "accounts", "remove", "--email", "u@example.com", "--json"], monkeypatch)
    assert rc == 0 and ar["command"] == "accounts remove" and ar["data"]["removed"] == "u@example.com"

    rc, pr, _ = _run_inproc_cli(["--data-dir", str(data_dir), "projects", "remove", "--name", "p1", "--json"], monkeypatch)
    assert rc == 0 and pr["command"] == "projects remove" and pr["data"]["removed"] is True


def test_full_error_code_mapping_and_secret_redaction(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data_dir = tmp_path / "err_rt"
    repo = tmp_path / "err_repo"
    _init_repo(repo, files={"a.py": "1\n"})

    # 1. Explicit missing --config -> CONFIG_NOT_FOUND
    rc, res, _ = _run_inproc_cli(["--config", str(tmp_path / "missing.json"), "status", "--json"], monkeypatch)
    assert rc == 1 and res["code"] == "CONFIG_NOT_FOUND"

    # 2. Malformed proxy_url & corrupt config.json -> INVALID_CONFIG
    data_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = data_dir / "config.json"
    cfg_path.write_text(json.dumps({"proxy_url": "not a url\n"}), encoding="utf-8")
    rc, res, _ = _run_inproc_cli(["--data-dir", str(data_dir), "status", "--json"], monkeypatch)
    assert rc == 1 and res["code"] == "INVALID_CONFIG"

    cfg_path.write_text("{corrupt", encoding="utf-8")
    rc, res, _ = _run_inproc_cli(["--data-dir", str(data_dir), "status", "--json"], monkeypatch)
    assert rc == 1 and res["code"] == "INVALID_CONFIG"
    cfg_path.unlink()

    # 3. Corrupt state.json -> INVALID_STATE
    state_path = data_dir / "state.json"
    state_path.write_text("{bad_state", encoding="utf-8")
    rc, res, _ = _run_inproc_cli(["--data-dir", str(data_dir), "status", "--json"], monkeypatch)
    assert rc == 1 and res["code"] == "INVALID_STATE"
    state_path.unlink()

    # 4. Project/Account validation codes
    rc, res, _ = _run_inproc_cli(["--data-dir", str(data_dir), "projects", "add", "--name", "badp", "--path", str(tmp_path / "nope"), "--json"], monkeypatch)
    assert res["code"] == "INVALID_PROJECT_PATH"

    rc, res, _ = _run_inproc_cli(["--data-dir", str(data_dir), "projects", "add", "--name", "../evil", "--path", str(repo), "--json"], monkeypatch)
    assert res["code"] == "INVALID_PROJECT_NAME"

    rc, res, _ = _run_inproc_cli(["--data-dir", str(data_dir), "accounts", "add", "--email", "bad-email", "--json"], monkeypatch)
    assert res["code"] == "INVALID_EMAIL"

    rc, res, _ = _run_inproc_cli(["--data-dir", str(data_dir), "projects", "remove", "--name", "ghost", "--json"], monkeypatch)
    assert res["code"] == "PROJECT_NOT_FOUND"

    rc, res, _ = _run_inproc_cli(["--data-dir", str(data_dir), "accounts", "remove", "--email", "ghost@example.com", "--json"], monkeypatch)
    assert res["code"] == "ACCOUNT_NOT_FOUND"

    # 5. Missing rclone.conf -> MISSING_CREDENTIALS
    save_config(
        cfg_path,
        Config(
            rclone_exe=str(tmp_path / "missing_rclone.exe"),
            rclone_conf=str(tmp_path / "missing_rclone.conf"),
            proxy_url="",
            oauth_client=OAuthClientConfig(client_id="cid", client_secret="GOCSPX-TestSecret999"),
        ),
    )
    _run_inproc_cli(["--data-dir", str(data_dir), "projects", "add", "--name", "p_err", "--path", str(repo), "--json"], monkeypatch)
    rc, res, _ = _run_inproc_cli(["--data-dir", str(data_dir), "push", "--project", "p_err", "--json"], monkeypatch)
    assert rc == 1 and res["code"] == "MISSING_CREDENTIALS"

    # 6. SECRET_DETECTED & secret redaction in stdout & stderr
    (repo / ".env").write_text(
        "A=AIzaSyDummyKey123456789012345\n"
        "B=sk-proj-1234567890abcdef123456\n"
        "C=ghp_1234567890abcdefghijklmnopqrstuvwxyz\n",
        encoding="utf-8",
    )
    rc, res, stderr_sec = _run_inproc_cli(["--data-dir", str(data_dir), "push", "--project", "p_err", "--json"], monkeypatch)
    assert rc == 1 and res["code"] == "SECRET_DETECTED"
    for leaked in ("AIzaSyDummyKey123456789012345", "sk-proj-1234567890abcdef123456", "ghp_1234567890abcdefghijklmnopqrstuvwxyz"):
        assert leaked not in json.dumps(res)
        assert leaked not in stderr_sec
    (repo / ".env").unlink()

    # 7. LEASE_DIVERGED on push
    st = load_state(state_path)
    st.projects["p_err"] = ProjectRuntimeState(lease_state=LeaseState.DIVERGED)
    save_state(state_path, st)
    rc, res, _ = _run_inproc_cli(["--data-dir", str(data_dir), "push", "--project", "p_err", "--json"], monkeypatch)
    assert rc == 1 and res["code"] == "LEASE_DIVERGED"

    # 8. CANNOT_REMOVE_MAIN_WORKTREE
    rc, res, _ = _run_inproc_cli(["--data-dir", str(data_dir), "cleanup-worktree", "--project", "p_err", "--worktree", str(repo), "--json"], monkeypatch)
    assert rc == 1 and res["code"] == "CANNOT_REMOVE_MAIN_WORKTREE"

    # 9. DRIVE_AUTH_FAILED & DRIVE_PERMISSION_FAILED with secret redaction
    ya29_tok = "ya29.a0AfSecretTokenValue123456"
    ref_tok = "1//0gSecretRefreshToken123456"
    rconf = tmp_path / "rclone.conf"
    cp = configparser.ConfigParser(interpolation=None)
    cp["gdrive_master"] = {
        "type": "drive",
        "client_secret": "GOCSPX-IniSecretValue999",
        "token": json.dumps({"access_token": ya29_tok, "refresh_token": ref_tok}),
    }
    with rconf.open("w", encoding="utf-8") as fh:
        cp.write(fh)
    cfg = load_config(cfg_path)
    cfg.rclone_conf = str(rconf)
    save_config(cfg_path, cfg)

    class _AuthFailDrive:
        def ensure_project_folders(self, name: str) -> dict[str, str]:
            raise DriveError(
                ErrorCode.TOKEN_EXPIRED,
                f"token expired ya29={ya29_tok} refresh={ref_tok} secret=GOCSPX-IniSecretValue999",
            )

    monkeypatch.setattr(
        cli_mod,
        "HandoffEngine",
        lambda **kw: HandoffEngine(
            config_path=kw["config_path"],
            data_dir=kw["data_dir"],
            repo_root=kw["repo_root"],
            logger=kw["logger"],
            drive_client=_AuthFailDrive(),  # type: ignore[arg-type]
        ),
    )
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out_buf)
    monkeypatch.setattr(sys, "stderr", err_buf)
    rc = cli_mod.main(["--data-dir", str(data_dir), "accounts", "sync-perms", "--json"])
    res = json.loads(out_buf.getvalue().strip())
    assert rc == 1 and res["code"] == "DRIVE_AUTH_FAILED"
    for leaked in (ya29_tok, ref_tok, "GOCSPX-IniSecretValue999", "GOCSPX-TestSecret999"):
        assert leaked not in out_buf.getvalue()
        assert leaked not in err_buf.getvalue()

    class _PermFailDrive:
        def ensure_project_folders(self, name: str) -> dict[str, str]:
            return {"root_id": "r1", "project_id": "p1", "applied_id": "a1"}

        def sync_folder_permissions(self, folder_id: str, emails: list[str]) -> SyncPermsResult:
            raise DriveError(
                ErrorCode.PERMISSION_SYNC_ERROR,
                "Permission sync failed for 'bad@invalid.local': 403",
                details={"email": "bad@invalid.local"},
            )

    monkeypatch.setattr(
        cli_mod,
        "HandoffEngine",
        lambda **kw: HandoffEngine(
            config_path=kw["config_path"],
            data_dir=kw["data_dir"],
            repo_root=kw["repo_root"],
            logger=kw["logger"],
            drive_client=_PermFailDrive(),  # type: ignore[arg-type]
        ),
    )
    rc, res, _ = _run_inproc_cli(["--data-dir", str(data_dir), "accounts", "sync-perms", "--json"], monkeypatch)
    assert rc == 1 and res["code"] == "DRIVE_PERMISSION_FAILED"
    assert "bad@invalid.local" in json.dumps(res)


def test_integration_fixes_proxy_wip_bundle_and_daemon_resilience(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. BypassLocalProxyHandler ignores hostile NO_PROXY=* without mutating os.environ
    from antigravity_chrome_sync.proxy_env import BypassLocalProxyHandler

    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setenv("no_proxy", "*")
    spy_calls: list[str] = []
    real_proxy_open = BypassLocalProxyHandler.proxy_open

    def spy_proxy_open(self, req, proxy, type):  # noqa: A002
        spy_calls.append(req.full_url)
        return real_proxy_open(self, req, proxy, type)

    monkeypatch.setattr(BypassLocalProxyHandler, "proxy_open", spy_proxy_open)
    handler = build_urllib_proxy_handler("http://127.0.0.1:7890")
    req = urllib.request.Request("https://www.googleapis.com/drive/v3/files")
    handler.https_open(req)
    assert spy_calls == ["https://www.googleapis.com/drive/v3/files"]
    assert req.host == "127.0.0.1:7890"
    assert os.environ["NO_PROXY"] == "*"

    # 2. build_capsule includes HEAD ref (clones cleanly) and WIP_DIFF.patch when include_wip=True
    repo = tmp_path / "wip_repo"
    _init_repo(repo, files={"src.py": "print('base')\n"})
    (repo / "src.py").write_text("print('wip_edit')\n", encoding="utf-8")
    (repo / "wip_new.txt").write_text("new wip\n", encoding="utf-8")
    out_zip = tmp_path / "wip_repo-latest.zip"
    build_capsule("wip_repo", repo, out_zip, include_wip=True)

    with zipfile.ZipFile(out_zip) as zf:
        names = zf.namelist()
        assert any("wip" in n.lower() for n in names)
        patch_text = zf.read(".handoff_context/WIP_DIFF.patch").decode("utf-8")
        assert "wip_edit" in patch_text
        zf.extract("repo.bundle", tmp_path / "ext_bundle")

    cloned = tmp_path / "cloned_bundle"
    subprocess.run(["git", "clone", str(tmp_path / "ext_bundle" / "repo.bundle"), str(cloned)], check=True, capture_output=True)
    assert (cloned / "src.py").read_text(encoding="utf-8") == "print('base')\n"

    # 3. engine.pull(continue_on_item_error=True) survives 0-byte zip + zip-slip and lands 3rd valid bundle
    data_dir = tmp_path / "resilient_rt"
    rel_repo = tmp_path / "resilient_repo"
    _init_repo(rel_repo, files={"app.py": "v1\n"})

    # Create valid return bundle
    stage_v = tmp_path / "valid_stage"
    stage_v.mkdir()
    _git(rel_repo, "bundle", "create", str(stage_v / "base.bundle"), "HEAD")
    cl_v = stage_v / "ws"
    subprocess.run(["git", "clone", str(stage_v / "base.bundle"), str(cl_v)], check=True, capture_output=True)
    _git(cl_v, "config", "user.name", "G")
    _git(cl_v, "config", "user.email", "g@example.com")
    (cl_v / "app.py").write_text("v2_good\n", encoding="utf-8")
    _git(cl_v, "add", "app.py")
    _git(cl_v, "commit", "-m", "good")
    _git(cl_v, "bundle", "create", str(stage_v / "ret.bundle"), "HEAD")
    good_zip = stage_v / "good.zip"
    with zipfile.ZipFile(good_zip, "w") as zf:
        zf.write(stage_v / "ret.bundle", arcname="return.bundle")

    slip_zip = stage_v / "slip.zip"
    with zipfile.ZipFile(slip_zip, "w") as zf:
        zf.writestr("../../escape.txt", "pwn")

    blobs = {
        "fid-zero": b"",
        "fid-slip": slip_zip.read_bytes(),
        "fid-good": good_zip.read_bytes(),
    }
    remote_files = [
        DriveFile(id="fid-zero", name="res-from-gemini-20261205-090000.zip", modified_time="2026-12-05T09:00:00Z", parents=["fld-res"]),
        DriveFile(id="fid-slip", name="res-from-gemini-20261205-090100.zip", modified_time="2026-12-05T09:01:00Z", parents=["fld-res"]),
        DriveFile(id="fid-good", name="res-from-gemini-20261205-090200.zip", modified_time="2026-12-05T09:02:00Z", parents=["fld-res"]),
    ]

    class _HostileDrive:
        def __init__(self) -> None:
            self.moved: list[str] = []

        def ensure_project_folders(self, name: str) -> dict[str, str]:
            return {"root_id": "r", "project_id": "fld-res", "applied_id": "fld-app"}

        def list_files(self, folder_id: str) -> list[DriveFile]:
            return list(remote_files)

        def download_file(self, file_id: str, dest_path: Path, remote_path: str | None = None) -> Path:
            Path(dest_path).write_bytes(blobs[file_id])
            return Path(dest_path)

        def move_to_applied(self, file_id: str, proj_id: str, app_id: str) -> dict[str, Any]:
            self.moved.append(file_id)
            return {"id": file_id, "parents": [app_id]}

    hdrive = _HostileDrive()
    eng = HandoffEngine(
        data_dir=data_dir,
        drive_client=hdrive,  # type: ignore[arg-type]
        orca_bridge=OrcaBridge(runner=lambda c, t: subprocess.CompletedProcess(c, 1, '{"ok": false}', "")),
    )
    eng.projects_add("res", rel_repo)
    pull_res = eng.pull("res", continue_on_item_error=True)
    assert len(pull_res["applied"]) == 1
    assert pull_res["applied"][0]["file_id"] == "fid-good"
    assert len(pull_res["warnings"]) >= 2
    assert hdrive.moved == ["fid-good"]
    assert not (tmp_path / "escape.txt").exists()


def test_leading_hyphen_note_exclude_and_include_wip_pre_flags(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    data_dir = tmp_path / "m4_polish_rt"
    repo = tmp_path / "m4_polish_repo"
    _init_repo(repo, files={"app.py": "print('ok')\n"})
    (repo / "wip_untracked.txt").write_text("wip\n", encoding="utf-8")

    # 1. Pre-flag extraction handles --include-wip as a boolean flag on push, and bool-arg on projects toggle
    norm_push = cli_mod._normalize_hyphen_flag_values(
        ["push", "--include-wip", "--data-dir", str(data_dir), "--project", "p_h", "--note", "--help", "--json"]
    )
    assert "--note=--help" in norm_push
    pre_data, _, pre_cmd = cli_mod._extract_pre_global_flags(norm_push)
    assert pre_data == str(data_dir)
    assert pre_cmd == "push"

    pre_tog_data, _, pre_tog_cmd = cli_mod._extract_pre_global_flags(
        ["projects", "toggle", "--name", "p_h", "--include-wip", "true", "--data-dir", str(data_dir), "--json"]
    )
    assert pre_tog_data == str(data_dir)
    assert pre_tog_cmd == "projects toggle"

    captured_zips: list[bytes] = []

    class _PushDrive:
        def ensure_project_folders(self, project_name: str) -> dict[str, str]:
            return {"root_id": "r1", "project_id": f"p-{project_name}", "applied_id": f"a-{project_name}"}

        def upload_file(self, local_path: Path, folder_id: str, remote_name: str, project_name: str | None = None) -> DriveFile:
            raw = Path(local_path).read_bytes()
            captured_zips.append(raw)
            return DriveFile(id="fid-1", name=remote_name, size=len(raw), parents=[folder_id], modified_time=utc_now_iso())

    monkeypatch.setattr(
        cli_mod,
        "HandoffEngine",
        lambda **kw: HandoffEngine(
            config_path=kw["config_path"],
            data_dir=kw["data_dir"],
            repo_root=kw["repo_root"],
            logger=kw["logger"],
            drive_client=_PushDrive(),  # type: ignore[arg-type]
        ),
    )

    # 2. --exclude "-foo" works with leading hyphen
    rc_add, res_add, _ = _run_inproc_cli(
        ["projects", "add", "--name", "p_h", "--path", str(repo), "--exclude", "-foo", "--data-dir", str(data_dir), "--json"],
        monkeypatch,
    )
    assert rc_add == 0 and res_add["ok"] is True
    assert res_add["data"]["project"]["extra_excludes"] == ["-foo"]

    # 3. push --include-wip --data-dir <dir> --note "--help" resolves data_dir and preserves "--help"
    rc_push, res_push, _ = _run_inproc_cli(
        ["push", "--include-wip", "--data-dir", str(data_dir), "--project", "p_h", "--note", "--help", "--json"],
        monkeypatch,
    )
    assert rc_push == 0 and res_push["ok"] is True
    assert res_push["data"]["wip_included"] is True
    with zipfile.ZipFile(io.BytesIO(captured_zips[-1])) as zf:
        assert "--help" in zf.read("HANDOFF.md").decode("utf-8")
    assert load_state(data_dir / "state.json").projects["p_h"].lease_state == LeaseState.CLOUD_IN_PROGRESS

    # 4. Missing --note value followed only by trailing --json still errors cleanly
    rc_bad, res_bad, _ = _run_inproc_cli(
        ["push", "--data-dir", str(data_dir), "--project", "p_h", "--note", "--json"],
        monkeypatch,
    )
    assert rc_bad == 2
    assert res_bad["ok"] is False
    assert res_bad["code"] == "INVALID_ARGUMENT"

    # 5. Registered flags after --note / --exclude must NOT be swallowed as flag values
    malformed_flag_sequences = [
        ["push", "--project", "p_h", "--note", "--data-dir", str(data_dir), "--json"],
        ["push", "--data-dir", str(data_dir), "--project", "p_h", "--note", "--include-wip", "--json"],
        ["push", "--project", "p_h", "--note", "--json", "--data-dir", str(data_dir)],
        ["push", "--project", "p_h", "--note", f"--data-dir={data_dir}", "--json"],
        ["projects", "add", "--name", "p_bad_ex", "--path", str(repo), "--exclude", "--trigger", "manual", "--data-dir", str(data_dir), "--json"],
    ]
    for bad_argv in malformed_flag_sequences:
        rc_m, res_m, _ = _run_inproc_cli(bad_argv, monkeypatch)
        assert rc_m == 2, f"Expected rc=2 for {bad_argv}, got {rc_m}: {res_m}"
        assert res_m["ok"] is False
        assert res_m["code"] == "INVALID_ARGUMENT"

    # Verify _extract_pre_global_flags still resolves --data-dir when --note precedes --data-dir
    pre_d, _, pre_c = cli_mod._extract_pre_global_flags(
        cli_mod._normalize_hyphen_flag_values(["push", "--project", "p_h", "--note", "--data-dir", str(data_dir), "--json"])
    )
    assert pre_d == str(data_dir)
    assert pre_c == "push"

    # 6. Non-registered leading-hyphen values like -wip and --bar still work
    rc_wip, res_wip, _ = _run_inproc_cli(
        ["push", "--data-dir", str(data_dir), "--project", "p_h", "--note", "-wip", "--json"],
        monkeypatch,
    )
    assert rc_wip == 0 and res_wip["ok"] is True

    # 7. Leading-hyphen project name returns INVALID_PROJECT_NAME (rc=1)
    rc_evil, res_evil, _ = _run_inproc_cli(
        ["projects", "add", "--name=-evil", "--path", str(repo), "--data-dir", str(data_dir), "--json"],
        monkeypatch,
    )
    assert rc_evil == 1
    assert res_evil["ok"] is False
    assert res_evil["code"] == "INVALID_PROJECT_NAME"


def test_version_main_entrypoint_auth_json_persistence_and_push_prompt_ux(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from antigravity_chrome_sync import __version__
    import antigravity_chrome_sync.auth as auth_mod

    # 1. python -m antigravity_chrome_sync --version (human and --json)
    env = os.environ.copy()
    src_path = str(REPO_ROOT / "src")
    env["PYTHONPATH"] = f"{src_path}{os.pathsep}{env['PYTHONPATH']}" if env.get("PYTHONPATH") else src_path

    proc_json = subprocess.run(
        [sys.executable, "-m", "antigravity_chrome_sync", "--version", "--json"],
        cwd=str(tmp_path),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    ver_payload = json.loads(proc_json.stdout.strip())
    assert ver_payload == {"ok": True, "command": "version", "data": {"version": __version__}, "warnings": []}

    proc_human = subprocess.run(
        [sys.executable, "-m", "antigravity_chrome_sync", "-V"],
        cwd=str(tmp_path),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    assert proc_human.stdout.strip() == f"acsync {__version__}"

    # 2. acsync auth --json returns RCLONE_NOT_FOUND when rclone is missing
    data_dir = tmp_path / "auth_ux_rt"
    rc_init, _, _ = _run_inproc_cli(["--data-dir", str(data_dir), "init", "--json"], monkeypatch)
    assert rc_init == 0

    rc_no_rc, res_no_rc, _ = _run_inproc_cli(
        [
            "--data-dir",
            str(data_dir),
            "auth",
            "--rclone-exe",
            str(tmp_path / "does_not_exist_rclone.exe"),
            "--json",
        ],
        monkeypatch,
    )
    assert rc_no_rc == 1
    assert res_no_rc["ok"] is False
    assert res_no_rc["code"] == "RCLONE_NOT_FOUND"

    # 3. acsync auth --json streams redacted OAuth URL to stderr AND persists proxy/remote/oauth overrides to config.json
    fake_exe = tmp_path / "rclone.exe"
    fake_exe.write_bytes(b"exe")
    fake_conf = data_dir / "secrets" / "custom_rclone.conf"

    def fake_auth_flow(argv: list[str] | None = None, *, repo_root: Path | None = None):
        print("Please go to http://127.0.0.1:53682/auth?state=abc secret=GOCSPX-StreamSecret999", flush=True)
        return 0, None

    monkeypatch.setattr(auth_mod, "run_auth_flow", fake_auth_flow)
    rc_auth_ok, res_auth_ok, err_auth_ok = _run_inproc_cli(
        [
            "--data-dir",
            str(data_dir),
            "auth",
            "--rclone-exe",
            str(fake_exe),
            "--rclone-conf",
            str(fake_conf),
            "--remote-name",
            "team_drive",
            "--proxy-url",
            "http://127.0.0.1:7890",
            "--client-id",
            "cid-persist-1",
            "--client-secret",
            "GOCSPX-StreamSecret999",
            "--json",
        ],
        monkeypatch,
    )
    assert rc_auth_ok == 0 and res_auth_ok["ok"] is True
    assert "http://127.0.0.1:53682/auth?state=abc" in err_auth_ok
    assert "GOCSPX-StreamSecret999" not in err_auth_ok
    assert "GOCSPX-StreamSecret999" not in json.dumps(res_auth_ok)

    persisted_cfg = load_config(data_dir / "config.json")
    assert persisted_cfg.proxy_url == "http://127.0.0.1:7890"
    assert persisted_cfg.remote_name == "team_drive"
    assert Path(persisted_cfg.rclone_conf) == fake_conf.resolve()
    assert persisted_cfg.oauth_client.client_id == "cid-persist-1"
    assert persisted_cfg.oauth_client.client_secret == "GOCSPX-StreamSecret999"

    # 4. acsync push --lang en includes relay_prompt in JSON data; prompt enforces PROJECT_NOT_FOUND & falls back to last_push_note
    snap_dir = tmp_path / "snap_proj"
    snap_dir.mkdir()
    (snap_dir / "doc.md").write_text("# Snapshot\n", encoding="utf-8")

    class _MockDrive:
        def ensure_project_folders(self, name: str) -> dict[str, str]:
            return {"root_id": "r1", "project_id": "p1", "applied_id": "a1"}

        def upload_file(self, local_path: Path, folder_id: str, remote_name: str, project_name: str | None = None) -> DriveFile:
            return DriveFile(id="f1", name=remote_name, size=Path(local_path).stat().st_size, parents=[folder_id])

    monkeypatch.setattr(HandoffEngine, "_get_drive_client", lambda self, cfg: _MockDrive())

    _run_inproc_cli(["--data-dir", str(data_dir), "projects", "add", "--name", "snap-p", "--path", str(snap_dir), "--json"], monkeypatch)
    rc_push_en, res_push_en, _ = _run_inproc_cli(
        ["--data-dir", str(data_dir), "push", "--project", "snap-p", "--note", "Polish docs", "--lang", "en", "--json"],
        monkeypatch,
    )
    assert rc_push_en == 0
    assert "relay_prompt" in res_push_en["data"]
    assert "Polish docs" in res_push_en["data"]["relay_prompt"]
    assert "Continue development" in res_push_en["data"]["relay_prompt"]

    # Unknown project when cfg.projects is populated -> PROJECT_NOT_FOUND
    rc_bad_p, res_bad_p, _ = _run_inproc_cli(
        ["--data-dir", str(data_dir), "prompt", "--project", "typo-proj", "--json"],
        monkeypatch,
    )
    assert rc_bad_p == 1 and res_bad_p["code"] == "PROJECT_NOT_FOUND"

    # Registered project with empty --task falls back to last_push_note and detects snapshot mode
    st = load_state(data_dir / "state.json")
    st.get_or_create_project("snap-p").last_push_note = "Saved note from last push"
    save_state(data_dir / "state.json", st)

    rc_pr, res_pr, _ = _run_inproc_cli(
        ["--data-dir", str(data_dir), "prompt", "--project", "snap-p", "--json"],
        monkeypatch,
    )
    assert rc_pr == 0
    assert res_pr["data"]["mode"] == "snapshot"
    assert "Saved note from last push" in res_pr["data"]["prompt"]

    # 5. Tri-state --include-wip false / true & --bundle-all false override project defaults cleanly,
    #    and web --host 0.0.0.0 --json fails with rc=2 INVALID_ARGUMENT and pure single-line JSON stdout.
    rc_tog_wip, res_tog_wip, _ = _run_inproc_cli(
        ["--data-dir", str(data_dir), "projects", "toggle", "--name", "snap-p", "--include-wip", "--json"],
        monkeypatch,
    )
    assert rc_tog_wip == 0 and res_tog_wip["data"]["project"]["include_wip"] is True

    rc_push_wip_off, res_push_wip_off, _ = _run_inproc_cli(
        [
            "--data-dir",
            str(data_dir),
            "push",
            "--project",
            "snap-p",
            "--include-wip",
            "false",
            "--bundle-all",
            "false",
            "--json",
        ],
        monkeypatch,
    )
    assert rc_push_wip_off == 0 and res_push_wip_off["ok"] is True

    rc_bad_web_host, res_bad_web_host, _ = _run_inproc_cli(
        ["--data-dir", str(data_dir), "web", "--host", "0.0.0.0", "--json"],
        monkeypatch,
    )
    assert rc_bad_web_host == 2
    assert res_bad_web_host["code"] == "INVALID_ARGUMENT"


