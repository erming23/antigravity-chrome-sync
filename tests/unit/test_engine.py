"""Unit tests for antigravity_chrome_sync.engine."""

from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import sys
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from antigravity_chrome_sync.config_store import load_config, load_state, sha256_file
from antigravity_chrome_sync.drive_client import DriveError, DriveFile, SyncPermsResult
from antigravity_chrome_sync.engine import EngineError, HandoffEngine
from antigravity_chrome_sync.git_capsule import list_worktrees
from antigravity_chrome_sync.models import ErrorCode, LeaseState, TokenHealth, utc_now_iso
from antigravity_chrome_sync.orca_bridge import OrcaBridge


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return proc.stdout.strip()


def _init_repo(repo: Path) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")
    (repo / "main.py").write_text("print('hello')\n", encoding="utf-8")
    _git(repo, "add", "main.py")
    _git(repo, "commit", "-m", "init")
    return _git(repo, "rev-parse", "HEAD")


@dataclass
class FakeDriveClient:
    storage_dir: Path
    files_by_folder: dict[str, list[DriveFile]] = field(default_factory=dict)
    moved_calls: list[tuple[str, str, str]] = field(default_factory=list)
    deleted_calls: list[str] = field(default_factory=list)
    sync_perm_calls: list[tuple[str, list[str]]] = field(default_factory=list)
    upload_calls: list[tuple[str, str, str]] = field(default_factory=list)
    _seq: int = 0

    def _next_id(self, prefix: str = "fid") -> str:
        self._seq += 1
        return f"{prefix}-{self._seq}"

    def check_token_health(self) -> TokenHealth:
        return TokenHealth(valid=True, checked_at=utc_now_iso(), error="")

    def _verify_folder_id(self, folder_id: str) -> bool:
        return folder_id.startswith("folder-")

    def _find_or_create_folder(self, name: str, parent_id: str) -> str:
        return f"folder-{parent_id}-{name}"

    def ensure_project_folders(self, project_name: str) -> dict[str, str]:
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
            f for f in self.files_by_folder[folder_id] if f.name != remote_name
        ] + [df]
        self.upload_calls.append((folder_id, remote_name, str(dest)))
        return df

    def add_remote_return(
        self,
        folder_id: str,
        zip_path: Path,
        *,
        file_id: str | None = None,
        modified_time: str = "",
    ) -> DriveFile:
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        fid = file_id or self._next_id("ret")
        dest = self.storage_dir / f"{fid}_{zip_path.name}"
        shutil.copy2(zip_path, dest)
        df = DriveFile(
            id=fid,
            name=zip_path.name,
            modified_time=modified_time or utc_now_iso(),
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
        for matches in self.storage_dir.glob(f"{file_id}_*"):
            dest = Path(dest_path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(matches, dest)
            return dest
        raise FileNotFoundError(f"Fake drive file {file_id} not found")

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
            permission_ids={e.lower(): f"perm-{idx}" for idx, e in enumerate(emails, 1)},
        )


def _offline_orca() -> OrcaBridge:
    return OrcaBridge(
        runner=lambda c, t: subprocess.CompletedProcess(c, 1, '{"ok": false}', ""),
    )


def test_m3_modules_stdlib_only_and_zero_asserts() -> None:
    src_dir = Path(__file__).resolve().parents[2] / "src" / "antigravity_chrome_sync"
    m3_files = ["orca_bridge.py", "git_capsule.py", "engine.py", "daemon.py"]
    allowed_roots = set(sys.stdlib_module_names) | {"__future__", "antigravity_chrome_sync"}
    for fname in m3_files:
        tree = ast.parse((src_dir / fname).read_text(encoding="utf-8"), filename=fname)
        for node in ast.walk(tree):
            assert not isinstance(node, ast.Assert), f"assert found in {fname}:{node.lineno}"
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] in allowed_roots, f"Disallowed import {alias.name} in {fname}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] in allowed_roots, f"Disallowed import {node.module} in {fname}"


def test_projects_crud_and_post_commit_hook_with_worktree(tmp_path: Path) -> None:
    repo = tmp_path / "HookRepo"
    _init_repo(repo)
    wt = tmp_path / "HookRepo-wt"
    _git(repo, "worktree", "add", "-b", "feat/hook", str(wt), "HEAD")

    # Pre-existing user hook line must be preserved across install & removal
    hook_file = repo / ".git" / "hooks" / "post-commit"
    hook_file.parent.mkdir(parents=True, exist_ok=True)
    hook_file.write_text("#!/bin/sh\necho 'user hook'\n", encoding="utf-8", newline="\n")

    data_dir = tmp_path / "runtime"
    engine = HandoffEngine(
        data_dir=data_dir,
        drive_client=FakeDriveClient(tmp_path / "drive"),
        orca_bridge=_offline_orca(),
    )

    added = engine.projects_add("HookProj", wt, trigger_mode="post-commit")
    assert added["hook_installed"] is True
    hook_text = hook_file.read_text(encoding="utf-8")
    assert "echo 'user hook'" in hook_text
    assert "antigravity-chrome-sync post-commit start (HookProj)" in hook_text
    assert "push --project HookProj --json" in hook_text

    # Toggle back to manual removes our block while keeping user hook
    toggled = engine.projects_toggle("HookProj", trigger_mode="manual")
    assert toggled["hook_installed"] is False
    hook_after = hook_file.read_text(encoding="utf-8")
    assert "echo 'user hook'" in hook_after
    assert "antigravity-chrome-sync" not in hook_after

    # Re-enable post-commit then remove project -> block removed cleanly
    engine.projects_toggle("HookProj", trigger_mode="post-commit")
    assert "antigravity-chrome-sync" in hook_file.read_text(encoding="utf-8")
    engine.projects_remove("HookProj")
    assert "antigravity-chrome-sync" not in hook_file.read_text(encoding="utf-8")
    assert "echo 'user hook'" in hook_file.read_text(encoding="utf-8")
    assert engine.projects_list()["projects"] == []


def test_accounts_crud_and_sync_perms_caches_folder_ids(tmp_path: Path) -> None:
    repo = tmp_path / "AccRepo"
    _init_repo(repo)
    drive = FakeDriveClient(tmp_path / "drive")
    data_dir = tmp_path / "runtime"
    engine = HandoffEngine(data_dir=data_dir, drive_client=drive, orca_bridge=_offline_orca())

    engine.projects_add("AccProj", repo)
    engine.accounts_add("Sub1@Example.com")
    engine.accounts_add("sub2@example.com")

    with pytest.raises(EngineError) as dup_exc:
        engine.accounts_add("sub1@example.com")
    assert dup_exc.value.code == ErrorCode.ACCOUNT_EXISTS

    with pytest.raises(EngineError) as bad_email:
        engine.accounts_add("not-an-email")
    assert bad_email.value.code == ErrorCode.INVALID_ARGS

    res_proj = engine.accounts_sync_perms("AccProj")
    assert res_proj["sync_result"]["folder_id"] == "folder-proj-AccProj"
    assert len(res_proj["accounts"]) == 2
    assert res_proj["accounts"][0]["permission_id"] == "perm-1"

    # Folder IDs cached back into config.json
    cfg = load_config(data_dir / "config.json")
    assert cfg.drive_root_folder_id == "folder-root"
    assert cfg.get_project("AccProj").drive_folder_id == "folder-proj-AccProj"
    assert cfg.get_project("AccProj").applied_folder_id == "folder-applied-AccProj"

    # Sync without project targets root_id
    res_root = engine.accounts_sync_perms()
    assert res_root["sync_result"]["folder_id"] == "folder-root"

    engine.accounts_remove("sub2@example.com")
    assert len(engine.accounts_list()["accounts"]) == 1


def test_push_pull_dedup_divergence_and_merge_conflict(tmp_path: Path) -> None:
    repo = tmp_path / "RelayRepo"
    base_sha = _init_repo(repo)
    drive = FakeDriveClient(tmp_path / "drive")
    data_dir = tmp_path / "runtime"
    engine = HandoffEngine(data_dir=data_dir, drive_client=drive, orca_bridge=_offline_orca())

    engine.projects_add("RelayRepo", repo)

    # Security block aborts before touching Drive
    (repo / ".env").write_text("SECRET=1\n", encoding="utf-8")
    with pytest.raises(EngineError) as sec_exc:
        engine.push("RelayRepo")
    assert sec_exc.value.code == ErrorCode.SECURITY_BLOCKED
    assert drive.upload_calls == []
    (repo / ".env").unlink()

    # Clean push
    push_res = engine.push("RelayRepo", note="round 1")
    assert push_res["lease_state"] == LeaseState.CLOUD_IN_PROGRESS.value
    assert push_res["base_commit"] == base_sha

    # Build a Gemini return bundle with a conflicting edit on main.py
    cap_zip = Path(drive.upload_calls[0][2])
    stage = tmp_path / "gem_stage"
    with zipfile.ZipFile(cap_zip, "r") as zf:
        zf.extract("repo.bundle", stage)
    gem = tmp_path / "gem_clone"
    subprocess.run(["git", "clone", str(stage / "repo.bundle"), str(gem)], check=True, capture_output=True)
    _git(gem, "config", "user.name", "Gemini")
    _git(gem, "config", "user.email", "gem@example.com")
    (gem / "main.py").write_text("print('from gemini')\n", encoding="utf-8")
    _git(gem, "add", "main.py")
    _git(gem, "commit", "-m", "gemini edit")
    _git(gem, "bundle", "create", str(tmp_path / "ret.bundle"), "HEAD")

    ret_zip = tmp_path / "RelayRepo-from-gemini-20261205-120000.zip"
    with zipfile.ZipFile(ret_zip, "w") as zf:
        zf.write(tmp_path / "ret.bundle", arcname="return.bundle")
    drive.add_remote_return("folder-proj-RelayRepo", ret_zip, file_id="ret-1")

    # Dry-run pull performs zero mutations/moves/worktree creation
    dry = engine.pull("RelayRepo", dry_run=True)
    assert dry["dry_run"] is True
    assert len(dry["pending_files"]) == 1
    assert drive.moved_calls == []
    assert load_state(data_dir / "state.json").projects["RelayRepo"].pending_worktrees == []

    # Simulate a local commit on main while cloud_in_progress -> pull detects DIVERGED
    (repo / "main.py").write_text("print('local diverging edit')\n", encoding="utf-8")
    _git(repo, "add", "main.py")
    _git(repo, "commit", "-m", "local diverged commit")

    pull_res = engine.pull("RelayRepo")
    assert len(pull_res["applied"]) == 1
    assert pull_res["projects"]["RelayRepo"]["lease_state"] == LeaseState.DIVERGED.value
    assert drive.moved_calls == [("ret-1", "folder-proj-RelayRepo", "folder-applied-RelayRepo")]
    assert drive.deleted_calls == []

    # Re-upload identical zip under a new file_id -> sha256 dedup skips worktree creation & still moves to applied
    drive.add_remote_return("folder-proj-RelayRepo", ret_zip, file_id="ret-dup-sha")
    pull_dup = engine.pull("RelayRepo")
    assert pull_dup["applied"] == []
    assert pull_dup["skipped"][0]["reason"] == "sha256_dedup"
    assert ("ret-dup-sha", "folder-proj-RelayRepo", "folder-applied-RelayRepo") in drive.moved_calls

    # Merge conflict raises MERGE_CONFLICT and aborts cleanly
    wt_path = pull_res["applied"][0]["worktree"]["path"]
    with pytest.raises(EngineError) as merge_exc:
        engine.merge_worktree("RelayRepo", wt_path)
    assert merge_exc.value.code == ErrorCode.MERGE_CONFLICT
    assert "main.py" in merge_exc.value.details["conflicts"]
    assert _git(repo, "status", "--porcelain") == ""

    # Cleanup worktree resolves pending worktree -> LOCAL_ACTIVE
    clean_res = engine.cleanup_worktree("RelayRepo", wt_path, delete_branch=True)
    assert clean_res["branch_deleted"] is True
    assert clean_res["lease_state"] == LeaseState.LOCAL_ACTIVE.value
    assert not Path(wt_path).exists()


def test_non_git_snapshot_merge_rotates_backups_to_10(tmp_path: Path) -> None:
    draft = tmp_path / "Draft"
    draft.mkdir()
    (draft / "doc.txt").write_text("v0\n", encoding="utf-8")

    # Pre-seed 11 old backup zips in .sync_backup
    backup_dir = draft / ".sync_backup"
    backup_dir.mkdir()
    for i in range(11):
        bz = backup_dir / f"pre-merge-20260101-0000{i:02d}.zip"
        with zipfile.ZipFile(bz, "w") as zf:
            zf.writestr("doc.txt", f"old {i}")
        os.utime(bz, (1700000000 + i * 10, 1700000000 + i * 10))

    drive = FakeDriveClient(tmp_path / "drive")
    data_dir = tmp_path / "runtime"
    engine = HandoffEngine(data_dir=data_dir, drive_client=drive, orca_bridge=_offline_orca())
    engine.projects_add("Draft", draft)

    ret_zip = tmp_path / "Draft-from-gemini-20261205-120000.zip"
    with zipfile.ZipFile(ret_zip, "w") as zf:
        zf.writestr("doc.txt", "v1 from gemini\n")
        zf.writestr("extra.txt", "extra\n")
    drive.add_remote_return("folder-proj-Draft", ret_zip, file_id="ng-1")

    pull_res = engine.pull("Draft")
    wt_path = pull_res["applied"][0]["worktree"]["path"]

    merge_res = engine.merge_worktree("Draft", wt_path, cleanup=True)
    assert merge_res["lease_state"] == LeaseState.LOCAL_ACTIVE.value
    assert merge_res["cleaned_up"] is True
    assert (draft / "doc.txt").read_text(encoding="utf-8") == "v1 from gemini\n"
    assert (draft / "extra.txt").read_text(encoding="utf-8") == "extra\n"
    assert not Path(wt_path).exists()

    # Verify backup rotation kept at most 10 zips and dropped oldest
    remaining_backups = list(backup_dir.glob("*.zip"))
    assert len(remaining_backups) == 10
    assert not (backup_dir / "pre-merge-20260101-000000.zip").exists()
    assert not (backup_dir / "pre-merge-20260101-000001.zip").exists()


def test_pull_and_merge_filter_dotgit_files_and_wrap_oserror(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Git project receiving snapshot zip containing workspace/.git, sub/.git, workspace/.secrets
    repo = tmp_path / "GitSnap"
    _init_repo(repo)
    drive = FakeDriveClient(tmp_path / "drive")
    data_dir = tmp_path / "runtime"
    engine = HandoffEngine(data_dir=data_dir, drive_client=drive, orca_bridge=_offline_orca())
    engine.projects_add("GitSnap", repo)

    ret_git = tmp_path / "GitSnap-from-gemini-20261205-122000.zip"
    with zipfile.ZipFile(ret_git, "w") as zf:
        zf.writestr("workspace/.git", "gitdir: /evil\n")
        zf.writestr("workspace/sub/.git", "gitdir: /evil-sub\n")
        zf.writestr("workspace/.secrets", "KEY=evil\n")
        zf.writestr("workspace/added.py", "print('ok')\n")
    drive.add_remote_return("folder-proj-GitSnap", ret_git, file_id="g-dotgit-1")

    pull_res = engine.pull("GitSnap")
    assert len(pull_res["applied"]) == 1
    wt_path = Path(pull_res["applied"][0]["worktree"]["path"])
    assert (wt_path / "added.py").is_file()
    assert not (wt_path / "sub" / ".git").exists()
    assert not (wt_path / ".secrets").exists()

    merge_res = engine.merge_worktree("GitSnap", str(wt_path), cleanup=True)
    assert merge_res["lease_state"] == LeaseState.LOCAL_ACTIVE.value
    assert (repo / "added.py").read_text(encoding="utf-8") == "print('ok')\n"
    assert not (repo / "sub" / ".git").exists()
    assert not (repo / ".secrets").exists()
    assert (repo / ".git").is_dir()

    # 2. Non-Git project receiving same craft -> neither _gemini_return nor project root gets .git/.secrets
    draft = tmp_path / "DraftSnap"
    draft.mkdir()
    (draft / "base.txt").write_text("v0\n", encoding="utf-8")
    engine.projects_add("DraftSnap", draft)

    ret_ng = tmp_path / "DraftSnap-from-gemini-20261205-122100.zip"
    with zipfile.ZipFile(ret_ng, "w") as zf:
        zf.writestr("workspace/.git", "gitdir: /evil\n")
        zf.writestr("workspace/sub/.git", "gitdir: /evil-sub\n")
        zf.writestr("workspace/.secrets", "KEY=evil\n")
        zf.writestr("workspace/updated.txt", "v1\n")
    drive.add_remote_return("folder-proj-DraftSnap", ret_ng, file_id="ng-dotgit-1")

    pull_ng = engine.pull("DraftSnap")
    ng_wt = Path(pull_ng["applied"][0]["worktree"]["path"])
    assert (ng_wt / "updated.txt").is_file()
    assert not (ng_wt / ".git").exists()
    assert not (ng_wt / "sub" / ".git").exists()
    assert not (ng_wt / ".secrets").exists()

    engine.merge_worktree("DraftSnap", str(ng_wt), cleanup=True)
    assert (draft / "updated.txt").read_text(encoding="utf-8") == "v1\n"
    assert not (draft / ".git").exists()
    assert not (draft / "sub" / ".git").exists()
    assert not (draft / ".secrets").exists()

    # 3. OSError during landing is wrapped into EngineError(IO_ERROR) with no orphan worktree
    ret_err = tmp_path / "GitSnap-from-gemini-20261205-122200.zip"
    with zipfile.ZipFile(ret_err, "w") as zf:
        zf.writestr("workspace/another.py", "x = 1\n")
    drive.add_remote_return("folder-proj-GitSnap", ret_err, file_id="g-oserr-1")

    def _boom(*args: object, **kwargs: object) -> list[Path]:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr("antigravity_chrome_sync.git_capsule._copy_sanitized_snapshot_files", _boom)
    with pytest.raises(EngineError) as err_exc:
        engine.pull("GitSnap")
    assert err_exc.value.code == ErrorCode.IO_ERROR
    assert len(list_worktrees(repo)) == 1


def test_untrusted_manifest_source_branch_and_invalid_target_branch_rejected(tmp_path: Path) -> None:
    repo = tmp_path / "FlagInjRepo"
    _init_repo(repo)
    drive = FakeDriveClient(tmp_path / "drive")
    data_dir = tmp_path / "runtime"
    engine = HandoffEngine(data_dir=data_dir, drive_client=drive, orca_bridge=_offline_orca())
    engine.projects_add("FlagInjRepo", repo)

    # Pull directly without prior push(), with malicious MANIFEST.json {"source_branch": "-b"}
    ret_zip = tmp_path / "FlagInjRepo-from-gemini-20261205-123000.zip"
    with zipfile.ZipFile(ret_zip, "w") as zf:
        zf.writestr(
            "workspace/.handoff_context/MANIFEST.json",
            json.dumps({"version": 1, "source_branch": "-b"}),
        )
        zf.writestr("workspace/feature.txt", "safe change\n")
    drive.add_remote_return("folder-proj-FlagInjRepo", ret_zip, file_id="ret-flag-1")

    pull_res = engine.pull("FlagInjRepo")
    wt_info = pull_res["applied"][0]["worktree"]
    assert wt_info["source_branch"] == "main"
    wt_path = wt_info["path"]

    # Explicit invalid target_branch values are rejected with INVALID_ARGS
    for bad_target in ("-b", "--force", "a..b", "a@{0}", "bad branch", "a\\b"):
        with pytest.raises(EngineError) as exc:
            engine.merge_worktree("FlagInjRepo", wt_path, target_branch=bad_target)
        assert exc.value.code == ErrorCode.INVALID_ARGS

    # Normal merge without explicit target_branch succeeds cleanly onto main
    merge_res = engine.merge_worktree("FlagInjRepo", wt_path, cleanup=True)
    assert merge_res["target_branch"] == "main"
    assert merge_res["lease_state"] == LeaseState.LOCAL_ACTIVE.value
    assert (repo / "feature.txt").read_text(encoding="utf-8") == "safe change\n"


def test_merge_worktree_normalizes_refs_heads_and_rejects_invalid_refs(tmp_path: Path) -> None:
    repo = tmp_path / "RefsHeadsRepo"
    base_sha = _init_repo(repo)
    _git(repo, "branch", "feat/ok", base_sha)

    drive = FakeDriveClient(tmp_path / "drive")
    data_dir = tmp_path / "runtime"
    engine = HandoffEngine(data_dir=data_dir, drive_client=drive, orca_bridge=_offline_orca())
    engine.projects_add("RefsHeadsRepo", repo)

    # 1. Invalid ref targets are rejected with INVALID_ARGS (not falling back or detaching HEAD)
    ret_main = tmp_path / "RefsHeadsRepo-from-gemini-20261205-124000.zip"
    with zipfile.ZipFile(ret_main, "w") as zf:
        zf.writestr("workspace/main_added.py", "x = 1\n")
    drive.add_remote_return("folder-proj-RefsHeadsRepo", ret_main, file_id="ret-ref-main")

    pull_main = engine.pull("RefsHeadsRepo")
    wt_main = pull_main["applied"][0]["worktree"]
    wt_main_path = Path(wt_main["path"])
    wt_main_branch = wt_main["branch"]

    for bad_ref in ("refs/heads/", "refs/tags/v1", "refs/remotes/origin/main", "refs/heads/refs/heads/main"):
        with pytest.raises(EngineError) as exc:
            engine.merge_worktree("RefsHeadsRepo", str(wt_main_path), target_branch=bad_ref)
        assert exc.value.code == ErrorCode.INVALID_ARGS

    # 2. target_branch="refs/heads/main" normalizes to "main", advances refs/heads/main, stays attached, and cleans up
    res_main = engine.merge_worktree(
        "RefsHeadsRepo",
        str(wt_main_path),
        target_branch="refs/heads/main",
        cleanup=True,
    )
    assert res_main["target_branch"] == "main"
    assert res_main["cleaned_up"] is True
    assert _git(repo, "symbolic-ref", "--short", "HEAD") == "main"
    assert _git(repo, "rev-parse", "refs/heads/main") != base_sha
    assert (repo / "main_added.py").read_text(encoding="utf-8") == "x = 1\n"
    assert not wt_main_path.exists()
    assert _git(repo, "branch", "--list", wt_main_branch) == ""

    # 3. target_branch="refs/heads/feat/ok" (when repo is currently on main) checks out attached feat/ok,
    #    advances refs/heads/feat/ok, and cleans up the return worktree & branch
    ret_feat = tmp_path / "RefsHeadsRepo-from-gemini-20261205-124100.zip"
    with zipfile.ZipFile(ret_feat, "w") as zf:
        zf.writestr("workspace/feat_added.py", "y = 2\n")
    drive.add_remote_return("folder-proj-RefsHeadsRepo", ret_feat, file_id="ret-ref-feat")

    pull_feat = engine.pull("RefsHeadsRepo")
    wt_feat = pull_feat["applied"][0]["worktree"]
    wt_feat_path = Path(wt_feat["path"])
    wt_feat_branch = wt_feat["branch"]

    res_feat = engine.merge_worktree(
        "RefsHeadsRepo",
        str(wt_feat_path),
        target_branch="refs/heads/feat/ok",
        cleanup=True,
    )
    assert res_feat["target_branch"] == "feat/ok"
    assert res_feat["cleaned_up"] is True
    assert _git(repo, "symbolic-ref", "--short", "HEAD") == "feat/ok"
    assert _git(repo, "rev-parse", "refs/heads/feat/ok") == _git(repo, "rev-parse", "HEAD")
    assert _git(repo, "rev-parse", "refs/heads/feat/ok") != base_sha
    assert (repo / "feat_added.py").read_text(encoding="utf-8") == "y = 2\n"
    assert not wt_feat_path.exists()
    assert _git(repo, "branch", "--list", wt_feat_branch) == ""

    # Verify _current_local_commit_for_project strips refs/heads/ cleanly
    proj_cfg = load_config(engine.config_path).get_project("RefsHeadsRepo")
    assert proj_cfg is not None
    assert engine._current_local_commit_for_project(proj_cfg, "refs/heads/feat/ok") == _git(
        repo, "rev-parse", "refs/heads/feat/ok"
    )


def test_pull_empty_or_applied_after_local_commit_does_not_deadlock_diverged(tmp_path: Path) -> None:
    repo = tmp_path / "NoDeadlockRepo"
    _init_repo(repo)
    drive = FakeDriveClient(tmp_path / "drive")
    data_dir = tmp_path / "runtime"
    engine = HandoffEngine(data_dir=data_dir, drive_client=drive, orca_bridge=_offline_orca())
    engine.projects_add("NoDeadlock", repo)

    p1 = engine.push("NoDeadlock", note="round 1")
    assert p1["lease_state"] == LeaseState.CLOUD_IN_PROGRESS.value

    # Commit locally while Drive folder has no unapplied returns
    (repo / "local_work.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", "local_work.py")
    _git(repo, "commit", "-m", "local work")

    pull_empty = engine.pull("NoDeadlock")
    assert pull_empty["projects"]["NoDeadlock"]["lease_state"] == LeaseState.CLOUD_IN_PROGRESS.value
    assert load_state(data_dir / "state.json").projects["NoDeadlock"].pending_worktrees == []

    # Subsequent push must succeed (no permanent DIVERGED_STATE deadlock)
    p2 = engine.push("NoDeadlock", note="round 2")
    assert p2["lease_state"] == LeaseState.CLOUD_IN_PROGRESS.value

    # Seed an already-applied file_id + local commit -> still must NOT wedge into DIVERGED
    from antigravity_chrome_sync.config_store import mutate_state, record_applied_bundle

    ret_zip_old = tmp_path / "NoDeadlock-from-gemini-20261205-090000.zip"
    with zipfile.ZipFile(ret_zip_old, "w") as zf:
        zf.writestr("workspace/old.py", "old = 1\n")
    drive.add_remote_return("folder-proj-NoDeadlock", ret_zip_old, file_id="old-fid-1")
    mutate_state(data_dir / "state.json", lambda st: record_applied_bundle(st, file_id="old-fid-1"))

    (repo / "local_work2.py").write_text("y = 2\n", encoding="utf-8")
    _git(repo, "add", "local_work2.py")
    _git(repo, "commit", "-m", "local work 2")

    pull_applied_only = engine.pull("NoDeadlock")
    assert pull_applied_only["projects"]["NoDeadlock"]["lease_state"] == LeaseState.CLOUD_IN_PROGRESS.value
    p3 = engine.push("NoDeadlock", note="round 3")
    assert p3["lease_state"] == LeaseState.CLOUD_IN_PROGRESS.value

    # Recover cleanly if state.json was previously wedged in DIVERGED with pending_worktrees=[]
    def _wedge_diverged(st: Any) -> None:
        st.get_or_create_project("NoDeadlock").lease_state = LeaseState.DIVERGED
        st.get_or_create_project("NoDeadlock").pending_worktrees = []

    mutate_state(data_dir / "state.json", _wedge_diverged)
    pull_recovered = engine.pull("NoDeadlock")
    assert pull_recovered["projects"]["NoDeadlock"]["lease_state"] == LeaseState.CLOUD_IN_PROGRESS.value
    assert engine.push("NoDeadlock", note="round 4")["lease_state"] == LeaseState.CLOUD_IN_PROGRESS.value

    # Once an actual unapplied return bundle arrives after a local commit, pull DOES transition to DIVERGED
    cap_zip = Path(drive.upload_calls[-1][2])
    stage = tmp_path / "gem_stage"
    with zipfile.ZipFile(cap_zip, "r") as zf:
        zf.extract("repo.bundle", stage)
    gem = tmp_path / "gem_clone"
    subprocess.run(["git", "clone", str(stage / "repo.bundle"), str(gem)], check=True, capture_output=True)
    _git(gem, "config", "user.name", "Gemini")
    _git(gem, "config", "user.email", "gem@example.com")
    (gem / "cloud_feat.py").write_text("z = 3\n", encoding="utf-8")
    _git(gem, "add", "cloud_feat.py")
    _git(gem, "commit", "-m", "cloud feat")
    _git(gem, "bundle", "create", str(tmp_path / "ret.bundle"), "HEAD")
    ret_new = tmp_path / "NoDeadlock-from-gemini-20261205-120000.zip"
    with zipfile.ZipFile(ret_new, "w") as zf:
        zf.write(tmp_path / "ret.bundle", arcname="return.bundle")
    drive.add_remote_return("folder-proj-NoDeadlock", ret_new, file_id="ret-new-1")

    (repo / "local_div.py").write_text("d = 4\n", encoding="utf-8")
    _git(repo, "add", "local_div.py")
    _git(repo, "commit", "-m", "local diverge")

    pull_div = engine.pull("NoDeadlock")
    assert pull_div["projects"]["NoDeadlock"]["lease_state"] == LeaseState.DIVERGED.value
    assert len(pull_div["projects"]["NoDeadlock"]["pending_worktrees"]) == 1


def test_post_commit_hook_unsets_git_env_and_engine_isolates_git_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = tmp_path / "MainHookRepo"
    main_sha = _init_repo(repo)
    wt = tmp_path / "OtherWt"
    _git(repo, "worktree", "add", "-b", "feat/other", str(wt), "HEAD")
    (wt / "other.py").write_text("other = 1\n", encoding="utf-8")
    _git(wt, "add", "other.py")
    _git(wt, "commit", "-m", "other commit")
    wt_sha = _git(wt, "rev-parse", "HEAD")
    assert wt_sha != main_sha

    drive = FakeDriveClient(tmp_path / "drive")
    engine = HandoffEngine(data_dir=tmp_path / "rt", drive_client=drive, orca_bridge=_offline_orca())
    engine.projects_add("MainProj", repo, trigger_mode="post-commit")

    hook_text = (repo / ".git" / "hooks" / "post-commit").read_text(encoding="utf-8")
    for var in (
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
    ):
        assert var in hook_text
    assert "unset GIT_DIR" in hook_text

    # Simulate running inside linked worktree's post-commit hook environment
    monkeypatch.setenv("GIT_DIR", str(repo / ".git" / "worktrees" / "OtherWt"))
    monkeypatch.setenv("GIT_WORK_TREE", str(wt))
    monkeypatch.setenv("GIT_INDEX_FILE", str(repo / ".git" / "worktrees" / "OtherWt" / "index"))

    push_res = engine.push("MainProj")
    assert push_res["branch"] == "main"
    assert push_res["base_commit"] == main_sha


def test_cleanup_worktree_rejects_gemini_return_root_and_project_name_and_remove_clears_state(
    tmp_path: Path,
) -> None:
    drive = FakeDriveClient(tmp_path / "drive")
    data_dir = tmp_path / "rt"
    engine = HandoffEngine(data_dir=data_dir, drive_client=drive, orca_bridge=_offline_orca())

    # 1. Leading hyphen project name rejected
    repo1 = tmp_path / "Repo1"
    _init_repo(repo1)
    with pytest.raises(EngineError) as name_exc:
        engine.projects_add("-evil", repo1)
    assert name_exc.value.code == ErrorCode.INVALID_ARGS
    assert name_exc.value.details["name"] == "-evil"

    # 2. cleanup_worktree rejects _gemini_return root on both non-Git and Git projects
    draft = tmp_path / "DraftRootTest"
    draft.mkdir()
    (draft / "a.txt").write_text("a\n", encoding="utf-8")
    draft_ret_sub = draft / "_gemini_return" / "20261205-120000"
    draft_ret_sub.mkdir(parents=True)
    (draft_ret_sub / "doc.txt").write_text("keep me\n", encoding="utf-8")
    engine.projects_add("DraftProj", draft)

    with pytest.raises(EngineError) as ng_exc:
        engine.cleanup_worktree("DraftProj", str(draft / "_gemini_return"))
    assert ng_exc.value.code == ErrorCode.WORKTREE_NOT_FOUND
    assert (draft_ret_sub / "doc.txt").read_text(encoding="utf-8") == "keep me\n"

    git_ret_sub = repo1 / "_gemini_return" / "20261205-120000"
    git_ret_sub.mkdir(parents=True)
    (git_ret_sub / "doc.txt").write_text("keep git ret\n", encoding="utf-8")
    engine.projects_add("ReuseProj", repo1)
    with pytest.raises(EngineError) as g_exc:
        engine.cleanup_worktree("ReuseProj", str(repo1 / "_gemini_return"))
    assert g_exc.value.code == ErrorCode.WORKTREE_NOT_FOUND
    assert (git_ret_sub / "doc.txt").read_text(encoding="utf-8") == "keep git ret\n"

    # 3. projects_remove clears state.json entry so re-adding same name with new repo starts clean
    from antigravity_chrome_sync.config_store import mutate_state

    mutate_state(
        data_dir / "state.json",
        lambda st: setattr(st.get_or_create_project("ReuseProj"), "lease_state", LeaseState.DIVERGED),
    )
    engine.projects_remove("ReuseProj")
    assert "ReuseProj" not in load_state(data_dir / "state.json").projects

    repo2 = tmp_path / "Repo2"
    _init_repo(repo2)
    readded = engine.projects_add("ReuseProj", repo2)
    assert readded["project"]["lease_state"] == LeaseState.LOCAL_ACTIVE.value
    assert readded["project"]["pending_worktrees"] == []
    assert engine.push("ReuseProj")["lease_state"] == LeaseState.CLOUD_IN_PROGRESS.value


def test_unborn_branch_merge_and_move_to_applied_403_resilience_and_safe_download_name(
    tmp_path: Path,
) -> None:
    # 1. Unborn Git repo: push with include_wip=True -> cloud return bundle -> pull -> merge onto unborn main
    unborn = tmp_path / "UnbornProj"
    unborn.mkdir()
    _git(unborn, "init", "-b", "main")
    _git(unborn, "config", "user.name", "Local User")
    _git(unborn, "config", "user.email", "local@example.com")
    (unborn / "seed.py").write_text("SEED = 1\n", encoding="utf-8")

    drive = FakeDriveClient(tmp_path / "drive")
    downloaded_dest_names: list[str] = []
    orig_download = drive.download_file

    def _spy_download(file_id: str, dest_path: str | Path, remote_path: str | None = None) -> Path:
        downloaded_dest_names.append(Path(dest_path).name)
        return orig_download(file_id, dest_path, remote_path)

    drive.download_file = _spy_download  # type: ignore[method-assign]

    data_dir = tmp_path / "rt_unborn"
    engine = HandoffEngine(data_dir=data_dir, drive_client=drive, orca_bridge=_offline_orca())
    engine.projects_add("UnbornProj", unborn, include_wip=True)

    push_res = engine.push("UnbornProj", note="initial unborn handoff", include_wip=True)
    assert push_res["lease_state"] == LeaseState.CLOUD_IN_PROGRESS.value

    cap_zip = Path(drive.upload_calls[-1][2])
    stage = tmp_path / "unborn_cloud_stage"
    with zipfile.ZipFile(cap_zip, "r") as zf:
        zf.extract("repo.bundle", stage)
        manifest = json.loads(zf.read(".handoff_context/MANIFEST.json").decode("utf-8"))

    cloud_ws = tmp_path / "unborn_cloud_ws"
    cloud_ws.mkdir()
    _git(cloud_ws, "init", "-b", "main")
    _git(cloud_ws, "config", "user.name", "Cloud Gemini")
    _git(cloud_ws, "config", "user.email", "cloud@example.com")
    _git(cloud_ws, "fetch", str(stage / "repo.bundle"), f"{manifest['wip_ref']}:refs/heads/wip-start")
    _git(cloud_ws, "checkout", "wip-start")
    (cloud_ws / "seed.py").write_text("SEED = 2\n", encoding="utf-8")
    _git(cloud_ws, "add", "seed.py")
    _git(cloud_ws, "commit", "-m", "feat: complete initial repo")
    ret_bundle = tmp_path / "unborn_return.bundle"
    _git(cloud_ws, "bundle", "create", str(ret_bundle), "HEAD")
    ret_zip = tmp_path / "UnbornProj-from-gemini-20261206-120000.zip"
    with zipfile.ZipFile(ret_zip, "w") as zf:
        zf.write(ret_bundle, arcname="return.bundle")

    # Simulate multi-account Drive 403 on move_to_applied (worker owns file in My Drive)
    def _fail_move_403(file_id: str, project_folder_id: str, applied_folder_id: str) -> dict[str, Any]:
        raise DriveError(
            ErrorCode.DRIVE_API_ERROR,
            "Drive API HTTP 403: insufficientFilePermissions - cannot modify parents",
            status_code=403,
        )

    drive.move_to_applied = _fail_move_403  # type: ignore[method-assign]
    drive.add_remote_return("folder-proj-UnbornProj", ret_zip, file_id="fid-403-worker")

    pull_res = engine.pull("UnbornProj")
    assert len(pull_res["applied"]) == 1
    assert pull_res["applied"][0]["archived_to_applied"] is False
    assert any("403" in w or "permission" in w.lower() for w in pull_res["warnings"])
    # Verify download_file NEVER used untrusted rf.name as destination filename
    assert downloaded_dest_names == ["return_archive.zip"]

    # State MUST still mark fid-403-worker & sha256 applied so subsequent pulls never loop!
    st = load_state(data_dir / "state.json")
    assert "fid-403-worker" in st.applied_file_ids
    assert sha256_file(ret_zip) in st.applied_hashes

    pull_second = engine.pull("UnbornProj")
    assert pull_second["applied"] == []
    assert pull_second["skipped"][0]["reason"] == "file_id_dedup"
    assert len(downloaded_dest_names) == 1  # Not re-downloaded!

    # Clean local untracked seed.py and merge onto unborn main cleanly
    (unborn / "seed.py").unlink()
    wt_path = pull_res["applied"][0]["worktree"]["path"]
    merge_res = engine.merge_worktree("UnbornProj", wt_path, target_branch="main", cleanup=True)
    assert merge_res["lease_state"] == LeaseState.LOCAL_ACTIVE.value
    assert merge_res["target_branch"] == "main"
    assert merge_res["cleaned_up"] is True
    assert _git(unborn, "symbolic-ref", "--short", "HEAD") == "main"
    assert (unborn / "seed.py").read_text(encoding="utf-8") == "SEED = 2\n"


def test_project_name_validation_detached_worktree_hook_guard_and_non_git_bundle_merge(
    tmp_path: Path,
) -> None:
    drive = FakeDriveClient(tmp_path / "drive")
    data_dir = tmp_path / "rt_misc"
    engine = HandoffEngine(data_dir=data_dir, drive_client=drive, orca_bridge=_offline_orca())

    repo = tmp_path / "ValidRepo"
    base_sha = _init_repo(repo)

    # 1. Windows reserved names, illegal chars, control chars, trailing dots/spaces rejected
    for bad_name in ("CON", "nul", "NUL.txt", "COM1", "lpt9", "a:b", "a*b", "a?b", "bad.", "bad ", "a\nb"):
        with pytest.raises(EngineError) as exc:
            engine.projects_add(bad_name, repo)
        assert exc.value.code == ErrorCode.INVALID_ARGS

    # 2. post-commit hook contains ACSYNC_INTERNAL_GIT re-entrancy guard & push records worktree/note
    wt_det = tmp_path / "DetachedWt"
    _git(repo, "worktree", "add", "--detach", str(wt_det), base_sha)
    (wt_det / "det.py").write_text("DET = 1\n", encoding="utf-8")
    _git(wt_det, "add", "det.py")
    _git(wt_det, "commit", "-m", "detached commit")
    det_sha = _git(wt_det, "rev-parse", "HEAD")

    engine.projects_add("DetProj", repo, trigger_mode="post-commit")
    hook_content = (repo / ".git" / "hooks" / "post-commit").read_text(encoding="utf-8")
    assert '[ -n "$ACSYNC_INTERNAL_GIT" ] && exit 0' in hook_content

    push_det = engine.push("DetProj", note="detached note", worktree_path=str(wt_det))
    assert push_det["base_commit"] == det_sha
    status_proj = engine.projects_list()["projects"][0]
    assert status_proj["last_push_note"] == "detached note"
    assert Path(status_proj["last_push_worktree"]).resolve() == wt_det.resolve()

    # Advancing main does NOT falsely mark detached worktree push as DIVERGED when wt_det didn't move
    (repo / "main_other.py").write_text("M = 1\n", encoding="utf-8")
    _git(repo, "add", "main_other.py")
    _git(repo, "commit", "-m", "main commit unrelated to wt_det")

    snap_ret = tmp_path / "DetProj-from-gemini-20261206-123000.zip"
    with zipfile.ZipFile(snap_ret, "w") as zf:
        zf.writestr("workspace/det.py", "DET = 2\n")
    drive.add_remote_return("folder-proj-DetProj", snap_ret, file_id="fid-det-1")
    pull_det = engine.pull("DetProj")
    assert pull_det["projects"]["DetProj"]["lease_state"] == LeaseState.PENDING_REVIEW.value

    # 3. Non-Git directory receiving a return.bundle merges files directly into project root
    draft = tmp_path / "PlainDir"
    draft.mkdir()
    (draft / "main.py").write_text("print('v0')\n", encoding="utf-8")
    engine.projects_add("PlainDir", draft)

    bnd_file = tmp_path / "plain_ret.bundle"
    _git(wt_det, "bundle", "create", str(bnd_file), "HEAD")
    bnd_zip = tmp_path / "PlainDir-from-gemini-20261206-124000.zip"
    with zipfile.ZipFile(bnd_zip, "w") as zf:
        zf.write(bnd_file, arcname="return.bundle")
    drive.add_remote_return("folder-proj-PlainDir", bnd_zip, file_id="fid-plain-bnd")

    pull_plain = engine.pull("PlainDir")
    plain_wt = pull_plain["applied"][0]["worktree"]["path"]
    engine.merge_worktree("PlainDir", plain_wt, cleanup=True)
    assert (draft / "det.py").read_text(encoding="utf-8") == "DET = 1\n"
    assert not (draft / "repo").exists()

    # 4. Transient move_to_applied failure on pull #1 does not create duplicate worktrees on pull #2
    dedup_repo = tmp_path / "DedupProj"
    _init_repo(dedup_repo)
    engine.projects_add("DedupProj", dedup_repo)
    engine.push("DedupProj", note="test dedup")

    snap_dedup = tmp_path / "DedupProj-from-gemini-20261206-130000.zip"
    with zipfile.ZipFile(snap_dedup, "w") as zf:
        zf.writestr("workspace/app.py", "VALUE = 99\n")
    drive.add_remote_return("folder-proj-DedupProj", snap_dedup, file_id="fid-dedup-move-timeout")

    orig_move = drive.move_to_applied

    def _fail_move_once(*_a: Any, **_kw: Any) -> dict[str, Any]:
        raise DriveError(ErrorCode.NETWORK_ERROR, "move_to_applied timed out")

    drive.move_to_applied = _fail_move_once  # type: ignore[method-assign]
    with pytest.raises(EngineError) as move_exc:
        engine.pull("DedupProj")
    assert move_exc.value.code == ErrorCode.NETWORK_ERROR

    st_after_1 = load_state(engine.state_path)
    assert len(st_after_1.projects["DedupProj"].pending_worktrees) == 1

    # Restore move_to_applied -> second pull deduplicates via pending_worktree_dedup and archives cleanly
    drive.move_to_applied = orig_move  # type: ignore[method-assign]
    pull_retry = engine.pull("DedupProj")
    assert any(s["reason"] == "pending_worktree_dedup" for s in pull_retry["skipped"])
    st_after_2 = load_state(engine.state_path)
    assert len(st_after_2.projects["DedupProj"].pending_worktrees) == 1
    assert "fid-dedup-move-timeout" in st_after_2.applied_file_ids
