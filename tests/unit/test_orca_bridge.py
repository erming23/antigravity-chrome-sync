"""Unit tests for antigravity_chrome_sync.orca_bridge."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from antigravity_chrome_sync.models import ErrorCode
from antigravity_chrome_sync.orca_bridge import OrcaBridge, OrcaError
from antigravity_chrome_sync.security import collect_project_files


def _cp(cmd: list[str], rc: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(cmd, rc, stdout=stdout, stderr=stderr)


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
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")
    (repo / "README.md").write_text("# Demo\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "initial commit")
    return _git(repo, "rev-parse", "HEAD")


def test_is_available_states(tmp_path: Path) -> None:
    def run_ready(cmd: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        return _cp(
            cmd,
            0,
            json.dumps(
                {
                    "ok": True,
                    "result": {
                        "app": {"running": True},
                        "runtime": {"reachable": True, "state": "ready"},
                        "graph": {"state": "ready"},
                    },
                }
            ),
        )

    assert OrcaBridge(runner=run_ready).is_available() is True

    # graph omitted -> still ready
    def run_no_graph(cmd: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        return _cp(
            cmd,
            0,
            json.dumps(
                {
                    "ok": True,
                    "result": {
                        "app": {"running": True},
                        "runtime": {"reachable": True, "state": "ready"},
                    },
                }
            ),
        )

    assert OrcaBridge(runner=run_no_graph).is_available() is True

    # app not running / runtime unreachable / graph loading
    for bad_payload in [
        {"ok": True, "result": {"app": {"running": False}, "runtime": {"reachable": True, "state": "ready"}}},
        {"ok": True, "result": {"app": {"running": True}, "runtime": {"reachable": False, "state": "error"}}},
        {
            "ok": True,
            "result": {
                "app": {"running": True},
                "runtime": {"reachable": True, "state": "ready"},
                "graph": {"state": "loading"},
            },
        },
        {"ok": False, "error": {"code": "err"}},
    ]:
        bridge = OrcaBridge(runner=lambda c, t, p=bad_payload: _cp(c, 0, json.dumps(p)))
        assert bridge.is_available() is False

    # Invalid JSON / FileNotFoundError / TimeoutExpired
    assert OrcaBridge(runner=lambda c, t: _cp(c, 0, "not-json")).is_available() is False

    def raise_fnf(cmd: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError("orca missing")

    def raise_to(cmd: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd, timeout)

    assert OrcaBridge(runner=raise_fnf).is_available() is False
    assert OrcaBridge(runner=raise_to).is_available() is False


def test_find_managed_repo_windows_normalization_and_kind_filter(tmp_path: Path) -> None:
    repo = tmp_path / "MyProject"
    _init_git_repo(repo)
    wt = tmp_path / "MyProject-wt"
    _git(repo, "worktree", "add", "-b", "feat/x", str(wt), "HEAD")

    folder_only = tmp_path / "FolderProj"
    folder_only.mkdir()

    # Windows is case-insensitive; POSIX paths must keep their original casing.
    mixed_repo_path = str(repo).replace("\\", "/")
    mixed_folder_path = str(folder_only).replace("\\", "/")
    if os.name == "nt":
        mixed_repo_path = mixed_repo_path.upper()

    def runner(cmd: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        return _cp(
            cmd,
            0,
            json.dumps(
                {
                    "ok": True,
                    "result": {
                        "repos": [
                            {"id": "repo-git-1", "path": mixed_repo_path, "displayName": "MyProject", "kind": "git"},
                            {"id": "repo-folder-2", "path": mixed_folder_path, "displayName": "FolderProj", "kind": "folder"},
                        ]
                    },
                }
            ),
        )

    bridge = OrcaBridge(runner=runner)
    found_main = bridge.find_managed_repo(repo)
    assert found_main is not None
    assert found_main.id == "repo-git-1"
    assert found_main.kind == "git"

    # Linked worktree resolves via git common root to same Orca repo
    found_from_wt = bridge.find_managed_repo(wt)
    assert found_from_wt is not None
    assert found_from_wt.id == "repo-git-1"

    # kind="folder" must NOT match as a managed git repo
    assert bridge.find_managed_repo(folder_only) is None


def test_create_and_remove_worktree_via_orca_mock(tmp_path: Path) -> None:
    repo = tmp_path / "DemoRepo"
    head_sha = _init_git_repo(repo)
    wt_expected = tmp_path / "orca-wt-1"
    wt_expected.mkdir()
    calls: list[list[str]] = []

    def runner(cmd: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        sub = cmd[1:3]
        if sub == ["status", "--json"]:
            return _cp(
                cmd,
                0,
                json.dumps(
                    {
                        "ok": True,
                        "result": {
                            "app": {"running": True},
                            "runtime": {"reachable": True, "state": "ready"},
                            "graph": {"state": "ready"},
                        },
                    }
                ),
            )
        if sub == ["repo", "list"]:
            return _cp(
                cmd,
                0,
                json.dumps(
                    {
                        "ok": True,
                        "result": {
                            "repos": [
                                {"id": "r-123", "path": str(repo).replace("\\", "/"), "displayName": "DemoRepo", "kind": "git"}
                            ]
                        },
                    }
                ),
            )
        if sub == ["worktree", "create"]:
            # Verify bare repo_id (no id: prefix), --no-parent, --setup skip
            assert "--repo" in cmd and cmd[cmd.index("--repo") + 1] == "r-123"
            assert "--no-parent" in cmd
            assert "--setup" in cmd and cmd[cmd.index("--setup") + 1] == "skip"
            return _cp(
                cmd,
                0,
                json.dumps(
                    {
                        "ok": True,
                        "result": {
                            "worktree": {
                                "id": f"r-123::{wt_expected}",
                                "path": str(wt_expected),
                                "branch": "refs/heads/gemini/main-1",
                                "head": head_sha,
                            }
                        },
                    }
                ),
            )
        if sub == ["worktree", "rm"]:
            assert "--worktree" in cmd and cmd[cmd.index("--worktree") + 1] == f"r-123::{wt_expected}"
            assert "--delete-branch" in cmd
            assert "--force" in cmd
            return _cp(cmd, 0, json.dumps({"ok": True, "result": {}}))
        raise AssertionError(f"Unexpected orca cmd: {cmd}")

    bridge = OrcaBridge(runner=runner)
    created = bridge.create_worktree(repo, "wt-1", "gemini/main-1", head_sha)
    assert created.via_orca is True
    assert created.branch == "gemini/main-1"  # refs/heads/ stripped
    assert created.path == wt_expected.resolve()
    assert created.id == f"r-123::{wt_expected}"

    removed = bridge.remove_worktree(
        repo,
        created.path,
        worktree_id=created.id,
        via_orca=True,
        force=True,
        delete_branch=True,
        branch_name=created.branch,
    )
    assert removed.removed is True
    assert removed.via_orca is True
    assert removed.branch_deleted is True


def test_git_worktree_fallback_placed_outside_repo_root(tmp_path: Path) -> None:
    repo = tmp_path / "FallbackRepo"
    head_sha = _init_git_repo(repo)

    # Orca unavailable -> fallback to real git worktree add
    bridge = OrcaBridge(
        runner=lambda c, t: _cp(c, 1, json.dumps({"ok": False, "error": {"code": "down"}})),
    )
    created = bridge.create_worktree(repo, "review-1", "gemini/main-review", head_sha)
    assert created.via_orca is False
    assert created.path.is_dir()
    assert not created.path.resolve().is_relative_to(repo.resolve())
    assert (created.path / "README.md").is_file()

    # Add a new file inside fallback worktree and ensure collect_project_files(repo) stays clean
    (created.path / "gemini_only.txt").write_text("from gemini\n", encoding="utf-8")
    main_files = {p.relative_to(repo).as_posix() for p in collect_project_files(repo)}
    assert main_files == {"README.md"}

    # Clean up via fallback remove_worktree with force & delete_branch
    rm_res = bridge.remove_worktree(
        repo,
        created.path,
        via_orca=False,
        force=True,
        delete_branch=True,
        branch_name=created.branch,
    )
    assert rm_res.removed is True
    assert rm_res.via_orca is False
    assert rm_res.branch_deleted is True
    assert not created.path.exists()

    # Verify invalid base_ref raises OrcaError(GIT_ERROR)
    with pytest.raises(OrcaError) as exc_info:
        bridge.create_worktree(repo, "bad", "gemini/bad", "deadbeef" * 5)
    assert exc_info.value.code == ErrorCode.GIT_ERROR


def test_remove_worktree_via_orca_false_skips_orca_cli_even_with_path_id(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "ActiveOrcaFallbackRepo"
    head_sha = _init_git_repo(repo)
    orca_calls: list[list[str]] = []

    def runner(cmd: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        orca_calls.append(cmd)
        sub = cmd[1:3]
        if sub == ["status", "--json"]:
            return _cp(
                cmd,
                0,
                json.dumps(
                    {
                        "ok": True,
                        "result": {
                            "app": {"running": True},
                            "runtime": {"reachable": True, "state": "ready"},
                            "graph": {"state": "ready"},
                        },
                    }
                ),
            )
        if sub == ["repo", "list"]:
            # Repo is NOT registered in Orca, so create_worktree falls back to git worktree add
            return _cp(cmd, 0, json.dumps({"ok": True, "result": {"repos": []}}))
        raise AssertionError(f"Unexpected orca cmd: {cmd}")

    bridge = OrcaBridge(runner=runner)
    created = bridge.create_worktree(repo, "fb-1", "gemini/fb-1", head_sha)
    assert created.via_orca is False
    assert created.id == str(created.path)
    orca_calls.clear()
    capsys.readouterr()

    # Even with worktree_id=created.id (filesystem path) and Orca active,
    # remove_worktree(via_orca=False) must NOT call `orca worktree rm` or emit WARN logs.
    rm_res = bridge.remove_worktree(
        repo,
        created.path,
        worktree_id=created.id,
        via_orca=False,
        force=True,
        delete_branch=True,
        branch_name=created.branch,
    )
    assert rm_res.removed is True
    assert rm_res.via_orca is False
    assert rm_res.branch_deleted is True
    assert not created.path.exists()
    assert orca_calls == []
    captured = capsys.readouterr()
    assert "orca_worktree_rm_fallback" not in captured.err
    assert "WARN" not in captured.err

    # Conversely, an explicit Orca ID containing '::' triggers `orca worktree rm` even when via_orca=False
    explicit_calls: list[list[str]] = []

    def runner_explicit(cmd: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        explicit_calls.append(cmd)
        sub = cmd[1:3]
        if sub == ["status", "--json"]:
            return _cp(
                cmd,
                0,
                json.dumps(
                    {
                        "ok": True,
                        "result": {
                            "app": {"running": True},
                            "runtime": {"reachable": True, "state": "ready"},
                            "graph": {"state": "ready"},
                        },
                    }
                ),
            )
        if sub == ["worktree", "rm"]:
            return _cp(cmd, 0, json.dumps({"ok": True, "result": {}}))
        raise AssertionError(f"Unexpected orca cmd: {cmd}")

    wt_dummy = tmp_path / "dummy-orca-wt"
    bridge2 = OrcaBridge(runner=runner_explicit)
    rm_explicit = bridge2.remove_worktree(
        repo,
        wt_dummy,
        worktree_id=f"r-999::{wt_dummy}",
        via_orca=False,
        force=True,
        delete_branch=True,
        branch_name="gemini/dummy",
    )
    assert rm_explicit.via_orca is True
    assert any(c[1:3] == ["worktree", "rm"] for c in explicit_calls)


def test_linux_gnome_screen_reader_collision_guard_and_probe_caching(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import antigravity_chrome_sync.orca_bridge as ob_mod

    monkeypatch.delenv("ORCA_CLI_COMMAND", raising=False)
    monkeypatch.setattr(ob_mod.sys, "platform", "linux")

    # 1. /usr/bin/orca and /bin/orca on Linux are rejected when ORCA_CLI_COMMAND is unset
    for sys_orca in ("/usr/bin/orca", "/bin/orca"):
        monkeypatch.setattr(ob_mod.shutil, "which", lambda name, p=sys_orca: None if name == "orca.exe" else p)
        assert ob_mod.find_orca_executable() is None

    # 2. Custom path containing GNOME screen reader Python script is also rejected on Linux
    gnome_script = tmp_path / "orca"
    gnome_script.write_text("#!/usr/bin/python3\nfrom orca import orca\n# GNOME Screen Reader\n", encoding="utf-8")
    monkeypatch.setattr(ob_mod.shutil, "which", lambda name: None if name == "orca.exe" else str(gnome_script))
    assert ob_mod.find_orca_executable() is None

    # 3. Legitimate Orca CLI binary in user bin is accepted on Linux
    real_orca = tmp_path / "orca-cli-bin"
    real_orca.write_bytes(b"\x7fELF\x02\x01\x01\x00orca-cli-binary")
    monkeypatch.setattr(ob_mod.shutil, "which", lambda name: None if name == "orca.exe" else str(real_orca))
    assert ob_mod.find_orca_executable() == str(real_orca)

    # 4. Explicit ORCA_CLI_COMMAND overrides the Linux heuristic
    monkeypatch.setenv("ORCA_CLI_COMMAND", str(gnome_script))
    assert ob_mod.find_orca_executable() == str(gnome_script)

    # 5. is_available() uses 2.5s probe timeout and caches result on the OrcaBridge instance
    seen_timeouts: list[float] = []

    def counting_runner(cmd: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        seen_timeouts.append(timeout)
        return _cp(
            cmd,
            0,
            json.dumps(
                {
                    "ok": True,
                    "result": {
                        "app": {"running": True},
                        "runtime": {"reachable": True, "state": "ready"},
                    },
                }
            ),
        )

    bridge = OrcaBridge(runner=counting_runner)
    assert bridge.is_available() is True
    assert bridge.is_available() is True
    assert seen_timeouts == [2.5]

    bridge.clear_cache()
    assert bridge.is_available() is True
    assert seen_timeouts == [2.5, 2.5]

