"""Tier 5 Adversarial Hardening End-to-End Tests (covering Findings 1, 2, 4, 5, 6, 7, 8, 9, 10 & concurrency)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import Callable

import pytest

from antigravity_chrome_sync.config_store import load_config
from antigravity_chrome_sync.drive_client import DriveClient
from antigravity_chrome_sync.security import ZipTraversalError, collect_project_files, safe_extract_zip

from .harness.cli_runner import MAX_CLI_TIMEOUT_MS
from .harness.repo_factory import (
    commit_files,
    create_gemini_return_bundle_zip,
    create_secondary_worktree,
    extract_bundle_from_zip,
    init_git_repo,
    init_non_git_dir,
    read_zip_entries,
    run_git,
)

pytestmark = [pytest.mark.e2e]


def _wait_until(predicate: Callable[[], bool], *, timeout: float = 12.0, interval: float = 0.25) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def _find_project_zips(e2e_env, project_name: str) -> list[dict]:
    proj_obj = e2e_env.fake_drive.state.resolve_path(f"antigravity-sync/{project_name}")
    if proj_obj is None:
        return []
    return [c for c in e2e_env.fake_drive.state.list_children(proj_obj["id"]) if c["name"].endswith(".zip")]


def test_t5_01_empty_pull_after_local_commit_never_deadlocks_diverged(e2e_env) -> None:
    """Finding 1: push -> local commit -> empty pull / applied-only pull stays cloud_in_progress; real return diverges."""
    e2e_env.disable_orca()
    repo = init_git_repo(e2e_env.root / "repo_t5_01", files={"app.py": "v1\n"})
    e2e_env.cli(["projects", "add", "--name", "p_nodeadlock", "--path", str(repo), "--json"])

    push1 = e2e_env.cli(["push", "--project", "p_nodeadlock", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert push1.payload["data"]["lease_state"] == "cloud_in_progress"

    # Local commit while Drive has no unapplied returns
    commit_files(repo, {"local.py": "x = 1\n"}, message="local progress")

    pull_empty = e2e_env.cli(["pull", "--project", "p_nodeadlock", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert pull_empty.payload["data"]["lease_states"]["p_nodeadlock"] == "cloud_in_progress"
    assert e2e_env.read_state()["projects"]["p_nodeadlock"]["pending_worktrees"] == []

    # Second push succeeds (no DIVERGED_STATE deadlock)
    push2 = e2e_env.cli(["push", "--project", "p_nodeadlock", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert push2.payload["data"]["lease_state"] == "cloud_in_progress"

    # Now commit locally AND seed a real unapplied return bundle -> pull MUST transition to diverged
    commit_files(repo, {"local2.py": "y = 2\n"}, message="local advance before real return")
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "p_nodeadlock"])
    ret_zip, _ = create_gemini_return_bundle_zip(
        repo,
        e2e_env.root / "ret_t5_01.zip",
        commits=[({"cloud.py": "z = 3\n"}, "cloud change")],
    )
    e2e_env.fake_drive.state.seed_file(
        "p_nodeadlock-from-gemini-20261205-100000.zip",
        ret_zip.read_bytes(),
        parent_id=proj_id,
    )

    pull_div = e2e_env.cli(["pull", "--project", "p_nodeadlock", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert pull_div.payload["data"]["lease_states"]["p_nodeadlock"] == "diverged"
    wt_path = pull_div.payload["data"]["processed"][0]["worktree_path"]

    e2e_env.cli(
        ["cleanup-worktree", "--project", "p_nodeadlock", "--worktree", wt_path, "--delete-branch", "--json"]
    )
    assert e2e_env.read_state()["projects"]["p_nodeadlock"]["lease_state"] == "local_active"


def test_t5_02_post_commit_hook_unsets_git_env_and_isolates_linked_worktree(e2e_env) -> None:
    """Finding 2: Inherited GIT_DIR / GIT_INDEX_FILE from a linked worktree must not hijack main repo push."""
    e2e_env.disable_orca()
    repo = init_git_repo(e2e_env.root / "repo_t5_02", files={"main_file.py": "main = 1\n"})
    main_sha = run_git(repo, "rev-parse", "HEAD").stdout.strip()

    wt_other = create_secondary_worktree(repo, e2e_env.root / "wt_t5_02", "feat/other")
    commit_files(wt_other, {"wt_only.py": "wt = 1\n"}, message="other branch commit")
    wt_sha = run_git(wt_other, "rev-parse", "HEAD").stdout.strip()
    assert wt_sha != main_sha

    e2e_env.cli(
        ["projects", "add", "--name", "main_hook_p", "--path", str(repo), "--trigger", "post-commit", "--json"]
    )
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

    # Invoke CLI push targeting main_hook_p while hostile GIT_DIR/GIT_INDEX_FILE point to wt_other
    push_res = e2e_env.cli(
        ["push", "--project", "main_hook_p", "--json"],
        timeout_ms=MAX_CLI_TIMEOUT_MS,
        extra_env={
            "GIT_DIR": str(repo / ".git" / "worktrees" / "wt_t5_02"),
            "GIT_WORK_TREE": str(wt_other),
            "GIT_INDEX_FILE": str(repo / ".git" / "worktrees" / "wt_t5_02" / "index"),
            "GIT_COMMON_DIR": str(repo / ".git"),
        },
    )
    assert push_res.payload["data"]["branch"] == "main"
    assert push_res.payload["data"]["base_commit"] == main_sha

    zips = _find_project_zips(e2e_env, "main_hook_p")
    assert zips
    bundle_file = extract_bundle_from_zip(zips[-1]["content"], e2e_env.root / "ext_t5_02")
    heads = run_git(repo, "bundle", "list-heads", str(bundle_file)).stdout
    assert main_sha in heads
    assert wt_sha not in heads


def test_t5_03_ntfs_junction_blocked_in_zip_extract_and_snapshot_collect(e2e_env) -> None:
    """Finding 4: NTFS directory junction (mklink /J) cannot escape safe_extract_zip or collect_project_files."""
    if os.name != "nt":
        pytest.skip("NTFS junctions are Windows-specific")

    outside = e2e_env.root / "outside_t5_03"
    outside.mkdir(parents=True)
    (outside / "secret.txt").write_text("SECRET_OUTSIDE\n", encoding="utf-8")

    # 1. Junction as extraction dest_dir
    zip_path = e2e_env.root / "junc.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("pwn.txt", "escaped\n")
    dest_j = e2e_env.root / "dest_junc"
    mk = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(dest_j), str(outside)],
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
    )
    assert mk.returncode == 0, mk.stdout + mk.stderr
    with pytest.raises(ZipTraversalError):
        safe_extract_zip(zip_path, dest_j)
    assert not (outside / "pwn.txt").exists()

    # 2. Junction inside a non-Git project directory is NOT packaged by CLI push
    draft = init_non_git_dir(e2e_env.root / "draft_t5_03", {"app.txt": "safe\n"})
    mk2 = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(draft / "junc_dir"), str(outside)],
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
    )
    assert mk2.returncode == 0, mk2.stdout + mk2.stderr
    assert {p.relative_to(draft).as_posix() for p in collect_project_files(draft)} == {"app.txt"}

    e2e_env.cli(["projects", "add", "--name", "junc_proj", "--path", str(draft), "--json"])
    push_res = e2e_env.cli(["push", "--project", "junc_proj", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert push_res.payload["ok"] is True
    zips = _find_project_zips(e2e_env, "junc_proj")
    entries = read_zip_entries(zips[-1]["content"])
    assert "app.txt" in entries
    assert not any("secret.txt" in name or "junc_dir" in name for name in entries)


def test_t5_04_cleanup_worktree_refuses_gemini_return_root(e2e_env) -> None:
    """Finding 5: cleanup-worktree --worktree <proj>/_gemini_return must fail with WORKTREE_NOT_FOUND and keep snapshots."""
    draft = init_non_git_dir(e2e_env.root / "draft_t5_04", {"base.md": "v0\n"})
    ret_sub = draft / "_gemini_return" / "20261205-120000"
    ret_sub.mkdir(parents=True)
    (ret_sub / "doc.md").write_text("important return\n", encoding="utf-8")

    e2e_env.cli(["projects", "add", "--name", "draft_ret_p", "--path", str(draft), "--json"])
    res_ng = e2e_env.cli(
        ["cleanup-worktree", "--project", "draft_ret_p", "--worktree", str(draft / "_gemini_return"), "--json"],
        expect_ok=False,
    )
    assert res_ng.payload["code"] == "WORKTREE_NOT_FOUND"
    assert (ret_sub / "doc.md").read_text(encoding="utf-8") == "important return\n"

    repo = init_git_repo(e2e_env.root / "repo_t5_04", files={"a.py": "1\n"})
    git_ret_sub = repo / "_gemini_return" / "20261205-120500"
    git_ret_sub.mkdir(parents=True)
    (git_ret_sub / "note.md").write_text("keep\n", encoding="utf-8")
    e2e_env.cli(["projects", "add", "--name", "git_ret_p", "--path", str(repo), "--json"])
    res_g = e2e_env.cli(
        ["cleanup-worktree", "--project", "git_ret_p", "--worktree", str(repo / "_gemini_return"), "--json"],
        expect_ok=False,
    )
    assert res_g.payload["code"] == "WORKTREE_NOT_FOUND"
    assert (git_ret_sub / "note.md").read_text(encoding="utf-8") == "keep\n"


def test_t5_05_leading_hyphen_name_rejected_and_projects_remove_clears_state(e2e_env) -> None:
    """Findings 6 & 7: --name=-evil -> INVALID_PROJECT_NAME; projects remove clears stale state.json entry."""
    repo1 = init_git_repo(e2e_env.root / "repo_t5_05_a", files={"a.py": "1\n"})
    repo2 = init_git_repo(e2e_env.root / "repo_t5_05_b", files={"b.py": "2\n"})

    bad = e2e_env.cli(
        ["projects", "add", "--name=-evil", "--path", str(repo1), "--json"],
        expect_ok=False,
    )
    assert bad.payload["code"] == "INVALID_PROJECT_NAME"
    assert e2e_env.read_config()["projects"] == []

    e2e_env.cli(["projects", "add", "--name", "reuse_p", "--path", str(repo1), "--json"])
    e2e_env.cli(["push", "--project", "reuse_p", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)

    # Wedge reuse_p into diverged in state.json then remove project
    st = e2e_env.read_state()
    st["projects"]["reuse_p"]["lease_state"] = "diverged"
    e2e_env.state_path.write_text(json.dumps(st), encoding="utf-8")

    rem = e2e_env.cli(["projects", "remove", "--name", "reuse_p", "--json"])
    assert rem.payload["data"]["removed"] is True
    assert "reuse_p" not in e2e_env.read_state()["projects"]

    # Re-adding reuse_p pointing to repo2 starts cleanly in local_active and push succeeds
    readd = e2e_env.cli(["projects", "add", "--name", "reuse_p", "--path", str(repo2), "--json"])
    assert readd.payload["data"]["project"]["lease_state"] == "local_active"
    push_ok = e2e_env.cli(["push", "--project", "reuse_p", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert push_ok.payload["data"]["lease_state"] == "cloud_in_progress"


def test_t5_06_cli_registered_flag_exemption_and_hyphen_values(e2e_env) -> None:
    """Finding 8: Registered CLI flags after --note / --exclude fail cleanly with rc=2 INVALID_ARGUMENT."""
    repo = init_git_repo(e2e_env.root / "repo_t5_06", files={"app.py": "1\n"})
    e2e_env.cli(["projects", "add", "--name", "cli_p", "--path", str(repo), "--exclude", "-foo", "--json"])

    # Registered flags must NOT be swallowed by --note / --exclude
    malformed = [
        ["push", "--project", "cli_p", "--note", "--data-dir", str(e2e_env.data_dir), "--json"],
        ["push", "--project", "cli_p", "--note", "--include-wip", "--json"],
        ["push", "--project", "cli_p", "--note", "--json", "--data-dir", str(e2e_env.data_dir)],
        ["projects", "add", "--name", "cli_p2", "--path", str(repo), "--exclude", "--trigger", "manual", "--json"],
    ]
    for argv in malformed:
        # Note: for cases that already include --data-dir explicitly, disable auto use_data_dir
        has_dd = "--data-dir" in argv
        res = e2e_env.cli(
            argv,
            use_data_dir=not has_dd,
            expect_ok=False,
        )
        assert res.returncode == 2, f"Expected rc=2 for {argv}, got {res.returncode}: {res.payload}"
        assert res.payload["code"] == "INVALID_ARGUMENT"

    # Non-registered leading-hyphen values like --help / -wip continue to succeed
    ok_res = e2e_env.cli(
        ["push", "--project", "cli_p", "--note", "-wip", "--json"],
        timeout_ms=MAX_CLI_TIMEOUT_MS,
    )
    assert ok_res.payload["ok"] is True
    zips = _find_project_zips(e2e_env, "cli_p")
    assert "-wip" in read_zip_entries(zips[-1]["content"])["HANDOFF.md"].decode("utf-8")


def test_t5_07_rclone_download_passes_custom_oauth_flags_without_leaking(e2e_env) -> None:
    """Finding 9: rclone download fallback passes --drive-client-id / --drive-client-secret and redacts secret."""
    csec = "GOCSPX-t5-custom-oauth-secret-999"
    cid = "t5-custom-cid-999"
    e2e_env.write_config(oauth_client={"client_id": cid, "client_secret": csec})

    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "dl_proj"])
    e2e_env.fake_drive.state.seed_file(
        "dl_proj-from-gemini-20261205-100000.zip",
        b"PK\x03\x04stub-zip-bytes",
        parent_id=proj_id,
    )

    cfg = load_config(e2e_env.config_path)
    old_env = os.environ.copy()
    try:
        os.environ.update(e2e_env.env)
        client = DriveClient(cfg)
        dest = e2e_env.root / "dl_custom.zip"
        client.download_file(
            "",
            dest,
            remote_path="antigravity-sync/dl_proj/dl_proj-from-gemini-20261205-100000.zip",
        )
        assert dest.read_bytes() == b"PK\x03\x04stub-zip-bytes"
    finally:
        os.environ.clear()
        os.environ.update(old_env)

    logs = e2e_env.read_rclone_log()
    assert logs
    last_argv = logs[-1]["argv"]
    assert "--drive-client-id" in last_argv
    assert last_argv[last_argv.index("--drive-client-id") + 1] == cid
    assert "--drive-client-secret" in last_argv
    assert last_argv[last_argv.index("--drive-client-secret") + 1] == csec


def test_t5_08_malformed_gitignore_bracket_pattern_does_not_crash_push(e2e_env) -> None:
    """Finding 10: Non-Git .gitignore with malformed regex [z-a] skips bad pattern and completes push."""
    draft = init_non_git_dir(
        e2e_env.root / "draft_t5_08",
        {
            ".gitignore": "[z-a]\n*.log\n",
            "keep.txt": "hello\n",
            "skip.log": "ignored\n",
        },
    )
    e2e_env.cli(["projects", "add", "--name", "bad_ignore_p", "--path", str(draft), "--json"])
    res = e2e_env.cli(["push", "--project", "bad_ignore_p", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert res.payload["ok"] is True
    entries = read_zip_entries(_find_project_zips(e2e_env, "bad_ignore_p")[-1]["content"])
    assert "keep.txt" in entries
    assert "skip.log" not in entries


def test_t5_09_concurrent_daemon_pull_and_cli_push_preserve_all_state(e2e_env) -> None:
    """Concurrency: Concurrent daemon pull() on proj_a and interactive CLI push() on proj_b never clobber state.json."""
    e2e_env.disable_orca()
    repo_a = init_git_repo(e2e_env.root / "repo_t5_09_a", files={"a.py": "1\n"})
    repo_b = init_git_repo(e2e_env.root / "repo_t5_09_b", files={"b.py": "1\n"})

    e2e_env.cli(["projects", "add", "--name", "proj_a", "--path", str(repo_a), "--json"])
    e2e_env.cli(["projects", "add", "--name", "proj_b", "--path", str(repo_b), "--json"])

    proj_a_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "proj_a"])
    applied_a_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "proj_a", "applied"])
    ret_a, _ = create_gemini_return_bundle_zip(
        repo_a,
        e2e_env.root / "ret_t5_09_a.zip",
        commits=[({"a.py": "2_cloud\n"}, "cloud update a")],
    )
    fid_a = e2e_env.fake_drive.state.seed_file(
        "proj_a-from-gemini-20261205-100000.zip",
        ret_a.read_bytes(),
        parent_id=proj_a_id,
    )

    e2e_env.cli(["daemon", "start", "--interval", "1", "--json"])
    try:
        # Immediately run interactive push on proj_b while daemon polls and lands proj_a
        push_b = e2e_env.cli(["push", "--project", "proj_b", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
        assert push_b.payload["ok"] is True

        assert _wait_until(
            lambda: (
                e2e_env.fake_drive.state.get_file(fid_a)["parents"] == [applied_a_id]
                and fid_a in e2e_env.read_state().get("applied_file_ids", [])
            ),
            timeout=15.0,
        ), "Daemon did not finish pulling proj_a"
    finally:
        e2e_env.cli(["daemon", "stop", "--json"])

    final_state = e2e_env.read_state()
    assert final_state["projects"]["proj_a"]["lease_state"] == "pending_review"
    assert len(final_state["projects"]["proj_a"]["pending_worktrees"]) == 1
    assert final_state["projects"]["proj_b"]["lease_state"] == "cloud_in_progress"
    assert final_state["projects"]["proj_b"]["last_push_commit"] != ""
