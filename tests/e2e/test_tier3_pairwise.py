"""Tier 3 Opaque-Box Pairwise Feature Combination Tests (15 tests across F1-F12)."""

from __future__ import annotations

import configparser
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable

import pytest

from .harness.cli_runner import (
    DEFAULT_CLI_MAX_BYTES,
    DEFAULT_CLI_TIMEOUT_MS,
    MAX_CLI_TIMEOUT_MS,
    get_repo_root,
)
from .harness.repo_factory import (
    commit_files,
    create_gemini_return_snapshot_zip,
    create_secondary_worktree,
    create_traversal_zip,
    extract_bundle_from_zip,
    init_git_repo,
    init_non_git_dir,
    make_cloud_roundtrip_bundle,
    read_zip_entries,
    run_git,
)

pytestmark = [pytest.mark.e2e, pytest.mark.tier3]


def _wait_until(predicate: Callable[[], bool], *, timeout: float = 10.0, interval: float = 0.2) -> bool:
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


def _copy_isolated_auth_repo(e2e_env, *, folder_name: str = "iso_auth_t3") -> tuple[Path, Path, Path]:
    repo_root = get_repo_root()
    iso_root = e2e_env.root / folder_name
    (iso_root / "scripts").mkdir(parents=True, exist_ok=True)
    iso_script = iso_root / "scripts" / "auth_launcher.py"
    iso_script.write_text(
        "import sys\nfrom pathlib import Path\n"
        "ROOT = Path(__file__).resolve().parent.parent\n"
        "sys.path.insert(0, str(ROOT / 'src'))\n"
        "from antigravity_chrome_sync.auth import main\n"
        "raise SystemExit(main(repo_root=ROOT))\n",
        encoding="utf-8",
    )
    shutil.copytree(
        repo_root / "src",
        iso_root / "src",
        dirs_exist_ok=True,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    e2e_env.shim_builder.make_exe_shim(
        iso_root / "bin",
        "rclone",
        Path(__file__).resolve().parent / "harness" / "stub_rclone.py",
    )
    return iso_root, iso_script, iso_root / ".secrets" / "rclone.conf"


# ===========================================================================
# T3-01 .. T3-15 Pairwise Combinations
# ===========================================================================


def test_t3_01_proxy_env_normalization_with_oauth_refresh_and_silent_perms(e2e_env) -> None:
    """F2 x F5: Hostile proxy env + expired OAuth token + silent writer perms + push."""
    repo = init_git_repo(e2e_env.root / "repo_t3_01", files={"app.py": "print('t3_01')\n"})
    e2e_env.write_rclone_conf(access_token="expired_tok_01", refresh_token="refresh_secret_01")
    e2e_env.fake_drive.state.expired_tokens.add("expired_tok_01")

    hostile_env = {
        "ALL_PROXY": "socks5h://127.0.0.1:9999",
        "all_proxy": "socks5://127.0.0.1:9998",
        "HTTP_PROXY": "http://127.0.0.1:1111",
        "NO_PROXY": "*",
    }

    e2e_env.cli(["projects", "add", "--name", "p_t3_01", "--path", str(repo), "--json"])
    e2e_env.cli(["accounts", "add", "--email", "sub_t3_01@gmail.com", "--json"])
    sync_res = e2e_env.cli(
        ["accounts", "sync-perms", "--json"],
        timeout_ms=MAX_CLI_TIMEOUT_MS,
        forbidden_secrets=("expired_tok_01", "refresh_secret_01"),
        extra_env=hostile_env,
    )
    assert sync_res.payload["ok"] is True
    assert "sub_t3_01@gmail.com" in json.dumps(sync_res.payload["data"])

    push_res = e2e_env.cli(
        ["push", "--project", "p_t3_01", "--json"],
        timeout_ms=MAX_CLI_TIMEOUT_MS,
        forbidden_secrets=("expired_tok_01", "refresh_secret_01"),
        extra_env=hostile_env,
    )
    assert push_res.payload["ok"] is True
    assert len(e2e_env.fake_drive.state.oauth_calls) >= 1

    proj_obj = e2e_env.fake_drive.state.resolve_path("antigravity-sync/p_t3_01")
    assert proj_obj is not None
    perms = e2e_env.fake_drive.state.permissions.get(proj_obj["id"], [])
    assert any(p.get("emailAddress") == "sub_t3_01@gmail.com" and p.get("role") == "writer" for p in perms)
    e2e_env.fake_drive.state.assert_all_permissions_silent()

    assert e2e_env.read_state()["token_health"]["valid"] is True

    rclone_log = e2e_env.read_rclone_log()
    assert rclone_log, "Expected rclone invocations during push"
    last_env = rclone_log[-1]["env"]
    assert last_env.get("HTTP_PROXY") == e2e_env.fake_drive.proxy_url
    assert last_env.get("HTTPS_PROXY") == e2e_env.fake_drive.proxy_url
    assert last_env.get("NO_PROXY") == "127.0.0.1,localhost"
    assert "ALL_PROXY" not in last_env and "all_proxy" not in last_env
    assert _find_project_zips(e2e_env, "p_t3_01")


def test_t3_02_gitignore_excludes_whitelist_and_wip_git_bundle_capsule(e2e_env) -> None:
    """F4 x F7: .gitignore + extra --exclude + .env.example whitelist + --include-wip bundle."""
    repo = init_git_repo(
        e2e_env.root / "repo_t3_02",
        files={
            ".gitignore": "build/\n*.log\n",
            "src/main.py": "print('base')\n",
            ".env.example": "API_KEY=changeme\n",
            ".env.sample": "TOKEN=sample\n",
        },
    )
    base_sha = run_git(repo, "rev-parse", "HEAD").stdout.strip()

    # Ignored and extra-excluded files
    (repo / "build").mkdir(parents=True, exist_ok=True)
    (repo / "build" / "out.bin").write_bytes(b"\x00\x01\x02")
    (repo / "run.log").write_text("log\n", encoding="utf-8")
    (repo / "assets").mkdir(parents=True, exist_ok=True)
    (repo / "assets" / "hero.psd").write_bytes(b"PSD")

    # Uncommitted WIP changes (tracked edit + untracked file)
    (repo / "src" / "main.py").write_text("print('wip_edit')\n", encoding="utf-8")
    (repo / "wip_helper.py").write_text("def help(): return 1\n", encoding="utf-8")

    e2e_env.cli(
        [
            "projects",
            "add",
            "--name",
            "p_t3_02",
            "--path",
            str(repo),
            "--include-wip",
            "--exclude",
            "assets/*.psd",
            "--json",
        ]
    )
    push_res = e2e_env.cli(
        ["push", "--project", "p_t3_02", "--include-wip", "--note", "wip + whitelist", "--json"],
        timeout_ms=MAX_CLI_TIMEOUT_MS,
    )
    assert push_res.payload["data"]["mode"] == "git-bundle"

    # Local HEAD and WIP remain untouched
    assert run_git(repo, "rev-parse", "HEAD").stdout.strip() == base_sha
    assert (repo / "src" / "main.py").read_text(encoding="utf-8") == "print('wip_edit')\n"
    assert (repo / "wip_helper.py").is_file()

    zips = _find_project_zips(e2e_env, "p_t3_02")
    assert zips
    entries = read_zip_entries(zips[-1]["content"])
    assert "repo.bundle" in entries
    assert "HANDOFF.md" in entries
    assert any(name.startswith(".handoff_context/") for name in entries)
    assert "wip + whitelist" in entries["HANDOFF.md"].decode("utf-8", errors="replace")

    # Ignored/excluded artifacts must not leak into any zip entry
    for forbidden_name in entries:
        assert "build/out.bin" not in forbidden_name
        assert not forbidden_name.endswith("run.log")
        assert "hero.psd" not in forbidden_name

    # WIP edit/file captured in capsule alongside bundle
    non_bundle_blob = b"\n".join(v for k, v in entries.items() if k != "repo.bundle")
    assert b"wip_edit" in non_bundle_blob or b"wip_helper" in non_bundle_blob

    extracted = extract_bundle_from_zip(zips[-1]["content"], e2e_env.root / "ext_t3_02")
    sandbox = e2e_env.root / "sandbox_t3_02"
    run_git(e2e_env.root, "clone", str(extracted), str(sandbox))
    assert (sandbox / "src" / "main.py").read_text(encoding="utf-8") == "print('base')\n"
    assert (sandbox / ".env.example").is_file()
    assert (sandbox / ".env.sample").is_file()


def test_t3_03_zip_traversal_blocked_without_archival_or_drive_delete(e2e_env) -> None:
    """F4 x F6: Malicious zip-slip archive rejected before disk write, archival, or delete."""
    repo = init_git_repo(e2e_env.root / "repo_t3_03", files={"ok.py": "v1\n"})
    e2e_env.cli(["projects", "add", "--name", "p_t3_03", "--path", str(repo), "--json"])

    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "p_t3_03"])
    e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "p_t3_03", "applied"])
    evil_zip = create_traversal_zip(
        e2e_env.root / "evil_mix.zip",
        entries=[
            ("ok.py", b"safe"),
            ("HANDOFF.md", b"# evil\n"),
            ("../../escaped_pwn.txt", b"pwned"),
            ("..\\..\\escaped_win.txt", b"pwned_win"),
        ],
    )
    fid_evil = e2e_env.fake_drive.state.seed_file(
        "p_t3_03-from-gemini-20261205-100000.zip",
        evil_zip.read_bytes(),
        parent_id=proj_id,
        owner_me=False,
        can_delete=False,
        can_trash=False,
    )

    pull_res = e2e_env.cli(
        ["pull", "--project", "p_t3_03", "--json"],
        expect_ok=False,
        timeout_ms=MAX_CLI_TIMEOUT_MS,
    )
    assert pull_res.payload["ok"] is False
    assert pull_res.payload["code"] in {"UNSAFE_ARCHIVE", "INVALID_ARCHIVE", "PULL_FAILED"}
    assert pull_res.payload["code"] != "BROKEN_STUB"
    assert pull_res.payload["message"]

    assert list(e2e_env.root.rglob("escaped_*")) == []
    assert e2e_env.fake_drive.state.get_file(fid_evil)["parents"] == [proj_id]
    e2e_env.fake_drive.state.assert_no_file_deletes_or_trash()
    st = e2e_env.read_state()
    assert fid_evil not in st.get("applied_file_ids", [])
    assert st["projects"]["p_t3_03"]["pending_worktrees"] == []


def test_t3_04_state_dedup_and_drive_applied_archival_across_pulls(e2e_env) -> None:
    """F3 x F6: file_id + SHA-256 dedup & PATCH addParents/removeParents archival across pulls."""
    repo = init_git_repo(e2e_env.root / "repo_t3_04", files={"a.py": "v1\n"})
    e2e_env.cli(["projects", "add", "--name", "p_t3_04", "--path", str(repo), "--json"])

    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "p_t3_04"])
    applied_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "p_t3_04", "applied"])
    z1, _ = make_cloud_roundtrip_bundle(
        repo,
        e2e_env.root / "z_t3_04.zip",
        commits=[({"a.py": "v2\n"}, "cloud v2")],
    )
    z_bytes = z1.read_bytes()
    fid_1 = e2e_env.fake_drive.state.seed_file(
        "p_t3_04-from-gemini-20261205-100001.zip",
        z_bytes,
        parent_id=proj_id,
        owner_me=False,
        can_delete=False,
        can_trash=False,
    )

    pull1 = e2e_env.cli(["pull", "--project", "p_t3_04", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    proc1 = pull1.payload["data"]["processed"]
    assert len(proc1) == 1
    assert proc1[0]["archived_to_applied"] is True
    assert e2e_env.fake_drive.state.get_file(fid_1)["parents"] == [applied_id]
    assert any(
        r["method"] == "PATCH"
        and f"/drive/v3/files/{fid_1}" in r["path"]
        and "addParents" in r["query"]
        and "removeParents" in r["query"]
        for r in e2e_env.fake_drive.state.requests
    )
    st1 = e2e_env.read_state()
    assert fid_1 in st1["applied_file_ids"]
    assert st1["applied_hashes"]

    # Re-seed fid_1 back into proj_id AND seed a brand new fid_2 with identical zip bytes
    e2e_env.fake_drive.state.set_file_parents(fid_1, [proj_id])
    assert e2e_env.fake_drive.state.get_file(fid_1)["parents"] == [proj_id]
    e2e_env.fake_drive.state.seed_file(
        "p_t3_04-from-gemini-20261205-100002.zip",
        z_bytes,
        parent_id=proj_id,
        owner_me=False,
        can_delete=False,
        can_trash=False,
    )

    pull2 = e2e_env.cli(["pull", "--project", "p_t3_04", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert pull2.payload["data"]["processed"] == []
    assert len(pull2.payload["data"]["skipped_duplicates"]) >= 2
    assert len(e2e_env.read_state()["projects"]["p_t3_04"]["pending_worktrees"]) == 1
    e2e_env.fake_drive.state.assert_no_file_deletes_or_trash()


def test_t3_05_secondary_worktree_push_orca_pull_and_feature_merge(e2e_env) -> None:
    """F7 x F8: Secondary worktree (.git file pointer) push + Orca pull + feature-branch merge."""
    repo = init_git_repo(e2e_env.root / "repo_t3_05", files={"core.py": "main_base\n"})
    wt_feat = create_secondary_worktree(repo, e2e_env.root / "wt_feat_auth", "feat-auth")
    commit_files(wt_feat, {"auth.py": "auth_v1\n"}, message="init auth on feat-auth")

    e2e_env.fake_orca.register_repo(repo, display_name="repo_t3_05")
    e2e_env.enable_orca(mode="ready")

    e2e_env.cli(["projects", "add", "--name", "p_t3_05", "--path", str(wt_feat), "--json"])
    push_res = e2e_env.cli(
        ["push", "--project", "p_t3_05", "--note", "from feat-auth worktree", "--json"],
        timeout_ms=MAX_CLI_TIMEOUT_MS,
    )
    assert push_res.payload["data"]["branch"] == "feat-auth"

    zips = _find_project_zips(e2e_env, "p_t3_05")
    assert zips
    ret_zip, _ = make_cloud_roundtrip_bundle(
        zips[-1]["content"],
        e2e_env.root / "ret_t3_05.zip",
        commits=[({"auth.py": "auth_v2_cloud\n"}, "cloud auth fix")],
        branch_name="feat-auth",
        source_branch="feat-auth",
    )
    proj_id = e2e_env.fake_drive.state.resolve_path("antigravity-sync/p_t3_05")["id"]
    e2e_env.fake_drive.state.seed_file(
        "p_t3_05-from-gemini-20261205-100000.zip",
        ret_zip.read_bytes(),
        parent_id=proj_id,
        owner_me=False,
        can_delete=False,
        can_trash=False,
    )

    pull_res = e2e_env.cli(["pull", "--project", "p_t3_05", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    item = pull_res.payload["data"]["processed"][0]
    assert item["via_orca"] is True
    assert item["branch"].startswith("gemini/")
    landed_wt = Path(item["worktree_path"])
    assert (landed_wt / "auth.py").read_text(encoding="utf-8") == "auth_v2_cloud\n"
    assert any("create" in e["argv"] for e in e2e_env.read_orca_log())

    merge_res = e2e_env.cli(
        [
            "merge",
            "--project",
            "p_t3_05",
            "--worktree",
            str(landed_wt),
            "--target-branch",
            "feat-auth",
            "--cleanup",
            "--json",
        ]
    )
    assert merge_res.payload["data"]["cleaned_up"] is True
    assert merge_res.payload["data"]["lease_state"] == "local_active"
    assert (wt_feat / "auth.py").read_text(encoding="utf-8") == "auth_v2_cloud\n"
    assert not (repo / "auth.py").exists()
    assert not landed_wt.exists()
    assert any("rm" in e["argv"] for e in e2e_env.read_orca_log())


def test_t3_06_daemon_pulls_orca_then_git_fallback_on_orca_stop_and_merge(e2e_env) -> None:
    """F8 x F10: Live daemon uses Orca on Round 1, falls back to git worktree add on Round 2."""
    repo = init_git_repo(e2e_env.root / "repo_t3_06", files={"mod.py": "v1\n"})
    e2e_env.fake_orca.register_repo(repo, display_name="repo_t3_06")
    e2e_env.enable_orca(mode="ready")
    # Pop FAKE_ORCA_MODE so fake_orca dynamically reads orca_state.json across live daemon polls
    e2e_env.env.pop("FAKE_ORCA_MODE", None)

    e2e_env.cli(["projects", "add", "--name", "p_t3_06", "--path", str(repo), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "p_t3_06"])
    applied_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "p_t3_06", "applied"])

    z1, _ = make_cloud_roundtrip_bundle(
        repo,
        e2e_env.root / "z1_t3_06.zip",
        commits=[({"mod.py": "v2_orca\n"}, "round 1 orca")],
    )
    fid1 = e2e_env.fake_drive.state.seed_file(
        "p_t3_06-from-gemini-20261205-100001.zip",
        z1.read_bytes(),
        parent_id=proj_id,
        modified_time="2026-12-05T10:00:01Z",
    )

    e2e_env.cli(["daemon", "start", "--interval", "1", "--json"])
    assert _wait_until(
        lambda: (
            e2e_env.fake_drive.state.get_file(fid1)["parents"] == [applied_id]
            and e2e_env.state_path.is_file()
            and fid1 in e2e_env.read_state().get("applied_file_ids", [])
            and len(e2e_env.read_state()["projects"]["p_t3_06"]["pending_worktrees"]) == 1
        ),
        timeout=25.0,
    ), "Daemon failed to land Round 1 bundle via Orca"

    # Switch Orca offline while daemon continues running
    e2e_env.fake_orca.set_mode("not_running")

    z2, _ = make_cloud_roundtrip_bundle(
        repo,
        e2e_env.root / "z2_t3_06.zip",
        commits=[({"extra.py": "v3_fallback\n"}, "round 2 git fallback")],
    )
    fid2 = e2e_env.fake_drive.state.seed_file(
        "p_t3_06-from-gemini-20261205-100500.zip",
        z2.read_bytes(),
        parent_id=proj_id,
        modified_time="2026-12-05T10:05:00Z",
    )

    assert _wait_until(
        lambda: (
            e2e_env.fake_drive.state.get_file(fid2)["parents"] == [applied_id]
            and fid2 in e2e_env.read_state().get("applied_file_ids", [])
            and len(e2e_env.read_state()["projects"]["p_t3_06"]["pending_worktrees"]) == 2
        ),
        timeout=25.0,
    ), "Daemon failed to land Round 2 bundle via git fallback after Orca stopped"

    stop_res = e2e_env.cli(["daemon", "stop", "--json"])
    assert stop_res.payload["data"]["running"] is False

    pwts = e2e_env.read_state()["projects"]["p_t3_06"]["pending_worktrees"]
    assert pwts[0]["via_orca"] is True
    assert pwts[1]["via_orca"] is False
    assert any("create" in e["argv"] for e in e2e_env.read_orca_log())

    for wt_entry in pwts:
        e2e_env.cli(
            [
                "merge",
                "--project",
                "p_t3_06",
                "--worktree",
                wt_entry["path"],
                "--target-branch",
                "main",
                "--cleanup",
                "--json",
            ]
        )

    assert e2e_env.cli(["daemon", "status", "--json"]).payload["data"]["running"] is False
    assert (repo / "mod.py").read_text(encoding="utf-8") == "v2_orca\n"
    assert (repo / "extra.py").read_text(encoding="utf-8") == "v3_fallback\n"
    final_st = e2e_env.read_state()["projects"]["p_t3_06"]
    assert final_st["pending_worktrees"] == []
    assert final_st["lease_state"] == "local_active"


def test_t3_07_diverged_lease_isolates_cloud_worktree_and_resolves_via_merge(e2e_env) -> None:
    """F3 x F7: Local advance + cloud return -> diverged lease -> push blocked -> merge recovery."""
    e2e_env.disable_orca()
    repo = init_git_repo(e2e_env.root / "repo_t3_07", files={"base.py": "base\n"})
    e2e_env.cli(["projects", "add", "--name", "p_t3_07", "--path", str(repo), "--json"])

    push1 = e2e_env.cli(["push", "--project", "p_t3_07", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert push1.payload["data"]["lease_state"] == "cloud_in_progress"
    pushed_zip_bytes = _find_project_zips(e2e_env, "p_t3_07")[-1]["content"]

    # Local developer commits on a different file concurrently
    commit_files(repo, {"local_new.py": "local=1\n"}, message="local concurrent commit")

    # Gemini clones the pushed base capsule and commits cloud_new.py
    ret_zip, _ = make_cloud_roundtrip_bundle(
        pushed_zip_bytes,
        e2e_env.root / "ret_t3_07.zip",
        commits=[({"cloud_new.py": "cloud=1\n"}, "cloud concurrent commit")],
    )
    proj_id = e2e_env.fake_drive.state.resolve_path("antigravity-sync/p_t3_07")["id"]
    e2e_env.fake_drive.state.seed_file(
        "p_t3_07-from-gemini-20261205-100000.zip",
        ret_zip.read_bytes(),
        parent_id=proj_id,
    )

    pull_res = e2e_env.cli(["pull", "--project", "p_t3_07", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert pull_res.payload["warnings"]
    wt_path = pull_res.payload["data"]["processed"][0]["worktree_path"]
    assert e2e_env.read_state()["projects"]["p_t3_07"]["lease_state"] == "diverged"
    assert (repo / "local_new.py").is_file()
    assert (Path(wt_path) / "cloud_new.py").is_file()

    files_before_blocked_push = len(_find_project_zips(e2e_env, "p_t3_07"))
    blocked = e2e_env.cli(
        ["push", "--project", "p_t3_07", "--json"],
        expect_ok=False,
        timeout_ms=MAX_CLI_TIMEOUT_MS,
    )
    assert blocked.payload["code"] in {"LEASE_DIVERGED", "DIVERGED"}
    assert len(_find_project_zips(e2e_env, "p_t3_07")) == files_before_blocked_push

    merge_res = e2e_env.cli(
        [
            "merge",
            "--project",
            "p_t3_07",
            "--worktree",
            wt_path,
            "--target-branch",
            "main",
            "--cleanup",
            "--json",
        ]
    )
    assert merge_res.payload["data"]["merged_commit"]
    assert merge_res.payload["data"]["lease_state"] == "local_active"
    assert e2e_env.read_state()["projects"]["p_t3_07"]["pending_worktrees"] == []
    assert (repo / "local_new.py").is_file()
    assert (repo / "cloud_new.py").is_file()


def test_t3_08_post_commit_hook_auto_pushes_capsule_with_context(e2e_env) -> None:
    """F9 x F7: post-commit hook bound to isolated data_dir auto-pushes valid capsule."""
    repo = init_git_repo(e2e_env.root / "repo_t3_08", files={"app.py": "v1\n"})
    add_res = e2e_env.cli(
        ["projects", "add", "--name", "p_t3_08", "--path", str(repo), "--trigger", "post-commit", "--json"]
    )
    assert add_res.payload["data"]["hook_installed"] is True
    hook_file = repo / ".git" / "hooks" / "post-commit"
    assert hook_file.is_file()
    assert "antigravity-chrome-sync" in hook_file.read_text(encoding="utf-8").lower()

    (repo / "feature.py").write_text("def feat(): return 42\n", encoding="utf-8")
    hook_env = {**e2e_env.env, "ACSYNC_DATA_DIR": str(e2e_env.data_dir)}
    subprocess.run(["git", "add", "feature.py"], cwd=str(repo), env=hook_env, check=True)
    subprocess.run(
        ["git", "commit", "-m", "hook trigger feat"],
        cwd=str(repo),
        env=hook_env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
    )
    head_sha = run_git(repo, "rev-parse", "HEAD").stdout.strip()

    assert _wait_until(
        lambda: (
            bool(_find_project_zips(e2e_env, "p_t3_08"))
            and e2e_env.state_path.is_file()
            and e2e_env.read_state().get("projects", {}).get("p_t3_08", {}).get("last_push_commit") == head_sha
        ),
        timeout=8.0,
    ), "post-commit hook did not upload capsule zip and update state"
    zips = _find_project_zips(e2e_env, "p_t3_08")
    entries = read_zip_entries(zips[-1]["content"])
    assert "repo.bundle" in entries
    assert "HANDOFF.md" in entries
    assert any(name.startswith(".handoff_context/") for name in entries)

    extracted = extract_bundle_from_zip(zips[-1]["content"], e2e_env.root / "ext_t3_08")
    sandbox = e2e_env.root / "sandbox_t3_08"
    run_git(e2e_env.root, "clone", str(extracted), str(sandbox))
    assert (sandbox / "feature.py").read_text(encoding="utf-8") == "def feat(): return 42\n"
    assert "hook trigger feat" in run_git(sandbox, "log", "-1", "--pretty=%B").stdout

    st = e2e_env.read_state()["projects"]["p_t3_08"]
    assert st["last_push_commit"] == head_sha
    assert st["lease_state"] == "cloud_in_progress"


def test_t3_09_account_lifecycle_and_project_permission_sync_preserves_files(e2e_env) -> None:
    """F5 x F9: Account add -> silent sync-perms -> push -> account remove -> revoke without touching files."""
    repo = init_git_repo(e2e_env.root / "repo_t3_09", files={"a.py": "1\n"})
    e2e_env.cli(["accounts", "add", "--email", "alpha@gmail.com", "--json"])
    e2e_env.cli(["projects", "add", "--name", "p_t3_09", "--path", str(repo), "--json"])

    sync1 = e2e_env.cli(["accounts", "sync-perms", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert sync1.payload["ok"] is True
    proj_obj = e2e_env.fake_drive.state.resolve_path("antigravity-sync/p_t3_09")
    assert proj_obj is not None
    assert e2e_env.fake_drive.state.resolve_path("antigravity-sync/p_t3_09/applied") is not None
    assert any(
        p.get("emailAddress") == "alpha@gmail.com" and p.get("role") == "writer"
        for p in e2e_env.fake_drive.state.permissions.get(proj_obj["id"], [])
    )

    e2e_env.cli(["push", "--project", "p_t3_09", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    zips = _find_project_zips(e2e_env, "p_t3_09")
    assert zips
    cap_fid = zips[-1]["id"]

    e2e_env.cli(["accounts", "remove", "--email", "alpha@gmail.com", "--json"])
    sync2 = e2e_env.cli(["accounts", "sync-perms", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert "alpha@gmail.com" in json.dumps(sync2.payload["data"])
    remaining_emails = [
        p.get("emailAddress") for p in e2e_env.fake_drive.state.permissions.get(proj_obj["id"], [])
    ]
    assert "alpha@gmail.com" not in remaining_emails
    assert e2e_env.fake_drive.state.get_file(cap_fid)["parents"] == [proj_obj["id"]]
    e2e_env.fake_drive.state.assert_no_file_deletes_or_trash()
    e2e_env.fake_drive.state.assert_all_permissions_silent()


def test_t3_10_auth_master_drive_custom_oauth_consumed_by_handoffctl(e2e_env) -> None:
    """F1 x F5: auth_master_drive.py custom OAuth -> rclone.conf -> DriveClient refresh + redaction."""
    _, iso_script, iso_conf = _copy_isolated_auth_repo(e2e_env, folder_name="iso_auth_t3_10")
    proc = subprocess.run(
        [
            sys.executable,
            str(iso_script),
            "--client-id",
            "cid-t3-10",
            "--client-secret",
            "csec-secret-t3-10",
            "--proxy-url",
            e2e_env.fake_drive.proxy_url,
        ],
        env=e2e_env.env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        shell=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "csec-secret-t3-10" not in proc.stdout + proc.stderr

    cp = configparser.ConfigParser(interpolation=None)
    cp.read(iso_conf, encoding="utf-8")
    assert cp.get("gdrive_master", "client_id") == "cid-t3-10"
    assert cp.get("gdrive_master", "client_secret") == "csec-secret-t3-10"

    e2e_env.write_config(
        rclone_conf=str(iso_conf),
        oauth_client={"client_id": "cid-t3-10", "client_secret": "csec-secret-t3-10"},
    )
    e2e_env.fake_drive.state.expired_tokens.add("fake_access_token_initial")

    repo = init_git_repo(e2e_env.root / "repo_t3_10", files={"a.py": "1\n"})
    e2e_env.cli(["projects", "add", "--name", "p_t3_10", "--path", str(repo), "--json"])
    e2e_env.cli(["accounts", "add", "--email", "sub10@gmail.com", "--json"])
    e2e_env.cli(
        ["accounts", "sync-perms", "--json"],
        timeout_ms=MAX_CLI_TIMEOUT_MS,
        forbidden_secrets=("csec-secret-t3-10",),
    )
    e2e_env.cli(
        ["push", "--project", "p_t3_10", "--json"],
        timeout_ms=MAX_CLI_TIMEOUT_MS,
        forbidden_secrets=("csec-secret-t3-10",),
    )

    assert any(
        call.get("params", {}).get("client_id") == "cid-t3-10"
        and call.get("params", {}).get("client_secret") == "csec-secret-t3-10"
        for call in e2e_env.fake_drive.state.oauth_calls
    )
    e2e_env.fake_drive.state.assert_all_permissions_silent()
    assert _find_project_zips(e2e_env, "p_t3_10")


def test_t3_11_non_git_snapshot_workflow_under_cli_json_and_redaction(e2e_env) -> None:
    """F7 x F11: Non-Git snapshot push/pull + _gemini_return/ + strict JSON contract & redaction."""
    draft = init_non_git_dir(
        e2e_env.root / "draft_t3_11",
        {"doc.md": "# Draft v1\n", "todo.txt": "item1\n"},
    )
    secrets = ("ya29.secret_tok_t3_11", "1//refresh_secret_t3_11")
    e2e_env.write_rclone_conf(access_token=secrets[0], refresh_token=secrets[1])

    e2e_env.cli(["projects", "add", "--name", "draft11", "--path", str(draft), "--json"], forbidden_secrets=secrets)
    push_res = e2e_env.cli(
        ["push", "--project", "draft11", "--note", "non-git draft", "--json"],
        timeout_ms=MAX_CLI_TIMEOUT_MS,
        forbidden_secrets=secrets,
    )
    assert push_res.payload["data"]["mode"] == "snapshot"

    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "draft11"])
    applied_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "draft11", "applied"])
    ret_zip = create_gemini_return_snapshot_zip(
        e2e_env.root / "ret_t3_11.zip",
        {"doc.md": "# Draft v2 from Gemini\n", "extra.md": "new section\n"},
    )
    fid = e2e_env.fake_drive.state.seed_file(
        "draft11-from-gemini-20261205-100000.zip",
        ret_zip.read_bytes(),
        parent_id=proj_id,
    )

    pull_res = e2e_env.cli(
        ["pull", "--project", "draft11", "--json"],
        timeout_ms=MAX_CLI_TIMEOUT_MS,
        forbidden_secrets=secrets,
    )
    item = pull_res.payload["data"]["processed"][0]
    assert item["mode"] == "snapshot"
    landed_dir = Path(item["worktree_path"])
    assert "_gemini_return" in str(landed_dir)
    assert (draft / "doc.md").read_text(encoding="utf-8") == "# Draft v1\n"
    assert (landed_dir / "doc.md").read_text(encoding="utf-8") == "# Draft v2 from Gemini\n"
    assert (landed_dir / "extra.md").is_file()
    assert e2e_env.fake_drive.state.get_file(fid)["parents"] == [applied_id]

    st_res = e2e_env.cli(["status", "--json"], forbidden_secrets=secrets)
    assert st_res.payload["ok"] is True


def test_t3_12_merge_conflict_json_envelope_and_cleanup_recovery(e2e_env) -> None:
    """F8 x F11: MERGE_CONFLICT envelope keeps wt_path & clean main, followed by cleanup-worktree."""
    e2e_env.disable_orca()
    repo = init_git_repo(e2e_env.root / "repo_t3_12", files={"shared.txt": "line1=origin\n"})
    e2e_env.cli(["projects", "add", "--name", "p_t3_12", "--path", str(repo), "--json"])

    z_conf, _ = make_cloud_roundtrip_bundle(
        repo,
        e2e_env.root / "z_conf_t3_12.zip",
        commits=[({"shared.txt": "line1=cloud\n"}, "cloud conflicting edit")],
    )
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "p_t3_12"])
    e2e_env.fake_drive.state.seed_file(
        "p_t3_12-from-gemini-20261205-100000.zip",
        z_conf.read_bytes(),
        parent_id=proj_id,
    )

    pull_res = e2e_env.cli(["pull", "--project", "p_t3_12", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    wt_path = pull_res.payload["data"]["processed"][0]["worktree_path"]
    wt_branch = pull_res.payload["data"]["processed"][0]["branch"]

    commit_files(repo, {"shared.txt": "line1=local\n"}, message="local conflicting edit")

    merge_res = e2e_env.cli(
        [
            "merge",
            "--project",
            "p_t3_12",
            "--worktree",
            wt_path,
            "--target-branch",
            "main",
            "--cleanup",
            "--json",
        ],
        expect_ok=False,
        expected_command="merge",
    )
    assert merge_res.payload["ok"] is False
    assert merge_res.payload["code"] == "MERGE_CONFLICT"
    assert merge_res.payload["message"]
    assert isinstance(merge_res.payload["details"], dict)
    assert (repo / "shared.txt").read_text(encoding="utf-8") == "line1=local\n"
    assert run_git(repo, "status", "--porcelain").stdout.strip() == ""
    assert Path(wt_path).is_dir()

    clean_res = e2e_env.cli(
        [
            "cleanup-worktree",
            "--project",
            "p_t3_12",
            "--worktree",
            wt_path,
            "--delete-branch",
            "--json",
        ]
    )
    assert clean_res.payload["data"]["removed"] is True
    assert clean_res.payload["data"]["branch_deleted"] is True
    assert not Path(wt_path).exists()
    assert wt_branch not in run_git(repo, "branch", "--list", wt_branch).stdout

    st = e2e_env.cli(["status", "--json"]).payload["data"]["projects"][0]
    assert st["pending_worktrees"] == []
    assert st["lease_state"] == "local_active"


def test_t3_13_daemon_lifecycle_cli_contract_and_data_dir_isolation(e2e_env) -> None:
    """F10 x F11: --data-dir overrides HANDOFF_DATA_DIR across detached daemon spawn/status/stop."""
    dir_b = e2e_env.root / "data_b"
    override_env = {"HANDOFF_DATA_DIR": str(dir_b)}

    start_res = e2e_env.cli(
        ["daemon", "start", "--interval", "1", "--json"],
        expected_command="daemon start",
        extra_env=override_env,
    )
    assert start_res.payload["data"]["running"] is True
    pid = start_res.payload["data"]["pid"]
    assert pid > 0

    time.sleep(1.3)
    st_running = e2e_env.cli(
        ["daemon", "status", "--json"],
        expected_command="daemon status",
        extra_env=override_env,
    )
    assert st_running.payload["data"]["running"] is True
    assert st_running.payload["data"]["pid"] == pid
    assert st_running.payload["data"]["last_heartbeat_at"]

    stop_res = e2e_env.cli(
        ["daemon", "stop", "--json"],
        expected_command="daemon stop",
        extra_env=override_env,
    )
    assert stop_res.payload["data"]["stopped"] is True
    assert stop_res.payload["data"]["running"] is False

    st_stopped = e2e_env.cli(
        ["daemon", "status", "--json"],
        expected_command="daemon status",
        extra_env=override_env,
    )
    assert st_stopped.payload["data"]["running"] is False
    assert e2e_env.daemon_path.is_file()
    assert not (dir_b / "daemon.json").exists()


def test_t3_14_secret_detection_blocks_push_under_cli_contract_and_redacts(e2e_env) -> None:
    """F4 x F11: Secret detection aborts push with SECRET_DETECTED, redacts output, zero upload."""
    secret_pw = "super_secret_pw_987"
    secret_aiza = "AIzaSyDummySecretKey1234567890ABCD"
    repo = init_git_repo(
        e2e_env.root / "repo_t3_14",
        files={"src/cfg.py": f'API = "{secret_aiza}"\n'},
    )
    (repo / ".env").write_text(f"DB_PASS={secret_pw}\n", encoding="utf-8")

    e2e_env.cli(["projects", "add", "--name", "p_t3_14", "--path", str(repo), "--json"])
    push_res = e2e_env.cli(
        ["push", "--project", "p_t3_14", "--json"],
        expect_ok=False,
        timeout_ms=MAX_CLI_TIMEOUT_MS,
        expected_command="push",
        forbidden_secrets=(secret_pw, secret_aiza),
    )
    assert push_res.payload["ok"] is False
    assert push_res.payload["code"] == "SECRET_DETECTED"
    assert push_res.payload["message"]
    assert isinstance(push_res.payload["details"], dict)

    if e2e_env.state_path.is_file():
        state_text = e2e_env.state_path.read_text(encoding="utf-8")
        assert secret_pw not in state_text
        assert secret_aiza not in state_text

    assert _find_project_zips(e2e_env, "p_t3_14") == []
    st = e2e_env.cli(["status", "--json"]).payload["data"]["projects"][0]
    assert st["lease_state"] == "local_active"


def test_t3_15_simulated_toolbox_cli_runner_large_repo_worktree_lifecycle(e2e_env) -> None:
    """F12 x F8: 120-commit 400-file repo + 50-file return bundle stays within 262144B & 10s/60s budgets."""
    e2e_env.disable_orca()
    repo = init_git_repo(e2e_env.root / "repo_t3_15", files={"base.txt": "init\n"})

    bulk_msg = "bulk 400\n\n"
    stream: list[str] = [
        "commit refs/heads/main\n",
        "committer E2E <e2e@example.com> 1700000000 +0000\n",
        f"data {len(bulk_msg.encode('utf-8'))}\n{bulk_msg}",
        "from refs/heads/main^0\n",
    ]
    for f_idx in range(400):
        body = f"content_{f_idx}\n"
        stream.append(f"M 100644 inline pkg_{f_idx // 40}/mod_{f_idx}.py\n")
        stream.append(f"data {len(body)}\n{body}")
    for c_idx in range(1, 120):
        msg = f"commit {c_idx}\n"
        body = f"tick={c_idx}\n"
        stream.append("commit refs/heads/main\n")
        stream.append(f"committer E2E <e2e@example.com> {1700000000 + c_idx} +0000\n")
        stream.append(f"data {len(msg)}\n{msg}")
        stream.append("M 100644 inline base.txt\n")
        stream.append(f"data {len(body)}\n{body}")

    subprocess.run(
        ["git", "fast-import", "--quiet"],
        cwd=str(repo),
        input="".join(stream).encode("utf-8"),
        check=True,
    )
    run_git(repo, "checkout", "-f", "main")

    e2e_env.cli(["projects", "add", "--name", "p_t3_15", "--path", str(repo), "--json"])

    commits_50 = [
        ({f"pkg_{batch}/mod_{batch * 10 + j}.py": f"updated_{batch}_{j}\n" for j in range(10)}, f"cloud batch {batch}")
        for batch in range(5)
    ]
    z_big, _ = make_cloud_roundtrip_bundle(
        repo,
        e2e_env.root / "z_big_t3_15.zip",
        commits=commits_50,
    )
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "p_t3_15"])
    e2e_env.fake_drive.state.seed_file(
        "p_t3_15-from-gemini-20261205-100000.zip",
        z_big.read_bytes(),
        parent_id=proj_id,
    )

    st1 = e2e_env.cli(["status", "--json"], timeout_ms=DEFAULT_CLI_TIMEOUT_MS)
    assert len(st1.stdout_bytes) <= DEFAULT_CLI_MAX_BYTES
    assert len(st1.stderr_bytes) <= DEFAULT_CLI_MAX_BYTES

    pull_res = e2e_env.cli(["pull", "--project", "p_t3_15", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert len(pull_res.stdout_bytes) <= DEFAULT_CLI_MAX_BYTES
    assert len(pull_res.stderr_bytes) <= DEFAULT_CLI_MAX_BYTES
    proc = pull_res.payload["data"]["processed"][0]
    wt_path = proc["worktree_path"]
    wt_branch = proc["branch"]

    pwt = e2e_env.read_state()["projects"]["p_t3_15"]["pending_worktrees"][0]
    assert pwt["summary"]["files_changed"] >= 50
    assert len(pwt["summary"]["commits"]) >= 5

    merge_res = e2e_env.cli(
        ["merge", "--project", "p_t3_15", "--worktree", wt_path, "--target-branch", "main", "--json"],
        timeout_ms=DEFAULT_CLI_TIMEOUT_MS,
    )
    assert len(merge_res.stdout_bytes) <= DEFAULT_CLI_MAX_BYTES
    assert merge_res.payload["data"]["merged_commit"]
    for batch in range(5):
        for j in range(10):
            assert (repo / f"pkg_{batch}" / f"mod_{batch * 10 + j}.py").read_text(encoding="utf-8") == (
                f"updated_{batch}_{j}\n"
            )

    clean_res = e2e_env.cli(
        ["cleanup-worktree", "--project", "p_t3_15", "--worktree", wt_path, "--delete-branch", "--json"],
        timeout_ms=DEFAULT_CLI_TIMEOUT_MS,
    )
    assert len(clean_res.stdout_bytes) <= DEFAULT_CLI_MAX_BYTES
    assert clean_res.payload["data"]["removed"] is True
    assert not Path(wt_path).exists()
    assert wt_branch not in run_git(repo, "branch", "--list", wt_branch).stdout
    assert e2e_env.read_state()["projects"]["p_t3_15"]["lease_state"] == "local_active"
