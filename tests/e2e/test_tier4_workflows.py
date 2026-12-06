"""Tier 4 Opaque-Box Real-World End-to-End Workflows (8 workflows across F1-F12)."""

from __future__ import annotations

import configparser
import json
import os
import re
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
    resolve_handoffctl_path,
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

pytestmark = [pytest.mark.e2e, pytest.mark.tier4]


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


def _copy_isolated_auth_repo(e2e_env, *, folder_name: str = "iso_auth_t4") -> tuple[Path, Path, Path]:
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
# T4-01 .. T4-08 Real-World End-to-End Workflows
# ===========================================================================


def test_t4_01_full_local_cloud_orca_worktree_merge_cleanup_loop(e2e_env) -> None:
    """T4-01: Full Local -> Cloud -> Orca Worktree -> Isolated Test -> Merge -> Cleanup Loop."""
    repo = init_git_repo(
        e2e_env.root / "repo_t4_01",
        files={
            ".gitignore": "__pycache__/\n*.pyc\n",
            "src/calc.py": "def add(a: int, b: int) -> int:\n    return a + b\n",
            "tests/test_calc.py": (
                "from src.calc import add\n\n"
                "def test_add() -> None:\n"
                "    assert add(2, 3) == 5\n"
            ),
        },
    )
    commit_files(
        repo,
        {"scripts/check.sh": "#!/bin/sh\necho ok\n"},
        message="add executable check script",
        executable=["scripts/check.sh"],
    )
    # Ignored local build cache that must stay excluded from capsule
    (repo / "src" / "__pycache__").mkdir(parents=True, exist_ok=True)
    (repo / "src" / "__pycache__" / "calc.cpython-312.pyc").write_bytes(b"PYC")

    e2e_env.fake_orca.register_repo(repo, display_name="repo_t4_01")
    e2e_env.enable_orca(mode="ready")

    e2e_env.cli(["accounts", "add", "--email", "sub_a@gmail.com", "--json"])
    e2e_env.cli(["projects", "add", "--name", "calc_proj", "--path", str(repo), "--json"])

    sync_res = e2e_env.cli(
        ["accounts", "sync-perms", "--json"],
        timeout_ms=MAX_CLI_TIMEOUT_MS,
        extra_env={"ALL_PROXY": "socks5://127.0.0.1:9999"},
    )
    assert sync_res.payload["ok"] is True
    e2e_env.fake_drive.state.assert_all_permissions_silent()
    proj_obj = e2e_env.fake_drive.state.resolve_path("antigravity-sync/calc_proj")
    assert proj_obj is not None
    assert any(
        p.get("emailAddress") == "sub_a@gmail.com" and p.get("role") == "writer"
        for p in e2e_env.fake_drive.state.permissions.get(proj_obj["id"], [])
    )

    push_res = e2e_env.cli(
        ["push", "--project", "calc_proj", "--note", "add multiply feature", "--json"],
        timeout_ms=MAX_CLI_TIMEOUT_MS,
    )
    assert push_res.payload["data"]["lease_state"] == "cloud_in_progress"

    rclone_logs = e2e_env.read_rclone_log()
    assert rclone_logs
    assert "ALL_PROXY" not in rclone_logs[-1]["env"]
    assert rclone_logs[-1]["env"].get("NO_PROXY") == "127.0.0.1,localhost"

    zips = _find_project_zips(e2e_env, "calc_proj")
    assert zips
    pushed_entries = read_zip_entries(zips[-1]["content"])
    assert "repo.bundle" in pushed_entries
    assert "add multiply feature" in pushed_entries["HANDOFF.md"].decode("utf-8", errors="replace")
    assert ".handoff_context/PROJECT_TREE.txt" in pushed_entries
    assert all("__pycache__" not in name and not name.endswith(".pyc") for name in pushed_entries)

    ret_zip, _ = make_cloud_roundtrip_bundle(
        zips[-1]["content"],
        e2e_env.root / "calc_ret.zip",
        commits=[
            (
                {
                    "src/calc.py": (
                        "def add(a: int, b: int) -> int:\n    return a + b\n\n"
                        "def multiply(a: int, b: int) -> int:\n    return a * b\n"
                    ),
                    "tests/test_calc.py": (
                        "from src.calc import add, multiply\n\n"
                        "def test_add() -> None:\n    assert add(2, 3) == 5\n\n"
                        "def test_multiply() -> None:\n    assert multiply(3, 4) == 12\n"
                    ),
                },
                "implement multiply and test",
            )
        ],
    )
    applied_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "calc_proj", "applied"])
    fid_ret = e2e_env.fake_drive.state.seed_file(
        "calc_proj-from-gemini-20261205-100000.zip",
        ret_zip.read_bytes(),
        parent_id=proj_obj["id"],
        owner_me=False,
        can_delete=False,
        can_trash=False,
    )

    pull_res = e2e_env.cli(["pull", "--project", "calc_proj", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    item = pull_res.payload["data"]["processed"][0]
    assert item["via_orca"] is True
    wt_path = Path(item["worktree_path"])
    assert e2e_env.read_state()["projects"]["calc_proj"]["lease_state"] == "pending_review"
    assert e2e_env.fake_drive.state.get_file(fid_ret)["parents"] == [applied_id]
    assert "multiply" not in (repo / "src" / "calc.py").read_text(encoding="utf-8")

    # Verify Gemini's tests pass in isolation inside the landed Worktree
    iso_test = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "tests/test_calc.py"],
        cwd=str(wt_path),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        shell=False,
    )
    assert iso_test.returncode == 0, iso_test.stdout + iso_test.stderr

    merge_res = e2e_env.cli(
        [
            "merge",
            "--project",
            "calc_proj",
            "--worktree",
            str(wt_path),
            "--target-branch",
            "main",
            "--cleanup",
            "--json",
        ]
    )
    assert merge_res.payload["data"]["cleaned_up"] is True
    assert merge_res.payload["data"]["lease_state"] == "local_active"
    assert "def multiply(" in (repo / "src" / "calc.py").read_text(encoding="utf-8")
    assert run_git(repo, "ls-files", "-s", "scripts/check.sh").stdout.startswith("100755")
    assert not wt_path.exists()
    assert any("rm" in e["argv"] for e in e2e_env.read_orca_log())
    assert e2e_env.read_state()["projects"]["calc_proj"]["pending_worktrees"] == []
    e2e_env.fake_drive.state.assert_no_file_deletes_or_trash()


def test_t4_02_offline_multi_round_relay_while_pc_off(e2e_env) -> None:
    """T4-02: Sub-account A -> Sub-account B offline relay while PC off -> Daemon boot auto-pull."""
    e2e_env.disable_orca()
    repo = init_git_repo(e2e_env.root / "repo_t4_02", files={"app.py": "v0\n"})
    e2e_env.cli(["projects", "add", "--name", "relay_proj", "--path", str(repo), "--json"])
    e2e_env.cli(["push", "--project", "relay_proj", "--note", "going offline", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)

    proj_obj = e2e_env.fake_drive.state.resolve_path("antigravity-sync/relay_proj")
    assert proj_obj is not None
    applied_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "relay_proj", "applied"])
    base_zip_bytes = _find_project_zips(e2e_env, "relay_proj")[-1]["content"]

    # Round 1: Sub-Account A
    z_a, sha_a = make_cloud_roundtrip_bundle(
        base_zip_bytes,
        e2e_env.root / "round_a.zip",
        commits=[({"mod_a.py": "from_A\n", "app.py": "v1_A\n"}, "subA round 1")],
    )
    fid_a = e2e_env.fake_drive.state.seed_file(
        "relay_proj-from-gemini-20261205-100000.zip",
        z_a.read_bytes(),
        parent_id=proj_obj["id"],
        modified_time="2026-12-05T10:00:00Z",
        owner_email="subA@gmail.com",
        owner_me=False,
        can_delete=False,
        can_trash=False,
    )

    # Round 2: Sub-Account B picks up A's bundle 2 hours later
    z_b, sha_b = make_cloud_roundtrip_bundle(
        z_a.read_bytes(),
        e2e_env.root / "round_b.zip",
        commits=[({"mod_b.py": "from_B\n", "app.py": "v2_AB\n"}, "subB round 2")],
    )
    fid_b = e2e_env.fake_drive.state.seed_file(
        "relay_proj-from-gemini-20261205-120000.zip",
        z_b.read_bytes(),
        parent_id=proj_obj["id"],
        modified_time="2026-12-05T12:00:00Z",
        owner_email="subB@gmail.com",
        owner_me=False,
        can_delete=False,
        can_trash=False,
    )

    # PC boots: daemon starts and processes both chronological rounds
    e2e_env.cli(["daemon", "start", "--interval", "1", "--json"])
    assert _wait_until(
        lambda: (
            e2e_env.fake_drive.state.get_file(fid_a)["parents"] == [applied_id]
            and e2e_env.fake_drive.state.get_file(fid_b)["parents"] == [applied_id]
            and e2e_env.state_path.is_file()
            and fid_b in e2e_env.read_state().get("applied_file_ids", [])
            and len(e2e_env.read_state()["projects"]["relay_proj"]["pending_worktrees"]) >= 1
        ),
        timeout=25.0,
    ), "Daemon did not finish ingesting multi-round relay bundles"

    e2e_env.cli(["daemon", "stop", "--json"])

    st = e2e_env.read_state()
    assert fid_a in st["applied_file_ids"] and fid_b in st["applied_file_ids"]
    pwts = st["projects"]["relay_proj"]["pending_worktrees"]
    latest_wt = Path(pwts[-1]["path"])
    assert (latest_wt / "mod_a.py").read_text(encoding="utf-8") == "from_A\n"
    assert (latest_wt / "mod_b.py").read_text(encoding="utf-8") == "from_B\n"
    assert (latest_wt / "app.py").read_text(encoding="utf-8") == "v2_AB\n"
    wt_log = run_git(latest_wt, "log", "--pretty=%H %s").stdout
    assert sha_a[:7] in wt_log or "subA round 1" in wt_log
    assert sha_b[:7] in wt_log or "subB round 2" in wt_log

    # Manual pull afterwards must be idempotent
    repull = e2e_env.cli(["pull", "--project", "relay_proj", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert repull.payload["data"]["processed"] == []

    # Merge latest worktree; clean any superseded earlier worktree if engine kept one per bundle
    e2e_env.cli(
        [
            "merge",
            "--project",
            "relay_proj",
            "--worktree",
            str(latest_wt),
            "--target-branch",
            "main",
            "--cleanup",
            "--json",
        ]
    )
    for leftover in e2e_env.read_state()["projects"]["relay_proj"]["pending_worktrees"]:
        e2e_env.cli(
            [
                "cleanup-worktree",
                "--project",
                "relay_proj",
                "--worktree",
                leftover["path"],
                "--delete-branch",
                "--json",
            ]
        )

    assert (repo / "mod_a.py").read_text(encoding="utf-8") == "from_A\n"
    assert (repo / "mod_b.py").read_text(encoding="utf-8") == "from_B\n"
    assert (repo / "app.py").read_text(encoding="utf-8") == "v2_AB\n"
    assert e2e_env.read_state()["projects"]["relay_proj"]["lease_state"] == "local_active"
    e2e_env.fake_drive.state.assert_no_file_deletes_or_trash()


def test_t4_03_dual_end_divergence_and_3way_merge_conflict_recovery(e2e_env) -> None:
    """T4-03: Dual-end divergence -> MERGE_CONFLICT preserves clean main & wt -> manual 3-way -> cleanup."""
    e2e_env.disable_orca()
    repo = init_git_repo(
        e2e_env.root / "repo_t4_03",
        files={"config.py": "MODE = 'dev'\nTIMEOUT = 10\n", "keep.py": "ok\n"},
    )
    e2e_env.cli(["projects", "add", "--name", "div_proj", "--path", str(repo), "--json"])

    push_res = e2e_env.cli(["push", "--project", "div_proj", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert push_res.payload["data"]["lease_state"] == "cloud_in_progress"
    base_zip_bytes = _find_project_zips(e2e_env, "div_proj")[-1]["content"]

    # Local conflicting edit
    commit_files(repo, {"config.py": "MODE = 'local_prod'\nTIMEOUT = 10\n"}, message="local config edit")

    # Cloud conflicting edit + new file
    ret_zip, _ = make_cloud_roundtrip_bundle(
        base_zip_bytes,
        e2e_env.root / "div_ret.zip",
        commits=[
            (
                {"config.py": "MODE = 'cloud_prod'\nTIMEOUT = 30\n", "cloud_feat.py": "ready = True\n"},
                "cloud config edit + feat",
            )
        ],
    )
    proj_id = e2e_env.fake_drive.state.resolve_path("antigravity-sync/div_proj")["id"]
    e2e_env.fake_drive.state.seed_file(
        "div_proj-from-gemini-20261205-100000.zip",
        ret_zip.read_bytes(),
        parent_id=proj_id,
    )

    pull_res = e2e_env.cli(["pull", "--project", "div_proj", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert pull_res.payload["warnings"]
    wt_info = pull_res.payload["data"]["processed"][0]
    wt_path = Path(wt_info["worktree_path"])
    wt_branch = wt_info["branch"]
    assert e2e_env.read_state()["projects"]["div_proj"]["lease_state"] == "diverged"
    assert (repo / "config.py").read_text(encoding="utf-8") == "MODE = 'local_prod'\nTIMEOUT = 10\n"
    assert (wt_path / "config.py").read_text(encoding="utf-8") == "MODE = 'cloud_prod'\nTIMEOUT = 30\n"
    assert (wt_path / "cloud_feat.py").is_file()

    # Automated merge hits conflict and must abort cleanly without deleting wt_path
    merge_fail = e2e_env.cli(
        [
            "merge",
            "--project",
            "div_proj",
            "--worktree",
            str(wt_path),
            "--target-branch",
            "main",
            "--cleanup",
            "--json",
        ],
        expect_ok=False,
    )
    assert merge_fail.payload["code"] == "MERGE_CONFLICT"
    assert wt_path.is_dir()
    assert run_git(repo, "status", "--porcelain").stdout.strip() == ""

    # Developer performs manual 3-way resolution in main and cleans up via CLI
    m_proc = run_git(repo, "merge", "--no-commit", wt_branch, check=False)
    assert m_proc.returncode != 0
    (repo / "config.py").write_text("MODE = 'cloud_prod'\nTIMEOUT = 10\n", encoding="utf-8")
    run_git(repo, "add", "config.py")
    run_git(repo, "commit", "-m", "resolve config 3-way merge")

    clean_res = e2e_env.cli(
        [
            "cleanup-worktree",
            "--project",
            "div_proj",
            "--worktree",
            str(wt_path),
            "--delete-branch",
            "--json",
        ]
    )
    assert clean_res.payload["data"]["removed"] is True
    assert clean_res.payload["data"]["branch_deleted"] is True
    assert clean_res.payload["data"]["lease_state"] == "local_active"
    assert e2e_env.read_state()["projects"]["div_proj"]["pending_worktrees"] == []
    assert (repo / "config.py").read_text(encoding="utf-8") == "MODE = 'cloud_prod'\nTIMEOUT = 10\n"
    assert (repo / "cloud_feat.py").read_text(encoding="utf-8") == "ready = True\n"


def test_t4_04_secondary_worktree_orca_leader_relay_and_feature_branch_merge(e2e_env) -> None:
    """T4-04: Secondary worktree relay with --bundle-all + target-branch merge leaving main clean."""
    e2e_env.disable_orca()
    repo = init_git_repo(e2e_env.root / "repo_t4_04", files={"core.py": "core=1\n"})
    wt_login = create_secondary_worktree(repo, e2e_env.root / "wt_login", "feat-login")
    commit_files(wt_login, {"login.py": "login=v1\n"}, message="init login feature")

    e2e_env.cli(
        ["projects", "add", "--name", "login_proj", "--path", str(wt_login), "--bundle-all", "--json"]
    )
    e2e_env.cli(
        ["push", "--project", "login_proj", "--note", "login worktree relay", "--json"],
        timeout_ms=MAX_CLI_TIMEOUT_MS,
    )

    zips = _find_project_zips(e2e_env, "login_proj")
    assert zips
    bundle_file = extract_bundle_from_zip(zips[-1]["content"], e2e_env.root / "ext_t4_04")
    heads = run_git(repo, "bundle", "list-heads", str(bundle_file)).stdout
    assert "refs/heads/main" in heads
    assert "refs/heads/feat-login" in heads

    ret_zip, _ = make_cloud_roundtrip_bundle(
        bundle_file,
        e2e_env.root / "login_ret.zip",
        commits=[({"login.py": "login=v2_fixed\n", "login_test.py": "ok=True\n"}, "fix login")],
        branch_name="feat-login",
        source_branch="feat-login",
    )
    proj_id = e2e_env.fake_drive.state.resolve_path("antigravity-sync/login_proj")["id"]
    e2e_env.fake_drive.state.seed_file(
        "login_proj-from-gemini-20261205-100000.zip",
        ret_zip.read_bytes(),
        parent_id=proj_id,
    )

    pull_res = e2e_env.cli(["pull", "--project", "login_proj", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    item = pull_res.payload["data"]["processed"][0]
    landed_wt = Path(item["worktree_path"])
    assert item["branch"].startswith("gemini/feat-login")
    assert (wt_login / "login.py").read_text(encoding="utf-8") == "login=v1\n"
    assert not (repo / "login.py").exists()

    merge_res = e2e_env.cli(
        [
            "merge",
            "--project",
            "login_proj",
            "--worktree",
            str(landed_wt),
            "--target-branch",
            "feat-login",
            "--cleanup",
            "--json",
        ]
    )
    assert merge_res.payload["data"]["cleaned_up"] is True
    assert (wt_login / "login.py").read_text(encoding="utf-8") == "login=v2_fixed\n"
    assert (wt_login / "login_test.py").read_text(encoding="utf-8") == "ok=True\n"
    assert not (repo / "login.py").exists()
    assert not landed_wt.exists()


def test_t4_05_non_git_pure_draft_secret_block_snapshot_and_return(e2e_env) -> None:
    """T4-05: Non-Git draft blocks .env, allows .env.example after unlink, ignores scratch/, lands _gemini_return/."""
    draft = init_non_git_dir(
        e2e_env.root / "draft_t4_05",
        {
            ".gitignore": "scratch/\n",
            "scratch/tmp.dat": "ignore",
            ".env": "API_SECRET=non_git_secret_555\n",
            ".env.example": "API_SECRET=changeme\n",
            "spec.md": "# Spec v1\n",
        },
    )
    e2e_env.cli(["projects", "add", "--name", "draft_proj", "--path", str(draft), "--json"])

    blocked = e2e_env.cli(
        ["push", "--project", "draft_proj", "--json"],
        expect_ok=False,
        timeout_ms=MAX_CLI_TIMEOUT_MS,
        forbidden_secrets=("non_git_secret_555",),
    )
    assert blocked.payload["code"] == "SECRET_DETECTED"
    assert _find_project_zips(e2e_env, "draft_proj") == []

    # Remove secret .env, keeping .env.example intact
    (draft / ".env").unlink()

    ok_push = e2e_env.cli(["push", "--project", "draft_proj", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert ok_push.payload["data"]["mode"] == "snapshot"
    zips = _find_project_zips(e2e_env, "draft_proj")
    assert zips
    snap_entries = read_zip_entries(zips[-1]["content"])
    assert any(k.endswith("spec.md") for k in snap_entries)
    assert any(k.endswith(".env.example") for k in snap_entries)
    assert all("scratch" not in k for k in snap_entries)

    proj_id = e2e_env.fake_drive.state.resolve_path("antigravity-sync/draft_proj")["id"]
    applied_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "draft_proj", "applied"])
    ret_zip = create_gemini_return_snapshot_zip(
        e2e_env.root / "draft_ret_t4_05.zip",
        {"spec.md": "# Spec v2\n", "review.md": "approved\n"},
    )
    fid = e2e_env.fake_drive.state.seed_file(
        "draft_proj-from-gemini-20261205-100000.zip",
        ret_zip.read_bytes(),
        parent_id=proj_id,
    )

    pull_res = e2e_env.cli(["pull", "--project", "draft_proj", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    item = pull_res.payload["data"]["processed"][0]
    landed_dir = Path(item["worktree_path"])
    assert "_gemini_return" in str(landed_dir)
    assert (draft / "spec.md").read_text(encoding="utf-8") == "# Spec v1\n"
    assert (landed_dir / "spec.md").read_text(encoding="utf-8") == "# Spec v2\n"
    assert (landed_dir / "review.md").read_text(encoding="utf-8") == "approved\n"
    assert e2e_env.fake_drive.state.get_file(fid)["parents"] == [applied_id]


def test_t4_06_multi_account_onboarding_and_offboarding_governance(e2e_env) -> None:
    """T4-06: Custom OAuth auth_master_drive -> onboard 2 accounts -> sync-perms -> push -> offboard 1 safely."""
    _, iso_script, iso_conf = _copy_isolated_auth_repo(e2e_env, folder_name="iso_auth_t4_06")
    auth_proc = subprocess.run(
        [
            sys.executable,
            str(iso_script),
            "--client-id",
            "gov-cid",
            "--client-secret",
            "gov-csec-secret",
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
    assert auth_proc.returncode == 0, auth_proc.stdout + auth_proc.stderr
    assert "gov-csec-secret" not in auth_proc.stdout + auth_proc.stderr

    cp = configparser.ConfigParser(interpolation=None)
    cp.read(iso_conf, encoding="utf-8")
    assert cp.get("gdrive_master", "client_id") == "gov-cid"

    e2e_env.write_config(
        rclone_conf=str(iso_conf),
        oauth_client={"client_id": "gov-cid", "client_secret": "gov-csec-secret"},
    )
    e2e_env.fake_drive.state.expired_tokens.add("fake_access_token_initial")

    repo = init_git_repo(e2e_env.root / "repo_t4_06", files={"README.md": "gov\n"})
    e2e_env.cli(["projects", "add", "--name", "gov_proj", "--path", str(repo), "--json"])
    e2e_env.cli(["accounts", "add", "--email", "sub1@gmail.com", "--json"])
    e2e_env.cli(["accounts", "add", "--email", "sub2@gmail.com", "--json"])

    sync1 = e2e_env.cli(
        ["accounts", "sync-perms", "--json"],
        timeout_ms=MAX_CLI_TIMEOUT_MS,
        forbidden_secrets=("gov-csec-secret",),
    )
    assert sync1.payload["ok"] is True
    assert any(
        c.get("params", {}).get("client_id") == "gov-cid"
        and c.get("params", {}).get("client_secret") == "gov-csec-secret"
        for c in e2e_env.fake_drive.state.oauth_calls
    )
    e2e_env.fake_drive.state.assert_all_permissions_silent()

    root_obj = e2e_env.fake_drive.state.resolve_path("antigravity-sync")
    proj_obj = e2e_env.fake_drive.state.resolve_path("antigravity-sync/gov_proj")
    assert root_obj is not None and proj_obj is not None
    proj_emails = {
        p.get("emailAddress") for p in e2e_env.fake_drive.state.permissions.get(proj_obj["id"], [])
    }
    assert {"sub1@gmail.com", "sub2@gmail.com"} <= proj_emails

    e2e_env.cli(
        ["push", "--project", "gov_proj", "--json"],
        timeout_ms=MAX_CLI_TIMEOUT_MS,
        forbidden_secrets=("gov-csec-secret",),
    )
    cap_fid = _find_project_zips(e2e_env, "gov_proj")[-1]["id"]

    # Offboard sub1 while keeping sub2 and Drive files intact
    e2e_env.cli(["accounts", "remove", "--email", "sub1@gmail.com", "--json"])
    e2e_env.cli(
        ["accounts", "sync-perms", "--json"],
        timeout_ms=MAX_CLI_TIMEOUT_MS,
        forbidden_secrets=("gov-csec-secret",),
    )

    assert any(
        r["method"] == "DELETE" and "/permissions/" in r["path"]
        for r in e2e_env.fake_drive.state.requests
    )
    final_emails = {
        p.get("emailAddress") for p in e2e_env.fake_drive.state.permissions.get(proj_obj["id"], [])
    }
    assert "sub1@gmail.com" not in final_emails
    assert "sub2@gmail.com" in final_emails
    assert e2e_env.fake_drive.state.get_file(cap_fid)["parents"] == [proj_obj["id"]]
    e2e_env.fake_drive.state.assert_no_file_deletes_or_trash()


def test_t4_07_hostile_cloud_payload_resilience_under_running_daemon(e2e_env) -> None:
    """T4-07: Running daemon survives 0-byte zip + traversal zip + lands valid 3rd bundle cleanly."""
    e2e_env.disable_orca()
    repo = init_git_repo(e2e_env.root / "repo_t4_07", files={"main.py": "v1\n"})
    e2e_env.cli(["projects", "add", "--name", "sec_proj", "--path", str(repo), "--json"])

    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "sec_proj"])
    applied_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "sec_proj", "applied"])

    fid_zero = e2e_env.fake_drive.state.seed_file(
        "sec_proj-from-gemini-20261205-090000.zip",
        b"",
        parent_id=proj_id,
        modified_time="2026-12-05T09:00:00Z",
        owner_me=False,
        can_delete=False,
        can_trash=False,
    )
    slip_zip = create_traversal_zip(
        e2e_env.root / "slip_t4_07.zip",
        entries=[("../../hostile_escape.txt", b"escape")],
        symlinks=[("evil_link", "/etc/passwd")],
    )
    fid_slip = e2e_env.fake_drive.state.seed_file(
        "sec_proj-from-gemini-20261205-090100.zip",
        slip_zip.read_bytes(),
        parent_id=proj_id,
        modified_time="2026-12-05T09:01:00Z",
        owner_me=False,
        can_delete=False,
        can_trash=False,
    )
    good_zip, _ = make_cloud_roundtrip_bundle(
        repo,
        e2e_env.root / "good_t4_07.zip",
        commits=[({"main.py": "v2_safe\n"}, "safe cloud update")],
    )
    fid_good = e2e_env.fake_drive.state.seed_file(
        "sec_proj-from-gemini-20261205-090200.zip",
        good_zip.read_bytes(),
        parent_id=proj_id,
        modified_time="2026-12-05T09:02:00Z",
        owner_me=False,
        can_delete=False,
        can_trash=False,
    )

    e2e_env.cli(["daemon", "start", "--interval", "1", "--json"])
    assert _wait_until(
        lambda: (
            e2e_env.fake_drive.state.get_file(fid_good)["parents"] == [applied_id]
            and e2e_env.state_path.is_file()
            and fid_good in e2e_env.read_state().get("applied_file_ids", [])
        ),
        timeout=25.0,
    ), "Running daemon failed to process valid 3rd bundle alongside hostile payloads"

    st_res = e2e_env.cli(["daemon", "status", "--json"])
    assert st_res.payload["data"]["running"] is True
    e2e_env.cli(["daemon", "stop", "--json"])

    assert list(e2e_env.root.rglob("hostile_escape.txt")) == []
    assert list(e2e_env.root.rglob("evil_link")) == []
    assert e2e_env.fake_drive.state.get_file(fid_zero)["parents"] == [proj_id]
    assert e2e_env.fake_drive.state.get_file(fid_slip)["parents"] == [proj_id]
    e2e_env.fake_drive.state.assert_no_file_deletes_or_trash()

    st = e2e_env.read_state()
    assert fid_zero not in st.get("applied_file_ids", [])
    assert fid_slip not in st.get("applied_file_ids", [])
    assert fid_good in st.get("applied_file_ids", [])
    pwts = st["projects"]["sec_proj"]["pending_worktrees"]
    assert len(pwts) == 1
    assert (Path(pwts[0]["path"]) / "main.py").read_text(encoding="utf-8") == "v2_safe\n"
    assert (repo / "main.py").read_text(encoding="utf-8") == "v1\n"


def test_t4_08_full_16_action_json_cli_contract_and_budget_simulation(e2e_env) -> None:
    """T4-08: Live 16-action --json CLI contract & output/latency budget verification."""
    handoffctl_path = resolve_handoffctl_path()
    assert handoffctl_path.is_file()

    def _exec_whitelisted_cli(args: list[str], *, cloud: bool = False, expect_ok: bool = True) -> dict:
        timeout_ms = MAX_CLI_TIMEOUT_MS if cloud else DEFAULT_CLI_TIMEOUT_MS
        res = e2e_env.cli(
            args,
            timeout_ms=timeout_ms,
            expect_ok=expect_ok,
        )
        assert len(res.stdout_bytes) <= DEFAULT_CLI_MAX_BYTES
        assert len(res.stderr_bytes) <= DEFAULT_CLI_MAX_BYTES
        assert res.elapsed_ms <= timeout_ms
        return res.payload

    repo = init_git_repo(e2e_env.root / "repo_t4_08", files={"app.py": "v1\n"})

    assert "daemon" in _exec_whitelisted_cli(["status", "--json"])["data"]
    assert _exec_whitelisted_cli(["projects", "add", "--name", "tb_proj", "--path", str(repo), "--json"])["ok"] is True
    assert _exec_whitelisted_cli(["projects", "list", "--json"])["data"]["projects"][0]["name"] == "tb_proj"
    assert _exec_whitelisted_cli(["projects", "toggle", "--name", "tb_proj", "--enabled", "true", "--json"])["ok"] is True
    assert _exec_whitelisted_cli(["accounts", "add", "--email", "tb@gmail.com", "--json"])["ok"] is True
    assert _exec_whitelisted_cli(["accounts", "list", "--json"])["data"]["accounts"][0]["email"] == "tb@gmail.com"
    assert _exec_whitelisted_cli(["accounts", "sync-perms", "--json"], cloud=True)["ok"] is True
    assert _exec_whitelisted_cli(["push", "--project", "tb_proj", "--json"], cloud=True)["ok"] is True

    proj_id = e2e_env.fake_drive.state.resolve_path("antigravity-sync/tb_proj")["id"]
    z1, _ = make_cloud_roundtrip_bundle(repo, e2e_env.root / "tb_z1.zip", commits=[({"app.py": "v2\n"}, "tb1")])
    e2e_env.fake_drive.state.seed_file("tb_proj-from-gemini-20261205-100001.zip", z1.read_bytes(), parent_id=proj_id)
    pull1 = _exec_whitelisted_cli(["pull", "--project", "tb_proj", "--json"], cloud=True)
    wt1 = pull1["data"]["processed"][0]["worktree_path"]
    assert _exec_whitelisted_cli(["merge", "--project", "tb_proj", "--worktree", wt1, "--cleanup", "--json"])["data"]["cleaned_up"] is True

    z2, _ = make_cloud_roundtrip_bundle(repo, e2e_env.root / "tb_z2.zip", commits=[({"b.py": "v3\n"}, "tb2")])
    e2e_env.fake_drive.state.seed_file("tb_proj-from-gemini-20261205-100002.zip", z2.read_bytes(), parent_id=proj_id)
    pull2 = _exec_whitelisted_cli(["pull", "--project", "tb_proj", "--json"], cloud=True)
    wt2 = pull2["data"]["processed"][0]["worktree_path"]
    assert _exec_whitelisted_cli(["cleanup-worktree", "--project", "tb_proj", "--worktree", wt2, "--delete-branch", "--json"])["data"]["removed"] is True

    assert _exec_whitelisted_cli(["daemon", "start", "--interval", "1", "--json"])["data"]["running"] is True
    assert _exec_whitelisted_cli(["daemon", "status", "--json"])["data"]["running"] is True
    assert _exec_whitelisted_cli(["daemon", "stop", "--json"])["data"]["stopped"] is True
    assert _exec_whitelisted_cli(["accounts", "remove", "--email", "tb@gmail.com", "--json"])["data"]["removed"] == "tb@gmail.com"
    assert _exec_whitelisted_cli(["projects", "remove", "--name", "tb_proj", "--json"])["data"]["removed"] is True

    # Negative CLI_NON_ZERO_EXIT JSON extraction checks
    err_missing = _exec_whitelisted_cli(["projects", "remove", "--name", "missing_tb", "--json"], expect_ok=False)
    assert err_missing["ok"] is False and err_missing["code"] == "PROJECT_NOT_FOUND"

    sec_dir = init_non_git_dir(e2e_env.root / "sec_tb", {".env": "KEY=secret_tb_value\n"})
    _exec_whitelisted_cli(["projects", "add", "--name", "sec_tb", "--path", str(sec_dir), "--json"])
    err_sec = _exec_whitelisted_cli(["push", "--project", "sec_tb", "--json"], cloud=True, expect_ok=False)
    assert err_sec["ok"] is False and err_sec["code"] == "SECRET_DETECTED"
