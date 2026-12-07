"""Tier 1 Opaque-Box Happy-Path & Contract Smoke Tests (62 tests across F1-F12)."""

from __future__ import annotations

import base64
import configparser
import json
import os
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import pytest

from .harness.cli_runner import DEFAULT_CLI_MAX_BYTES, DEFAULT_CLI_TIMEOUT_MS, MAX_CLI_TIMEOUT_MS, get_repo_root
from .harness.fake_drive import FakeDriveServer
from .harness.repo_factory import (
    commit_files,
    create_branch,
    create_gemini_return_bundle_zip,
    create_gemini_return_snapshot_zip,
    create_secondary_worktree,
    init_git_repo,
    init_non_git_dir,
    run_git,
)

pytestmark = [pytest.mark.e2e, pytest.mark.tier1]


def _copy_isolated_auth_repo(e2e_env, *, with_rclone: bool = True) -> tuple[Path, Path, Path]:
    """Copy src/ into an isolated tmp repo so real credentials are untouched."""
    repo_root = get_repo_root()
    iso_root = e2e_env.root / "iso_auth_repo"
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
    if with_rclone:
        e2e_env.shim_builder.make_exe_shim(
            iso_root / "bin",
            "rclone",
            Path(__file__).resolve().parent / "harness" / "stub_rclone.py",
        )
    return iso_root, iso_script, iso_root / ".secrets" / "rclone.conf"


def _find_uploaded_capsule(e2e_env, project_name: str) -> dict:
    proj_obj = e2e_env.fake_drive.state.resolve_path(f"antigravity-sync/{project_name}")
    assert proj_obj is not None, f"Drive folder antigravity-sync/{project_name} not created"
    children = e2e_env.fake_drive.state.list_children(proj_obj["id"])
    zips = [c for c in children if c["name"].endswith(".zip")]
    assert zips, f"No capsule zip found in antigravity-sync/{project_name}: {[c['name'] for c in children]}"
    return zips[-1]


# ===========================================================================
# F1 — 仓库结构、凭据保护与 auth_master_drive.py (5 Tests)
# ===========================================================================


def test_t1_f1_01_repo_layout_and_demo_zip_removed() -> None:
    repo_root = get_repo_root()
    assert not (repo_root / "demo-latest.zip").exists()
    assert not (repo_root / ".secrets" / "rclone.conf").exists()
    assert (repo_root / "LICENSE").is_file()
    assert (repo_root / "scripts" / "acsync.py").is_file()
    assert (repo_root / "pyproject.toml").is_file()
    assert (repo_root / "src" / "antigravity_chrome_sync" / "__init__.py").is_file()
    assert (repo_root / "src" / "antigravity_chrome_sync" / "auth.py").is_file()


def test_t1_f1_02_gitignore_protects_secrets_and_bin() -> None:
    repo_root = get_repo_root()
    gitignore = (repo_root / ".gitignore").read_text(encoding="utf-8")
    assert ".secrets/" in gitignore
    assert "bin/" in gitignore
    assert ".runtime/" in gitignore

    if (repo_root / ".git").exists():
        tracked = run_git(repo_root, "ls-files").stdout
        assert ".secrets/rclone.conf" not in tracked
        assert "bin/rclone.exe" not in tracked
        for sample_ignored in (".secrets/rclone.conf", "bin/rclone.exe", ".runtime/state.json"):
            chk = subprocess.run(
                ["git", "-C", str(repo_root), "check-ignore", "-q", sample_ignored],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                shell=False,
            )
            assert chk.returncode == 0, f"Expected {sample_ignored} to be ignored by .gitignore"


def test_t1_f1_03_bundled_rclone_version(e2e_env) -> None:
    proc = subprocess.run(
        [str(e2e_env.rclone_exe), "version"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        shell=False,
        check=True,
    )
    assert "rclone" in proc.stdout.lower()

    iso_root, _, _ = _copy_isolated_auth_repo(e2e_env, with_rclone=True)
    from antigravity_chrome_sync.config_store import resolve_default_rclone_exe

    resolved = Path(resolve_default_rclone_exe(iso_root))
    assert resolved.parent == (iso_root / "bin").resolve()
    assert resolved.is_file()


def test_t1_f1_04_auth_master_drive_writes_rclone_conf_isolated(e2e_env) -> None:
    _, iso_script, iso_conf = _copy_isolated_auth_repo(e2e_env)
    raw_tok = json.dumps(
        {
            "access_token": "tok_secret_access_123",
            "token_type": "Bearer",
            "refresh_token": "tok_secret_refresh_456",
            "expiry": "2099-01-01T00:00:00Z",
        },
        separators=(",", ":"),
    )
    b64_tok = base64.urlsafe_b64encode(raw_tok.encode("utf-8")).decode("ascii").rstrip("=")
    env = e2e_env.env.copy()
    env["FAKE_RCLONE_TOKEN"] = b64_tok
    proc = subprocess.run(
        [sys.executable, str(iso_script), "--proxy-url", e2e_env.fake_drive.proxy_url],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        shell=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "Traceback" not in proc.stderr
    assert iso_conf.is_file()
    cp = configparser.ConfigParser(interpolation=None)
    cp.read(iso_conf, encoding="utf-8")
    assert cp.has_section("gdrive_master")
    assert cp.get("gdrive_master", "type") == "drive"
    assert cp.get("gdrive_master", "scope") == "drive"
    assert "tok_secret_refresh_456" in cp.get("gdrive_master", "token")
    assert "tok_secret_access_123" not in proc.stdout + proc.stderr
    assert "tok_secret_refresh_456" not in proc.stdout + proc.stderr
    logs = e2e_env.read_rclone_log()
    assert any("authorize" in e["argv"] for e in logs)
    assert any("about" in e["argv"] for e in logs)


def test_t1_f1_05_auth_master_drive_custom_oauth_client(e2e_env) -> None:
    _, iso_script, iso_conf = _copy_isolated_auth_repo(e2e_env)
    proc = subprocess.run(
        [
            sys.executable,
            str(iso_script),
            "--client-id",
            "custom-cid-001",
            "--client-secret",
            "custom-csec-secret-999",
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
    assert "Traceback" not in proc.stderr
    cp = configparser.ConfigParser(interpolation=None)
    cp.read(iso_conf, encoding="utf-8")
    assert cp.get("gdrive_master", "client_id") == "custom-cid-001"
    assert cp.get("gdrive_master", "client_secret") == "custom-csec-secret-999"
    assert "custom-csec-secret-999" not in proc.stdout + proc.stderr
    logs = e2e_env.read_rclone_log()
    assert any("authorize" in e["argv"] and "custom-cid-001" in e["argv"] for e in logs)


# ===========================================================================
# F2 — 代理环境变量规范化 (5 Tests)
# ===========================================================================


def test_t1_f2_01_proxy_env_strips_all_proxy_on_sync_perms(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f2_1")
    e2e_env.cli(["projects", "add", "--name", "p1", "--path", str(repo), "--json"])
    e2e_env.cli(["accounts", "add", "--email", "sub1@gmail.com", "--json"])
    res = e2e_env.cli(
        ["accounts", "sync-perms", "--json"],
        timeout_ms=MAX_CLI_TIMEOUT_MS,
        extra_env={"ALL_PROXY": "socks5://127.0.0.1:7890", "all_proxy": "socks5://127.0.0.1:7890"},
    )
    assert res.payload["ok"] is True
    # Also run push to observe child rclone environment capture
    e2e_env.cli(["push", "--project", "p1", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    logs = e2e_env.read_rclone_log()
    assert logs
    last_env = logs[-1]["env"]
    assert last_env.get("HTTP_PROXY") == e2e_env.fake_drive.proxy_url
    assert last_env.get("HTTPS_PROXY") == e2e_env.fake_drive.proxy_url
    assert last_env.get("NO_PROXY") == "127.0.0.1,localhost"
    assert "ALL_PROXY" not in last_env and "all_proxy" not in last_env


def test_t1_f2_02_proxy_env_sets_upper_and_lower_on_clean_env(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f2_2")
    e2e_env.cli(["projects", "add", "--name", "p2", "--path", str(repo), "--json"])
    clean_env = e2e_env.env.copy()
    for k in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"):
        clean_env.pop(k, None)
    e2e_env.env = clean_env
    e2e_env.cli(["push", "--project", "p2", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    last_env = e2e_env.read_rclone_log()[-1]["env"]
    for key in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"):
        assert last_env.get(key) == e2e_env.fake_drive.proxy_url
    assert last_env.get("NO_PROXY") == "127.0.0.1,localhost"
    assert last_env.get("no_proxy") == "127.0.0.1,localhost"


def test_t1_f2_03_proxy_env_uses_custom_proxy_url(e2e_env, session_certs) -> None:
    ca_pem, server_pem, server_key = session_certs
    custom_srv = FakeDriveServer(server_pem=server_pem, server_key=server_key, ca_pem=ca_pem).start()
    try:
        e2e_env.write_config(proxy_url=custom_srv.proxy_url)
        e2e_env.env["FAKE_DRIVE_URL"] = custom_srv.base_url
        repo = init_git_repo(e2e_env.root / "repo_f2_3")
        e2e_env.cli(["projects", "add", "--name", "p3", "--path", str(repo), "--json"])
        e2e_env.cli(["push", "--project", "p3", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
        logs = e2e_env.read_rclone_log()
        assert logs, "Expected at least one rclone invocation during push"
        assert logs[-1]["env"].get("HTTPS_PROXY") == custom_srv.proxy_url
        assert logs[-1]["env"].get("HTTP_PROXY") == custom_srv.proxy_url
        assert any(r["via_tls"] for r in custom_srv.state.requests)
        assert not e2e_env.fake_drive.state.requests
    finally:
        custom_srv.stop()


def test_t1_f2_04_proxy_env_loopback_no_proxy_bypass(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f2_4")
    e2e_env.cli(["projects", "add", "--name", "p_np_bypass", "--path", str(repo), "--json"])
    e2e_env.cli(["accounts", "add", "--email", "np@gmail.com", "--json"])
    res = e2e_env.cli(
        ["accounts", "sync-perms", "--json"],
        timeout_ms=MAX_CLI_TIMEOUT_MS,
        extra_env={
            "HTTP_PROXY": "http://127.0.0.1:59998",
            "HTTPS_PROXY": "http://127.0.0.1:59998",
            "NO_PROXY": "",
        },
    )
    assert res.payload["ok"] is True
    assert any("/permissions" in r["path"] for r in e2e_env.fake_drive.state.requests)


def test_t1_f2_05_auth_master_drive_normalizes_proxy_env(e2e_env) -> None:
    _, iso_script, _ = _copy_isolated_auth_repo(e2e_env)
    proc = subprocess.run(
        [sys.executable, str(iso_script)],
        env={
            **e2e_env.env,
            "ALL_PROXY": "socks5://127.0.0.1:7890",
            "HTTP_PROXY": "http://127.0.0.1:7890",
        },
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        shell=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "Traceback" not in proc.stderr
    logs = e2e_env.read_rclone_log()
    assert len(logs) >= 2
    for entry in logs:
        assert entry["env"].get("HTTP_PROXY") == "http://127.0.0.1:7890"
        assert entry["env"].get("NO_PROXY") == "127.0.0.1,localhost"
        assert "ALL_PROXY" not in entry["env"]


# ===========================================================================
# F3 — 配置、租约状态机与去重存储 (5 Tests)
# ===========================================================================


def test_t1_f3_01_data_dir_flag_overrides_env_var(e2e_env) -> None:
    from .harness.cli_runner import run_cli

    dir_a = e2e_env.root / "dirA"
    dir_b = e2e_env.root / "dirB"
    dir_a.mkdir()
    dir_b.mkdir()
    repo = init_git_repo(e2e_env.root / "repo_f3_1")
    res = run_cli(
        ["projects", "add", "--name", "p_a", "--path", str(repo), "--json"],
        data_dir=dir_a,
        env={**e2e_env.env, "HANDOFF_DATA_DIR": str(dir_b)},
        cwd=e2e_env.root,
    )
    assert res.payload["ok"] is True
    assert (dir_a / "config.json").is_file()
    assert not (dir_b / "config.json").exists()


def test_t1_f3_02_handoff_data_dir_env_var_resolution(e2e_env) -> None:
    res = e2e_env.cli(
        ["status", "--json"],
        use_data_dir=False,
        extra_env={"HANDOFF_DATA_DIR": str(e2e_env.data_dir)},
    )
    assert Path(res.payload["data"]["data_dir"]).resolve() == e2e_env.data_dir.resolve()


def test_t1_f3_03_lease_state_machine_full_transitions(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f3_3", files={"app.py": "v=1\n"})
    e2e_env.cli(["projects", "add", "--name", "proj_sm", "--path", str(repo), "--json"])

    push_res = e2e_env.cli(["push", "--project", "proj_sm", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert push_res.payload["data"]["lease_state"] == "cloud_in_progress"

    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "proj_sm"])
    ret_zip, _ = create_gemini_return_bundle_zip(
        repo,
        e2e_env.root / "ret.zip",
        commits=[({"app.py": "v=2\n"}, "gemini v2")],
    )
    e2e_env.fake_drive.state.seed_file(
        "proj_sm-from-gemini-20261205-100000.zip", ret_zip.read_bytes(), parent_id=proj_id
    )

    pull_res = e2e_env.cli(["pull", "--project", "proj_sm", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert pull_res.payload["data"]["lease_states"]["proj_sm"] == "pending_review"
    wt_path = pull_res.payload["data"]["processed"][0]["worktree_path"]

    merge_res = e2e_env.cli(
        ["merge", "--project", "proj_sm", "--worktree", wt_path, "--cleanup", "--json"]
    )
    assert merge_res.payload["data"]["lease_state"] == "local_active"
    st = e2e_env.read_state()["projects"]["proj_sm"]
    assert st["lease_state"] == "local_active"
    assert st["last_push_at"] and st["last_pull_at"]


def test_t1_f3_04_pull_dedup_by_file_id_and_sha256(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f3_4", files={"app.py": "v=1\n"})
    e2e_env.cli(["projects", "add", "--name", "proj_dup", "--path", str(repo), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "proj_dup"])
    e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "proj_dup", "applied"])
    ret_zip, _ = create_gemini_return_bundle_zip(
        repo, e2e_env.root / "ret_dup.zip", commits=[({"app.py": "v=2\n"}, "edit")]
    )
    payload_bytes = ret_zip.read_bytes()
    e2e_env.fake_drive.state.seed_file(
        "proj_dup-from-gemini-20261205-100001.zip", payload_bytes, parent_id=proj_id, file_id="fid_dup_1"
    )
    first = e2e_env.cli(["pull", "--project", "proj_dup", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert len(first.payload["data"]["processed"]) == 1

    # Re-seed identical payload under a new file_id -> SHA-256 dedup skips reprocessing
    e2e_env.fake_drive.state.seed_file(
        "proj_dup-from-gemini-20261205-100002.zip", payload_bytes, parent_id=proj_id, file_id="fid_dup_2"
    )
    second = e2e_env.cli(["pull", "--project", "proj_dup", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert len(second.payload["data"]["processed"]) == 0
    assert len(second.payload["data"]["skipped_duplicates"]) >= 1
    assert len(e2e_env.read_state()["projects"]["proj_dup"]["pending_worktrees"]) == 1


def test_t1_f3_05_oauth_client_preserved_and_redacted(e2e_env) -> None:
    csec = "super_secret_oauth_client_secret_xyz"
    e2e_env.write_config(oauth_client={"client_id": "cid_custom_1", "client_secret": csec})
    repo = init_git_repo(e2e_env.root / "repo_f3_5")
    e2e_env.cli(["projects", "add", "--name", "p_oa", "--path", str(repo), "--json"], forbidden_secrets=(csec,))
    e2e_env.cli(["accounts", "add", "--email", "a@gmail.com", "--json"], forbidden_secrets=(csec,))

    cfg = e2e_env.read_config()
    assert cfg["oauth_client"] == {"client_id": "cid_custom_1", "client_secret": csec}

    e2e_env.fake_drive.state.expired_tokens.add("fake_access_token_initial")
    e2e_env.cli(["status", "--json"], forbidden_secrets=(csec,))
    e2e_env.cli(["accounts", "sync-perms", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS, forbidden_secrets=(csec,))
    assert any(
        c["params"].get("client_id") == "cid_custom_1" and c["params"].get("client_secret") == csec
        for c in e2e_env.fake_drive.state.oauth_calls
    )


# ===========================================================================
# F4 — .gitignore 继承、双重防泄密与 Zip 路径穿越防护 (5 Tests)
# ===========================================================================


def test_t1_f4_01_git_push_respects_gitignore(e2e_env) -> None:
    repo = init_git_repo(
        e2e_env.root / "repo_f4_1",
        files={".gitignore": "build_out/\n*.log\n", "src/main.py": "print('ok')\n"},
    )
    (repo / "build_out").mkdir()
    (repo / "build_out" / "app.bin").write_bytes(b"\x00\x01\x02")
    (repo / "debug.log").write_text("ignored log\n", encoding="utf-8")

    e2e_env.cli(["projects", "add", "--name", "p_ig", "--path", str(repo), "--json"])
    e2e_env.cli(["push", "--project", "p_ig", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)

    cap = _find_uploaded_capsule(e2e_env, "p_ig")
    zpath = e2e_env.root / "cap_ig.zip"
    zpath.write_bytes(cap["content"])
    with zipfile.ZipFile(zpath) as zf:
        names = zf.namelist()
        assert "repo.bundle" in names
        assert "HANDOFF.md" in names
        assert any(n.startswith(".handoff_context/") for n in names)
        assert not any("build_out" in n or "debug.log" in n for n in names)


def test_t1_f4_02_non_git_snapshot_respects_gitignore(e2e_env) -> None:
    draft = init_non_git_dir(
        e2e_env.root / "draft_f4_2",
        {
            ".gitignore": "tmp_cache/\n",
            "tmp_cache/a.dat": b"cache",
            "notes.md": "# Draft\n",
        },
    )
    e2e_env.cli(["projects", "add", "--name", "d_ig", "--path", str(draft), "--json"])
    res = e2e_env.cli(["push", "--project", "d_ig", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert res.payload["data"]["mode"] == "snapshot"

    cap = _find_uploaded_capsule(e2e_env, "d_ig")
    zpath = e2e_env.root / "cap_dig.zip"
    zpath.write_bytes(cap["content"])
    with zipfile.ZipFile(zpath) as zf:
        names = zf.namelist()
        assert any(n.endswith("notes.md") for n in names)
        assert not any("tmp_cache" in n or "a.dat" in n for n in names)


def test_t1_f4_03_env_example_sample_template_whitelisted(e2e_env) -> None:
    repo = init_git_repo(
        e2e_env.root / "repo_f4_3",
        files={
            ".env.example": "API_KEY=changeme\n",
            ".env.sample": "DB_PASS=placeholder\n",
            ".env.template": "TOKEN=replace_me\n",
        },
    )
    e2e_env.cli(["projects", "add", "--name", "p_wl", "--path", str(repo), "--json"])
    res = e2e_env.cli(["push", "--project", "p_wl", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert res.payload["ok"] is True


def test_t1_f4_04_project_extra_excludes_applied(e2e_env) -> None:
    draft = init_non_git_dir(
        e2e_env.root / "draft_f4_4",
        {
            "src/ok.py": "x = 1\n",
            "assets/hero.psd": b"PSD_DATA",
            "large_bin/model.bin": b"BIN_DATA",
        },
    )
    e2e_env.cli(
        [
            "projects",
            "add",
            "--name",
            "p_ex",
            "--path",
            str(draft),
            "--exclude",
            "assets/*.psd",
            "--exclude",
            "large_bin/**",
            "--json",
        ]
    )
    e2e_env.cli(["push", "--project", "p_ex", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    cap = _find_uploaded_capsule(e2e_env, "p_ex")
    zpath = e2e_env.root / "cap_ex.zip"
    zpath.write_bytes(cap["content"])
    with zipfile.ZipFile(zpath) as zf:
        names = zf.namelist()
        assert any(n.endswith("ok.py") for n in names)
        assert not any("hero.psd" in n or "model.bin" in n for n in names)


def test_t1_f4_05_safe_return_zip_extracts_cleanly(e2e_env) -> None:
    draft = init_non_git_dir(e2e_env.root / "draft_f4_5", {"orig.txt": "orig\n"})
    e2e_env.cli(["projects", "add", "--name", "d_safe", "--path", str(draft), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "d_safe"])
    ret_zip = create_gemini_return_snapshot_zip(
        e2e_env.root / "safe_ret.zip", {"project/src/ok.py": "print('safe')\n"}
    )
    e2e_env.fake_drive.state.seed_file(
        "d_safe-from-gemini-20261205-100005.zip", ret_zip.read_bytes(), parent_id=proj_id
    )
    res = e2e_env.cli(["pull", "--project", "d_safe", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    landed = Path(res.payload["data"]["processed"][0]["worktree_path"])
    assert landed.is_dir()
    assert (landed / "project" / "src" / "ok.py").is_file()
    assert str(landed.resolve()).startswith(str((draft / "_gemini_return").resolve()))


# ===========================================================================
# F5 — Google Drive 共享通道与静音权限管理 (5 Tests)
# ===========================================================================


def test_t1_f5_01_drive_creates_project_and_applied_folders(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f5_1")
    e2e_env.cli(["projects", "add", "--name", "projA", "--path", str(repo), "--json"])
    e2e_env.cli(["push", "--project", "projA", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)

    assert e2e_env.fake_drive.state.resolve_path("antigravity-sync") is not None
    assert e2e_env.fake_drive.state.resolve_path("antigravity-sync/projA") is not None
    assert e2e_env.fake_drive.state.resolve_path("antigravity-sync/projA/applied") is not None
    cfg = e2e_env.read_config()
    assert cfg["drive_root_folder_id"]
    assert cfg["projects"][0]["drive_folder_id"]
    assert cfg["projects"][0]["applied_folder_id"]


def test_t1_f5_02_sync_perms_grants_silent_writer(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f5_2")
    e2e_env.cli(["projects", "add", "--name", "projA", "--path", str(repo), "--json"])
    e2e_env.cli(["accounts", "add", "--email", "sub1@gmail.com", "--json"])
    res = e2e_env.cli(["accounts", "sync-perms", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)

    e2e_env.fake_drive.state.assert_all_permissions_silent()
    assert "sub1@gmail.com" in res.payload["data"]["added"]
    acc = e2e_env.read_config()["accounts"][0]
    assert acc["permission_id"]
    assert acc["synced_at"]


def test_t1_f5_03_sync_perms_is_idempotent(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f5_3")
    e2e_env.cli(["projects", "add", "--name", "projA", "--path", str(repo), "--json"])
    e2e_env.cli(["accounts", "add", "--email", "sub1@gmail.com", "--json"])
    e2e_env.cli(["accounts", "sync-perms", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    before_posts = sum(
        1 for r in e2e_env.fake_drive.state.requests if r["method"] == "POST" and "/permissions" in r["path"]
    )
    second = e2e_env.cli(["accounts", "sync-perms", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    after_posts = sum(
        1 for r in e2e_env.fake_drive.state.requests if r["method"] == "POST" and "/permissions" in r["path"]
    )
    assert after_posts == before_posts
    assert "sub1@gmail.com" in second.payload["data"]["unchanged"]


def test_t1_f5_04_remove_account_and_sync_perms_revokes_only_perm(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f5_4")
    e2e_env.cli(["projects", "add", "--name", "projA", "--path", str(repo), "--json"])
    e2e_env.cli(["accounts", "add", "--email", "sub1@gmail.com", "--json"])
    e2e_env.cli(["accounts", "sync-perms", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    e2e_env.cli(["accounts", "remove", "--email", "sub1@gmail.com", "--json"])
    res = e2e_env.cli(["accounts", "sync-perms", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)

    assert "sub1@gmail.com" in res.payload["data"]["removed"]
    e2e_env.fake_drive.state.assert_no_file_deletes_or_trash()
    assert any(
        r["method"] == "DELETE" and "/permissions/" in r["path"]
        for r in e2e_env.fake_drive.state.requests
    )


def test_t1_f5_05_transparent_oauth_token_refresh_on_401(e2e_env) -> None:
    e2e_env.fake_drive.state.expired_tokens.add("fake_access_token_initial")
    repo = init_git_repo(e2e_env.root / "repo_f5_5")
    e2e_env.cli(["projects", "add", "--name", "projA", "--path", str(repo), "--json"])
    e2e_env.cli(["accounts", "add", "--email", "sub1@gmail.com", "--json"])
    res = e2e_env.cli(["accounts", "sync-perms", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert res.payload["ok"] is True
    assert len(e2e_env.fake_drive.state.oauth_calls) >= 1
    assert e2e_env.read_state()["token_health"]["valid"] is True


# ===========================================================================
# F6 — 回传包 applied/ 瞬时移动归档 (5 Tests)
# ===========================================================================


def test_t1_f6_01_pull_archives_child_file_via_patch_zero_delete(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f6_1", files={"a.py": "1\n"})
    e2e_env.cli(["projects", "add", "--name", "projA", "--path", str(repo), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projA"])
    applied_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projA", "applied"])
    ret_zip, _ = create_gemini_return_bundle_zip(
        repo, e2e_env.root / "ret_f6_1.zip", commits=[({"a.py": "2\n"}, "c2")]
    )
    fid = e2e_env.fake_drive.state.seed_file(
        "projA-from-gemini-20261205-100000.zip",
        ret_zip.read_bytes(),
        parent_id=proj_id,
        owner_email="worker-sub1@example.com",
        owner_me=False,
        can_delete=False,
        can_trash=False,
    )
    res = e2e_env.cli(["pull", "--project", "projA", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert res.payload["data"]["processed"][0]["archived_to_applied"] is True
    e2e_env.fake_drive.state.assert_no_file_deletes_or_trash()
    fobj = e2e_env.fake_drive.state.get_file(fid)
    assert fobj["parents"] == [applied_id]
    assert any(
        r["method"] == "PATCH" and f"/drive/v3/files/{fid}" in r["path"]
        for r in e2e_env.fake_drive.state.requests
    )


def test_t1_f6_02_archived_file_preserves_id_and_owners(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f6_2", files={"a.py": "1\n"})
    e2e_env.cli(["projects", "add", "--name", "projA", "--path", str(repo), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projA"])
    ret_zip, _ = create_gemini_return_bundle_zip(
        repo, e2e_env.root / "ret_f6_2.zip", commits=[({"a.py": "2\n"}, "c2")]
    )
    fid = e2e_env.fake_drive.state.seed_file(
        "projA-from-gemini-20261205-100002.zip",
        ret_zip.read_bytes(),
        parent_id=proj_id,
        file_id="fixed_child_id_99",
        owner_email="child@gmail.com",
        owner_me=False,
    )
    e2e_env.cli(["pull", "--project", "projA", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    archived = e2e_env.fake_drive.state.get_file(fid)
    assert archived["id"] == "fixed_child_id_99"
    assert archived["owners"][0]["emailAddress"] == "child@gmail.com"


def test_t1_f6_03_pull_dry_run_is_readonly(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f6_3", files={"a.py": "1\n"})
    e2e_env.cli(["projects", "add", "--name", "projA", "--path", str(repo), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projA"])
    ret_zip, _ = create_gemini_return_bundle_zip(
        repo, e2e_env.root / "ret_f6_3.zip", commits=[({"a.py": "2\n"}, "c2")]
    )
    fid = e2e_env.fake_drive.state.seed_file(
        "projA-from-gemini-20261205-100003.zip", ret_zip.read_bytes(), parent_id=proj_id
    )
    res = e2e_env.cli(["pull", "--project", "projA", "--dry-run", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert res.payload["data"]["dry_run"] is True
    assert e2e_env.fake_drive.state.get_file(fid)["parents"] == [proj_id]
    assert fid not in e2e_env.read_state().get("applied_file_ids", [])


def test_t1_f6_04_applied_archive_handles_duplicate_filenames(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f6_4", files={"a.py": "1\n"})
    e2e_env.cli(["projects", "add", "--name", "projA", "--path", str(repo), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projA"])
    applied_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projA", "applied"])
    e2e_env.fake_drive.state.seed_file(
        "projA-from-gemini-same.zip", b"old-archive", parent_id=applied_id, file_id="old_id_1"
    )
    ret_zip, _ = create_gemini_return_bundle_zip(
        repo, e2e_env.root / "ret_f6_4.zip", commits=[({"a.py": "2\n"}, "c2")]
    )
    new_fid = e2e_env.fake_drive.state.seed_file(
        "projA-from-gemini-same.zip", ret_zip.read_bytes(), parent_id=proj_id, file_id="new_id_2"
    )
    e2e_env.cli(["pull", "--project", "projA", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    applied_children = e2e_env.fake_drive.state.list_children(applied_id)
    assert {c["id"] for c in applied_children} >= {"old_id_1", new_fid}
    assert new_fid in e2e_env.read_state()["applied_file_ids"]


def test_t1_f6_05_pull_all_projects_simultaneously(e2e_env) -> None:
    repo_a = init_git_repo(e2e_env.root / "repo_f6_5a", files={"a.py": "1\n"})
    repo_b = init_git_repo(e2e_env.root / "repo_f6_5b", files={"b.py": "1\n"})
    e2e_env.cli(["projects", "add", "--name", "projA", "--path", str(repo_a), "--json"])
    e2e_env.cli(["projects", "add", "--name", "projB", "--path", str(repo_b), "--json"])

    id_a = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projA"])
    id_b = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projB"])
    app_a = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projA", "applied"])
    app_b = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projB", "applied"])

    za, _ = create_gemini_return_bundle_zip(repo_a, e2e_env.root / "za.zip", commits=[({"a.py": "2\n"}, "ca")])
    zb, _ = create_gemini_return_bundle_zip(repo_b, e2e_env.root / "zb.zip", commits=[({"b.py": "2\n"}, "cb")])
    fa = e2e_env.fake_drive.state.seed_file("projA-from-gemini-1.zip", za.read_bytes(), parent_id=id_a)
    fb = e2e_env.fake_drive.state.seed_file("projB-from-gemini-1.zip", zb.read_bytes(), parent_id=id_b)

    res = e2e_env.cli(["pull", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    processed = res.payload["data"]["processed"]
    assert {p["project"] for p in processed} == {"projA", "projB"}
    assert e2e_env.fake_drive.state.get_file(fa)["parents"] == [app_a]
    assert e2e_env.fake_drive.state.get_file(fb)["parents"] == [app_b]


# ===========================================================================
# F7 — 离线 Git 胶囊打包/解包与连续多轮接力 & 无 Git 降级 (6 Tests)
# ===========================================================================


def test_t1_f7_01_push_creates_bundle_handoff_md_and_context(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f7_1", files={"app.py": "print('hi')\r\n"})
    commit_files(repo, {"run.sh": "#!/bin/sh\necho ok\n"}, message="add sh", executable=["run.sh"])
    e2e_env.cli(["projects", "add", "--name", "projA", "--path", str(repo), "--json"])
    res = e2e_env.cli(["push", "--project", "projA", "--note", "fix auth", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert res.payload["data"]["mode"] == "git-bundle"

    cap = _find_uploaded_capsule(e2e_env, "projA")
    zpath = e2e_env.root / "cap_f7_1.zip"
    zpath.write_bytes(cap["content"])
    with zipfile.ZipFile(zpath) as zf:
        names = zf.namelist()
        assert "repo.bundle" in names
        assert "HANDOFF.md" in names
        handoff_text = zf.read("HANDOFF.md").decode("utf-8")
        assert "projA" in handoff_text
        assert "fix auth" in handoff_text
        assert ".handoff_context/PROJECT_TREE.txt" in names or any("PROJECT_TREE.txt" in n for n in names)


def test_t1_f7_02_capsule_bundle_clones_offline_preserving_mode(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f7_2", files={"app.py": "print('v1')\n"})
    commit_files(repo, {"run.sh": "#!/bin/sh\necho run\n"}, message="exec script", executable=["run.sh"])
    e2e_env.cli(["projects", "add", "--name", "projA", "--path", str(repo), "--json"])
    e2e_env.cli(["push", "--project", "projA", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)

    cap = _find_uploaded_capsule(e2e_env, "projA")
    zpath = e2e_env.root / "cap_f7_2.zip"
    zpath.write_bytes(cap["content"])
    unpack_dir = e2e_env.root / "unpack_f7_2"
    with zipfile.ZipFile(zpath) as zf:
        zf.extract("repo.bundle", unpack_dir)
    sandbox = e2e_env.root / "sandbox_f7_2"
    run_git(unpack_dir, "clone", str(unpack_dir / "repo.bundle"), str(sandbox))
    assert (sandbox / "app.py").read_text(encoding="utf-8") == "print('v1')\n"
    ls_tree = run_git(sandbox, "ls-files", "-s", "run.sh").stdout
    assert ls_tree.startswith("100755 ")


def test_t1_f7_03_push_include_wip_captures_uncommitted_edits(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f7_3", files={"app.py": "base\n"})
    (repo / "app.py").write_text("base\nwip-line\n", encoding="utf-8")
    (repo / "wip_note.txt").write_text("untracked wip\n", encoding="utf-8")

    e2e_env.cli(["projects", "add", "--name", "projA", "--path", str(repo), "--json"])
    head_before = run_git(repo, "rev-parse", "HEAD").stdout.strip()
    e2e_env.cli(["push", "--project", "projA", "--include-wip", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    head_after = run_git(repo, "rev-parse", "HEAD").stdout.strip()
    assert head_before == head_after

    cap = _find_uploaded_capsule(e2e_env, "projA")
    zpath = e2e_env.root / "cap_wip.zip"
    zpath.write_bytes(cap["content"])
    with zipfile.ZipFile(zpath) as zf:
        names = zf.namelist()
        assert any("wip" in n.lower() for n in names)


def test_t1_f7_04_push_bundle_all_branches_included(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f7_4", files={"app.py": "main\n"})
    create_branch(repo, "feat-ui", checkout=True)
    commit_files(repo, {"ui.txt": "ui\n"}, message="feat ui")
    run_git(repo, "checkout", "main")

    e2e_env.cli(["projects", "add", "--name", "projA", "--path", str(repo), "--bundle-all", "--json"])
    e2e_env.cli(["push", "--project", "projA", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)

    cap = _find_uploaded_capsule(e2e_env, "projA")
    zpath = e2e_env.root / "cap_all.zip"
    zpath.write_bytes(cap["content"])
    unpack_dir = e2e_env.root / "unpack_all"
    with zipfile.ZipFile(zpath) as zf:
        zf.extract("repo.bundle", unpack_dir)
    refs = run_git(unpack_dir, "ls-remote", str(unpack_dir / "repo.bundle")).stdout
    assert "refs/heads/main" in refs
    assert "refs/heads/feat-ui" in refs


def test_t1_f7_05_offline_multi_round_chronological_relay(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f7_5", files={"app.py": "v0\n"})
    e2e_env.cli(["projects", "add", "--name", "projA", "--path", str(repo), "--json"])
    e2e_env.cli(["push", "--project", "projA", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)

    cap = _find_uploaded_capsule(e2e_env, "projA")
    base_zip = e2e_env.root / "base.zip"
    base_zip.write_bytes(cap["content"])
    with zipfile.ZipFile(base_zip) as zf:
        zf.extract("repo.bundle", e2e_env.root / "b0")

    # Round 1 by Sub-Account A
    z1, _ = create_gemini_return_bundle_zip(
        e2e_env.root / "b0" / "repo.bundle",
        e2e_env.root / "r1.zip",
        commits=[({"round1.txt": "r1\n"}, "round 1 commit")],
    )
    with zipfile.ZipFile(z1) as zf:
        zf.extract("repo.bundle", e2e_env.root / "b1")

    # Round 2 by Sub-Account B chaining on Round 1
    z2, _ = create_gemini_return_bundle_zip(
        e2e_env.root / "b1" / "repo.bundle",
        e2e_env.root / "r2.zip",
        commits=[({"round2.txt": "r2\n"}, "round 2 commit")],
    )

    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projA"])
    applied_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projA", "applied"])
    fid1 = e2e_env.fake_drive.state.seed_file(
        "projA-from-gemini-20261205-100001.zip",
        z1.read_bytes(),
        parent_id=proj_id,
        modified_time="2026-12-05T10:00:01Z",
    )
    fid2 = e2e_env.fake_drive.state.seed_file(
        "projA-from-gemini-20261205-120000.zip",
        z2.read_bytes(),
        parent_id=proj_id,
        modified_time="2026-12-05T12:00:00Z",
    )

    res = e2e_env.cli(["pull", "--project", "projA", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    processed = res.payload["data"]["processed"]
    assert processed
    wt_path = Path(processed[-1]["worktree_path"])
    assert (wt_path / "round1.txt").is_file()
    assert (wt_path / "round2.txt").is_file()
    assert e2e_env.fake_drive.state.get_file(fid1)["parents"] == [applied_id]
    assert e2e_env.fake_drive.state.get_file(fid2)["parents"] == [applied_id]


def test_t1_f7_06_non_git_snapshot_and_gemini_return_landing(e2e_env) -> None:
    draft = init_non_git_dir(e2e_env.root / "draft_f7_6", {"notes.md": "local v1\n", "draft.txt": "keep\n"})
    e2e_env.cli(["projects", "add", "--name", "draft", "--path", str(draft), "--json"])
    push_res = e2e_env.cli(["push", "--project", "draft", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert push_res.payload["data"]["mode"] == "snapshot"

    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "draft"])
    ret_zip = create_gemini_return_snapshot_zip(
        e2e_env.root / "draft_ret.zip", {"notes.md": "cloud v2\n", "new.md": "added\n"}
    )
    e2e_env.fake_drive.state.seed_file(
        "draft-from-gemini-20261205-100000.zip", ret_zip.read_bytes(), parent_id=proj_id
    )
    pull_res = e2e_env.cli(["pull", "--project", "draft", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    item = pull_res.payload["data"]["processed"][0]
    assert item["mode"] == "snapshot"
    landed = Path(item["worktree_path"])
    assert (landed / "notes.md").read_text(encoding="utf-8") == "cloud v2\n"
    assert (landed / "new.md").is_file()
    assert (draft / "notes.md").read_text(encoding="utf-8") == "local v1\n"


# ===========================================================================
# F8 — 独立 Worktree 验收（Orca 优先 + git worktree add 回退）、合并与清理闭环 (6 Tests)
# ===========================================================================


def test_t1_f8_01_pull_falls_back_to_git_worktree_add_when_orca_absent(e2e_env) -> None:
    e2e_env.disable_orca()
    repo = init_git_repo(e2e_env.root / "repo_f8_1", files={"main.py": "v1\n"})
    sec_wt = create_secondary_worktree(repo, e2e_env.root / "wt_feat_x", "feat-x")
    assert (sec_wt / ".git").is_file()

    e2e_env.cli(["projects", "add", "--name", "projA", "--path", str(repo), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projA"])
    ret_zip, _ = create_gemini_return_bundle_zip(
        repo, e2e_env.root / "ret_f8_1.zip", commits=[({"main.py": "v2\n"}, "cloud fix")]
    )
    e2e_env.fake_drive.state.seed_file(
        "projA-from-gemini-20261205-100000.zip", ret_zip.read_bytes(), parent_id=proj_id
    )

    res = e2e_env.cli(["pull", "--project", "projA", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    item = res.payload["data"]["processed"][0]
    assert item["via_orca"] is False
    assert item["branch"].startswith("gemini/")
    assert Path(item["worktree_path"]).is_dir()
    assert (repo / "main.py").read_text(encoding="utf-8") == "v1\n"
    pwt = e2e_env.read_state()["projects"]["projA"]["pending_worktrees"][0]
    assert pwt["via_orca"] is False
    assert pwt["summary"]["files_changed"] >= 1


def test_t1_f8_02_pull_uses_orca_worktree_create_when_ready(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f8_2", files={"main.py": "v1\n"})
    e2e_env.fake_orca.register_repo(repo, display_name="repo_f8_2")
    e2e_env.enable_orca(mode="ready")

    e2e_env.cli(["projects", "add", "--name", "projA", "--path", str(repo), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projA"])
    ret_zip, _ = create_gemini_return_bundle_zip(
        repo, e2e_env.root / "ret_f8_2.zip", commits=[({"main.py": "v2_orca\n"}, "orca fix")]
    )
    e2e_env.fake_drive.state.seed_file(
        "projA-from-gemini-20261205-100000.zip", ret_zip.read_bytes(), parent_id=proj_id
    )

    res = e2e_env.cli(["pull", "--project", "projA", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    item = res.payload["data"]["processed"][0]
    assert item["via_orca"] is True
    wt_path = Path(item["worktree_path"])
    assert (wt_path / "main.py").read_text(encoding="utf-8") == "v2_orca\n"
    assert any("create" in entry["argv"] for entry in e2e_env.read_orca_log())


def test_t1_f8_03_merge_without_cleanup_keeps_worktree(e2e_env) -> None:
    e2e_env.disable_orca()
    repo = init_git_repo(e2e_env.root / "repo_f8_3", files={"main.py": "v1\n"})
    e2e_env.cli(["projects", "add", "--name", "projA", "--path", str(repo), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projA"])
    ret_zip, _ = create_gemini_return_bundle_zip(
        repo, e2e_env.root / "ret_f8_3.zip", commits=[({"main.py": "v2_merged\n"}, "m")]
    )
    e2e_env.fake_drive.state.seed_file(
        "projA-from-gemini-20261205-100000.zip", ret_zip.read_bytes(), parent_id=proj_id
    )
    pull_res = e2e_env.cli(["pull", "--project", "projA", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    wt_path = pull_res.payload["data"]["processed"][0]["worktree_path"]

    merge_res = e2e_env.cli(
        ["merge", "--project", "projA", "--worktree", wt_path, "--target-branch", "main", "--json"]
    )
    assert merge_res.payload["data"]["cleaned_up"] is False
    assert merge_res.payload["data"]["merged_commit"]
    assert (repo / "main.py").read_text(encoding="utf-8") == "v2_merged\n"
    assert Path(wt_path).is_dir()


def test_t1_f8_04_merge_into_feature_branch_with_cleanup(e2e_env) -> None:
    e2e_env.disable_orca()
    repo = init_git_repo(e2e_env.root / "repo_f8_4", files={"app.py": "base\n"})
    sec_wt = create_secondary_worktree(repo, e2e_env.root / "wt_feat_x", "feat-x")
    commit_files(sec_wt, {"feat.py": "feat=1\n"}, message="feat start")

    e2e_env.cli(["projects", "add", "--name", "projA", "--path", str(sec_wt), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projA"])
    ret_zip, _ = create_gemini_return_bundle_zip(
        repo,
        e2e_env.root / "ret_f8_4.zip",
        commits=[({"feat.py": "feat=2\n"}, "feat cloud")],
        branch_name="feat-x",
        source_branch="feat-x",
    )
    e2e_env.fake_drive.state.seed_file(
        "projA-from-gemini-20261205-100000.zip", ret_zip.read_bytes(), parent_id=proj_id
    )
    pull_res = e2e_env.cli(["pull", "--project", "projA", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    wt_path = pull_res.payload["data"]["processed"][0]["worktree_path"]

    merge_res = e2e_env.cli(
        [
            "merge",
            "--project",
            "projA",
            "--worktree",
            wt_path,
            "--target-branch",
            "feat-x",
            "--cleanup",
            "--json",
        ]
    )
    assert merge_res.payload["data"]["cleaned_up"] is True
    assert merge_res.payload["data"]["lease_state"] == "local_active"
    assert not Path(wt_path).exists()
    assert (sec_wt / "feat.py").read_text(encoding="utf-8") == "feat=2\n"
    assert not (repo / "feat.py").exists()


def test_t1_f8_05_cleanup_worktree_deletes_branch(e2e_env) -> None:
    e2e_env.disable_orca()
    repo = init_git_repo(e2e_env.root / "repo_f8_5", files={"app.py": "v1\n"})
    e2e_env.cli(["projects", "add", "--name", "projA", "--path", str(repo), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projA"])
    ret_zip, _ = create_gemini_return_bundle_zip(
        repo, e2e_env.root / "ret_f8_5.zip", commits=[({"app.py": "v2\n"}, "abandon me")]
    )
    e2e_env.fake_drive.state.seed_file(
        "projA-from-gemini-20261205-100000.zip", ret_zip.read_bytes(), parent_id=proj_id
    )
    pull_res = e2e_env.cli(["pull", "--project", "projA", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    wt_path = pull_res.payload["data"]["processed"][0]["worktree_path"]
    wt_branch = pull_res.payload["data"]["processed"][0]["branch"]

    clean_res = e2e_env.cli(
        ["cleanup-worktree", "--project", "projA", "--worktree", wt_path, "--delete-branch", "--json"]
    )
    assert clean_res.payload["data"]["removed"] is True
    assert clean_res.payload["data"]["branch_deleted"] is True
    assert wt_branch not in run_git(repo, "branch", "--list", wt_branch).stdout
    assert (repo / "app.py").read_text(encoding="utf-8") == "v1\n"
    assert e2e_env.read_state()["projects"]["projA"]["pending_worktrees"] == []


def test_t1_f8_06_cleanup_worktree_via_orca_rm(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f8_6", files={"app.py": "v1\n"})
    e2e_env.fake_orca.register_repo(repo, display_name="repo_f8_6")
    e2e_env.enable_orca(mode="ready")

    e2e_env.cli(["projects", "add", "--name", "projA", "--path", str(repo), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projA"])
    ret_zip, _ = create_gemini_return_bundle_zip(
        repo, e2e_env.root / "ret_f8_6.zip", commits=[({"app.py": "v2\n"}, "c")]
    )
    e2e_env.fake_drive.state.seed_file(
        "projA-from-gemini-20261205-100000.zip", ret_zip.read_bytes(), parent_id=proj_id
    )
    pull_res = e2e_env.cli(["pull", "--project", "projA", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    wt_path = pull_res.payload["data"]["processed"][0]["worktree_path"]

    clean_res = e2e_env.cli(["cleanup-worktree", "--project", "projA", "--worktree", wt_path, "--json"])
    assert clean_res.payload["data"]["via_orca"] is True
    assert clean_res.payload["data"]["removed"] is True
    assert any("rm" in entry["argv"] for entry in e2e_env.read_orca_log())


# ===========================================================================
# F9 — 受管项目 CRUD、post-commit 钩子与白名单管理 (5 Tests)
# ===========================================================================


def test_t1_f9_01_projects_add_manual_and_list(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f9_1")
    add_res = e2e_env.cli(["projects", "add", "--name", "p1", "--path", str(repo), "--trigger", "manual", "--json"])
    assert add_res.payload["data"]["hook_installed"] is False
    assert not (repo / ".git" / "hooks" / "post-commit").exists()

    list_res = e2e_env.cli(["projects", "list", "--json"])
    projs = list_res.payload["data"]["projects"]
    assert len(projs) == 1
    assert projs[0]["name"] == "p1"
    assert projs[0]["enabled"] is True
    assert projs[0]["trigger_mode"] == "manual"


def test_t1_f9_02_projects_add_post_commit_hook_triggers_push(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f9_2", files={"a.py": "1\n"})
    add_res = e2e_env.cli(
        ["projects", "add", "--name", "p2", "--path", str(repo), "--trigger", "post-commit", "--json"]
    )
    assert add_res.payload["data"]["hook_installed"] is True
    hook_file = repo / ".git" / "hooks" / "post-commit"
    assert hook_file.is_file()

    # Commit with isolated env so hook pushes into fake_drive and isolated data_dir
    (repo / "a.py").write_text("2\n", encoding="utf-8")
    subprocess.run(["git", "add", "a.py"], cwd=str(repo), env=e2e_env.env, check=True)
    subprocess.run(
        ["git", "commit", "-m", "trigger hook"],
        cwd=str(repo),
        env={**e2e_env.env, "HANDOFF_DATA_DIR": str(e2e_env.data_dir)},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
    )
    # Give brief moment in case hook spawns async push
    deadline = time.monotonic() + 5.0
    uploaded = None
    while time.monotonic() < deadline:
        proj_obj = e2e_env.fake_drive.state.resolve_path("antigravity-sync/p2")
        if proj_obj and any(c["name"].endswith(".zip") for c in e2e_env.fake_drive.state.list_children(proj_obj["id"])):
            uploaded = True
            break
        time.sleep(0.2)
    assert uploaded is True


def test_t1_f9_03_projects_toggle_disables_and_removes_hook(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f9_3")
    e2e_env.cli(["projects", "add", "--name", "p2", "--path", str(repo), "--trigger", "post-commit", "--json"])
    tog_res = e2e_env.cli(
        ["projects", "toggle", "--name", "p2", "--enabled", "false", "--trigger", "manual", "--json"]
    )
    assert tog_res.payload["data"]["project"]["enabled"] is False
    assert tog_res.payload["data"]["project"]["trigger_mode"] == "manual"
    assert tog_res.payload["data"]["hook_installed"] is False


def test_t1_f9_04_projects_remove_preserves_repo_files(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f9_4", files={"keep.txt": "important\n"})
    e2e_env.cli(["projects", "add", "--name", "p1", "--path", str(repo), "--json"])
    rem_res = e2e_env.cli(["projects", "remove", "--name", "p1", "--json"])
    assert rem_res.payload["data"]["removed"] is True
    assert e2e_env.cli(["projects", "list", "--json"]).payload["data"]["projects"] == []
    assert (repo / "keep.txt").read_text(encoding="utf-8") == "important\n"


def test_t1_f9_05_accounts_add_list_remove_crud(e2e_env) -> None:
    add_res = e2e_env.cli(["accounts", "add", "--email", "a@gmail.com", "--json"])
    assert add_res.payload["data"]["account"]["role"] == "writer"
    listed = e2e_env.cli(["accounts", "list", "--json"]).payload["data"]["accounts"]
    assert [a["email"] for a in listed] == ["a@gmail.com"]

    rem_res = e2e_env.cli(["accounts", "remove", "--email", "a@gmail.com", "--json"])
    assert rem_res.payload["data"]["removed"] == "a@gmail.com"
    assert e2e_env.cli(["accounts", "list", "--json"]).payload["data"]["accounts"] == []


# ===========================================================================
# F10 — 后台接收守护 daemon (5 Tests)
# ===========================================================================


def test_t1_f10_01_daemon_start_spawns_detached_process(e2e_env) -> None:
    res = e2e_env.cli(["daemon", "start", "--interval", "1", "--json"])
    data = res.payload["data"]
    assert data["running"] is True
    assert data["pid"] > 0
    assert e2e_env.daemon_path.is_file()
    assert e2e_env.read_daemon()["pid"] == data["pid"]


def test_t1_f10_02_daemon_status_reports_live_heartbeat(e2e_env) -> None:
    start_res = e2e_env.cli(["daemon", "start", "--interval", "1", "--json"])
    pid = start_res.payload["data"]["pid"]
    time.sleep(1.2)
    st_res = e2e_env.cli(["daemon", "status", "--json"])
    assert st_res.payload["data"]["running"] is True
    assert st_res.payload["data"]["pid"] == pid
    assert st_res.payload["data"]["last_heartbeat_at"]


def test_t1_f10_03_daemon_auto_pulls_and_archives_return_bundle(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f10_3", files={"app.py": "v1\n"})
    e2e_env.cli(["projects", "add", "--name", "projD", "--path", str(repo), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projD"])
    applied_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projD", "applied"])
    ret_zip, _ = create_gemini_return_bundle_zip(
        repo, e2e_env.root / "ret_f10.zip", commits=[({"app.py": "v2_daemon\n"}, "daemon edit")]
    )
    fid = e2e_env.fake_drive.state.seed_file(
        "projD-from-gemini-20261205-100000.zip", ret_zip.read_bytes(), parent_id=proj_id
    )

    e2e_env.cli(["daemon", "start", "--interval", "1", "--json"])
    deadline = time.monotonic() + 8.0
    landed = False
    while time.monotonic() < deadline:
        if e2e_env.fake_drive.state.get_file(fid)["parents"] == [applied_id]:
            landed = True
            break
        time.sleep(0.25)
    assert landed is True
    deadline = time.monotonic() + 5.0
    st = e2e_env.read_state()["projects"]["projD"]
    while time.monotonic() < deadline and st["lease_state"] != "pending_review":
        time.sleep(0.25)
        st = e2e_env.read_state()["projects"]["projD"]
    assert st["lease_state"] == "pending_review"
    assert len(st["pending_worktrees"]) == 1
    assert e2e_env.read_daemon()["last_poll_at"]


def test_t1_f10_04_daemon_stop_terminates_cleanly(e2e_env) -> None:
    e2e_env.cli(["daemon", "start", "--interval", "1", "--json"])
    stop_res = e2e_env.cli(["daemon", "stop", "--json"])
    assert stop_res.payload["data"]["running"] is False
    assert stop_res.payload["data"]["stopped"] is True
    st_res = e2e_env.cli(["daemon", "status", "--json"])
    assert st_res.payload["data"]["running"] is False


def test_t1_f10_05_daemon_start_second_time_is_idempotent(e2e_env) -> None:
    first = e2e_env.cli(["daemon", "start", "--interval", "2", "--json"])
    pid1 = first.payload["data"]["pid"]
    second = e2e_env.cli(["daemon", "start", "--interval", "2", "--json"])
    assert second.payload["data"]["running"] is True
    assert second.payload["data"]["pid"] == pid1


# ===========================================================================
# F11 — 零交互 --json CLI 契约 (5 Tests)
# ===========================================================================


def test_t1_f11_01_all_16_subcommands_pass_with_devnull_stdin(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f11_1", files={"a.py": "1\n"})

    e2e_env.cli(["status", "--json"], expected_command="status")
    e2e_env.cli(["projects", "add", "--name", "p16", "--path", str(repo), "--json"], expected_command="projects add")
    e2e_env.cli(["projects", "list", "--json"], expected_command="projects list")
    e2e_env.cli(["projects", "toggle", "--name", "p16", "--enabled", "true", "--json"], expected_command="projects toggle")
    e2e_env.cli(["accounts", "add", "--email", "u@gmail.com", "--json"], expected_command="accounts add")
    e2e_env.cli(["accounts", "list", "--json"], expected_command="accounts list")
    e2e_env.cli(["accounts", "sync-perms", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS, expected_command="accounts sync-perms")
    e2e_env.cli(["push", "--project", "p16", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS, expected_command="push")

    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "p16"])
    z1, _ = create_gemini_return_bundle_zip(repo, e2e_env.root / "z16_1.zip", commits=[({"a.py": "2\n"}, "c1")])
    e2e_env.fake_drive.state.seed_file("p16-from-gemini-1.zip", z1.read_bytes(), parent_id=proj_id)
    pull1 = e2e_env.cli(["pull", "--project", "p16", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS, expected_command="pull")
    wt1 = pull1.payload["data"]["processed"][0]["worktree_path"]
    e2e_env.cli(["merge", "--project", "p16", "--worktree", wt1, "--cleanup", "--json"], expected_command="merge")

    z2, _ = create_gemini_return_bundle_zip(repo, e2e_env.root / "z16_2.zip", commits=[({"b.py": "3\n"}, "c2")])
    e2e_env.fake_drive.state.seed_file("p16-from-gemini-2.zip", z2.read_bytes(), parent_id=proj_id)
    pull2 = e2e_env.cli(["pull", "--project", "p16", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS, expected_command="pull")
    wt2 = pull2.payload["data"]["processed"][0]["worktree_path"]
    e2e_env.cli(["cleanup-worktree", "--project", "p16", "--worktree", wt2, "--delete-branch", "--json"], expected_command="cleanup-worktree")

    e2e_env.cli(["daemon", "start", "--interval", "2", "--json"], expected_command="daemon start")
    e2e_env.cli(["daemon", "status", "--json"], expected_command="daemon status")
    e2e_env.cli(["daemon", "stop", "--json"], expected_command="daemon stop")
    e2e_env.cli(["accounts", "remove", "--email", "u@gmail.com", "--json"], expected_command="accounts remove")
    e2e_env.cli(["projects", "remove", "--name", "p16", "--json"], expected_command="projects remove")


def test_t1_f11_02_stdout_single_json_and_stderr_logs(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f11_2")
    e2e_env.cli(["projects", "add", "--name", "p_log", "--path", str(repo), "--json"])
    res = e2e_env.cli(["push", "--project", "p_log", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert len(res.stdout_text.strip().splitlines()) == 1
    assert res.stderr_text.strip() != ""


def test_t1_f11_03_secrets_redacted_in_stdout_and_stderr(e2e_env) -> None:
    acc_tok = "ya29.a0AfSecretAccessTokenValue"
    ref_tok = "1//0gSecretRefreshTokenValue"
    csec = "GOCSPX-SecretClientSecretValue"
    e2e_env.write_rclone_conf(access_token=acc_tok, refresh_token=ref_tok, client_id="cid1", client_secret=csec)
    e2e_env.write_config(oauth_client={"client_id": "cid1", "client_secret": csec})
    e2e_env.fake_drive.state.expired_tokens.add(acc_tok)

    repo = init_git_repo(e2e_env.root / "repo_f11_3")
    e2e_env.cli(["projects", "add", "--name", "p_red", "--path", str(repo), "--json"])
    e2e_env.cli(
        ["accounts", "sync-perms", "--json"],
        timeout_ms=MAX_CLI_TIMEOUT_MS,
        forbidden_secrets=(acc_tok, ref_tok, csec),
    )


def test_t1_f11_04_utf8_chinese_names_notes_and_paths(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "中文项目目录")
    e2e_env.cli(["projects", "add", "--name", "接力测试", "--path", str(repo), "--json"])
    push_res = e2e_env.cli(
        ["push", "--project", "接力测试", "--note", "修复中文备注路径", "--json"],
        timeout_ms=MAX_CLI_TIMEOUT_MS,
    )
    assert push_res.payload["data"]["project"] == "接力测试"
    st = e2e_env.cli(["status", "--json"]).payload["data"]
    assert st["projects"][0]["name"] == "接力测试"


def test_t1_f11_05_local_commands_within_timeout_and_byte_budget(e2e_env) -> None:
    for args in (
        ["status", "--json"],
        ["projects", "list", "--json"],
        ["accounts", "list", "--json"],
        ["daemon", "status", "--json"],
    ):
        res = e2e_env.cli(args, timeout_ms=DEFAULT_CLI_TIMEOUT_MS)
        assert res.elapsed_ms <= DEFAULT_CLI_TIMEOUT_MS
        assert len(res.stdout_bytes) <= DEFAULT_CLI_MAX_BYTES
        assert len(res.stderr_bytes) <= DEFAULT_CLI_MAX_BYTES


# ===========================================================================
# F12 — JSON CLI 契约兼容与输出预算校验 (5 Tests)
# ===========================================================================


def test_t1_f12_01_cli_runner_execfile_compatible_invocation(e2e_env) -> None:
    res = e2e_env.cli(["status", "--json"])
    assert res.payload["ok"] is True
    assert "projects" in res.payload["data"]
    assert "daemon" in res.payload["data"]
    assert "token_health" in res.payload["data"]


def test_t1_f12_02_all_16_plugin_actions_map_to_cli_subcommands(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f12_2", files={"a.py": "1\n"})
    # Verify every plugin action's CLI equivalent returns expected contract fields
    assert "daemon" in e2e_env.cli(["status", "--json"]).payload["data"]
    assert "projects" in e2e_env.cli(["projects", "list", "--json"]).payload["data"]
    assert "project" in e2e_env.cli(["projects", "add", "--name", "plug_p", "--path", str(repo), "--json"]).payload["data"]
    assert "project" in e2e_env.cli(["projects", "toggle", "--name", "plug_p", "--enabled", "true", "--json"]).payload["data"]
    assert "account" in e2e_env.cli(["accounts", "add", "--email", "plug@gmail.com", "--json"]).payload["data"]
    assert "accounts" in e2e_env.cli(["accounts", "list", "--json"]).payload["data"]
    assert "synced_folders" in e2e_env.cli(["accounts", "sync-perms", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS).payload["data"]
    assert "bundle_name" in e2e_env.cli(["push", "--project", "plug_p", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS).payload["data"]

    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "plug_p"])
    z1, _ = create_gemini_return_bundle_zip(repo, e2e_env.root / "z12_1.zip", commits=[({"a.py": "2\n"}, "c1")])
    e2e_env.fake_drive.state.seed_file("plug_p-from-gemini-1.zip", z1.read_bytes(), parent_id=proj_id)
    pull1 = e2e_env.cli(["pull", "--project", "plug_p", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    wt1 = pull1.payload["data"]["processed"][0]["worktree_path"]
    assert "merged_commit" in e2e_env.cli(["merge", "--project", "plug_p", "--worktree", wt1, "--cleanup", "--json"]).payload["data"]

    z2, _ = create_gemini_return_bundle_zip(repo, e2e_env.root / "z12_2.zip", commits=[({"b.py": "2\n"}, "c2")])
    e2e_env.fake_drive.state.seed_file("plug_p-from-gemini-2.zip", z2.read_bytes(), parent_id=proj_id)
    pull2 = e2e_env.cli(["pull", "--project", "plug_p", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    wt2 = pull2.payload["data"]["processed"][0]["worktree_path"]
    assert "removed" in e2e_env.cli(["cleanup-worktree", "--project", "plug_p", "--worktree", wt2, "--json"]).payload["data"]

    assert e2e_env.cli(["daemon", "start", "--json"]).payload["data"]["running"] is True
    assert "running" in e2e_env.cli(["daemon", "status", "--json"]).payload["data"]
    assert e2e_env.cli(["daemon", "stop", "--json"]).payload["data"]["stopped"] is True
    assert e2e_env.cli(["accounts", "remove", "--email", "plug@gmail.com", "--json"]).payload["data"]["removed"] == "plug@gmail.com"
    assert e2e_env.cli(["projects", "remove", "--name", "plug_p", "--json"]).payload["data"]["removed"] is True


def test_t1_f12_03_status_with_20_projects_10_accounts_10_worktrees_within_budget(e2e_env) -> None:
    projects_cfg = []
    projects_state = {}
    for i in range(20):
        name = f"proj_{i:02d}"
        projects_cfg.append(
            {
                "name": name,
                "path": str(e2e_env.root / name),
                "enabled": True,
                "trigger_mode": "manual",
                "default_worktree": "",
                "bundle_all_branches": False,
                "include_wip": False,
                "extra_excludes": [],
                "drive_folder_id": f"df_{i}",
                "applied_folder_id": f"af_{i}",
            }
        )
        wts = []
        if i < 10:
            wts.append(
                {
                    "id": f"wt_{i}",
                    "path": str(e2e_env.root / f"wt_{i}"),
                    "branch": f"gemini/main-{i}",
                    "source_branch": "main",
                    "base_commit": "0" * 40,
                    "bundle_file_id": f"bf_{i}",
                    "bundle_name": f"{name}-from-gemini-{i}.zip",
                    "created_at": "2026-12-05T10:00:00Z",
                    "via_orca": False,
                    "mode": "git-bundle",
                    "summary": {"files_changed": 3, "insertions": 10, "deletions": 2, "commits": ["fix"]},
                }
            )
        projects_state[name] = {
            "lease_state": "pending_review" if wts else "local_active",
            "last_push_at": "",
            "last_push_commit": "",
            "last_push_branch": "",
            "last_pull_at": "",
            "pending_worktrees": wts,
        }
    accounts_cfg = [
        {"email": f"sub{i}@gmail.com", "role": "writer", "permission_id": f"p{i}", "synced_at": ""}
        for i in range(10)
    ]
    e2e_env.write_config(projects=projects_cfg, accounts=accounts_cfg)
    e2e_env.state_path.write_text(
        json.dumps(
            {
                "version": 1,
                "applied_file_ids": [],
                "applied_hashes": [],
                "projects": projects_state,
                "token_health": {"valid": True, "checked_at": "", "error": ""},
            }
        ),
        encoding="utf-8",
    )
    res = e2e_env.cli(["status", "--json"])
    assert len(res.payload["data"]["projects"]) == 20
    assert len(res.stdout_bytes) <= DEFAULT_CLI_MAX_BYTES
    assert len(res.stderr_bytes) <= DEFAULT_CLI_MAX_BYTES


def test_t1_f12_04_cloud_commands_finish_within_60s_clamped_budget(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_f12_4")
    e2e_env.cli(["projects", "add", "--name", "p_cloud", "--path", str(repo), "--json"])
    e2e_env.cli(["accounts", "add", "--email", "c@gmail.com", "--json"])

    for args in (
        ["accounts", "sync-perms", "--json"],
        ["push", "--project", "p_cloud", "--json"],
        ["pull", "--project", "p_cloud", "--json"],
    ):
        res = e2e_env.cli(args, timeout_ms=MAX_CLI_TIMEOUT_MS)
        assert res.elapsed_ms < MAX_CLI_TIMEOUT_MS


def test_t1_f12_05_json_contract_envelope_fields(e2e_env) -> None:
    res = e2e_env.cli(["status", "--json"])
    assert res.payload is not None
    assert set(res.payload.keys()) >= {"ok", "command", "data"}
    assert res.payload["ok"] is True
    assert res.payload["command"] == "status"
