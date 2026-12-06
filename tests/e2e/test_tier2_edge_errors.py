"""Tier 2 Opaque-Box Boundary, Corner, Security & Error Tests (62 tests across F1-F12)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import pytest

from .harness.cli_runner import DEFAULT_CLI_MAX_BYTES, MAX_CLI_TIMEOUT_MS, get_repo_root, run_cli
from .harness.repo_factory import (
    commit_files,
    create_gemini_return_bundle_zip,
    create_gemini_return_snapshot_zip,
    create_traversal_zip,
    create_unrelated_bundle_zip,
    init_git_repo,
    init_non_git_dir,
    run_git,
)

pytestmark = [pytest.mark.e2e, pytest.mark.tier2]


def _copy_isolated_auth_repo(e2e_env, *, with_rclone: bool = True) -> tuple[Path, Path, Path]:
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


# ===========================================================================
# F1 — 仓库结构、凭据保护与 auth.py (5 Tests)
# ===========================================================================


def test_t2_f1_01_auth_master_drive_missing_rclone_exe(e2e_env) -> None:
    _, iso_script, iso_conf = _copy_isolated_auth_repo(e2e_env, with_rclone=False)
    iso_conf.parent.mkdir(parents=True, exist_ok=True)
    iso_conf.write_text("KEEP_EXISTING_CONF\n", encoding="utf-8")
    empty_bin = e2e_env.root / "empty_bin"
    empty_bin.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [sys.executable, str(iso_script)],
        env={**e2e_env.env, "PATH": str(empty_bin)},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        shell=False,
    )
    assert proc.returncode != 0
    assert proc.stderr.strip()
    assert "Traceback" not in proc.stderr
    assert "rclone" in proc.stderr.lower()
    assert not e2e_env.read_rclone_log()
    assert iso_conf.read_text(encoding="utf-8") == "KEEP_EXISTING_CONF\n"


def test_t2_f1_02_auth_master_drive_empty_token_block(e2e_env) -> None:
    _, iso_script, iso_conf = _copy_isolated_auth_repo(e2e_env)
    proc = subprocess.run(
        [sys.executable, str(iso_script), "--proxy-url", e2e_env.fake_drive.proxy_url],
        env={**e2e_env.env, "FAKE_RCLONE_MODE": "authorize_empty"},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        shell=False,
    )
    assert proc.returncode != 0
    assert proc.stderr.strip()
    assert "Traceback" not in proc.stderr
    assert not iso_conf.exists()
    logs = e2e_env.read_rclone_log()
    assert any("authorize" in entry["argv"] for entry in logs)


def test_t2_f1_03_auth_master_drive_malformed_token_preserves_existing_conf(e2e_env) -> None:
    _, iso_script, iso_conf = _copy_isolated_auth_repo(e2e_env)
    iso_conf.parent.mkdir(parents=True, exist_ok=True)
    iso_conf.write_text("[gdrive_master]\ntype = drive\nscope = drive\ntoken = VALID\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(iso_script), "--proxy-url", e2e_env.fake_drive.proxy_url],
        env={**e2e_env.env, "FAKE_RCLONE_MODE": "authorize_bad_token"},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        shell=False,
    )
    assert proc.returncode != 0
    assert proc.stderr.strip()
    assert "Traceback" not in proc.stderr
    assert "not-valid-base64-or-json" not in proc.stdout + proc.stderr
    assert "token = VALID" in iso_conf.read_text(encoding="utf-8")
    logs = e2e_env.read_rclone_log()
    assert any("authorize" in entry["argv"] for entry in logs)


def test_t2_f1_04_auth_master_drive_about_network_error(e2e_env) -> None:
    _, iso_script, _ = _copy_isolated_auth_repo(e2e_env)
    proc = subprocess.run(
        [sys.executable, str(iso_script), "--proxy-url", e2e_env.fake_drive.proxy_url],
        env={**e2e_env.env, "FAKE_RCLONE_MODE": "about_fail"},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        shell=False,
    )
    assert proc.returncode != 0
    assert proc.stderr.strip()
    assert "Traceback" not in proc.stderr
    logs = e2e_env.read_rclone_log()
    assert any("authorize" in entry["argv"] for entry in logs)
    assert any("about" in entry["argv"] for entry in logs)


def test_t2_f1_05_auth_master_drive_partial_oauth_client_flags(e2e_env) -> None:
    _, iso_script, iso_conf = _copy_isolated_auth_repo(e2e_env)
    proc_id_only = subprocess.run(
        [sys.executable, str(iso_script), "--client-id", "partial-cid-only"],
        env=e2e_env.env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        shell=False,
    )
    assert proc_id_only.returncode != 0
    assert "Traceback" not in proc_id_only.stderr
    assert proc_id_only.stderr.strip()
    assert "client_id" in proc_id_only.stderr or "client_secret" in proc_id_only.stderr
    assert not iso_conf.exists()
    assert not e2e_env.read_rclone_log()

    proc_sec_only = subprocess.run(
        [sys.executable, str(iso_script), "--client-secret", "partial-csec-secret-only"],
        env=e2e_env.env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        shell=False,
    )
    assert proc_sec_only.returncode != 0
    assert "Traceback" not in proc_sec_only.stderr
    assert "partial-csec-secret-only" not in proc_sec_only.stdout + proc_sec_only.stderr
    assert "client_id" in proc_sec_only.stderr or "client_secret" in proc_sec_only.stderr
    assert not iso_conf.exists()
    assert not e2e_env.read_rclone_log()


# ===========================================================================
# F2 — 代理环境变量规范化 (5 Tests)
# ===========================================================================


def test_t2_f2_01_proxy_env_overrides_evil_all_proxy_and_old_http_proxy(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_t2_f2_1")
    e2e_env.cli(["projects", "add", "--name", "p_proxy", "--path", str(repo), "--json"])
    e2e_env.cli(
        ["push", "--project", "p_proxy", "--json"],
        timeout_ms=MAX_CLI_TIMEOUT_MS,
        extra_env={
            "ALL_PROXY": "socks5h://evil:9999",
            "all_proxy": "socks5://evil:9999",
            "HTTP_PROXY": "http://old:1234",
            "HTTPS_PROXY": "http://old:1234",
        },
    )
    last_env = e2e_env.read_rclone_log()[-1]["env"]
    assert last_env.get("HTTP_PROXY") == e2e_env.fake_drive.proxy_url
    assert last_env.get("HTTPS_PROXY") == e2e_env.fake_drive.proxy_url
    assert "ALL_PROXY" not in last_env and "all_proxy" not in last_env


def test_t2_f2_02_proxy_env_empty_direct_mode_still_strips_all_proxy(e2e_env) -> None:
    _, iso_script, iso_conf = _copy_isolated_auth_repo(e2e_env)
    proc = subprocess.run(
        [sys.executable, str(iso_script), "--proxy-url", ""],
        env={
            **e2e_env.env,
            "STUB_RCLONE_ALLOW_DIRECT": "1",
            "ALL_PROXY": "socks5://evil:9999",
            "all_proxy": "socks5://evil:9999",
            "HTTP_PROXY": "http://old:1234",
            "HTTPS_PROXY": "http://old:1234",
            "NO_PROXY": "*",
        },
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        shell=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "Traceback" not in proc.stderr
    assert iso_conf.is_file()
    logs = e2e_env.read_rclone_log()
    assert len(logs) >= 2
    for entry in logs:
        env = entry["env"]
        assert "ALL_PROXY" not in env and "all_proxy" not in env
        assert env.get("NO_PROXY") == "127.0.0.1,localhost"
        assert "HTTP_PROXY" not in env and "HTTPS_PROXY" not in env
        assert "http_proxy" not in env and "https_proxy" not in env


def test_t2_f2_03_unreachable_proxy_fails_fast_with_json_error(e2e_env) -> None:
    e2e_env.write_config(proxy_url="http://127.0.0.1:59999")
    repo = init_git_repo(e2e_env.root / "repo_t2_f2_3")
    e2e_env.cli(["projects", "add", "--name", "p_badp", "--path", str(repo), "--json"])
    e2e_env.cli(["accounts", "add", "--email", "sub@gmail.com", "--json"])
    res = e2e_env.cli(
        ["accounts", "sync-perms", "--json"],
        expect_ok=False,
        timeout_ms=MAX_CLI_TIMEOUT_MS,
    )
    assert res.payload["ok"] is False
    assert res.payload["code"]


def test_t2_f2_04_proxy_env_overrides_wildcard_no_proxy(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_t2_f2_4")
    e2e_env.cli(["projects", "add", "--name", "p_np", "--path", str(repo), "--json"])
    e2e_env.cli(
        ["push", "--project", "p_np", "--json"],
        timeout_ms=MAX_CLI_TIMEOUT_MS,
        extra_env={"NO_PROXY": "*", "no_proxy": "*"},
    )
    last_env = e2e_env.read_rclone_log()[-1]["env"]
    assert last_env.get("NO_PROXY") == "127.0.0.1,localhost"
    assert last_env.get("no_proxy") == "127.0.0.1,localhost"


def test_t2_f2_05_malformed_proxy_url_rejected_with_invalid_config(e2e_env) -> None:
    e2e_env.write_config(proxy_url="not a url\n")
    res = e2e_env.cli(["status", "--json"], expect_ok=False)
    assert res.payload["ok"] is False
    assert res.payload["code"] == "INVALID_CONFIG"


# ===========================================================================
# F3 — 配置、租约状态机与去重存储 (5 Tests)
# ===========================================================================


def test_t2_f3_01_corrupted_config_json_fails_without_overwriting(e2e_env) -> None:
    e2e_env.config_path.write_text("{bad", encoding="utf-8")
    res = e2e_env.cli(["status", "--json"], expect_ok=False)
    assert res.payload["ok"] is False
    assert res.payload["code"] == "INVALID_CONFIG"
    assert e2e_env.config_path.read_text(encoding="utf-8") == "{bad"


def test_t2_f3_02_corrupted_state_json_never_loses_config(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_t2_f3_2")
    e2e_env.cli(["projects", "add", "--name", "keep_cfg", "--path", str(repo), "--json"])
    before_cfg = e2e_env.config_path.read_text(encoding="utf-8")
    e2e_env.state_path.write_text("{corrupt_state", encoding="utf-8")

    res = e2e_env.cli(["status", "--json"], expect_ok=None)
    assert res.payload is not None
    assert "Traceback" not in res.stderr_text
    if res.returncode != 0:
        assert res.payload["ok"] is False
        assert res.payload["code"] in (
            "INVALID_STATE",
            "STATE_CORRUPTED",
            "CORRUPT_STATE",
            "CONFIG_ERROR",
            "IO_ERROR",
        )
        msg = res.payload["message"].lower()
        assert any(k in msg for k in ("state", "json", "corrupt", "状态"))
    else:
        assert res.payload["ok"] is True
        assert res.payload["warnings"]
        assert any(p["name"] == "keep_cfg" for p in res.payload["data"].get("projects", []))
    assert e2e_env.config_path.read_text(encoding="utf-8") == before_cfg


def test_t2_f3_03_pull_when_local_branch_advanced_marks_diverged(e2e_env) -> None:
    e2e_env.disable_orca()
    repo = init_git_repo(e2e_env.root / "repo_t2_f3_3", files={"app.py": "v1\n"})
    e2e_env.cli(["projects", "add", "--name", "proj_div", "--path", str(repo), "--json"])
    e2e_env.cli(["push", "--project", "proj_div", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)

    # User advances local main independently while cloud is in progress
    commit_files(repo, {"local_only.txt": "local advance\n"}, message="local commit")

    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "proj_div"])
    ret_zip, _ = create_gemini_return_bundle_zip(
        repo, e2e_env.root / "ret_div.zip", commits=[({"cloud_only.txt": "cloud\n"}, "cloud commit")]
    )
    e2e_env.fake_drive.state.seed_file(
        "proj_div-from-gemini-20261205-100000.zip", ret_zip.read_bytes(), parent_id=proj_id
    )

    pull_res = e2e_env.cli(["pull", "--project", "proj_div", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert pull_res.payload["data"]["lease_states"]["proj_div"] == "diverged"
    assert (repo / "local_only.txt").is_file()
    assert not (repo / "cloud_only.txt").exists()


def test_t2_f3_04_push_refuses_when_lease_diverged(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_t2_f3_4")
    e2e_env.cli(["projects", "add", "--name", "proj_div2", "--path", str(repo), "--json"])
    e2e_env.cli(["push", "--project", "proj_div2", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    st = e2e_env.read_state()
    st["projects"]["proj_div2"]["lease_state"] = "diverged"
    e2e_env.state_path.write_text(json.dumps(st), encoding="utf-8")

    res = e2e_env.cli(["push", "--project", "proj_div2", "--json"], expect_ok=False, timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert res.payload["ok"] is False
    assert res.payload["code"] == "LEASE_DIVERGED"


def test_t2_f3_05_missing_explicit_config_path_returns_error(e2e_env) -> None:
    missing_cfg = e2e_env.root / "does_not_exist.json"
    res = e2e_env.cli(["status", "--json"], config_path=missing_cfg, expect_ok=False)
    assert res.payload["ok"] is False
    assert res.payload["code"] == "CONFIG_NOT_FOUND"


# ===========================================================================
# F4 — .gitignore 继承、双重防泄密与 Zip 路径穿越防护 (5 Tests)
# ===========================================================================


def test_t2_f4_01_push_aborts_on_dotenv_and_dotenv_production(e2e_env) -> None:
    secret_val = "TOP_SECRET_VALUE_987654"
    repo = init_git_repo(e2e_env.root / "repo_t2_f4_1", files={"app.py": "ok\n"})
    (repo / ".env").write_text(f"SECRET={secret_val}\n", encoding="utf-8")
    (repo / ".env.production").write_text(f"PROD_KEY={secret_val}\n", encoding="utf-8")
    run_git(repo, "add", "-f", ".env", ".env.production")
    run_git(repo, "commit", "-m", "accidentally tracked env")

    e2e_env.cli(["projects", "add", "--name", "p_sec1", "--path", str(repo), "--json"])
    res = e2e_env.cli(
        ["push", "--project", "p_sec1", "--include-wip", "--json"],
        expect_ok=False,
        timeout_ms=MAX_CLI_TIMEOUT_MS,
        forbidden_secrets=(secret_val,),
    )
    assert res.payload["code"] == "SECRET_DETECTED"
    assert e2e_env.fake_drive.state.resolve_path("antigravity-sync/p_sec1") is None or not any(
        c["name"].endswith(".zip")
        for c in e2e_env.fake_drive.state.list_children(
            e2e_env.fake_drive.state.resolve_path("antigravity-sync/p_sec1")["id"]
        )
    )


def test_t2_f4_02_push_blocks_sensitive_extensions_and_secrets_dir(e2e_env) -> None:
    draft = init_non_git_dir(
        e2e_env.root / "draft_t2_f4_2",
        {
            "cert.pem": "certdata",
            "priv.key": "keydata",
            "keystore.p12": b"\x00\x01",
            "auth.pfx": b"\x00\x02",
            "google_credentials.json": "{}",
            ".secrets/rclone.conf": "[gdrive]\ntoken=abc\n",
        },
    )
    e2e_env.cli(["projects", "add", "--name", "p_sec2", "--path", str(draft), "--json"])
    res = e2e_env.cli(["push", "--project", "p_sec2", "--json"], expect_ok=False, timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert res.payload["code"] == "SECRET_DETECTED"
    assert res.payload["details"]


def test_t2_f4_03_push_blocks_and_redacts_inline_secrets(e2e_env) -> None:
    aiza = "AIzaSyDummyKey12345678901234567890"
    ghp = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"
    priv_hdr = "-----BEGIN RSA PRIVATE KEY-----"
    repo = init_git_repo(
        e2e_env.root / "repo_t2_f4_3",
        files={
            "src/cfg.py": (
                f'KEY1 = "{aiza}"\n'
                f'KEY2 = "{ghp}"\n'
                f'PEM = "{priv_hdr}"\n'
            )
        },
    )
    e2e_env.cli(["projects", "add", "--name", "p_sec3", "--path", str(repo), "--json"])
    res = e2e_env.cli(
        ["push", "--project", "p_sec3", "--json"],
        expect_ok=False,
        timeout_ms=MAX_CLI_TIMEOUT_MS,
        forbidden_secrets=(aiza, ghp),
    )
    assert res.payload["code"] == "SECRET_DETECTED"


def test_t2_f4_04_pull_rejects_zip_slip_path_traversal(e2e_env) -> None:
    draft = init_non_git_dir(e2e_env.root / "draft_t2_f4_4", {"ok.txt": "safe\n"})
    e2e_env.cli(["projects", "add", "--name", "p_zipslip", "--path", str(draft), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "p_zipslip"])
    evil_zip = create_traversal_zip(
        e2e_env.root / "evil_slip.zip",
        entries=[
            ("../../evil.txt", b"escape1"),
            ("/etc/passwd", b"escape2"),
            ("C:\\Windows\\evil.txt", b"escape3"),
            ("..\\..\\escape.txt", b"escape4"),
        ],
    )
    fid = e2e_env.fake_drive.state.seed_file(
        "p_zipslip-from-gemini-20261205-100000.zip", evil_zip.read_bytes(), parent_id=proj_id
    )
    res = e2e_env.cli(["pull", "--project", "p_zipslip", "--json"], expect_ok=False, timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert res.payload["code"] in ("UNSAFE_ARCHIVE", "INVALID_ARCHIVE")
    assert not (e2e_env.root / "evil.txt").exists()
    assert not (e2e_env.root / "escape.txt").exists()
    assert fid not in e2e_env.read_state().get("applied_file_ids", [])


def test_t2_f4_05_pull_rejects_zip_symlink_escape(e2e_env) -> None:
    draft = init_non_git_dir(e2e_env.root / "draft_t2_f4_5", {"ok.txt": "safe\n"})
    e2e_env.cli(["projects", "add", "--name", "p_sym", "--path", str(draft), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "p_sym"])
    sym_zip = create_traversal_zip(
        e2e_env.root / "evil_sym.zip",
        entries=[("normal.txt", b"ok")],
        symlinks=[("bad_link", "/etc/passwd")],
    )
    e2e_env.fake_drive.state.seed_file(
        "p_sym-from-gemini-20261205-100000.zip", sym_zip.read_bytes(), parent_id=proj_id
    )
    res = e2e_env.cli(["pull", "--project", "p_sym", "--json"], expect_ok=False, timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert res.payload["code"] in ("UNSAFE_ARCHIVE", "INVALID_ARCHIVE")


# ===========================================================================
# F5 — Google Drive 共享通道与静音权限管理 (5 Tests)
# ===========================================================================


def test_t2_f5_01_missing_rclone_conf_returns_structured_error(e2e_env) -> None:
    e2e_env.rclone_conf.unlink()
    repo = init_git_repo(e2e_env.root / "repo_t2_f5_1")
    e2e_env.cli(["projects", "add", "--name", "p_noc", "--path", str(repo), "--json"])
    res = e2e_env.cli(["push", "--project", "p_noc", "--json"], expect_ok=False, timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert res.payload["code"] in ("MISSING_CREDENTIALS", "DRIVE_AUTH_FAILED")
    assert "Traceback" not in res.stdout_text


def test_t2_f5_02_oauth_invalid_grant_sets_token_health_false(e2e_env) -> None:
    e2e_env.fake_drive.state.expired_tokens.add("fake_access_token_initial")
    e2e_env.fake_drive.state.fail_token_refresh = True
    repo = init_git_repo(e2e_env.root / "repo_t2_f5_2")
    e2e_env.cli(["projects", "add", "--name", "p_ig2", "--path", str(repo), "--json"])
    e2e_env.cli(["accounts", "add", "--email", "sub@gmail.com", "--json"])
    res = e2e_env.cli(
        ["accounts", "sync-perms", "--json"],
        expect_ok=False,
        timeout_ms=MAX_CLI_TIMEOUT_MS,
        forbidden_secrets=("fake_refresh_token_1",),
    )
    assert res.payload["code"] == "DRIVE_AUTH_FAILED"
    th = e2e_env.read_state()["token_health"]
    assert th["valid"] is False
    assert th["error"]


def test_t2_f5_03_drive_403_permission_error_reported_with_email(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_t2_f5_3")
    e2e_env.cli(["projects", "add", "--name", "p_perm403", "--path", str(repo), "--json"])
    e2e_env.cli(["accounts", "add", "--email", "badshare@invalid.local", "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "p_perm403"])
    e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "p_perm403", "applied"])
    e2e_env.fake_drive.state.inject_error(
        f"/drive/v3/files/{proj_id}/permissions",
        403,
        method="POST",
        count=1,
        error_body={"error": {"code": 403, "message": "insufficientPermissions"}},
    )
    res = e2e_env.cli(
        ["accounts", "sync-perms", "--json"], expect_ok=False, timeout_ms=MAX_CLI_TIMEOUT_MS
    )
    assert not e2e_env.fake_drive.state.faults
    assert res.payload["code"] == "DRIVE_PERMISSION_FAILED"
    assert "badshare@invalid.local" in json.dumps(res.payload)


def test_t2_f5_04_transient_429_503_retried_and_succeeds(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_t2_f5_4")
    e2e_env.cli(["projects", "add", "--name", "p_retry", "--path", str(repo), "--json"])
    e2e_env.fake_drive.state.inject_error("/drive/v3/files", 429, method="GET", count=1)
    e2e_env.fake_drive.state.inject_error("/drive/v3/files", 503, method="GET", count=1)
    res = e2e_env.cli(["pull", "--project", "p_retry", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert res.payload["ok"] is True


def test_t2_f5_05_permissions_never_omit_or_enable_email_notification(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_t2_f5_5")
    e2e_env.cli(["projects", "add", "--name", "p_sil", "--path", str(repo), "--json"])
    e2e_env.cli(["accounts", "add", "--email", "s1@gmail.com", "--json"])
    e2e_env.cli(["accounts", "add", "--email", "s2@gmail.com", "--json"])
    e2e_env.cli(["accounts", "sync-perms", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    e2e_env.fake_drive.state.assert_all_permissions_silent()


# ===========================================================================
# F6 — 回传包 applied/ 瞬时移动归档 (5 Tests)
# ===========================================================================


def test_t2_f6_01_patch_failure_never_falls_back_to_delete_or_trash(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_t2_f6_1", files={"a.py": "1\n"})
    e2e_env.cli(["projects", "add", "--name", "projA", "--path", str(repo), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projA"])
    e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projA", "applied"])
    ret_zip, _ = create_gemini_return_bundle_zip(
        repo, e2e_env.root / "ret_t2_f6_1.zip", commits=[({"a.py": "2\n"}, "c")]
    )
    fid = e2e_env.fake_drive.state.seed_file(
        "projA-from-gemini-20261205-100000.zip",
        ret_zip.read_bytes(),
        parent_id=proj_id,
        can_delete=False,
        can_trash=False,
    )
    e2e_env.fake_drive.state.inject_error(f"/drive/v3/files/{fid}", 403, method="PATCH", count=5)
    res = e2e_env.cli(["pull", "--project", "projA", "--json"], expect_ok=None, timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert any(
        r["method"] == "PATCH" and f"/drive/v3/files/{fid}" in r["path"]
        for r in e2e_env.fake_drive.state.requests
    )
    e2e_env.fake_drive.state.assert_no_file_deletes_or_trash()
    assert e2e_env.fake_drive.state.get_file(fid)["parents"] == [proj_id]
    assert res.payload is not None
    if res.returncode != 0:
        assert res.payload["code"] in (
            "DRIVE_API_ERROR",
            "DRIVE_PERMISSION_FAILED",
            "ARCHIVE_FAILED",
            "DRIVE_ERROR",
        )
    else:
        assert res.payload["data"]["processed"][0]["archived_to_applied"] is False
        assert res.payload["warnings"]


def test_t2_f6_02_pull_ignores_latest_zip_and_stray_files(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_t2_f6_2", files={"a.py": "1\n"})
    e2e_env.cli(["projects", "add", "--name", "projA", "--path", str(repo), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projA"])
    e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projA", "applied"])
    f_latest = e2e_env.fake_drive.state.seed_file("latest.zip", b"baseline", parent_id=proj_id)
    f_notes = e2e_env.fake_drive.state.seed_file("notes.pdf", b"%PDF", parent_id=proj_id, mime_type="application/pdf")

    res = e2e_env.cli(["pull", "--project", "projA", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert res.payload["data"]["processed"] == []
    assert e2e_env.fake_drive.state.get_file(f_latest)["parents"] == [proj_id]
    assert e2e_env.fake_drive.state.get_file(f_notes)["parents"] == [proj_id]


def test_t2_f6_03_pull_on_empty_drive_folder_succeeds_cleanly(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_t2_f6_3")
    e2e_env.cli(["projects", "add", "--name", "projEmpty", "--path", str(repo), "--json"])
    e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projEmpty", "applied"])
    res = e2e_env.cli(["pull", "--project", "projEmpty", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert res.payload["data"]["processed"] == []
    assert res.payload["data"]["skipped_duplicates"] == []
    assert e2e_env.read_state()["projects"]["projEmpty"]["lease_state"] == "local_active"


def test_t2_f6_04_pull_handles_corrupted_zero_byte_zip_safely(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_t2_f6_4", files={"a.py": "1\n"})
    e2e_env.cli(["projects", "add", "--name", "projBad", "--path", str(repo), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projBad"])
    e2e_env.fake_drive.state.seed_file("projBad-from-gemini-bad.zip", b"", parent_id=proj_id)

    res = e2e_env.cli(["pull", "--project", "projBad", "--json"], expect_ok=False, timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert res.payload["code"] in ("INVALID_ARCHIVE", "UNSAFE_ARCHIVE")
    e2e_env.fake_drive.state.assert_no_file_deletes_or_trash()
    assert e2e_env.read_state()["projects"]["projBad"]["pending_worktrees"] == []


def test_t2_f6_05_pull_re_ensures_missing_applied_folder_without_delete(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_t2_f6_5", files={"a.py": "1\n"})
    e2e_env.cli(["projects", "add", "--name", "projStale", "--path", str(repo), "--json"])
    root_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projStale"])
    cfg = e2e_env.read_config()
    cfg["drive_root_folder_id"] = root_id
    cfg["projects"][0]["drive_folder_id"] = proj_id
    cfg["projects"][0]["applied_folder_id"] = "stale_missing_applied_id"
    e2e_env.config_path.write_text(json.dumps(cfg), encoding="utf-8")

    ret_zip, _ = create_gemini_return_bundle_zip(
        repo, e2e_env.root / "ret_stale.zip", commits=[({"a.py": "2\n"}, "c")]
    )
    fid = e2e_env.fake_drive.state.seed_file(
        "projStale-from-gemini-20261205-100000.zip", ret_zip.read_bytes(), parent_id=proj_id
    )
    res = e2e_env.cli(["pull", "--project", "projStale", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert res.payload["data"]["processed"][0]["archived_to_applied"] is True
    e2e_env.fake_drive.state.assert_no_file_deletes_or_trash()
    assert e2e_env.fake_drive.state.get_file(fid)["parents"] != [proj_id]


# ===========================================================================
# F7 — 离线 Git 胶囊打包/解包与连续多轮接力 & 无 Git 降级 (6 Tests)
# ===========================================================================


def test_t2_f7_01_push_on_unborn_empty_git_repo_fails_cleanly(e2e_env) -> None:
    empty_repo = init_git_repo(e2e_env.root / "empty_git", empty=True)
    e2e_env.cli(["projects", "add", "--name", "empty_git", "--path", str(empty_repo), "--json"])
    res = e2e_env.cli(
        ["push", "--project", "empty_git", "--json"], expect_ok=False, timeout_ms=MAX_CLI_TIMEOUT_MS
    )
    assert "Traceback" not in res.stderr_text
    assert res.payload["ok"] is False
    assert res.payload["code"] in ("EMPTY_REPOSITORY", "GIT_ERROR", "INVALID_REPOSITORY")
    proj_obj = e2e_env.fake_drive.state.resolve_path("antigravity-sync/empty_git")
    assert proj_obj is None or not any(
        c["name"].endswith(".zip") for c in e2e_env.fake_drive.state.list_children(proj_obj["id"])
    )


def test_t2_f7_02_pull_rejects_corrupted_repo_bundle(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_t2_f7_2", files={"a.py": "1\n"})
    e2e_env.cli(["projects", "add", "--name", "projBadB", "--path", str(repo), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projBadB"])
    bad_zip = create_gemini_return_snapshot_zip(
        e2e_env.root / "bad_bundle.zip", {"repo.bundle": b"NOT_A_VALID_GIT_BUNDLE"}
    )
    fid = e2e_env.fake_drive.state.seed_file(
        "projBadB-from-gemini-20261205-100000.zip", bad_zip.read_bytes(), parent_id=proj_id
    )
    res = e2e_env.cli(["pull", "--project", "projBadB", "--json"], expect_ok=False, timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert res.payload["code"] == "INVALID_BUNDLE"
    assert e2e_env.read_state()["projects"]["projBadB"]["pending_worktrees"] == []
    assert e2e_env.fake_drive.state.get_file(fid)["parents"] == [proj_id]


def test_t2_f7_03_pull_handles_unrelated_git_history_safely(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_t2_f7_3", files={"ours.txt": "ours\n"})
    e2e_env.cli(["projects", "add", "--name", "projUnrel", "--path", str(repo), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projUnrel"])
    unrel_zip = create_unrelated_bundle_zip(e2e_env.root / "unrel_tmp", e2e_env.root / "unrel.zip")
    e2e_env.fake_drive.state.seed_file(
        "projUnrel-from-gemini-20261205-100000.zip", unrel_zip.read_bytes(), parent_id=proj_id
    )
    res = e2e_env.cli(["pull", "--project", "projUnrel", "--json"], expect_ok=None, timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert res.payload is not None
    assert any(
        r["method"] == "GET" and "/drive/v3/files" in r["path"]
        for r in e2e_env.fake_drive.state.requests
    )
    if res.returncode != 0:
        assert res.payload["code"] in ("UNRELATED_HISTORY", "GIT_ERROR", "INVALID_BUNDLE")
    else:
        assert res.payload["warnings"]
        assert not res.payload["data"].get("processed")
    assert (repo / "ours.txt").read_text(encoding="utf-8") == "ours\n"
    assert not (repo / "other.txt").exists()


def test_t2_f7_04_concurrent_valid_and_corrupted_return_zips(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_t2_f7_4", files={"a.py": "1\n"})
    e2e_env.cli(["projects", "add", "--name", "projMix", "--path", str(repo), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projMix"])
    z1, _ = create_gemini_return_bundle_zip(repo, e2e_env.root / "z_ok.zip", commits=[({"a.py": "2\n"}, "ok")])
    f1 = e2e_env.fake_drive.state.seed_file(
        "projMix-from-gemini-20261205-100000.zip",
        z1.read_bytes(),
        parent_id=proj_id,
        modified_time="2026-12-05T10:00:00Z",
    )
    f2 = e2e_env.fake_drive.state.seed_file(
        "projMix-from-gemini-20261205-100500.zip",
        b"corrupt",
        parent_id=proj_id,
        modified_time="2026-12-05T10:05:00Z",
    )
    res = e2e_env.cli(["pull", "--project", "projMix", "--json"], expect_ok=None, timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert res.payload is not None
    assert any(
        r["method"] == "GET" and "/drive/v3/files" in r["path"]
        for r in e2e_env.fake_drive.state.requests
    )
    applied_ids = e2e_env.read_state().get("applied_file_ids", [])
    assert f1 in applied_ids
    assert f2 not in applied_ids
    if res.returncode != 0:
        assert res.payload["code"] in ("INVALID_ARCHIVE", "UNSAFE_ARCHIVE", "PARTIAL_PULL_ERROR")
    else:
        assert res.payload["warnings"]


def test_t2_f7_05_non_git_empty_return_zip_does_not_overwrite_root(e2e_env) -> None:
    draft = init_non_git_dir(e2e_env.root / "draft_t2_f7_5", {"keep.md": "keep\n"})
    e2e_env.cli(["projects", "add", "--name", "draftEmpty", "--path", str(draft), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "draftEmpty"])
    empty_zip = e2e_env.root / "empty_ret.zip"
    with zipfile.ZipFile(empty_zip, "w"):
        pass
    e2e_env.fake_drive.state.seed_file(
        "draftEmpty-from-gemini-20261205-100000.zip", empty_zip.read_bytes(), parent_id=proj_id
    )
    res = e2e_env.cli(["pull", "--project", "draftEmpty", "--json"], expect_ok=None, timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert res.payload is not None
    assert any(
        r["method"] == "GET" and "/drive/v3/files" in r["path"]
        for r in e2e_env.fake_drive.state.requests
    )
    if res.returncode != 0:
        assert res.payload["code"] in ("INVALID_ARCHIVE", "EMPTY_ARCHIVE", "INVALID_BUNDLE")
    else:
        assert res.payload["warnings"] or res.payload["data"].get("processed")
    assert (draft / "keep.md").read_text(encoding="utf-8") == "keep\n"
    assert {p.name for p in draft.iterdir() if p.name != "_gemini_return"} == {"keep.md"}


def test_t2_f7_06_push_note_with_shell_metacharacters_and_newlines(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_t2_f7_6")
    e2e_env.cli(["projects", "add", "--name", "p_meta", "--path", str(repo), "--json"])
    weird_note = '$(rm -rf /); "quoted" & | %TEMP%\nline2'
    res = e2e_env.cli(
        ["push", "--project", "p_meta", "--note", weird_note, "--json"],
        timeout_ms=MAX_CLI_TIMEOUT_MS,
    )
    assert res.payload["ok"] is True


# ===========================================================================
# F8 — 独立 Worktree 验收（Orca 优先 + git worktree add 回退）、合并与清理闭环 (6 Tests)
# ===========================================================================


def test_t2_f8_01_orca_create_failure_falls_back_to_git_worktree_add(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_t2_f8_1", files={"a.py": "1\n"})
    e2e_env.fake_orca.register_repo(repo, display_name="repo_t2_f8_1")
    e2e_env.enable_orca(mode="create_fail")

    e2e_env.cli(["projects", "add", "--name", "projFb", "--path", str(repo), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projFb"])
    ret_zip, _ = create_gemini_return_bundle_zip(
        repo, e2e_env.root / "ret_fb.zip", commits=[({"a.py": "2\n"}, "fallback")]
    )
    e2e_env.fake_drive.state.seed_file(
        "projFb-from-gemini-20261205-100000.zip", ret_zip.read_bytes(), parent_id=proj_id
    )
    res = e2e_env.cli(["pull", "--project", "projFb", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    item = res.payload["data"]["processed"][0]
    assert item["via_orca"] is False
    assert Path(item["worktree_path"]).is_dir()
    assert res.payload["warnings"]


def test_t2_f8_02_merge_conflict_preserves_worktree_even_with_cleanup(e2e_env) -> None:
    e2e_env.disable_orca()
    repo = init_git_repo(e2e_env.root / "repo_t2_f8_2", files={"shared.txt": "line1\n"})
    e2e_env.cli(["projects", "add", "--name", "projConf", "--path", str(repo), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projConf"])
    ret_zip, _ = create_gemini_return_bundle_zip(
        repo, e2e_env.root / "ret_conf.zip", commits=[({"shared.txt": "cloud-edit\n"}, "cloud")]
    )
    e2e_env.fake_drive.state.seed_file(
        "projConf-from-gemini-20261205-100000.zip", ret_zip.read_bytes(), parent_id=proj_id
    )
    # Local side edits the exact same line
    commit_files(repo, {"shared.txt": "local-edit\n"}, message="local conflict")

    pull_res = e2e_env.cli(["pull", "--project", "projConf", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    wt_path = pull_res.payload["data"]["processed"][0]["worktree_path"]

    merge_res = e2e_env.cli(
        ["merge", "--project", "projConf", "--worktree", wt_path, "--cleanup", "--json"],
        expect_ok=False,
    )
    assert merge_res.payload["code"] == "MERGE_CONFLICT"
    assert Path(wt_path).is_dir()
    assert (repo / "shared.txt").read_text(encoding="utf-8") == "local-edit\n"


def test_t2_f8_03_merge_fails_cleanly_on_dirty_main_worktree(e2e_env) -> None:
    e2e_env.disable_orca()
    repo = init_git_repo(e2e_env.root / "repo_t2_f8_3", files={"a.py": "1\n"})
    e2e_env.cli(["projects", "add", "--name", "projDirty", "--path", str(repo), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projDirty"])
    ret_zip, _ = create_gemini_return_bundle_zip(
        repo, e2e_env.root / "ret_dirty.zip", commits=[({"a.py": "2\n"}, "c")]
    )
    e2e_env.fake_drive.state.seed_file(
        "projDirty-from-gemini-20261205-100000.zip", ret_zip.read_bytes(), parent_id=proj_id
    )
    pull_res = e2e_env.cli(["pull", "--project", "projDirty", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    wt_path = pull_res.payload["data"]["processed"][0]["worktree_path"]

    (repo / "a.py").write_text("uncommitted local work\n", encoding="utf-8")
    merge_res = e2e_env.cli(
        ["merge", "--project", "projDirty", "--worktree", wt_path, "--json"], expect_ok=False
    )
    assert merge_res.payload["code"] == "DIRTY_WORKTREE"
    assert (repo / "a.py").read_text(encoding="utf-8") == "uncommitted local work\n"


def test_t2_f8_04_cleanup_worktree_refuses_main_repo_root(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_t2_f8_4", files={"a.py": "1\n"})
    e2e_env.cli(["projects", "add", "--name", "projMain", "--path", str(repo), "--json"])
    res = e2e_env.cli(
        ["cleanup-worktree", "--project", "projMain", "--worktree", str(repo), "--json"],
        expect_ok=False,
    )
    assert res.payload["code"] == "CANNOT_REMOVE_MAIN_WORKTREE"
    assert (repo / "a.py").is_file()


def test_t2_f8_05_cleanup_worktree_prunes_already_deleted_directory(e2e_env) -> None:
    e2e_env.disable_orca()
    repo = init_git_repo(e2e_env.root / "repo_t2_f8_5", files={"a.py": "1\n"})
    e2e_env.cli(["projects", "add", "--name", "projGone", "--path", str(repo), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projGone"])
    ret_zip, _ = create_gemini_return_bundle_zip(
        repo, e2e_env.root / "ret_gone.zip", commits=[({"a.py": "2\n"}, "c")]
    )
    e2e_env.fake_drive.state.seed_file(
        "projGone-from-gemini-20261205-100000.zip", ret_zip.read_bytes(), parent_id=proj_id
    )
    pull_res = e2e_env.cli(["pull", "--project", "projGone", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    wt_path = Path(pull_res.payload["data"]["processed"][0]["worktree_path"])
    shutil.rmtree(wt_path)

    clean_res = e2e_env.cli(
        ["cleanup-worktree", "--project", "projGone", "--worktree", str(wt_path), "--json"]
    )
    assert clean_res.payload["data"]["removed"] is True
    assert e2e_env.read_state()["projects"]["projGone"]["pending_worktrees"] == []


def test_t2_f8_06_merge_rejects_missing_worktree_or_unknown_branch(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_t2_f8_6")
    e2e_env.cli(["projects", "add", "--name", "projBadM", "--path", str(repo), "--json"])

    res_wt = e2e_env.cli(
        ["merge", "--project", "projBadM", "--worktree", str(e2e_env.root / "missing_wt"), "--json"],
        expect_ok=False,
    )
    assert res_wt.payload["code"] == "WORKTREE_NOT_FOUND"

    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projBadM"])
    ret_zip, _ = create_gemini_return_bundle_zip(
        repo, e2e_env.root / "ret_badb.zip", commits=[({"x.txt": "x\n"}, "c")]
    )
    e2e_env.fake_drive.state.seed_file(
        "projBadM-from-gemini-20261205-100000.zip", ret_zip.read_bytes(), parent_id=proj_id
    )
    pull_res = e2e_env.cli(["pull", "--project", "projBadM", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    wt_path = pull_res.payload["data"]["processed"][0]["worktree_path"]
    res_br = e2e_env.cli(
        [
            "merge",
            "--project",
            "projBadM",
            "--worktree",
            wt_path,
            "--target-branch",
            "no_such_branch",
            "--json",
        ],
        expect_ok=False,
    )
    assert res_br.payload["code"] == "BRANCH_NOT_FOUND"


# ===========================================================================
# F9 — 受管项目 CRUD、post-commit 钩子与白名单管理 (5 Tests)
# ===========================================================================


def test_t2_f9_01_projects_add_duplicate_name_rejected(e2e_env) -> None:
    r1 = init_git_repo(e2e_env.root / "r1")
    r2 = init_git_repo(e2e_env.root / "r2")
    e2e_env.cli(["projects", "add", "--name", "dup", "--path", str(r1), "--json"])
    res = e2e_env.cli(["projects", "add", "--name", "dup", "--path", str(r2), "--json"], expect_ok=False)
    assert res.payload["code"] == "PROJECT_EXISTS"
    assert Path(e2e_env.read_config()["projects"][0]["path"]).resolve() == r1.resolve()


def test_t2_f9_02_projects_add_nonexistent_path_or_traversal_name_rejected(e2e_env) -> None:
    res_path = e2e_env.cli(
        ["projects", "add", "--name", "badp", "--path", str(e2e_env.root / "missing_dir"), "--json"],
        expect_ok=False,
    )
    assert res_path.payload["code"] == "INVALID_PROJECT_PATH"

    repo = init_git_repo(e2e_env.root / "r_valid")
    res_name = e2e_env.cli(
        ["projects", "add", "--name", "../evil", "--path", str(repo), "--json"],
        expect_ok=False,
    )
    assert res_name.payload["code"] == "INVALID_PROJECT_NAME"
    assert e2e_env.read_config()["projects"] == []


def test_t2_f9_03_post_commit_hook_preserves_existing_user_hook(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_t2_f9_3")
    hook = repo / ".git" / "hooks" / "post-commit"
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text("#!/bin/sh\necho \"user hook\"\n", encoding="utf-8")

    e2e_env.cli(["projects", "add", "--name", "p_hk", "--path", str(repo), "--trigger", "post-commit", "--json"])
    assert 'echo "user hook"' in hook.read_text(encoding="utf-8")

    e2e_env.cli(["projects", "toggle", "--name", "p_hk", "--trigger", "manual", "--json"])
    assert 'echo "user hook"' in hook.read_text(encoding="utf-8")


def test_t2_f9_04_accounts_add_invalid_or_duplicate_email_rejected(e2e_env) -> None:
    bad = e2e_env.cli(["accounts", "add", "--email", "not-an-email", "--json"], expect_ok=False)
    assert bad.payload["code"] == "INVALID_EMAIL"

    e2e_env.cli(["accounts", "add", "--email", "dup@gmail.com", "--json"])
    dup = e2e_env.cli(["accounts", "add", "--email", "dup@gmail.com", "--json"], expect_ok=False)
    assert dup.payload["code"] == "ACCOUNT_EXISTS"


def test_t2_f9_05_toggle_or_remove_nonexistent_project_or_account_rejected(e2e_env) -> None:
    r_tog = e2e_env.cli(["projects", "toggle", "--name", "ghost", "--enabled", "false", "--json"], expect_ok=False)
    assert r_tog.payload["code"] == "PROJECT_NOT_FOUND"

    r_rem_p = e2e_env.cli(["projects", "remove", "--name", "ghost", "--json"], expect_ok=False)
    assert r_rem_p.payload["code"] == "PROJECT_NOT_FOUND"

    r_rem_a = e2e_env.cli(["accounts", "remove", "--email", "ghost@gmail.com", "--json"], expect_ok=False)
    assert r_rem_a.payload["code"] == "ACCOUNT_NOT_FOUND"


# ===========================================================================
# F10 — 后台接收守护 daemon (5 Tests)
# ===========================================================================


def test_t2_f10_01_daemon_recovers_from_stale_dead_pid(e2e_env) -> None:
    e2e_env.daemon_path.write_text(
        json.dumps(
            {
                "pid": 999999,
                "started_at": "2026-12-01T00:00:00Z",
                "last_heartbeat_at": "2026-12-01T00:00:00Z",
                "last_poll_at": "",
                "last_error": "",
            }
        ),
        encoding="utf-8",
    )
    st = e2e_env.cli(["daemon", "status", "--json"])
    assert st.payload["data"]["running"] is False

    started = e2e_env.cli(["daemon", "start", "--interval", "1", "--json"])
    assert started.payload["data"]["running"] is True
    assert started.payload["data"]["pid"] != 999999


def test_t2_f10_02_daemon_stop_when_not_running_is_safe(e2e_env) -> None:
    res = e2e_env.cli(["daemon", "stop", "--json"])
    assert res.payload["data"]["running"] is False
    assert res.payload["data"]["stopped"] is False


def test_t2_f10_03_daemon_start_rejects_nonpositive_interval(e2e_env) -> None:
    for bad_val in ("0", "-5"):
        res = e2e_env.cli(["daemon", "start", "--interval", bad_val, "--json"], expect_ok=False)
        assert res.payload["code"] == "INVALID_ARGUMENT"
        assert not e2e_env.daemon_path.is_file()


def test_t2_f10_04_daemon_survives_transient_drive_500_error(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_t2_f10_4", files={"a.py": "1\n"})
    e2e_env.cli(["projects", "add", "--name", "projD500", "--path", str(repo), "--json"])
    proj_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projD500"])
    applied_id = e2e_env.fake_drive.state.ensure_path(["antigravity-sync", "projD500", "applied"])
    e2e_env.fake_drive.state.inject_error("/drive/v3/files", 500, method="GET", count=1)

    start_res = e2e_env.cli(["daemon", "start", "--interval", "1", "--json"])
    pid = start_res.payload["data"]["pid"]

    deadline = time.monotonic() + 6.0
    while time.monotonic() < deadline and e2e_env.fake_drive.state.faults:
        time.sleep(0.2)
    assert not e2e_env.fake_drive.state.faults, "Daemon never hit injected 500 fault"

    # Seed a valid return bundle after the 500 fault to prove subsequent poll recovers
    ret_zip, _ = create_gemini_return_bundle_zip(
        repo, e2e_env.root / "ret_d500.zip", commits=[({"a.py": "2_recovered\n"}, "recovered")]
    )
    fid = e2e_env.fake_drive.state.seed_file(
        "projD500-from-gemini-20261205-100000.zip", ret_zip.read_bytes(), parent_id=proj_id
    )
    rec_deadline = time.monotonic() + 8.0
    recovered = False
    while time.monotonic() < rec_deadline:
        if e2e_env.fake_drive.state.get_file(fid)["parents"] == [applied_id]:
            recovered = True
            break
        time.sleep(0.25)
    assert recovered is True, "Daemon did not recover on subsequent poll after 500 fault"

    st_res = e2e_env.cli(["daemon", "status", "--json"])
    assert st_res.payload["data"]["running"] is True
    assert st_res.payload["data"]["pid"] == pid


def test_t2_f10_05_daemon_survives_parent_cli_exit_until_stop(e2e_env) -> None:
    start_res = e2e_env.cli(["daemon", "start", "--interval", "1", "--json"])
    pid = start_res.payload["data"]["pid"]
    time.sleep(1.5)
    st_res = e2e_env.cli(["daemon", "status", "--json"])
    assert st_res.payload["data"]["running"] is True
    assert st_res.payload["data"]["pid"] == pid
    e2e_env.cli(["daemon", "stop", "--json"])


# ===========================================================================
# F11 — 零交互 --json CLI 契约 (5 Tests)
# ===========================================================================


def test_t2_f11_01_unknown_subcommand_and_missing_args_emit_json_error(e2e_env) -> None:
    r1 = e2e_env.cli(["nonexistent-cmd", "--json"], expect_ok=False)
    assert r1.payload["ok"] is False
    r2 = e2e_env.cli(["projects", "add", "--json"], expect_ok=False)
    assert r2.payload["ok"] is False


def test_t2_f11_02_missing_json_flag_or_unknown_flag_non_hanging_deterministic(e2e_env) -> None:
    r1 = e2e_env.cli(["status"], expect_ok=None, enforce_envelope=False)
    assert r1.elapsed_ms < 10_000
    assert "Traceback" not in r1.stderr_text
    assert r1.stdout_text.strip() or r1.stderr_text.strip()
    if r1.returncode == 0:
        assert r1.stdout_text.strip()
    if r1.stdout_text.strip().startswith("{"):
        parsed = json.loads(r1.stdout_text.strip())
        assert isinstance(parsed, dict)
        assert isinstance(parsed.get("ok"), bool)

    r2 = e2e_env.cli(["status", "--unknown-flag", "--json"], expect_ok=False)
    assert r2.payload["ok"] is False
    assert r2.payload["code"] in ("INVALID_ARGS", "INVALID_ARGUMENT", "UNKNOWN_ARGUMENT")
    msg = r2.payload["message"].lower()
    assert "--unknown-flag" in msg or "unknown" in msg or "unrecognized" in msg or "参数" in msg


def test_t2_f11_03_git_terminal_prompt_disabled_with_closed_stdin(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "repo_t2_f11_3")
    run_git(repo, "remote", "add", "origin", "https://example.invalid/private.git")
    e2e_env.cli(["projects", "add", "--name", "p_prompt", "--path", str(repo), "--json"])
    res = e2e_env.cli(["push", "--project", "p_prompt", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert res.payload["ok"] is True


def test_t2_f11_04_drive_500_keeps_stdout_single_json_and_stderr_redacted(e2e_env) -> None:
    acc_tok = "ya29.a0AfHttp500SecretToken"
    e2e_env.write_rclone_conf(access_token=acc_tok, refresh_token="1//0gHttp500Refresh")
    e2e_env.fake_drive.state.inject_error("/drive/v3/files", 500, method="GET", count=10)
    repo = init_git_repo(e2e_env.root / "repo_t2_f11_4")
    e2e_env.cli(["projects", "add", "--name", "p_500", "--path", str(repo), "--json"])

    res = e2e_env.cli(
        ["push", "--project", "p_500", "--json"],
        expect_ok=False,
        timeout_ms=MAX_CLI_TIMEOUT_MS,
        forbidden_secrets=(acc_tok, "1//0gHttp500Refresh"),
    )
    assert len(res.stdout_text.strip().splitlines()) == 1
    assert res.payload["ok"] is False


def test_t2_f11_05_unicode_spaces_and_quotes_in_paths_and_notes(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "项目 空格 (v1)")
    e2e_env.cli(["projects", "add", "--name", "u_space", "--path", str(repo), "--json"])
    res = e2e_env.cli(
        ["push", "--project", "u_space", "--note", "测试 '引号' & 中文", "--json"],
        timeout_ms=MAX_CLI_TIMEOUT_MS,
    )
    assert res.payload["ok"] is True


# ===========================================================================
# F12 — JSON CLI 契约兼容与输出预算校验 (5 Tests)
# ===========================================================================


def test_t2_f12_01_large_repo_500_commits_2000_files_within_stdout_budget(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "large_repo", files={"base.txt": "0\n"})
    # Fast git fast-import stream for 500 commits & 2,000 files (<1s)
    stream_lines = []
    for f_idx in range(2000):
        content = f"file {f_idx}\n"
        if f_idx == 0:
            stream_lines.append("commit refs/heads/main\n")
            stream_lines.append("committer E2E <e2e@example.com> 1700000000 +0000\n")
            stream_lines.append("data 10\nbulk files\n")
            stream_lines.append("from refs/heads/main^0\n")
        stream_lines.append(f"M 100644 inline dir_{f_idx // 50}/f_{f_idx}.txt\n")
        stream_lines.append(f"data {len(content)}\n{content}")
    for c_idx in range(1, 500):
        msg = f"commit {c_idx}\n"
        body = f"v={c_idx}\n"
        stream_lines.append("commit refs/heads/main\n")
        stream_lines.append(f"committer E2E <e2e@example.com> {1700000000 + c_idx} +0000\n")
        stream_lines.append(f"data {len(msg)}\n{msg}")
        stream_lines.append("M 100644 inline base.txt\n")
        stream_lines.append(f"data {len(body)}\n{body}")

    subprocess.run(
        ["git", "fast-import", "--quiet"],
        cwd=str(repo),
        input="".join(stream_lines).encode("utf-8"),
        check=True,
    )
    run_git(repo, "checkout", "-f", "main")

    e2e_env.cli(["projects", "add", "--name", "big_proj", "--path", str(repo), "--json"])
    push_res = e2e_env.cli(["push", "--project", "big_proj", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert len(push_res.stdout_bytes) <= DEFAULT_CLI_MAX_BYTES
    st_res = e2e_env.cli(["status", "--json"])
    assert len(st_res.stdout_bytes) <= DEFAULT_CLI_MAX_BYTES


def test_t2_f12_02_large_repo_stderr_logs_stay_within_budget(e2e_env) -> None:
    draft = init_non_git_dir(
        e2e_env.root / "large_draft",
        {f"sub_{i // 50}/file_{i}.txt": f"d{i}\n" for i in range(600)},
    )
    e2e_env.cli(["projects", "add", "--name", "big_draft", "--path", str(draft), "--json"])
    res = e2e_env.cli(["push", "--project", "big_draft", "--json"], timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert len(res.stderr_bytes) <= DEFAULT_CLI_MAX_BYTES


def test_t2_f12_03_business_errors_preserve_json_for_cli_non_zero_exit(e2e_env) -> None:
    r1 = e2e_env.cli(["projects", "remove", "--name", "no_such_proj", "--json"], expect_ok=False)
    assert r1.payload["code"] == "PROJECT_NOT_FOUND"
    assert r1.payload["message"]

    draft = init_non_git_dir(e2e_env.root / "sec_draft", {"priv.key": "secret"})
    e2e_env.cli(["projects", "add", "--name", "sec_p", "--path", str(draft), "--json"])
    r2 = e2e_env.cli(["push", "--project", "sec_p", "--json"], expect_ok=False, timeout_ms=MAX_CLI_TIMEOUT_MS)
    assert r2.payload["code"] == "SECRET_DETECTED"
    assert r2.payload["message"]


def test_t2_f12_04_non_utf8_codepage_env_still_emits_valid_utf8_json(e2e_env) -> None:
    repo = init_git_repo(e2e_env.root / "cp_repo")
    e2e_env.cli(["projects", "add", "--name", "中文编码", "--path", str(repo), "--json"])
    env_cp = e2e_env.env.copy()
    env_cp.pop("PYTHONUTF8", None)
    env_cp["PYTHONIOENCODING"] = ""
    res = run_cli(
        ["status", "--json"],
        data_dir=e2e_env.data_dir,
        env=env_cp,
        cwd=e2e_env.root,
    )
    assert res.payload["data"]["projects"][0]["name"] == "中文编码"


def test_t2_f12_05_error_envelope_strict_fields(e2e_env) -> None:
    res = e2e_env.cli(["projects", "remove", "--name", "nonexistent", "--json"], expect_ok=False)
    assert res.payload is not None
    assert res.payload["ok"] is False
    assert res.payload["code"] == "PROJECT_NOT_FOUND"
    assert isinstance(res.payload.get("message"), str) and res.payload["message"]
