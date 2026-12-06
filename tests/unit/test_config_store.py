"""Unit tests for antigravity_chrome_sync.models and antigravity_chrome_sync.config_store."""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path

import pytest

import antigravity_chrome_sync.config_store as config_store_mod
from antigravity_chrome_sync.config_store import (
    ConfigStoreError,
    apply_lease_event,
    atomic_write_json,
    atomic_write_private_text,
    collect_known_secrets,
    daemon_lock,
    default_config,
    detect_source_root,
    is_bundle_applied,
    load_config,
    load_daemon_status,
    load_json_dict,
    load_state,
    rclone_conf_lock,
    record_applied_bundle,
    resolve_config_path,
    resolve_data_dir,
    resolve_default_rclone_conf,
    resolve_default_rclone_exe,
    resolve_repo_root,
    resolve_user_app_dir,
    save_config,
    save_daemon_status,
    save_state,
    sha256_file,
    transition_lease,
)
from antigravity_chrome_sync.models import (
    AccountConfig,
    AppState,
    CliResult,
    Config,
    DaemonConfig,
    DaemonStatus,
    ErrorCode,
    LeaseState,
    OAuthClientConfig,
    PendingWorktree,
    ProjectConfig,
    ProjectRuntimeState,
    SecurityFinding,
    StderrLogger,
    TokenHealth,
    WorktreeSummary,
    redact_secrets,
)


def test_resolve_data_dir_and_config_path_precedence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = tmp_path / "repo"
    cli_dir = tmp_path / "cli_data"
    env_dir = tmp_path / "env_data"

    monkeypatch.setenv("HANDOFF_DATA_DIR", str(env_dir))
    assert resolve_data_dir(cli_dir, repo_root=repo) == cli_dir.resolve()
    assert resolve_data_dir(None, repo_root=repo) == env_dir.resolve()

    monkeypatch.delenv("HANDOFF_DATA_DIR", raising=False)
    assert resolve_data_dir(None, repo_root=repo) == (repo.resolve() / ".runtime")

    explicit_cfg = tmp_path / "custom" / "my.json"
    assert resolve_config_path(explicit_cfg, data_dir=cli_dir, repo_root=repo) == explicit_cfg.resolve()
    assert resolve_config_path(None, data_dir=cli_dir, repo_root=repo) == cli_dir.resolve() / "config.json"


def test_load_config_defaults_and_backward_compatibility(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import shutil as _shutil

    monkeypatch.setattr(_shutil, "which", lambda _name: None)
    repo = tmp_path / "repo"
    expected_exe_name = "rclone.exe" if os.name == "nt" else "rclone"

    # When config lives inside repo/.runtime/config.json, rclone_conf uses repo/.secrets/rclone.conf
    # and missing bundled binary falls back cleanly to bare exe_name rather than non-existent bin/ path.
    repo_missing_cfg = repo / ".runtime" / "config.json"
    cfg = load_config(repo_missing_cfg, repo_root=repo)
    assert cfg.rclone_exe == expected_exe_name
    assert cfg.rclone_conf == str(repo.resolve() / ".secrets" / "rclone.conf")
    assert cfg.remote_name == "gdrive_master"
    assert cfg.proxy_url == ""
    assert cfg.oauth_client == OAuthClientConfig()

    # Custom data-dir config path resolves rclone_conf inside <custom_data_dir>/secrets/rclone.conf
    custom_missing_cfg = tmp_path / "missing" / "config.json"
    custom_cfg = load_config(custom_missing_cfg, repo_root=repo)
    assert custom_cfg.rclone_exe == expected_exe_name
    assert custom_cfg.rclone_conf == str((tmp_path / "missing").resolve() / "secrets" / "rclone.conf")

    # When bundled bin/<exe> actually exists in repo, it takes precedence
    bundled_bin = repo / "bin" / expected_exe_name
    bundled_bin.parent.mkdir(parents=True, exist_ok=True)
    bundled_bin.write_bytes(b"stub")

    # Partial legacy JSON with missing optional sections and unknown extra fields
    partial_path = repo / ".runtime" / "partial.json"
    partial_path.parent.mkdir(parents=True, exist_ok=True)
    partial_path.write_text(
        json.dumps({"remote_name": "custom_remote", "unknown_future_field": 123}),
        encoding="utf-8",
    )
    loaded_partial = load_config(partial_path, repo_root=repo)
    assert loaded_partial.remote_name == "custom_remote"
    assert loaded_partial.rclone_exe == str(bundled_bin.resolve())
    assert loaded_partial.rclone_conf == str(repo.resolve() / ".secrets" / "rclone.conf")
    assert loaded_partial.daemon.poll_interval_sec == 30
    assert loaded_partial.oauth_client == OAuthClientConfig()


def test_config_state_daemon_round_trip(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cfg = default_config(repo)
    cfg.oauth_client = OAuthClientConfig(client_id="cid-123", client_secret="csec-456")
    cfg.accounts.append(AccountConfig(email="sub1@example.com", permission_id="perm-1"))
    cfg.projects.append(
        ProjectConfig(
            name="中文项目",
            path=str(tmp_path / "proj"),
            trigger_mode="post-commit",
            extra_excludes=["*.log"],
        )
    )
    cfg.daemon = DaemonConfig(poll_interval_sec=45)

    cfg_path = tmp_path / "rt" / "config.json"
    save_config(cfg_path, cfg)
    reloaded_cfg = load_config(cfg_path, repo_root=repo)
    assert reloaded_cfg == cfg
    assert reloaded_cfg.get_account("SUB1@EXAMPLE.COM") is not None
    assert reloaded_cfg.get_project("中文项目") is not None

    state = AppState(
        applied_file_ids=["fid-1"],
        applied_hashes=["abc123"],
        projects={
            "中文项目": ProjectRuntimeState(
                lease_state=LeaseState.PENDING_REVIEW,
                last_push_at="2026-12-05T10:00:00Z",
                pending_worktrees=[
                    PendingWorktree(
                        id="wt-1",
                        path=str(tmp_path / "wt1"),
                        branch="gemini-return-1",
                        source_branch="main",
                        base_commit="deadbeef",
                        bundle_file_id="fid-2",
                        bundle_name="ret.zip",
                        created_at="2026-12-05T10:05:00Z",
                        via_orca=True,
                        mode="git-bundle",
                        summary=WorktreeSummary(files_changed=2, insertions=10, deletions=3, commits=["c1"]),
                    )
                ],
            )
        },
        token_health=TokenHealth(valid=True, checked_at="2026-12-05T10:00:00Z", error=""),
    )
    state_path = tmp_path / "rt" / "state.json"
    save_state(state_path, state)
    assert load_state(state_path) == state

    daemon = DaemonStatus(pid=4321, started_at="2026-12-05T10:00:00Z", last_heartbeat_at="2026-12-05T10:01:00Z")
    daemon_path = tmp_path / "rt" / "daemon.json"
    save_daemon_status(daemon_path, daemon)
    assert load_daemon_status(daemon_path) == daemon


def test_atomic_write_json_creates_dirs_and_retries_windows_locks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / "nested" / "dir" / "data.json"
    atomic_write_json(target, {"project": "中文测试", "ok": True})
    assert json.loads(target.read_text(encoding="utf-8")) == {"project": "中文测试", "ok": True}
    assert list(target.parent.glob("*.tmp-*")) == []

    real_replace = os.replace
    attempts = {"count": 0}

    def flaky_replace(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        attempts["count"] += 1
        if attempts["count"] <= 2:
            raise PermissionError("WinError 32 simulated lock")
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", flaky_replace)
    atomic_write_json(target, {"attempt": 3}, retries=4, delay=0.001)
    assert attempts["count"] == 3
    assert json.loads(target.read_text(encoding="utf-8")) == {"attempt": 3}

    def always_fail(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        raise PermissionError("persistent lock")

    monkeypatch.setattr(os, "replace", always_fail)
    with pytest.raises(PermissionError):
        atomic_write_json(target, {"fail": True}, retries=2, delay=0.001)
    assert list(target.parent.glob("*.tmp-*")) == []


def test_dedup_sha256_and_applied_tracking(tmp_path: Path) -> None:
    sample = tmp_path / "capsule.zip"
    payload = b"hello-bundle-content" * 100
    sample.write_bytes(payload)
    expected = hashlib.sha256(payload).hexdigest()
    assert sha256_file(sample) == expected

    state = AppState()
    assert not is_bundle_applied(state, file_id="fid-1", content_hash=expected)

    record_applied_bundle(state, file_id="fid-1", content_hash=expected, max_entries=3)
    assert is_bundle_applied(state, file_id="fid-1")
    assert is_bundle_applied(state, content_hash=expected)
    assert is_bundle_applied(state, file_id="other", content_hash=expected)

    for idx in range(5):
        record_applied_bundle(state, file_id=f"id-{idx}", content_hash=f"hash-{idx}", max_entries=3)
    assert state.applied_file_ids == ["id-2", "id-3", "id-4"]
    assert state.applied_hashes == ["hash-2", "hash-3", "hash-4"]


def test_lease_state_machine_transitions_and_events() -> None:
    proj = ProjectRuntimeState()
    assert proj.lease_state == LeaseState.LOCAL_ACTIVE

    with pytest.raises(ConfigStoreError) as exc_info:
        transition_lease(proj, LeaseState.DIVERGED)
    assert exc_info.value.code == ErrorCode.LEASE_CONFLICT

    assert apply_lease_event(proj, "push") == LeaseState.CLOUD_IN_PROGRESS
    assert apply_lease_event(proj, "pull") == LeaseState.PENDING_REVIEW

    wt1 = PendingWorktree(id="1", path="w1", branch="b1")
    wt2 = PendingWorktree(id="2", path="w2", branch="b2")
    proj.pending_worktrees = [wt1, wt2]
    proj.pending_worktrees.pop(0)
    assert apply_lease_event(proj, "worktree_resolved") == LeaseState.PENDING_REVIEW

    proj.pending_worktrees.pop(0)
    assert apply_lease_event(proj, "worktree_resolved") == LeaseState.LOCAL_ACTIVE

    apply_lease_event(proj, "push")
    assert apply_lease_event(proj, "local_commit") == LeaseState.DIVERGED
    assert apply_lease_event(proj, "pull") == LeaseState.DIVERGED
    assert apply_lease_event(proj, "reset") == LeaseState.LOCAL_ACTIVE


def test_cli_result_and_stderr_logger_redaction() -> None:
    ok_res = CliResult.success("status", data={"count": 1}, warnings=["warn"])
    assert ok_res.to_dict() == {"ok": True, "command": "status", "data": {"count": 1}, "warnings": ["warn"]}
    assert json.loads(ok_res.to_json()) == ok_res.to_dict()

    err_res = CliResult.failure("push", ErrorCode.SECURITY_BLOCKED, "blocked", details={"files": 2})
    assert err_res.to_dict() == {
        "ok": False,
        "command": "push",
        "code": "SECURITY_BLOCKED",
        "message": "blocked",
        "details": {"files": 2},
    }

    buf = io.StringIO()
    logger = StderrLogger(component="test", stream=buf, extra_secrets=["super_custom_secret_99"])
    raw_secret_msg = (
        "g=AIzaSyDummyKey123456789012345 "
        "o=ya29.a0AfH6SMDummyTokenValue12345 "
        "s=sk-proj-1234567890abcdef123456 "
        "gh=ghp_1234567890abcdefghij123456 "
        'json={"refresh_token": "1//0gDummyRefreshToken12345"} '
        "custom=super_custom_secret_99 "
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
    )
    logger.log("push", status="ok", duration_ms=12.345, retries=1, message=raw_secret_msg)

    with pytest.raises(RuntimeError):
        with logger.timed_step("failing_step", message="step"):
            raise RuntimeError("boom super_custom_secret_99")

    lines = [json.loads(line) for line in buf.getvalue().splitlines() if line.strip()]
    assert len(lines) == 2
    first, second = lines
    assert first["step"] == "push"
    assert first["status"] == "ok"
    assert first["duration_ms"] == 12.35
    assert first["retries"] == 1
    for sensitive in (
        "AIzaSyDummyKey123456789012345",
        "ya29.a0AfH6SMDummyTokenValue12345",
        "sk-proj-1234567890abcdef123456",
        "ghp_1234567890abcdefghij123456",
        "1//0gDummyRefreshToken12345",
        "super_custom_secret_99",
        "MIIEpAIBAAKCAQEA",
    ):
        assert sensitive not in first["message"]
        assert sensitive not in second["message"]
    assert second["status"] == "error"
    assert second["level"] == "ERROR"


def test_stderr_logger_redacts_sensitive_keys_in_extra() -> None:
    buf = io.StringIO()
    logger = StderrLogger(component="test", stream=buf)
    logger.log(
        "oauth_probe",
        message="probe",
        extra={
            "refresh_token": "1//04extraRawTokenVal",
            "access_token": "rawAccessVal",
            "Client_Secret": "GOCSPX-extraRawSecret",
            "api_key": "rawApiKeyVal",
            "PASSWORD": "rawPasswordVal",
            "token": "rawGenericToken",
            "secret": "rawGenericSecret",
            "Authorization": "CustomScheme rawAuthHeader",
            "x-api-key": "rawHeaderKey",
            "empty_secret": "",
            "credentials": {"user": "alice", "nested_secret": "rawNestedVal"},
            "headers": {"Authorization": "Bearer nestedAuth", "Content-Type": "application/json"},
            "token_health": {"valid": True, "checked_at": "2026-12-05T10:00:00Z"},
        },
    )

    record = json.loads(buf.getvalue().strip())
    extra = record["extra"]
    for key in (
        "refresh_token",
        "access_token",
        "Client_Secret",
        "api_key",
        "PASSWORD",
        "token",
        "secret",
        "Authorization",
        "x-api-key",
    ):
        assert extra[key] == "***REDACTED***"

    assert extra["empty_secret"] == ""
    assert extra["credentials"] == {"user": "***REDACTED***", "nested_secret": "***REDACTED***"}
    assert extra["headers"] == {"Authorization": "***REDACTED***", "Content-Type": "application/json"}
    assert extra["token_health"] == {"valid": True, "checked_at": "2026-12-05T10:00:00Z"}

    serialized = buf.getvalue()
    for raw_val in (
        "1//04extraRawTokenVal",
        "rawAccessVal",
        "GOCSPX-extraRawSecret",
        "rawApiKeyVal",
        "rawPasswordVal",
        "rawGenericToken",
        "rawGenericSecret",
        "rawAuthHeader",
        "rawHeaderKey",
        "rawNestedVal",
        "nestedAuth",
    ):
        assert raw_val not in serialized


def test_malformed_numeric_fields_fallback_in_summary_and_finding(tmp_path: Path) -> None:
    summary = WorktreeSummary.from_dict({
        "files_changed": "not_an_int",
        "insertions": ["bad"],
        "deletions": "7",
        "commits": ["abc123"],
    })
    assert summary.files_changed == 0
    assert summary.insertions == 0
    assert summary.deletions == 7
    assert summary.commits == ["abc123"]

    finding_bad = SecurityFinding.from_dict({"path": "a.py", "rule": "r", "reason": "x", "line": "abc"})
    assert finding_bad.line is None

    finding_empty = SecurityFinding.from_dict({"path": "a.py", "rule": "r", "reason": "x", "line": ""})
    assert finding_empty.line is None

    finding_ok = SecurityFinding.from_dict({"path": "a.py", "rule": "r", "reason": "x", "line": "42"})
    assert finding_ok.line == 42

    state_path = tmp_path / "corrupt_summary_state.json"
    state_path.write_text(
        json.dumps({
            "version": 1,
            "projects": {
                "proj": {
                    "pending_worktrees": [
                        {"id": "1", "path": "w1", "branch": "b1", "summary": {"files_changed": "bad"}}
                    ]
                }
            },
        }),
        encoding="utf-8",
    )
    loaded = load_state(state_path)
    assert loaded.projects["proj"].pending_worktrees[0].summary.files_changed == 0


def test_mutate_state_concurrent_processes_preserve_all_updates(tmp_path: Path) -> None:
    import subprocess
    import sys

    state_path = tmp_path / "rt" / "state.json"
    src_dir = Path(__file__).resolve().parents[2] / "src"

    worker_script = "\n".join(
        [
            "import sys",
            "from pathlib import Path",
            "from antigravity_chrome_sync.config_store import mutate_state, record_applied_bundle",
            "from antigravity_chrome_sync.models import LeaseState",
            "sp = Path(sys.argv[1])",
            "idx = int(sys.argv[2])",
            "def _mut(st):",
            "    ps = st.get_or_create_project(f'p_{idx}')",
            "    ps.lease_state = LeaseState.CLOUD_IN_PROGRESS",
            "    ps.last_push_commit = f'commit_{idx}'",
            "    record_applied_bundle(st, file_id=f'fid_{idx}', content_hash=f'hash_{idx}')",
            "mutate_state(sp, _mut)",
        ]
    )

    env = os.environ.copy()
    env["PYTHONPATH"] = str(src_dir)

    procs = [
        subprocess.Popen(
            [sys.executable, "-c", worker_script, str(state_path), str(idx)],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        for idx in range(8)
    ]

    for proc in procs:
        out, err = proc.communicate(timeout=30)
        assert proc.returncode == 0, f"Worker failed: {out!r} {err!r}"

    final_state = load_state(state_path)
    for idx in range(8):
        assert f"p_{idx}" in final_state.projects
        assert final_state.projects[f"p_{idx}"].last_push_commit == f"commit_{idx}"
        assert f"fid_{idx}" in final_state.applied_file_ids
        assert f"hash_{idx}" in final_state.applied_hashes


def test_mutate_state_high_contention_same_project_8_processes(tmp_path: Path) -> None:
    import subprocess
    import sys

    state_path = tmp_path / "rt" / "contended_state.json"
    src_dir = Path(__file__).resolve().parents[2] / "src"

    worker_script = "\n".join(
        [
            "import sys",
            "from pathlib import Path",
            "from antigravity_chrome_sync.config_store import mutate_state, record_applied_bundle",
            "sp = Path(sys.argv[1])",
            "idx = int(sys.argv[2])",
            "for step in range(4):",
            "    def _mut(st, step=step):",
            "        ps = st.get_or_create_project('shared')",
            "        ps.last_push_note = f'w{idx}_s{step}'",
            "        record_applied_bundle(st, file_id=f'fid_{idx}_{step}', content_hash=f'h_{idx}_{step}')",
            "    mutate_state(sp, _mut)",
        ]
    )

    env = os.environ.copy()
    env["PYTHONPATH"] = str(src_dir)

    procs = [
        subprocess.Popen(
            [sys.executable, "-c", worker_script, str(state_path), str(idx)],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        for idx in range(8)
    ]

    results = [proc.communicate(timeout=30) for proc in procs]
    for idx, (proc, (out, err)) in enumerate(zip(procs, results)):
        assert proc.returncode == 0, (
            f"Worker {idx} failed (rcs={[p.returncode for p in procs]}): "
            f"{out!r} {err.decode('utf-8', 'replace')}"
        )

    final_state = load_state(state_path)
    assert len(final_state.applied_file_ids) == 32
    assert len(final_state.applied_hashes) == 32


def test_simulated_site_packages_wheel_layout_and_data_dir_override(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import shutil as _shutil

    # Simulate installed wheel: .../venv/Lib/site-packages/antigravity_chrome_sync/config_store.py
    # where parent.parent.parent is .../venv/Lib (NOT a source checkout!)
    fake_venv_lib = tmp_path / "venv" / "Lib"
    fake_pkg_dir = fake_venv_lib / "site-packages" / "antigravity_chrome_sync"
    fake_pkg_dir.mkdir(parents=True)

    user_appdata = tmp_path / "appdata"
    monkeypatch.setenv("APPDATA", str(user_appdata))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(user_appdata))
    monkeypatch.delenv("ACSYNC_DATA_DIR", raising=False)
    monkeypatch.delenv("HANDOFF_DATA_DIR", raising=False)
    monkeypatch.setattr(_shutil, "which", lambda _name: None)
    monkeypatch.setattr(config_store_mod, "_PACKAGE_PARENT_ROOT", fake_venv_lib.resolve())

    expected_user_dir = resolve_user_app_dir()
    expected_exe = "rclone.exe" if os.name == "nt" else "rclone"

    assert detect_source_root() is None
    caller_repo_root = resolve_repo_root()
    assert caller_repo_root == fake_venv_lib.resolve()

    # Both repo_root=None and repo_root=resolve_repo_root() must avoid polluting venv/Lib!
    for rr in (None, caller_repo_root):
        assert resolve_data_dir(None, repo_root=rr) == expected_user_dir
        assert resolve_default_rclone_conf(repo_root=rr) == expected_user_dir / "secrets" / "rclone.conf"
        assert (
            resolve_default_rclone_conf(data_dir=expected_user_dir, repo_root=rr)
            == expected_user_dir / "secrets" / "rclone.conf"
        )
        assert resolve_default_rclone_exe(rr) == expected_exe

    # Custom --data-dir override in wheel mode AND in source checkout mode with .secrets/.runtime
    custom_data_dir = tmp_path / "custom_data"
    assert (
        resolve_default_rclone_conf(data_dir=custom_data_dir, repo_root=caller_repo_root)
        == custom_data_dir.resolve() / "secrets" / "rclone.conf"
    )

    fake_src_root = tmp_path / "src_checkout"
    (fake_src_root / "pyproject.toml").parent.mkdir(parents=True, exist_ok=True)
    (fake_src_root / "pyproject.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
    (fake_src_root / "src" / "antigravity_chrome_sync").mkdir(parents=True)
    (fake_src_root / ".secrets").mkdir()
    (fake_src_root / ".runtime").mkdir()
    monkeypatch.setattr(config_store_mod, "_PACKAGE_PARENT_ROOT", fake_src_root.resolve())

    assert detect_source_root() == fake_src_root.resolve()
    assert resolve_data_dir(None, repo_root=fake_src_root) == fake_src_root.resolve() / ".runtime"
    assert (
        resolve_default_rclone_conf(data_dir=fake_src_root / ".runtime", repo_root=fake_src_root)
        == fake_src_root.resolve() / ".secrets" / "rclone.conf"
    )
    # Explicit --data-dir MUST override source checkout .secrets/rclone.conf!
    assert (
        resolve_default_rclone_conf(data_dir=custom_data_dir, repo_root=fake_src_root)
        == custom_data_dir.resolve() / "secrets" / "rclone.conf"
    )


def test_atomic_write_private_text_and_locks_and_known_secrets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_file = tmp_path / "secrets" / "rclone.conf"
    atomic_write_private_text(secret_file, "[gdrive_master]\r\ntype = drive\r\n")
    raw_bytes = secret_file.read_bytes()
    assert b"\r\n" not in raw_bytes
    assert raw_bytes == b"[gdrive_master]\ntype = drive\n"
    assert list(secret_file.parent.glob("*.tmp-*")) == []

    # Re-entrant rclone_conf_lock and daemon_lock
    with rclone_conf_lock(secret_file):
        with rclone_conf_lock(secret_file):
            assert (secret_file.parent / ".rclone.conf.lock").exists()

    daemon_file = tmp_path / "rt" / "daemon.json"
    with daemon_lock(daemon_file):
        with daemon_lock(daemon_file):
            assert (daemon_file.parent / ".daemon.json.lock").exists()

    # Transient PermissionError retry in load_json_dict
    flaky_json = tmp_path / "flaky.json"
    flaky_json.write_text('{"ok": 1}', encoding="utf-8")
    real_read_text = Path.read_text
    calls = {"n": 0}

    def flaky_read_text(self: Path, *args, **kwargs) -> str:
        if self == flaky_json:
            calls["n"] += 1
            if calls["n"] <= 3:
                raise PermissionError("Simulated concurrent daemon replace")
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", flaky_read_text)
    assert load_json_dict(flaky_json) == {"ok": 1}
    assert calls["n"] == 4
    monkeypatch.setattr(Path, "read_text", real_read_text)

    # collect_known_secrets reads config.json and rclone.conf safely and tolerates corrupt files
    data_dir = tmp_path / "data"
    cfg_path = data_dir / "config.json"
    rclone_path = data_dir / "secrets" / "rclone.conf"
    atomic_write_private_text(
        rclone_path,
        "\n".join(
            [
                "[gdrive_master]",
                "type = drive",
                "client_secret = GOCSPX-RcloneSecretVal12345",
                'token = {"access_token":"ya29.AccessTok987654321","refresh_token":"1//0gRefreshTok987654321"}',
            ]
        ),
    )
    cfg = default_config(data_dir=data_dir)
    cfg.rclone_conf = str(rclone_path)
    cfg.proxy_url = "socks5h://proxyuser:ProxyPassSecret99@127.0.0.1:1080"
    cfg.oauth_client = OAuthClientConfig(client_id="cid", client_secret="GOCSPX-ConfigClientSecret88")
    save_config(cfg_path, cfg)

    collected = collect_known_secrets(cfg_path)
    for expected_secret in (
        "GOCSPX-ConfigClientSecret88",
        "ProxyPassSecret99",
        "GOCSPX-RcloneSecretVal12345",
        "ya29.AccessTok987654321",
        "1//0gRefreshTok987654321",
    ):
        assert expected_secret in collected

    # Malformed config.json must never raise in collect_known_secrets
    corrupt_cfg = tmp_path / "corrupt" / "config.json"
    corrupt_cfg.parent.mkdir(parents=True)
    corrupt_cfg.write_text("{not-valid-json", encoding="utf-8")
    assert isinstance(collect_known_secrets(corrupt_cfg), list)


def test_new_model_fields_and_redact_secrets_patterns(tmp_path: Path) -> None:
    proj = ProjectRuntimeState(
        lease_state=LeaseState.CLOUD_IN_PROGRESS,
        last_push_note="handoff note",
        last_push_worktree="E:/wt/feature-a",
    )
    proj_dict = proj.to_dict()
    assert proj_dict["last_push_note"] == "handoff note"
    assert proj_dict["last_push_worktree"] == "E:/wt/feature-a"
    assert ProjectRuntimeState.from_dict(proj_dict) == proj
    # Legacy dict without new fields defaults cleanly to ""
    legacy_proj = ProjectRuntimeState.from_dict({"lease_state": "local_active"})
    assert legacy_proj.last_push_note == ""
    assert legacy_proj.last_push_worktree == ""

    ds = DaemonStatus(
        pid=1234,
        started_at="2026-12-06T00:00:00Z",
        poll_interval_sec=15,
        create_time_ns=987654321012345,
    )
    ds_path = tmp_path / "daemon.json"
    save_daemon_status(ds_path, ds)
    loaded_ds = load_daemon_status(ds_path)
    assert loaded_ds == ds
    assert loaded_ds.poll_interval_sec == 15
    assert loaded_ds.create_time_ns == 987654321012345
    legacy_ds = DaemonStatus.from_dict({"pid": 99})
    assert legacy_ds.poll_interval_sec == 0
    assert legacy_ds.create_time_ns == 0

    sample = (
        "gocs=GOCSPX-AbCdEfGhIjKlMnOp1234 "
        "rt=1//0gStandaloneRefreshTokenAbcdef1234 "
        "p1=http://alice:myHttpPass123@127.0.0.1:7890 "
        "p2=socks5h://bob:mySocksPass456@proxy.example.com:1080 "
        "repr={'refresh_token': 'reprRefreshVal', 'client_secret': 'reprSecretVal', 'access_token': 'reprAccessVal'} "
        'safe_json={"proxy":"http://127.0.0.1:7890","email":"alice@example.com"}'
    )
    redacted = redact_secrets(sample)
    assert "GOCSPX-***REDACTED***" in redacted
    assert "1//***REDACTED***" in redacted
    assert "http://alice:***REDACTED***@127.0.0.1:7890" in redacted
    assert "socks5h://bob:***REDACTED***@proxy.example.com:1080" in redacted
    assert "'refresh_token': '***REDACTED***'" in redacted
    assert "'client_secret': '***REDACTED***'" in redacted
    assert "'access_token': '***REDACTED***'" in redacted
    # Non-credential proxy + adjacent email in JSON must remain intact
    assert '{"proxy":"http://127.0.0.1:7890","email":"alice@example.com"}' in redacted
    for leaked in (
        "AbCdEfGhIjKlMnOp1234",
        "0gStandaloneRefreshTokenAbcdef1234",
        "myHttpPass123",
        "mySocksPass456",
        "reprRefreshVal",
        "reprSecretVal",
        "reprAccessVal",
    ):
        assert leaked not in redacted
