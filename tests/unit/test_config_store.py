"""Unit tests for antigravity_chrome_sync.models and antigravity_chrome_sync.config_store."""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path

import pytest

from antigravity_chrome_sync.config_store import (
    ConfigStoreError,
    apply_lease_event,
    atomic_write_json,
    default_config,
    is_bundle_applied,
    load_config,
    load_daemon_status,
    load_state,
    record_applied_bundle,
    resolve_config_path,
    resolve_data_dir,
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
    missing_cfg = tmp_path / "missing" / "config.json"
    cfg = load_config(missing_cfg, repo_root=repo)

    expected_exe_name = "rclone.exe" if os.name == "nt" else "rclone"
    assert cfg.rclone_exe == str(repo.resolve() / "bin" / expected_exe_name)
    assert cfg.rclone_conf == str(repo.resolve() / ".secrets" / "rclone.conf")
    assert cfg.remote_name == "gdrive_master"
    assert cfg.proxy_url == ""
    assert cfg.oauth_client == OAuthClientConfig()

    # Partial legacy JSON with missing optional sections and unknown extra fields
    partial_path = tmp_path / "partial.json"
    partial_path.write_text(
        json.dumps({"remote_name": "custom_remote", "unknown_future_field": 123}),
        encoding="utf-8",
    )
    loaded_partial = load_config(partial_path, repo_root=repo)
    assert loaded_partial.remote_name == "custom_remote"
    assert loaded_partial.rclone_exe == str(repo.resolve() / "bin" / expected_exe_name)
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
