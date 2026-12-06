"""Unit tests for antigravity_chrome_sync.daemon."""

from __future__ import annotations

import os
import time
from pathlib import Path

from antigravity_chrome_sync.config_store import load_daemon_status, save_config, save_daemon_status
from antigravity_chrome_sync.daemon import (
    get_daemon_status,
    is_pid_alive,
    run_daemon_loop,
    start_daemon,
    stop_daemon,
)
from antigravity_chrome_sync.models import Config, DaemonConfig, DaemonStatus


def test_is_pid_alive_current_and_nonexistent() -> None:
    assert is_pid_alive(os.getpid()) is True
    assert is_pid_alive(0) is False
    assert is_pid_alive(-1) is False
    assert is_pid_alive(999_999_991) is False


def test_daemon_detached_start_idempotent_status_and_stop(tmp_path: Path) -> None:
    data_dir = tmp_path / "runtime"
    data_dir.mkdir()
    save_config(data_dir / "config.json", Config(daemon=DaemonConfig(poll_interval_sec=30)))

    spawned_pid = 0
    try:
        started = start_daemon(data_dir, interval_sec=30)
        assert started["running"] is True
        assert started["started"] is True
        assert started["already_running"] is False
        spawned_pid = int(started["pid"])
        assert spawned_pid > 0
        assert is_pid_alive(spawned_pid) is True

        # Wait briefly for first poll heartbeat
        deadline = time.monotonic() + 3.0
        status = get_daemon_status(data_dir)
        while time.monotonic() < deadline and not status["last_poll_at"]:
            time.sleep(0.05)
            status = get_daemon_status(data_dir)
        assert status["running"] is True
        assert status["pid"] == spawned_pid
        assert status["last_heartbeat_at"] != ""

        # Idempotent second start returns same PID
        again = start_daemon(data_dir, interval_sec=30)
        assert again["running"] is True
        assert again["already_running"] is True
        assert again["started"] is False
        assert again["pid"] == spawned_pid

        # Graceful stop
        stopped = stop_daemon(data_dir, timeout_sec=5.0)
        assert stopped["running"] is False
        assert stopped["stopped"] is True
        assert stopped["already_stopped"] is False
        assert is_pid_alive(spawned_pid) is False

        # Status after stop & idempotent second stop
        post_status = get_daemon_status(data_dir)
        assert post_status["running"] is False
        assert post_status["pid"] == 0

        stopped_again = stop_daemon(data_dir, timeout_sec=2.0)
        assert stopped_again["running"] is False
        assert stopped_again["already_stopped"] is True
        assert stopped_again["stopped"] is False
    finally:
        if spawned_pid and is_pid_alive(spawned_pid):
            stop_daemon(data_dir, timeout_sec=3.0)
        if spawned_pid:
            assert is_pid_alive(spawned_pid) is False


def test_stale_pid_detection_and_replacement(tmp_path: Path) -> None:
    data_dir = tmp_path / "runtime_stale"
    data_dir.mkdir()
    save_config(data_dir / "config.json", Config(daemon=DaemonConfig(poll_interval_sec=30)))
    save_daemon_status(
        data_dir / "daemon.json",
        DaemonStatus(pid=999_999_992, started_at="2026-12-05T00:00:00Z"),
    )

    status = get_daemon_status(data_dir)
    assert status["running"] is False
    assert status["pid"] == 0
    assert status["stale_pid_cleared"] is True
    assert load_daemon_status(data_dir / "daemon.json").pid == 0

    # Re-seed stale PID and verify start_daemon cleans and launches cleanly
    save_daemon_status(
        data_dir / "daemon.json",
        DaemonStatus(pid=999_999_992, started_at="2026-12-05T00:00:00Z"),
    )
    spawned_pid = 0
    try:
        started = start_daemon(data_dir, interval_sec=30)
        assert started["running"] is True
        assert started["stale_cleaned"] is True
        spawned_pid = int(started["pid"])
        assert spawned_pid != 999_999_992
        assert is_pid_alive(spawned_pid) is True
    finally:
        stop_daemon(data_dir, timeout_sec=5.0)
        if spawned_pid:
            assert is_pid_alive(spawned_pid) is False


def test_run_daemon_loop_records_poll_and_survives_errors(tmp_path: Path) -> None:
    data_dir = tmp_path / "runtime_loop"
    data_dir.mkdir()
    save_config(data_dir / "config.json", Config(daemon=DaemonConfig(poll_interval_sec=1)))

    calls: list[int] = []

    def flaky_pull() -> dict[str, str]:
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("Transient error with sk-secret1234567890abcdef")
        return {"ok": "yes"}

    rc = run_daemon_loop(
        data_dir=data_dir,
        interval_sec=1,
        pull_fn=flaky_pull,
        max_iterations=2,
        sleep_slice_sec=0.05,
    )
    assert rc == 0
    assert len(calls) == 2

    final_st = load_daemon_status(data_dir / "daemon.json")
    assert final_st.pid == 0
    assert final_st.last_poll_at != ""
    assert final_st.last_error == ""  # 2nd iteration succeeded and cleared error
    assert (data_dir / "daemon.json").is_file()
