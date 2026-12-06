"""Detached background polling daemon with Windows kernel32 liveness and graceful stop."""

from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Sequence

from antigravity_chrome_sync.config_store import (
    load_config,
    load_daemon_status,
    resolve_config_path,
    resolve_data_dir,
    resolve_repo_root,
    save_daemon_status,
)
from antigravity_chrome_sync.engine import HandoffEngine
from antigravity_chrome_sync.models import DaemonStatus, ErrorCode, StderrLogger, redact_secrets, utc_now_iso

_DETACHED_PROCESS = 0x00000008
_CREATE_NEW_PROCESS_GROUP = 0x00000200
_CREATE_NO_WINDOW = 0x08000000

_PROCESS_TERMINATE = 0x0001
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_SYNCHRONIZE = 0x00100000
_STILL_ACTIVE = 259
_ERROR_ACCESS_DENIED = 5
_WAIT_OBJECT_0 = 0
_WAIT_TIMEOUT = 0x00000102


class DaemonError(Exception):
    """Structured error raised by daemon lifecycle management."""

    def __init__(
        self,
        code: ErrorCode,
        message: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details: dict[str, Any] = dict(details) if details else {}


def _get_win32_kernel32() -> ctypes.WinDLL:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [
        ctypes.wintypes.DWORD,
        ctypes.wintypes.BOOL,
        ctypes.wintypes.DWORD,
    ]
    kernel32.OpenProcess.restype = ctypes.wintypes.HANDLE

    kernel32.GetExitCodeProcess.argtypes = [
        ctypes.wintypes.HANDLE,
        ctypes.POINTER(ctypes.wintypes.DWORD),
    ]
    kernel32.GetExitCodeProcess.restype = ctypes.wintypes.BOOL

    kernel32.WaitForSingleObject.argtypes = [
        ctypes.wintypes.HANDLE,
        ctypes.wintypes.DWORD,
    ]
    kernel32.WaitForSingleObject.restype = ctypes.wintypes.DWORD

    kernel32.TerminateProcess.argtypes = [
        ctypes.wintypes.HANDLE,
        ctypes.wintypes.UINT,
    ]
    kernel32.TerminateProcess.restype = ctypes.wintypes.BOOL

    kernel32.CloseHandle.argtypes = [ctypes.wintypes.HANDLE]
    kernel32.CloseHandle.restype = ctypes.wintypes.BOOL
    return kernel32


def is_pid_alive(pid: int) -> bool:
    """Return True if a process with ``pid`` is currently alive (Windows WinDLL or POSIX)."""
    if not isinstance(pid, int) or pid <= 0:
        return False

    if os.name == "nt":
        kernel32 = _get_win32_kernel32()
        handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return ctypes.get_last_error() == _ERROR_ACCESS_DENIED
        try:
            exit_code = ctypes.wintypes.DWORD(0)
            ok = kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
            if not ok:
                return False
            return exit_code.value == _STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)

    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _daemon_paths(
    data_dir: Path | str | None,
    *,
    config_path: Path | str | None = None,
    repo_root: Path | str | None = None,
) -> tuple[Path, Path, Path, Path, Path]:
    resolved_repo = resolve_repo_root(Path(repo_root) if repo_root else None)
    resolved_data = resolve_data_dir(data_dir, repo_root=resolved_repo)
    resolved_cfg = resolve_config_path(config_path, data_dir=resolved_data, repo_root=resolved_repo)
    daemon_json = resolved_data / "daemon.json"
    stop_file = resolved_data / "daemon.stop"
    stderr_log = resolved_data / "daemon.stderr.log"
    return resolved_repo, resolved_data, resolved_cfg, daemon_json, stop_file


def get_daemon_status(
    data_dir: Path | str | None = None,
    *,
    config_path: Path | str | None = None,
    repo_root: Path | str | None = None,
) -> dict[str, Any]:
    """Read daemon.json, detect and clear stale PIDs, and return current daemon status."""
    resolved_repo, resolved_data, resolved_cfg, daemon_json, _ = _daemon_paths(
        data_dir,
        config_path=config_path,
        repo_root=repo_root,
    )
    status = load_daemon_status(daemon_json)
    cfg = load_config(resolved_cfg, repo_root=resolved_repo)

    alive = is_pid_alive(status.pid) if status.pid > 0 else False
    stale_cleared = False
    if status.pid > 0 and not alive:
        status.pid = 0
        if daemon_json.exists():
            save_daemon_status(daemon_json, status)
        stale_cleared = True

    return {
        "running": alive,
        "pid": status.pid if alive else 0,
        "started_at": status.started_at,
        "last_heartbeat_at": status.last_heartbeat_at,
        "last_poll_at": status.last_poll_at,
        "last_error": status.last_error,
        "poll_interval_sec": cfg.daemon.poll_interval_sec,
        "data_dir": str(resolved_data),
        "daemon_file": str(daemon_json),
        "stderr_log": str(resolved_data / "daemon.stderr.log"),
        "stale_pid_cleared": stale_cleared,
    }


def start_daemon(
    data_dir: Path | str | None = None,
    *,
    config_path: Path | str | None = None,
    interval_sec: int | None = None,
    repo_root: Path | str | None = None,
    startup_timeout_sec: float = 4.0,
) -> dict[str, Any]:
    """Start the detached background polling daemon idempotently."""
    resolved_repo, resolved_data, resolved_cfg, daemon_json, stop_file = _daemon_paths(
        data_dir,
        config_path=config_path,
        repo_root=repo_root,
    )
    resolved_data.mkdir(parents=True, exist_ok=True)
    cfg = load_config(resolved_cfg, repo_root=resolved_repo)

    current = load_daemon_status(daemon_json)
    if current.pid > 0 and is_pid_alive(current.pid):
        return {
            "running": True,
            "started": False,
            "already_running": True,
            "stale_cleaned": False,
            "pid": current.pid,
            "started_at": current.started_at,
            "last_heartbeat_at": current.last_heartbeat_at,
            "last_poll_at": current.last_poll_at,
            "last_error": current.last_error,
            "poll_interval_sec": cfg.daemon.poll_interval_sec,
            "data_dir": str(resolved_data),
            "stderr_log": str(resolved_data / "daemon.stderr.log"),
        }

    stale_cleaned = current.pid > 0
    if stale_cleaned:
        current.pid = 0
        save_daemon_status(daemon_json, current)

    stop_file.unlink(missing_ok=True)

    effective_interval = (
        max(1, int(interval_sec)) if interval_sec is not None else max(1, int(cfg.daemon.poll_interval_sec))
    )

    cmd = [
        sys.executable,
        "-m",
        "antigravity_chrome_sync.daemon",
        "run",
        "--data-dir",
        str(resolved_data),
        "--config",
        str(resolved_cfg),
        "--repo-root",
        str(resolved_repo),
        "--interval",
        str(effective_interval),
    ]

    env = os.environ.copy()
    src_dir = str(Path(__file__).resolve().parent.parent)
    existing_pp = env.get("PYTHONPATH", "").strip()
    if existing_pp:
        parts = existing_pp.split(os.pathsep)
        if src_dir not in parts:
            env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing_pp}"
    else:
        env["PYTHONPATH"] = src_dir

    stderr_log = resolved_data / "daemon.stderr.log"
    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "close_fds": True,
        "env": env,
        "cwd": str(resolved_repo),
    }
    if os.name == "nt":
        # Avoid combining DETACHED_PROCESS with CREATE_NO_WINDOW: child MSYS2 git.exe
        # processes need a hidden console from CREATE_NO_WINDOW to avoid intermittent init failures.
        popen_kwargs["creationflags"] = _CREATE_NEW_PROCESS_GROUP | _CREATE_NO_WINDOW
    else:
        popen_kwargs["start_new_session"] = True

    err_fh = stderr_log.open("ab")
    try:
        proc = subprocess.Popen(cmd, stderr=err_fh, **popen_kwargs)
    finally:
        err_fh.close()

    deadline = time.monotonic() + max(0.5, startup_timeout_sec)
    confirmed_status: DaemonStatus | None = None
    while time.monotonic() < deadline:
        exit_rc = proc.poll()
        if exit_rc is not None:
            raise DaemonError(
                ErrorCode.IO_ERROR,
                f"Daemon process exited prematurely with code {exit_rc}",
                details={"pid": proc.pid, "returncode": exit_rc, "stderr_log": str(stderr_log)},
            )
        if daemon_json.exists():
            try:
                loaded = load_daemon_status(daemon_json)
                if loaded.pid == proc.pid:
                    confirmed_status = loaded
                    break
            except Exception:
                pass
        time.sleep(0.05)

    if confirmed_status is None:
        if not is_pid_alive(proc.pid):
            raise DaemonError(
                ErrorCode.IO_ERROR,
                "Daemon process failed to stay alive after launch",
                details={"pid": proc.pid, "stderr_log": str(stderr_log)},
            )
        now = utc_now_iso()
        confirmed_status = DaemonStatus(
            pid=proc.pid,
            started_at=now,
            last_heartbeat_at=now,
            last_poll_at="",
            last_error="",
        )
        save_daemon_status(daemon_json, confirmed_status)

    return {
        "running": True,
        "started": True,
        "already_running": False,
        "stale_cleaned": stale_cleaned,
        "pid": confirmed_status.pid,
        "started_at": confirmed_status.started_at,
        "last_heartbeat_at": confirmed_status.last_heartbeat_at,
        "last_poll_at": confirmed_status.last_poll_at,
        "last_error": confirmed_status.last_error,
        "poll_interval_sec": effective_interval,
        "data_dir": str(resolved_data),
        "stderr_log": str(stderr_log),
    }


def _wait_and_terminate_pid(pid: int, timeout_sec: float) -> bool:
    """Wait for ``pid`` to exit gracefully; terminate if timeout expires. Returns True if forced."""
    if os.name == "nt":
        kernel32 = _get_win32_kernel32()
        handle = kernel32.OpenProcess(_SYNCHRONIZE | _PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return False
        try:
            wait_ms = max(100, int(timeout_sec * 1000))
            res = kernel32.WaitForSingleObject(handle, wait_ms)
            if res == _WAIT_OBJECT_0:
                return False
        finally:
            kernel32.CloseHandle(handle)

        # Still running -> TerminateProcess fallback
        if is_pid_alive(pid):
            term_handle = kernel32.OpenProcess(_PROCESS_TERMINATE | _SYNCHRONIZE, False, pid)
            if term_handle:
                try:
                    kernel32.TerminateProcess(term_handle, 1)
                    kernel32.WaitForSingleObject(term_handle, 2000)
                finally:
                    kernel32.CloseHandle(term_handle)
            return True
        return False

    deadline = time.monotonic() + max(0.1, timeout_sec)
    while time.monotonic() < deadline:
        if not is_pid_alive(pid):
            return False
        time.sleep(0.05)

    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return False
    term_deadline = time.monotonic() + 1.5
    while time.monotonic() < term_deadline:
        if not is_pid_alive(pid):
            return True
        time.sleep(0.05)
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass
    return True


def stop_daemon(
    data_dir: Path | str | None = None,
    *,
    config_path: Path | str | None = None,
    repo_root: Path | str | None = None,
    timeout_sec: float = 5.0,
) -> dict[str, Any]:
    """Stop the background polling daemon gracefully via stop file with TerminateProcess fallback."""
    _, resolved_data, _, daemon_json, stop_file = _daemon_paths(
        data_dir,
        config_path=config_path,
        repo_root=repo_root,
    )
    status = load_daemon_status(daemon_json)

    if status.pid <= 0 or not is_pid_alive(status.pid):
        stale_cleaned = status.pid > 0
        if stale_cleaned:
            status.pid = 0
            save_daemon_status(daemon_json, status)
        stop_file.unlink(missing_ok=True)
        return {
            "running": False,
            "stopped": False,
            "already_stopped": True,
            "stale_cleaned": stale_cleaned,
            "forced": False,
            "pid": 0,
            "data_dir": str(resolved_data),
        }

    target_pid = status.pid
    resolved_data.mkdir(parents=True, exist_ok=True)
    stop_file.write_text(f"stop requested at {utc_now_iso()}\n", encoding="utf-8", newline="\n")

    forced = _wait_and_terminate_pid(target_pid, timeout_sec)
    stop_file.unlink(missing_ok=True)

    final_status = load_daemon_status(daemon_json)
    final_status.pid = 0
    save_daemon_status(daemon_json, final_status)

    return {
        "running": False,
        "stopped": True,
        "already_stopped": False,
        "stale_cleaned": False,
        "forced": forced,
        "pid": 0,
        "stopped_pid": target_pid,
        "data_dir": str(resolved_data),
    }


def run_daemon_loop(
    data_dir: Path | str | None = None,
    *,
    config_path: Path | str | None = None,
    interval_sec: int | None = None,
    repo_root: Path | str | None = None,
    engine: HandoffEngine | None = None,
    pull_fn: Callable[[], Any] | None = None,
    max_iterations: int | None = None,
    sleep_slice_sec: float = 0.25,
) -> int:
    """Run the foreground polling loop until daemon.stop appears or max_iterations is reached."""
    resolved_repo, resolved_data, resolved_cfg, daemon_json, stop_file = _daemon_paths(
        data_dir,
        config_path=config_path,
        repo_root=repo_root,
    )
    resolved_data.mkdir(parents=True, exist_ok=True)
    cfg = load_config(resolved_cfg, repo_root=resolved_repo)
    effective_interval = (
        max(1, int(interval_sec)) if interval_sec is not None else max(1, int(cfg.daemon.poll_interval_sec))
    )

    logger = StderrLogger(component="daemon")
    eng = engine or HandoffEngine(
        config_path=resolved_cfg,
        data_dir=resolved_data,
        repo_root=resolved_repo,
        logger=logger,
    )
    do_pull = pull_fn or (lambda: eng.pull(continue_on_item_error=True))

    my_pid = os.getpid()
    started_at = utc_now_iso()
    status = DaemonStatus(
        pid=my_pid,
        started_at=started_at,
        last_heartbeat_at=started_at,
        last_poll_at="",
        last_error="",
    )
    save_daemon_status(daemon_json, status)
    logger.log("daemon_started", status="ok", message=f"Daemon loop started (pid={my_pid}, interval={effective_interval}s)")

    iterations = 0
    try:
        while not stop_file.exists():
            iterations += 1
            poll_started = utc_now_iso()
            status.last_poll_at = poll_started
            status.last_heartbeat_at = poll_started
            save_daemon_status(daemon_json, status)
            try:
                do_pull()
                status.last_error = ""
            except Exception as exc:
                safe_err = redact_secrets(str(exc))
                status.last_error = safe_err
                logger.log("daemon_poll_error", status="error", level="ERROR", message=safe_err)

            now = utc_now_iso()
            status.last_poll_at = now
            status.last_heartbeat_at = now
            save_daemon_status(daemon_json, status)

            if max_iterations is not None and iterations >= max_iterations:
                break

            sleep_until = time.monotonic() + float(effective_interval)
            last_hb = time.monotonic()
            while time.monotonic() < sleep_until:
                if stop_file.exists():
                    break
                time.sleep(min(sleep_slice_sec, max(0.01, sleep_until - time.monotonic())))
                if time.monotonic() - last_hb >= 5.0:
                    status.last_heartbeat_at = utc_now_iso()
                    save_daemon_status(daemon_json, status)
                    last_hb = time.monotonic()
    finally:
        try:
            cur = load_daemon_status(daemon_json)
            if cur.pid == my_pid:
                cur.pid = 0
                cur.last_heartbeat_at = utc_now_iso()
                save_daemon_status(daemon_json, cur)
        except Exception:
            pass
        stop_file.unlink(missing_ok=True)
        logger.log("daemon_stopped", status="ok", message=f"Daemon loop stopped cleanly (pid={my_pid})")

    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="antigravity_chrome_sync.daemon")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    run_p = sub.add_parser("run", help="Run polling loop")
    run_p.add_argument("--data-dir", default=None)
    run_p.add_argument("--config", default=None)
    run_p.add_argument("--repo-root", default=None)
    run_p.add_argument("--interval", type=int, default=None)
    run_p.add_argument("--max-iterations", type=int, default=None)

    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.subcommand == "run":
        return run_daemon_loop(
            data_dir=args.data_dir,
            config_path=args.config,
            interval_sec=args.interval,
            repo_root=args.repo_root,
            max_iterations=args.max_iterations,
        )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "DaemonError",
    "get_daemon_status",
    "is_pid_alive",
    "main",
    "run_daemon_loop",
    "start_daemon",
    "stop_daemon",
]
