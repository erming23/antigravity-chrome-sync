"""Detached background polling daemon with OS instance lock, PID-reuse protection, and graceful stop."""

from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes
import os
import signal
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator, Sequence

import antigravity_chrome_sync.config_store as _config_store
from antigravity_chrome_sync.config_store import (
    file_lock,
    is_source_checkout,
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
_POSIX_PROCESS_STATE_INDEX = 0
_POSIX_ZOMBIE_STATE = "Z"
_IS_MACOS = sys.platform == "darwin"

_INSTANCE_LOCK_FILENAME = ".daemon.instance.lock"
_MAX_DAEMON_LOG_BYTES = 5 * 1024 * 1024  # 5 MiB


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


_detect_source_root = _config_store.detect_source_root
_normalize_effective_repo_root = _config_store.normalize_effective_repo_root
_daemon_lock = _config_store.daemon_lock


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

    kernel32.GetProcessTimes.argtypes = [
        ctypes.wintypes.HANDLE,
        ctypes.POINTER(ctypes.wintypes.FILETIME),
        ctypes.POINTER(ctypes.wintypes.FILETIME),
        ctypes.POINTER(ctypes.wintypes.FILETIME),
        ctypes.POINTER(ctypes.wintypes.FILETIME),
    ]
    kernel32.GetProcessTimes.restype = ctypes.wintypes.BOOL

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


def _get_process_create_time_ns(pid: int) -> int:
    """Return OS process creation timestamp in nanoseconds, or 0 if unavailable/inaccessible."""
    if not isinstance(pid, int) or pid <= 0:
        return 0

    if os.name == "nt":
        kernel32 = _get_win32_kernel32()
        handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return 0
        try:
            creation = ctypes.wintypes.FILETIME()
            exit_t = ctypes.wintypes.FILETIME()
            kernel_t = ctypes.wintypes.FILETIME()
            user_t = ctypes.wintypes.FILETIME()
            ok = kernel32.GetProcessTimes(
                handle,
                ctypes.byref(creation),
                ctypes.byref(exit_t),
                ctypes.byref(kernel_t),
                ctypes.byref(user_t),
            )
            if not ok:
                return 0
            ticks_100ns = (int(creation.dwHighDateTime) << 32) | int(creation.dwLowDateTime)
            return ticks_100ns * 100
        finally:
            kernel32.CloseHandle(handle)

    if sys.platform.startswith("linux"):
        stat_file = Path(f"/proc/{pid}/stat")
        try:
            raw = stat_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return 0
        rparen = raw.rfind(")")
        if rparen < 0:
            return 0
        fields = raw[rparen + 2 :].split()
        if len(fields) <= 19:
            return 0
        try:
            start_ticks = int(fields[19])
        except ValueError:
            return 0
        try:
            clk_tck = int(os.sysconf("SC_CLK_TCK"))
        except (AttributeError, ValueError, OSError):
            clk_tck = 100
        if clk_tck <= 0:
            clk_tck = 100
        return (start_ticks * 1_000_000_000) // clk_tck

    return 0


def _is_macos_pid_zombie(pid: int) -> bool | None:
    """Return True for a zombie, False for a live PID, or None when unknown."""
    def _probe_ps() -> tuple[int, str] | None:
        try:
            ps_result = subprocess.run(
                ["/bin/ps", "-o", "stat=", "-p", str(pid)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                check=False,
                text=True,
                timeout=2.0,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        return ps_result.returncode, ps_result.stdout

    probed = _probe_ps()
    if probed is None:
        probed = _probe_ps()
    if probed is None:
        return None

    returncode, stdout = probed
    if returncode == 0 and stdout.lstrip().startswith("Z"):
        return True
    if returncode != 0 and not stdout.strip():
        return True
    if returncode == 0 and stdout.strip():
        return False
    return None


def is_pid_alive(pid: int) -> bool:
    """Return True if a process with ``pid`` is currently alive (Windows WinDLL or POSIX)."""
    if not isinstance(pid, int) or pid <= 0:
        return False

    if os.name == "nt" and not _IS_MACOS:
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

    if sys.platform.startswith("linux") and not _IS_MACOS:
        try:
            raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
        else:
            rparen = raw.rfind(")")
            if rparen >= 0:
                fields = raw[rparen + 2 :].split()
                if len(fields) > _POSIX_PROCESS_STATE_INDEX and fields[_POSIX_PROCESS_STATE_INDEX] == _POSIX_ZOMBIE_STATE:
                    return False

    if _IS_MACOS:
        if _is_macos_pid_zombie(pid) is True:
            return False

    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _wait_for_pid_exit(pid: int, timeout_sec: float = 3.0) -> bool:
    """Return True once a PID is confirmed not alive, bounded by ``timeout_sec``."""
    if not isinstance(pid, int) or pid <= 0:
        return True
    deadline = time.monotonic() + max(0.1, timeout_sec)
    while time.monotonic() < deadline:
        if not is_pid_alive(pid):
            return True
        time.sleep(0.05)
    return not is_pid_alive(pid)


def _acquire_daemon_instance_lock(data_dir: Path) -> Any | None:
    """Acquire non-blocking OS-level exclusive lock on <data_dir>/.daemon.instance.lock."""
    lock_file = Path(data_dir) / _INSTANCE_LOCK_FILENAME
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    fh = lock_file.open("a+b")
    try:
        if os.name == "nt":
            import msvcrt

            fh.seek(0, os.SEEK_END)
            if fh.tell() == 0:
                fh.write(b"\0")
                fh.flush()
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fh
    except OSError:
        try:
            fh.close()
        except OSError:
            pass
        return None


def _release_daemon_instance_lock(fh: Any | None) -> None:
    if fh is None:
        return
    try:
        if os.name == "nt":
            import msvcrt

            try:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
        else:
            import fcntl

            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
    finally:
        try:
            fh.close()
        except OSError:
            pass


def _is_daemon_lock_held(data_dir: Path) -> bool:
    """Probe whether an active daemon currently holds <data_dir>/.daemon.instance.lock."""
    lock_file = Path(data_dir) / _INSTANCE_LOCK_FILENAME
    if not lock_file.is_file():
        return False
    if os.name == "nt":
        try:
            if lock_file.stat().st_size == 0:
                return False
        except OSError:
            return False

    try:
        fh = lock_file.open("r+b")
    except FileNotFoundError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False

    try:
        if os.name == "nt":
            import msvcrt

            try:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError:
                return True
            try:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
            return False
        else:
            import fcntl

            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                return True
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            return False
    finally:
        try:
            fh.close()
        except OSError:
            pass


def _is_daemon_instance_alive(data_dir: Path, status: DaemonStatus) -> bool:
    """Verify daemon liveness without false positives on recycled or system PIDs."""
    if status.pid <= 0:
        return False
    if _is_daemon_lock_held(data_dir):
        return is_pid_alive(status.pid)
    recorded_ctime = int(getattr(status, "create_time_ns", 0) or 0)
    if recorded_ctime > 0:
        actual_ctime = _get_process_create_time_ns(status.pid)
        return actual_ctime > 0 and actual_ctime == recorded_ctime and is_pid_alive(status.pid)
    return False


def _can_safely_signal_pid(
    pid: int,
    *,
    data_dir: Path | None = None,
    expected_create_time_ns: int = 0,
) -> bool:
    """Return True only when kernel lock or creation timestamp proves pid is our daemon."""
    if data_dir is not None and _is_daemon_lock_held(data_dir):
        return True
    if expected_create_time_ns > 0:
        actual_ctime = _get_process_create_time_ns(pid)
        if actual_ctime > 0 and actual_ctime == expected_create_time_ns:
            return True
    return False


def _make_daemon_status(
    *,
    pid: int,
    started_at: str,
    last_heartbeat_at: str,
    last_poll_at: str = "",
    last_error: str = "",
    poll_interval_sec: int = 0,
    create_time_ns: int = 0,
) -> DaemonStatus:
    try:
        return DaemonStatus(
            pid=pid,
            started_at=started_at,
            last_heartbeat_at=last_heartbeat_at,
            last_poll_at=last_poll_at,
            last_error=last_error,
            poll_interval_sec=poll_interval_sec,
            create_time_ns=create_time_ns,
        )
    except TypeError:
        st = DaemonStatus(
            pid=pid,
            started_at=started_at,
            last_heartbeat_at=last_heartbeat_at,
            last_poll_at=last_poll_at,
            last_error=last_error,
        )
        setattr(st, "poll_interval_sec", poll_interval_sec)
        setattr(st, "create_time_ns", create_time_ns)
        return st


def _rotate_stderr_log_if_needed(
    stderr_log: Path,
    *,
    max_bytes: int = _MAX_DAEMON_LOG_BYTES,
) -> None:
    """Rotate daemon.stderr.log to daemon.stderr.log.1 when exceeding max_bytes."""
    try:
        if not stderr_log.is_file():
            return
        if stderr_log.stat().st_size <= max_bytes:
            return
        rotated = stderr_log.with_name(f"{stderr_log.name}.1")
        os.replace(stderr_log, rotated)
    except OSError:
        pass


def _daemon_paths(
    data_dir: Path | str | None,
    *,
    config_path: Path | str | None = None,
    repo_root: Path | str | None = None,
) -> tuple[Path | None, Path, Path, Path, Path]:
    resolved_repo = _normalize_effective_repo_root(repo_root)
    resolved_data = resolve_data_dir(data_dir, repo_root=resolved_repo)
    resolved_cfg = resolve_config_path(config_path, data_dir=resolved_data, repo_root=resolved_repo)
    daemon_json = resolved_data / "daemon.json"
    stop_file = resolved_data / "daemon.stop"
    return resolved_repo, resolved_data, resolved_cfg, daemon_json, stop_file


def get_daemon_status(
    data_dir: Path | str | None = None,
    *,
    config_path: Path | str | None = None,
    repo_root: Path | str | None = None,
) -> dict[str, Any]:
    """Read daemon.json, detect and clear stale/recycled PIDs, and return current daemon status."""
    resolved_repo, resolved_data, resolved_cfg, daemon_json, _ = _daemon_paths(
        data_dir,
        config_path=config_path,
        repo_root=repo_root,
    )
    cfg = load_config(resolved_cfg, repo_root=resolved_repo)

    stale_cleared = False
    with _daemon_lock(daemon_json):
        status = load_daemon_status(daemon_json)
        alive = _is_daemon_instance_alive(resolved_data, status)
        if status.pid > 0 and not alive:
            status.pid = 0
            if hasattr(status, "create_time_ns"):
                status.create_time_ns = 0
            if daemon_json.exists():
                save_daemon_status(daemon_json, status)
            stale_cleared = True

    recorded_interval = int(getattr(status, "poll_interval_sec", 0) or 0) if alive else 0
    effective_interval = recorded_interval or cfg.daemon.poll_interval_sec

    return {
        "running": alive,
        "pid": status.pid if alive else 0,
        "started_at": status.started_at,
        "last_heartbeat_at": status.last_heartbeat_at,
        "last_poll_at": status.last_poll_at,
        "last_error": status.last_error,
        "poll_interval_sec": effective_interval,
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

    with _daemon_lock(daemon_json):
        current = load_daemon_status(daemon_json)
        if _is_daemon_instance_alive(resolved_data, current):
            running_interval = int(getattr(current, "poll_interval_sec", 0) or 0) or cfg.daemon.poll_interval_sec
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
                "poll_interval_sec": running_interval,
                "data_dir": str(resolved_data),
                "stderr_log": str(resolved_data / "daemon.stderr.log"),
            }

        stale_cleaned = current.pid > 0
        if stale_cleaned:
            current.pid = 0
            if hasattr(current, "create_time_ns"):
                current.create_time_ns = 0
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
        "--interval",
        str(effective_interval),
    ]
    if resolved_repo is not None:
        cmd.extend(["--repo-root", str(resolved_repo)])

    pkg_root = Path(__file__).resolve().parent.parent.parent
    in_source_checkout = is_source_checkout(pkg_root)

    env = os.environ.copy()
    if in_source_checkout:
        src_dir = str(Path(__file__).resolve().parent.parent)
        existing_pp = env.get("PYTHONPATH", "").strip()
        if existing_pp:
            parts = existing_pp.split(os.pathsep)
            if src_dir not in parts:
                env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing_pp}"
        else:
            env["PYTHONPATH"] = src_dir

    spawn_cwd = (
        str(resolved_repo)
        if (resolved_repo is not None and is_source_checkout(resolved_repo))
        else str(resolved_data)
    )

    stderr_log = resolved_data / "daemon.stderr.log"
    _rotate_stderr_log_if_needed(stderr_log)

    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "close_fds": True,
        "env": env,
        "cwd": spawn_cwd,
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
        if daemon_json.exists() and _is_daemon_lock_held(resolved_data):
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
        proc_ctime = _get_process_create_time_ns(proc.pid)
        confirmed_status = _make_daemon_status(
            pid=proc.pid,
            started_at=now,
            last_heartbeat_at=now,
            last_poll_at="",
            last_error="",
            poll_interval_sec=effective_interval,
            create_time_ns=proc_ctime,
        )
        with _daemon_lock(daemon_json):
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


def _wait_and_terminate_pid(
    pid: int,
    timeout_sec: float,
    *,
    data_dir: Path | None = None,
    expected_create_time_ns: int | None = None,
) -> bool:
    """Wait for ``pid`` to exit gracefully; terminate if timeout expires and ownership verified."""
    effective_ctime = (
        _get_process_create_time_ns(pid)
        if (data_dir is None and expected_create_time_ns is None)
        else int(expected_create_time_ns or 0)
    )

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

        # Still running -> TerminateProcess fallback ONLY if verified to be our daemon
        if is_pid_alive(pid) and _can_safely_signal_pid(
            pid,
            data_dir=data_dir,
            expected_create_time_ns=effective_ctime,
        ):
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
        if data_dir is not None and not _is_daemon_lock_held(data_dir) and effective_ctime == 0:
            return False
        time.sleep(0.05)

    if not _can_safely_signal_pid(pid, data_dir=data_dir, expected_create_time_ns=effective_ctime):
        return False

    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return False
    term_deadline = time.monotonic() + 1.5
    while time.monotonic() < term_deadline:
        if not is_pid_alive(pid):
            return True
        time.sleep(0.05)

    if not _can_safely_signal_pid(pid, data_dir=data_dir, expected_create_time_ns=effective_ctime):
        return False

    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        return False

    kill_deadline = time.monotonic() + 1.5
    while time.monotonic() < kill_deadline:
        if not is_pid_alive(pid):
            return True
        time.sleep(0.05)

    return True


def stop_daemon(
    data_dir: Path | str | None = None,
    *,
    config_path: Path | str | None = None,
    repo_root: Path | str | None = None,
    timeout_sec: float = 5.0,
) -> dict[str, Any]:
    """Stop the background polling daemon gracefully via stop file with safe TerminateProcess fallback."""
    _, resolved_data, _, daemon_json, stop_file = _daemon_paths(
        data_dir,
        config_path=config_path,
        repo_root=repo_root,
    )
    with _daemon_lock(daemon_json):
        status = load_daemon_status(daemon_json)
        alive = _is_daemon_instance_alive(resolved_data, status)
        if not alive:
            stale_cleaned = status.pid > 0
            if stale_cleaned:
                status.pid = 0
                if hasattr(status, "create_time_ns"):
                    status.create_time_ns = 0
                if daemon_json.exists():
                    save_daemon_status(daemon_json, status)
            stop_file.unlink(missing_ok=True)
            return {
                "running": False,
                "was_running": False,
                "stopped": False,
                "already_stopped": True,
                "stale_cleaned": stale_cleaned,
                "forced": False,
                "pid": 0,
                "data_dir": str(resolved_data),
            }
        target_pid = status.pid
        recorded_ctime = int(getattr(status, "create_time_ns", 0) or 0)

    resolved_data.mkdir(parents=True, exist_ok=True)
    stop_file.write_text(f"stop requested at {utc_now_iso()}\n", encoding="utf-8", newline="\n")

    forced = _wait_and_terminate_pid(
        target_pid,
        timeout_sec,
        data_dir=resolved_data,
        expected_create_time_ns=recorded_ctime,
    )
    stopped = _wait_for_pid_exit(target_pid, 3.0)
    stop_file.unlink(missing_ok=True)

    with _daemon_lock(daemon_json):
        final_status = load_daemon_status(daemon_json)
        if stopped and (final_status.pid == target_pid or not _is_daemon_lock_held(resolved_data)):
            final_status.pid = 0
            if hasattr(final_status, "create_time_ns"):
                final_status.create_time_ns = 0
            save_daemon_status(daemon_json, final_status)

    return {
        "running": not stopped,
        "was_running": True,
        "stopped": stopped,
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
    logger = StderrLogger(component="daemon")

    instance_lock_fh = _acquire_daemon_instance_lock(resolved_data)
    if instance_lock_fh is None:
        logger.log(
            "daemon_already_running",
            status="info",
            message=f"Another daemon instance already holds {_INSTANCE_LOCK_FILENAME} in {resolved_data}",
        )
        return 0

    my_pid = os.getpid()
    my_ctime = _get_process_create_time_ns(my_pid)

    try:
        cfg = load_config(resolved_cfg, repo_root=resolved_repo)
        effective_interval = (
            max(1, int(interval_sec)) if interval_sec is not None else max(1, int(cfg.daemon.poll_interval_sec))
        )

        eng = engine or HandoffEngine(
            config_path=resolved_cfg,
            data_dir=resolved_data,
            repo_root=resolved_repo,
            logger=logger,
        )
        do_pull = pull_fn or (lambda: eng.pull(continue_on_item_error=True))

        started_at = utc_now_iso()
        status = _make_daemon_status(
            pid=my_pid,
            started_at=started_at,
            last_heartbeat_at=started_at,
            last_poll_at="",
            last_error="",
            poll_interval_sec=effective_interval,
            create_time_ns=my_ctime,
        )
        with _daemon_lock(daemon_json):
            save_daemon_status(daemon_json, status)
        logger.log(
            "daemon_started",
            status="ok",
            message=f"Daemon loop started (pid={my_pid}, interval={effective_interval}s)",
        )

        iterations = 0
        try:
            while not stop_file.exists():
                iterations += 1
                poll_started = utc_now_iso()
                status.last_poll_at = poll_started
                status.last_heartbeat_at = poll_started
                with _daemon_lock(daemon_json):
                    save_daemon_status(daemon_json, status)

                clear_orca_cache = getattr(getattr(eng, "orca_bridge", None), "clear_cache", None)
                if callable(clear_orca_cache):
                    clear_orca_cache()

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
                with _daemon_lock(daemon_json):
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
                        with _daemon_lock(daemon_json):
                            save_daemon_status(daemon_json, status)
                        last_hb = time.monotonic()
        finally:
            try:
                with _daemon_lock(daemon_json):
                    cur = load_daemon_status(daemon_json)
                    if cur.pid == my_pid:
                        cur.pid = 0
                        if hasattr(cur, "create_time_ns"):
                            cur.create_time_ns = 0
                        cur.last_heartbeat_at = utc_now_iso()
                        save_daemon_status(daemon_json, cur)
            except Exception:
                pass
            stop_file.unlink(missing_ok=True)
            logger.log("daemon_stopped", status="ok", message=f"Daemon loop stopped cleanly (pid={my_pid})")
    finally:
        _release_daemon_instance_lock(instance_lock_fh)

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
    "_is_daemon_lock_held",
    "get_daemon_status",
    "is_pid_alive",
    "main",
    "run_daemon_loop",
    "start_daemon",
    "stop_daemon",
]
