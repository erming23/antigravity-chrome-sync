"""Atomic JSON config/state persistence, data-dir resolution, dedup, and lease state machine."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import threading
import time
import urllib.parse
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, TypeVar

from antigravity_chrome_sync.models import (
    AppState,
    Config,
    DaemonStatus,
    ErrorCode,
    LeaseState,
    ProjectRuntimeState,
    utc_now_iso,
)


class ConfigStoreError(Exception):
    """Structured error raised by config/state store operations."""

    def __init__(
        self,
        code: ErrorCode,
        message: str,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details: dict[str, Any] = dict(details) if details else {}


_INITIAL_MODULE_FILE = __file__
_PACKAGE_PARENT_ROOT = Path(__file__).resolve().parent.parent.parent


def _effective_package_parent_root() -> Path:
    if __file__ != _INITIAL_MODULE_FILE:
        return Path(__file__).resolve().parent.parent.parent
    return _PACKAGE_PARENT_ROOT


def resolve_repo_root(start: Path | None = None) -> Path:
    """Resolve repository or package root directory."""
    if start is not None:
        return Path(start).expanduser().resolve()
    return _effective_package_parent_root()


def is_source_checkout(root: Path) -> bool:
    """Return True if ``root`` looks like a local source checkout rather than site-packages."""
    return (root / "pyproject.toml").is_file() and (root / "src" / "antigravity_chrome_sync").is_dir()


def detect_source_root() -> Path | None:
    """Return local source checkout root when running from a source tree, else None."""
    auto_root = _effective_package_parent_root()
    return auto_root if is_source_checkout(auto_root) else None


def _is_installed_package_location(pkg_parent: Path) -> bool:
    """Return True when pkg_parent is an installed Python lib root rather than a src/ tree."""
    if (pkg_parent / "src" / "antigravity_chrome_sync").is_dir():
        return False
    if Path(__file__).resolve().parent.parent.name.lower() in {"site-packages", "dist-packages"}:
        return True
    return (
        (pkg_parent / "site-packages" / "antigravity_chrome_sync").is_dir()
        or (pkg_parent / "dist-packages" / "antigravity_chrome_sync").is_dir()
    )


def normalize_effective_repo_root(repo_root: Path | str | None) -> Path | None:
    """Normalize explicit repo_root while filtering out site-packages parent root in installed wheels."""
    if repo_root is None or not str(repo_root).strip():
        return detect_source_root()
    resolved = Path(repo_root).expanduser().resolve(strict=False)
    pkg_parent = _effective_package_parent_root().expanduser().resolve(strict=False)
    if resolved == pkg_parent and _is_installed_package_location(pkg_parent):
        return None
    return resolved


_normalize_effective_repo_root = normalize_effective_repo_root


def resolve_user_app_dir(env: Mapping[str, str] | None = None) -> Path:
    """Return OS-standard user configuration/state directory for installed CLI usage."""
    env_map = os.environ if env is None else env
    if os.name == "nt":
        appdata = str(env_map.get("APPDATA", "") or "").strip()
        base = Path(appdata) if appdata else (Path.home() / "AppData" / "Roaming")
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        xdg = str(env_map.get("XDG_CONFIG_HOME", "") or "").strip()
        base = Path(xdg) if xdg else (Path.home() / ".config")
    return (base / "antigravity-chrome-sync").expanduser().resolve(strict=False)


def is_default_bundled_rclone_path(raw_exe: str) -> bool:
    """Return True if raw_exe refers to the legacy repo-local bin/rclone(.exe) path."""
    norm = (raw_exe or "").strip().replace("\\", "/").lower()
    return norm in {"bin/rclone", "bin/rclone.exe"} or norm.endswith(("/bin/rclone", "/bin/rclone.exe"))


def which_system_rclone() -> Path | None:
    """Locate rclone executable on system PATH if installed."""
    names = ("rclone.exe", "rclone") if os.name == "nt" else ("rclone",)
    for name in names:
        hit = shutil.which(name)
        if hit:
            return Path(hit).resolve(strict=False)
    return None


def resolve_default_rclone_exe(
    repo_root: Path | None = None,
    *,
    data_dir: Path | None = None,
) -> str:
    """Resolve portable default rclone executable without baking host PATH locations into config.json."""
    exe_name = "rclone.exe" if os.name == "nt" else "rclone"
    if os.name != "nt":
        windows_name = "rclone.exe"
        if data_dir is not None:
            managed_windows = Path(data_dir).expanduser().resolve(strict=False) / "bin" / windows_name
            if managed_windows.is_file():
                return str(managed_windows)
        root = _normalize_effective_repo_root(repo_root)
        if root is not None:
            bundled_windows = root / "bin" / windows_name
            if bundled_windows.is_file():
                return str(bundled_windows)
    if data_dir is not None:
        managed = Path(data_dir).expanduser().resolve(strict=False) / "bin" / exe_name
        if managed.is_file():
            return str(managed)
    root = _normalize_effective_repo_root(repo_root)
    if root is not None:
        bundled = root / "bin" / exe_name
        if bundled.is_file():
            return str(bundled)
    return exe_name


def resolve_rclone_exe(
    raw_value: str | Path | None,
    repo_root: Path | None = None,
    *,
    data_dir: Path | None = None,
    explicit: bool = False,
) -> Path | None:
    """Resolve effective rclone executable path across explicit, managed, bundled, and PATH locations."""
    root = _normalize_effective_repo_root(repo_root) if repo_root is not None else None
    exe_name = "rclone.exe" if os.name == "nt" else "rclone"
    fallback_names = ("rclone.exe", exe_name) if os.name != "nt" else (exe_name,)
    managed = (
        (Path(data_dir).expanduser().resolve(strict=False) / "bin" / exe_name)
        if data_dir is not None
        else None
    )
    managed_windows = (
        (Path(data_dir).expanduser().resolve(strict=False) / "bin" / "rclone.exe")
        if os.name != "nt" and data_dir is not None
        else None
    )

    if raw_value is not None and str(raw_value).strip():
        text = str(raw_value).strip()
        candidate = Path(text).expanduser()
        if candidate.is_absolute():
            if candidate.is_file():
                return candidate.resolve()
            if not explicit and is_default_bundled_rclone_path(text):
                if managed is not None and managed.is_file():
                    return managed
                return which_system_rclone()
            return None
        if "/" in text or "\\" in text:
            if root is not None:
                rel = (root / candidate).resolve()
                if rel.is_file():
                    return rel
            elif explicit:
                rel_cwd = candidate.resolve()
                if rel_cwd.is_file():
                    return rel_cwd
            if not explicit and is_default_bundled_rclone_path(text):
                return resolve_rclone_exe(
                    exe_name,
                    repo_root,
                    data_dir=data_dir,
                    explicit=explicit,
                )
            return None
        which_hit = shutil.which(text)
        if which_hit:
            return Path(which_hit).resolve(strict=False)
        if not explicit and text.lower() in {"rclone", "rclone.exe"}:
            if managed is not None and managed.is_file():
                return managed
            if root is not None:
                bundled = (root / "bin" / exe_name).resolve()
                if bundled.is_file():
                    return bundled
            return which_system_rclone()
        return None

    if managed is not None and managed.is_file():
        return managed
    if managed_windows is not None and managed_windows.is_file():
        return managed_windows
    if root is not None:
        for name in fallback_names:
            bundled = (root / "bin" / name).resolve()
            if bundled.is_file():
                return bundled
    return which_system_rclone()


def resolve_data_dir(
    cli_data_dir: str | Path | None = None,
    *,
    repo_root: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Resolve runtime data directory: --data-dir > ACSYNC_DATA_DIR/HANDOFF_DATA_DIR > portable/user dir."""
    if cli_data_dir is not None and str(cli_data_dir).strip():
        return Path(cli_data_dir).expanduser().resolve()

    env_map = os.environ if env is None else env
    for env_key in ("ACSYNC_DATA_DIR", "HANDOFF_DATA_DIR"):
        env_dir = str(env_map.get(env_key, "")).strip()
        if env_dir:
            return Path(env_dir).expanduser().resolve()

    root = _normalize_effective_repo_root(repo_root)
    if root is not None:
        if not is_source_checkout(root):
            # Explicit portable repo_root passed by tests or callers
            return root / ".runtime"
        if (root / ".runtime").is_dir() or (root / ".secrets").is_dir():
            return root / ".runtime"
        return resolve_user_app_dir(env_map)

    return resolve_user_app_dir(env_map)


def resolve_default_rclone_conf(
    *,
    data_dir: Path | None = None,
    repo_root: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Resolve default rclone.conf location safely outside site-packages."""
    root = _normalize_effective_repo_root(repo_root)
    if data_dir is not None:
        ed = Path(data_dir).expanduser().resolve(strict=False)
        if (
            root is not None
            and ed == (root / ".runtime").resolve(strict=False)
            and (
                not is_source_checkout(root)
                or (root / ".secrets").is_dir()
                or (root / ".runtime").is_dir()
            )
        ):
            return root / ".secrets" / "rclone.conf"
        return ed / "secrets" / "rclone.conf"

    if root is not None and (
        not is_source_checkout(root)
        or (root / ".secrets").is_dir()
        or (root / ".runtime").is_dir()
    ):
        return root / ".secrets" / "rclone.conf"

    return resolve_data_dir(repo_root=repo_root, env=env) / "secrets" / "rclone.conf"


def resolve_config_path(
    cli_config_path: str | Path | None = None,
    *,
    data_dir: Path | None = None,
    repo_root: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Resolve config.json path: --config > <data_dir>/config.json."""
    if cli_config_path is not None and str(cli_config_path).strip():
        return Path(cli_config_path).expanduser().resolve()

    resolved_data_dir = (
        Path(data_dir).expanduser().resolve()
        if data_dir is not None
        else resolve_data_dir(repo_root=repo_root, env=env)
    )
    return resolved_data_dir / "config.json"


def default_config(repo_root: Path | None = None, *, data_dir: Path | None = None) -> Config:
    """Build cross-platform default Config."""
    return Config(
        version=1,
        rclone_exe=resolve_default_rclone_exe(repo_root, data_dir=data_dir),
        rclone_conf=str(resolve_default_rclone_conf(data_dir=data_dir, repo_root=repo_root)),
        remote_name="gdrive_master",
        drive_root_folder="antigravity-sync",
        drive_root_folder_id="",
        proxy_url="",
    )


def atomic_write_private_text(
    path: Path,
    content: str,
    *,
    retries: int = 8,
    delay: float = 0.15,
) -> None:
    """Atomically write private UTF-8 text with 0o700/0o600 permissions on POSIX and os.replace retries."""
    target = Path(path)
    parent = target.parent
    parent_existed = parent.exists()
    parent.mkdir(parents=True, exist_ok=True)
    if os.name != "nt" and (not parent_existed or parent.name in {"secrets", ".secrets"}):
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass

    tmp_path = parent / f".{target.name}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    normalized = content.replace("\r\n", "\n")

    try:
        if os.name != "nt":
            fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(normalized)
                fh.flush()
                os.fsync(fh.fileno())
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
        else:
            with tmp_path.open("w", encoding="utf-8", newline="\n") as fh:
                fh.write(normalized)
                fh.flush()
                os.fsync(fh.fileno())

        attempts = max(1, retries)
        for attempt in range(attempts):
            try:
                os.replace(tmp_path, target)
                if os.name != "nt":
                    try:
                        os.chmod(target, 0o600)
                    except OSError:
                        pass
                return
            except OSError:
                if attempt >= attempts - 1:
                    raise
                time.sleep(delay * (attempt + 1))
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def atomic_write_json(
    path: Path,
    payload: Any,
    *,
    retries: int = 8,
    delay: float = 0.15,
    private: bool = False,
) -> None:
    """Atomically write JSON with fsync and Windows file-lock retry on os.replace."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.parent / f".{target.name}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    serialized = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"

    try:
        if private and os.name != "nt":
            fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(serialized)
                fh.flush()
                os.fsync(fh.fileno())
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
        else:
            with tmp_path.open("w", encoding="utf-8", newline="\n") as fh:
                fh.write(serialized)
                fh.flush()
                os.fsync(fh.fileno())

        attempts = max(1, retries)
        for attempt in range(attempts):
            try:
                os.replace(tmp_path, target)
                if private and os.name != "nt":
                    try:
                        os.chmod(target, 0o600)
                    except OSError:
                        pass
                return
            except OSError:
                if attempt >= attempts - 1:
                    raise
                time.sleep(delay * (attempt + 1))
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def load_json_dict(path: Path) -> dict[str, Any] | None:
    """Read a JSON object from disk; returns None if missing, raises ConfigStoreError if invalid."""
    target = Path(path)
    if not target.exists():
        return None
    if target.is_dir():
        raise ConfigStoreError(
            ErrorCode.CONFIG_ERROR,
            f"Failed to read JSON file {target}: path is a directory",
            details={"path": str(target)},
        )

    raw_text: str | None = None
    for attempt in range(6):
        try:
            raw_text = target.read_text(encoding="utf-8")
            break
        except FileNotFoundError:
            return None
        except PermissionError as exc:
            if attempt >= 5:
                raise ConfigStoreError(
                    ErrorCode.CONFIG_ERROR,
                    f"Failed to read JSON file {target}: {exc}",
                    details={"path": str(target)},
                ) from exc
            time.sleep(0.02 * (attempt + 1))
        except (OSError, UnicodeDecodeError) as exc:
            raise ConfigStoreError(
                ErrorCode.CONFIG_ERROR,
                f"Failed to read JSON file {target}: {exc}",
                details={"path": str(target)},
            ) from exc

    if raw_text is None:
        return None
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ConfigStoreError(
            ErrorCode.CONFIG_ERROR,
            f"Failed to read JSON file {target}: {exc}",
            details={"path": str(target)},
        ) from exc

    if not isinstance(parsed, dict):
        raise ConfigStoreError(
            ErrorCode.CONFIG_ERROR,
            f"Expected JSON object in {target}, got {type(parsed).__name__}",
            details={"path": str(target)},
        )
    return parsed


def validate_proxy_url(proxy_url: str, *, path: Path | None = None) -> str:
    """Validate config.proxy_url; empty disables proxy, otherwise require valid URL."""
    raw = "" if proxy_url is None else str(proxy_url)
    if raw == "":
        return ""
    details: dict[str, Any] = {"proxy_url": raw}
    if path is not None:
        details["path"] = str(path)
    if raw != raw.strip() or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw):
        raise ConfigStoreError(
            ErrorCode.CONFIG_ERROR,
            f"Malformed proxy_url in config: {raw!r}",
            details=details,
        )
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme.lower() not in {"http", "https", "socks5", "socks5h"} or not parsed.hostname:
        raise ConfigStoreError(
            ErrorCode.CONFIG_ERROR,
            f"Invalid proxy_url '{raw}': expected http/https/socks5 URL with host",
            details=details,
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise ConfigStoreError(
            ErrorCode.CONFIG_ERROR,
            f"Invalid port in proxy_url '{raw}': {exc}",
            details=details,
        ) from exc
    if port is not None and not (1 <= port <= 65535):
        raise ConfigStoreError(
            ErrorCode.CONFIG_ERROR,
            f"Port out of range in proxy_url '{raw}'",
            details=details,
        )
    return raw


_T = TypeVar("_T")
_LOCK_REGISTRY_GUARD = threading.Lock()
_PATH_THREAD_LOCKS: dict[str, threading.RLock] = {}
_HELD_LOCKS = threading.local()


def _get_thread_rlock(key: str) -> threading.RLock:
    with _LOCK_REGISTRY_GUARD:
        rlock = _PATH_THREAD_LOCKS.get(key)
        if rlock is None:
            rlock = threading.RLock()
            _PATH_THREAD_LOCKS[key] = rlock
        return rlock


def _acquire_os_file_lock(fh: Any, timeout: float) -> None:
    deadline = time.monotonic() + max(0.1, float(timeout))
    if os.name == "nt":
        import msvcrt

        while True:
            try:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                return
            except OSError as exc:
                if time.monotonic() >= deadline:
                    raise ConfigStoreError(
                        ErrorCode.IO_ERROR,
                        f"Timed out waiting for file lock: {exc}",
                    ) from exc
                time.sleep(0.02)
    else:
        import fcntl

        while True:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                return
            except OSError as exc:
                if time.monotonic() >= deadline:
                    raise ConfigStoreError(
                        ErrorCode.IO_ERROR,
                        f"Timed out waiting for file lock: {exc}",
                    ) from exc
                time.sleep(0.02)


def _release_os_file_lock(fh: Any) -> None:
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


@contextmanager
def file_lock(lock_path: Path, *, timeout: float = 30.0) -> Iterator[None]:
    """Acquire an intra-process re-entrant and cross-process exclusive file lock."""
    abs_path = Path(os.path.abspath(os.fspath(Path(lock_path).expanduser())))
    key = os.path.normcase(str(abs_path))
    rlock = _get_thread_rlock(key)
    held_counts: dict[str, int] | None = getattr(_HELD_LOCKS, "counts", None)
    if held_counts is None:
        held_counts = {}
        _HELD_LOCKS.counts = held_counts

    with rlock:
        depth = held_counts.get(key, 0)
        if depth > 0:
            held_counts[key] = depth + 1
            try:
                yield
            finally:
                held_counts[key] = depth
            return

        abs_path.parent.mkdir(parents=True, exist_ok=True)
        fh = abs_path.open("a+b")
        try:
            _acquire_os_file_lock(fh, timeout)
            held_counts[key] = 1
            try:
                yield
            finally:
                held_counts.pop(key, None)
                _release_os_file_lock(fh)
        finally:
            fh.close()


def state_lock(state_path: Path, *, timeout: float = 30.0) -> Iterator[None]:
    """Context manager acquiring the cross-process lock for state.json."""
    target = Path(state_path)
    return file_lock(target.with_name(f".{target.name}.lock"), timeout=timeout)


def config_lock(config_path: Path, *, timeout: float = 30.0) -> Iterator[None]:
    """Context manager acquiring the cross-process lock for config.json."""
    target = Path(config_path)
    return file_lock(target.with_name(f".{target.name}.lock"), timeout=timeout)


def rclone_conf_lock(rclone_conf_path: Path, *, timeout: float = 30.0) -> Iterator[None]:
    """Context manager acquiring the cross-process lock for rclone.conf."""
    target = Path(rclone_conf_path)
    return file_lock(target.with_name(f".{target.name}.lock"), timeout=timeout)


def daemon_lock(daemon_path: Path, *, timeout: float = 30.0) -> Iterator[None]:
    """Context manager acquiring the cross-process lock for daemon.json."""
    target = Path(daemon_path)
    return file_lock(target.with_name(f".{target.name}.lock"), timeout=timeout)


def collect_known_secrets(
    config_path: Path,
    repo_root: Path | None = None,
    *,
    data_dir: Path | None = None,
) -> list[str]:
    """Safely collect known secret values (>= 4 chars) from config.json and candidate rclone.conf files."""
    secrets: set[str] = set()

    def _add(val: Any) -> None:
        if isinstance(val, str):
            stripped = val.strip()
            if len(stripped) >= 4:
                secrets.add(stripped)

    def _add_proxy_creds(proxy_url: Any) -> None:
        if not isinstance(proxy_url, str) or not proxy_url.strip():
            return
        try:
            parsed = urllib.parse.urlsplit(proxy_url.strip())
            if parsed.password:
                _add(parsed.password)
                _add(urllib.parse.unquote(parsed.password))
        except Exception:
            pass

    target = Path(config_path)
    eff_root = _normalize_effective_repo_root(repo_root)
    candidate_confs: list[Path] = []

    try:
        if target.is_file():
            raw_cfg = json.loads(target.read_text(encoding="utf-8", errors="replace"))
            if isinstance(raw_cfg, Mapping):
                oauth = raw_cfg.get("oauth_client")
                if isinstance(oauth, Mapping):
                    _add(oauth.get("client_secret"))
                _add_proxy_creds(raw_cfg.get("proxy_url"))
                cfg_conf = raw_cfg.get("rclone_conf")
                if isinstance(cfg_conf, str) and cfg_conf.strip():
                    cand = Path(cfg_conf.strip()).expanduser()
                    if not cand.is_absolute():
                        base_dir = eff_root if eff_root is not None else (Path(data_dir) if data_dir is not None else target.parent)
                        cand = base_dir / cand
                    candidate_confs.append(cand)
    except Exception:
        pass

    if data_dir is not None:
        try:
            candidate_confs.append(Path(data_dir) / "secrets" / "rclone.conf")
        except Exception:
            pass

    try:
        candidate_confs.append(resolve_default_rclone_conf(data_dir=target.parent, repo_root=repo_root))
    except Exception:
        pass

    try:
        candidate_confs.append(target.parent / "secrets" / "rclone.conf")
    except Exception:
        pass

    for root_candidate in (_normalize_effective_repo_root(repo_root), detect_source_root()):
        if root_candidate is not None:
            try:
                candidate_confs.append(root_candidate / ".secrets" / "rclone.conf")
            except Exception:
                pass

    seen_paths: set[str] = set()
    for conf_path in candidate_confs:
        try:
            norm_key = os.path.normcase(str(conf_path.resolve(strict=False)))
            if norm_key in seen_paths:
                continue
            seen_paths.add(norm_key)
            if not conf_path.is_file():
                continue
            raw_conf = conf_path.read_text(encoding="utf-8", errors="replace")
            for line in raw_conf.splitlines():
                stripped_line = line.strip()
                if not stripped_line or stripped_line.startswith(("#", ";", "[")) or "=" not in stripped_line:
                    continue
                key_part, val_part = stripped_line.split("=", 1)
                k = key_part.strip().lower()
                v = val_part.strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in {"'", '"'}:
                    v = v[1:-1].strip()
                if k in {"client_secret", "token", "access_token", "refresh_token"}:
                    _add(v)
                    if v.startswith("{"):
                        try:
                            token_obj = json.loads(v)
                            if isinstance(token_obj, Mapping):
                                for tk in ("access_token", "refresh_token", "client_secret", "token", "id_token"):
                                    _add(token_obj.get(tk))
                        except Exception:
                            pass
        except Exception:
            continue

    return sorted(secrets, key=lambda s: (-len(s), s))


def load_config(config_path: Path, *, repo_root: Path | None = None) -> Config:
    """Load Config from disk or return default_config when absent."""
    target = Path(config_path)
    inferred_data_dir = target.parent
    if not target.exists():
        return default_config(repo_root, data_dir=inferred_data_dir)

    with config_lock(target):
        raw = load_json_dict(target)
        if raw is None:
            return default_config(repo_root, data_dir=inferred_data_dir)

        cfg = Config.from_dict(raw)
        validate_proxy_url(cfg.proxy_url, path=target)
        if "rclone_exe" not in raw or raw.get("rclone_exe") is None or not str(cfg.rclone_exe).strip():
            cfg.rclone_exe = resolve_default_rclone_exe(repo_root, data_dir=inferred_data_dir)
        if "rclone_conf" not in raw or raw.get("rclone_conf") is None or not str(cfg.rclone_conf).strip():
            cfg.rclone_conf = str(resolve_default_rclone_conf(data_dir=inferred_data_dir, repo_root=repo_root))
        return cfg


def save_config(config_path: Path, config: Config) -> None:
    """Atomically persist Config to disk under cross-process lock."""
    target = Path(config_path)
    with config_lock(target):
        atomic_write_json(target, config.to_dict(), private=True)


def mutate_config(
    config_path: Path,
    mutator: Callable[[Config], _T],
    *,
    repo_root: Path | None = None,
    timeout: float = 30.0,
) -> tuple[Config, _T]:
    """Atomically load, mutate, and persist Config under cross-process lock."""
    target = Path(config_path)
    with config_lock(target, timeout=timeout):
        cfg = load_config(target, repo_root=repo_root)
        result = mutator(cfg)
        save_config(target, cfg)
        return cfg, result


def load_state(state_path: Path) -> AppState:
    """Load AppState from disk or return a fresh AppState when absent."""
    target = Path(state_path)
    if not target.exists():
        return AppState()
    with state_lock(target):
        raw = load_json_dict(target)
        if raw is None:
            return AppState()
        return AppState.from_dict(raw)


def save_state(state_path: Path, state: AppState) -> None:
    """Atomically persist AppState to disk under cross-process lock."""
    target = Path(state_path)
    state.version = 1
    with state_lock(target):
        atomic_write_json(target, state.to_dict())


def mutate_state(
    state_path: Path,
    mutator: Callable[[AppState], _T],
    *,
    timeout: float = 30.0,
) -> tuple[AppState, _T]:
    """Atomically load, mutate, and persist AppState under cross-process lock."""
    target = Path(state_path)
    with state_lock(target, timeout=timeout):
        st = load_state(target)
        result = mutator(st)
        save_state(target, st)
        return st, result


def load_daemon_status(daemon_path: Path) -> DaemonStatus:
    """Load DaemonStatus from disk or return an empty DaemonStatus when absent."""
    target = Path(daemon_path)
    if not target.exists():
        return DaemonStatus()
    with daemon_lock(target):
        raw = load_json_dict(target)
        if raw is None:
            return DaemonStatus()
        return DaemonStatus.from_dict(raw)


def save_daemon_status(daemon_path: Path, status: DaemonStatus) -> None:
    """Atomically persist DaemonStatus to disk under cross-process lock."""
    target = Path(daemon_path)
    with daemon_lock(target):
        atomic_write_json(target, status.to_dict())


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file using 64 KiB chunks."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as fh:
        while chunk := fh.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def is_bundle_applied(
    state: AppState,
    *,
    file_id: str = "",
    content_hash: str = "",
) -> bool:
    """Check whether a remote bundle has already been applied by file_id or SHA-256 hash."""
    if file_id and file_id in state.applied_file_ids:
        return True
    if content_hash and content_hash in state.applied_hashes:
        return True
    return False


def record_applied_bundle(
    state: AppState,
    *,
    file_id: str = "",
    content_hash: str = "",
    max_entries: int = 1000,
) -> None:
    """Record applied bundle file_id and content_hash, bounded to max_entries."""
    limit = max(1, max_entries)
    if file_id and file_id not in state.applied_file_ids:
        state.applied_file_ids.append(file_id)
    if len(state.applied_file_ids) > limit:
        state.applied_file_ids = state.applied_file_ids[-limit:]

    if content_hash and content_hash not in state.applied_hashes:
        state.applied_hashes.append(content_hash)
    if len(state.applied_hashes) > limit:
        state.applied_hashes = state.applied_hashes[-limit:]


VALID_LEASE_TRANSITIONS: dict[LeaseState, frozenset[LeaseState]] = {
    LeaseState.LOCAL_ACTIVE: frozenset({
        LeaseState.LOCAL_ACTIVE,
        LeaseState.CLOUD_IN_PROGRESS,
        LeaseState.PENDING_REVIEW,
    }),
    LeaseState.CLOUD_IN_PROGRESS: frozenset({
        LeaseState.CLOUD_IN_PROGRESS,
        LeaseState.PENDING_REVIEW,
        LeaseState.DIVERGED,
        LeaseState.LOCAL_ACTIVE,
    }),
    LeaseState.PENDING_REVIEW: frozenset({
        LeaseState.PENDING_REVIEW,
        LeaseState.LOCAL_ACTIVE,
        LeaseState.DIVERGED,
        LeaseState.CLOUD_IN_PROGRESS,
    }),
    LeaseState.DIVERGED: frozenset({
        LeaseState.DIVERGED,
        LeaseState.LOCAL_ACTIVE,
        LeaseState.PENDING_REVIEW,
    }),
}


def transition_lease(
    project_state: ProjectRuntimeState,
    target: LeaseState,
    *,
    force: bool = False,
) -> LeaseState:
    """Transition project lease state, validating allowed edges unless force=True."""
    current = project_state.lease_state
    if not force and target not in VALID_LEASE_TRANSITIONS[current]:
        raise ConfigStoreError(
            ErrorCode.LEASE_CONFLICT,
            f"Invalid lease transition from '{current.value}' to '{target.value}'",
            details={"from": current.value, "to": target.value},
        )
    project_state.lease_state = target
    return target


def apply_lease_event(project_state: ProjectRuntimeState, event: str) -> LeaseState:
    """Apply a domain lifecycle event to a project's lease state."""
    current = project_state.lease_state
    if event == "push":
        return transition_lease(project_state, LeaseState.CLOUD_IN_PROGRESS)
    if event == "pull":
        target = LeaseState.DIVERGED if current == LeaseState.DIVERGED else LeaseState.PENDING_REVIEW
        return transition_lease(project_state, target)
    if event == "local_commit":
        if current in {LeaseState.CLOUD_IN_PROGRESS, LeaseState.PENDING_REVIEW}:
            return transition_lease(project_state, LeaseState.DIVERGED)
        return current
    if event == "worktree_resolved":
        if not project_state.pending_worktrees:
            return transition_lease(project_state, LeaseState.LOCAL_ACTIVE)
        target = LeaseState.DIVERGED if current == LeaseState.DIVERGED else LeaseState.PENDING_REVIEW
        return transition_lease(project_state, target)
    if event == "reset":
        return transition_lease(project_state, LeaseState.LOCAL_ACTIVE, force=True)
    raise ValueError(f"Unknown lease event: {event!r}")


__all__ = [
    "ConfigStoreError",
    "VALID_LEASE_TRANSITIONS",
    "apply_lease_event",
    "atomic_write_json",
    "atomic_write_private_text",
    "collect_known_secrets",
    "config_lock",
    "daemon_lock",
    "default_config",
    "detect_source_root",
    "file_lock",
    "is_bundle_applied",
    "is_default_bundled_rclone_path",
    "is_source_checkout",
    "load_config",
    "load_daemon_status",
    "load_json_dict",
    "load_state",
    "mutate_config",
    "mutate_state",
    "normalize_effective_repo_root",
    "rclone_conf_lock",
    "record_applied_bundle",
    "resolve_config_path",
    "resolve_data_dir",
    "resolve_default_rclone_conf",
    "resolve_default_rclone_exe",
    "resolve_rclone_exe",
    "resolve_repo_root",
    "resolve_user_app_dir",
    "save_config",
    "save_daemon_status",
    "save_state",
    "sha256_file",
    "state_lock",
    "transition_lease",
    "utc_now_iso",
    "validate_proxy_url",
    "which_system_rclone",
]
