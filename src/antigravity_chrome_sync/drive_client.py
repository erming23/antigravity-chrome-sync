"""Google Drive REST API v3 and rclone cloud channel client (Python 3.10+ standard library)."""

from __future__ import annotations

import configparser
import http.client
import io
import json
import mimetypes
import os
import random
import re
import shutil
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping

import antigravity_chrome_sync.config_store as _config_store
from antigravity_chrome_sync.config_store import (
    file_lock,
    is_source_checkout,
    resolve_data_dir,
    resolve_default_rclone_exe,
    resolve_repo_root,
)
from antigravity_chrome_sync.models import (
    Config,
    ErrorCode,
    StderrLogger,
    TokenHealth,
    _parse_int,
    redact_secrets,
    utc_now_iso,
)
from antigravity_chrome_sync.proxy_env import build_proxy_env, build_urllib_opener

DRIVE_API_BASE = "https://www.googleapis.com/drive/v3"
DRIVE_UPLOAD_BASE = "https://www.googleapis.com/upload/drive/v3"
OAUTH2_TOKEN_URL = "https://oauth2.googleapis.com/token"
DRIVE_FOLDER_MIME = "application/vnd.google-apps.folder"

TOKEN_EXPIRY_BUFFER_SEC = 120
MULTIPART_UPLOAD_MAX_BYTES = 5 * 1024 * 1024  # 5 MiB (Drive API v3 multipart limit)
RESUMABLE_CHUNK_BYTES = 4 * 1024 * 1024       # 4 MiB (multiple of 256 KiB)
DOWNLOAD_CHUNK_BYTES = 65536
RETRY_BACKOFF_BASE_SEC = 0.5
TOKEN_HEALTH_PROBE_TIMEOUT_SEC = 8.0
TRANSIENT_HTTP_STATUSES = frozenset({429, 500, 502, 503, 504})

_FILE_FIELDS = "id,name,mimeType,modifiedTime,size,md5Checksum,parents,owners(emailAddress,me)"
_LIST_FIELDS = f"nextPageToken,files({_FILE_FIELDS})"
_RANGE_LAST_BYTE_RE = re.compile(r"bytes=\d+-(\d+)")
_EMAIL_LOCAL_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$")
_EMAIL_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _sanitize_details(
    value: Any,
    extra_secrets: tuple[str, ...],
) -> Any:
    if isinstance(value, str):
        return redact_secrets(value, extra_secrets)
    if isinstance(value, Mapping):
        return {str(k): _sanitize_details(v, extra_secrets) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_details(item, extra_secrets) for item in value]
    return value


class DriveError(Exception):
    """Structured error raised by Google Drive / rclone operations with secret redaction."""

    def __init__(
        self,
        code: ErrorCode,
        message: str,
        *,
        status_code: int | None = None,
        details: Mapping[str, Any] | None = None,
        extra_secrets: Iterable[str] = (),
    ) -> None:
        secrets_tuple = tuple(s for s in extra_secrets if isinstance(s, str) and len(s) >= 4)
        safe_message = redact_secrets(message, secrets_tuple)
        super().__init__(safe_message)
        self.code = code
        self.message = safe_message
        self.status_code = status_code
        self.details: dict[str, Any] = _sanitize_details(dict(details), secrets_tuple) if details else {}


@dataclass
class DriveFile:
    """Metadata representation of a Google Drive file or folder."""

    id: str
    name: str
    mime_type: str = ""
    modified_time: str = ""
    size: int = 0
    md5_checksum: str = ""
    parents: list[str] = field(default_factory=list)
    owners: list[dict[str, Any]] = field(default_factory=list)

    @property
    def is_folder(self) -> bool:
        return self.mime_type == DRIVE_FOLDER_MIME

    @property
    def owned_by_me(self) -> bool:
        return any(bool(owner.get("me")) for owner in self.owners if isinstance(owner, Mapping))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "mime_type": self.mime_type,
            "modified_time": self.modified_time,
            "size": self.size,
            "md5_checksum": self.md5_checksum,
            "parents": list(self.parents),
            "owners": [dict(owner) for owner in self.owners],
        }

    @classmethod
    def from_api(cls, data: Mapping[str, Any]) -> DriveFile:
        raw_parents = data.get("parents", [])
        parents = [str(p) for p in raw_parents if p] if isinstance(raw_parents, list) else []

        raw_owners = data.get("owners", [])
        owners = (
            [dict(item) for item in raw_owners if isinstance(item, Mapping)]
            if isinstance(raw_owners, list)
            else []
        )

        return cls(
            id=str(data.get("id", "") or ""),
            name=str(data.get("name", "") or ""),
            mime_type=str(data.get("mimeType", "") or ""),
            modified_time=str(data.get("modifiedTime", "") or ""),
            size=_parse_int(data.get("size"), 0),
            md5_checksum=str(data.get("md5Checksum", "") or ""),
            parents=parents,
            owners=owners,
        )


@dataclass
class SyncPermsResult:
    """Result summary of silent folder permission synchronization."""

    folder_id: str
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    unchanged: list[str] = field(default_factory=list)
    skipped_owners: list[str] = field(default_factory=list)
    permission_ids: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "folder_id": self.folder_id,
            "added": list(self.added),
            "removed": list(self.removed),
            "unchanged": list(self.unchanged),
            "skipped_owners": list(self.skipped_owners),
            "permission_ids": dict(self.permission_ids),
        }


def _escape_drive_query(value: str) -> str:
    """Escape backslashes then single quotes for Google Drive query strings."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _parse_expiry(raw: Any) -> datetime | None:
    """Parse RFC3339/ISO-8601 expiry timestamp into a UTC datetime."""
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    text = re.sub(r"(\.\d{6})\d{3,}(?=$|[+-]\d{2}:?\d{2}$)", r"\1", text)
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _atomic_replace_with_retry(
    src_tmp: Path,
    dest: Path,
    *,
    retries: int = 6,
    delay: float = 0.1,
) -> None:
    """Atomically replace dest with src_tmp, retrying transient Windows file locks."""
    attempts = max(1, retries)
    for attempt in range(attempts):
        try:
            os.replace(src_tmp, dest)
            return
        except OSError:
            if attempt >= attempts - 1:
                raise
            time.sleep(delay * (attempt + 1))


def _normalize_email(raw_email: str) -> str:
    """Validate and normalize an email address for Drive permissions."""
    norm = str(raw_email or "").strip().lower()
    if not norm or any(ch.isspace() for ch in norm):
        raise ValueError("Empty or whitespace email address")
    local, sep, domain = norm.partition("@")
    if not sep or not local or not domain or "@" in domain:
        raise ValueError(f"Malformed email address: {raw_email!r}")
    if not _EMAIL_LOCAL_RE.match(local):
        raise ValueError(f"Malformed email local part: {raw_email!r}")
    if "." not in domain or len(domain) > 253:
        raise ValueError(f"Malformed email domain: {raw_email!r}")
    labels = domain.split(".")
    if any(not _EMAIL_DOMAIN_LABEL_RE.match(label) for label in labels):
        raise ValueError(f"Malformed email domain label: {raw_email!r}")
    tld = labels[-1]
    if len(tld) < 2 or tld.isdigit():
        raise ValueError(f"Malformed email TLD: {raw_email!r}")
    return norm


def _get_header_ci(headers: Mapping[str, str], name: str) -> str:
    """Case-insensitive HTTP header lookup."""
    target = name.lower()
    for key, val in headers.items():
        if key.lower() == target:
            return str(val)
    return ""


_detect_source_root = _config_store.detect_source_root
_normalize_effective_repo_root = _config_store.normalize_effective_repo_root
_is_default_bundled_rclone_path = _config_store.is_default_bundled_rclone_path
_which_system_rclone = _config_store.which_system_rclone
_rclone_conf_lock = _config_store.rclone_conf_lock


class DriveClient:
    """Google Drive REST API v3 & rclone transport client."""

    def __init__(
        self,
        config: Config,
        proxy_url: str | None = None,
        logger: StderrLogger | None = None,
        *,
        repo_root: Path | None = None,
        data_dir: Path | None = None,
        drive_api_base: str = DRIVE_API_BASE,
        drive_upload_base: str = DRIVE_UPLOAD_BASE,
        oauth_token_url: str = OAUTH2_TOKEN_URL,
        timeout_sec: float = 30.0,
        transfer_timeout_sec: float = 120.0,
    ) -> None:
        self.config = config
        self.proxy_url = config.proxy_url if proxy_url is None else proxy_url
        self.logger = logger if logger is not None else StderrLogger(component="drive_client")
        self.repo_root = _normalize_effective_repo_root(repo_root)
        self._data_dir = Path(data_dir).expanduser().resolve() if data_dir is not None else None
        self.drive_api_base = drive_api_base.rstrip("/")
        self.drive_upload_base = drive_upload_base.rstrip("/")
        self.oauth_token_url = oauth_token_url
        self.timeout_sec = float(timeout_sec)
        self.transfer_timeout_sec = float(transfer_timeout_sec)

        self._known_secrets: list[str] = []
        if config.oauth_client.client_secret.strip():
            self._register_secret(config.oauth_client.client_secret.strip())

        self._rclone_conf_path = self._resolve_optional_path(config.rclone_conf)
        self._rclone_exe_path = self._resolve_rclone_executable(config.rclone_exe)

    def _fallback_base_dir(self) -> Path:
        if self.repo_root is not None:
            return self.repo_root
        if self._data_dir is not None:
            return self._data_dir
        return resolve_data_dir(None, repo_root=None)

    def _resolve_rclone_executable(self, raw_exe: str) -> Path:
        exe_name = "rclone.exe" if os.name == "nt" else "rclone"
        fallback_names = (exe_name, "rclone.exe") if os.name != "nt" else (exe_name,)
        managed_cand = (
            (self._data_dir / "bin" / exe_name).resolve(strict=False)
            if self._data_dir is not None
            else None
        )
        managed_windows_cand = (
            (self._data_dir / "bin" / "rclone.exe").resolve(strict=False)
            if os.name != "nt" and self._data_dir is not None
            else None
        )
        stripped = (raw_exe or "").strip()
        if stripped:
            candidate = Path(stripped).expanduser()
            if candidate.is_absolute():
                if candidate.is_file():
                    return candidate.resolve()
                if _is_default_bundled_rclone_path(stripped):
                    if managed_cand is not None and managed_cand.is_file():
                        return managed_cand
                    if managed_windows_cand is not None and managed_windows_cand.is_file():
                        return managed_windows_cand
                    sys_hit = _which_system_rclone()
                    if sys_hit is not None:
                        return sys_hit
                return candidate.resolve(strict=False)
            if "/" in stripped or "\\" in stripped:
                if self.repo_root is not None:
                    rel_candidate = (self.repo_root / candidate).resolve()
                    if rel_candidate.is_file():
                        return rel_candidate
                if _is_default_bundled_rclone_path(stripped):
                    if managed_cand is not None and managed_cand.is_file():
                        return managed_cand
                    if managed_windows_cand is not None and managed_windows_cand.is_file():
                        return managed_windows_cand
                    sys_hit = _which_system_rclone()
                    if sys_hit is not None:
                        return sys_hit
                return (self._fallback_base_dir() / candidate).resolve(strict=False)

            found = shutil.which(stripped)
            if found:
                return Path(found).resolve(strict=False)
            if stripped.lower() in {"rclone", "rclone.exe"} and managed_cand is not None and managed_cand.is_file():
                return managed_cand
            if stripped.lower() in {"rclone", "rclone.exe"} and managed_windows_cand is not None and managed_windows_cand.is_file():
                return managed_windows_cand
            if self.repo_root is not None:
                for name in fallback_names:
                    rel_candidate = (self.repo_root / "bin" / name).resolve()
                    if rel_candidate.is_file():
                        return rel_candidate
            return (self._fallback_base_dir() / candidate).resolve(strict=False)

        resolved_default = resolve_default_rclone_exe(self.repo_root, data_dir=self._data_dir)
        default_path = Path(resolved_default).expanduser()
        if default_path.is_absolute() and default_path.is_file():
            return default_path.resolve()
        sys_hit = _which_system_rclone()
        if sys_hit is not None:
            return sys_hit
        if self.repo_root is not None:
            for name in fallback_names:
                bundled = (self.repo_root / "bin" / name).resolve()
                if bundled.is_file():
                    return bundled
        return default_path.resolve(strict=False)

    def _resolve_optional_path(self, raw_path: str) -> Path | None:
        stripped = (raw_path or "").strip()
        if not stripped:
            return None
        candidate = Path(stripped).expanduser()
        if not candidate.is_absolute():
            candidate = self._fallback_base_dir() / candidate
        return candidate.resolve()

    def _register_secret(self, secret: str) -> None:
        if isinstance(secret, str) and len(secret) >= 4:
            if secret not in self._known_secrets:
                self._known_secrets.append(secret)
            self.logger.add_secret(secret)

    def _error(
        self,
        code: ErrorCode,
        message: str,
        *,
        status_code: int | None = None,
        details: Mapping[str, Any] | None = None,
    ) -> DriveError:
        return DriveError(
            code,
            message,
            status_code=status_code,
            details=details,
            extra_secrets=self._known_secrets,
        )

    def _opener(self) -> urllib.request.OpenerDirector:
        return build_urllib_opener(proxy_url=self.proxy_url)

    def _subprocess_env(self) -> dict[str, str]:
        return build_proxy_env(proxy_url=self.proxy_url)

    def _remote_name(self) -> str:
        name = (self.config.remote_name or "").strip()
        if not name:
            raise self._error(ErrorCode.CONFIG_ERROR, "remote_name is empty in config")
        return name

    def _read_rclone_section(self) -> tuple[configparser.ConfigParser, dict[str, Any]]:
        if self._rclone_conf_path is None:
            raise self._error(ErrorCode.CONFIG_ERROR, "rclone_conf path is not configured")
        if not self._rclone_conf_path.is_file():
            raise self._error(
                ErrorCode.CONFIG_ERROR,
                f"rclone.conf not found at {self._rclone_conf_path}",
                details={"rclone_conf": str(self._rclone_conf_path)},
            )

        cp = configparser.ConfigParser(interpolation=None)
        cp.optionxform = str  # preserve exact INI option casing
        try:
            with self._rclone_conf_path.open("r", encoding="utf-8") as fh:
                cp.read_file(fh)
        except (OSError, configparser.Error, UnicodeDecodeError) as exc:
            raise self._error(
                ErrorCode.CONFIG_ERROR,
                f"Failed to read rclone.conf: {exc}",
                details={"rclone_conf": str(self._rclone_conf_path)},
            ) from exc

        remote_name = self._remote_name()
        if not cp.has_section(remote_name):
            raise self._error(
                ErrorCode.CONFIG_ERROR,
                f"Section [{remote_name}] missing in rclone.conf",
                details={"remote_name": remote_name},
            )

        ini_secret = cp.get(remote_name, "client_secret", fallback="").strip()
        if ini_secret:
            self._register_secret(ini_secret)

        raw_token = cp.get(remote_name, "token", fallback="").strip()
        if not raw_token:
            raise self._error(
                ErrorCode.CONFIG_ERROR,
                f"Option 'token' missing in [{remote_name}]",
                details={"remote_name": remote_name},
            )
        self._register_secret(raw_token)

        try:
            token_data = json.loads(raw_token)
        except json.JSONDecodeError as exc:
            raise self._error(
                ErrorCode.CONFIG_ERROR,
                f"Malformed JSON in [{remote_name}].token: {exc}",
                details={"remote_name": remote_name},
            ) from exc

        if not isinstance(token_data, dict):
            raise self._error(
                ErrorCode.CONFIG_ERROR,
                f"Expected JSON object in [{remote_name}].token",
                details={"remote_name": remote_name},
            )

        for key in ("access_token", "refresh_token"):
            val = token_data.get(key)
            if isinstance(val, str) and val.strip():
                self._register_secret(val.strip())

        return cp, token_data

    def _resolve_oauth_client(
        self,
        cp: configparser.ConfigParser,
    ) -> tuple[str | None, str | None]:
        if self.config.oauth_client.is_configured():
            return (
                self.config.oauth_client.client_id.strip(),
                self.config.oauth_client.client_secret.strip(),
            )
        remote_name = self._remote_name()
        cid = cp.get(remote_name, "client_id", fallback="").strip()
        csec = cp.get(remote_name, "client_secret", fallback="").strip()
        if cid and csec:
            self._register_secret(csec)
            return cid, csec
        return None, None

    def _is_token_expiring(self, token_data: Mapping[str, Any]) -> bool:
        access_token = str(token_data.get("access_token", "") or "").strip()
        if not access_token:
            return True
        expiry_dt = _parse_expiry(token_data.get("expiry"))
        if expiry_dt is None:
            return False
        return expiry_dt <= datetime.now(timezone.utc) + timedelta(seconds=TOKEN_EXPIRY_BUFFER_SEC)

    def _write_rclone_token(
        self,
        cp: configparser.ConfigParser,
        token_data: Mapping[str, Any],
    ) -> None:
        if self._rclone_conf_path is None:
            raise self._error(ErrorCode.CONFIG_ERROR, "rclone_conf path is not configured")
        remote_name = self._remote_name()
        serialized_token = json.dumps(dict(token_data), separators=(",", ":"), ensure_ascii=False)
        self._register_secret(serialized_token)
        cp.set(remote_name, "token", serialized_token)

        buf = io.StringIO()
        cp.write(buf, space_around_delimiters=True)
        rendered = buf.getvalue()

        target = self._rclone_conf_path
        with _rclone_conf_lock(target):
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            tmp_path = target.parent / f".{target.name}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}"
            try:
                fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(rendered)
                    fh.flush()
                    os.fsync(fh.fileno())
                if os.name != "nt":
                    os.chmod(tmp_path, 0o600)
                _atomic_replace_with_retry(tmp_path, target)
                if os.name != "nt":
                    try:
                        os.chmod(target, 0o600)
                    except OSError:
                        pass
            except OSError as exc:
                raise self._error(
                    ErrorCode.IO_ERROR,
                    f"Failed to atomically persist refreshed token to {target}: {exc}",
                ) from exc
            finally:
                if tmp_path.exists():
                    try:
                        tmp_path.unlink()
                    except OSError:
                        pass

    def _refresh_via_oauth_http(
        self,
        cp: configparser.ConfigParser,
        token_data: Mapping[str, Any],
        client_id: str,
        client_secret: str,
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        effective_timeout = self.timeout_sec if timeout is None else timeout
        refresh_token = str(token_data.get("refresh_token", "") or "").strip()
        if not refresh_token:
            raise self._error(
                ErrorCode.TOKEN_EXPIRED,
                "Cannot refresh OAuth token: refresh_token is missing",
            )

        form_bytes = urllib.parse.urlencode(
            {
                "client_id": client_id,
                "client_secret": client_secret,
                "refresh_token": refresh_token,
                "grant_type": "refresh_token",
            }
        ).encode("utf-8")

        req = urllib.request.Request(
            self.oauth_token_url,
            data=form_bytes,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )

        opener = self._opener()
        try:
            with opener.open(req, timeout=effective_timeout) as resp:
                raw_body = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace") if exc.fp is not None else ""
            err_code = ""
            err_desc = ""
            try:
                err_json = json.loads(err_body)
                if isinstance(err_json, dict):
                    err_code = str(err_json.get("error", "") or "")
                    err_desc = str(err_json.get("error_description", "") or "")
            except json.JSONDecodeError:
                pass

            combined_lower = f"{err_code} {err_desc} {err_body}".lower()
            if err_code == "invalid_grant" or "expired or revoked" in combined_lower:
                raise self._error(
                    ErrorCode.TOKEN_EXPIRED,
                    f"OAuth refresh token expired or revoked ({exc.code}): {err_desc or err_code or err_body}",
                    status_code=exc.code,
                ) from exc
            if err_code in {"invalid_client", "unauthorized_client"} or exc.code == 401:
                raise self._error(
                    ErrorCode.AUTH_ERROR,
                    f"OAuth client authentication failed ({exc.code}): {err_desc or err_code or err_body}",
                    status_code=exc.code,
                ) from exc
            raise self._error(
                ErrorCode.AUTH_ERROR,
                f"OAuth token refresh failed with HTTP {exc.code}: {err_desc or err_code or err_body}",
                status_code=exc.code,
            ) from exc
        except (
            urllib.error.URLError,
            TimeoutError,
            OSError,
            http.client.HTTPException,
            ssl.SSLError,
        ) as exc:
            raise self._error(
                ErrorCode.NETWORK_ERROR,
                f"Network error during OAuth token refresh: {exc}",
            ) from exc

        try:
            payload = json.loads(raw_body)
        except json.JSONDecodeError as exc:
            raise self._error(
                ErrorCode.AUTH_ERROR,
                f"Malformed JSON from OAuth token endpoint: {exc}",
            ) from exc

        if not isinstance(payload, dict) or not str(payload.get("access_token", "") or "").strip():
            raise self._error(
                ErrorCode.AUTH_ERROR,
                "OAuth token endpoint response missing access_token",
            )

        new_access = str(payload["access_token"]).strip()
        self._register_secret(new_access)

        updated = dict(token_data)
        updated["access_token"] = new_access
        if payload.get("token_type"):
            updated["token_type"] = str(payload["token_type"])
        else:
            updated.setdefault("token_type", "Bearer")

        if payload.get("refresh_token"):
            new_refresh = str(payload["refresh_token"]).strip()
            if new_refresh:
                self._register_secret(new_refresh)
                updated["refresh_token"] = new_refresh

        if "expires_in" in payload:
            expires_in = _parse_int(payload.get("expires_in"), 3600)
            if expires_in > 0:
                updated["expires_in"] = expires_in
                expiry_dt = datetime.now(timezone.utc) + timedelta(seconds=expires_in)
                updated["expiry"] = expiry_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")

        self._write_rclone_token(cp, updated)
        return updated

    def _refresh_via_rclone(self, *, timeout: float | None = None) -> dict[str, Any]:
        effective_timeout = self.timeout_sec if timeout is None else timeout
        if self._rclone_conf_path is None:
            raise self._error(ErrorCode.CONFIG_ERROR, "rclone_conf path is not configured")

        with _rclone_conf_lock(self._rclone_conf_path):
            if not self._rclone_conf_path.is_file():
                raise self._error(
                    ErrorCode.CONFIG_ERROR,
                    f"rclone.conf not found at {self._rclone_conf_path}",
                    details={"rclone_conf": str(self._rclone_conf_path)},
                )
            if not self._rclone_exe_path.is_file():
                raise self._error(
                    ErrorCode.RCLONE_NOT_FOUND,
                    f"rclone executable not found at {self._rclone_exe_path}",
                    details={"rclone_exe": str(self._rclone_exe_path)},
                )

            remote_name = self._remote_name()
            cmd = [
                str(self._rclone_exe_path),
                "--config",
                str(self._rclone_conf_path),
                "lsd",
                f"{remote_name}:",
                "--max-depth",
                "1",
            ]
            if self.config.oauth_client.is_configured():
                csec = self.config.oauth_client.client_secret.strip()
                self._register_secret(csec)
                cmd.extend(
                    [
                        "--drive-client-id",
                        self.config.oauth_client.client_id.strip(),
                        "--drive-client-secret",
                        csec,
                    ]
                )
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    stdin=subprocess.DEVNULL,
                    env=self._subprocess_env(),
                    timeout=effective_timeout,
                )
            except FileNotFoundError as exc:
                raise self._error(
                    ErrorCode.RCLONE_NOT_FOUND,
                    f"rclone executable not found: {exc}",
                ) from exc
            except subprocess.TimeoutExpired as exc:
                raise self._error(
                    ErrorCode.NETWORK_ERROR,
                    f"rclone token refresh timed out after {effective_timeout}s",
                ) from exc
            except OSError as exc:
                raise self._error(
                    ErrorCode.RCLONE_ERROR,
                    f"Failed to invoke rclone: {exc}",
                ) from exc

            if proc.returncode != 0:
                err_text = f"{proc.stderr}\n{proc.stdout}".strip()
                lowered = err_text.lower()
                if (
                    "invalid_grant" in lowered
                    or "token has been expired" in lowered
                    or "oauth2: cannot fetch token" in lowered
                ):
                    raise self._error(
                        ErrorCode.TOKEN_EXPIRED,
                        f"rclone OAuth token expired or revoked: {err_text}",
                    )
                if any(
                    kw in lowered
                    for kw in ("proxyconnect", "connection refused", "dial tcp", "i/o timeout", "tls handshake timeout")
                ):
                    raise self._error(
                        ErrorCode.NETWORK_ERROR,
                        f"Network error during rclone refresh: {err_text}",
                    )
                raise self._error(
                    ErrorCode.RCLONE_ERROR,
                    f"rclone refresh failed (exit {proc.returncode}): {err_text}",
                )

            _, refreshed_token = self._read_rclone_section()
            access_token = str(refreshed_token.get("access_token", "") or "").strip()
            if not access_token or self._is_token_expiring(refreshed_token):
                raise self._error(
                    ErrorCode.TOKEN_EXPIRED,
                    "rclone completed without refreshing expired access_token",
                )
            return refreshed_token

    def _refresh_access_token(
        self,
        cp: configparser.ConfigParser,
        token_data: Mapping[str, Any],
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        client_id, client_secret = self._resolve_oauth_client(cp)
        with self.logger.timed_step(
            "refresh_token",
            message="Refreshing Google Drive OAuth token",
            extra={"mode": "oauth_http" if client_id else "rclone"},
        ):
            if client_id and client_secret:
                return self._refresh_via_oauth_http(
                    cp,
                    token_data,
                    client_id,
                    client_secret,
                    timeout=timeout,
                )
            return self._refresh_via_rclone(timeout=timeout)

    def _ensure_access_token(
        self,
        *,
        force_refresh: bool = False,
        timeout: float | None = None,
    ) -> str:
        cp, token_data = self._read_rclone_section()
        if force_refresh or self._is_token_expiring(token_data):
            if self._rclone_conf_path is None:
                raise self._error(ErrorCode.CONFIG_ERROR, "rclone_conf path is not configured")
            prior_access = str(token_data.get("access_token", "") or "").strip()
            with _rclone_conf_lock(self._rclone_conf_path):
                cp, latest_token = self._read_rclone_section()
                latest_access = str(latest_token.get("access_token", "") or "").strip()
                if (
                    latest_access
                    and latest_access != prior_access
                    and not self._is_token_expiring(latest_token)
                ):
                    token_data = latest_token
                else:
                    token_data = self._refresh_access_token(cp, latest_token, timeout=timeout)
        access_token = str(token_data.get("access_token", "") or "").strip()
        if not access_token:
            raise self._error(ErrorCode.AUTH_ERROR, "OAuth access_token is empty")
        self._register_secret(access_token)
        return access_token

    @staticmethod
    def _build_url(base_url: str, params: Mapping[str, Any] | None = None) -> str:
        if not params:
            return base_url
        filtered = {str(k): str(v) for k, v in params.items() if v is not None and str(v) != ""}
        if not filtered:
            return base_url
        sep = "&" if "?" in base_url else "?"
        return f"{base_url}{sep}{urllib.parse.urlencode(filtered)}"

    def _parse_http_error_message(self, exc: urllib.error.HTTPError) -> tuple[str, dict[str, Any]]:
        raw = ""
        if exc.fp is not None:
            try:
                raw = exc.read().decode("utf-8", errors="replace")
            except OSError:
                raw = ""
        details: dict[str, Any] = {"status_code": exc.code}
        if raw:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict) and isinstance(parsed.get("error"), dict):
                    err_obj = parsed["error"]
                    msg = str(err_obj.get("message") or raw)
                    details["reason"] = str(err_obj.get("status") or "")
                    errors_list = err_obj.get("errors")
                    if isinstance(errors_list, list) and errors_list and isinstance(errors_list[0], Mapping):
                        details["error_reason"] = str(errors_list[0].get("reason") or "")
                    return msg, details
            except json.JSONDecodeError:
                pass
            return raw, details
        return str(exc.reason or f"HTTP {exc.code}"), details

    @staticmethod
    def _is_rate_limit_403(err_msg: str, details: Mapping[str, Any]) -> bool:
        """Distinguish transient Drive 403 rate-limit/query quota errors from permission or storage errors."""
        error_reason = str(details.get("error_reason", "") or "").strip()
        msg_lower = (err_msg or "").lower()
        if error_reason == "storageQuotaExceeded" or "storage quota" in msg_lower:
            return False
        if error_reason in {"rateLimitExceeded", "userRateLimitExceeded", "quotaExceeded"}:
            return True
        return any(
            phrase in msg_lower
            for phrase in (
                "quota exceeded for quota metric",
                "user rate limit exceeded",
                "rate limit exceeded",
                "queries per minute",
                "requests per minute",
            )
        )

    def _execute_with_auth_retry(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        timeout: float | None = None,
        expected_statuses: tuple[int, ...] = (200, 201, 204),
        stream_to_path: Path | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        effective_timeout = self.timeout_sec if timeout is None else timeout
        retried_auth = False
        transient_attempt = 0
        rate_limit_attempt = 0
        max_transient_retries = 2
        max_rate_limit_retries = 2 if effective_timeout <= TOKEN_HEALTH_PROBE_TIMEOUT_SEC else 5

        while True:
            token = self._ensure_access_token(force_refresh=False, timeout=effective_timeout)
            req_headers = {"Authorization": f"Bearer {token}"}
            if headers:
                req_headers.update(headers)

            req = urllib.request.Request(
                url,
                data=body,
                headers=req_headers,
                method=method,
            )
            opener = self._opener()

            try:
                with opener.open(req, timeout=effective_timeout) as resp:
                    status = int(resp.status)
                    resp_headers = {k: v for k, v in resp.headers.items()}
                    if stream_to_path is not None:
                        is_chunked = bool(getattr(resp, "chunked", False)) or (
                            "chunked" in _get_header_ci(resp_headers, "Transfer-Encoding").lower()
                        )
                        content_encoding = _get_header_ci(resp_headers, "Content-Encoding").strip().lower()
                        expected_len: int | None = None
                        if not is_chunked and content_encoding in ("", "identity"):
                            raw_cl = _get_header_ci(resp_headers, "Content-Length").strip()
                            if raw_cl:
                                try:
                                    parsed_cl = int(raw_cl)
                                except ValueError:
                                    parsed_cl = -1
                                if parsed_cl >= 0:
                                    expected_len = parsed_cl

                        bytes_written = 0
                        with stream_to_path.open("wb") as fh:
                            while chunk := resp.read(DOWNLOAD_CHUNK_BYTES):
                                fh.write(chunk)
                                bytes_written += len(chunk)
                            fh.flush()
                            os.fsync(fh.fileno())
                        if expected_len is not None and bytes_written < expected_len:
                            raise http.client.IncompleteRead(b"", expected_len - bytes_written)
                        resp_body = b""
                    else:
                        resp_body = resp.read()
                    return status, resp_headers, resp_body

            except urllib.error.HTTPError as exc:
                if exc.code in expected_statuses:
                    resp_headers = {k: v for k, v in exc.headers.items()} if exc.headers else {}
                    resp_body = exc.read() if exc.fp is not None else b""
                    return int(exc.code), resp_headers, resp_body

                if exc.code == 401:
                    if not retried_auth:
                        retried_auth = True
                        self.logger.log(
                            "drive_http_auth_retry",
                            status="info",
                            retries=1,
                            message="Received HTTP 401 from Drive API; refreshing token and retrying once",
                        )
                        # Force refresh now, then loop once more
                        self._ensure_access_token(force_refresh=True, timeout=effective_timeout)
                        continue
                    err_msg, details = self._parse_http_error_message(exc)
                    raise self._error(
                        ErrorCode.AUTH_ERROR,
                        f"Drive API authentication failed after retry (401): {err_msg}",
                        status_code=401,
                        details=details,
                    ) from exc

                if exc.code == 403:
                    err_msg, details = self._parse_http_error_message(exc)
                    if self._is_rate_limit_403(err_msg, details) and rate_limit_attempt < max_rate_limit_retries:
                        rate_limit_attempt += 1
                        delay = min(
                            6.0,
                            RETRY_BACKOFF_BASE_SEC * (2 ** (rate_limit_attempt - 1)) + random.uniform(0.05, 0.25),
                        )
                        self.logger.log(
                            "drive_http_rate_limit_retry",
                            status="info",
                            retries=rate_limit_attempt,
                            message=f"Transient Drive 403 rate limit; retrying in {delay:.2f}s",
                        )
                        time.sleep(delay)
                        continue
                    raise self._error(
                        ErrorCode.DRIVE_API_ERROR,
                        f"Drive API {method} failed ({exc.code}): {err_msg}",
                        status_code=exc.code,
                        details=details,
                    ) from exc

                if exc.code in TRANSIENT_HTTP_STATUSES and transient_attempt < max_transient_retries:
                    transient_attempt += 1
                    self.logger.log(
                        "drive_http_transient_retry",
                        status="info",
                        retries=transient_attempt,
                        message=f"Transient HTTP {exc.code} from Drive API; retrying",
                    )
                    time.sleep(RETRY_BACKOFF_BASE_SEC * transient_attempt)
                    continue

                err_msg, details = self._parse_http_error_message(exc)
                raise self._error(
                    ErrorCode.DRIVE_API_ERROR,
                    f"Drive API {method} failed ({exc.code}): {err_msg}",
                    status_code=exc.code,
                    details=details,
                ) from exc

            except (
                urllib.error.URLError,
                TimeoutError,
                OSError,
                http.client.HTTPException,
                ssl.SSLError,
            ) as exc:
                raise self._error(
                    ErrorCode.NETWORK_ERROR,
                    f"Network error calling Drive API ({method}): {exc}",
                ) from exc

    def _request_json(
        self,
        method: str,
        url: str,
        *,
        params: Mapping[str, Any] | None = None,
        json_body: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        full_url = self._build_url(url, params)
        req_headers = dict(headers) if headers else {}
        body_bytes: bytes | None = None
        if json_body is not None:
            body_bytes = json.dumps(dict(json_body), ensure_ascii=False).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json; charset=UTF-8")

        status, _, resp_bytes = self._execute_with_auth_retry(
            method,
            full_url,
            headers=req_headers,
            body=body_bytes,
            timeout=timeout,
        )
        if status == 204 or not resp_bytes.strip():
            return {}
        try:
            parsed = json.loads(resp_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise self._error(
                ErrorCode.DRIVE_API_ERROR,
                f"Invalid JSON response from Drive API: {exc}",
                status_code=status,
            ) from exc
        if not isinstance(parsed, dict):
            raise self._error(
                ErrorCode.DRIVE_API_ERROR,
                f"Expected JSON object from Drive API, got {type(parsed).__name__}",
                status_code=status,
            )
        return parsed

    def check_token_health(self) -> TokenHealth:
        """Probe Drive API /about to verify token validity without raising or leaking secrets."""
        checked_at = utc_now_iso()
        probe_timeout = min(self.timeout_sec, TOKEN_HEALTH_PROBE_TIMEOUT_SEC)
        try:
            with self.logger.timed_step("check_token_health", message="Probing Google Drive token health"):
                self._request_json(
                    "GET",
                    f"{self.drive_api_base}/about",
                    params={"fields": "user(emailAddress,displayName)"},
                    timeout=probe_timeout,
                )
            return TokenHealth(valid=True, checked_at=checked_at, error="")
        except Exception as exc:
            safe_err = redact_secrets(str(exc), self._known_secrets)
            return TokenHealth(valid=False, checked_at=checked_at, error=safe_err)

    def _verify_folder_id(self, folder_id: str) -> bool:
        candidate = (folder_id or "").strip()
        if not candidate:
            return False
        try:
            meta = self._request_json(
                "GET",
                f"{self.drive_api_base}/files/{urllib.parse.quote(candidate, safe='')}",
                params={"fields": "id,name,mimeType,trashed,parents"},
            )
        except DriveError as exc:
            if exc.status_code == 404:
                return False
            raise
        return (
            meta.get("mimeType") == DRIVE_FOLDER_MIME
            and not bool(meta.get("trashed", False))
        )

    def _find_or_create_folder(self, name: str, parent_id: str) -> str:
        escaped_name = _escape_drive_query(name)
        escaped_parent = _escape_drive_query(parent_id)
        query = (
            f"name = '{escaped_name}' and '{escaped_parent}' in parents "
            f"and mimeType = '{DRIVE_FOLDER_MIME}' and trashed = false"
        )
        found = self._request_json(
            "GET",
            f"{self.drive_api_base}/files",
            params={
                "q": query,
                "fields": "files(id,name,mimeType,parents)",
                "orderBy": "createdTime asc",
                "pageSize": 10,
            },
        )
        files = found.get("files", [])
        if isinstance(files, list) and files:
            if len(files) > 1:
                self.logger.log(
                    "duplicate_drive_folder",
                    status="warn",
                    level="WARN",
                    message=f"Found {len(files)} Drive folders named {name!r}; reusing oldest",
                )
            folder_id = str(files[0].get("id", "") or "").strip()
            if folder_id:
                return folder_id

        created = self._request_json(
            "POST",
            f"{self.drive_api_base}/files",
            params={"fields": "id,name,mimeType,parents"},
            json_body={
                "name": name,
                "mimeType": DRIVE_FOLDER_MIME,
                "parents": [parent_id],
            },
        )
        created_id = str(created.get("id", "") or "").strip()
        if not created_id:
            raise self._error(
                ErrorCode.DRIVE_API_ERROR,
                f"Drive API did not return folder id when creating {name!r}",
            )
        return created_id

    def ensure_project_folders(self, project_name: str) -> dict[str, str]:
        """Ensure root, project, and applied/ Drive folders exist; return their folder IDs."""
        clean_project = (project_name or "").strip()
        if not clean_project:
            raise self._error(ErrorCode.INVALID_ARGS, "project_name must not be empty")

        root_name = (self.config.drive_root_folder or "").strip()
        if not root_name:
            raise self._error(ErrorCode.CONFIG_ERROR, "drive_root_folder must not be empty")

        with self.logger.timed_step(
            "ensure_project_folders",
            message=f"Ensuring Drive folder hierarchy for {clean_project}",
            extra={"project": clean_project},
        ):
            configured_root_id = (self.config.drive_root_folder_id or "").strip()
            if configured_root_id and self._verify_folder_id(configured_root_id):
                root_id = configured_root_id
            else:
                root_id = self._find_or_create_folder(root_name, "root")

            proj = self.config.get_project(clean_project)
            configured_proj_id = (proj.drive_folder_id or "").strip() if proj else ""
            if configured_proj_id and self._verify_folder_id(configured_proj_id):
                project_id = configured_proj_id
            else:
                project_id = self._find_or_create_folder(clean_project, root_id)

            configured_applied_id = (proj.applied_folder_id or "").strip() if proj else ""
            if configured_applied_id and self._verify_folder_id(configured_applied_id):
                applied_id = configured_applied_id
            else:
                applied_id = self._find_or_create_folder("applied", project_id)

        return {
            "root_id": root_id,
            "project_id": project_id,
            "applied_id": applied_id,
        }

    def list_files(self, folder_id: str, *, include_folders: bool = False) -> list[DriveFile]:
        """List non-trashed files inside folder_id, ordered by modifiedTime asc."""
        clean_folder = (folder_id or "").strip()
        if not clean_folder:
            raise self._error(ErrorCode.INVALID_ARGS, "folder_id must not be empty")

        escaped_folder = _escape_drive_query(clean_folder)
        query = f"'{escaped_folder}' in parents and trashed = false"
        if not include_folders:
            query += f" and mimeType != '{DRIVE_FOLDER_MIME}'"

        results: list[DriveFile] = []
        seen_tokens: set[str] = set()
        page_token: str | None = None

        with self.logger.timed_step(
            "list_files",
            message=f"Listing Drive folder {clean_folder}",
            extra={"folder_id": clean_folder, "include_folders": include_folders},
        ):
            while True:
                params: dict[str, Any] = {
                    "q": query,
                    "fields": _LIST_FIELDS,
                    "orderBy": "modifiedTime asc",
                    "pageSize": 1000,
                }
                if page_token:
                    params["pageToken"] = page_token

                payload = self._request_json(
                    "GET",
                    f"{self.drive_api_base}/files",
                    params=params,
                )
                raw_files = payload.get("files", [])
                if isinstance(raw_files, list):
                    for item in raw_files:
                        if not isinstance(item, Mapping):
                            continue
                        df = DriveFile.from_api(item)
                        if not include_folders and df.is_folder:
                            continue
                        results.append(df)

                next_token = str(payload.get("nextPageToken", "") or "").strip()
                if not next_token:
                    break
                if next_token in seen_tokens:
                    self.logger.log(
                        "list_files_pagination_guard",
                        status="warn",
                        level="WARN",
                        message="Duplicate nextPageToken received; stopping pagination loop",
                        extra={"folder_id": clean_folder},
                    )
                    break
                seen_tokens.add(next_token)
                page_token = next_token

        return results

    def _find_existing_file_meta_in_folder(self, folder_id: str, remote_name: str) -> DriveFile | None:
        escaped_folder = _escape_drive_query(folder_id)
        escaped_name = _escape_drive_query(remote_name)
        query = (
            f"name = '{escaped_name}' and '{escaped_folder}' in parents "
            f"and mimeType != '{DRIVE_FOLDER_MIME}' and trashed = false"
        )
        found = self._request_json(
            "GET",
            f"{self.drive_api_base}/files",
            params={
                "q": query,
                "fields": _LIST_FIELDS,
                "orderBy": "modifiedTime desc",
                "pageSize": 10,
            },
        )
        files = found.get("files", [])
        if isinstance(files, list) and files and isinstance(files[0], Mapping):
            existing_id = str(files[0].get("id", "") or "").strip()
            if existing_id:
                return DriveFile.from_api(files[0])
        return None

    def _find_existing_file_in_folder(self, folder_id: str, remote_name: str) -> str | None:
        meta = self._find_existing_file_meta_in_folder(folder_id, remote_name)
        return meta.id if meta is not None else None

    def _upload_multipart(
        self,
        method: str,
        target_url: str,
        metadata: Mapping[str, Any],
        file_bytes: bytes,
        content_type: str,
    ) -> DriveFile:
        boundary = f"antigravity_chrome_sync_{uuid.uuid4().hex}"
        meta_json = json.dumps(dict(metadata), ensure_ascii=False).encode("utf-8")
        body = (
            f"--{boundary}\r\n"
            f"Content-Type: application/json; charset=UTF-8\r\n\r\n"
        ).encode("utf-8") + meta_json + (
            f"\r\n--{boundary}\r\n"
            f"Content-Type: {content_type}\r\n\r\n"
        ).encode("utf-8") + file_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")

        full_url = self._build_url(
            target_url,
            {"uploadType": "multipart", "fields": _FILE_FIELDS},
        )
        _, _, resp_bytes = self._execute_with_auth_retry(
            method,
            full_url,
            headers={
                "Content-Type": f"multipart/related; boundary={boundary}",
                "Content-Length": str(len(body)),
            },
            body=body,
            timeout=self.transfer_timeout_sec,
        )
        try:
            parsed = json.loads(resp_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise self._error(
                ErrorCode.DRIVE_API_ERROR,
                f"Invalid JSON response from multipart upload: {exc}",
            ) from exc
        if not isinstance(parsed, dict):
            raise self._error(
                ErrorCode.DRIVE_API_ERROR,
                "Multipart upload response is not a JSON object",
            )
        return DriveFile.from_api(parsed)

    def _upload_resumable(
        self,
        method: str,
        target_url: str,
        metadata: Mapping[str, Any],
        local_path: Path,
        size_bytes: int,
        content_type: str,
    ) -> DriveFile:
        init_url = self._build_url(
            target_url,
            {"uploadType": "resumable", "fields": _FILE_FIELDS},
        )
        init_body = json.dumps(dict(metadata), ensure_ascii=False).encode("utf-8")
        _, init_headers, _ = self._execute_with_auth_retry(
            method,
            init_url,
            headers={
                "Content-Type": "application/json; charset=UTF-8",
                "X-Upload-Content-Type": content_type,
                "X-Upload-Content-Length": str(size_bytes),
            },
            body=init_body,
            timeout=self.timeout_sec,
        )
        session_uri = _get_header_ci(init_headers, "Location").strip()
        if not session_uri:
            raise self._error(
                ErrorCode.DRIVE_API_ERROR,
                "Resumable upload session initiation missing Location header",
            )

        offset = 0
        chunk_size = max(256 * 1024, RESUMABLE_CHUNK_BYTES)
        with local_path.open("rb") as fh:
            while offset < size_bytes:
                fh.seek(offset)
                chunk = fh.read(chunk_size)
                if not chunk:
                    break
                end = offset + len(chunk) - 1
                status, put_headers, put_body = self._execute_with_auth_retry(
                    "PUT",
                    session_uri,
                    headers={
                        "Content-Type": content_type,
                        "Content-Length": str(len(chunk)),
                        "Content-Range": f"bytes {offset}-{end}/{size_bytes}",
                    },
                    body=chunk,
                    timeout=self.transfer_timeout_sec,
                    expected_statuses=(200, 201, 308),
                )
                if status in (200, 201):
                    try:
                        parsed = json.loads(put_body.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                        raise self._error(
                            ErrorCode.DRIVE_API_ERROR,
                            f"Invalid JSON response from resumable upload completion: {exc}",
                            status_code=status,
                        ) from exc
                    if not isinstance(parsed, dict):
                        raise self._error(
                            ErrorCode.DRIVE_API_ERROR,
                            "Resumable upload completion response is not a JSON object",
                            status_code=status,
                        )
                    return DriveFile.from_api(parsed)

                # HTTP 308 Resume Incomplete (missing Range header means 0 bytes persisted)
                range_header = _get_header_ci(put_headers, "Range")
                match = _RANGE_LAST_BYTE_RE.search(range_header)
                next_offset = int(match.group(1)) + 1 if match else 0
                if next_offset <= offset:
                    raise self._error(
                        ErrorCode.DRIVE_API_ERROR,
                        f"Resumable upload offset did not advance (offset={offset}, next={next_offset})",
                    )
                offset = next_offset

        raise self._error(
            ErrorCode.DRIVE_API_ERROR,
            "Resumable upload finished chunks without server completion response",
        )

    def _upload_via_rclone(
        self,
        local_path: Path,
        project_name: str | None,
        remote_name: str,
        *,
        folder_id: str = "",
    ) -> None:
        if self._rclone_conf_path is None:
            raise self._error(ErrorCode.CONFIG_ERROR, "rclone_conf path is not configured")
        if not self._rclone_conf_path.is_file():
            raise self._error(
                ErrorCode.CONFIG_ERROR,
                f"rclone.conf not found at {self._rclone_conf_path}",
                details={"rclone_conf": str(self._rclone_conf_path)},
            )
        if not self._rclone_exe_path.is_file():
            raise self._error(
                ErrorCode.RCLONE_NOT_FOUND,
                f"rclone executable not found at {self._rclone_exe_path}",
            )

        rclone_remote = self._remote_name()
        clean_project = (project_name or "").strip().strip("/")
        clean_folder = (folder_id or "").strip()

        cmd = [
            str(self._rclone_exe_path),
            "--config",
            str(self._rclone_conf_path),
        ]
        if not clean_project and clean_folder:
            cmd.extend(
                [
                    "--drive-root-folder-id",
                    clean_folder,
                    "copyto",
                    str(local_path),
                    f"{rclone_remote}:{remote_name}",
                ]
            )
        else:
            root_seg = (self.config.drive_root_folder or "").strip().strip("/")
            parts = [p for p in (root_seg, clean_project, remote_name) if p]
            remote_dst = f"{rclone_remote}:{'/'.join(parts)}"
            cmd.extend(["copyto", str(local_path), remote_dst])

        if self.config.oauth_client.is_configured():
            csec = self.config.oauth_client.client_secret.strip()
            self._register_secret(csec)
            cmd.extend(
                [
                    "--drive-client-id",
                    self.config.oauth_client.client_id.strip(),
                    "--drive-client-secret",
                    csec,
                ]
            )

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                stdin=subprocess.DEVNULL,
                env=self._subprocess_env(),
                timeout=self.transfer_timeout_sec,
            )
        except FileNotFoundError as exc:
            raise self._error(ErrorCode.RCLONE_NOT_FOUND, f"rclone executable not found: {exc}") from exc
        except subprocess.TimeoutExpired as exc:
            raise self._error(
                ErrorCode.NETWORK_ERROR,
                f"rclone copyto upload timed out after {self.transfer_timeout_sec}s",
            ) from exc
        except OSError as exc:
            raise self._error(ErrorCode.RCLONE_ERROR, f"Failed to run rclone copyto upload: {exc}") from exc

        if proc.returncode != 0:
            err_text = f"{proc.stderr}\n{proc.stdout}".strip()
            lowered = err_text.lower()
            if (
                "invalid_grant" in lowered
                or "token has been expired" in lowered
                or "oauth2: cannot fetch token" in lowered
            ):
                raise self._error(
                    ErrorCode.TOKEN_EXPIRED,
                    f"rclone OAuth token expired or revoked during upload: {err_text}",
                )
            if any(
                kw in lowered
                for kw in ("proxyconnect", "connection refused", "dial tcp", "i/o timeout", "tls handshake timeout")
            ):
                raise self._error(
                    ErrorCode.NETWORK_ERROR,
                    f"Network error during rclone upload: {err_text}",
                )
            raise self._error(
                ErrorCode.RCLONE_ERROR,
                f"rclone copyto upload failed (exit {proc.returncode}): {err_text}",
            )

    def upload_file(
        self,
        local_path: str | Path,
        folder_id: str,
        remote_name: str,
        project_name: str | None = None,
    ) -> DriveFile:
        """Upload or update in-place a file into folder_id under remote_name."""
        clean_folder = (folder_id or "").strip()
        clean_name = (remote_name or "").strip()
        if not clean_folder or not clean_name:
            raise self._error(
                ErrorCode.INVALID_ARGS,
                "folder_id and remote_name must not be empty",
            )

        path = Path(local_path)
        if not path.is_file():
            raise self._error(
                ErrorCode.IO_ERROR,
                f"Local file to upload does not exist: {path}",
                details={"local_path": str(path)},
            )

        size_bytes = path.stat().st_size
        content_type = mimetypes.guess_type(clean_name)[0] or "application/octet-stream"

        with self.logger.timed_step(
            "upload_file",
            message=f"Uploading {clean_name} to folder {clean_folder}",
            extra={
                "folder_id": clean_folder,
                "remote_name": clean_name,
                "project": project_name or "",
                "size_bytes": size_bytes,
            },
        ):
            clean_project = (project_name or "").strip()
            if (
                clean_project
                and self.drive_upload_base == DRIVE_UPLOAD_BASE
                and self._rclone_exe_path.is_file()
            ):
                self._upload_via_rclone(path, clean_project, clean_name, folder_id=clean_folder)
                try:
                    uploaded_meta = self._find_existing_file_meta_in_folder(clean_folder, clean_name)
                    if uploaded_meta is not None:
                        return uploaded_meta
                except DriveError as exc:
                    if exc.code in {ErrorCode.TOKEN_EXPIRED, ErrorCode.AUTH_ERROR, ErrorCode.CONFIG_ERROR}:
                        raise
                    self.logger.log(
                        "upload_post_rclone_meta_warn",
                        status="warn",
                        level="WARN",
                        message=f"rclone upload succeeded but post-upload metadata lookup failed: {exc.message}",
                        extra={"folder_id": clean_folder, "remote_name": clean_name},
                    )
                return DriveFile(
                    id="",
                    name=clean_name,
                    modified_time=utc_now_iso(),
                    size=size_bytes,
                    parents=[clean_folder],
                )

            existing_id = self._find_existing_file_in_folder(clean_folder, clean_name)
            if existing_id:
                method = "PATCH"
                target_url = f"{self.drive_upload_base}/files/{urllib.parse.quote(existing_id, safe='')}"
                metadata: dict[str, Any] = {"name": clean_name}
            else:
                method = "POST"
                target_url = f"{self.drive_upload_base}/files"
                metadata = {"name": clean_name, "parents": [clean_folder]}

            if size_bytes <= MULTIPART_UPLOAD_MAX_BYTES:
                try:
                    file_bytes = path.read_bytes()
                except OSError as exc:
                    raise self._error(
                        ErrorCode.IO_ERROR,
                        f"Failed to read local file {path}: {exc}",
                    ) from exc
                return self._upload_multipart(method, target_url, metadata, file_bytes, content_type)

            return self._upload_resumable(method, target_url, metadata, path, size_bytes, content_type)

    def _download_via_rclone(self, remote_path: str, tmp_path: Path) -> None:
        if self._rclone_conf_path is None:
            raise self._error(ErrorCode.CONFIG_ERROR, "rclone_conf path is not configured")
        if not self._rclone_conf_path.is_file():
            raise self._error(
                ErrorCode.CONFIG_ERROR,
                f"rclone.conf not found at {self._rclone_conf_path}",
                details={"rclone_conf": str(self._rclone_conf_path)},
            )
        if not self._rclone_exe_path.is_file():
            raise self._error(
                ErrorCode.RCLONE_NOT_FOUND,
                f"rclone executable not found at {self._rclone_exe_path}",
            )

        remote_name = self._remote_name()
        cleaned_remote = remote_path.lstrip("/")
        cmd = [
            str(self._rclone_exe_path),
            "--config",
            str(self._rclone_conf_path),
            "copyto",
            f"{remote_name}:{cleaned_remote}",
            str(tmp_path),
        ]
        if self.config.oauth_client.is_configured():
            csec = self.config.oauth_client.client_secret.strip()
            self._register_secret(csec)
            cmd.extend(
                [
                    "--drive-client-id",
                    self.config.oauth_client.client_id.strip(),
                    "--drive-client-secret",
                    csec,
                ]
            )
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                stdin=subprocess.DEVNULL,
                env=self._subprocess_env(),
                timeout=self.transfer_timeout_sec,
            )
        except FileNotFoundError as exc:
            raise self._error(ErrorCode.RCLONE_NOT_FOUND, f"rclone executable not found: {exc}") from exc
        except subprocess.TimeoutExpired as exc:
            raise self._error(
                ErrorCode.NETWORK_ERROR,
                f"rclone copyto timed out after {self.transfer_timeout_sec}s",
            ) from exc
        except OSError as exc:
            raise self._error(ErrorCode.RCLONE_ERROR, f"Failed to run rclone copyto: {exc}") from exc

        if proc.returncode != 0:
            err_text = f"{proc.stderr}\n{proc.stdout}".strip()
            raise self._error(
                ErrorCode.RCLONE_ERROR,
                f"rclone copyto failed (exit {proc.returncode}): {err_text}",
            )

    def download_file(
        self,
        file_id: str,
        dest_path: str | Path,
        remote_path: str | None = None,
    ) -> Path:
        """Atomically download a Drive file by file_id (with optional rclone remote_path fallback)."""
        clean_id = (file_id or "").strip()
        clean_remote = (remote_path or "").strip()
        if not clean_id and not clean_remote:
            raise self._error(
                ErrorCode.INVALID_ARGS,
                "Either file_id or remote_path must be provided to download_file",
            )

        dest = Path(dest_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = dest.parent / f".{dest.name}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}"

        with self.logger.timed_step(
            "download_file",
            message=f"Downloading Drive file {clean_id or clean_remote}",
            extra={"file_id": clean_id, "dest_path": str(dest)},
        ):
            try:
                if clean_id:
                    api_url = self._build_url(
                        f"{self.drive_api_base}/files/{urllib.parse.quote(clean_id, safe='')}",
                        {"alt": "media"},
                    )
                    try:
                        self._execute_with_auth_retry(
                            "GET",
                            api_url,
                            timeout=self.transfer_timeout_sec,
                            stream_to_path=tmp_path,
                        )
                    except DriveError as exc:
                        if clean_remote and exc.code not in {ErrorCode.TOKEN_EXPIRED, ErrorCode.CONFIG_ERROR}:
                            self.logger.log(
                                "download_rclone_fallback",
                                status="warn",
                                level="WARN",
                                retries=1,
                                message=f"Drive API download failed ({exc.code.value}); falling back to rclone copyto",
                                extra={"file_id": clean_id},
                            )
                            tmp_path.unlink(missing_ok=True)
                            self._download_via_rclone(clean_remote, tmp_path)
                        else:
                            raise
                else:
                    self._download_via_rclone(clean_remote, tmp_path)

                if not tmp_path.is_file() or tmp_path.stat().st_size == 0:
                    raise self._error(
                        ErrorCode.IO_ERROR,
                        f"Downloaded file is empty (0 bytes) for {clean_id or clean_remote}",
                    )

                try:
                    _atomic_replace_with_retry(tmp_path, dest)
                except OSError as exc:
                    raise self._error(
                        ErrorCode.IO_ERROR,
                        f"Failed to replace destination file {dest}: {exc}",
                    ) from exc
            finally:
                if tmp_path.exists():
                    try:
                        tmp_path.unlink()
                    except OSError:
                        pass

        return dest

    def move_to_applied(
        self,
        file_id: str,
        project_folder_id: str,
        applied_folder_id: str,
    ) -> dict[str, Any]:
        """Atomically move a processed file from project_folder_id into applied_folder_id (never deletes)."""
        clean_id = (file_id or "").strip()
        clean_proj = (project_folder_id or "").strip()
        clean_applied = (applied_folder_id or "").strip()
        if not clean_id or not clean_proj or not clean_applied:
            raise self._error(
                ErrorCode.INVALID_ARGS,
                "file_id, project_folder_id, and applied_folder_id must not be empty",
            )
        if clean_proj == clean_applied:
            raise self._error(
                ErrorCode.INVALID_ARGS,
                "project_folder_id and applied_folder_id must be distinct",
            )

        file_url = f"{self.drive_api_base}/files/{urllib.parse.quote(clean_id, safe='')}"
        with self.logger.timed_step(
            "move_to_applied",
            message=f"Archiving file {clean_id} to applied folder {clean_applied}",
            extra={"file_id": clean_id, "applied_folder_id": clean_applied},
        ):
            try:
                return self._request_json(
                    "PATCH",
                    file_url,
                    params={
                        "addParents": clean_applied,
                        "removeParents": clean_proj,
                        "fields": "id,name,parents",
                    },
                    json_body={},
                )
            except DriveError as exc:
                if exc.status_code != 400:
                    raise

            # Idempotent / multi-parent recovery on HTTP 400
            meta = self._request_json(
                "GET",
                file_url,
                params={"fields": "id,name,parents"},
            )
            raw_parents = meta.get("parents", [])
            current_parents = [str(p) for p in raw_parents if p] if isinstance(raw_parents, list) else []
            if clean_applied in current_parents and clean_proj not in current_parents:
                return {
                    "id": str(meta.get("id", clean_id) or clean_id),
                    "name": str(meta.get("name", "") or ""),
                    "parents": current_parents,
                    "already_moved": True,
                }

            recovery_params: dict[str, str] = {"fields": "id,name,parents"}
            if clean_applied not in current_parents:
                recovery_params["addParents"] = clean_applied
            if clean_proj in current_parents:
                recovery_params["removeParents"] = clean_proj
            return self._request_json(
                "PATCH",
                file_url,
                params=recovery_params,
                json_body={},
            )

    def _wrap_perm_error(self, exc: DriveError) -> DriveError:
        if exc.code in {ErrorCode.AUTH_ERROR, ErrorCode.TOKEN_EXPIRED, ErrorCode.NETWORK_ERROR}:
            return exc
        return self._error(
            ErrorCode.PERMISSION_SYNC_ERROR,
            exc.message,
            status_code=exc.status_code,
            details=exc.details,
        )

    def sync_folder_permissions(self, folder_id: str, emails: list[str]) -> SyncPermsResult:
        """Silently grant writer permissions to whitelisted emails and revoke removed user writers."""
        clean_folder = (folder_id or "").strip()
        if not clean_folder:
            raise self._error(ErrorCode.INVALID_ARGS, "folder_id must not be empty")

        target_emails: list[str] = []
        seen_input: set[str] = set()
        for raw_email in emails:
            try:
                norm = _normalize_email(raw_email)
            except ValueError as exc:
                raise self._error(ErrorCode.INVALID_ARGS, str(exc)) from exc
            if norm not in seen_input:
                seen_input.add(norm)
                target_emails.append(norm)
        target_set = set(target_emails)

        perms_base_url = f"{self.drive_api_base}/files/{urllib.parse.quote(clean_folder, safe='')}/permissions"
        result = SyncPermsResult(folder_id=clean_folder)

        with self.logger.timed_step(
            "sync_folder_permissions",
            message=f"Syncing permissions for folder {clean_folder}",
            extra={"folder_id": clean_folder, "target_count": len(target_emails)},
        ):
            existing_perms: list[dict[str, Any]] = []
            seen_tokens: set[str] = set()
            page_token: str | None = None

            try:
                while True:
                    params: dict[str, Any] = {
                        "fields": "nextPageToken,permissions(id,type,role,emailAddress,permissionDetails(inherited))",
                        "pageSize": 100,
                    }
                    if page_token:
                        params["pageToken"] = page_token
                    payload = self._request_json("GET", perms_base_url, params=params)
                    raw_perms = payload.get("permissions", [])
                    if isinstance(raw_perms, list):
                        for item in raw_perms:
                            if isinstance(item, Mapping):
                                existing_perms.append(dict(item))
                    next_token = str(payload.get("nextPageToken", "") or "").strip()
                    if not next_token:
                        break
                    if next_token in seen_tokens:
                        break
                    seen_tokens.add(next_token)
                    page_token = next_token

                owner_emails: set[str] = set()
                handled_emails: set[str] = set()

                for perm in existing_perms:
                    perm_type = str(perm.get("type", "") or "").strip().lower()
                    role = str(perm.get("role", "") or "").strip().lower()
                    perm_id = str(perm.get("id", "") or "").strip()
                    perm_email = str(perm.get("emailAddress", "") or "").strip().lower()

                    if perm_type != "user" or not perm_email:
                        continue

                    if role == "owner":
                        owner_emails.add(perm_email)
                        if perm_email in target_set and perm_email not in result.skipped_owners:
                            result.skipped_owners.append(perm_email)
                        continue

                    if perm_email in target_set:
                        handled_emails.add(perm_email)
                        if role == "writer":
                            if perm_email not in result.unchanged:
                                result.unchanged.append(perm_email)
                            if perm_id:
                                result.permission_ids[perm_email] = perm_id
                        elif perm_id:
                            try:
                                patched = self._request_json(
                                    "PATCH",
                                    f"{perms_base_url}/{urllib.parse.quote(perm_id, safe='')}",
                                    params={"fields": "id,type,role,emailAddress"},
                                    json_body={"role": "writer"},
                                )
                            except DriveError as exc:
                                raise self._error(
                                    exc.code,
                                    f"Permission sync failed for '{perm_email}': {exc.message}",
                                    status_code=exc.status_code,
                                    details={"email": perm_email, **exc.details},
                                ) from exc
                            result.added.append(perm_email)
                            result.permission_ids[perm_email] = str(patched.get("id", perm_id) or perm_id)
                    else:
                        raw_details = perm.get("permissionDetails", [])
                        is_inherited = isinstance(raw_details, list) and any(
                            isinstance(d, Mapping) and bool(d.get("inherited")) for d in raw_details
                        )
                        if is_inherited:
                            continue
                        if role == "writer" and perm_id:
                            try:
                                self._request_json(
                                    "DELETE",
                                    f"{perms_base_url}/{urllib.parse.quote(perm_id, safe='')}",
                                )
                            except DriveError as exc:
                                if exc.status_code == 403 and (
                                    str(exc.details.get("error_reason", "")) == "cannotModifyInheritedPermission"
                                    or "inherited permission" in exc.message.lower()
                                ):
                                    continue
                                raise self._error(
                                    exc.code,
                                    f"Permission revoke failed for '{perm_email}': {exc.message}",
                                    status_code=exc.status_code,
                                    details={"email": perm_email, **exc.details},
                                ) from exc
                            result.removed.append(perm_email)

                for email in target_emails:
                    if email in owner_emails or email in handled_emails:
                        continue
                    try:
                        created = self._request_json(
                            "POST",
                            perms_base_url,
                            params={
                                "sendNotificationEmail": "false",
                                "fields": "id,type,role,emailAddress",
                            },
                            json_body={
                                "type": "user",
                                "role": "writer",
                                "emailAddress": email,
                            },
                        )
                    except DriveError as exc:
                        raise self._error(
                            exc.code,
                            f"Permission sync failed for '{email}': {exc.message}",
                            status_code=exc.status_code,
                            details={"email": email, **exc.details},
                        ) from exc
                    result.added.append(email)
                    created_id = str(created.get("id", "") or "").strip()
                    if created_id:
                        result.permission_ids[email] = created_id
            except DriveError as exc:
                raise self._wrap_perm_error(exc) from exc

        return result


__all__ = [
    "DRIVE_API_BASE",
    "DRIVE_FOLDER_MIME",
    "DRIVE_UPLOAD_BASE",
    "DriveClient",
    "DriveError",
    "DriveFile",
    "MULTIPART_UPLOAD_MAX_BYTES",
    "OAUTH2_TOKEN_URL",
    "RESUMABLE_CHUNK_BYTES",
    "SyncPermsResult",
    "TOKEN_EXPIRY_BUFFER_SEC",
]
