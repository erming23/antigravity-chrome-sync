"""Data models, enums, CLI result envelopes, and redacted stderr logging."""

from __future__ import annotations

import json
import re
import sys
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Iterable, Iterator, Mapping, TextIO


def utc_now_iso() -> str:
    """Return current UTC timestamp formatted as ISO-8601 with trailing 'Z'."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class LeaseState(str, Enum):
    LOCAL_ACTIVE = "local_active"
    CLOUD_IN_PROGRESS = "cloud_in_progress"
    PENDING_REVIEW = "pending_review"
    DIVERGED = "diverged"


class ErrorCode(str, Enum):
    INVALID_ARGS = "INVALID_ARGS"
    CONFIG_ERROR = "CONFIG_ERROR"
    PROJECT_NOT_FOUND = "PROJECT_NOT_FOUND"
    PROJECT_EXISTS = "PROJECT_EXISTS"
    ACCOUNT_NOT_FOUND = "ACCOUNT_NOT_FOUND"
    ACCOUNT_EXISTS = "ACCOUNT_EXISTS"
    WORKTREE_NOT_FOUND = "WORKTREE_NOT_FOUND"
    SECURITY_BLOCKED = "SECURITY_BLOCKED"
    PATH_TRAVERSAL = "PATH_TRAVERSAL"
    GIT_ERROR = "GIT_ERROR"
    LEASE_CONFLICT = "LEASE_CONFLICT"
    DIVERGED_STATE = "DIVERGED_STATE"
    MERGE_CONFLICT = "MERGE_CONFLICT"
    DUPLICATE_BUNDLE = "DUPLICATE_BUNDLE"
    AUTH_ERROR = "AUTH_ERROR"
    TOKEN_EXPIRED = "TOKEN_EXPIRED"
    RCLONE_NOT_FOUND = "RCLONE_NOT_FOUND"
    RCLONE_ERROR = "RCLONE_ERROR"
    DRIVE_API_ERROR = "DRIVE_API_ERROR"
    PERMISSION_SYNC_ERROR = "PERMISSION_SYNC_ERROR"
    NETWORK_ERROR = "NETWORK_ERROR"
    DAEMON_ALREADY_RUNNING = "DAEMON_ALREADY_RUNNING"
    DAEMON_NOT_RUNNING = "DAEMON_NOT_RUNNING"
    ORCA_ERROR = "ORCA_ERROR"
    IO_ERROR = "IO_ERROR"
    INTERNAL_ERROR = "INTERNAL_ERROR"


_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN\s+(?:[A-Z0-9]+\s+)*PRIVATE KEY-----[\s\S]*?-----END\s+(?:[A-Z0-9]+\s+)*PRIVATE KEY-----"
)
_PEM_HEADER_RE = re.compile(
    r"-----BEGIN\s+(?:[A-Z0-9]+\s+)*PRIVATE KEY-----"
)
_GOOGLE_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}")
_GOOGLE_OAUTH_RE = re.compile(r"\bya29\.[0-9A-Za-z\-_.]{14,}[0-9A-Za-z\-_]")
_GOOGLE_CLIENT_SECRET_RE = re.compile(r"GOCSPX-[0-9A-Za-z\-_]{16,}")
_GOOGLE_REFRESH_TOKEN_RE = re.compile(r"\b1//[0-9A-Za-z\-_]{20,}")
_SK_TOKEN_RE = re.compile(
    r"\bsk-(?:proj-|ant-api\d+-)?(?=[0-9A-Za-z\-_]*\d)[0-9A-Za-z\-_]{16,}\b"
)
_GITHUB_TOKEN_RE = re.compile(
    r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{20,}\b|\bgithub_pat_[0-9A-Za-z_]{20,}\b"
)
_AWS_ACCESS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_PROXY_CRED_URL_RE = re.compile(r"((?:https?|socks5h?)://[^/\s:@'\"]+:)([^@\s/'\"]+)(@)")
_BEARER_RE = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*")
_JSON_SECRET_FIELD_RE = re.compile(
    r'(?i)(["\'](?:refresh_token|access_token|client_secret|api_key|password|token)["\']\s*:\s*")([^"]+)(")'
)
_SINGLE_QUOTE_SECRET_FIELD_RE = re.compile(
    r"(?i)([\"'](?:refresh_token|access_token|client_secret|api_key|password|token)[\"']\s*:\s*')([^']+)(')"
)
_KV_SECRET_FIELD_RE = re.compile(
    r"(?i)\b(refresh_token|access_token|client_secret|api_key|password|token)\s*=\s*([^\s&]+)"
)


def redact_secrets(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Scrub known secret tokens, PEM keys, and explicit secret strings from text."""
    if not text:
        return text

    result = text
    # Replace explicit caller-provided secrets first (longest first to avoid partial leftovers)
    secrets = sorted({s for s in extra_secrets if isinstance(s, str) and len(s) >= 4}, key=len, reverse=True)
    for secret in secrets:
        result = result.replace(secret, "***REDACTED***")

    result = _PEM_BLOCK_RE.sub("***REDACTED_PRIVATE_KEY***", result)
    result = _PEM_HEADER_RE.sub("***REDACTED_PRIVATE_KEY***", result)
    result = _GOOGLE_API_KEY_RE.sub("AIza***REDACTED***", result)
    result = _GOOGLE_OAUTH_RE.sub("ya29.***REDACTED***", result)
    result = _GOOGLE_CLIENT_SECRET_RE.sub("GOCSPX-***REDACTED***", result)
    result = _GOOGLE_REFRESH_TOKEN_RE.sub("1//***REDACTED***", result)
    result = _SK_TOKEN_RE.sub("sk-***REDACTED***", result)
    result = _GITHUB_TOKEN_RE.sub("***REDACTED_GH_TOKEN***", result)
    result = _AWS_ACCESS_KEY_RE.sub("AKIA***REDACTED***", result)
    result = _PROXY_CRED_URL_RE.sub(r"\1***REDACTED***\3", result)
    result = _BEARER_RE.sub(r"\1***REDACTED***", result)
    result = _JSON_SECRET_FIELD_RE.sub(r"\1***REDACTED***\3", result)
    result = _SINGLE_QUOTE_SECRET_FIELD_RE.sub(r"\1***REDACTED***\3", result)
    result = _KV_SECRET_FIELD_RE.sub(r"\1=***REDACTED***", result)
    return result


_SENSITIVE_EXTRA_KEYS = frozenset({
    "refresh_token",
    "access_token",
    "id_token",
    "auth_token",
    "oauth_token",
    "bearer_token",
    "client_secret",
    "api_key",
    "apikey",
    "x_api_key",
    "password",
    "passwd",
    "pwd",
    "token",
    "secret",
    "secret_key",
    "private_key",
    "authorization",
    "credentials",
})
_SENSITIVE_EXTRA_SUFFIXES = (
    "_token",
    "_secret",
    "_password",
    "_passwd",
    "_api_key",
    "_apikey",
    "_secret_key",
    "_private_key",
)


def _is_sensitive_key(key: Any) -> bool:
    norm = str(key).strip().lower().replace("-", "_")
    if not norm:
        return False
    return norm in _SENSITIVE_EXTRA_KEYS or norm.endswith(_SENSITIVE_EXTRA_SUFFIXES)


def _parse_int(value: Any, default: int = 0) -> int:
    if value is None or value == "":
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


class StderrLogger:
    """Structured JSON-lines logger writing exclusively to stderr with secret redaction."""

    def __init__(
        self,
        component: str = "antigravity_chrome_sync",
        stream: TextIO | None = None,
        extra_secrets: Iterable[str] = (),
        max_field_chars: int = 2000,
    ) -> None:
        self.component = component
        self._stream = stream if stream is not None else sys.stderr
        self._extra_secrets: list[str] = []
        self.max_field_chars = max_field_chars
        for secret in extra_secrets:
            self.add_secret(secret)

    def add_secret(self, secret: str) -> None:
        if isinstance(secret, str) and len(secret) >= 4 and secret not in self._extra_secrets:
            self._extra_secrets.append(secret)

    def _sanitize_str(self, value: str) -> str:
        redacted = redact_secrets(value, self._extra_secrets)
        if len(redacted) > self.max_field_chars:
            return redacted[: self.max_field_chars] + "...[truncated]"
        return redacted

    def _redact_sensitive_value(self, value: Any) -> Any:
        if isinstance(value, Mapping):
            return {str(k): self._redact_sensitive_value(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self._redact_sensitive_value(item) for item in value]
        if value is None or value == "":
            return value
        return "***REDACTED***"

    def _redact_value(self, value: Any) -> Any:
        if isinstance(value, str):
            return self._sanitize_str(value)
        if isinstance(value, Mapping):
            redacted_map: dict[str, Any] = {}
            for k, v in value.items():
                key_str = str(k)
                if _is_sensitive_key(key_str):
                    redacted_map[key_str] = self._redact_sensitive_value(v)
                else:
                    redacted_map[key_str] = self._redact_value(v)
            return redacted_map
        if isinstance(value, (list, tuple)):
            return [self._redact_value(item) for item in value]
        return value

    def log(
        self,
        step: str,
        *,
        status: str = "info",
        level: str = "INFO",
        duration_ms: float | int | None = None,
        retries: int = 0,
        message: str = "",
        extra: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        record: dict[str, Any] = {
            "ts": utc_now_iso(),
            "level": level,
            "component": self.component,
            "step": step,
            "status": status,
            "duration_ms": round(float(duration_ms), 2) if duration_ms is not None else None,
            "retries": retries,
            "message": self._sanitize_str(message),
        }
        if extra:
            record["extra"] = self._redact_value(dict(extra))
        self._stream.write(json.dumps(record, ensure_ascii=False) + "\n")
        self._stream.flush()
        return record

    @contextmanager
    def timed_step(
        self,
        step: str,
        *,
        message: str = "",
        extra: Mapping[str, Any] | None = None,
    ) -> Iterator[None]:
        start = time.perf_counter()
        try:
            yield
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            err_msg = f"{message}: {exc}" if message else str(exc)
            self.log(
                step,
                status="error",
                level="ERROR",
                duration_ms=elapsed_ms,
                message=err_msg,
                extra=extra,
            )
            raise
        else:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            self.log(
                step,
                status="ok",
                level="INFO",
                duration_ms=elapsed_ms,
                message=message,
                extra=extra,
            )


@dataclass
class OAuthClientConfig:
    client_id: str = ""
    client_secret: str = ""

    def is_configured(self) -> bool:
        return bool(self.client_id.strip() and self.client_secret.strip())

    def to_dict(self) -> dict[str, Any]:
        return {
            "client_id": self.client_id,
            "client_secret": self.client_secret,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> OAuthClientConfig:
        if not isinstance(data, Mapping):
            return cls()
        return cls(
            client_id=str(data.get("client_id", "") or ""),
            client_secret=str(data.get("client_secret", "") or ""),
        )


@dataclass
class AccountConfig:
    email: str
    role: str = "writer"
    permission_id: str = ""
    synced_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "email": self.email,
            "role": self.role,
            "permission_id": self.permission_id,
            "synced_at": self.synced_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AccountConfig:
        return cls(
            email=str(data.get("email", "") or ""),
            role=str(data.get("role", "writer") or "writer"),
            permission_id=str(data.get("permission_id", "") or ""),
            synced_at=str(data.get("synced_at", "") or ""),
        )


@dataclass
class ProjectConfig:
    name: str
    path: str
    enabled: bool = True
    trigger_mode: str = "manual"
    default_worktree: str = ""
    bundle_all_branches: bool = False
    include_wip: bool = False
    extra_excludes: list[str] = field(default_factory=list)
    drive_folder_id: str = ""
    applied_folder_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "path": self.path,
            "enabled": self.enabled,
            "trigger_mode": self.trigger_mode,
            "default_worktree": self.default_worktree,
            "bundle_all_branches": self.bundle_all_branches,
            "include_wip": self.include_wip,
            "extra_excludes": list(self.extra_excludes),
            "drive_folder_id": self.drive_folder_id,
            "applied_folder_id": self.applied_folder_id,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProjectConfig:
        raw_trigger = str(data.get("trigger_mode", "manual") or "manual").strip().lower()
        trigger_mode = raw_trigger if raw_trigger in {"manual", "post-commit"} else "manual"
        raw_excludes = data.get("extra_excludes", [])
        excludes = [str(item) for item in raw_excludes] if isinstance(raw_excludes, list) else []
        return cls(
            name=str(data.get("name", "") or ""),
            path=str(data.get("path", "") or ""),
            enabled=bool(data.get("enabled", True)),
            trigger_mode=trigger_mode,
            default_worktree=str(data.get("default_worktree", "") or ""),
            bundle_all_branches=bool(data.get("bundle_all_branches", False)),
            include_wip=bool(data.get("include_wip", False)),
            extra_excludes=excludes,
            drive_folder_id=str(data.get("drive_folder_id", "") or ""),
            applied_folder_id=str(data.get("applied_folder_id", "") or ""),
        )


@dataclass
class DaemonConfig:
    poll_interval_sec: int = 30

    def to_dict(self) -> dict[str, Any]:
        return {"poll_interval_sec": self.poll_interval_sec}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> DaemonConfig:
        if not isinstance(data, Mapping):
            return cls()
        try:
            interval = int(data.get("poll_interval_sec", 30))
        except (TypeError, ValueError):
            interval = 30
        if interval <= 0:
            interval = 5
        return cls(poll_interval_sec=interval)


@dataclass
class Config:
    version: int = 1
    rclone_exe: str = ""
    rclone_conf: str = ""
    remote_name: str = "gdrive_master"
    drive_root_folder: str = "antigravity-sync"
    drive_root_folder_id: str = ""
    proxy_url: str = ""
    oauth_client: OAuthClientConfig = field(default_factory=OAuthClientConfig)
    accounts: list[AccountConfig] = field(default_factory=list)
    projects: list[ProjectConfig] = field(default_factory=list)
    daemon: DaemonConfig = field(default_factory=DaemonConfig)

    def get_project(self, name: str) -> ProjectConfig | None:
        for project in self.projects:
            if project.name == name:
                return project
        return None

    def get_account(self, email: str) -> AccountConfig | None:
        target = email.strip().lower()
        for account in self.accounts:
            if account.email.strip().lower() == target:
                return account
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "rclone_exe": self.rclone_exe,
            "rclone_conf": self.rclone_conf,
            "remote_name": self.remote_name,
            "drive_root_folder": self.drive_root_folder,
            "drive_root_folder_id": self.drive_root_folder_id,
            "proxy_url": self.proxy_url,
            "oauth_client": self.oauth_client.to_dict(),
            "accounts": [account.to_dict() for account in self.accounts],
            "projects": [project.to_dict() for project in self.projects],
            "daemon": self.daemon.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> Config:
        if not isinstance(data, Mapping):
            return cls()
        raw_accounts = data.get("accounts", [])
        accounts = [
            AccountConfig.from_dict(item)
            for item in raw_accounts
            if isinstance(item, Mapping)
        ] if isinstance(raw_accounts, list) else []

        raw_projects = data.get("projects", [])
        projects = [
            ProjectConfig.from_dict(item)
            for item in raw_projects
            if isinstance(item, Mapping)
        ] if isinstance(raw_projects, list) else []

        try:
            version = int(data.get("version", 1))
        except (TypeError, ValueError):
            version = 1

        proxy_val = data.get("proxy_url", "")
        return cls(
            version=version,
            rclone_exe=str(data.get("rclone_exe", "") or ""),
            rclone_conf=str(data.get("rclone_conf", "") or ""),
            remote_name=str(data.get("remote_name", "gdrive_master") or "gdrive_master"),
            drive_root_folder=str(data.get("drive_root_folder", "antigravity-sync") or "antigravity-sync"),
            drive_root_folder_id=str(data.get("drive_root_folder_id", "") or ""),
            proxy_url="" if proxy_val is None else str(proxy_val),
            oauth_client=OAuthClientConfig.from_dict(data.get("oauth_client")),
            accounts=accounts,
            projects=projects,
            daemon=DaemonConfig.from_dict(data.get("daemon")),
        )


@dataclass
class WorktreeSummary:
    files_changed: int = 0
    insertions: int = 0
    deletions: int = 0
    commits: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "files_changed": self.files_changed,
            "insertions": self.insertions,
            "deletions": self.deletions,
            "commits": list(self.commits),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> WorktreeSummary:
        if not isinstance(data, Mapping):
            return cls()
        raw_commits = data.get("commits", [])
        commits = [str(c) for c in raw_commits] if isinstance(raw_commits, list) else []
        return cls(
            files_changed=_parse_int(data.get("files_changed"), 0),
            insertions=_parse_int(data.get("insertions"), 0),
            deletions=_parse_int(data.get("deletions"), 0),
            commits=commits,
        )


@dataclass
class PendingWorktree:
    id: str
    path: str
    branch: str
    source_branch: str = ""
    base_commit: str = ""
    bundle_file_id: str = ""
    bundle_name: str = ""
    created_at: str = ""
    via_orca: bool = False
    mode: str = "git-bundle"
    summary: WorktreeSummary = field(default_factory=WorktreeSummary)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "path": self.path,
            "branch": self.branch,
            "source_branch": self.source_branch,
            "base_commit": self.base_commit,
            "bundle_file_id": self.bundle_file_id,
            "bundle_name": self.bundle_name,
            "created_at": self.created_at,
            "via_orca": self.via_orca,
            "mode": self.mode,
            "summary": self.summary.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PendingWorktree:
        raw_mode = str(data.get("mode", "git-bundle") or "git-bundle").strip().lower()
        mode = raw_mode if raw_mode in {"git-bundle", "snapshot"} else "git-bundle"
        return cls(
            id=str(data.get("id", "") or ""),
            path=str(data.get("path", "") or ""),
            branch=str(data.get("branch", "") or ""),
            source_branch=str(data.get("source_branch", "") or ""),
            base_commit=str(data.get("base_commit", "") or ""),
            bundle_file_id=str(data.get("bundle_file_id", "") or ""),
            bundle_name=str(data.get("bundle_name", "") or ""),
            created_at=str(data.get("created_at", "") or ""),
            via_orca=bool(data.get("via_orca", False)),
            mode=mode,
            summary=WorktreeSummary.from_dict(data.get("summary")),
        )


@dataclass
class ProjectRuntimeState:
    lease_state: LeaseState = LeaseState.LOCAL_ACTIVE
    last_push_at: str = ""
    last_push_commit: str = ""
    last_push_branch: str = ""
    last_pull_at: str = ""
    pending_worktrees: list[PendingWorktree] = field(default_factory=list)
    last_push_note: str = ""
    last_push_worktree: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "lease_state": self.lease_state.value,
            "last_push_at": self.last_push_at,
            "last_push_commit": self.last_push_commit,
            "last_push_branch": self.last_push_branch,
            "last_push_note": self.last_push_note,
            "last_push_worktree": self.last_push_worktree,
            "last_pull_at": self.last_pull_at,
            "pending_worktrees": [wt.to_dict() for wt in self.pending_worktrees],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> ProjectRuntimeState:
        if not isinstance(data, Mapping):
            return cls()
        raw_lease = str(data.get("lease_state", LeaseState.LOCAL_ACTIVE.value) or LeaseState.LOCAL_ACTIVE.value)
        try:
            lease_state = LeaseState(raw_lease)
        except ValueError:
            lease_state = LeaseState.LOCAL_ACTIVE

        raw_wts = data.get("pending_worktrees", [])
        pending_worktrees = [
            PendingWorktree.from_dict(item)
            for item in raw_wts
            if isinstance(item, Mapping)
        ] if isinstance(raw_wts, list) else []

        return cls(
            lease_state=lease_state,
            last_push_at=str(data.get("last_push_at", "") or ""),
            last_push_commit=str(data.get("last_push_commit", "") or ""),
            last_push_branch=str(data.get("last_push_branch", "") or ""),
            last_push_note=str(data.get("last_push_note", "") or ""),
            last_push_worktree=str(data.get("last_push_worktree", "") or ""),
            last_pull_at=str(data.get("last_pull_at", "") or ""),
            pending_worktrees=pending_worktrees,
        )


@dataclass
class TokenHealth:
    valid: bool = False
    checked_at: str = ""
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "checked_at": self.checked_at,
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> TokenHealth:
        if not isinstance(data, Mapping):
            return cls()
        return cls(
            valid=bool(data.get("valid", False)),
            checked_at=str(data.get("checked_at", "") or ""),
            error=str(data.get("error", "") or ""),
        )


@dataclass
class AppState:
    version: int = 1
    applied_file_ids: list[str] = field(default_factory=list)
    applied_hashes: list[str] = field(default_factory=list)
    projects: dict[str, ProjectRuntimeState] = field(default_factory=dict)
    token_health: TokenHealth = field(default_factory=TokenHealth)

    def get_or_create_project(self, name: str) -> ProjectRuntimeState:
        if name not in self.projects:
            self.projects[name] = ProjectRuntimeState()
        return self.projects[name]

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "applied_file_ids": list(self.applied_file_ids),
            "applied_hashes": list(self.applied_hashes),
            "projects": {name: proj.to_dict() for name, proj in self.projects.items()},
            "token_health": self.token_health.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> AppState:
        if not isinstance(data, Mapping):
            return cls()
        raw_ids = data.get("applied_file_ids", [])
        applied_file_ids = [str(i) for i in raw_ids if i] if isinstance(raw_ids, list) else []

        raw_hashes = data.get("applied_hashes", [])
        applied_hashes = [str(h) for h in raw_hashes if h] if isinstance(raw_hashes, list) else []

        raw_projects = data.get("projects", {})
        projects: dict[str, ProjectRuntimeState] = {}
        if isinstance(raw_projects, Mapping):
            for name, proj_data in raw_projects.items():
                if isinstance(proj_data, Mapping):
                    projects[str(name)] = ProjectRuntimeState.from_dict(proj_data)

        try:
            version = int(data.get("version", 1))
        except (TypeError, ValueError):
            version = 1

        return cls(
            version=version,
            applied_file_ids=applied_file_ids,
            applied_hashes=applied_hashes,
            projects=projects,
            token_health=TokenHealth.from_dict(data.get("token_health")),
        )


@dataclass
class DaemonStatus:
    pid: int = 0
    started_at: str = ""
    last_heartbeat_at: str = ""
    last_poll_at: str = ""
    last_error: str = ""
    poll_interval_sec: int = 0
    create_time_ns: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "started_at": self.started_at,
            "last_heartbeat_at": self.last_heartbeat_at,
            "last_poll_at": self.last_poll_at,
            "last_error": self.last_error,
            "poll_interval_sec": self.poll_interval_sec,
            "create_time_ns": self.create_time_ns,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> DaemonStatus:
        if not isinstance(data, Mapping):
            return cls()
        return cls(
            pid=_parse_int(data.get("pid"), 0),
            started_at=str(data.get("started_at", "") or ""),
            last_heartbeat_at=str(data.get("last_heartbeat_at", "") or ""),
            last_poll_at=str(data.get("last_poll_at", "") or ""),
            last_error=str(data.get("last_error", "") or ""),
            poll_interval_sec=_parse_int(data.get("poll_interval_sec"), 0),
            create_time_ns=_parse_int(data.get("create_time_ns"), 0),
        )


@dataclass
class SecurityFinding:
    path: str
    rule: str
    reason: str
    line: int | None = None
    snippet: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "rule": self.rule,
            "reason": self.reason,
            "line": self.line,
            "snippet": self.snippet,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SecurityFinding:
        raw_line = data.get("line")
        if raw_line is None or raw_line == "":
            line: int | None = None
        else:
            try:
                line = int(raw_line)
            except (TypeError, ValueError):
                line = None
        return cls(
            path=str(data.get("path", "") or ""),
            rule=str(data.get("rule", "") or ""),
            reason=str(data.get("reason", "") or ""),
            line=line,
            snippet=str(data.get("snippet", "") or ""),
        )


@dataclass
class CliResult:
    ok: bool
    command: str
    data: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    code: ErrorCode | str = ""
    message: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def success(
        cls,
        command: str,
        data: dict[str, Any] | None = None,
        warnings: list[str] | None = None,
    ) -> CliResult:
        return cls(
            ok=True,
            command=command,
            data={} if data is None else dict(data),
            warnings=[] if warnings is None else list(warnings),
        )

    @classmethod
    def failure(
        cls,
        command: str,
        code: ErrorCode | str,
        message: str,
        details: dict[str, Any] | None = None,
    ) -> CliResult:
        return cls(
            ok=False,
            command=command,
            code=code,
            message=message,
            details={} if details is None else dict(details),
        )

    def to_dict(self) -> dict[str, Any]:
        if self.ok:
            return {
                "ok": True,
                "command": self.command,
                "data": self.data,
                "warnings": list(self.warnings),
            }
        code_str = self.code.value if isinstance(self.code, ErrorCode) else str(self.code)
        return {
            "ok": False,
            "command": self.command,
            "code": code_str,
            "message": self.message,
            "details": self.details,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False)


__all__ = [
    "AccountConfig",
    "AppState",
    "CliResult",
    "Config",
    "DaemonConfig",
    "DaemonStatus",
    "ErrorCode",
    "LeaseState",
    "OAuthClientConfig",
    "PendingWorktree",
    "ProjectConfig",
    "ProjectRuntimeState",
    "SecurityFinding",
    "StderrLogger",
    "TokenHealth",
    "WorktreeSummary",
    "redact_secrets",
    "utc_now_iso",
]
