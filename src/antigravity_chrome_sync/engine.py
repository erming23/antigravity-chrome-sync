"""Core orchestration engine for antigravity-chrome-sync."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence, TypeVar

from antigravity_chrome_sync.config_store import (
    ConfigStoreError,
    apply_lease_event,
    is_bundle_applied,
    load_config,
    load_state,
    mutate_config,
    mutate_state,
    record_applied_bundle,
    resolve_config_path,
    resolve_data_dir,
    resolve_repo_root,
    save_config,
    save_state,
    sha256_file,
    transition_lease,
)
from antigravity_chrome_sync.drive_client import DriveClient, DriveError, _normalize_email
from antigravity_chrome_sync.git_capsule import (
    CapsuleError,
    _copy_sanitized_snapshot_files,
    _git_identity_env,
    _git_safe_config_args,
    _norm_path_key,
    build_capsule,
    create_backup_zip,
    inspect_return_zip,
    is_valid_branch_name,
    land_return_capsule,
    list_worktrees,
    prune_backups,
    resolve_git_common_dir,
    resolve_main_repo_root,
    resolve_target_worktree,
    select_pending_return_files,
)
from antigravity_chrome_sync.models import (
    AccountConfig,
    AppState,
    Config,
    ErrorCode,
    LeaseState,
    PendingWorktree,
    ProjectConfig,
    ProjectRuntimeState,
    StderrLogger,
    TokenHealth,
    redact_secrets,
    utc_now_iso,
)
from antigravity_chrome_sync.orca_bridge import OrcaBridge, OrcaError
from antigravity_chrome_sync.security import SecurityError, ZipTraversalError, clean_git_env, is_git_repo

_T = TypeVar("_T")


class EngineError(Exception):
    """Structured error raised by HandoffEngine with secret redaction."""

    def __init__(
        self,
        code: ErrorCode,
        message: str,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        safe_msg = redact_secrets(message)
        super().__init__(safe_msg)
        self.code = code
        self.message = safe_msg
        self.details: dict[str, Any] = dict(details) if details else {}


_WINDOWS_RESERVED_PROJECT_NAMES = frozenset({
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
})
_WINDOWS_ILLEGAL_NAME_CHARS = frozenset(':*?"<>|')


def _run_git_text(
    args: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
    timeout: float = 60.0,
) -> subprocess.CompletedProcess[str]:
    child_env = clean_git_env() if env is None else dict(env)
    return subprocess.run(
        ["git", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdin=subprocess.DEVNULL,
        env=child_env,
        timeout=timeout,
    )


def _resolve_optional_repo_root(repo_root: str | Path | None) -> Path | None:
    from antigravity_chrome_sync.config_store import normalize_effective_repo_root

    if repo_root is not None and str(repo_root).strip():
        return resolve_repo_root(Path(repo_root))
    return normalize_effective_repo_root(None)


def _is_drive_move_permission_error(exc: DriveError) -> bool:
    if exc.code in {ErrorCode.AUTH_ERROR, ErrorCode.TOKEN_EXPIRED}:
        return False
    if getattr(exc, "status_code", None) == 403:
        return True
    if exc.code == ErrorCode.PERMISSION_SYNC_ERROR:
        return True
    msg_lower = (exc.message or "").lower()
    return any(
        token in msg_lower
        for token in (
            "http 403",
            "(403)",
            "status 403",
            "insufficientpermissions",
            "cannot modify parents",
            "permission denied",
            "forbidden",
        )
    )


def _validate_project_name(name: str) -> str:
    raw = "" if name is None else str(name)
    if not raw or not raw.strip():
        raise EngineError(ErrorCode.INVALID_ARGS, "Project name must not be empty", details={"name": raw})
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise EngineError(
            ErrorCode.INVALID_ARGS,
            f"Invalid project name {raw!r}: must not contain ASCII control characters",
            details={"name": raw},
        )
    if raw.endswith(".") or raw.endswith(" "):
        raise EngineError(
            ErrorCode.INVALID_ARGS,
            f"Invalid project name {raw!r}: must not end with a trailing dot or space",
            details={"name": raw},
        )
    clean = raw.strip()
    if (
        "/" in clean
        or "\\" in clean
        or ".." in clean
        or clean.startswith(".")
        or clean.startswith("-")
        or any(ch in _WINDOWS_ILLEGAL_NAME_CHARS for ch in clean)
    ):
        raise EngineError(
            ErrorCode.INVALID_ARGS,
            f"Invalid project name '{clean}': must not contain path separators, Windows illegal characters, '..', or leading '.' or '-'",
            details={"name": clean},
        )
    stem = clean.split(".", 1)[0].strip().upper()
    if stem in _WINDOWS_RESERVED_PROJECT_NAMES:
        raise EngineError(
            ErrorCode.INVALID_ARGS,
            f"Invalid project name '{clean}': '{stem}' is a reserved Windows device name",
            details={"name": clean},
        )
    return clean


class HandoffEngine:
    """High-level coordinator for config, Drive permissions, capsules, worktrees, and merges."""

    def __init__(
        self,
        *,
        config_path: str | Path | None = None,
        data_dir: str | Path | None = None,
        repo_root: str | Path | None = None,
        logger: StderrLogger | None = None,
        drive_client: DriveClient | None = None,
        orca_bridge: OrcaBridge | None = None,
    ) -> None:
        self.repo_root: Path | None = _resolve_optional_repo_root(repo_root)
        self.data_dir = resolve_data_dir(data_dir, repo_root=self.repo_root)
        self.config_path = resolve_config_path(
            config_path,
            data_dir=self.data_dir,
            repo_root=self.repo_root,
        )
        self.state_path = self.data_dir / "state.json"
        self.daemon_path = self.data_dir / "daemon.json"
        self.logger = logger or StderrLogger(component="engine")
        self._injected_drive_client = drive_client
        self.orca_bridge = orca_bridge or OrcaBridge(logger=self.logger)

    def _load_config_and_state(self) -> tuple[Config, AppState]:
        try:
            cfg = load_config(self.config_path, repo_root=self.repo_root)
            st = load_state(self.state_path)
            return cfg, st
        except ConfigStoreError as exc:
            raise EngineError(exc.code, exc.message, details=exc.details) from exc

    def _save_config(self, config: Config) -> None:
        try:
            save_config(self.config_path, config)
        except ConfigStoreError as exc:
            raise EngineError(exc.code, exc.message, details=exc.details) from exc

    def _save_state(self, state: AppState) -> None:
        try:
            save_state(self.state_path, state)
        except ConfigStoreError as exc:
            raise EngineError(exc.code, exc.message, details=exc.details) from exc

    def _update_config(self, mutator: Callable[[Config], _T]) -> tuple[Config, _T]:
        try:
            return mutate_config(self.config_path, mutator, repo_root=self.repo_root)
        except ConfigStoreError as exc:
            raise EngineError(exc.code, exc.message, details=exc.details) from exc

    def _update_state(self, mutator: Callable[[AppState], _T]) -> tuple[AppState, _T]:
        try:
            return mutate_state(self.state_path, mutator)
        except ConfigStoreError as exc:
            raise EngineError(exc.code, exc.message, details=exc.details) from exc

    def _get_drive_client(self, config: Config) -> DriveClient:
        if self._injected_drive_client is not None:
            return self._injected_drive_client
        return DriveClient(
            config,
            logger=self.logger,
            repo_root=self.repo_root,
            data_dir=self.data_dir,
        )

    def _hook_markers(self, project_name: str) -> tuple[str, str]:
        return (
            f"# >>> antigravity-chrome-sync post-commit start ({project_name}) >>>",
            f"# <<< antigravity-chrome-sync post-commit end ({project_name}) <<<",
        )

    def _strip_hook_block(self, content: str, project_name: str) -> tuple[str, bool]:
        start_marker, end_marker = self._hook_markers(project_name)
        lines = content.splitlines()
        kept: list[str] = []
        inside = False
        removed = False
        for line in lines:
            if line.strip() == start_marker:
                inside = True
                removed = True
                continue
            if inside and line.strip() == end_marker:
                inside = False
                continue
            if not inside:
                kept.append(line)
        return "\n".join(kept), removed

    def _is_hook_installed(self, project: ProjectConfig) -> bool:
        proj_path = Path(project.path)
        if not proj_path.is_dir() or not is_git_repo(proj_path):
            return False
        try:
            common_dir = resolve_git_common_dir(proj_path)
        except CapsuleError:
            return False
        hook_path = common_dir / "hooks" / "post-commit"
        if not hook_path.is_file():
            return False
        start_marker, _ = self._hook_markers(project.name)
        try:
            text = hook_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False
        return start_marker in text

    def _sync_post_commit_hook(self, project: ProjectConfig) -> bool:
        proj_path = Path(project.path)
        if not proj_path.is_dir() or not is_git_repo(proj_path):
            return False

        common_dir = resolve_git_common_dir(proj_path)
        hooks_dir = common_dir / "hooks"
        hook_path = hooks_dir / "post-commit"
        should_install = project.enabled and project.trigger_mode == "post-commit"

        existing = ""
        if hook_path.exists():
            existing = hook_path.read_text(encoding="utf-8", errors="replace")

        stripped, _ = self._strip_hook_block(existing, project.name)

        if not should_install:
            if hook_path.exists():
                remaining_lines = [ln for ln in stripped.splitlines() if ln.strip()]
                if not remaining_lines or remaining_lines == ["#!/bin/sh"]:
                    try:
                        hook_path.unlink()
                    except OSError:
                        pass
                else:
                    hook_path.write_text(stripped.rstrip("\n") + "\n", encoding="utf-8", newline="\n")
            return False

        hooks_dir.mkdir(parents=True, exist_ok=True)
        start_marker, end_marker = self._hook_markers(project.name)
        py_posix = Path(sys.executable).as_posix()
        data_posix = self.data_dir.resolve(strict=False).as_posix()
        cfg_posix = self.config_path.resolve(strict=False).as_posix()

        py_path_prefix = ""
        if self.repo_root is not None:
            src_dir = self.repo_root / "src"
            if (src_dir / "antigravity_chrome_sync").is_dir():
                py_path_prefix = f"PYTHONPATH={shlex.quote(src_dir.as_posix())} "

        cmd_line = (
            "(unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY "
            "GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR; "
            f"{py_path_prefix}{shlex.quote(py_posix)} -m antigravity_chrome_sync.cli "
            f"--data-dir {shlex.quote(data_posix)} --config {shlex.quote(cfg_posix)} "
            f"push --project {shlex.quote(project.name)} --json) >/dev/null 2>&1 &"
        )
        block = f'{start_marker}\n[ -n "$ACSYNC_INTERNAL_GIT" ] && exit 0\n{cmd_line}\n{end_marker}'

        base = stripped.rstrip("\n")
        if not base.strip():
            new_text = f"#!/bin/sh\n{block}\n"
        else:
            if not base.lstrip().startswith("#!"):
                base = f"#!/bin/sh\n{base}"
            new_text = f"{base}\n{block}\n"

        hook_path.write_text(new_text, encoding="utf-8", newline="\n")
        if os.name != "nt":
            try:
                os.chmod(hook_path, 0o755)
            except OSError:
                pass
        return True

    def _cache_folder_ids(
        self,
        config: Config,
        project: ProjectConfig,
        folders: Mapping[str, str],
    ) -> bool:
        changed = False
        root_id = str(folders.get("root_id", "") or "").strip()
        proj_id = str(folders.get("project_id", "") or "").strip()
        applied_id = str(folders.get("applied_id", "") or "").strip()

        if root_id and config.drive_root_folder_id != root_id:
            config.drive_root_folder_id = root_id
            changed = True
        if proj_id and project.drive_folder_id != proj_id:
            project.drive_folder_id = proj_id
            changed = True
        if applied_id and project.applied_folder_id != applied_id:
            project.applied_folder_id = applied_id
            changed = True
        return changed

    def _project_summary_dict(self, proj: ProjectConfig, state: AppState) -> dict[str, Any]:
        ps = state.projects.get(proj.name)
        if ps is not None:
            ps_dict = ps.to_dict()
            ps_dict.setdefault("last_push_note", str(getattr(ps, "last_push_note", "") or ""))
            ps_dict.setdefault("last_push_worktree", str(getattr(ps, "last_push_worktree", "") or ""))
        else:
            ps_dict = ProjectRuntimeState().to_dict()
            ps_dict.setdefault("last_push_note", "")
            ps_dict.setdefault("last_push_worktree", "")
        return {
            **proj.to_dict(),
            **ps_dict,
            "is_git": is_git_repo(Path(proj.path)) if Path(proj.path).is_dir() else False,
            "hook_installed": self._is_hook_installed(proj),
        }

    def get_status(self, *, check_token: bool = True) -> dict[str, Any]:
        """Return consolidated system status across config, state, token health, Orca, and daemon."""
        from antigravity_chrome_sync.daemon import get_daemon_status

        config, state = self._load_config_and_state()

        if check_token:
            try:
                drive = self._get_drive_client(config)
                health = drive.check_token_health()
            except Exception as exc:
                health = TokenHealth(
                    valid=False,
                    checked_at=utc_now_iso(),
                    error=redact_secrets(str(exc)),
                )
            state.token_health = health
            state, _ = self._update_state(lambda st: setattr(st, "token_health", health))

        orca_available = self.orca_bridge.is_available()
        daemon_info = get_daemon_status(self.data_dir, config_path=self.config_path)

        return {
            "data_dir": str(self.data_dir),
            "config_path": str(self.config_path),
            "state_path": str(self.state_path),
            "drive_root_folder": config.drive_root_folder,
            "drive_root_folder_id": config.drive_root_folder_id,
            "orca_available": orca_available,
            "token_health": state.token_health.to_dict(),
            "daemon": daemon_info,
            "accounts": [a.to_dict() for a in config.accounts],
            "projects": [self._project_summary_dict(p, state) for p in config.projects],
        }

    def projects_list(self) -> dict[str, Any]:
        config, state = self._load_config_and_state()
        return {
            "projects": [self._project_summary_dict(p, state) for p in config.projects],
        }

    def projects_add(
        self,
        name: str,
        path: str | Path,
        *,
        trigger_mode: str = "manual",
        default_worktree: str = "",
        bundle_all_branches: bool = False,
        include_wip: bool = False,
        extra_excludes: Sequence[str] = (),
    ) -> dict[str, Any]:
        clean_name = _validate_project_name(name)
        mode_norm = (trigger_mode or "manual").strip().lower()
        if mode_norm not in {"manual", "post-commit"}:
            raise EngineError(
                ErrorCode.INVALID_ARGS,
                f"Invalid trigger_mode '{trigger_mode}': expected 'manual' or 'post-commit'",
            )

        proj_dir = Path(path).expanduser().resolve()
        if not proj_dir.is_dir():
            raise EngineError(
                ErrorCode.INVALID_ARGS,
                f"Project path does not exist or is not a directory: {proj_dir}",
                details={"path": str(proj_dir)},
            )

        config, state = self._load_config_and_state()
        if config.get_project(clean_name) is not None:
            raise EngineError(
                ErrorCode.PROJECT_EXISTS,
                f"Project '{clean_name}' already exists",
                details={"name": clean_name},
            )

        resolved_default_wt = ""
        if default_worktree.strip():
            if is_git_repo(proj_dir):
                try:
                    wt_info = resolve_target_worktree(proj_dir, default_worktree.strip())
                    resolved_default_wt = str(wt_info.path)
                except CapsuleError as exc:
                    raise EngineError(exc.code, exc.message, details=exc.details) from exc
            else:
                wt_candidate = Path(default_worktree.strip()).expanduser().resolve()
                if not wt_candidate.is_dir():
                    raise EngineError(
                        ErrorCode.WORKTREE_NOT_FOUND,
                        f"Default worktree path does not exist: {wt_candidate}",
                    )
                resolved_default_wt = str(wt_candidate)

        project = ProjectConfig(
            name=clean_name,
            path=str(proj_dir),
            enabled=True,
            trigger_mode=mode_norm,
            default_worktree=resolved_default_wt,
            bundle_all_branches=bool(bundle_all_branches),
            include_wip=bool(include_wip),
            extra_excludes=[str(x) for x in extra_excludes if str(x).strip()],
        )
        def _add_to_cfg(cfg: Config) -> tuple[ProjectConfig, bool]:
            if cfg.get_project(clean_name) is not None:
                raise EngineError(
                    ErrorCode.PROJECT_EXISTS,
                    f"Project '{clean_name}' already exists",
                    details={"name": clean_name},
                )
            proj = ProjectConfig(
                name=clean_name,
                path=str(proj_dir),
                enabled=True,
                trigger_mode=mode_norm,
                default_worktree=resolved_default_wt,
                bundle_all_branches=bool(bundle_all_branches),
                include_wip=bool(include_wip),
                extra_excludes=[str(x) for x in extra_excludes if str(x).strip()],
            )
            try:
                installed = self._sync_post_commit_hook(proj)
            except CapsuleError as exc:
                raise EngineError(exc.code, exc.message, details=exc.details) from exc
            cfg.projects.append(proj)
            return proj, installed

        _, (project, hook_installed) = self._update_config(_add_to_cfg)
        state, _ = self._update_state(lambda st: st.get_or_create_project(clean_name))

        return {
            "project": self._project_summary_dict(project, state),
            "hook_installed": hook_installed,
        }

    def projects_toggle(
        self,
        name: str,
        *,
        enabled: bool | None = None,
        trigger_mode: str | None = None,
        bundle_all_branches: bool | None = None,
        include_wip: bool | None = None,
        default_worktree: str | None = None,
    ) -> dict[str, Any]:
        def _toggle_cfg(cfg: Config) -> tuple[ProjectConfig, bool]:
            proj = cfg.get_project(name)
            if proj is None:
                raise EngineError(
                    ErrorCode.PROJECT_NOT_FOUND,
                    f"Project '{name}' not found",
                    details={"name": name},
                )
            if enabled is not None:
                proj.enabled = bool(enabled)
            if trigger_mode is not None:
                mode_norm = trigger_mode.strip().lower()
                if mode_norm not in {"manual", "post-commit"}:
                    raise EngineError(
                        ErrorCode.INVALID_ARGS,
                        f"Invalid trigger_mode '{trigger_mode}': expected 'manual' or 'post-commit'",
                    )
                proj.trigger_mode = mode_norm
            if bundle_all_branches is not None:
                proj.bundle_all_branches = bool(bundle_all_branches)
            if include_wip is not None:
                proj.include_wip = bool(include_wip)
            if default_worktree is not None:
                if not default_worktree.strip():
                    proj.default_worktree = ""
                elif is_git_repo(Path(proj.path)):
                    try:
                        wt_info = resolve_target_worktree(Path(proj.path), default_worktree.strip())
                        proj.default_worktree = str(wt_info.path)
                    except CapsuleError as exc:
                        raise EngineError(exc.code, exc.message, details=exc.details) from exc
                else:
                    proj.default_worktree = str(Path(default_worktree.strip()).expanduser().resolve())

            try:
                installed = self._sync_post_commit_hook(proj)
            except CapsuleError as exc:
                raise EngineError(exc.code, exc.message, details=exc.details) from exc
            return proj, installed

        _, (project, hook_installed) = self._update_config(_toggle_cfg)
        state = load_state(self.state_path)
        return {
            "project": self._project_summary_dict(project, state),
            "hook_installed": hook_installed,
        }

    def projects_remove(self, name: str) -> dict[str, Any]:
        def _remove_cfg(cfg: Config) -> int:
            proj = cfg.get_project(name)
            if proj is None:
                raise EngineError(
                    ErrorCode.PROJECT_NOT_FOUND,
                    f"Project '{name}' not found",
                    details={"name": name},
                )
            proj.enabled = False
            try:
                self._sync_post_commit_hook(proj)
            except CapsuleError:
                pass
            cfg.projects = [p for p in cfg.projects if p.name != name]
            return len(cfg.projects)

        _, projects_count = self._update_config(_remove_cfg)
        self._update_state(lambda st: st.projects.pop(name, None))
        return {
            "removed": name,
            "projects_count": projects_count,
        }

    def accounts_list(self) -> dict[str, Any]:
        config, _ = self._load_config_and_state()
        return {"accounts": [a.to_dict() for a in config.accounts]}

    def accounts_add(self, email: str) -> dict[str, Any]:
        try:
            norm_email = _normalize_email(email)
        except ValueError as exc:
            raise EngineError(ErrorCode.INVALID_ARGS, str(exc), details={"email": email}) from exc

        def _add_acct(cfg: Config) -> tuple[AccountConfig, list[dict[str, Any]]]:
            if cfg.get_account(norm_email) is not None:
                raise EngineError(
                    ErrorCode.ACCOUNT_EXISTS,
                    f"Account '{norm_email}' already exists in whitelist",
                    details={"email": norm_email},
                )
            acct_obj = AccountConfig(email=norm_email, role="writer")
            cfg.accounts.append(acct_obj)
            return acct_obj, [a.to_dict() for a in cfg.accounts]

        _, (acct, accounts_list) = self._update_config(_add_acct)
        return {"account": acct.to_dict(), "accounts": accounts_list}

    def accounts_remove(self, email: str) -> dict[str, Any]:
        target = (email or "").strip().lower()
        if not target:
            raise EngineError(ErrorCode.INVALID_ARGS, "Email must not be empty")

        def _rem_acct(cfg: Config) -> tuple[str, list[dict[str, Any]]]:
            existing = cfg.get_account(target)
            if existing is None:
                raise EngineError(
                    ErrorCode.ACCOUNT_NOT_FOUND,
                    f"Account '{target}' not found in whitelist",
                    details={"email": target},
                )
            cfg.accounts = [a for a in cfg.accounts if a.email.strip().lower() != target]
            return existing.email, [a.to_dict() for a in cfg.accounts]

        _, (removed_email, accounts_list) = self._update_config(_rem_acct)
        return {"removed": removed_email, "accounts": accounts_list}

    def accounts_sync_perms(self, project_name: str | None = None) -> dict[str, Any]:
        config, state = self._load_config_and_state()
        drive = self._get_drive_client(config)
        emails = [a.email for a in config.accounts]
        config_dirty = False
        synced_folders: list[str] = []

        try:
            if project_name:
                project = config.get_project(project_name)
                if project is None:
                    raise EngineError(
                        ErrorCode.PROJECT_NOT_FOUND,
                        f"Project '{project_name}' not found",
                        details={"name": project_name},
                    )
                folders = drive.ensure_project_folders(project.name)
                if self._cache_folder_ids(config, project, folders):
                    config_dirty = True
                target_folder_id = folders["project_id"]
                sync_res = drive.sync_folder_permissions(target_folder_id, emails)
                synced_folders.append(target_folder_id)
            else:
                cached_first_folders: dict[str, str] | None = None
                if config.projects:
                    first_proj = config.projects[0]
                    cached_first_folders = drive.ensure_project_folders(first_proj.name)
                    if self._cache_folder_ids(config, first_proj, cached_first_folders):
                        config_dirty = True
                    root_id = cached_first_folders["root_id"]
                else:
                    root_id = (config.drive_root_folder_id or "").strip()
                    if not root_id or not drive._verify_folder_id(root_id):
                        root_id = drive._find_or_create_folder(config.drive_root_folder, "root")
                        config.drive_root_folder_id = root_id
                        config_dirty = True

                sync_res = drive.sync_folder_permissions(root_id, emails)
                synced_folders.append(root_id)

                for idx, proj in enumerate(config.projects):
                    folders = (
                        cached_first_folders
                        if idx == 0 and cached_first_folders is not None
                        else drive.ensure_project_folders(proj.name)
                    )
                    if self._cache_folder_ids(config, proj, folders):
                        config_dirty = True
                    proj_folder_id = str(folders.get("project_id", "") or "").strip()
                    if proj_folder_id and proj_folder_id not in synced_folders:
                        proj_sync = drive.sync_folder_permissions(proj_folder_id, emails)
                        synced_folders.append(proj_folder_id)
                        for email_val in proj_sync.added:
                            if email_val not in sync_res.added:
                                sync_res.added.append(email_val)
                        for email_val in proj_sync.removed:
                            if email_val not in sync_res.removed:
                                sync_res.removed.append(email_val)
                        for email_val in proj_sync.unchanged:
                            if email_val not in sync_res.unchanged and email_val not in sync_res.added:
                                sync_res.unchanged.append(email_val)
                        for email_val in proj_sync.skipped_owners:
                            if email_val not in sync_res.skipped_owners:
                                sync_res.skipped_owners.append(email_val)
                        for email_key, perm_val in proj_sync.permission_ids.items():
                            sync_res.permission_ids.setdefault(email_key, perm_val)
        except DriveError as exc:
            if exc.code in {ErrorCode.AUTH_ERROR, ErrorCode.TOKEN_EXPIRED}:
                bad_health = TokenHealth(
                    valid=False,
                    checked_at=utc_now_iso(),
                    error=redact_secrets(exc.message),
                )
                self._update_state(lambda st: setattr(st, "token_health", bad_health))
            raise EngineError(exc.code, exc.message, details=exc.details) from exc

        now = utc_now_iso()
        ok_health = TokenHealth(valid=True, checked_at=now, error="")
        self._update_state(lambda st: setattr(st, "token_health", ok_health))

        root_id_cache = config.drive_root_folder_id
        proj_folder_cache = {
            p.name: (p.drive_folder_id, p.applied_folder_id) for p in config.projects
        }

        def _persist_sync_cfg(cfg: Config) -> list[dict[str, Any]]:
            if root_id_cache and not cfg.drive_root_folder_id:
                cfg.drive_root_folder_id = root_id_cache
            elif root_id_cache and cfg.drive_root_folder_id != root_id_cache:
                cfg.drive_root_folder_id = root_id_cache
            for p in cfg.projects:
                cached = proj_folder_cache.get(p.name)
                if cached:
                    if cached[0]:
                        p.drive_folder_id = cached[0]
                    if cached[1]:
                        p.applied_folder_id = cached[1]
            for acct in cfg.accounts:
                key = acct.email.strip().lower()
                if key in sync_res.permission_ids:
                    acct.permission_id = sync_res.permission_ids[key]
                    acct.synced_at = now
                elif key in sync_res.unchanged or key in sync_res.added or key in sync_res.skipped_owners:
                    acct.synced_at = now
            return [a.to_dict() for a in cfg.accounts]

        if config_dirty or config.accounts:
            _, accounts_out = self._update_config(_persist_sync_cfg)
        else:
            accounts_out = []

        return {
            "sync_result": sync_res.to_dict(),
            "synced_folders": synced_folders,
            "accounts": accounts_out,
        }

    def push(
        self,
        project_name: str,
        *,
        note: str = "",
        include_wip: bool | None = None,
        worktree_path: str | None = None,
        bundle_all_branches: bool | None = None,
    ) -> dict[str, Any]:
        """Package a project capsule (with security preflight) and upload <project>-latest.zip to Drive."""
        config, state = self._load_config_and_state()
        project = config.get_project(project_name)
        if project is None:
            raise EngineError(
                ErrorCode.PROJECT_NOT_FOUND,
                f"Project '{project_name}' not found",
                details={"name": project_name},
            )
        if not project.enabled:
            raise EngineError(
                ErrorCode.INVALID_ARGS,
                f"Project '{project_name}' is disabled",
                details={"name": project_name},
            )

        ps = state.get_or_create_project(project.name)
        if ps.lease_state == LeaseState.DIVERGED:
            raise EngineError(
                ErrorCode.DIVERGED_STATE,
                f"Project '{project.name}' is in diverged state; merge or clean up pending worktree before pushing",
                details={"project": project.name, "lease_state": ps.lease_state.value},
            )

        proj_dir = Path(project.path).resolve()
        if not proj_dir.is_dir():
            raise EngineError(
                ErrorCode.WORKTREE_NOT_FOUND,
                f"Project directory does not exist: {proj_dir}",
                details={"path": str(proj_dir)},
            )

        if is_git_repo(proj_dir):
            try:
                wt_info = resolve_target_worktree(
                    proj_dir,
                    explicit_worktree=worktree_path or "",
                    default_worktree=project.default_worktree,
                )
            except CapsuleError as exc:
                raise EngineError(exc.code, exc.message, details=exc.details) from exc
            target_dir = wt_info.path
        else:
            if worktree_path and worktree_path.strip():
                target_dir = Path(worktree_path).expanduser().resolve()
                if not target_dir.is_dir():
                    raise EngineError(
                        ErrorCode.WORKTREE_NOT_FOUND,
                        f"Target directory does not exist: {target_dir}",
                    )
            else:
                target_dir = proj_dir

        wip_flag = project.include_wip if include_wip is None else bool(include_wip)
        all_flag = project.bundle_all_branches if bundle_all_branches is None else bool(bundle_all_branches)
        remote_name = f"{project.name}-latest.zip"

        with self.logger.timed_step("engine_push", message=f"Pushing project '{project.name}'"):
            with tempfile.TemporaryDirectory(prefix="acsync_push_") as tmp_dir_str:
                zip_out = Path(tmp_dir_str) / remote_name
                try:
                    built = build_capsule(
                        project.name,
                        target_dir,
                        zip_out,
                        note=note,
                        include_wip=wip_flag,
                        bundle_all_branches=all_flag,
                        extra_excludes=project.extra_excludes,
                    )
                except SecurityError as exc:
                    raise EngineError(
                        exc.code,
                        exc.message,
                        details={"findings": [f.to_dict() for f in exc.findings]},
                    ) from exc
                except CapsuleError as exc:
                    raise EngineError(exc.code, exc.message, details=exc.details) from exc

                drive = self._get_drive_client(config)
                try:
                    folders = drive.ensure_project_folders(project.name)
                    if self._cache_folder_ids(config, project, folders):
                        def _cache_push_folders(cfg: Config) -> None:
                            target_p = cfg.get_project(project.name)
                            if target_p is not None:
                                self._cache_folder_ids(cfg, target_p, folders)

                        self._update_config(_cache_push_folders)
                    uploaded = drive.upload_file(
                        built.zip_path,
                        folders["project_id"],
                        remote_name,
                        project_name=project.name,
                    )
                except DriveError as exc:
                    if exc.code in {ErrorCode.AUTH_ERROR, ErrorCode.TOKEN_EXPIRED}:
                        bad_health = TokenHealth(
                            valid=False,
                            checked_at=utc_now_iso(),
                            error=redact_secrets(exc.message),
                        )
                        self._update_state(lambda st: setattr(st, "token_health", bad_health))
                    raise EngineError(exc.code, exc.message, details=exc.details) from exc

        def _apply_push_state(st: AppState) -> str:
            fresh_ps = st.get_or_create_project(project.name)
            if fresh_ps.lease_state == LeaseState.DIVERGED:
                raise EngineError(
                    ErrorCode.DIVERGED_STATE,
                    f"Project '{project.name}' is in diverged state; merge or clean up pending worktree before pushing",
                    details={"project": project.name, "lease_state": fresh_ps.lease_state.value},
                )
            try:
                apply_lease_event(fresh_ps, "push")
            except ConfigStoreError as exc:
                raise EngineError(exc.code, exc.message, details=exc.details) from exc
            now = utc_now_iso()
            fresh_ps.last_push_at = now
            fresh_ps.last_push_commit = built.base_commit
            fresh_ps.last_push_branch = built.source_branch
            setattr(fresh_ps, "last_push_note", note)
            setattr(fresh_ps, "last_push_worktree", str(built.worktree_path))
            st.token_health = TokenHealth(valid=True, checked_at=now, error="")
            return fresh_ps.lease_state.value

        _, final_lease = self._update_state(_apply_push_state)

        return {
            "project": project.name,
            "mode": built.mode,
            "branch": built.source_branch,
            "source_branch": built.source_branch,
            "base_commit": built.base_commit,
            "bundle_name": uploaded.name or remote_name,
            "wip_included": built.wip_included,
            "file_count": built.file_count,
            "sha256": built.sha256,
            "drive_file": uploaded.to_dict(),
            "lease_state": final_lease,
        }

    def _current_local_commit_for_project(
        self,
        project: ProjectConfig,
        last_branch: str,
        last_worktree: str = "",
    ) -> str:
        proj_dir = Path(project.path)
        if not proj_dir.is_dir() or not is_git_repo(proj_dir):
            return ""
        clean_branch = (last_branch or "").strip().removeprefix("refs/heads/").strip()
        if clean_branch and clean_branch != "HEAD" and is_valid_branch_name(clean_branch):
            proc = _run_git_text(
                ["-C", str(proj_dir), "rev-parse", "--verify", "--end-of-options", f"refs/heads/{clean_branch}"]
            )
            if proc.returncode == 0:
                return (proc.stdout or "").strip()
        clean_last_wt = (last_worktree or "").strip()
        if clean_last_wt:
            try:
                wt_last = resolve_target_worktree(proj_dir, explicit_worktree=clean_last_wt)
                return wt_last.head_commit
            except CapsuleError:
                pass
        try:
            wt = resolve_target_worktree(proj_dir, default_worktree=project.default_worktree)
            return wt.head_commit
        except CapsuleError:
            return ""

    def pull(
        self,
        project_name: str | None = None,
        *,
        dry_run: bool = False,
        continue_on_item_error: bool = False,
    ) -> dict[str, Any]:
        """Pull pending return zips from Drive, land isolated worktrees, and archive to applied/."""
        config, state = self._load_config_and_state()
        if project_name:
            target = config.get_project(project_name)
            if target is None:
                raise EngineError(
                    ErrorCode.PROJECT_NOT_FOUND,
                    f"Project '{project_name}' not found",
                    details={"name": project_name},
                )
            targets = [target]
        else:
            targets = [p for p in config.projects if p.enabled]

        drive = self._get_drive_client(config)
        applied_items: list[dict[str, Any]] = []
        skipped_items: list[dict[str, Any]] = []
        dry_pending: list[dict[str, Any]] = []
        project_results: dict[str, Any] = {}
        warnings: list[str] = []
        item_errors: list[EngineError] = []

        for project in targets:
            try:
                if dry_run and project.drive_folder_id.strip():
                    project_folder_id = project.drive_folder_id.strip()
                    applied_folder_id = project.applied_folder_id.strip()
                else:
                    folders = drive.ensure_project_folders(project.name)
                    project_folder_id = folders["project_id"]
                    applied_folder_id = folders["applied_id"]
                    if not dry_run and self._cache_folder_ids(config, project, folders):
                        def _cache_pull_folders(cfg: Config) -> None:
                            target_p = cfg.get_project(project.name)
                            if target_p is not None:
                                self._cache_folder_ids(cfg, target_p, folders)

                        self._update_config(_cache_pull_folders)

                remote_files = drive.list_files(project_folder_id)
            except DriveError as exc:
                if exc.code in {ErrorCode.AUTH_ERROR, ErrorCode.TOKEN_EXPIRED}:
                    bad_health = TokenHealth(
                        valid=False,
                        checked_at=utc_now_iso(),
                        error=redact_secrets(exc.message),
                    )
                    state, _ = self._update_state(lambda st: setattr(st, "token_health", bad_health))
                raise EngineError(exc.code, exc.message, details=exc.details) from exc

            candidates = select_pending_return_files(remote_files, project.name)
            state = load_state(self.state_path)
            ps = state.get_or_create_project(project.name)
            pending_wt_file_ids = {
                w.bundle_file_id for w in ps.pending_worktrees if w.bundle_file_id
            }

            if dry_run:
                pending_for_proj = [
                    {
                        "project": project.name,
                        "file_id": rf.id,
                        "name": rf.name,
                        "modified_time": rf.modified_time,
                    }
                    for rf in candidates
                    if not is_bundle_applied(state, file_id=rf.id) and rf.id not in pending_wt_file_ids
                ]
                dry_pending.extend(pending_for_proj)
                project_results[project.name] = {
                    "lease_state": ps.lease_state.value,
                    "pending_files": pending_for_proj,
                    "applied_count": 0,
                }
                continue

            has_unapplied_candidates = any(
                not is_bundle_applied(state, file_id=rf.id) and rf.id not in pending_wt_file_ids
                for rf in candidates
            )

            # Check for local HEAD divergence only when cloud work exists (pending worktrees or unapplied returns)
            if (
                ps.last_push_commit
                and ps.lease_state in {LeaseState.CLOUD_IN_PROGRESS, LeaseState.PENDING_REVIEW}
                and (ps.pending_worktrees or has_unapplied_candidates)
            ):
                local_commit = self._current_local_commit_for_project(
                    project,
                    ps.last_push_branch,
                    str(getattr(ps, "last_push_worktree", "") or ""),
                )
                if local_commit and local_commit != ps.last_push_commit:
                    def _mark_diverged(st: AppState) -> None:
                        fresh_ps = st.get_or_create_project(project.name)
                        if (
                            fresh_ps.last_push_commit
                            and fresh_ps.lease_state in {LeaseState.CLOUD_IN_PROGRESS, LeaseState.PENDING_REVIEW}
                            and local_commit != fresh_ps.last_push_commit
                        ):
                            try:
                                apply_lease_event(fresh_ps, "local_commit")
                            except ConfigStoreError as exc:
                                raise EngineError(exc.code, exc.message, details=exc.details) from exc

                    state, _ = self._update_state(_mark_diverged)
                    ps = state.get_or_create_project(project.name)

            proj_applied = 0
            for rf in candidates:
                if is_bundle_applied(state, file_id=rf.id):
                    skipped_items.append(
                        {"project": project.name, "file_id": rf.id, "name": rf.name, "reason": "file_id_dedup"}
                    )
                    continue

                if rf.id and any(w.bundle_file_id == rf.id for w in ps.pending_worktrees):
                    try:
                        drive.move_to_applied(rf.id, project_folder_id, applied_folder_id)
                        state, _ = self._update_state(
                            lambda st, fid=rf.id: record_applied_bundle(st, file_id=fid)
                        )
                        ps = state.get_or_create_project(project.name)
                    except DriveError as exc:
                        if exc.code in {ErrorCode.AUTH_ERROR, ErrorCode.TOKEN_EXPIRED}:
                            bad_health = TokenHealth(
                                valid=False,
                                checked_at=utc_now_iso(),
                                error=redact_secrets(exc.message),
                            )
                            state, _ = self._update_state(lambda st: setattr(st, "token_health", bad_health))
                            raise EngineError(exc.code, exc.message, details=exc.details) from exc
                        if _is_drive_move_permission_error(exc):
                            warnings.append(
                                f"Could not move '{rf.name}' to applied/ on Drive "
                                f"(HTTP 403 / permission denied; recorded in local dedup state): {exc.message}"
                            )
                            state, _ = self._update_state(
                                lambda st, fid=rf.id: record_applied_bundle(st, file_id=fid)
                            )
                            ps = state.get_or_create_project(project.name)
                        else:
                            warnings.append(f"{rf.name}: {exc.message}")
                    skipped_items.append(
                        {
                            "project": project.name,
                            "file_id": rf.id,
                            "name": rf.name,
                            "reason": "pending_worktree_dedup",
                        }
                    )
                    continue

                item_err: EngineError | None = None
                try:
                    with tempfile.TemporaryDirectory(prefix="acsync_pull_") as tmp_dir_str:
                        tmp_dir = Path(tmp_dir_str)
                        zip_local = tmp_dir / "return_archive.zip"
                        staging_dir = tmp_dir / "stage"

                        drive.download_file(rf.id, zip_local)

                        content_hash = sha256_file(zip_local)

                        if is_bundle_applied(state, content_hash=content_hash):
                            try:
                                drive.move_to_applied(rf.id, project_folder_id, applied_folder_id)
                            except DriveError as move_exc:
                                if not _is_drive_move_permission_error(move_exc):
                                    raise
                                warnings.append(
                                    f"Could not move duplicate return archive '{rf.name}' to applied/ on Drive "
                                    f"(HTTP 403 / permission denied; recorded in local dedup state): {move_exc.message}"
                                )
                            state, _ = self._update_state(
                                lambda st, fid=rf.id, ch=content_hash: record_applied_bundle(
                                    st, file_id=fid, content_hash=ch
                                )
                            )
                            ps = state.get_or_create_project(project.name)
                            skipped_items.append(
                                {
                                    "project": project.name,
                                    "file_id": rf.id,
                                    "name": rf.name,
                                    "reason": "sha256_dedup",
                                }
                            )
                            continue

                        inspection = inspect_return_zip(zip_local, staging_dir, project.name)
                        pending_wt, chained = land_return_capsule(
                            Path(project.path),
                            inspection,
                            orca_bridge=self.orca_bridge,
                            last_push_commit=ps.last_push_commit,
                            last_push_branch=ps.last_push_branch,
                            bundle_file_id=rf.id,
                            bundle_name=rf.name,
                            existing_pending=ps.pending_worktrees,
                        )
                except DriveError as exc:
                    if exc.code in {ErrorCode.AUTH_ERROR, ErrorCode.TOKEN_EXPIRED}:
                        bad_health = TokenHealth(
                            valid=False,
                            checked_at=utc_now_iso(),
                            error=redact_secrets(exc.message),
                        )
                        state, _ = self._update_state(lambda st: setattr(st, "token_health", bad_health))
                        raise EngineError(exc.code, exc.message, details=exc.details) from exc
                    item_err = EngineError(exc.code, exc.message, details=exc.details)
                except SecurityError as exc:
                    item_err = EngineError(
                        exc.code,
                        exc.message,
                        details={"findings": [f.to_dict() for f in exc.findings]},
                    )
                except ZipTraversalError as exc:
                    item_err = EngineError(ErrorCode.PATH_TRAVERSAL, str(exc))
                except (CapsuleError, OrcaError) as exc:
                    item_err = EngineError(exc.code, exc.message, details=exc.details)
                except EngineError as exc:
                    item_err = exc
                except OSError as exc:
                    item_err = EngineError(
                        ErrorCode.IO_ERROR,
                        f"I/O error while processing return archive '{rf.name}': {exc}",
                        details={"file_id": rf.id, "name": rf.name},
                    )

                if item_err is not None:
                    item_errors.append(item_err)
                    warnings.append(f"{rf.name}: {item_err.message}")
                    self.logger.log(
                        "pull_item_error",
                        status="warn",
                        level="WARN",
                        message=item_err.message,
                        extra={"project": project.name, "file_id": rf.id, "name": rf.name},
                    )
                    continue

                def _record_landed_worktree(
                    st: AppState,
                    *,
                    mark_applied: bool,
                ) -> None:
                    fresh_ps = st.get_or_create_project(project.name)
                    if chained and any(wt.id == pending_wt.id for wt in fresh_ps.pending_worktrees):
                        for old_wt in fresh_ps.pending_worktrees:
                            if (
                                old_wt.id == pending_wt.id
                                and old_wt.bundle_file_id
                                and old_wt.bundle_file_id != pending_wt.bundle_file_id
                            ):
                                record_applied_bundle(st, file_id=old_wt.bundle_file_id)
                        fresh_ps.pending_worktrees = [
                            pending_wt if wt.id == pending_wt.id else wt
                            for wt in fresh_ps.pending_worktrees
                        ]
                    else:
                        fresh_ps.pending_worktrees.append(pending_wt)
                    try:
                        apply_lease_event(fresh_ps, "pull")
                    except ConfigStoreError as exc:
                        raise EngineError(exc.code, exc.message, details=exc.details) from exc
                    now_ts = utc_now_iso()
                    fresh_ps.last_pull_at = now_ts
                    if mark_applied:
                        record_applied_bundle(st, file_id=rf.id, content_hash=content_hash)
                        st.token_health = TokenHealth(valid=True, checked_at=now_ts, error="")

                archived_to_applied = True
                try:
                    drive.move_to_applied(rf.id, project_folder_id, applied_folder_id)
                except DriveError as exc:
                    if _is_drive_move_permission_error(exc):
                        archived_to_applied = False
                        warn_msg = (
                            f"Could not move '{rf.name}' to applied/ on Drive "
                            f"(HTTP 403 / permission denied; recorded in local dedup state): {exc.message}"
                        )
                        warnings.append(warn_msg)
                        self.logger.log(
                            "pull_archive_permission_warn",
                            status="warn",
                            level="WARN",
                            message=warn_msg,
                            extra={"project": project.name, "file_id": rf.id, "name": rf.name},
                        )
                    else:
                        if exc.code in {ErrorCode.AUTH_ERROR, ErrorCode.TOKEN_EXPIRED}:
                            bad_health = TokenHealth(
                                valid=False,
                                checked_at=utc_now_iso(),
                                error=redact_secrets(exc.message),
                            )
                            state, _ = self._update_state(lambda st: setattr(st, "token_health", bad_health))
                        err_wrapped = EngineError(exc.code, exc.message, details=exc.details)
                        if continue_on_item_error:
                            item_errors.append(err_wrapped)
                            warnings.append(f"{rf.name}: {err_wrapped.message}")
                            state, _ = self._update_state(lambda st: _record_landed_worktree(st, mark_applied=False))
                            ps = state.get_or_create_project(project.name)
                            continue
                        state, _ = self._update_state(lambda st: _record_landed_worktree(st, mark_applied=False))
                        raise err_wrapped from exc

                state, _ = self._update_state(lambda st: _record_landed_worktree(st, mark_applied=True))
                ps = state.get_or_create_project(project.name)

                if (
                    not chained
                    and pending_wt.mode == "git-bundle"
                    and not pending_wt.via_orca
                    and is_git_repo(Path(project.path))
                    and self.orca_bridge.is_available()
                    and self.orca_bridge.find_managed_repo(Path(project.path)) is not None
                ):
                    warnings.append(
                        f"Orca worktree creation failed for '{project.name}'; fell back to git worktree add."
                    )
                if ps.lease_state == LeaseState.DIVERGED:
                    warnings.append(
                        f"Project '{project.name}' is in diverged state; cloud changes isolated at '{pending_wt.path}'."
                    )

                proj_applied += 1
                applied_items.append(
                    {
                        "project": project.name,
                        "file_id": rf.id,
                        "name": rf.name,
                        "chained": chained,
                        "archived_to_applied": archived_to_applied,
                        "worktree": pending_wt.to_dict(),
                    }
                )

            # Recover cleanly if project is in DIVERGED with no pending worktrees
            if ps.lease_state == LeaseState.DIVERGED and not ps.pending_worktrees:
                local_commit = self._current_local_commit_for_project(
                    project,
                    ps.last_push_branch,
                    str(getattr(ps, "last_push_worktree", "") or ""),
                )

                def _recover_empty_diverged(st: AppState) -> None:
                    fresh_ps = st.get_or_create_project(project.name)
                    if fresh_ps.lease_state != LeaseState.DIVERGED or fresh_ps.pending_worktrees:
                        return
                    if fresh_ps.last_push_commit and local_commit == fresh_ps.last_push_commit:
                        transition_lease(fresh_ps, LeaseState.LOCAL_ACTIVE)
                        transition_lease(fresh_ps, LeaseState.CLOUD_IN_PROGRESS)
                    else:
                        apply_lease_event(fresh_ps, "worktree_resolved")

                state, _ = self._update_state(_recover_empty_diverged)
                ps = state.get_or_create_project(project.name)

            project_results[project.name] = {
                "lease_state": ps.lease_state.value,
                "applied_count": proj_applied,
                "pending_worktrees": [wt.to_dict() for wt in ps.pending_worktrees],
            }

        if not continue_on_item_error and not applied_items and item_errors:
            raise item_errors[0]

        return {
            "dry_run": dry_run,
            "applied": applied_items,
            "skipped": skipped_items,
            "pending_files": dry_pending,
            "projects": project_results,
            "warnings": warnings,
        }

    def _find_pending_worktree(
        self,
        ps_list: Sequence[PendingWorktree],
        worktree_path: str,
    ) -> PendingWorktree | None:
        raw = (worktree_path or "").strip()
        if not raw:
            return None
        target_key = _norm_path_key(raw)
        for wt in ps_list:
            if wt.id == raw or _norm_path_key(wt.path) == target_key:
                return wt
        return None

    def merge_worktree(
        self,
        project_name: str,
        worktree_path: str,
        *,
        target_branch: str = "",
        cleanup: bool = False,
    ) -> dict[str, Any]:
        """Merge a pending return worktree into target_branch (or merge _gemini_return snapshot with backup)."""
        config, state = self._load_config_and_state()
        project = config.get_project(project_name)
        if project is None:
            raise EngineError(
                ErrorCode.PROJECT_NOT_FOUND,
                f"Project '{project_name}' not found",
                details={"name": project_name},
            )

        ps = state.get_or_create_project(project.name)
        wt = self._find_pending_worktree(ps.pending_worktrees, worktree_path)
        if wt is None:
            raise EngineError(
                ErrorCode.WORKTREE_NOT_FOUND,
                f"Pending worktree not found for project '{project.name}': {worktree_path}",
                details={"project": project.name, "worktree": worktree_path},
            )

        proj_dir = Path(project.path).resolve()
        backup_path = ""
        cleaned_up = False
        chosen_target = ""
        merged_commit = ""

        if wt.branch and is_git_repo(proj_dir):
            try:
                repo_root = resolve_main_repo_root(proj_dir)
                worktrees = list_worktrees(repo_root)
            except CapsuleError as exc:
                raise EngineError(exc.code, exc.message, details=exc.details) from exc

            explicit_target = (target_branch or "").strip()
            if explicit_target:
                chosen_target = explicit_target.removeprefix("refs/heads/").strip()
            else:
                chosen_target = (wt.source_branch or ps.last_push_branch or "").strip().removeprefix("refs/heads/").strip()
                if not chosen_target or chosen_target == "HEAD":
                    sym = _run_git_text(["-C", str(repo_root), "symbolic-ref", "--short", "HEAD"])
                    chosen_target = (
                        (sym.stdout or "").strip().removeprefix("refs/heads/").strip()
                        if sym.returncode == 0
                        else "main"
                    )

            wt_branch = (wt.branch or "").strip().removeprefix("refs/heads/").strip()

            if not is_valid_branch_name(chosen_target):
                raise EngineError(
                    ErrorCode.INVALID_ARGS,
                    f"Invalid target branch '{chosen_target}': must be a valid Git branch name and not start with '-'",
                    details={"target_branch": chosen_target},
                )
            if not is_valid_branch_name(wt_branch):
                raise EngineError(
                    ErrorCode.INVALID_ARGS,
                    f"Invalid worktree branch '{wt_branch}'",
                    details={"branch": wt_branch},
                )

            # Locate worktree with target_branch checked out, or main worktree
            target_wt_path: Path | None = None
            main_wt_path: Path | None = None
            for w in worktrees:
                if w.is_bare or w.is_prunable:
                    continue
                if w.is_main:
                    main_wt_path = w.path
                if w.branch == chosen_target:
                    target_wt_path = w.path
                    break

            ref_proc = _run_git_text(
                ["-C", str(repo_root), "show-ref", "--verify", "--end-of-options", f"refs/heads/{chosen_target}"]
            )
            unborn_fast_forwarded = False
            if ref_proc.returncode != 0:
                candidate_wt = target_wt_path or main_wt_path or repo_root
                sym_proc = _run_git_text(
                    ["-C", str(candidate_wt), "symbolic-ref", "--quiet", "--short", "HEAD"]
                )
                head_chk = _run_git_text(
                    ["-C", str(candidate_wt), "rev-parse", "--verify", "HEAD"]
                )
                if (
                    sym_proc.returncode == 0
                    and (sym_proc.stdout or "").strip() == chosen_target
                    and head_chk.returncode != 0
                ):
                    st_proc = _run_git_text(["-C", str(candidate_wt), "status", "--porcelain"])
                    if (st_proc.stdout or "").strip():
                        raise EngineError(
                            ErrorCode.GIT_ERROR,
                            f"Target worktree '{candidate_wt}' has uncommitted changes; commit or stash before merging",
                            details={"reason": "dirty_worktree", "worktree": str(candidate_wt)},
                        )
                    co_unborn = _run_git_text(
                        [
                            "-C",
                            str(candidate_wt),
                            *_git_safe_config_args(),
                            "checkout",
                            "-B",
                            chosen_target,
                            wt_branch,
                        ],
                        env=_git_identity_env(candidate_wt),
                    )
                    if co_unborn.returncode != 0:
                        err = (co_unborn.stderr or co_unborn.stdout or "").strip()
                        raise EngineError(
                            ErrorCode.GIT_ERROR,
                            f"Failed to initialize unborn branch '{chosen_target}' from '{wt_branch}': {err}",
                            details={"branch": chosen_target, "source_branch": wt_branch},
                        )
                    target_wt_path = candidate_wt
                    unborn_fast_forwarded = True
                else:
                    raise EngineError(
                        ErrorCode.GIT_ERROR,
                        f"Target branch '{chosen_target}' not found",
                        details={"reason": "branch_not_found", "branch": chosen_target},
                    )

            if not unborn_fast_forwarded:
                if target_wt_path is None:
                    target_wt_path = main_wt_path or repo_root
                    st_proc = _run_git_text(["-C", str(target_wt_path), "status", "--porcelain"])
                    if (st_proc.stdout or "").strip():
                        raise EngineError(
                            ErrorCode.GIT_ERROR,
                            f"Target worktree '{target_wt_path}' has uncommitted changes; commit or stash before merging",
                            details={"reason": "dirty_worktree", "worktree": str(target_wt_path)},
                        )
                    co_proc = _run_git_text(
                        [
                            "-C",
                            str(target_wt_path),
                            *_git_safe_config_args(),
                            "checkout",
                            "--end-of-options",
                            chosen_target,
                        ],
                        env=_git_identity_env(target_wt_path),
                    )
                    if co_proc.returncode != 0:
                        err = (co_proc.stderr or co_proc.stdout or "").strip()
                        raise EngineError(
                            ErrorCode.GIT_ERROR,
                            f"Failed to checkout target branch '{chosen_target}': {err}",
                            details={"branch": chosen_target},
                        )
                else:
                    st_proc = _run_git_text(["-C", str(target_wt_path), "status", "--porcelain"])
                    if (st_proc.stdout or "").strip():
                        raise EngineError(
                            ErrorCode.GIT_ERROR,
                            f"Target worktree '{target_wt_path}' has uncommitted changes; commit or stash before merging",
                            details={"reason": "dirty_worktree", "worktree": str(target_wt_path)},
                        )

                merge_proc = _run_git_text(
                    [
                        "-C",
                        str(target_wt_path),
                        *_git_safe_config_args(),
                        "merge",
                        "--no-edit",
                        "--end-of-options",
                        wt_branch,
                    ],
                    env=_git_identity_env(target_wt_path),
                )
                if merge_proc.returncode != 0:
                    conf_proc = _run_git_text(
                        ["-C", str(target_wt_path), "diff", "--name-only", "--diff-filter=U"]
                    )
                    conflicts = [
                        ln.strip() for ln in (conf_proc.stdout or "").splitlines() if ln.strip()
                    ]
                    _run_git_text(["-C", str(target_wt_path), "merge", "--abort"])
                    if conflicts:
                        raise EngineError(
                            ErrorCode.MERGE_CONFLICT,
                            f"Merge conflict merging '{wt_branch}' into '{chosen_target}'",
                            details={
                                "conflicts": conflicts,
                                "branch": wt_branch,
                                "target_branch": chosen_target,
                                "worktree": wt.path,
                            },
                        )
                    err = (merge_proc.stderr or merge_proc.stdout or "").strip()
                    raise EngineError(
                        ErrorCode.GIT_ERROR,
                        f"git merge failed for '{wt_branch}': {err}",
                        details={"branch": wt_branch, "target_branch": chosen_target},
                    )

            rev_proc = _run_git_text(["-C", str(target_wt_path), "rev-parse", "HEAD"])
            merged_commit = (rev_proc.stdout or "").strip()

            def _resolve_merged_git(st: AppState) -> str:
                fresh_ps = st.get_or_create_project(project.name)
                if wt.bundle_file_id:
                    record_applied_bundle(st, file_id=wt.bundle_file_id)
                fresh_ps.pending_worktrees = [item for item in fresh_ps.pending_worktrees if item.id != wt.id]
                try:
                    apply_lease_event(fresh_ps, "worktree_resolved")
                except ConfigStoreError as exc:
                    raise EngineError(exc.code, exc.message, details=exc.details) from exc
                return fresh_ps.lease_state.value

            _, final_lease = self._update_state(_resolve_merged_git)

            if cleanup:
                try:
                    self.orca_bridge.remove_worktree(
                        repo_root,
                        Path(wt.path),
                        worktree_id=wt.id,
                        via_orca=wt.via_orca,
                        force=True,
                        delete_branch=True,
                        branch_name=wt_branch,
                    )
                    cleaned_up = True
                except OrcaError as exc:
                    raise EngineError(exc.code, exc.message, details=exc.details) from exc
        else:
            # Non-Git snapshot merge (_gemini_return/<ts>/)
            wt_dir = Path(wt.path).resolve()
            if not wt_dir.is_dir():
                raise EngineError(
                    ErrorCode.WORKTREE_NOT_FOUND,
                    f"Return snapshot directory does not exist: {wt_dir}",
                    details={"worktree": str(wt_dir)},
                )
            backup_dir = proj_dir / ".sync_backup"
            try:
                created_backup = create_backup_zip(
                    proj_dir,
                    backup_dir,
                    extra_excludes=[*project.extra_excludes, "_gemini_return/"],
                )
                prune_backups(backup_dir, keep=10)
                backup_path = str(created_backup)

                _copy_sanitized_snapshot_files(wt_dir, proj_dir, skip_generated_handoff=False)
            except SecurityError as exc:
                raise EngineError(
                    exc.code,
                    exc.message,
                    details={"findings": [f.to_dict() for f in exc.findings]},
                ) from exc
            except CapsuleError as exc:
                raise EngineError(exc.code, exc.message, details=exc.details) from exc
            except OSError as exc:
                raise EngineError(
                    ErrorCode.IO_ERROR,
                    f"I/O error while merging snapshot '{wt_dir}': {exc}",
                    details={"worktree": str(wt_dir)},
                ) from exc

            merged_commit = f"snapshot:{wt.id}"

            def _resolve_merged_snap(st: AppState) -> str:
                fresh_ps = st.get_or_create_project(project.name)
                if wt.bundle_file_id:
                    record_applied_bundle(st, file_id=wt.bundle_file_id)
                fresh_ps.pending_worktrees = [item for item in fresh_ps.pending_worktrees if item.id != wt.id]
                try:
                    apply_lease_event(fresh_ps, "worktree_resolved")
                except ConfigStoreError as exc:
                    raise EngineError(exc.code, exc.message, details=exc.details) from exc
                return fresh_ps.lease_state.value

            _, final_lease = self._update_state(_resolve_merged_snap)

            if cleanup:
                ret_root = (proj_dir / "_gemini_return").resolve()
                if wt_dir != ret_root and wt_dir.is_relative_to(ret_root):
                    shutil.rmtree(wt_dir, ignore_errors=True)
                    cleaned_up = True

        return {
            "project": project.name,
            "merged_worktree": wt.to_dict(),
            "merged_commit": merged_commit,
            "target_branch": chosen_target,
            "lease_state": final_lease,
            "cleaned_up": cleaned_up,
            "backup_path": backup_path,
        }

    def cleanup_worktree(
        self,
        project_name: str,
        worktree_path: str,
        *,
        delete_branch: bool = False,
    ) -> dict[str, Any]:
        """Remove a pending return worktree (or _gemini_return/<ts>/) and update lease state."""
        config, state = self._load_config_and_state()
        project = config.get_project(project_name)
        if project is None:
            raise EngineError(
                ErrorCode.PROJECT_NOT_FOUND,
                f"Project '{project_name}' not found",
                details={"name": project_name},
            )

        ps = state.get_or_create_project(project.name)
        wt = self._find_pending_worktree(ps.pending_worktrees, worktree_path)
        proj_dir = Path(project.path).resolve()

        branch_deleted = False
        via_orca_removed = False
        target_path = Path(wt.path) if wt is not None else Path(worktree_path).expanduser().resolve()

        if is_git_repo(proj_dir):
            try:
                repo_root = resolve_main_repo_root(proj_dir)
                git_wts = list_worktrees(repo_root)
            except CapsuleError as exc:
                raise EngineError(exc.code, exc.message, details=exc.details) from exc
            target_key = _norm_path_key(target_path)
            if target_key == _norm_path_key(repo_root) or any(
                item.is_main and _norm_path_key(item.path) == target_key for item in git_wts
            ):
                raise EngineError(
                    ErrorCode.GIT_ERROR,
                    f"Cannot remove main worktree: {target_path}",
                    details={"reason": "cannot_remove_main_worktree", "worktree": str(target_path)},
                )

        if wt is not None and wt.branch and is_git_repo(proj_dir):
            try:
                repo_root = resolve_main_repo_root(proj_dir)
                rm_res = self.orca_bridge.remove_worktree(
                    repo_root,
                    target_path,
                    worktree_id=wt.id,
                    via_orca=wt.via_orca,
                    force=True,
                    delete_branch=delete_branch,
                    branch_name=wt.branch,
                )
                branch_deleted = rm_res.branch_deleted
                via_orca_removed = rm_res.via_orca
            except (CapsuleError, OrcaError) as exc:
                raise EngineError(exc.code, exc.message, details=exc.details) from exc
        elif wt is None and is_git_repo(proj_dir):
            try:
                repo_root = resolve_main_repo_root(proj_dir)
                matched_wt = None
                target_key = _norm_path_key(target_path)
                for item in list_worktrees(repo_root):
                    if _norm_path_key(item.path) == target_key and not item.is_main:
                        matched_wt = item
                        break
            except CapsuleError as exc:
                raise EngineError(exc.code, exc.message, details=exc.details) from exc
            if matched_wt is None:
                ret_root = (proj_dir / "_gemini_return").resolve()
                resolved_target = target_path.resolve(strict=False)
                if target_path.is_dir() and resolved_target != ret_root and resolved_target.is_relative_to(ret_root):
                    shutil.rmtree(resolved_target, ignore_errors=True)
                else:
                    raise EngineError(
                        ErrorCode.WORKTREE_NOT_FOUND,
                        f"Worktree not found for project '{project.name}': {worktree_path}",
                        details={"project": project.name, "worktree": worktree_path},
                    )
            else:
                try:
                    rm_res = self.orca_bridge.remove_worktree(
                        repo_root,
                        matched_wt.path,
                        force=True,
                        delete_branch=delete_branch,
                        branch_name=matched_wt.branch,
                    )
                    branch_deleted = rm_res.branch_deleted
                    via_orca_removed = rm_res.via_orca
                except OrcaError as exc:
                    raise EngineError(exc.code, exc.message, details=exc.details) from exc
        else:
            ret_root = (proj_dir / "_gemini_return").resolve()
            resolved_target = target_path.resolve(strict=False)
            if resolved_target == ret_root or not resolved_target.is_relative_to(ret_root):
                if wt is None or resolved_target == ret_root:
                    raise EngineError(
                        ErrorCode.WORKTREE_NOT_FOUND,
                        f"Return snapshot directory not found: {worktree_path}",
                        details={"project": project.name, "worktree": worktree_path},
                    )
            elif resolved_target.exists():
                shutil.rmtree(resolved_target, ignore_errors=True)

        final_lease = ps.lease_state.value
        if wt is not None:
            def _resolve_cleanup(st: AppState) -> str:
                fresh_ps = st.get_or_create_project(project.name)
                if wt.bundle_file_id:
                    record_applied_bundle(st, file_id=wt.bundle_file_id)
                fresh_ps.pending_worktrees = [item for item in fresh_ps.pending_worktrees if item.id != wt.id]
                try:
                    apply_lease_event(fresh_ps, "worktree_resolved")
                except ConfigStoreError as exc:
                    raise EngineError(exc.code, exc.message, details=exc.details) from exc
                return fresh_ps.lease_state.value

            _, final_lease = self._update_state(_resolve_cleanup)

        return {
            "project": project.name,
            "worktree_path": str(target_path),
            "removed": True,
            "via_orca": via_orca_removed,
            "branch_deleted": branch_deleted,
            "lease_state": final_lease,
        }


__all__ = [
    "EngineError",
    "HandoffEngine",
]
