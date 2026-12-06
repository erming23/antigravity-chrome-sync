"""Orca CLI worktree bridge with seamless fallback to standard git worktree."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from antigravity_chrome_sync.models import ErrorCode, StderrLogger
from antigravity_chrome_sync.security import clean_git_env

RunnerFn = Callable[[list[str], float], subprocess.CompletedProcess[str]]
DEFAULT_PROBE_TIMEOUT_SEC = 2.5
DEFAULT_PROBE_CACHE_TTL_SEC = 2.0


class OrcaError(Exception):
    """Structured error raised by Orca / git worktree bridge operations."""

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


@dataclass(frozen=True)
class OrcaRepoInfo:
    id: str
    path: str
    display_name: str
    kind: str


@dataclass(frozen=True)
class CreatedWorktree:
    id: str
    path: Path
    branch: str
    head: str
    via_orca: bool
    repo_id: str = ""


@dataclass(frozen=True)
class RemoveWorktreeResult:
    removed: bool
    via_orca: bool
    branch_deleted: bool
    worktree_path: Path
    details: dict[str, Any] = field(default_factory=dict)


def _norm_path_key(path: Path | str) -> str:
    """Normalize a filesystem path for case/separator-insensitive Windows matching."""
    return os.path.normcase(str(Path(path).resolve(strict=False)))


def _default_runner(cmd: Sequence[str], timeout: float) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdin=subprocess.DEVNULL,
        timeout=timeout,
    )


def _default_git_runner(cmd: Sequence[str], timeout: float) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdin=subprocess.DEVNULL,
        env=clean_git_env(),
        timeout=timeout,
    )


def _is_linux_gnome_screen_reader(exe_path: str) -> bool:
    """Return True if exe_path is the GNOME assistive screen reader (/usr/bin/orca) on Linux."""
    norm_raw = exe_path.replace("\\", "/")
    try:
        resolved_str = str(Path(exe_path).resolve(strict=False)).replace("\\", "/")
    except OSError:
        resolved_str = norm_raw

    if norm_raw in {"/usr/bin/orca", "/bin/orca"} or resolved_str in {"/usr/bin/orca", "/bin/orca"}:
        return True

    try:
        with Path(exe_path).open("rb") as fh:
            head = fh.read(4096)
    except OSError:
        return False

    if not head or b"\x00" in head:
        return False

    text = head.decode("utf-8", errors="ignore").lower()
    if "orca.orca" in text or "org.gnome.orca" in text:
        return True
    if "gnome" in text and "screen reader" in text:
        return True
    return False


def find_orca_executable(explicit: str | Path | None = None) -> str | None:
    """Locate the Orca CLI binary, preferring orca.exe over .cmd shims on Windows."""
    if explicit is not None and str(explicit).strip():
        candidate = str(explicit).strip()
        p = Path(candidate)
        if p.is_file():
            return str(p)
        resolved = shutil.which(candidate)
        if resolved:
            return resolved
        return None

    env_cmd = os.environ.get("ORCA_CLI_COMMAND", "").strip()
    if env_cmd:
        env_path = Path(env_cmd)
        if env_path.is_file():
            return str(env_path)
        resolved = shutil.which(env_cmd)
        if resolved:
            return resolved
        return env_cmd

    found = shutil.which("orca.exe") or shutil.which("orca")
    if not found:
        return None
    if sys.platform.startswith("linux") and _is_linux_gnome_screen_reader(found):
        return None
    return found


class OrcaBridge:
    """Bridge for Orca-managed worktrees with deterministic git worktree fallback."""

    def __init__(
        self,
        *,
        runner: RunnerFn | None = None,
        git_runner: RunnerFn | None = None,
        orca_exe: str | Path | None = None,
        timeout_sec: float = 15.0,
        probe_timeout_sec: float = DEFAULT_PROBE_TIMEOUT_SEC,
        cache_ttl_sec: float = 5.0,
        logger: StderrLogger | None = None,
    ) -> None:
        self._custom_runner = runner is not None
        self._runner: RunnerFn = runner or _default_runner
        self._git_runner: RunnerFn = git_runner or _default_git_runner
        self._explicit_orca_exe = orca_exe
        self.timeout_sec = timeout_sec
        self.probe_timeout_sec = probe_timeout_sec
        self.cache_ttl_sec = cache_ttl_sec
        self.logger = logger or StderrLogger(component="orca_bridge")
        self._available_cache: tuple[bool, float] | None = None

    def clear_cache(self) -> None:
        """Invalidate cached Orca availability probe result."""
        self._available_cache = None

    def _resolve_orca_cmd_prefix(self) -> str | None:
        exe = find_orca_executable(self._explicit_orca_exe)
        if exe:
            return exe
        if self._custom_runner:
            return "orca"
        return None

    def _run_orca_json(
        self,
        args: list[str],
        *,
        timeout: float | None = None,
    ) -> tuple[bool, dict[str, Any] | None, str]:
        exe = self._resolve_orca_cmd_prefix()
        if not exe:
            return False, None, "orca binary not found"

        effective_timeout = self.timeout_sec if timeout is None else timeout
        cmd = [exe, *args]
        try:
            proc = self._runner(cmd, effective_timeout)
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
            return False, None, str(exc)

        raw = (proc.stdout or "").strip()
        if not raw:
            err = (proc.stderr or "").strip() or f"orca exited with code {proc.returncode}"
            return False, None, err

        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            return False, None, f"Invalid JSON from orca: {exc}"

        if not isinstance(payload, dict):
            return False, None, "Expected JSON object from orca"

        ok = proc.returncode == 0 and payload.get("ok") is True
        err_msg = ""
        if not ok:
            err_obj = payload.get("error")
            if isinstance(err_obj, Mapping):
                err_msg = str(err_obj.get("message") or err_obj.get("code") or "")
            if not err_msg:
                err_msg = (proc.stderr or "").strip() or f"orca exited with code {proc.returncode}"
        return ok, payload, err_msg

    def _run_git(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        return self._git_runner(["git", *args], self.timeout_sec)

    def _resolve_git_common_root(self, project_path: Path) -> Path | None:
        resolved = Path(project_path).resolve(strict=False)
        try:
            proc = self._run_git(["-C", str(resolved), "rev-parse", "--git-common-dir"])
        except (OSError, subprocess.SubprocessError):
            return None
        if proc.returncode != 0:
            return None
        raw_common = (proc.stdout or "").strip()
        if not raw_common:
            return None
        common_path = Path(raw_common)
        if not common_path.is_absolute():
            common_path = (resolved / common_path).resolve(strict=False)
        else:
            common_path = common_path.resolve(strict=False)
        if common_path.name.lower() == ".git":
            return common_path.parent
        return common_path

    def _resolve_git_toplevel(self, project_path: Path) -> Path | None:
        resolved = Path(project_path).resolve(strict=False)
        try:
            proc = self._run_git(["-C", str(resolved), "rev-parse", "--show-toplevel"])
        except (OSError, subprocess.SubprocessError):
            return None
        if proc.returncode != 0:
            return None
        raw = (proc.stdout or "").strip()
        return Path(raw).resolve(strict=False) if raw else None

    def _probe_available(self) -> bool:
        probe_timeout = min(self.timeout_sec, self.probe_timeout_sec)
        ok, payload, _ = self._run_orca_json(["status", "--json"], timeout=probe_timeout)
        if not ok or not isinstance(payload, Mapping):
            return False
        result = payload.get("result")
        if not isinstance(result, Mapping):
            return False
        app = result.get("app")
        runtime = result.get("runtime")
        if not isinstance(app, Mapping) or app.get("running") is not True:
            return False
        if not isinstance(runtime, Mapping):
            return False
        if runtime.get("reachable") is not True or runtime.get("state") != "ready":
            return False
        graph = result.get("graph")
        if graph is not None:
            if not isinstance(graph, Mapping) or graph.get("state") != "ready":
                return False
        return True

    def is_available(self, *, use_cache: bool = True) -> bool:
        """Return True only when Orca app, runtime, and graph are ready."""
        now = time.monotonic()
        if use_cache and self._available_cache is not None:
            cached_val, cached_at = self._available_cache
            if self.cache_ttl_sec <= 0 or (now - cached_at) < self.cache_ttl_sec:
                return cached_val
        available = self._probe_available()
        self._available_cache = (available, time.monotonic())
        return available

    def find_managed_repo(self, project_path: Path | str) -> OrcaRepoInfo | None:
        """Return OrcaRepoInfo if project_path (or its git common root) is registered as kind='git'."""
        ok, payload, _ = self._run_orca_json(["repo", "list", "--json"])
        if not ok or not isinstance(payload, Mapping):
            return None
        result = payload.get("result")
        if not isinstance(result, Mapping):
            return None
        repos = result.get("repos")
        if not isinstance(repos, list):
            return None

        target_path = Path(project_path)
        candidate_keys = {_norm_path_key(target_path)}
        toplevel = self._resolve_git_toplevel(target_path)
        if toplevel is not None:
            candidate_keys.add(_norm_path_key(toplevel))
        common_root = self._resolve_git_common_root(target_path)
        if common_root is not None:
            candidate_keys.add(_norm_path_key(common_root))

        for repo in repos:
            if not isinstance(repo, Mapping):
                continue
            kind = str(repo.get("kind", "") or "").strip().lower()
            if kind != "git":
                continue
            raw_path = str(repo.get("path", "") or "").strip()
            if not raw_path:
                continue
            if _norm_path_key(raw_path) in candidate_keys:
                repo_id = str(repo.get("id", "") or "").strip()
                if not repo_id:
                    continue
                return OrcaRepoInfo(
                    id=repo_id,
                    path=raw_path,
                    display_name=str(repo.get("displayName", "") or ""),
                    kind=kind,
                )
        return None

    def _allocate_fallback_path(
        self,
        repo_path: Path,
        name: str,
        *,
        fallback_path: Path | None = None,
        fallback_root: Path | None = None,
    ) -> Path:
        if fallback_path is not None:
            target = Path(fallback_path).resolve(strict=False)
            target.parent.mkdir(parents=True, exist_ok=True)
            return target

        main_root = self._resolve_git_common_root(repo_path) or Path(repo_path).resolve(strict=False)
        if fallback_root is not None:
            base = Path(fallback_root).resolve(strict=False)
        elif main_root.parent != main_root:
            base = main_root.parent / f"{main_root.name}-worktrees"
        else:
            base = main_root / ".worktrees"
        base.mkdir(parents=True, exist_ok=True)

        safe_name = "".join(ch if (ch.isalnum() or ch in "-_.") else "-" for ch in name).strip("-.") or "wt"
        candidate = base / safe_name
        suffix = 2
        while candidate.exists():
            candidate = base / f"{safe_name}-{suffix}"
            suffix += 1
        return candidate

    def create_worktree(
        self,
        repo_path: Path | str,
        name: str,
        branch: str,
        base_ref: str,
        *,
        fallback_path: Path | None = None,
        fallback_root: Path | None = None,
    ) -> CreatedWorktree:
        """Create an isolated worktree via Orca if available & managed, else via git worktree add."""
        repo = Path(repo_path).resolve(strict=False)
        clean_branch = branch.removeprefix("refs/heads/")

        if self.is_available():
            repo_info = self.find_managed_repo(repo)
            if repo_info is not None:
                ok, payload, err_msg = self._run_orca_json(
                    [
                        "worktree",
                        "create",
                        "--repo",
                        repo_info.id,
                        "--name",
                        name,
                        "--base-branch",
                        base_ref,
                        "--branch",
                        clean_branch,
                        "--no-parent",
                        "--setup",
                        "skip",
                        "--json",
                    ]
                )
                if ok and isinstance(payload, Mapping):
                    result = payload.get("result")
                    wt = result.get("worktree") if isinstance(result, Mapping) else None
                    if isinstance(wt, Mapping) and wt.get("path"):
                        wt_path = Path(str(wt["path"])).resolve(strict=False)
                        raw_wt_branch = str(wt.get("branch", clean_branch) or clean_branch)
                        return CreatedWorktree(
                            id=str(wt.get("id", "") or str(wt_path)),
                            path=wt_path,
                            branch=raw_wt_branch.removeprefix("refs/heads/"),
                            head=str(wt.get("head", "") or ""),
                            via_orca=True,
                            repo_id=repo_info.id,
                        )
                self.clear_cache()
                self.logger.log(
                    "orca_worktree_create_fallback",
                    status="warn",
                    level="WARN",
                    message=f"Orca worktree create failed ({err_msg}); falling back to git worktree add",
                    extra={"repo": str(repo), "branch": clean_branch},
                )

        target_path = self._allocate_fallback_path(
            repo,
            name,
            fallback_path=fallback_path,
            fallback_root=fallback_root,
        )
        proc = self._run_git(
            ["-C", str(repo), "worktree", "add", "-b", clean_branch, str(target_path), base_ref]
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()
            raise OrcaError(
                ErrorCode.GIT_ERROR,
                f"git worktree add failed for branch '{clean_branch}': {err}",
                details={"repo": str(repo), "branch": clean_branch, "target_path": str(target_path)},
            )

        head_proc = self._run_git(["-C", str(target_path), "rev-parse", "HEAD"])
        head_sha = (head_proc.stdout or "").strip() if head_proc.returncode == 0 else ""

        return CreatedWorktree(
            id=str(target_path),
            path=target_path,
            branch=clean_branch,
            head=head_sha,
            via_orca=False,
            repo_id="",
        )

    def remove_worktree(
        self,
        repo_path: Path | str,
        worktree_path: Path | str,
        *,
        worktree_id: str = "",
        via_orca: bool = False,
        force: bool = False,
        delete_branch: bool = False,
        branch_name: str = "",
    ) -> RemoveWorktreeResult:
        """Remove a worktree via Orca if applicable, falling back to git worktree remove/prune."""
        repo = Path(repo_path).resolve(strict=False)
        wt = Path(worktree_path).resolve(strict=False)
        clean_branch = branch_name.removeprefix("refs/heads/")

        clean_id = worktree_id.strip()
        if (via_orca or "::" in clean_id) and self.is_available():
            selector = clean_id or str(wt)
            cmd = ["worktree", "rm", "--worktree", selector]
            if force:
                cmd.append("--force")
            if delete_branch:
                cmd.append("--delete-branch")
            cmd.append("--json")
            ok, _, err_msg = self._run_orca_json(cmd)
            if ok:
                return RemoveWorktreeResult(
                    removed=True,
                    via_orca=True,
                    branch_deleted=delete_branch,
                    worktree_path=wt,
                )
            self.clear_cache()
            self.logger.log(
                "orca_worktree_rm_fallback",
                status="warn",
                level="WARN",
                message=f"Orca worktree rm failed ({err_msg}); falling back to git worktree remove",
                extra={"worktree": str(wt)},
            )

        if wt.exists():
            rm_cmd = ["-C", str(repo), "worktree", "remove"]
            if force:
                rm_cmd.append("--force")
            rm_cmd.append(str(wt))
            proc = self._run_git(rm_cmd)
            if proc.returncode != 0:
                if force:
                    shutil.rmtree(wt, ignore_errors=True)
                else:
                    err = (proc.stderr or proc.stdout or "").strip()
                    raise OrcaError(
                        ErrorCode.GIT_ERROR,
                        f"git worktree remove failed for '{wt}': {err}",
                        details={"repo": str(repo), "worktree": str(wt)},
                    )

        self._run_git(["-C", str(repo), "worktree", "prune"])

        branch_deleted = False
        if delete_branch and clean_branch:
            ref_check = self._run_git(
                ["-C", str(repo), "show-ref", "--verify", f"refs/heads/{clean_branch}"]
            )
            if ref_check.returncode == 0:
                del_flag = "-D" if force else "-d"
                del_proc = self._run_git(["-C", str(repo), "branch", del_flag, clean_branch])
                branch_deleted = del_proc.returncode == 0

        return RemoveWorktreeResult(
            removed=True,
            via_orca=False,
            branch_deleted=branch_deleted,
            worktree_path=wt,
        )


__all__ = [
    "CreatedWorktree",
    "OrcaBridge",
    "OrcaError",
    "OrcaRepoInfo",
    "RemoveWorktreeResult",
    "find_orca_executable",
]
