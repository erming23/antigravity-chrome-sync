"""Git bundle capsule packaging, preflight secret scanning, and return landing."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from antigravity_chrome_sync.config_store import sha256_file
from antigravity_chrome_sync.drive_client import DriveFile
from antigravity_chrome_sync.models import (
    ErrorCode,
    PendingWorktree,
    SecurityFinding,
    WorktreeSummary,
    redact_secrets,
    utc_now_iso,
)
from antigravity_chrome_sync.orca_bridge import CreatedWorktree, OrcaBridge, OrcaError
from antigravity_chrome_sync.security import (
    DEFAULT_IGNORE_DIRS,
    SecurityError,
    ZipTraversalError,
    _is_path_ignored,
    _is_reparse_point,
    clean_git_env,
    collect_project_files,
    is_blocked_sensitive_path,
    is_git_repo,
    parse_gitignore_lines,
    safe_extract_zip,
    scan_sensitive_files,
)

_FILENAME_TS_RE = re.compile(r"(\d{8})[-_]?(\d{6})")
_WRAPPER_NAMES = frozenset({"workspace"})
_IGNORED_DIR_PARTS_LOWER = frozenset(d.lower() for d in DEFAULT_IGNORE_DIRS)
_IGNORED_SNAPSHOT_PARTS_LOWER = _IGNORED_DIR_PARTS_LOWER | {".handoff_context", "__macosx"}


class CapsuleError(Exception):
    """Structured error raised by Git capsule & worktree operations."""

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
class WorktreeInfo:
    path: Path
    head_commit: str
    branch: str
    branch_ref: str
    is_bare: bool = False
    is_detached: bool = False
    is_unborn: bool = False
    is_locked: bool = False
    is_prunable: bool = False
    is_main: bool = False


@dataclass(frozen=True)
class BuiltCapsule:
    zip_path: Path
    mode: str
    source_branch: str
    base_commit: str
    wip_included: bool
    wip_ref: str
    file_count: int
    worktree_path: Path
    sha256: str = ""


@dataclass
class ReturnInspection:
    staging_root: Path
    mode: str
    bundle_path: Path | None
    extracted_files: list[Path] = field(default_factory=list)
    manifest: dict[str, Any] = field(default_factory=dict)
    source_branch: str = ""


def _norm_path_key(path: Path | str) -> str:
    return os.path.normcase(str(Path(path).resolve(strict=False)))


def _run_git(
    args: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
    input_bytes: bytes | None = None,
    timeout: float = 60.0,
) -> subprocess.CompletedProcess[bytes]:
    child_env = clean_git_env() if env is None else dict(env)
    return subprocess.run(
        ["git", *args],
        capture_output=True,
        input=input_bytes if input_bytes is not None else None,
        stdin=subprocess.DEVNULL if input_bytes is None else None,
        env=child_env,
        timeout=timeout,
    )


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


def _git_safe_config_args() -> list[str]:
    flags = ["-c", "core.symlinks=false"]
    if os.name == "nt":
        flags.extend(["-c", "core.longpaths=true"])
    return flags


def _git_identity_env(repo_path: Path, base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return an env dict injecting fallback git author/committer and internal hook guard."""
    env = clean_git_env(base_env)
    env["ACSYNC_INTERNAL_GIT"] = "1"
    name_proc = _run_git_text(["-C", str(repo_path), "config", "user.name"])
    email_proc = _run_git_text(["-C", str(repo_path), "config", "user.email"])
    if name_proc.returncode != 0 or not (name_proc.stdout or "").strip():
        env.setdefault("GIT_AUTHOR_NAME", "antigravity-chrome-sync")
        env.setdefault("GIT_COMMITTER_NAME", "antigravity-chrome-sync")
    if email_proc.returncode != 0 or not (email_proc.stdout or "").strip():
        env.setdefault("GIT_AUTHOR_EMAIL", "acsync@localhost")
        env.setdefault("GIT_COMMITTER_EMAIL", "acsync@localhost")
    return env


def resolve_git_common_dir(repo_or_wt: Path | str) -> Path:
    """Resolve the shared .git common directory (works for main repos and linked worktrees)."""
    target = Path(repo_or_wt).resolve(strict=False)
    if not target.exists():
        raise CapsuleError(
            ErrorCode.GIT_ERROR,
            f"Repository path does not exist: {target}",
            details={"path": str(target)},
        )
    proc = _run_git_text(["-C", str(target), "rev-parse", "--git-common-dir"])
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise CapsuleError(
            ErrorCode.GIT_ERROR,
            f"Failed to resolve git common dir for '{target}' (exit {proc.returncode}): {err}",
            details={"path": str(target), "returncode": proc.returncode},
        )
    raw = (proc.stdout or "").strip()
    common = Path(raw)
    if not common.is_absolute():
        common = (target / common).resolve(strict=False)
    else:
        common = common.resolve(strict=False)
    return common


def resolve_main_repo_root(repo_or_wt: Path | str) -> Path:
    """Resolve the main repository root directory from any linked worktree or main repo."""
    common_dir = resolve_git_common_dir(repo_or_wt)
    if common_dir.name.lower() == ".git":
        return common_dir.parent
    return common_dir


def list_worktrees(repo_or_wt: Path | str) -> list[WorktreeInfo]:
    """Parse `git worktree list --porcelain` into WorktreeInfo objects."""
    target = Path(repo_or_wt).resolve(strict=False)
    proc = _run_git_text(["-C", str(target), "worktree", "list", "--porcelain"])
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise CapsuleError(
            ErrorCode.GIT_ERROR,
            f"git worktree list failed for '{target}': {err}",
            details={"path": str(target)},
        )

    main_root_key = ""
    try:
        main_root_key = _norm_path_key(resolve_main_repo_root(target))
    except CapsuleError:
        pass

    blocks: list[list[str]] = []
    current: list[str] = []
    for line in (proc.stdout or "").splitlines():
        if not line.strip():
            if current:
                blocks.append(current)
                current = []
        else:
            current.append(line)
    if current:
        blocks.append(current)

    parsed: list[WorktreeInfo] = []
    for block in blocks:
        wt_path_str = ""
        head_commit = ""
        branch_ref = ""
        is_bare = False
        is_detached = False
        is_unborn = False
        is_locked = False
        is_prunable = False

        for line in block:
            if line.startswith("worktree "):
                wt_path_str = line[len("worktree ") :].strip()
            elif line.startswith("HEAD "):
                head_val = line[len("HEAD ") :].strip()
                if set(head_val) == {"0"} and len(head_val) >= 40:
                    is_unborn = True
                    head_commit = ""
                else:
                    head_commit = head_val
            elif line.startswith("branch "):
                branch_ref = line[len("branch ") :].strip()
            elif line == "detached":
                is_detached = True
            elif line == "bare":
                is_bare = True
            elif line == "locked" or line.startswith("locked "):
                is_locked = True
            elif line == "prunable" or line.startswith("prunable "):
                is_prunable = True

        if not wt_path_str:
            continue

        wt_path = Path(wt_path_str).resolve(strict=False)
        branch = branch_ref.removeprefix("refs/heads/") if branch_ref else ""
        is_main = bool(main_root_key and _norm_path_key(wt_path) == main_root_key and not is_bare)
        parsed.append(
            WorktreeInfo(
                path=wt_path,
                head_commit=head_commit,
                branch=branch,
                branch_ref=branch_ref,
                is_bare=is_bare,
                is_detached=is_detached,
                is_unborn=is_unborn,
                is_locked=is_locked,
                is_prunable=is_prunable,
                is_main=is_main,
            )
        )

    if parsed and not any(wt.is_main for wt in parsed):
        for idx, wt in enumerate(parsed):
            if not wt.is_bare:
                parsed[idx] = WorktreeInfo(
                    path=wt.path,
                    head_commit=wt.head_commit,
                    branch=wt.branch,
                    branch_ref=wt.branch_ref,
                    is_bare=wt.is_bare,
                    is_detached=wt.is_detached,
                    is_unborn=wt.is_unborn,
                    is_locked=wt.is_locked,
                    is_prunable=wt.is_prunable,
                    is_main=True,
                )
                break

    return parsed


def resolve_target_worktree(
    project_path: Path | str,
    explicit_worktree: str = "",
    default_worktree: str = "",
) -> WorktreeInfo:
    """Resolve the target WorktreeInfo for packaging, validating existence and non-bare status."""
    candidate = (explicit_worktree or default_worktree or str(project_path)).strip()
    if not candidate:
        raise CapsuleError(ErrorCode.WORKTREE_NOT_FOUND, "Target worktree path is empty")

    worktrees = list_worktrees(project_path)
    target_key = _norm_path_key(candidate)
    for wt in worktrees:
        if _norm_path_key(wt.path) == target_key:
            if wt.is_bare or wt.is_prunable:
                raise CapsuleError(
                    ErrorCode.WORKTREE_NOT_FOUND,
                    f"Target worktree '{wt.path}' is bare or prunable",
                    details={"worktree": str(wt.path)},
                )
            return wt

    cand_path = Path(candidate).expanduser().resolve(strict=False)
    if cand_path.is_dir() and is_git_repo(cand_path):
        top_proc = _run_git_text(["-C", str(cand_path), "rev-parse", "--show-toplevel"])
        toplevel_str = (top_proc.stdout or "").strip() if top_proc.returncode == 0 else ""
        root_hint = f" ('{toplevel_str}')" if toplevel_str else ""
        details_map: dict[str, Any] = {"worktree": candidate}
        if toplevel_str:
            details_map["worktree_root"] = toplevel_str
        raise CapsuleError(
            ErrorCode.WORKTREE_NOT_FOUND,
            f"Worktree not found in repository: '{candidate}' is a subdirectory inside a Git repository. "
            f"Point `projects add --path` to the Git repository/worktree root{root_hint}, "
            "or copy the subdirectory to a standalone folder first.",
            details=details_map,
        )

    raise CapsuleError(
        ErrorCode.WORKTREE_NOT_FOUND,
        f"Worktree not found in repository: {candidate}",
        details={"worktree": candidate},
    )


def _create_wip_commit_ref(
    wt_path: Path,
    *,
    has_commits: bool,
    extra_excludes: Sequence[str],
    tmp_dir: Path,
    ts_slug: str,
) -> tuple[str, str]:
    """Create a temporary refs/handoff/wip-* commit without touching working tree/index/HEAD."""
    tmp_idx = tmp_dir / "wip.index"
    env = _git_identity_env(wt_path)
    env["GIT_INDEX_FILE"] = str(tmp_idx)

    if has_commits:
        read_proc = _run_git_text(["-C", str(wt_path), "read-tree", "HEAD"], env=env)
        if read_proc.returncode != 0:
            raise CapsuleError(
                ErrorCode.GIT_ERROR,
                f"git read-tree HEAD failed: {(read_proc.stderr or read_proc.stdout).strip()}",
            )

    add_proc = _run_git_text(["-C", str(wt_path), "add", "-A"], env=env)
    if add_proc.returncode != 0:
        raise CapsuleError(
            ErrorCode.GIT_ERROR,
            f"git add -A in temp index failed: {(add_proc.stderr or add_proc.stdout).strip()}",
        )

    # Filter DEFAULT_IGNORE_DIRS and extra_excludes (plus any blocked sensitive paths)
    ls_proc = _run_git(["-C", str(wt_path), "-c", "core.quotepath=false", "ls-files", "-z"], env=env)
    if ls_proc.returncode != 0:
        raise CapsuleError(
            ErrorCode.GIT_ERROR,
            f"git ls-files in temp index failed: {ls_proc.stderr.decode('utf-8', errors='replace').strip()}",
        )

    extra_matcher = parse_gitignore_lines(extra_excludes)
    to_remove: list[bytes] = []
    for raw_entry in ls_proc.stdout.split(b"\x00"):
        if not raw_entry:
            continue
        rel_posix = raw_entry.decode("utf-8", errors="surrogateescape").replace("\\", "/")
        parts = [p for p in rel_posix.split("/") if p]
        if not parts:
            continue
        if any(part.lower() in _IGNORED_DIR_PARTS_LOWER for part in parts):
            to_remove.append(raw_entry)
            continue
        blocked, _ = is_blocked_sensitive_path(rel_posix)
        if blocked:
            to_remove.append(raw_entry)
            continue
        if extra_excludes and _is_path_ignored(extra_matcher, rel_posix):
            to_remove.append(raw_entry)

    if to_remove:
        rm_proc = _run_git(
            ["-C", str(wt_path), "update-index", "--force-remove", "-z", "--stdin"],
            env=env,
            input_bytes=b"\x00".join(to_remove) + b"\x00",
        )
        if rm_proc.returncode != 0:
            raise CapsuleError(
                ErrorCode.GIT_ERROR,
                f"git update-index remove failed: {rm_proc.stderr.decode('utf-8', errors='replace').strip()}",
            )

    tree_proc = _run_git_text(["-C", str(wt_path), "write-tree"], env=env)
    if tree_proc.returncode != 0:
        raise CapsuleError(
            ErrorCode.GIT_ERROR,
            f"git write-tree failed: {(tree_proc.stderr or tree_proc.stdout).strip()}",
        )
    tree_oid = (tree_proc.stdout or "").strip()

    if has_commits:
        head_tree_proc = _run_git_text(["-C", str(wt_path), "rev-parse", "HEAD^{tree}"])
        if head_tree_proc.returncode == 0 and (head_tree_proc.stdout or "").strip() == tree_oid:
            return "", ""

    commit_cmd = ["-C", str(wt_path), "commit-tree", tree_oid]
    if has_commits:
        commit_cmd.extend(["-p", "HEAD"])
    commit_cmd.extend(["-m", f"[handoff wip] {ts_slug}"])
    commit_proc = _run_git_text(commit_cmd, env=env)
    if commit_proc.returncode != 0:
        raise CapsuleError(
            ErrorCode.GIT_ERROR,
            f"git commit-tree failed: {(commit_proc.stderr or commit_proc.stdout).strip()}",
        )
    wip_oid = (commit_proc.stdout or "").strip()

    wip_ref = f"refs/handoff/wip-{ts_slug}-{uuid.uuid4().hex[:6]}"
    ref_proc = _run_git_text(["-C", str(wt_path), "update-ref", wip_ref, wip_oid])
    if ref_proc.returncode != 0:
        raise CapsuleError(
            ErrorCode.GIT_ERROR,
            f"git update-ref failed: {(ref_proc.stderr or ref_proc.stdout).strip()}",
        )
    return wip_ref, wip_oid


def _render_handoff_md(
    *,
    project_name: str,
    mode: str,
    source_branch: str,
    base_commit: str,
    wip_ref: str,
    created_at: str,
    note: str,
    file_count: int,
) -> str:
    branch_label = source_branch or "(snapshot / non-git)"
    commit_label = base_commit or "(none)"
    wip_label = wip_ref or "(none)"
    note_label = note.strip() or "(none)"
    if mode == "snapshot":
        return (
            f"# Handoff Capsule — {project_name}\n\n"
            f"- **Project**: `{project_name}`\n"
            f"- **Mode**: `{mode}`\n"
            f"- **Source Branch**: `{branch_label}`\n"
            f"- **Base Commit**: `{commit_label}`\n"
            f"- **WIP Ref**: `{wip_label}`\n"
            f"- **Timestamp (UTC)**: `{created_at}`\n"
            f"- **Files Included**: `{file_count}`\n"
            f"- **Note**: {note_label}\n\n"
            "## Instructions for Web Gemini / Cloud Chrome Relay\n\n"
            "### 1. Continuous Offline Multi-Round Check (IMPORTANT)\n"
            "Before unpacking this capsule, check the same shared Google Drive folder for any **newer, unarchived** "
            f"`{project_name}-from-gemini-*.zip` from an earlier cloud round when the local PC is offline:\n"
            f"- If a newer `{project_name}-from-gemini-*.zip` exists, continue from that latest return package instead of `{project_name}-latest.zip`.\n\n"
            "### 2. Inspect Snapshot Files\n"
            "- Context metadata is in `.handoff_context/` (`PROJECT_TREE.txt`, `MANIFEST.json`).\n"
            "- This project is packaged in directory snapshot mode (no Git bundle); edit the extracted project files directly.\n\n"
            "### 3. Package Your Return Capsule\n"
            "1. Verify your changes and ensure no secrets (`.env`, private keys, tokens, `.secrets/`) are included.\n"
            "2. Update `HANDOFF.md` with a summary of changes and package the updated project files + `HANDOFF.md` into:\n"
            f"   `{project_name}-from-gemini-<YYYYMMDD-HHMMSS>.zip`\n"
            f"3. Upload `{project_name}-from-gemini-<YYYYMMDD-HHMMSS>.zip` to the same Drive folder "
            f"(never overwrite `{project_name}-latest.zip` and never delete/trash existing files).\n"
        )
    return (
        f"# Handoff Capsule — {project_name}\n\n"
        f"- **Project**: `{project_name}`\n"
        f"- **Mode**: `{mode}`\n"
        f"- **Source Branch**: `{branch_label}`\n"
        f"- **Base Commit**: `{commit_label}`\n"
        f"- **WIP Ref**: `{wip_label}`\n"
        f"- **Timestamp (UTC)**: `{created_at}`\n"
        f"- **Files Included**: `{file_count}`\n"
        f"- **Note**: {note_label}\n\n"
        "## Instructions for Web Gemini / Cloud Chrome Relay\n\n"
        "### 1. Continuous Offline Multi-Round Check (IMPORTANT)\n"
        "Before unpacking this capsule, check the same shared Google Drive folder for any **newer, unarchived** "
        f"`{project_name}-from-gemini-*.zip` from an earlier cloud round when the local PC is offline:\n"
        f"- If a newer `{project_name}-from-gemini-*.zip` exists, continue from that latest return package instead of `{project_name}-latest.zip`.\n\n"
        "### 2. Unpack & Inspect\n"
        "```bash\n"
        "git clone repo.bundle workspace\n"
        "cd workspace\n"
        "git bundle list-heads ../repo.bundle\n"
        "```\n"
        "- If `refs/handoff/wip-*` appears in `git bundle list-heads`, check it out before editing:\n"
        "```bash\n"
        "git fetch ../repo.bundle <wip_ref>:refs/heads/wip-start\n"
        "git checkout wip-start\n"
        "```\n"
        "- Context snapshots are in `.handoff_context/` (`PROJECT_TREE.txt`, `GIT_LOG.txt`, `GIT_STATUS.txt`, `MANIFEST.json`).\n\n"
        "### 3. Commit & Package Your Return Capsule\n"
        "1. Commit your changes on a branch inside `workspace` (`git add -A && git commit -m \"...\"`).\n"
        "2. Create `return.bundle` (`git bundle create ../return.bundle HEAD`).\n"
        "3. Package `return.bundle` (or edited workspace files in snapshot mode) + `HANDOFF.md` into:\n"
        f"   `{project_name}-from-gemini-<YYYYMMDD-HHMMSS>.zip`\n"
        f"4. Upload `{project_name}-from-gemini-<YYYYMMDD-HHMMSS>.zip` to the same Drive folder "
        f"(never overwrite `{project_name}-latest.zip` and never delete/trash existing files).\n"
    )


def _atomic_write_zip(dest_zip: Path, staging_files: list[tuple[Path, str]]) -> Path:
    dest = Path(dest_zip).resolve(strict=False)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_zip = dest.parent / f".{dest.name}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    try:
        with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for src_path, arcname in staging_files:
                zf.write(src_path, arcname=arcname)
        os.replace(tmp_zip, dest)
    finally:
        if tmp_zip.exists():
            try:
                tmp_zip.unlink()
            except OSError:
                pass
    return dest


def _scan_committed_tree_paths(
    wt_path: Path,
    *,
    bundle_all_branches: bool,
    existing_paths: set[str],
    extra_refs: Sequence[str] = (),
) -> list[SecurityFinding]:
    """Scan committed Git trees (`HEAD`, `refs/heads/*` when bundle_all_branches=True, never `refs/stash`)."""
    refs_to_check: list[str] = ["HEAD"]
    if bundle_all_branches:
        ref_proc = _run_git_text(
            ["-C", str(wt_path), "for-each-ref", "--format=%(objectname)", "refs/heads"]
        )
        if ref_proc.returncode == 0:
            for line in (ref_proc.stdout or "").splitlines():
                oid = line.strip()
                if oid and oid not in refs_to_check:
                    refs_to_check.append(oid)
    for extra_ref in extra_refs:
        cleaned_ref = (extra_ref or "").strip()
        if cleaned_ref and not cleaned_ref.startswith("-") and cleaned_ref not in refs_to_check:
            refs_to_check.append(cleaned_ref)

    seen_paths = set(existing_paths)
    extra_findings: list[SecurityFinding] = []
    for ref_tok in refs_to_check:
        ls_proc = _run_git(
            [
                "-C",
                str(wt_path),
                "-c",
                "core.quotepath=false",
                "ls-tree",
                "-r",
                "-z",
                "--name-only",
                "--end-of-options",
                ref_tok,
            ]
        )
        if ls_proc.returncode != 0:
            continue
        for raw_entry in ls_proc.stdout.split(b"\x00"):
            if not raw_entry:
                continue
            rel_posix = raw_entry.decode("utf-8", errors="surrogateescape").replace("\\", "/").strip("/")
            if not rel_posix or rel_posix in seen_paths:
                continue
            blocked, reason = is_blocked_sensitive_path(rel_posix)
            if blocked:
                seen_paths.add(rel_posix)
                extra_findings.append(
                    SecurityFinding(
                        path=rel_posix,
                        rule="blocked_filename",
                        reason=f"{reason} (committed in Git history)",
                        line=None,
                        snippet="",
                    )
                )
    return extra_findings


def build_capsule(
    project_name: str,
    worktree_path: Path | str,
    output_zip_path: Path | str,
    *,
    note: str = "",
    include_wip: bool = False,
    bundle_all_branches: bool = False,
    extra_excludes: Sequence[str] = (),
) -> BuiltCapsule:
    """Run security preflight and package a Git bundle capsule or non-Git snapshot zip."""
    wt_path = Path(worktree_path).resolve()
    if not wt_path.is_dir():
        raise CapsuleError(
            ErrorCode.WORKTREE_NOT_FOUND,
            f"Worktree directory does not exist: {wt_path}",
            details={"worktree": str(wt_path)},
        )

    git_mode = is_git_repo(wt_path)
    effective_excludes = list(extra_excludes)
    if not git_mode and "_gemini_return/" not in effective_excludes:
        effective_excludes.append("_gemini_return/")

    files = collect_project_files(wt_path, effective_excludes)
    findings: list[SecurityFinding] = scan_sensitive_files(files, wt_path, effective_excludes)
    if git_mode:
        head_chk = _run_git_text(["-C", str(wt_path), "rev-parse", "--verify", "HEAD"])
        if head_chk.returncode == 0:
            findings.extend(
                _scan_committed_tree_paths(
                    wt_path,
                    bundle_all_branches=bundle_all_branches,
                    existing_paths={f.path for f in findings},
                )
            )
    if findings:
        raise SecurityError(
            ErrorCode.SECURITY_BLOCKED,
            f"Security scan blocked packaging ({len(findings)} finding(s))",
            findings,
        )

    rel_tree = [p.relative_to(wt_path).as_posix() for p in files]
    created_at = utc_now_iso()
    ts_slug = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")

    tmp_stage = Path(tempfile.mkdtemp(prefix="acsync_cap_"))
    temp_wip_ref = ""

    try:
        source_branch = ""
        base_commit = ""
        wip_included = False
        zip_entries: list[tuple[Path, str]] = []

        if git_mode:
            mode = "git-bundle"
            bare_proc = _run_git_text(["-C", str(wt_path), "rev-parse", "--is-bare-repository"])
            if bare_proc.returncode == 0 and (bare_proc.stdout or "").strip().lower() == "true":
                raise CapsuleError(
                    ErrorCode.WORKTREE_NOT_FOUND,
                    f"Cannot package bare repository directly: {wt_path}",
                    details={"worktree": str(wt_path)},
                )

            head_proc = _run_git_text(["-C", str(wt_path), "rev-parse", "--verify", "HEAD"])
            has_commits = head_proc.returncode == 0
            base_commit = (head_proc.stdout or "").strip() if has_commits else ""

            sym_short = _run_git_text(["-C", str(wt_path), "symbolic-ref", "--short", "HEAD"])
            source_branch = (sym_short.stdout or "").strip() if sym_short.returncode == 0 else "HEAD"

            sym_full = _run_git_text(["-C", str(wt_path), "symbolic-ref", "HEAD"])
            branch_ref = (sym_full.stdout or "").strip() if sym_full.returncode == 0 else ""

            status_proc = _run_git_text(["-C", str(wt_path), "status", "--porcelain"])
            is_dirty = bool((status_proc.stdout or "").strip())

            if not has_commits and not include_wip:
                raise CapsuleError(
                    ErrorCode.GIT_ERROR,
                    f"Repository '{wt_path}' has no commits yet; commit first or enable include_wip",
                    details={"worktree": str(wt_path)},
                )

            if include_wip and (is_dirty or not has_commits):
                temp_wip_ref, wip_oid = _create_wip_commit_ref(
                    wt_path,
                    has_commits=has_commits,
                    extra_excludes=extra_excludes,
                    tmp_dir=tmp_stage,
                    ts_slug=ts_slug,
                )
                if temp_wip_ref:
                    wip_included = True
                    if not base_commit:
                        base_commit = wip_oid

            bundle_path = tmp_stage / "repo.bundle"
            if bundle_all_branches and has_commits:
                bundle_refs = ["--branches", "HEAD"]
                if temp_wip_ref:
                    bundle_refs.append(temp_wip_ref)
            elif has_commits:
                bundle_refs = ["HEAD"]
                if branch_ref and branch_ref not in bundle_refs:
                    bundle_refs.append(branch_ref)
                if temp_wip_ref:
                    bundle_refs.append(temp_wip_ref)
            else:
                bundle_refs = [temp_wip_ref]

            if temp_wip_ref:
                wip_tree_findings = _scan_committed_tree_paths(
                    wt_path,
                    bundle_all_branches=False,
                    existing_paths=set(),
                    extra_refs=[temp_wip_ref],
                )
                if wip_tree_findings:
                    raise SecurityError(
                        ErrorCode.SECURITY_BLOCKED,
                        f"Security scan blocked packaging ({len(wip_tree_findings)} finding(s))",
                        wip_tree_findings,
                    )

            bundle_proc = _run_git_text(
                ["-C", str(wt_path), "bundle", "create", str(bundle_path), *bundle_refs]
            )
            if bundle_proc.returncode != 0 or not bundle_path.is_file():
                err = (bundle_proc.stderr or bundle_proc.stdout or "").strip()
                raise CapsuleError(
                    ErrorCode.GIT_ERROR,
                    f"git bundle create failed: {err}",
                    details={"worktree": str(wt_path), "refs": bundle_refs},
                )
            zip_entries.append((bundle_path, "repo.bundle"))

            if has_commits:
                log_proc = _run_git_text(["-C", str(wt_path), "log", "-n", "20", "--oneline", "--decorate"])
                git_log_text = (log_proc.stdout or "").strip() or "(no commits)"
            else:
                git_log_text = "(unborn repository - no commits yet)"
            git_status_text = (status_proc.stdout or "").strip() or "(clean)"

            wip_patch_text = ""
            if wip_included and temp_wip_ref:
                if has_commits:
                    diff_proc = _run_git_text(
                        ["-C", str(wt_path), "diff", "--binary", "HEAD", temp_wip_ref]
                    )
                else:
                    diff_proc = _run_git_text(
                        ["-C", str(wt_path), "show", "--format=", "--patch", temp_wip_ref]
                    )
                if diff_proc.returncode == 0:
                    raw_patch = redact_secrets(diff_proc.stdout or "")
                    max_patch_chars = 512 * 1024
                    if len(raw_patch) > max_patch_chars:
                        raw_patch = raw_patch[:max_patch_chars] + "\n...[truncated]\n"
                    wip_patch_text = raw_patch
        else:
            mode = "snapshot"
            git_log_text = ""
            git_status_text = ""
            wip_patch_text = ""
            for fpath in files:
                rel_posix = fpath.relative_to(wt_path).as_posix()
                zip_entries.append((fpath, rel_posix))

        ctx_dir = tmp_stage / ".handoff_context"
        ctx_dir.mkdir(parents=True, exist_ok=True)

        tree_file = ctx_dir / "PROJECT_TREE.txt"
        tree_file.write_text("\n".join(rel_tree) + ("\n" if rel_tree else ""), encoding="utf-8", newline="\n")
        zip_entries.append((tree_file, ".handoff_context/PROJECT_TREE.txt"))

        if git_mode:
            log_file = ctx_dir / "GIT_LOG.txt"
            log_file.write_text(git_log_text + "\n", encoding="utf-8", newline="\n")
            zip_entries.append((log_file, ".handoff_context/GIT_LOG.txt"))

            status_file = ctx_dir / "GIT_STATUS.txt"
            status_file.write_text(git_status_text + "\n", encoding="utf-8", newline="\n")
            zip_entries.append((status_file, ".handoff_context/GIT_STATUS.txt"))

            if wip_included:
                wip_file = ctx_dir / "WIP_DIFF.patch"
                wip_file.write_text(
                    wip_patch_text or "(no textual diff)\n",
                    encoding="utf-8",
                    newline="\n",
                )
                zip_entries.append((wip_file, ".handoff_context/WIP_DIFF.patch"))

        manifest_payload = {
            "version": 1,
            "project_name": project_name,
            "mode": mode,
            "source_branch": source_branch,
            "base_commit": base_commit,
            "wip_included": wip_included,
            "wip_ref": temp_wip_ref,
            "created_at": created_at,
            "file_count": len(files),
            "note": note,
        }
        manifest_file = ctx_dir / "MANIFEST.json"
        manifest_file.write_text(
            json.dumps(manifest_payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        zip_entries.append((manifest_file, ".handoff_context/MANIFEST.json"))

        handoff_file = tmp_stage / "HANDOFF.md"
        handoff_file.write_text(
            _render_handoff_md(
                project_name=project_name,
                mode=mode,
                source_branch=source_branch,
                base_commit=base_commit,
                wip_ref=temp_wip_ref,
                created_at=created_at,
                note=note,
                file_count=len(files),
            ),
            encoding="utf-8",
            newline="\n",
        )
        zip_entries.append((handoff_file, "HANDOFF.md"))

        out_zip = _atomic_write_zip(Path(output_zip_path), zip_entries)
        digest = sha256_file(out_zip)

        return BuiltCapsule(
            zip_path=out_zip,
            mode=mode,
            source_branch=source_branch,
            base_commit=base_commit,
            wip_included=wip_included,
            wip_ref=temp_wip_ref,
            file_count=len(files),
            worktree_path=wt_path,
            sha256=digest,
        )
    finally:
        if temp_wip_ref:
            _run_git_text(["-C", str(wt_path), "update-ref", "-d", temp_wip_ref])
        shutil.rmtree(tmp_stage, ignore_errors=True)


def _parse_iso_utc(raw: str) -> datetime:
    text = (raw or "").strip()
    if not text:
        return datetime.max.replace(tzinfo=timezone.utc)
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return datetime.max.replace(tzinfo=timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _extract_filename_ts(name: str) -> str:
    match = _FILENAME_TS_RE.search(name or "")
    if not match:
        return "99999999999999"
    return f"{match.group(1)}{match.group(2)}"


def select_pending_return_files(files: Sequence[DriveFile], project_name: str) -> list[DriveFile]:
    """Select return zip files for project_name, excluding latest/hidden/folders, sorted chronologically."""
    latest_lower = f"{project_name}-latest.zip".lower()
    prefix_lower = f"{project_name}-from-gemini".lower()
    selected: list[DriveFile] = []

    for df in files:
        if df.is_folder:
            continue
        raw_name = df.name or ""
        if any(ord(ch) < 32 for ch in raw_name):
            continue
        name = raw_name.strip()
        if not name or name.startswith("."):
            continue
        if "/" in name or "\\" in name or ".." in name or ":" in name:
            continue
        name_lower = name.lower()
        if name_lower == latest_lower:
            continue
        if not name_lower.endswith(".zip"):
            continue
        if not name_lower.startswith(prefix_lower):
            continue
        selected.append(df)

    selected.sort(
        key=lambda f: (
            _parse_iso_utc(f.modified_time),
            _extract_filename_ts(f.name),
            f.name.lower(),
            f.id,
        )
    )
    return selected


def _unwrap_staging_root(staging_dir: Path, project_name: str) -> Path:
    entries = list(staging_dir.iterdir())
    if len(entries) != 1 or not entries[0].is_dir():
        return staging_dir
    only = entries[0]
    if (
        only.name.lower() in (_WRAPPER_NAMES | {project_name.lower()})
        or (only / "HANDOFF.md").exists()
        or (only / ".handoff_context").exists()
        or any(only.glob("*.bundle"))
    ):
        return only
    return staging_dir


def inspect_return_zip(
    zip_path: Path | str,
    staging_dir: Path | str,
    project_name: str,
) -> ReturnInspection:
    """Safely extract return zip into staging_dir, unwrap wrapper dir, and detect bundle vs snapshot."""
    zpath = Path(zip_path)
    sdir = Path(staging_dir)
    try:
        extracted = safe_extract_zip(zpath, sdir)
    except ZipTraversalError as exc:
        raise CapsuleError(
            ErrorCode.PATH_TRAVERSAL,
            f"Unsafe path in return archive '{zpath.name}': {exc}",
            details={"zip_path": str(zpath)},
        ) from exc
    except (zipfile.BadZipFile, OSError) as exc:
        raise CapsuleError(
            ErrorCode.IO_ERROR,
            f"Invalid return archive '{zpath.name}': {exc}",
            details={"zip_path": str(zpath)},
        ) from exc

    staging_root = _unwrap_staging_root(sdir, project_name)

    manifest: dict[str, Any] = {}
    manifest_path = staging_root / ".handoff_context" / "MANIFEST.json"
    if manifest_path.is_file():
        try:
            loaded = json.loads(manifest_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                manifest = loaded
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            manifest = {}

    bundles: list[Path] = []
    for candidate in sorted(staging_root.rglob("*.bundle")):
        rel_parts = candidate.relative_to(staging_root).parts
        if any(part.lower() in {".git", "__macosx"} or part.startswith(".") for part in rel_parts):
            continue
        if candidate.is_file():
            bundles.append(candidate)

    chosen_bundle: Path | None = None
    if bundles:
        by_name = {b.name.lower(): b for b in bundles}
        chosen_bundle = by_name.get("return.bundle") or by_name.get("repo.bundle") or bundles[0]

    mode = "git-bundle" if chosen_bundle is not None else "snapshot"
    raw_source_branch = str(manifest.get("source_branch", "") or "").strip()
    candidate_branch = raw_source_branch.removeprefix("refs/heads/").strip()
    source_branch = candidate_branch if is_valid_branch_name(candidate_branch) else ""

    return ReturnInspection(
        staging_root=staging_root,
        mode=mode,
        bundle_path=chosen_bundle,
        extracted_files=extracted,
        manifest=manifest,
        source_branch=source_branch,
    )


def is_valid_branch_name(branch: str) -> bool:
    """Return True iff branch is a safe, non-flag Git short branch name (not refs/...)."""
    if not isinstance(branch, str):
        return False
    if not branch or branch != branch.strip():
        return False
    if branch.startswith("-") or branch.startswith("refs/") or branch.upper() == "HEAD" or branch == "@":
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in branch):
        return False
    if (
        ".." in branch
        or "@{" in branch
        or "\\" in branch
        or "//" in branch
        or branch.startswith("/")
        or branch.endswith("/")
        or branch.endswith(".")
        or branch.endswith(".lock")
        or any(ch in branch for ch in (":", "?", "*", "[", "~", "^"))
    ):
        return False
    parts = branch.split("/")
    if any(not part or part.startswith(".") or part.endswith(".lock") for part in parts):
        return False
    proc = _run_git_text(["check-ref-format", "--branch", branch])
    return proc.returncode == 0 and (proc.stdout or "").strip() == branch


def _resolve_valid_branch(*candidates: str, fallback: str = "main") -> str:
    for raw in candidates:
        cleaned = (raw or "").strip().removeprefix("refs/heads/").strip()
        if is_valid_branch_name(cleaned):
            return cleaned
    return fallback


def _is_safe_ref_token(ref_name: str) -> bool:
    if not ref_name or ref_name != ref_name.strip() or ref_name.startswith("-"):
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in ref_name):
        return False
    if ".." in ref_name or "@{" in ref_name or "\\" in ref_name:
        return False
    return True


def _select_bundle_ref(bundle_path: Path, source_branch: str = "") -> tuple[str, str]:
    """Return (ref_to_fetch, inferred_source_branch) from `git bundle list-heads`."""
    proc = _run_git_text(["bundle", "list-heads", str(bundle_path)])
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise CapsuleError(
            ErrorCode.GIT_ERROR,
            f"git bundle list-heads failed for '{bundle_path}': {err}",
            details={"bundle_path": str(bundle_path)},
        )

    refs: list[tuple[str, str]] = []
    for line in (proc.stdout or "").splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and _is_safe_ref_token(parts[1]):
            refs.append((parts[1], parts[0]))

    if not refs:
        raise CapsuleError(
            ErrorCode.GIT_ERROR,
            f"Bundle '{bundle_path}' contains no valid refs",
            details={"bundle_path": str(bundle_path)},
        )

    ref_names = [r for r, _ in refs]
    head_sha = next((sha for r, sha in refs if r == "HEAD"), "")

    # Infer branch name matching HEAD if available
    inferred_branch = (source_branch or "").strip().removeprefix("refs/heads/").strip()
    if not is_valid_branch_name(inferred_branch):
        inferred_branch = ""
    if not inferred_branch and head_sha:
        for r, sha in refs:
            if r.startswith("refs/heads/") and sha == head_sha:
                candidate = r.removeprefix("refs/heads/")
                if is_valid_branch_name(candidate):
                    inferred_branch = candidate
                    break

    if "HEAD" in ref_names:
        return "HEAD", inferred_branch or "main"
    if inferred_branch and f"refs/heads/{inferred_branch}" in ref_names:
        return f"refs/heads/{inferred_branch}", inferred_branch
    for candidate in ("refs/heads/main", "refs/heads/master"):
        if candidate in ref_names:
            return candidate, candidate.removeprefix("refs/heads/")
    for r in ref_names:
        if r.startswith("refs/heads/"):
            candidate = r.removeprefix("refs/heads/")
            if is_valid_branch_name(candidate):
                return r, candidate
    for r in ref_names:
        if r.startswith("refs/handoff/"):
            return r, inferred_branch or "wip"
    return ref_names[0], inferred_branch or "return"


def _sanitize_branch_segment(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", (name or "").strip()).strip("-.")
    return cleaned or "main"


def _allocate_unique_branch(repo_root: Path, base_branch: str) -> str:
    effective_base = base_branch
    if "/" in effective_base:
        parts = effective_base.split("/")
        for depth in range(1, len(parts)):
            prefix = "/".join(parts[:depth])
            conflict_proc = _run_git_text(
                ["-C", str(repo_root), "show-ref", "--verify", f"refs/heads/{prefix}"]
            )
            if conflict_proc.returncode == 0:
                effective_base = effective_base.replace("/", "-")
                break

    candidate = effective_base
    idx = 2
    while True:
        proc = _run_git_text(
            ["-C", str(repo_root), "show-ref", "--verify", f"refs/heads/{candidate}"]
        )
        sub_proc = _run_git_text(
            ["-C", str(repo_root), "for-each-ref", "--count=1", f"refs/heads/{candidate}/"]
        )
        if proc.returncode != 0 and not (sub_proc.stdout or "").strip():
            return candidate
        candidate = f"{effective_base}-{idx}"
        idx += 1


def _verify_no_forbidden_git_modes(
    repo_dir: Path,
    ref_or_sha: str,
    *,
    bundle_label: str = "",
) -> None:
    """Reject symlinks (120000) and submodules/gitlinks (160000) in incoming bundle trees."""
    proc = _run_git(
        [
            "-C",
            str(repo_dir),
            "-c",
            "core.quotepath=false",
            "ls-tree",
            "-r",
            "-z",
            "--end-of-options",
            ref_or_sha,
        ]
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise CapsuleError(
            ErrorCode.GIT_ERROR,
            f"git ls-tree failed for '{ref_or_sha}': {err}",
            details={"ref": ref_or_sha},
        )

    label_part = f" '{bundle_label}'" if bundle_label else ""
    for raw_entry in proc.stdout.split(b"\x00"):
        if not raw_entry:
            continue
        header_bytes, sep, path_bytes = raw_entry.partition(b"\t")
        if not sep:
            continue
        mode_str = header_bytes.decode("ascii", errors="replace").split(" ", 1)[0].strip()
        entry_path = path_bytes.decode("utf-8", errors="replace")
        if mode_str == "120000":
            raise CapsuleError(
                ErrorCode.SECURITY_BLOCKED,
                f"Return bundle{label_part} contains forbidden symlink entry: '{entry_path}'",
                details={"mode": "120000", "path": entry_path, "reason": "symlink_in_bundle"},
            )
        if mode_str == "160000":
            raise CapsuleError(
                ErrorCode.SECURITY_BLOCKED,
                f"Return bundle{label_part} contains forbidden submodule/gitlink entry: '{entry_path}'",
                details={"mode": "160000", "path": entry_path, "reason": "submodule_in_bundle"},
            )


def _compute_git_summary(repo_root: Path, base_commit: str, target_ref: str) -> WorktreeSummary:
    diff_base = ""
    if base_commit and _is_safe_ref_token(base_commit):
        verify_proc = _run_git_text(
            ["-C", str(repo_root), "rev-parse", "--verify", "--end-of-options", base_commit]
        )
        if verify_proc.returncode == 0 and _is_safe_ref_token(target_ref):
            mb_proc = _run_git_text(
                ["-C", str(repo_root), "merge-base", "--end-of-options", base_commit, target_ref]
            )
            diff_base = (mb_proc.stdout or "").strip() if mb_proc.returncode == 0 else base_commit
    if not diff_base and _is_safe_ref_token(target_ref):
        head_proc = _run_git_text(["-C", str(repo_root), "rev-parse", "--verify", "HEAD"])
        if head_proc.returncode == 0:
            mb_proc = _run_git_text(
                ["-C", str(repo_root), "merge-base", "--end-of-options", "HEAD", target_ref]
            )
            if mb_proc.returncode == 0:
                diff_base = (mb_proc.stdout or "").strip()

    files_changed = 0
    insertions = 0
    deletions = 0
    commits: list[str] = []

    if diff_base and _is_safe_ref_token(target_ref):
        numstat_proc = _run_git_text(
            ["-C", str(repo_root), "diff", "--numstat", "--end-of-options", diff_base, target_ref, "--"]
        )
        if numstat_proc.returncode == 0:
            for line in (numstat_proc.stdout or "").splitlines():
                parts = line.split("\t", 2)
                if len(parts) < 3:
                    continue
                files_changed += 1
                if parts[0].isdigit():
                    insertions += int(parts[0])
                if parts[1].isdigit():
                    deletions += int(parts[1])

        log_proc = _run_git_text(
            ["-C", str(repo_root), "log", "--oneline", "--end-of-options", f"{diff_base}..{target_ref}", "--"]
        )
        if log_proc.returncode == 0:
            commits = [line.strip() for line in (log_proc.stdout or "").splitlines() if line.strip()]
    elif _is_safe_ref_token(target_ref):
        log_proc = _run_git_text(
            ["-C", str(repo_root), "log", "--oneline", "--end-of-options", target_ref, "--"]
        )
        if log_proc.returncode == 0:
            commits = [line.strip() for line in (log_proc.stdout or "").splitlines() if line.strip()]
        tree_proc = _run_git_text(
            ["-C", str(repo_root), "diff-tree", "--no-commit-id", "--numstat", "-r", "--root", "--end-of-options", target_ref, "--"]
        )
        if tree_proc.returncode == 0:
            for line in (tree_proc.stdout or "").splitlines():
                parts = line.split("\t", 2)
                if len(parts) < 3:
                    continue
                files_changed += 1
                if parts[0].isdigit():
                    insertions += int(parts[0])
                if parts[1].isdigit():
                    deletions += int(parts[1])

    return WorktreeSummary(
        files_changed=files_changed,
        insertions=insertions,
        deletions=deletions,
        commits=commits,
    )


def _copy_sanitized_snapshot_files(
    src_root: Path,
    dest_root: Path,
    *,
    skip_generated_handoff: bool = True,
) -> list[Path]:
    """Copy safe project files from staging_root into dest_root, filtering .git, .secrets, and secrets."""
    copied: list[Path] = []
    src_resolved = src_root.resolve()
    dest_resolved = dest_root.resolve()

    for dirpath, dirnames, filenames in os.walk(src_resolved, topdown=True, followlinks=False):
        current = Path(dirpath)
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            if dname.lower() in _IGNORED_SNAPSHOT_PARTS_LOWER:
                continue
            sub = current / dname
            if _is_reparse_point(sub):
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        rel_dir = current.relative_to(src_resolved)
        for fname in sorted(filenames):
            src_file = current / fname
            if _is_reparse_point(src_file) or not src_file.is_file():
                continue
            rel_obj = Path(fname) if rel_dir == Path(".") else (rel_dir / fname)
            if any(part.lower() in _IGNORED_SNAPSHOT_PARTS_LOWER for part in rel_obj.parts):
                continue
            rel_path = rel_obj.as_posix()
            if skip_generated_handoff and rel_path == "HANDOFF.md":
                continue
            if rel_path.lower().endswith(".bundle"):
                continue
            blocked, _ = is_blocked_sensitive_path(rel_path)
            if blocked:
                continue

            target = dest_resolved / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_file, target)
            copied.append(target)

    return copied


def _try_chain_pending_worktree(
    repo_root: Path,
    incoming_sha: str,
    existing_pending: Sequence[PendingWorktree],
    bundle_file_id: str,
    bundle_name: str,
) -> PendingWorktree | None:
    """Fast-forward an unedited pending worktree if incoming_sha is a strict descendant."""
    if not _is_safe_ref_token(incoming_sha):
        return None
    for wt in reversed(existing_pending):
        if wt.mode != "git-bundle" or not wt.branch:
            continue
        wt_path = Path(wt.path)
        if not wt_path.is_dir() or not is_git_repo(wt_path):
            continue

        status_proc = _run_git_text(["-C", str(wt_path), "status", "--porcelain"])
        if status_proc.returncode != 0 or (status_proc.stdout or "").strip():
            continue

        head_proc = _run_git_text(["-C", str(wt_path), "rev-parse", "--verify", "HEAD"])
        if head_proc.returncode != 0:
            continue
        wt_head = (head_proc.stdout or "").strip()
        if not wt_head or wt_head == incoming_sha or not _is_safe_ref_token(wt_head):
            continue

        anc_proc = _run_git_text(
            ["-C", str(repo_root), "merge-base", "--is-ancestor", "--end-of-options", wt_head, incoming_sha]
        )
        if anc_proc.returncode != 0:
            continue

        ff_proc = _run_git_text(
            ["-C", str(wt_path), *_git_safe_config_args(), "merge", "--ff-only", "--end-of-options", incoming_sha],
            env=_git_identity_env(wt_path),
        )
        if ff_proc.returncode != 0:
            continue

        new_summary = _compute_git_summary(repo_root, wt.base_commit, wt.branch)
        return PendingWorktree(
            id=wt.id,
            path=wt.path,
            branch=wt.branch,
            source_branch=wt.source_branch,
            base_commit=wt.base_commit,
            bundle_file_id=bundle_file_id,
            bundle_name=bundle_name,
            created_at=wt.created_at,
            via_orca=wt.via_orca,
            mode=wt.mode,
            summary=new_summary,
        )
    return None


def _cleanup_partial_worktree(
    bridge: OrcaBridge,
    repo_root: Path,
    created: CreatedWorktree,
) -> None:
    try:
        bridge.remove_worktree(
            repo_root,
            created.path,
            worktree_id=created.id,
            via_orca=created.via_orca,
            force=True,
            delete_branch=True,
            branch_name=created.branch,
        )
    except Exception:
        pass


def land_return_capsule(
    project_path: Path | str,
    inspection: ReturnInspection,
    *,
    orca_bridge: OrcaBridge | None = None,
    last_push_commit: str = "",
    last_push_branch: str = "",
    bundle_file_id: str = "",
    bundle_name: str = "",
    existing_pending: Sequence[PendingWorktree] = (),
    fallback_root: Path | None = None,
) -> tuple[PendingWorktree, bool]:
    """Land an inspected return capsule into an isolated worktree or _gemini_return/<ts>/."""
    proj_dir = Path(project_path).resolve()
    bridge = orca_bridge or OrcaBridge()
    ts_slug = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    created_at = utc_now_iso()

    if is_git_repo(proj_dir):
        repo_root = resolve_main_repo_root(proj_dir)
        head_proc = _run_git_text(["-C", str(repo_root), "rev-parse", "--verify", "HEAD"])
        has_commits = head_proc.returncode == 0
        default_base = (head_proc.stdout or "").strip() if has_commits else ""
        sym_head = _run_git_text(["-C", str(repo_root), "symbolic-ref", "--short", "HEAD"])
        repo_head_branch = (sym_head.stdout or "").strip() if sym_head.returncode == 0 else ""

        if inspection.mode == "git-bundle" and inspection.bundle_path is not None:
            remote_ref, inferred_src = _select_bundle_ref(
                inspection.bundle_path,
                source_branch=inspection.source_branch or last_push_branch,
            )
            src_branch = _resolve_valid_branch(
                last_push_branch,
                inspection.source_branch,
                inferred_src,
                repo_head_branch,
                fallback="main",
            )
            staging_ref = f"refs/handoff/incoming/{ts_slug}-{uuid.uuid4().hex[:6]}"
            try:
                fetch_proc = _run_git_text(
                    [
                        "-C",
                        str(repo_root),
                        "fetch",
                        "--end-of-options",
                        str(inspection.bundle_path),
                        f"{remote_ref}:{staging_ref}",
                    ]
                )
                if fetch_proc.returncode != 0:
                    err = (fetch_proc.stderr or fetch_proc.stdout or "").strip()
                    raise CapsuleError(
                        ErrorCode.GIT_ERROR,
                        f"git fetch from return bundle failed: {err}",
                        details={"bundle": str(inspection.bundle_path), "ref": remote_ref},
                    )

                sha_proc = _run_git_text(
                    ["-C", str(repo_root), "rev-parse", "--verify", "--end-of-options", staging_ref]
                )
                if sha_proc.returncode != 0:
                    raise CapsuleError(
                        ErrorCode.GIT_ERROR,
                        f"Failed to resolve fetched staging ref '{staging_ref}'",
                    )
                incoming_sha = (sha_proc.stdout or "").strip()

                _verify_no_forbidden_git_modes(
                    repo_root,
                    incoming_sha,
                    bundle_label=bundle_name or inspection.bundle_path.name,
                )

                if has_commits:
                    mb_proc = _run_git_text(
                        ["-C", str(repo_root), "merge-base", "--end-of-options", "HEAD", incoming_sha]
                    )
                    if mb_proc.returncode not in (0, 1):
                        err = (mb_proc.stderr or mb_proc.stdout or "").strip()
                        raise CapsuleError(
                            ErrorCode.GIT_ERROR,
                            f"git merge-base failed (exit {mb_proc.returncode}): {err}",
                            details={"incoming_sha": incoming_sha},
                        )
                    shares_history = mb_proc.returncode == 0
                    if not shares_history and last_push_commit and _is_safe_ref_token(last_push_commit):
                        mb2 = _run_git_text(
                            ["-C", str(repo_root), "merge-base", "--end-of-options", last_push_commit, incoming_sha]
                        )
                        if mb2.returncode not in (0, 1):
                            err = (mb2.stderr or mb2.stdout or "").strip()
                            raise CapsuleError(
                                ErrorCode.GIT_ERROR,
                                f"git merge-base failed (exit {mb2.returncode}): {err}",
                                details={"incoming_sha": incoming_sha},
                            )
                        shares_history = mb2.returncode == 0
                    if not shares_history:
                        raise CapsuleError(
                            ErrorCode.GIT_ERROR,
                            f"Return bundle '{bundle_name or inspection.bundle_path.name}' has unrelated Git history",
                            details={"reason": "unrelated_history", "incoming_sha": incoming_sha},
                        )

                chained = _try_chain_pending_worktree(
                    repo_root,
                    incoming_sha,
                    existing_pending,
                    bundle_file_id,
                    bundle_name,
                )
                if chained is not None:
                    return chained, True

                safe_src = _sanitize_branch_segment(src_branch)
                branch_name = _allocate_unique_branch(repo_root, f"gemini/{safe_src}-{ts_slug}")
                wt_name = f"{repo_root.name}-gemini-{ts_slug}"

                try:
                    created = bridge.create_worktree(
                        repo_root,
                        wt_name,
                        branch_name,
                        incoming_sha,
                        fallback_root=fallback_root,
                    )
                except OrcaError as exc:
                    raise CapsuleError(exc.code, exc.message, details=exc.details) from exc

                try:
                    base_commit = last_push_commit or default_base
                    summary = _compute_git_summary(repo_root, base_commit, created.branch)
                    return (
                        PendingWorktree(
                            id=created.id,
                            path=str(created.path),
                            branch=created.branch,
                            source_branch=src_branch,
                            base_commit=base_commit,
                            bundle_file_id=bundle_file_id,
                            bundle_name=bundle_name,
                            created_at=created_at,
                            via_orca=created.via_orca,
                            mode="git-bundle",
                            summary=summary,
                        ),
                        False,
                    )
                except Exception:
                    _cleanup_partial_worktree(bridge, repo_root, created)
                    raise
            finally:
                _run_git_text(["-C", str(repo_root), "update-ref", "-d", staging_ref])

        # Git repo + snapshot return
        if has_commits:
            base_commit = default_base
            if last_push_commit and _is_safe_ref_token(last_push_commit):
                chk = _run_git_text(
                    ["-C", str(repo_root), "rev-parse", "--verify", "--end-of-options", last_push_commit]
                )
                if chk.returncode == 0:
                    base_commit = (chk.stdout or "").strip()

            src_branch = _resolve_valid_branch(
                last_push_branch,
                inspection.source_branch,
                repo_head_branch,
                fallback="main",
            )

            safe_src = _sanitize_branch_segment(src_branch)
            branch_name = _allocate_unique_branch(repo_root, f"gemini/{safe_src}-{ts_slug}")
            wt_name = f"{repo_root.name}-gemini-{ts_slug}"

            try:
                created = bridge.create_worktree(
                    repo_root,
                    wt_name,
                    branch_name,
                    base_commit,
                    fallback_root=fallback_root,
                )
            except OrcaError as exc:
                raise CapsuleError(exc.code, exc.message, details=exc.details) from exc

            try:
                tracked_handoff = _run_git_text(
                    ["-C", str(created.path), "ls-files", "--error-unmatch", "--", "HANDOFF.md"]
                )
                _copy_sanitized_snapshot_files(
                    inspection.staging_root,
                    created.path,
                    skip_generated_handoff=(tracked_handoff.returncode != 0),
                )

                add_proc = _run_git_text(["-C", str(created.path), "add", "-A"])
                if add_proc.returncode != 0:
                    raise CapsuleError(
                        ErrorCode.GIT_ERROR,
                        f"git add failed in snapshot worktree: {(add_proc.stderr or add_proc.stdout).strip()}",
                    )

                st_proc = _run_git_text(["-C", str(created.path), "status", "--porcelain"])
                if (st_proc.stdout or "").strip():
                    env = _git_identity_env(created.path)
                    cmt_proc = _run_git_text(
                        [
                            "-C",
                            str(created.path),
                            "commit",
                            "--no-verify",
                            "-m",
                            f"Apply Gemini snapshot ({bundle_name or ts_slug})",
                        ],
                        env=env,
                    )
                    if cmt_proc.returncode != 0:
                        raise CapsuleError(
                            ErrorCode.GIT_ERROR,
                            f"git commit failed in snapshot worktree: {(cmt_proc.stderr or cmt_proc.stdout).strip()}",
                        )

                summary = _compute_git_summary(repo_root, base_commit, created.branch)
                return (
                    PendingWorktree(
                        id=created.id,
                        path=str(created.path),
                        branch=created.branch,
                        source_branch=src_branch,
                        base_commit=base_commit,
                        bundle_file_id=bundle_file_id,
                        bundle_name=bundle_name,
                        created_at=created_at,
                        via_orca=created.via_orca,
                        mode="snapshot",
                        summary=summary,
                    ),
                    False,
                )
            except Exception:
                _cleanup_partial_worktree(bridge, repo_root, created)
                raise

    # Non-Git directory (or unborn Git repo with snapshot return)
    ret_root = proj_dir / "_gemini_return"
    ret_root.mkdir(parents=True, exist_ok=True)
    target_dir = ret_root / ts_slug
    suffix = 2
    while target_dir.exists():
        target_dir = ret_root / f"{ts_slug}-{suffix}"
        suffix += 1
    target_dir.mkdir(parents=True, exist_ok=True)

    try:
        copied = _copy_sanitized_snapshot_files(
            inspection.staging_root,
            target_dir,
            skip_generated_handoff=True,
        )
        if inspection.mode == "git-bundle" and inspection.bundle_path is not None:
            with tempfile.TemporaryDirectory(prefix="acsync_clone_") as tmp_clone_parent:
                tmp_clone = Path(tmp_clone_parent) / "clone"
                clone_proc = _run_git_text(
                    [
                        *_git_safe_config_args(),
                        "clone",
                        "--end-of-options",
                        str(inspection.bundle_path),
                        str(tmp_clone),
                    ]
                )
                if clone_proc.returncode != 0:
                    err = (clone_proc.stderr or clone_proc.stdout or "").strip()
                    raise CapsuleError(
                        ErrorCode.GIT_ERROR,
                        f"git clone from return bundle failed: {err}",
                        details={"bundle": str(inspection.bundle_path)},
                    )
                _verify_no_forbidden_git_modes(
                    tmp_clone,
                    "HEAD",
                    bundle_label=bundle_name or inspection.bundle_path.name,
                )
                cloned_copied = _copy_sanitized_snapshot_files(
                    tmp_clone,
                    target_dir,
                    skip_generated_handoff=True,
                )
            all_copied = {p.resolve() for p in copied} | {p.resolve() for p in cloned_copied}
            copied_count = len(all_copied)
        else:
            copied_count = len(copied)

        return (
            PendingWorktree(
                id=str(target_dir),
                path=str(target_dir),
                branch="",
                source_branch="",
                base_commit="",
                bundle_file_id=bundle_file_id,
                bundle_name=bundle_name,
                created_at=created_at,
                via_orca=False,
                mode="snapshot",
                summary=WorktreeSummary(files_changed=copied_count, insertions=0, deletions=0, commits=[]),
            ),
            False,
        )
    except Exception:
        shutil.rmtree(target_dir, ignore_errors=True)
        raise


def create_backup_zip(
    project_path: Path | str,
    backup_dir: Path | str,
    *,
    extra_excludes: Sequence[str] = (),
    prefix: str = "pre-merge",
) -> Path:
    """Create an atomic pre-merge backup zip of non-Git project files."""
    proj_dir = Path(project_path).resolve()
    bdir = Path(backup_dir).resolve(strict=False)
    bdir.mkdir(parents=True, exist_ok=True)
    ts_slug = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    target_zip = bdir / f"{prefix}-{ts_slug}.zip"

    effective_excludes = list(extra_excludes)
    if "_gemini_return/" not in effective_excludes:
        effective_excludes.append("_gemini_return/")
    files = collect_project_files(proj_dir, effective_excludes)
    entries = [(fpath, fpath.relative_to(proj_dir).as_posix()) for fpath in files]
    return _atomic_write_zip(target_zip, entries)


def prune_backups(backup_dir: Path | str, *, keep: int = 10) -> list[Path]:
    """Delete oldest backup zip files in backup_dir keeping the newest `keep` files."""
    bdir = Path(backup_dir)
    if not bdir.is_dir():
        return []
    zips = sorted(
        (p for p in bdir.iterdir() if p.is_file() and p.suffix.lower() == ".zip"),
        key=lambda p: (p.stat().st_mtime, p.name),
        reverse=True,
    )
    removed: list[Path] = []
    for old_zip in zips[max(0, keep) :]:
        try:
            old_zip.unlink()
            removed.append(old_zip)
        except OSError:
            pass
    return removed


__all__ = [
    "BuiltCapsule",
    "CapsuleError",
    "ReturnInspection",
    "WorktreeInfo",
    "build_capsule",
    "create_backup_zip",
    "inspect_return_zip",
    "is_valid_branch_name",
    "land_return_capsule",
    "list_worktrees",
    "prune_backups",
    "resolve_git_common_dir",
    "resolve_main_repo_root",
    "resolve_target_worktree",
    "select_pending_return_files",
]
