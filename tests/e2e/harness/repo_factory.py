"""Local Git repository, worktree, non-Git draft, bundle, and traversal-zip factories."""

from __future__ import annotations

import io
import os
import stat
import subprocess
import tempfile
import zipfile
from pathlib import Path
from typing import Iterable


def _git_env() -> dict[str, str]:
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env.setdefault("GIT_AUTHOR_NAME", "E2E Tester")
    env.setdefault("GIT_AUTHOR_EMAIL", "e2e@example.com")
    env.setdefault("GIT_COMMITTER_NAME", "E2E Tester")
    env.setdefault("GIT_COMMITTER_EMAIL", "e2e@example.com")
    return env


def run_git(repo_dir: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo_dir),
        env=_git_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        check=check,
    )


def init_git_repo(
    repo_dir: Path,
    *,
    initial_branch: str = "main",
    files: dict[str, str | bytes] | None = None,
    empty: bool = False,
) -> Path:
    """Initialize an isolated Git repository with optional initial commit."""
    repo_dir = Path(repo_dir)
    repo_dir.mkdir(parents=True, exist_ok=True)
    run_git(repo_dir, "init", "-b", initial_branch)
    run_git(repo_dir, "config", "user.name", "E2E Tester")
    run_git(repo_dir, "config", "user.email", "e2e@example.com")
    run_git(repo_dir, "config", "core.autocrlf", "false")

    if not empty:
        initial_files = files if files is not None else {"README.md": "# Demo Repo\n"}
        commit_files(repo_dir, initial_files, message="initial commit")
    return repo_dir


def commit_files(
    repo_dir: Path,
    files: dict[str, str | bytes],
    *,
    message: str = "update",
    executable: Iterable[str] = (),
) -> str:
    """Write files, stage them, mark executable bits, and commit; return HEAD SHA."""
    repo_dir = Path(repo_dir)
    exec_set = set(executable)
    for rel_path, content in files.items():
        target = repo_dir / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_bytes(content.encode("utf-8"))
        run_git(repo_dir, "add", "--", rel_path)
        if rel_path in exec_set:
            run_git(repo_dir, "update-index", "--chmod=+x", rel_path)
            if os.name != "nt":
                target.chmod(target.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    run_git(repo_dir, "commit", "-m", message, "--allow-empty")
    return run_git(repo_dir, "rev-parse", "HEAD").stdout.strip()


def create_branch(
    repo_dir: Path,
    branch_name: str,
    *,
    checkout: bool = True,
    start_point: str | None = None,
) -> None:
    if checkout:
        args = ["checkout", "-b", branch_name]
        if start_point:
            args.append(start_point)
        run_git(repo_dir, *args)
    else:
        args = ["branch", branch_name]
        if start_point:
            args.append(start_point)
        run_git(repo_dir, *args)


def create_secondary_worktree(
    repo_dir: Path,
    worktree_dir: Path,
    branch_name: str,
    *,
    create_new_branch: bool = True,
    base_ref: str = "HEAD",
) -> Path:
    worktree_dir = Path(worktree_dir)
    worktree_dir.parent.mkdir(parents=True, exist_ok=True)
    if create_new_branch:
        run_git(repo_dir, "worktree", "add", "-b", branch_name, str(worktree_dir), base_ref)
    else:
        run_git(repo_dir, "worktree", "add", str(worktree_dir), branch_name)
    return worktree_dir


def init_non_git_dir(dir_path: Path, files: dict[str, str | bytes]) -> Path:
    """Initialize a non-Git draft directory."""
    dir_path = Path(dir_path)
    dir_path.mkdir(parents=True, exist_ok=True)
    for rel_path, content in files.items():
        target = dir_path / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_bytes(content.encode("utf-8"))
    return dir_path


def create_gemini_return_bundle_zip(
    source_repo_or_bundle: Path,
    out_zip: Path,
    *,
    commits: list[tuple[dict[str, str | bytes], str]],
    branch_name: str = "main",
    source_branch: str | None = None,
    include_handoff: bool = True,
    bundle_name: str = "repo.bundle",
) -> tuple[Path, str]:
    """Simulate Web Gemini cloning a repo/bundle, committing changes, and creating a return zip."""
    out_zip = Path(out_zip)
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=str(out_zip.parent)) as tmp:
        clone_dir = Path(tmp) / "gemini_sandbox"
        src_str = str(source_repo_or_bundle)
        clone_args = ["clone"]
        if source_branch:
            clone_args.extend(["--branch", source_branch])
        clone_args.extend([src_str, str(clone_dir)])
        run_git(Path(tmp), *clone_args)
        run_git(clone_dir, "config", "user.name", "Gemini Cloud")
        run_git(clone_dir, "config", "user.email", "gemini@example.com")
        run_git(clone_dir, "config", "core.autocrlf", "false")

        head_check = run_git(clone_dir, "rev-parse", "--verify", "HEAD", check=False)
        if head_check.returncode != 0:
            remote_refs = [
                line.strip()
                for line in run_git(
                    clone_dir,
                    "for-each-ref",
                    "--format=%(refname:short)",
                    "refs/remotes/origin",
                    check=False,
                ).stdout.splitlines()
                if line.strip() and not line.strip().endswith("/HEAD")
            ]
            target_remote = f"origin/{branch_name}"
            if target_remote in remote_refs:
                run_git(clone_dir, "checkout", "-B", branch_name, target_remote)
            elif source_branch and f"origin/{source_branch}" in remote_refs:
                run_git(clone_dir, "checkout", "-B", branch_name, f"origin/{source_branch}")
            elif remote_refs:
                run_git(clone_dir, "checkout", "-B", branch_name, remote_refs[0])
            else:
                run_git(clone_dir, "checkout", "--orphan", branch_name)
        else:
            current_branch = run_git(clone_dir, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
            if current_branch != branch_name:
                run_git(clone_dir, "checkout", "-B", branch_name)

        head_sha = ""
        for files_map, msg in commits:
            head_sha = commit_files(clone_dir, files_map, message=msg)

        bundle_path = Path(tmp) / bundle_name
        run_git(clone_dir, "bundle", "create", str(bundle_path), "--all")

        with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.write(bundle_path, arcname=bundle_name)
            if include_handoff:
                handoff_md = (
                    f"# Gemini Return Capsule\n\n"
                    f"- Branch: `{branch_name}`\n"
                    f"- Head: `{head_sha}`\n"
                )
                zf.writestr("HANDOFF.md", handoff_md)

    return out_zip, head_sha


def create_gemini_return_snapshot_zip(
    out_zip: Path,
    files: dict[str, str | bytes],
) -> Path:
    """Create a plain snapshot zip (non-Git return package)."""
    out_zip = Path(out_zip)
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel_path, content in files.items():
            data = content if isinstance(content, bytes) else content.encode("utf-8")
            zf.writestr(rel_path, data)
    return out_zip


def create_traversal_zip(
    out_zip: Path,
    entries: list[tuple[str, bytes]],
    *,
    symlinks: list[tuple[str, str]] | None = None,
) -> Path:
    """Craft a malicious zip archive with path traversal entries and/or symlink entries."""
    out_zip = Path(out_zip)
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, data in entries:
            zf.writestr(arcname, data)
        for link_name, link_target in symlinks or []:
            info = zipfile.ZipInfo(link_name)
            info.create_system = 3  # Unix
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(info, link_target.encode("utf-8"))
    return out_zip


def create_unrelated_bundle_zip(tmp_dir: Path, out_zip: Path) -> Path:
    """Create a valid zip containing a valid repo.bundle from a completely unrelated git history."""
    unrelated_repo = init_git_repo(
        Path(tmp_dir) / "unrelated_repo",
        initial_branch="main",
        files={"other.txt": "unrelated history\n"},
    )
    return create_gemini_return_bundle_zip(
        unrelated_repo,
        out_zip,
        commits=[({"other2.txt": "second commit\n"}, "unrelated commit")],
        branch_name="main",
    )[0]


def read_zip_entries(zip_source: Path | bytes) -> dict[str, bytes]:
    """Read all entries of a zip archive (Path or raw bytes) into {arcname: bytes}."""
    target: Path | io.BytesIO = io.BytesIO(zip_source) if isinstance(zip_source, (bytes, bytearray)) else Path(zip_source)
    with zipfile.ZipFile(target, "r") as zf:
        return {name: zf.read(name) for name in zf.namelist() if not name.endswith("/")}


def extract_bundle_from_zip(
    capsule_zip: Path | bytes,
    dest_dir: Path,
    *,
    bundle_name: str = "repo.bundle",
) -> Path:
    """Extract repo.bundle from a pushed or returned capsule zip into dest_dir."""
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    target: Path | io.BytesIO = (
        io.BytesIO(capsule_zip) if isinstance(capsule_zip, (bytes, bytearray)) else Path(capsule_zip)
    )
    with zipfile.ZipFile(target, "r") as zf:
        names = zf.namelist()
        assert bundle_name in names, f"{bundle_name!r} not found in capsule zip entries: {names}"
        data = zf.read(bundle_name)
    out_bundle = dest_dir / Path(bundle_name).name
    out_bundle.write_bytes(data)
    assert out_bundle.is_file() and out_bundle.stat().st_size > 0, f"Extracted bundle is empty: {out_bundle}"
    return out_bundle


def make_cloud_roundtrip_bundle(
    source: Path | bytes,
    out_zip: Path,
    *,
    commits: list[tuple[dict[str, str | bytes], str]],
    branch_name: str = "main",
    source_branch: str | None = None,
    include_handoff: bool = True,
    bundle_name: str = "repo.bundle",
    extra_files: dict[str, str | bytes] | None = None,
) -> tuple[Path, str]:
    """Build a Gemini return bundle zip from a pushed/returned zip, raw bytes, .bundle, or Git repo."""
    out_zip = Path(out_zip)
    out_zip.parent.mkdir(parents=True, exist_ok=True)

    is_zip_bytes = isinstance(source, (bytes, bytearray))
    is_zip_path = isinstance(source, Path) and source.is_file() and source.suffix.lower() == ".zip"

    if is_zip_bytes or is_zip_path:
        with tempfile.TemporaryDirectory(dir=str(out_zip.parent)) as tmp:
            extracted_bundle = extract_bundle_from_zip(source, Path(tmp), bundle_name=bundle_name)
            result_zip, head_sha = create_gemini_return_bundle_zip(
                extracted_bundle,
                out_zip,
                commits=commits,
                branch_name=branch_name,
                source_branch=source_branch,
                include_handoff=include_handoff,
                bundle_name=bundle_name,
            )
    else:
        result_zip, head_sha = create_gemini_return_bundle_zip(
            Path(source),
            out_zip,
            commits=commits,
            branch_name=branch_name,
            source_branch=source_branch,
            include_handoff=include_handoff,
            bundle_name=bundle_name,
        )

    if extra_files:
        with zipfile.ZipFile(result_zip, "a", compression=zipfile.ZIP_DEFLATED) as zf:
            for arcname, content in extra_files.items():
                data = content if isinstance(content, bytes) else content.encode("utf-8")
                zf.writestr(arcname, data)

    return result_zip, head_sha
