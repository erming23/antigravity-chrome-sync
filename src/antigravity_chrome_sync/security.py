"""Gitignore-respecting file collection, sensitive file/content scanning, and safe zip extraction."""

from __future__ import annotations

import fnmatch
import ntpath
import os
import re
import shutil
import stat
import subprocess
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Mapping, Sequence

from antigravity_chrome_sync.models import ErrorCode, SecurityFinding, redact_secrets

GIT_ISOLATED_ENV_VARS = frozenset({
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
})

DEFAULT_IGNORE_DIRS = frozenset({
    ".git",
    ".secrets",
    "bin",
    ".runtime",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    ".sync_backup",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
})

SAFE_ENV_NAMES = frozenset({
    ".env.example",
    ".env.sample",
    ".env.template",
})

BLOCKED_FILENAME_GLOBS = (
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "credentials",
    "*credentials.json",
    "*credentials*.json",
    "*credentials*.yaml",
    "*credentials*.yml",
    "*credentials*.ini",
    "*credentials*.conf",
    "*credentials*.txt",
    "*credentials*.xml",
    ".git-credentials",
    "*client_secret*.json",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "_netrc",
    "*.tfvars",
    "terraform.tfstate*",
    "*.kdbx",
    "rclone.conf",
    "id_rsa",
    "id_ed25519",
    "id_dsa",
    "id_ecdsa",
)

MAX_CONTENT_SCAN_BYTES = 1_048_576  # 1 MiB
DEFAULT_MAX_ZIP_ENTRIES = 50_000
DEFAULT_MAX_SINGLE_FILE_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_TOTAL_EXTRACT_BYTES = 1024 * 1024 * 1024

_WINDOWS_RESERVED_NAMES = frozenset({
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
})

_GOCSPX_REDACT_RE = re.compile(r"GOCSPX-[0-9A-Za-z\-_]{16,}")
_GOOGLE_REFRESH_REDACT_RE = re.compile(r"\b1//[0-9A-Za-z\-_]{20,}")

CONTENT_SECRET_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "private_key_header",
        "Private key header detected",
        re.compile(r"-----BEGIN\s+(?:[A-Z0-9]+\s+)*PRIVATE KEY-----"),
    ),
    (
        "token_pattern",
        "Google API key (AIza...) detected",
        re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}"),
    ),
    (
        "token_pattern",
        "Google OAuth access token (ya29....) detected",
        re.compile(r"\bya29\.[0-9A-Za-z\-_]{15,}"),
    ),
    (
        "token_pattern",
        "Google OAuth client secret (GOCSPX-...) detected",
        re.compile(r"GOCSPX-[0-9A-Za-z\-_]{16,}"),
    ),
    (
        "token_pattern",
        "Secret API key (sk-...) detected",
        re.compile(r"\bsk-(?:proj-|ant-api\d+-)?(?=[0-9A-Za-z\-_]*\d)[0-9A-Za-z\-_]{16,}\b"),
    ),
    (
        "token_pattern",
        "GitHub personal access token detected",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{20,}\b|\bgithub_pat_[0-9A-Za-z_]{20,}\b"),
    ),
    (
        "token_pattern",
        "OAuth refresh_token literal detected",
        re.compile(r'"refresh_token"\s*:\s*"[^"\s]{8,}"'),
    ),
    (
        "token_pattern",
        "Google OAuth refresh token (1//...) detected",
        re.compile(r"\b1//[0-9A-Za-z\-_]{20,}"),
    ),
    (
        "token_pattern",
        "AWS access key ID detected",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
)


class SecurityError(Exception):
    """Raised when sensitive files or secrets block an operation."""

    def __init__(
        self,
        code: ErrorCode,
        message: str,
        findings: Sequence[SecurityFinding] = (),
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.findings = list(findings)


class ZipTraversalError(ValueError):
    """Raised by safe_extract_zip on path traversal, drive/UNC, or symlink escapes."""


def clean_git_env(
    base_env: Mapping[str, str] | None = None,
    overrides: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return a subprocess environment with inherited Git location variables stripped."""
    src = os.environ if base_env is None else base_env
    env = {k: v for k, v in src.items() if k.upper() not in GIT_ISOLATED_ENV_VARS}
    if overrides:
        env.update(overrides)
    return env


_IO_REPARSE_TAG_MOUNT_POINT = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)
_IO_REPARSE_TAG_SYMLINK = getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C)
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def _is_reparse_point(path: Path) -> bool:
    """Return True if path is a symlink or a Windows NTFS junction / name-surrogate reparse point."""
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    if callable(is_junction):
        try:
            if is_junction():
                return True
        except OSError:
            return False
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_tag = getattr(st, "st_reparse_tag", 0)
    if reparse_tag:
        if (
            reparse_tag in (_IO_REPARSE_TAG_MOUNT_POINT, _IO_REPARSE_TAG_SYMLINK)
            or bool(reparse_tag & 0x20000000)
        ):
            return True
        return False
    file_attrs = getattr(st, "st_file_attributes", 0)
    return bool(file_attrs & _FILE_ATTRIBUTE_REPARSE_POINT)


def is_git_repo(root: Path) -> bool:
    """Return True if root is inside a Git work tree (supports .git dir and worktree .git file)."""
    resolved = Path(root).resolve()
    if not resolved.is_dir():
        return False
    try:
        proc = subprocess.run(
            ["git", "-C", str(resolved), "rev-parse", "--is-inside-work-tree"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            env=clean_git_env(),
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0 and proc.stdout.strip().lower() == "true"


def _strip_trailing_unescaped_spaces(line: str) -> str:
    idx = len(line)
    while idx > 0 and line[idx - 1] == " ":
        # Count preceding backslashes
        bs = 0
        j = idx - 2
        while j >= 0 and line[j] == "\\":
            bs += 1
            j -= 1
        if bs % 2 == 1:
            break
        idx -= 1
    return line[:idx]


def _glob_to_regex(pattern: str) -> str:
    """Convert a gitignore glob segment/path into an anchored regex body."""
    out: list[str] = []
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            out.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        if ch == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                # '**/' -> zero or more directories
                if i + 2 < n and pattern[i + 2] == "/":
                    out.append("(?:.+/)?")
                    i += 3
                    continue
                # '/**' at end or standalone '**'
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
            i += 1
            continue
        if ch == "?":
            out.append("[^/]")
            i += 1
            continue
        if ch == "[":
            j = i + 1
            if j < n and pattern[j] in ("!", "^"):
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 1
            if j >= n:
                out.append(re.escape(ch))
                i += 1
            else:
                cls_body = pattern[i + 1 : j]
                if cls_body.startswith("!"):
                    cls_body = "^" + cls_body[1:]
                out.append(f"[{cls_body}]")
                i = j + 1
            continue
        out.append(re.escape(ch))
        i += 1
    return "".join(out)


@dataclass(frozen=True)
class _IgnoreRule:
    negated: bool
    dir_only: bool
    base_rel: str
    anchored: bool
    regex: re.Pattern[str]

    def matches(self, rel_posix: str, is_dir: bool) -> bool:
        if self.dir_only and not is_dir:
            return False

        rel_clean = rel_posix.strip("/")
        if self.base_rel:
            prefix = self.base_rel.strip("/") + "/"
            if not rel_clean.startswith(prefix):
                return False
            scoped = rel_clean[len(prefix) :]
        else:
            scoped = rel_clean

        if not scoped:
            return False

        if self.anchored:
            return bool(self.regex.match(scoped))

        basename = scoped.rsplit("/", 1)[-1]
        return bool(self.regex.match(basename))


class GitIgnoreMatcher:
    """Pure-stdlib .gitignore matcher supporting negation, directory rules, and ** globs."""

    def __init__(self, rules: Sequence[_IgnoreRule] = ()) -> None:
        self._rules: list[_IgnoreRule] = list(rules)

    def extend(self, other: GitIgnoreMatcher) -> None:
        self._rules.extend(other._rules)

    def copy_with(self, extra_rules: Sequence[_IgnoreRule]) -> GitIgnoreMatcher:
        return GitIgnoreMatcher([*self._rules, *extra_rules])

    def is_ignored(self, rel_posix: str, *, is_dir: bool = False) -> bool:
        ignored = False
        for rule in self._rules:
            if rule.matches(rel_posix, is_dir=is_dir):
                ignored = not rule.negated
        return ignored


def parse_gitignore_lines(lines: Iterable[str], base_rel: str = "") -> GitIgnoreMatcher:
    """Parse .gitignore pattern lines rooted at ``base_rel`` (POSIX relative directory)."""
    rules: list[_IgnoreRule] = []
    base_clean = base_rel.replace("\\", "/").strip("/")

    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        if not line:
            continue
        line = _strip_trailing_unescaped_spaces(line)
        if not line:
            continue
        if line.startswith("#"):
            continue

        negated = False
        if line.startswith("!"):
            negated = True
            line = line[1:]
        elif line.startswith("\\#") or line.startswith("\\!"):
            line = line[1:]

        if not line:
            continue

        dir_only = line.endswith("/")
        if dir_only:
            line = line[:-1]
            # Strip trailing unescaped slash chains
            line = line.rstrip("/")
        if not line:
            continue

        anchored = line.startswith("/") or ("/" in line)
        if line.startswith("/"):
            line = line[1:]
        if not line:
            continue

        body = _glob_to_regex(line)
        try:
            compiled = re.compile(f"^(?:{body})$")
        except re.error:
            continue
        rules.append(
            _IgnoreRule(
                negated=negated,
                dir_only=dir_only,
                base_rel=base_clean,
                anchored=anchored,
                regex=compiled,
            )
        )

    return GitIgnoreMatcher(rules)


def _has_ignored_dir_component(rel_parts: Sequence[str], ignore_dirs: frozenset[str]) -> bool:
    return any(part in ignore_dirs for part in rel_parts[:-1])


def _is_path_ignored(matcher: GitIgnoreMatcher, rel_posix: str) -> bool:
    """Return True if ``rel_posix`` or any ancestor directory prefix is ignored by ``matcher``."""
    norm = rel_posix.replace("\\", "/").strip("/")
    if not norm:
        return False
    parts = [p for p in norm.split("/") if p]
    if not parts:
        return False
    for idx in range(1, len(parts)):
        ancestor = "/".join(parts[:idx])
        if matcher.is_ignored(ancestor, is_dir=True):
            return True
    return matcher.is_ignored("/".join(parts), is_dir=False)


def collect_project_files(root: Path, extra_excludes: Sequence[str] = ()) -> list[Path]:
    """Collect project files respecting .gitignore, DEFAULT_IGNORE_DIRS, and extra_excludes.

    - For Git repositories (including Git worktrees), uses
      ``git ls-files -z --cached --others --exclude-standard`` with ``core.quotepath=false``
      and verifies each path exists on disk as a regular non-symlink file.
    - For non-Git directories, walks the tree with ``followlinks=False`` while parsing
      nested ``.gitignore`` files.
    """
    resolved_root = Path(root).resolve()
    if not resolved_root.is_dir():
        return []

    extra_matcher = parse_gitignore_lines(extra_excludes)
    collected: list[tuple[str, Path]] = []

    if is_git_repo(resolved_root):
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(resolved_root),
                "-c",
                "core.quotepath=false",
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
            ],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            env=clean_git_env(),
            check=True,
            timeout=30,
        )
        raw_entries = proc.stdout.split(b"\x00")
        for raw_entry in raw_entries:
            if not raw_entry:
                continue
            rel_str = raw_entry.decode("utf-8", errors="surrogateescape")
            rel_posix = rel_str.replace("\\", "/")
            while rel_posix.startswith("./"):
                rel_posix = rel_posix[2:]
            if not rel_posix:
                continue
            parts = [p for p in rel_posix.split("/") if p]
            if not parts or ".." in parts:
                continue
            if _has_ignored_dir_component(parts, DEFAULT_IGNORE_DIRS) or parts[-1] in DEFAULT_IGNORE_DIRS:
                continue
            if extra_excludes and _is_path_ignored(extra_matcher, rel_posix):
                continue

            cur = resolved_root
            has_reparse_parent = False
            for part in parts[:-1]:
                cur = cur / part
                if _is_reparse_point(cur):
                    has_reparse_parent = True
                    break
            if has_reparse_parent:
                continue

            full_path = resolved_root / Path(*parts)
            # Filter out deleted-but-tracked files, directories, submodules, symlinks, and junctions
            if not full_path.exists() or _is_reparse_point(full_path) or not full_path.is_file():
                continue
            collected.append((rel_posix, full_path))
    else:
        root_matcher = GitIgnoreMatcher()
        root_gitignore = resolved_root / ".gitignore"
        if root_gitignore.is_file() and not _is_reparse_point(root_gitignore):
            root_matcher.extend(
                parse_gitignore_lines(
                    root_gitignore.read_text(encoding="utf-8", errors="replace").splitlines()
                )
            )
        dir_matchers: dict[Path, GitIgnoreMatcher] = {resolved_root: root_matcher}

        for dirpath, dirnames, filenames in os.walk(resolved_root, topdown=True, followlinks=False):
            current_dir = Path(dirpath)
            matcher = dir_matchers.get(current_dir, root_matcher)
            rel_dir_path = current_dir.relative_to(resolved_root)
            rel_dir_posix = "" if rel_dir_path == Path(".") else rel_dir_path.as_posix()

            # Load nested .gitignore if present (root already loaded)
            if current_dir != resolved_root:
                nested_gitignore = current_dir / ".gitignore"
                if nested_gitignore.is_file() and not _is_reparse_point(nested_gitignore):
                    nested_rules = parse_gitignore_lines(
                        nested_gitignore.read_text(encoding="utf-8", errors="replace").splitlines(),
                        base_rel=rel_dir_posix,
                    )
                    matcher = matcher.copy_with(nested_rules._rules)

            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                if dname in DEFAULT_IGNORE_DIRS:
                    continue
                sub_path = current_dir / dname
                if _is_reparse_point(sub_path):
                    continue
                rel_sub = f"{rel_dir_posix}/{dname}" if rel_dir_posix else dname
                if matcher.is_ignored(rel_sub, is_dir=True) or extra_matcher.is_ignored(rel_sub, is_dir=True):
                    continue
                kept_dirs.append(dname)
                dir_matchers[sub_path] = matcher
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                fpath = current_dir / fname
                if _is_reparse_point(fpath) or not fpath.is_file():
                    continue
                rel_file = f"{rel_dir_posix}/{fname}" if rel_dir_posix else fname
                if matcher.is_ignored(rel_file, is_dir=False) or extra_matcher.is_ignored(rel_file, is_dir=False):
                    continue
                collected.append((rel_file, fpath))

    collected.sort(key=lambda item: item[0])
    return [path for _, path in collected]


def is_blocked_sensitive_path(rel_posix: str) -> tuple[bool, str]:
    """Return (blocked, reason) for sensitive filenames and paths."""
    normalized = rel_posix.replace("\\", "/").strip("/")
    if not normalized:
        return False, ""

    parts = [p for p in normalized.split("/") if p]
    if not parts:
        return False, ""

    if any(part.lower() == ".secrets" for part in parts[:-1]):
        return True, "File inside .secrets/ directory is blocked"

    name = parts[-1]
    name_lower = name.lower()

    if name_lower == ".env" or (name_lower.startswith(".env.") and name_lower not in SAFE_ENV_NAMES):
        return True, f"Environment secret file '{name}' is blocked"

    for pat in BLOCKED_FILENAME_GLOBS:
        if fnmatch.fnmatch(name_lower, pat):
            return True, f"Sensitive filename pattern '{pat}' matched"

    return False, ""


def scan_sensitive_files(
    files: Iterable[Path],
    root: Path,
    extra_excludes: Sequence[str] = (),
    *,
    max_scan_bytes: int = MAX_CONTENT_SCAN_BYTES,
) -> list[SecurityFinding]:
    """Scan candidate files for blocked filenames and secret content patterns."""
    resolved_root = Path(root).resolve()
    extra_matcher = parse_gitignore_lines(extra_excludes)
    findings: list[SecurityFinding] = []

    for candidate in files:
        path = Path(candidate)
        abs_path = path if path.is_absolute() else (resolved_root / path)
        try:
            rel_posix = abs_path.resolve().relative_to(resolved_root).as_posix()
        except ValueError:
            rel_posix = path.as_posix()
            while rel_posix.startswith("./"):
                rel_posix = rel_posix[2:]

        blocked, reason = is_blocked_sensitive_path(rel_posix)
        if blocked:
            findings.append(
                SecurityFinding(
                    path=rel_posix,
                    rule="blocked_filename",
                    reason=reason,
                    line=None,
                    snippet="",
                )
            )
            continue

        if extra_excludes and _is_path_ignored(extra_matcher, rel_posix):
            continue

        if _is_reparse_point(abs_path) or not abs_path.is_file():
            continue

        try:
            size = abs_path.stat().st_size
        except OSError:
            continue
        if size == 0 or size > max_scan_bytes:
            continue

        try:
            raw_bytes = abs_path.read_bytes()
        except OSError:
            continue

        if raw_bytes.startswith(b"\xff\xfe") and not raw_bytes.startswith(b"\xff\xfe\x00\x00"):
            text = raw_bytes[2:].decode("utf-16-le", errors="replace")
        elif raw_bytes.startswith(b"\xfe\xff"):
            text = raw_bytes[2:].decode("utf-16-be", errors="replace")
        else:
            if b"\x00" in raw_bytes[:8192]:
                continue
            text = raw_bytes.decode("utf-8-sig", errors="replace")

        for lineno, line_text in enumerate(text.splitlines(), start=1):
            for rule_id, rule_reason, pattern in CONTENT_SECRET_RULES:
                if pattern.search(line_text):
                    scrubbed = redact_secrets(line_text)
                    scrubbed = _GOCSPX_REDACT_RE.sub("GOCSPX-***REDACTED***", scrubbed)
                    scrubbed = _GOOGLE_REFRESH_REDACT_RE.sub("1//***REDACTED***", scrubbed)
                    findings.append(
                        SecurityFinding(
                            path=rel_posix,
                            rule=rule_id,
                            reason=rule_reason,
                            line=lineno,
                            snippet=scrubbed[:120],
                        )
                    )
                    break

    return findings


def _validate_zip_member(
    member: zipfile.ZipInfo,
    dest_dir: Path,
    dest_root: Path,
) -> tuple[bool, list[str]]:
    """Validate a single zip member; return (is_dir, safe_parts) or raise ZipTraversalError."""
    raw_name = member.filename
    if not raw_name or "\x00" in raw_name:
        raise ZipTraversalError(f"Unsafe zip entry name: {raw_name!r}")

    norm = raw_name.replace("\\", "/")
    if (
        ntpath.splitdrive(raw_name)[0]
        or ntpath.splitdrive(norm)[0]
        or re.match(r"^[A-Za-z]:", norm)
        or norm.startswith("/")
    ):
        raise ZipTraversalError(f"Absolute or drive-qualified path rejected: {raw_name!r}")

    mode = (member.external_attr >> 16) & 0xFFFF
    file_type = stat.S_IFMT(mode)
    if file_type != 0 and not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
        if stat.S_ISLNK(mode):
            raise ZipTraversalError(f"Symlink entry in zip rejected: {raw_name!r}")
        raise ZipTraversalError(
            f"Special non-regular file entry in zip rejected (mode={oct(mode)}): {raw_name!r}"
        )

    raw_parts = [p for p in norm.split("/") if p]
    if ".." in raw_parts:
        raise ZipTraversalError(f"Parent traversal '..' rejected: {raw_name!r}")

    parts: list[str] = []
    for part in raw_parts:
        if part == ".":
            continue
        if part.endswith(".") or part.endswith(" "):
            raise ZipTraversalError(
                f"Zip path segment with trailing dot or space rejected: {raw_name!r}"
            )
        stem = part.split(".", 1)[0].strip().upper()
        if stem in _WINDOWS_RESERVED_NAMES:
            raise ZipTraversalError(
                f"Windows reserved device name '{part}' in zip rejected: {raw_name!r}"
            )
        parts.append(part)

    if member.is_dir():
        if parts:
            _check_no_disk_symlink_escape(dest_dir, dest_root, parts, raw_name)
        return True, parts

    if not parts:
        raise ZipTraversalError(f"Invalid file entry path in zip: {raw_name!r}")

    _check_no_disk_symlink_escape(dest_dir, dest_root, parts, raw_name)
    return False, parts


def _check_no_disk_symlink_escape(
    dest_dir: Path,
    dest_root: Path,
    parts: list[str],
    raw_name: str,
) -> None:
    if dest_dir.exists() and _is_reparse_point(dest_dir):
        raise ZipTraversalError(f"Destination root is a symlink or junction: {dest_dir}")

    cur = dest_root
    for part in parts:
        cur = cur / part
        if _is_reparse_point(cur):
            raise ZipTraversalError(f"Existing symlink or junction in extraction path rejected: {cur}")

    resolved_target = (dest_root / Path(*parts)).resolve(strict=False)
    if not resolved_target.is_relative_to(dest_root):
        raise ZipTraversalError(f"Zip entry escapes destination directory: {raw_name!r}")


def safe_extract_zip(
    zip_path: Path,
    dest_dir: Path,
    *,
    max_entries: int = DEFAULT_MAX_ZIP_ENTRIES,
    max_single_file_bytes: int = DEFAULT_MAX_SINGLE_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_EXTRACT_BYTES,
) -> list[Path]:
    """Two-pass safe zip extraction rejecting traversal, drive/UNC paths, symlinks, junctions, and zip bombs.

    Pass 1 validates EVERY member and declared sizes before any directory or file is created in ``dest_dir``.
    Pass 2 streams validated file members while enforcing actual uncompressed byte limits.
    """
    dest_dir = Path(dest_dir)
    if dest_dir.exists() and _is_reparse_point(dest_dir):
        raise ZipTraversalError(f"Destination directory must not be a symlink or junction: {dest_dir}")
    dest_root = dest_dir.resolve()

    validated_files: list[tuple[zipfile.ZipInfo, list[str]]] = []
    with zipfile.ZipFile(zip_path, "r") as zf:
        members = zf.infolist()
        if len(members) > max_entries:
            raise ZipTraversalError(
                f"Zip archive contains {len(members)} entries, exceeding max_entries={max_entries}"
            )

        declared_total = 0
        for member in members:
            if member.file_size < 0 or member.file_size > max_single_file_bytes:
                raise ZipTraversalError(
                    f"Zip entry {member.filename!r} declared size ({member.file_size} bytes) "
                    f"exceeds max_single_file_bytes={max_single_file_bytes}"
                )
            declared_total += member.file_size
            if declared_total > max_total_bytes:
                raise ZipTraversalError(
                    f"Zip archive declared uncompressed total ({declared_total} bytes) "
                    f"exceeds max_total_bytes={max_total_bytes}"
                )
            is_dir, parts = _validate_zip_member(member, dest_dir, dest_root)
            if not is_dir:
                validated_files.append((member, parts))

        dest_existed = dest_root.exists()
        dest_root.mkdir(parents=True, exist_ok=True)
        extracted: list[Path] = []
        total_written = 0
        try:
            for member, parts in validated_files:
                target = dest_root / Path(*parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                if _is_reparse_point(target.parent) or _is_reparse_point(target):
                    raise ZipTraversalError(f"Extraction target is a symlink or junction: {member.filename!r}")
                if not target.parent.resolve().is_relative_to(dest_root):
                    raise ZipTraversalError(f"Extraction parent escapes destination: {member.filename!r}")

                file_written = 0
                extracted.append(target)
                with zf.open(member, "r") as src, target.open("wb") as dst:
                    while chunk := src.read(65536):
                        chunk_len = len(chunk)
                        file_written += chunk_len
                        total_written += chunk_len
                        if file_written > max_single_file_bytes:
                            raise ZipTraversalError(
                                f"Zip entry {member.filename!r} uncompressed stream exceeded "
                                f"max_single_file_bytes={max_single_file_bytes}"
                            )
                        if total_written > max_total_bytes:
                            raise ZipTraversalError(
                                f"Zip archive uncompressed stream exceeded max_total_bytes={max_total_bytes}"
                            )
                        dst.write(chunk)
        except Exception:
            for fpath in reversed(extracted):
                try:
                    if fpath.exists() or fpath.is_symlink():
                        fpath.unlink()
                except OSError:
                    pass
            if not dest_existed:
                shutil.rmtree(dest_root, ignore_errors=True)
            else:
                for fpath in reversed(extracted):
                    parent = fpath.parent
                    while parent != dest_root and parent.is_relative_to(dest_root):
                        try:
                            parent.rmdir()
                        except OSError:
                            break
                        parent = parent.parent
            raise

    return extracted


__all__ = [
    "BLOCKED_FILENAME_GLOBS",
    "CONTENT_SECRET_RULES",
    "DEFAULT_IGNORE_DIRS",
    "GIT_ISOLATED_ENV_VARS",
    "GitIgnoreMatcher",
    "MAX_CONTENT_SCAN_BYTES",
    "SAFE_ENV_NAMES",
    "SecurityError",
    "ZipTraversalError",
    "_is_reparse_point",
    "clean_git_env",
    "collect_project_files",
    "is_blocked_sensitive_path",
    "is_git_repo",
    "parse_gitignore_lines",
    "safe_extract_zip",
    "scan_sensitive_files",
]
