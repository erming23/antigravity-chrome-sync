"""Zero-dependency official rclone binary bootstrapper with SHA-256 verification."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import uuid
import zipfile
from pathlib import Path
from typing import Any

from antigravity_chrome_sync.drive_client import DriveError
from antigravity_chrome_sync.models import ErrorCode, redact_secrets
from antigravity_chrome_sync.proxy_env import build_urllib_opener

GITHUB_RELEASES_BASE = "https://github.com/rclone/rclone/releases"
GITHUB_API_LATEST = "https://api.github.com/repos/rclone/rclone/releases/latest"
USER_AGENT = "antigravity-chrome-sync/0.1.0"
MAX_RCLONE_ZIP_BYTES = 128 * 1024 * 1024  # 128 MiB safety cap


def managed_rclone_path(data_dir: Path) -> Path:
    """Return the managed rclone executable path inside <data_dir>/bin/."""
    exe_name = "rclone.exe" if os.name == "nt" else "rclone"
    return Path(data_dir).expanduser().resolve(strict=False) / "bin" / exe_name


def detect_rclone_platform(
    sys_platform: str | None = None,
    machine: str | None = None,
) -> tuple[str, str]:
    """Map Python OS + CPU architecture to official rclone release naming."""
    plat = (sys_platform or sys.platform).lower()
    raw_arch = (machine or platform.machine() or "").lower().strip()

    if plat.startswith("win") or os.name == "nt" and sys_platform is None:
        os_slug = "windows"
    elif plat == "darwin":
        os_slug = "osx"
    elif plat.startswith("linux"):
        os_slug = "linux"
    elif plat.startswith("freebsd"):
        os_slug = "freebsd"
    else:
        raise DriveError(
            ErrorCode.INVALID_ARGS,
            f"Unsupported operating system for automatic rclone install: '{plat}'. "
            "Please install rclone from https://rclone.org/downloads/ onto your PATH.",
        )

    if raw_arch in {"x86_64", "amd64", "x64"}:
        arch_slug = "amd64"
    elif raw_arch in {"aarch64", "arm64"}:
        arch_slug = "arm64"
    elif raw_arch in {"i386", "i686", "x86"}:
        arch_slug = "386"
    elif raw_arch.startswith("armv7") or raw_arch == "armhf":
        arch_slug = "arm-v7"
    else:
        raise DriveError(
            ErrorCode.INVALID_ARGS,
            f"Unsupported CPU architecture for automatic rclone install: '{raw_arch}'. "
            "Please install rclone from https://rclone.org/downloads/ onto your PATH.",
        )

    return os_slug, arch_slug


def _probe_rclone_version(exe_path: Path) -> str | None:
    if not exe_path.is_file():
        return None
    try:
        proc = subprocess.run(
            [str(exe_path), "version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            timeout=10.0,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    first = (proc.stdout or "").splitlines()
    return first[0].strip() if first else "rclone"


def _resolve_latest_tag(
    opener: urllib.request.OpenerDirector,
    *,
    release_base_url: str,
    api_latest_url: str,
    timeout: float,
) -> str:
    # Prefer HTTP 302 redirect on /releases/latest first (avoids 60 req/hr anonymous GitHub API limit)
    latest_page_url = f"{release_base_url.rstrip('/')}/latest"
    req_redirect = urllib.request.Request(
        latest_page_url,
        headers={"User-Agent": USER_AGENT, "Accept": "text/html"},
        method="HEAD",
    )
    try:
        with opener.open(req_redirect, timeout=timeout) as resp:
            final_url = resp.geturl() or ""
        marker = "/releases/tag/"
        if marker in final_url:
            tag = final_url.split(marker, 1)[1].split("/", 1)[0].split("?", 1)[0].strip()
            if tag.startswith("v") and len(tag) >= 4:
                return tag
    except Exception:
        pass

    # Fallback to GitHub Releases JSON API
    req_api = urllib.request.Request(
        api_latest_url,
        headers={"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"},
    )
    try:
        with opener.open(req_api, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DriveError(
            ErrorCode.NETWORK_ERROR,
            f"Failed to query latest rclone release version: {redact_secrets(str(exc))}",
        ) from exc

    tag = str(payload.get("tag_name", "") or "").strip() if isinstance(payload, dict) else ""
    if not tag.startswith("v"):
        raise DriveError(
            ErrorCode.RCLONE_ERROR,
            f"Unexpected release tag returned from GitHub: {tag!r}",
        )
    return tag


def _parse_sha256sums(sums_text: str, archive_name: str) -> str:
    for raw_line in sums_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            digest = parts[0].strip().lower()
            fname = parts[-1].lstrip("*").strip()
            if fname == archive_name and len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
                return digest
    raise DriveError(
        ErrorCode.SECURITY_BLOCKED,
        f"Official SHA256SUMS did not contain a valid digest for '{archive_name}'",
    )


def install_managed_rclone(
    *,
    data_dir: Path,
    proxy_url: str = "",
    version: str = "latest",
    force: bool = False,
    release_base_url: str = GITHUB_RELEASES_BASE,
    api_latest_url: str = GITHUB_API_LATEST,
    timeout: float = 60.0,
) -> dict[str, Any]:
    """Download, verify SHA-256, and install official rclone into <data_dir>/bin/."""
    dest_exe = managed_rclone_path(data_dir)
    if not force:
        existing_ver = _probe_rclone_version(dest_exe)
        if existing_ver:
            return {
                "installed": True,
                "already_present": True,
                "rclone_exe": str(dest_exe),
                "version": existing_ver,
                "sha256": "",
            }

    os_slug, arch_slug = detect_rclone_platform()
    opener = build_urllib_opener(proxy_url)

    clean_ver = (version or "latest").strip()
    if clean_ver.lower() == "latest":
        tag = _resolve_latest_tag(
            opener,
            release_base_url=release_base_url,
            api_latest_url=api_latest_url,
            timeout=min(timeout, 20.0),
        )
    else:
        tag = clean_ver if clean_ver.startswith("v") else f"v{clean_ver}"

    if "/" in tag or "\\" in tag or ".." in tag:
        raise DriveError(ErrorCode.INVALID_ARGS, f"Invalid rclone version tag: {tag!r}")

    archive_name = f"rclone-{tag}-{os_slug}-{arch_slug}.zip"
    base_dl = f"{release_base_url.rstrip('/')}/download/{tag}"
    sums_url = f"{base_dl}/SHA256SUMS"
    zip_url = f"{base_dl}/{archive_name}"

    try:
        req_sums = urllib.request.Request(sums_url, headers={"User-Agent": USER_AGENT})
        with opener.open(req_sums, timeout=min(timeout, 20.0)) as resp:
            sums_text = resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
    except (urllib.error.URLError, OSError) as exc:
        raise DriveError(
            ErrorCode.NETWORK_ERROR,
            f"Failed to download rclone SHA256SUMS ({sums_url}): {redact_secrets(str(exc))}",
        ) from exc

    expected_sha256 = _parse_sha256sums(sums_text, archive_name)

    dest_exe.parent.mkdir(parents=True, exist_ok=True)
    expected_bin_name = dest_exe.name

    with tempfile.TemporaryDirectory(prefix="acsync_rclone_") as tmp_dir_str:
        tmp_zip = Path(tmp_dir_str) / archive_name
        hasher = hashlib.sha256()
        total_bytes = 0

        try:
            req_zip = urllib.request.Request(zip_url, headers={"User-Agent": USER_AGENT})
            with opener.open(req_zip, timeout=timeout) as resp, tmp_zip.open("wb") as out_fh:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > MAX_RCLONE_ZIP_BYTES:
                        raise DriveError(
                            ErrorCode.SECURITY_BLOCKED,
                            f"rclone archive exceeded safety size limit ({MAX_RCLONE_ZIP_BYTES} bytes)",
                        )
                    hasher.update(chunk)
                    out_fh.write(chunk)
        except DriveError:
            raise
        except (urllib.error.URLError, OSError) as exc:
            raise DriveError(
                ErrorCode.NETWORK_ERROR,
                f"Failed to download rclone archive ({zip_url}): {redact_secrets(str(exc))}",
            ) from exc

        actual_sha256 = hasher.hexdigest().lower()
        if actual_sha256 != expected_sha256:
            raise DriveError(
                ErrorCode.SECURITY_BLOCKED,
                f"SHA-256 mismatch for {archive_name}: expected {expected_sha256}, got {actual_sha256}",
            )

        tmp_bin = dest_exe.parent / f".{expected_bin_name}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        try:
            with zipfile.ZipFile(tmp_zip, "r") as zf:
                bin_members = [
                    info
                    for info in zf.infolist()
                    if not info.is_dir() and Path(info.filename.replace("\\", "/")).name == expected_bin_name
                ]
                if not bin_members:
                    raise DriveError(
                        ErrorCode.RCLONE_ERROR,
                        f"Downloaded archive {archive_name} did not contain '{expected_bin_name}'",
                    )
                member = bin_members[0]
                if member.file_size > MAX_RCLONE_ZIP_BYTES * 2:
                    raise DriveError(
                        ErrorCode.SECURITY_BLOCKED,
                        f"Extracted rclone binary size ({member.file_size}) exceeds safety cap",
                    )
                with zf.open(member, "r") as src_fh, tmp_bin.open("wb") as dst_fh:
                    shutil.copyfileobj(src_fh, dst_fh, length=65536)
                    dst_fh.flush()
                    os.fsync(dst_fh.fileno())

            if os.name != "nt":
                os.chmod(tmp_bin, 0o755)
            os.replace(tmp_bin, dest_exe)
        finally:
            if tmp_bin.exists():
                try:
                    tmp_bin.unlink()
                except OSError:
                    pass

    probed_ver = _probe_rclone_version(dest_exe)
    if not probed_ver:
        raise DriveError(
            ErrorCode.RCLONE_ERROR,
            f"Installed rclone binary at {dest_exe} failed 'rclone version' verification",
        )

    return {
        "installed": True,
        "already_present": False,
        "rclone_exe": str(dest_exe),
        "version": probed_ver,
        "tag": tag,
        "sha256": actual_sha256,
    }
