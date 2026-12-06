"""Unit tests for official rclone bootstrapper, SHA-256 verification, and <data_dir>/bin discovery."""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from antigravity_chrome_sync.cli import main as cli_main
from antigravity_chrome_sync.config_store import resolve_default_rclone_exe
from antigravity_chrome_sync.doctor import run_doctor
from antigravity_chrome_sync.drive_client import DriveError
from antigravity_chrome_sync.models import ErrorCode
from antigravity_chrome_sync.rclone_installer import (
    detect_rclone_platform,
    install_managed_rclone,
    managed_rclone_path,
)


def _build_fake_rclone_zip(os_slug: str, arch_slug: str, tag: str = "v1.76.0") -> bytes:
    buf = io.BytesIO()
    bin_name = "rclone.exe" if os_slug == "windows" else "rclone"
    payload = b"FAKE_RCLONE_BINARY_PAYLOAD"
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"rclone-{tag}-{os_slug}-{arch_slug}/{bin_name}", payload)
    return buf.getvalue()


class _FakeReleaseServer:
    def __init__(self, *, tag: str, archive_name: str, zip_bytes: bytes, tamper_sha256: bool = False) -> None:
        self.tag = tag
        self.archive_name = archive_name
        self.zip_bytes = zip_bytes
        real_sha = hashlib.sha256(zip_bytes).hexdigest()
        bad_sha = ("0" * 64) if real_sha != ("0" * 64) else ("f" * 64)
        self.sums_body = f"{bad_sha if tamper_sha256 else real_sha}  {archive_name}\n".encode("utf-8")

        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return

            def do_HEAD(self) -> None:
                if self.path == "/releases/latest":
                    self.send_response(302)
                    self.send_header("Location", f"/releases/tag/{parent.tag}")
                    self.end_headers()
                    return
                self.send_response(404)
                self.end_headers()

            def do_GET(self) -> None:
                if self.path == f"/releases/tag/{parent.tag}":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"ok")
                    return
                if self.path == "/api/latest":
                    raw = json.dumps({"tag_name": parent.tag}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                if self.path == f"/releases/download/{parent.tag}/SHA256SUMS":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(parent.sums_body)
                    return
                if self.path == f"/releases/download/{parent.tag}/{parent.archive_name}":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/zip")
                    self.end_headers()
                    self.wfile.write(parent.zip_bytes)
                    return
                self.send_response(404)
                self.end_headers()

        self._httpd = HTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self._httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def __enter__(self) -> _FakeReleaseServer:
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


def test_detect_rclone_platform_matrix() -> None:
    assert detect_rclone_platform("win32", "AMD64") == ("windows", "amd64")
    assert detect_rclone_platform("darwin", "arm64") == ("osx", "arm64")
    assert detect_rclone_platform("linux", "x86_64") == ("linux", "amd64")
    assert detect_rclone_platform("linux", "aarch64") == ("linux", "arm64")


def test_install_managed_rclone_verifies_sha256_and_rejects_tampering(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    os_slug, arch_slug = detect_rclone_platform()
    tag = "v1.76.0"
    archive_name = f"rclone-{tag}-{os_slug}-{arch_slug}.zip"
    zip_bytes = _build_fake_rclone_zip(os_slug, arch_slug, tag=tag)

    # 1. Tampered SHA256SUMS must fail closed without leaving a binary behind
    bad_dir = tmp_path / "bad_data"
    with _FakeReleaseServer(tag=tag, archive_name=archive_name, zip_bytes=zip_bytes, tamper_sha256=True) as srv:
        with pytest.raises(DriveError) as exc_info:
            install_managed_rclone(
                data_dir=bad_dir,
                release_base_url=f"{srv.base_url}/releases",
                api_latest_url=f"{srv.base_url}/api/latest",
            )
        assert exc_info.value.code == ErrorCode.SECURITY_BLOCKED
    assert not managed_rclone_path(bad_dir).exists()

    # 2. Valid SHA256SUMS installs cleanly into <data_dir>/bin/rclone[.exe]
    good_dir = tmp_path / "good_data"
    monkeypatch.setattr(
        "antigravity_chrome_sync.rclone_installer._probe_rclone_version",
        lambda p: "rclone v1.76.0" if p.is_file() else None,
    )
    with _FakeReleaseServer(tag=tag, archive_name=archive_name, zip_bytes=zip_bytes, tamper_sha256=False) as srv:
        res = install_managed_rclone(
            data_dir=good_dir,
            release_base_url=f"{srv.base_url}/releases",
            api_latest_url=f"{srv.base_url}/api/latest",
        )
    dest = managed_rclone_path(good_dir)
    assert res["installed"] is True
    assert res["already_present"] is False
    assert Path(res["rclone_exe"]) == dest
    assert dest.is_file()

    # 3. resolve_default_rclone_exe discovers <data_dir>/bin automatically even when PATH has no rclone
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    assert resolve_default_rclone_exe(None, data_dir=good_dir) == str(dest)


def test_cli_install_rclone_and_doctor_discovery(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    data_dir = tmp_path / "rt"
    monkeypatch.setattr(shutil, "which", lambda name: "git" if "git" in name.lower() else None)

    # First run `acsync init` when rclone is missing
    rc_init = cli_main(["--data-dir", str(data_dir), "init", "--non-interactive", "--json"])
    assert rc_init == 0
    init_payload = json.loads(capsys.readouterr().out.strip())
    assert init_payload["data"]["rclone_found"] is False
    assert "acsync install-rclone" in init_payload["data"]["next_steps"]

    # Stub install_managed_rclone to drop a fake binary into <data_dir>/bin/
    def _fake_install(*, data_dir: Path, proxy_url: str = "", version: str = "latest", force: bool = False) -> dict:
        dest = managed_rclone_path(data_dir)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(b"fake-bin")
        return {
            "installed": True,
            "already_present": False,
            "rclone_exe": str(dest),
            "version": "rclone v1.76.0",
            "tag": "v1.76.0",
            "sha256": "a" * 64,
        }

    monkeypatch.setattr("antigravity_chrome_sync.rclone_installer.install_managed_rclone", _fake_install)
    rc_inst = cli_main(["--data-dir", str(data_dir), "install-rclone", "--json"])
    assert rc_inst == 0
    inst_payload = json.loads(capsys.readouterr().out.strip())
    assert inst_payload["ok"] is True
    assert inst_payload["command"] == "install-rclone"
    assert Path(inst_payload["data"]["rclone_exe"]).is_file()

    cfg_raw = json.loads((data_dir / "config.json").read_text(encoding="utf-8"))
    assert cfg_raw["rclone_exe"] == str(managed_rclone_path(data_dir))
