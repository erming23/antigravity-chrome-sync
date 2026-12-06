"""Integration test for full multi-round local relay loop (Git + local HTTP DriveClient)."""

from __future__ import annotations

import configparser
import io
import json
import subprocess
import threading
import urllib.parse
import zipfile
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from antigravity_chrome_sync.config_store import load_state
from antigravity_chrome_sync.drive_client import DRIVE_FOLDER_MIME, DriveClient
from antigravity_chrome_sync.engine import HandoffEngine
from antigravity_chrome_sync.models import Config, LeaseState, ProjectConfig, StderrLogger, utc_now_iso
from antigravity_chrome_sync.orca_bridge import OrcaBridge


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return proc.stdout.strip()


@dataclass
class _MemDriveStore:
    files: dict[str, dict[str, Any]] = field(default_factory=dict)
    blobs: dict[str, bytes] = field(default_factory=dict)
    permissions: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    delete_file_calls: list[str] = field(default_factory=list)
    seq: int = 0

    def next_id(self, prefix: str) -> str:
        self.seq += 1
        return f"{prefix}-{self.seq}"

    def add_folder(self, name: str, parent_id: str) -> dict[str, Any]:
        fid = self.next_id("fld")
        item = {
            "id": fid,
            "name": name,
            "mimeType": DRIVE_FOLDER_MIME,
            "parents": [parent_id],
            "trashed": False,
            "modifiedTime": utc_now_iso(),
        }
        self.files[fid] = item
        return item

    def add_file(self, name: str, parent_id: str, content: bytes, *, modified_time: str = "") -> dict[str, Any]:
        fid = self.next_id("fil")
        item = {
            "id": fid,
            "name": name,
            "mimeType": "application/zip",
            "parents": [parent_id],
            "trashed": False,
            "modifiedTime": modified_time or utc_now_iso(),
            "size": str(len(content)),
        }
        self.files[fid] = item
        self.blobs[fid] = content
        return item


def _parse_multipart_related(content_type: str, body: bytes) -> tuple[dict[str, Any], bytes]:
    boundary = content_type.split("boundary=", 1)[1].strip().strip('"')
    delim = f"--{boundary}".encode("utf-8")
    parts = [p for p in body.split(delim) if p and not p.startswith(b"--")]
    meta_raw = parts[0].split(b"\r\n\r\n", 1)[1].rstrip(b"\r\n")
    data_raw = parts[1].split(b"\r\n\r\n", 1)[1].rstrip(b"\r\n")
    return json.loads(meta_raw.decode("utf-8")), data_raw


def _start_drive_http_server(store: _MemDriveStore) -> tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, status: int, payload: Any) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if parsed.path == "/drive/v3/about":
                self._send_json(200, {"user": {"emailAddress": "master@example.com"}})
                return
            if parsed.path == "/drive/v3/files":
                q = qs.get("q", [""])[0]
                matched: list[dict[str, Any]] = []
                for item in store.files.values():
                    if item.get("trashed"):
                        continue
                    parent_ok = True
                    if " in parents" in q:
                        # extract '<parent>' in parents
                        pid = q.split(" in parents", 1)[0].split("'")[-2]
                        parent_ok = pid in item.get("parents", [])
                    if not parent_ok:
                        continue
                    if f"mimeType = '{DRIVE_FOLDER_MIME}'" in q and item["mimeType"] != DRIVE_FOLDER_MIME:
                        continue
                    if f"mimeType != '{DRIVE_FOLDER_MIME}'" in q and item["mimeType"] == DRIVE_FOLDER_MIME:
                        continue
                    if "name = '" in q:
                        target_name = q.split("name = '", 1)[1].split("'", 1)[0]
                        if item["name"] != target_name:
                            continue
                    matched.append(item)
                matched.sort(key=lambda x: x.get("modifiedTime", ""))
                self._send_json(200, {"files": matched})
                return
            if parsed.path.startswith("/drive/v3/files/") and parsed.path.endswith("/permissions"):
                fid = parsed.path.split("/")[4]
                self._send_json(200, {"permissions": store.permissions.get(fid, [])})
                return
            if parsed.path.startswith("/drive/v3/files/"):
                fid = parsed.path.split("/")[4]
                if qs.get("alt", [""])[0] == "media":
                    blob = store.blobs.get(fid, b"")
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(blob)))
                    self.end_headers()
                    self.wfile.write(blob)
                    return
                item = store.files.get(fid)
                if not item:
                    self._send_json(404, {"error": {"code": 404, "message": "not found"}})
                    return
                self._send_json(200, item)
                return
            self._send_json(404, {"error": {"code": 404, "message": "unknown route"}})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            clen = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(clen) if clen > 0 else b""

            if parsed.path == "/upload/drive/v3/files":
                meta, data = _parse_multipart_related(self.headers.get("Content-Type", ""), body)
                item = store.add_file(meta["name"], meta["parents"][0], data)
                self._send_json(200, item)
                return
            if parsed.path == "/drive/v3/files":
                meta = json.loads(body.decode("utf-8"))
                item = store.add_folder(meta["name"], meta["parents"][0])
                self._send_json(200, item)
                return
            if parsed.path.startswith("/drive/v3/files/") and parsed.path.endswith("/permissions"):
                fid = parsed.path.split("/")[4]
                perm = json.loads(body.decode("utf-8"))
                perm_id = store.next_id("perm")
                entry = {"id": perm_id, **perm}
                store.permissions.setdefault(fid, []).append(entry)
                self._send_json(200, entry)
                return
            self._send_json(404, {"error": {"code": 404}})

        def do_PATCH(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            clen = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(clen) if clen > 0 else b""

            if parsed.path.startswith("/upload/drive/v3/files/"):
                fid = parsed.path.split("/")[5]
                meta, data = _parse_multipart_related(self.headers.get("Content-Type", ""), body)
                store.files[fid]["name"] = meta.get("name", store.files[fid]["name"])
                store.files[fid]["modifiedTime"] = utc_now_iso()
                store.files[fid]["size"] = str(len(data))
                store.blobs[fid] = data
                self._send_json(200, store.files[fid])
                return

            if parsed.path.startswith("/drive/v3/files/"):
                fid = parsed.path.split("/")[4]
                item = store.files[fid]
                add_p = [p for p in qs.get("addParents", [""])[0].split(",") if p]
                rem_p = {p for p in qs.get("removeParents", [""])[0].split(",") if p}
                parents = [p for p in item.get("parents", []) if p not in rem_p]
                for p in add_p:
                    if p not in parents:
                        parents.append(p)
                item["parents"] = parents
                self._send_json(200, item)
                return
            self._send_json(404, {"error": {"code": 404}})

        def do_DELETE(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlsplit(self.path)
            if "/permissions/" not in parsed.path:
                store.delete_file_calls.append(parsed.path)
            self._send_json(204, {})

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}"


def _write_test_rclone_conf(path: Path) -> None:
    cp = configparser.ConfigParser()
    cp["gdrive_master"] = {
        "type": "drive",
        "token": json.dumps(
            {
                "access_token": "ya29.test_access_token_value_123456",
                "token_type": "Bearer",
                "refresh_token": "1//test_refresh_token",
                "expiry": "2099-01-01T00:00:00Z",
            }
        ),
    }
    with path.open("w", encoding="utf-8") as fh:
        cp.write(fh)


def test_full_multi_round_local_relay_loop_with_http_drive(tmp_path: Path) -> None:
    store = _MemDriveStore()
    server, base_url = _start_drive_http_server(store)
    try:
        rclone_conf = tmp_path / "rclone.conf"
        _write_test_rclone_conf(rclone_conf)

        repo = tmp_path / "AppProject"
        repo.mkdir()
        _git(repo, "init", "-b", "main")
        _git(repo, "config", "user.name", "Local Dev")
        _git(repo, "config", "user.email", "dev@example.com")
        (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
        _git(repo, "add", "app.py")
        _git(repo, "commit", "-m", "initial commit")

        data_dir = tmp_path / "runtime"
        cfg = Config(
            rclone_exe=str(tmp_path / "missing_rclone.exe"),
            rclone_conf=str(rclone_conf),
            remote_name="gdrive_master",
            drive_root_folder="antigravity-sync-test",
            proxy_url="",
        )
        drive_client = DriveClient(
            cfg,
            proxy_url="",
            logger=StderrLogger(stream=io.StringIO()),
            drive_api_base=f"{base_url}/drive/v3",
            drive_upload_base=f"{base_url}/upload/drive/v3",
            oauth_token_url=f"{base_url}/oauth2/token",
        )
        orca_bridge = OrcaBridge(
            runner=lambda c, t: subprocess.CompletedProcess(c, 1, '{"ok": false}', ""),
        )
        engine = HandoffEngine(
            data_dir=data_dir,
            drive_client=drive_client,
            orca_bridge=orca_bridge,
            logger=StderrLogger(stream=io.StringIO()),
        )

        # 1. Setup project & whitelist account
        engine.projects_add("AppProject", repo)
        engine.accounts_add("gemini.sub@gmail.com")
        sync_res = engine.accounts_sync_perms("AppProject")
        assert sync_res["sync_result"]["added"] == ["gemini.sub@gmail.com"]

        # 2. Local push
        push_res = engine.push("AppProject", note="implement feature X")
        assert push_res["lease_state"] == LeaseState.CLOUD_IN_PROGRESS.value
        proj_folder_id = push_res["drive_file"]["parents"][0]

        # 3. Simulated Gemini cloud round 1 & round 2 offline continuation
        latest_blob = store.blobs[push_res["drive_file"]["id"]]
        latest_zip = tmp_path / "cloud_latest.zip"
        latest_zip.write_bytes(latest_blob)
        with zipfile.ZipFile(latest_zip, "r") as zf:
            zf.extract("repo.bundle", tmp_path / "cloud_stage")

        gem_ws = tmp_path / "gemini_workspace"
        subprocess.run(
            ["git", "clone", str(tmp_path / "cloud_stage" / "repo.bundle"), str(gem_ws)],
            check=True,
            capture_output=True,
        )
        _git(gem_ws, "config", "user.name", "Gemini")
        _git(gem_ws, "config", "user.email", "gemini@example.com")

        # Round 1
        (gem_ws / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
        _git(gem_ws, "add", "app.py")
        _git(gem_ws, "commit", "-m", "round 1: bump VALUE to 2")
        _git(gem_ws, "bundle", "create", str(tmp_path / "r1.bundle"), "HEAD")
        r1_zip = tmp_path / "AppProject-from-gemini-20261205-100000.zip"
        with zipfile.ZipFile(r1_zip, "w") as zf:
            zf.write(tmp_path / "r1.bundle", arcname="return.bundle")
        store.add_file(
            r1_zip.name,
            proj_folder_id,
            r1_zip.read_bytes(),
            modified_time="2026-12-05T10:00:00Z",
        )

        # Round 2 (offline continuation)
        (gem_ws / "helper.py").write_text("def double(x): return x * 2\n", encoding="utf-8")
        _git(gem_ws, "add", "helper.py")
        _git(gem_ws, "commit", "-m", "round 2: add helper.py")
        _git(gem_ws, "bundle", "create", str(tmp_path / "r2.bundle"), "HEAD")
        r2_zip = tmp_path / "AppProject-from-gemini-20261205-101500.zip"
        with zipfile.ZipFile(r2_zip, "w") as zf:
            zf.write(tmp_path / "r2.bundle", arcname="return.bundle")
        store.add_file(
            r2_zip.name,
            proj_folder_id,
            r2_zip.read_bytes(),
            modified_time="2026-12-05T10:15:00Z",
        )

        # 4. Pull imports both rounds chronologically into chained worktree and moves both to applied/
        pull_res = engine.pull("AppProject")
        assert len(pull_res["applied"]) == 2
        assert pull_res["applied"][1]["chained"] is True
        wt_path = pull_res["applied"][1]["worktree"]["path"]
        assert Path(wt_path).is_dir()
        assert (Path(wt_path) / "helper.py").is_file()
        assert store.delete_file_calls == []

        # Second pull skips both by file_id dedup
        pull_again = engine.pull("AppProject")
        assert pull_again["applied"] == []
        assert len(pull_again["projects"]["AppProject"]["pending_worktrees"]) == 1

        # 5. Merge into main & cleanup -> lease returns to LOCAL_ACTIVE
        merge_res = engine.merge_worktree("AppProject", wt_path, cleanup=True)
        assert merge_res["lease_state"] == LeaseState.LOCAL_ACTIVE.value
        assert merge_res["cleaned_up"] is True
        assert (repo / "app.py").read_text(encoding="utf-8") == "VALUE = 2\n"
        assert (repo / "helper.py").read_text(encoding="utf-8") == "def double(x): return x * 2\n"
        assert not Path(wt_path).exists()
        assert load_state(data_dir / "state.json").projects["AppProject"].pending_worktrees == []
    finally:
        server.shutdown()
        server.server_close()
