"""Hermetic dual-mode Google Drive REST v3 + OAuth2 + HTTP CONNECT TLS MITM server."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import ipaddress
import json
import re
import socket
import ssl
import sys
import threading
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

FOLDER_MIME = "application/vnd.google-apps.folder"
GOOGLE_SANS = (
    "www.googleapis.com",
    "oauth2.googleapis.com",
    "upload.googleapis.com",
    "accounts.google.com",
    "localhost",
)


def _rfc3339_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def generate_ephemeral_certs(cert_dir: Path) -> tuple[Path, Path, Path]:
    """Generate an ephemeral CA + SAN leaf certificate for Drive/OAuth2 TLS interception."""
    cert_dir = Path(cert_dir)
    cert_dir.mkdir(parents=True, exist_ok=True)
    ca_pem = cert_dir / "ca.pem"
    server_pem = cert_dir / "server.pem"
    server_key_path = cert_dir / "server.key"

    if ca_pem.is_file() and server_pem.is_file() and server_key_path.is_file():
        return ca_pem, server_pem, server_key_path

    now = dt.datetime.now(dt.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ACSync E2E Fake CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + dt.timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "www.googleapis.com")])
    san_entries: list[x509.GeneralName] = [x509.DNSName(h) for h in GOOGLE_SANS]
    san_entries.append(x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")))
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + dt.timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=True,
                key_cert_sign=False,
                crl_sign=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    ca_bytes = ca_cert.public_bytes(serialization.Encoding.PEM)
    leaf_bytes = leaf_cert.public_bytes(serialization.Encoding.PEM)
    key_bytes = leaf_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )

    ca_pem.write_bytes(ca_bytes)
    server_pem.write_bytes(leaf_bytes + ca_bytes)
    server_key_path.write_bytes(key_bytes)
    return ca_pem, server_pem, server_key_path


@dataclass
class InjectedFault:
    endpoint_prefix: str
    status_code: int
    method: str | None = None
    remaining: int = 1
    error_body: dict[str, Any] | None = None


class FakeDriveState:
    """Thread-safe in-memory Google Drive REST v3 & OAuth2 state."""

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.files: dict[str, dict[str, Any]] = {}
        self.permissions: dict[str, list[dict[str, Any]]] = {}
        self.resumable_sessions: dict[str, dict[str, Any]] = {}
        self.requests: list[dict[str, Any]] = []
        self.oauth_calls: list[dict[str, Any]] = []
        self.forbidden_calls: list[dict[str, Any]] = []
        self.permission_email_violations: list[dict[str, Any]] = []
        self.faults: list[InjectedFault] = []
        self.expired_tokens: set[str] = set()
        self.valid_tokens: set[str] = {"fake_access_token_initial"}
        self.fail_token_refresh: bool = False
        self.token_counter: int = 1
        self._id_counter: int = 0

    def _next_id(self, prefix: str = "file") -> str:
        self._id_counter += 1
        return f"{prefix}_{self._id_counter:04d}_{uuid.uuid4().hex[:6]}"

    def inject_error(
        self,
        endpoint_prefix: str,
        status_code: int,
        *,
        method: str | None = None,
        count: int = 1,
        error_body: dict[str, Any] | None = None,
    ) -> None:
        with self.lock:
            self.faults.append(
                InjectedFault(
                    endpoint_prefix=endpoint_prefix,
                    status_code=status_code,
                    method=method.upper() if method else None,
                    remaining=count,
                    error_body=error_body,
                )
            )

    def _pop_fault(self, method: str, path: str) -> InjectedFault | None:
        with self.lock:
            for idx, fault in enumerate(self.faults):
                if fault.method and fault.method != method.upper():
                    continue
                if path.startswith(fault.endpoint_prefix):
                    fault.remaining -= 1
                    if fault.remaining <= 0:
                        self.faults.pop(idx)
                    return fault
        return None

    def seed_folder(
        self,
        name: str,
        *,
        parent_id: str = "root",
        folder_id: str | None = None,
        owner_email: str = "master-drive@example.com",
        owner_me: bool = True,
    ) -> str:
        with self.lock:
            fid = folder_id or self._next_id("fld")
            self.files[fid] = {
                "id": fid,
                "name": name,
                "mimeType": FOLDER_MIME,
                "parents": [parent_id],
                "trashed": False,
                "owners": [{"emailAddress": owner_email, "me": owner_me}],
                "capabilities": {
                    "canMoveItemWithinDrive": True,
                    "canRename": True,
                    "canDelete": owner_me,
                    "canTrash": owner_me,
                },
                "md5Checksum": "",
                "modifiedTime": _rfc3339_now(),
                "size": "0",
                "content": b"",
            }
            self.permissions.setdefault(fid, [])
            return fid

    def seed_file(
        self,
        name: str,
        content: bytes,
        *,
        parent_id: str = "root",
        file_id: str | None = None,
        owner_email: str = "worker-sub1@example.com",
        owner_me: bool = False,
        can_delete: bool = False,
        can_trash: bool = False,
        mime_type: str = "application/zip",
        modified_time: str | None = None,
    ) -> str:
        with self.lock:
            fid = file_id or self._next_id("fil")
            self.files[fid] = {
                "id": fid,
                "name": name,
                "mimeType": mime_type,
                "parents": [parent_id],
                "trashed": False,
                "owners": [{"emailAddress": owner_email, "me": owner_me}],
                "capabilities": {
                    "canMoveItemWithinDrive": True,
                    "canRename": True,
                    "canDelete": can_delete,
                    "canTrash": can_trash,
                },
                "md5Checksum": hashlib.md5(content).hexdigest(),
                "modifiedTime": modified_time or _rfc3339_now(),
                "size": str(len(content)),
                "content": bytes(content),
            }
            return fid

    def ensure_path(self, parts: list[str]) -> str:
        with self.lock:
            cur = "root"
            for part in parts:
                if not part:
                    continue
                found = None
                for f in self.files.values():
                    if (
                        not f["trashed"]
                        and f["mimeType"] == FOLDER_MIME
                        and f["name"] == part
                        and cur in f["parents"]
                    ):
                        found = f["id"]
                        break
                if found is None:
                    found = self.seed_folder(part, parent_id=cur)
                cur = found
            return cur

    def resolve_path(self, path_str: str) -> dict[str, Any] | None:
        cleaned = path_str.split(":", 1)[-1].strip("/")
        if not cleaned:
            return {
                "id": "root",
                "name": "root",
                "mimeType": FOLDER_MIME,
                "parents": [],
                "trashed": False,
                "content": b"",
            }
        parts = [p for p in cleaned.split("/") if p]
        with self.lock:
            cur_id = "root"
            cur_obj: dict[str, Any] | None = None
            for part in parts:
                cur_obj = None
                for f in self.files.values():
                    if not f["trashed"] and f["name"] == part and cur_id in f["parents"]:
                        cur_obj = f
                        cur_id = f["id"]
                        break
                if cur_obj is None:
                    return None
            return cur_obj

    def list_children(self, folder_id: str) -> list[dict[str, Any]]:
        with self.lock:
            return [
                dict(f)
                for f in self.files.values()
                if not f["trashed"] and folder_id in f["parents"]
            ]

    def get_file(self, file_id: str) -> dict[str, Any] | None:
        with self.lock:
            f = self.files.get(file_id)
            return dict(f) if f is not None else None

    def set_file_parents(self, file_id: str, parents: list[str]) -> None:
        with self.lock:
            self.files[file_id]["parents"] = list(parents)

    def public_metadata(self, f: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": f["id"],
            "name": f["name"],
            "mimeType": f["mimeType"],
            "parents": list(f["parents"]),
            "trashed": f["trashed"],
            "owners": list(f["owners"]),
            "capabilities": dict(f["capabilities"]),
            "md5Checksum": f["md5Checksum"],
            "modifiedTime": f["modifiedTime"],
            "size": f["size"],
        }

    def assert_no_file_deletes_or_trash(self) -> None:
        with self.lock:
            assert not self.forbidden_calls, (
                f"Forbidden Drive delete/trash calls detected: {self.forbidden_calls}"
            )

    def assert_all_permissions_silent(self) -> None:
        with self.lock:
            assert not self.permission_email_violations, (
                f"Permissions created without sendNotificationEmail=false: "
                f"{self.permission_email_violations}"
            )


def _split_and_terms(q: str) -> list[str]:
    terms: list[str] = []
    buf: list[str] = []
    in_quote = False
    i = 0
    while i < len(q):
        ch = q[i]
        if ch == "'" and (i == 0 or q[i - 1] != "\\"):
            in_quote = not in_quote
            buf.append(ch)
            i += 1
            continue
        if not in_quote and q[i : i + 5].lower() == " and ":
            terms.append("".join(buf).strip())
            buf.clear()
            i += 5
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        terms.append(tail)
    return terms


def _matches_drive_query(item: dict[str, Any], q: str) -> bool:
    if not q.strip():
        return not item["trashed"]
    for raw_term in _split_and_terms(q):
        term = raw_term.strip()
        while term.startswith("(") and term.endswith(")"):
            term = term[1:-1].strip()
        m_parents = re.match(r"^'([^']+)'\s+in\s+parents$", term)
        if m_parents:
            if m_parents.group(1) not in item["parents"]:
                return False
            continue
        m_eq = re.match(r"^(name|mimeType)\s*(=|!=)\s*'([^']*)'$", term)
        if m_eq:
            field_name, op, val = m_eq.groups()
            actual = item.get(field_name, "")
            if op == "=" and actual != val:
                return False
            if op == "!=" and actual == val:
                return False
            continue
        m_trashed = re.match(r"^trashed\s*=\s*(true|false)$", term, re.IGNORECASE)
        if m_trashed:
            want = m_trashed.group(1).lower() == "true"
            if bool(item.get("trashed", False)) != want:
                return False
            continue
    return True


def _parse_multipart_related(content_type: str, body: bytes) -> tuple[dict[str, Any], bytes]:
    m = re.search(r'boundary="?([^";\s]+)"?', content_type)
    if not m:
        raise ValueError("Missing multipart boundary")
    boundary = m.group(1).encode("ascii")
    delimiter = b"--" + boundary
    parts = body.split(delimiter)
    meta: dict[str, Any] = {}
    media = b""
    for raw_part in parts[1:]:
        if not raw_part or raw_part.startswith(b"--"):
            continue
        if raw_part.startswith(b"\r\n"):
            part = raw_part[2:]
        elif raw_part.startswith(b"\n"):
            part = raw_part[1:]
        else:
            part = raw_part

        if part.endswith(b"\r\n"):
            part = part[:-2]
        elif part.endswith(b"\n"):
            part = part[:-1]

        sep_idx = part.find(b"\r\n\r\n")
        sep_len = 4
        if sep_idx == -1:
            sep_idx = part.find(b"\n\n")
            sep_len = 2
        if sep_idx == -1:
            continue
        headers_raw = part[:sep_idx].decode("utf-8", errors="replace")
        payload = part[sep_idx + sep_len :]
        if "application/json" in headers_raw.lower() or (not meta and payload.lstrip().startswith(b"{")):
            meta = json.loads(payload.decode("utf-8"))
        else:
            media = payload
    return meta, media


class _FakeDriveDispatcher:
    def __init__(self, state: FakeDriveState) -> None:
        self.state = state

    def dispatch(
        self,
        method: str,
        raw_target: str,
        headers: dict[str, str],
        body: bytes,
        *,
        via_tls: bool,
    ) -> tuple[int, dict[str, str], bytes]:
        parsed = urllib.parse.urlsplit(raw_target)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        headers_lower = {k.lower(): v for k, v in headers.items()}

        body_json: Any = None
        if body:
            ctype = headers_lower.get("content-type", "").lower()
            if "application/json" in ctype or (
                method.upper() in ("PATCH", "POST", "PUT") and body.lstrip().startswith(b"{")
            ):
                try:
                    body_json = json.loads(body.decode("utf-8"))
                except Exception:
                    body_json = None

        with self.state.lock:
            self.state.requests.append(
                {
                    "method": method.upper(),
                    "path": path,
                    "query": parsed.query,
                    "headers": dict(headers_lower),
                    "body_json": body_json,
                    "timestamp": time.time(),
                    "via_tls": via_tls,
                }
            )

        if path == "/_health":
            return self._json_resp(200, {"ok": True})

        # Check injected faults first (skip health)
        fault = self.state._pop_fault(method, path)
        if fault is not None:
            payload = fault.error_body or {
                "error": {
                    "code": fault.status_code,
                    "message": f"Injected {fault.status_code} on {method} {path}",
                }
            }
            return self._json_resp(fault.status_code, payload)

        # OAuth2 token endpoint
        if path in ("/oauth2/token", "/token") and method.upper() == "POST":
            return self._handle_oauth_token(headers_lower, body, body_json)

        # Internal rclone RPC endpoints
        if path.startswith("/_rclone/"):
            return self._handle_rclone_rpc(method, path, query, body_json)

        # Auth header validation for Drive v3 APIs if Bearer token is marked expired
        if path.startswith("/drive/v3/") or path.startswith("/upload/drive/v3/"):
            auth_hdr = headers_lower.get("authorization", "")
            if auth_hdr.startswith("Bearer "):
                tok = auth_hdr[7:].strip()
                with self.state.lock:
                    if tok in self.state.expired_tokens:
                        return self._json_resp(
                            401,
                            {"error": {"code": 401, "message": "Invalid Credentials"}},
                        )

        # Drive v3 about endpoint
        if path == "/drive/v3/about" and method.upper() == "GET":
            return self._json_resp(
                200,
                {
                    "user": {
                        "emailAddress": "master@example.com",
                        "displayName": "Master",
                        "permissionId": "perm_master",
                    }
                },
            )

        # Drive v3 files endpoints
        if path == "/drive/v3/files":
            if method.upper() == "GET":
                return self._handle_list_files(query)
            if method.upper() == "POST":
                return self._handle_create_metadata(body_json or {})

        if path == "/upload/drive/v3/files":
            if method.upper() in ("POST", "PUT"):
                return self._handle_upload(method.upper(), query, headers_lower, body)

        m_perm_item = re.match(r"^/drive/v3/files/([^/]+)/permissions/([^/]+)$", path)
        if m_perm_item:
            folder_id, perm_id = m_perm_item.groups()
            if method.upper() == "DELETE":
                return self._handle_delete_permission(folder_id, perm_id)

        m_perms = re.match(r"^/drive/v3/files/([^/]+)/permissions$", path)
        if m_perms:
            folder_id = m_perms.group(1)
            if method.upper() == "GET":
                return self._handle_list_permissions(folder_id)
            if method.upper() == "POST":
                return self._handle_create_permission(folder_id, query, body_json or {})

        m_file = re.match(r"^/drive/v3/files/([^/]+)$", path)
        if m_file:
            file_id = m_file.group(1)
            if method.upper() == "GET":
                return self._handle_get_file(file_id, query)
            if method.upper() == "PATCH":
                return self._handle_patch_file(file_id, query, body_json or {})
            if method.upper() == "DELETE":
                with self.state.lock:
                    self.state.forbidden_calls.append(
                        {"method": "DELETE", "path": path, "file_id": file_id}
                    )
                return self._json_resp(
                    403,
                    {"error": {"code": 403, "message": "Forbidden: file delete is strictly prohibited"}},
                )

        return self._json_resp(404, {"error": {"code": 404, "message": f"Unknown route: {method} {path}"}})

    def _json_resp(
        self,
        status: int,
        data: Any,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        hdrs = {"Content-Type": "application/json; charset=utf-8"}
        if extra_headers:
            hdrs.update(extra_headers)
        return status, hdrs, raw

    def _handle_oauth_token(
        self,
        headers_lower: dict[str, str],
        body: bytes,
        body_json: Any,
    ) -> tuple[int, dict[str, str], bytes]:
        params: dict[str, str] = {}
        if isinstance(body_json, dict):
            params = {str(k): str(v) for k, v in body_json.items()}
        elif body:
            parsed = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"))
            params = {k: v[0] for k, v in parsed.items() if v}

        with self.state.lock:
            self.state.oauth_calls.append({"params": params, "timestamp": time.time()})
            if self.state.fail_token_refresh:
                return self._json_resp(
                    400,
                    {"error": "invalid_grant", "error_description": "Token has been expired or revoked."},
                )
            self.state.token_counter += 1
            new_tok = f"fake_access_token_{self.state.token_counter}"
            self.state.valid_tokens.add(new_tok)
        return self._json_resp(
            200,
            {
                "access_token": new_tok,
                "expires_in": 3600,
                "token_type": "Bearer",
                "scope": "https://www.googleapis.com/auth/drive",
            },
        )

    def _handle_list_files(self, query: dict[str, list[str]]) -> tuple[int, dict[str, str], bytes]:
        q = query.get("q", [""])[0]
        page_size = int(query.get("pageSize", ["100"])[0] or "100")
        page_token = query.get("pageToken", [""])[0]
        offset = int(page_token) if page_token.isdigit() else 0

        with self.state.lock:
            matched = [
                self.state.public_metadata(f)
                for f in self.state.files.values()
                if _matches_drive_query(f, q)
            ]
        matched.sort(key=lambda x: (x["modifiedTime"], x["id"]))
        page = matched[offset : offset + page_size]
        resp: dict[str, Any] = {"files": page}
        if offset + page_size < len(matched):
            resp["nextPageToken"] = str(offset + page_size)
        return self._json_resp(200, resp)

    def _handle_get_file(
        self, file_id: str, query: dict[str, list[str]]
    ) -> tuple[int, dict[str, str], bytes]:
        with self.state.lock:
            f = self.state.files.get(file_id)
            if f is None:
                return self._json_resp(404, {"error": {"code": 404, "message": "File not found"}})
            if query.get("alt", [""])[0] == "media":
                return 200, {"Content-Type": f["mimeType"] or "application/octet-stream"}, bytes(f["content"])
            return self._json_resp(200, self.state.public_metadata(f))

    def _handle_create_metadata(self, meta: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
        name = meta.get("name", "untitled")
        mime_type = meta.get("mimeType", FOLDER_MIME)
        parents = meta.get("parents") or ["root"]
        if mime_type == FOLDER_MIME:
            fid = self.state.seed_folder(name, parent_id=parents[0])
        else:
            fid = self.state.seed_file(
                name,
                b"",
                parent_id=parents[0],
                mime_type=mime_type,
                owner_email="master-drive@example.com",
                owner_me=True,
                can_delete=True,
                can_trash=True,
            )
        return self._json_resp(200, self.state.public_metadata(self.state.files[fid]))

    def _handle_upload(
        self,
        method: str,
        query: dict[str, list[str]],
        headers_lower: dict[str, str],
        body: bytes,
    ) -> tuple[int, dict[str, str], bytes]:
        upload_type = query.get("uploadType", ["multipart"])[0]
        if upload_type == "resumable":
            upload_id = query.get("upload_id", [""])[0]
            if method == "POST" and not upload_id:
                meta = json.loads(body.decode("utf-8")) if body else {}
                sid = uuid.uuid4().hex
                with self.state.lock:
                    self.state.resumable_sessions[sid] = {"meta": meta, "buf": bytearray()}
                loc = f"https://upload.googleapis.com/upload/drive/v3/files?uploadType=resumable&upload_id={sid}"
                return 200, {"Location": loc, "Content-Type": "application/json"}, b"{}"
            with self.state.lock:
                sess = self.state.resumable_sessions.pop(upload_id, None)
            if sess is None:
                return self._json_resp(404, {"error": {"code": 404, "message": "Invalid upload_id"}})
            meta = sess["meta"]
            media = body
        elif upload_type == "media":
            meta = {"name": query.get("name", ["upload.bin"])[0]}
            media = body
        else:
            ctype = headers_lower.get("content-type", "")
            meta, media = _parse_multipart_related(ctype, body)

        name = meta.get("name", "upload.bin")
        parents = meta.get("parents") or ["root"]
        mime_type = meta.get("mimeType", "application/zip")
        fid = self.state.seed_file(
            name,
            media,
            parent_id=parents[0],
            mime_type=mime_type,
            owner_email="master-drive@example.com",
            owner_me=True,
            can_delete=True,
            can_trash=True,
        )
        return self._json_resp(200, self.state.public_metadata(self.state.files[fid]))

    def _handle_patch_file(
        self,
        file_id: str,
        query: dict[str, list[str]],
        body_json: dict[str, Any],
    ) -> tuple[int, dict[str, str], bytes]:
        if body_json.get("trashed") is True:
            with self.state.lock:
                self.state.forbidden_calls.append(
                    {"method": "PATCH", "path": f"/drive/v3/files/{file_id}", "trashed": True}
                )
            return self._json_resp(
                403,
                {"error": {"code": 403, "message": "Forbidden: trashing files is strictly prohibited"}},
            )
        with self.state.lock:
            f = self.state.files.get(file_id)
            if f is None:
                return self._json_resp(404, {"error": {"code": 404, "message": "File not found"}})

            add_parents = [p for p in query.get("addParents", [""])[0].split(",") if p]
            remove_parents = [p for p in query.get("removeParents", [""])[0].split(",") if p]
            for pid in add_parents:
                if pid not in self.state.files and pid != "root":
                    return self._json_resp(
                        404,
                        {"error": {"code": 404, "message": f"Parent folder not found: {pid}"}},
                    )
            parents = [p for p in f["parents"] if p not in remove_parents]
            for pid in add_parents:
                if pid not in parents:
                    parents.append(pid)
            f["parents"] = parents
            if "name" in body_json and isinstance(body_json["name"], str):
                f["name"] = body_json["name"]
            f["modifiedTime"] = _rfc3339_now()
            return self._json_resp(200, self.state.public_metadata(f))

    def _handle_list_permissions(self, folder_id: str) -> tuple[int, dict[str, str], bytes]:
        with self.state.lock:
            if folder_id not in self.state.files:
                return self._json_resp(404, {"error": {"code": 404, "message": "Folder not found"}})
            perms = list(self.state.permissions.get(folder_id, []))
        return self._json_resp(200, {"permissions": perms})

    def _handle_create_permission(
        self,
        folder_id: str,
        query: dict[str, list[str]],
        body_json: dict[str, Any],
    ) -> tuple[int, dict[str, str], bytes]:
        send_email = query.get("sendNotificationEmail", [None])[0]
        if send_email != "false":
            with self.state.lock:
                self.state.permission_email_violations.append(
                    {"folder_id": folder_id, "sendNotificationEmail": send_email, "body": body_json}
                )
        with self.state.lock:
            if folder_id not in self.state.files:
                return self._json_resp(404, {"error": {"code": 404, "message": "Folder not found"}})
            perm = {
                "id": f"perm_{uuid.uuid4().hex[:8]}",
                "type": body_json.get("type", "user"),
                "role": body_json.get("role", "writer"),
                "emailAddress": body_json.get("emailAddress", ""),
            }
            self.state.permissions.setdefault(folder_id, []).append(perm)
        return self._json_resp(200, perm)

    def _handle_delete_permission(
        self, folder_id: str, perm_id: str
    ) -> tuple[int, dict[str, str], bytes]:
        with self.state.lock:
            perms = self.state.permissions.get(folder_id, [])
            remaining = [p for p in perms if p["id"] != perm_id]
            if len(remaining) == len(perms):
                return self._json_resp(404, {"error": {"code": 404, "message": "Permission not found"}})
            self.state.permissions[folder_id] = remaining
        return 204, {}, b""

    def _handle_rclone_rpc(
        self,
        method: str,
        path: str,
        query: dict[str, list[str]],
        body_json: Any,
    ) -> tuple[int, dict[str, str], bytes]:
        if path == "/_rclone/check_token" and method.upper() == "POST":
            tok = str((body_json or {}).get("access_token", "") or "").strip()
            with self.state.lock:
                is_expired = (not tok) or (tok in self.state.expired_tokens)
            return self._json_resp(200, {"expired": is_expired})
        if path == "/_rclone/about":
            return self._json_resp(
                200,
                {
                    "total": 5497558138880,
                    "used": 1024,
                    "trashed": 0,
                    "free": 5497558137856,
                },
            )
        if path == "/_rclone/mkdir" and method.upper() == "POST":
            target = (body_json or {}).get("path", "")
            parts = [p for p in target.split(":", 1)[-1].strip("/").split("/") if p]
            fid = self.state.ensure_path(parts)
            return self._json_resp(200, {"id": fid})

        if path == "/_rclone/ls":
            target = query.get("path", [""])[0]
            dirs_only = query.get("dirs_only", ["0"])[0] == "1"
            files_only = query.get("files_only", ["0"])[0] == "1"
            recursive = query.get("recursive", ["0"])[0] == "1"
            folder = self.state.resolve_path(target)
            if folder is None:
                return self._json_resp(404, {"error": "directory not found"})
            items: list[dict[str, Any]] = []
            self._walk_rclone(folder["id"], "", recursive, dirs_only, files_only, items)
            return self._json_resp(200, {"items": items})

        if path == "/_rclone/upload" and method.upper() == "POST":
            target = (body_json or {}).get("path", "")
            data = base64.b64decode((body_json or {}).get("data_b64", ""))
            cleaned = target.split(":", 1)[-1].strip("/")
            parts = [p for p in cleaned.split("/") if p]
            if not parts:
                return self._json_resp(400, {"error": "empty remote path"})
            parent_id = self.state.ensure_path(parts[:-1])
            fname = parts[-1]
            with self.state.lock:
                existing = None
                for f in self.state.files.values():
                    if not f["trashed"] and f["name"] == fname and parent_id in f["parents"]:
                        existing = f
                        break
                if existing is not None:
                    existing["content"] = data
                    existing["size"] = str(len(data))
                    existing["md5Checksum"] = hashlib.md5(data).hexdigest()
                    existing["modifiedTime"] = _rfc3339_now()
                    fid = existing["id"]
                else:
                    fid = self.state.seed_file(
                        fname,
                        data,
                        parent_id=parent_id,
                        owner_email="master-drive@example.com",
                        owner_me=True,
                        can_delete=True,
                        can_trash=True,
                    )
            return self._json_resp(200, {"id": fid, "size": len(data)})

        if path == "/_rclone/download":
            target = query.get("path", [""])[0]
            obj = self.state.resolve_path(target)
            if obj is None or obj["mimeType"] == FOLDER_MIME:
                return self._json_resp(404, {"error": "file not found"})
            return 200, {"Content-Type": "application/octet-stream"}, bytes(obj["content"])

        if path == "/_rclone/moveto" and method.upper() == "POST":
            src = (body_json or {}).get("src", "")
            dst = (body_json or {}).get("dst", "")
            obj = self.state.resolve_path(src)
            if obj is None or obj["mimeType"] == FOLDER_MIME:
                return self._json_resp(404, {"error": "source file not found"})
            dst_parts = [p for p in dst.split(":", 1)[-1].strip("/").split("/") if p]
            if not dst_parts:
                return self._json_resp(400, {"error": "invalid dst"})
            dst_parent = self.state.ensure_path(dst_parts[:-1])
            with self.state.lock:
                self.state.files[obj["id"]]["parents"] = [dst_parent]
                self.state.files[obj["id"]]["name"] = dst_parts[-1]
                self.state.files[obj["id"]]["modifiedTime"] = _rfc3339_now()
            return self._json_resp(200, {"id": obj["id"]})

        return self._json_resp(404, {"error": "unknown rclone rpc"})

    def _walk_rclone(
        self,
        folder_id: str,
        prefix: str,
        recursive: bool,
        dirs_only: bool,
        files_only: bool,
        out: list[dict[str, Any]],
    ) -> None:
        for f in self.state.list_children(folder_id):
            is_dir = f["mimeType"] == FOLDER_MIME
            rel_path = f"{prefix}/{f['name']}" if prefix else f["name"]
            if not (dirs_only and not is_dir) and not (files_only and is_dir):
                item: dict[str, Any] = {
                    "ID": f["id"],
                    "OrigID": f["id"],
                    "Name": f["name"],
                    "Path": rel_path,
                    "Size": -1 if is_dir else int(f["size"]),
                    "ModTime": f["modifiedTime"],
                    "MimeType": f["mimeType"],
                    "IsDir": is_dir,
                    "IsBucket": False,
                }
                if not is_dir and f["md5Checksum"]:
                    item["Hashes"] = {"md5": f["md5Checksum"]}
                out.append(item)
            if is_dir and recursive:
                self._walk_rclone(f["id"], rel_path, recursive, dirs_only, files_only, out)


def _read_http_message(rfile: Any) -> tuple[str, dict[str, str], bytes] | None:
    request_line = rfile.readline()
    if not request_line:
        return None
    line_str = request_line.decode("latin-1").strip()
    if not line_str:
        return None
    headers: dict[str, str] = {}
    while True:
        hdr_line = rfile.readline()
        if not hdr_line or hdr_line in (b"\r\n", b"\n"):
            break
        decoded = hdr_line.decode("latin-1").rstrip("\r\n")
        if ":" in decoded:
            k, v = decoded.split(":", 1)
            headers[k.strip()] = v.strip()

    headers_lower = {k.lower(): v for k, v in headers.items()}
    body = b""
    if "chunked" in headers_lower.get("transfer-encoding", "").lower():
        chunks: list[bytes] = []
        while True:
            size_line = rfile.readline().decode("latin-1").strip()
            if not size_line:
                break
            chunk_len = int(size_line.split(";", 1)[0], 16)
            if chunk_len == 0:
                while True:
                    trailer = rfile.readline()
                    if not trailer or trailer in (b"\r\n", b"\n"):
                        break
                break
            chunks.append(rfile.read(chunk_len))
            rfile.read(2)  # trailing CRLF
        body = b"".join(chunks)
    elif "content-length" in headers_lower:
        length = int(headers_lower["content-length"] or "0")
        if length > 0:
            body = rfile.read(length)

    return line_str, headers, body


class FakeDriveServer:
    """Managed background HTTP + CONNECT/TLS MITM server for Drive REST v3 & OAuth2."""

    def __init__(self, server_pem: Path, server_key: Path, ca_pem: Path) -> None:
        self.state = FakeDriveState()
        self.ca_pem = Path(ca_pem)
        self.dispatcher = _FakeDriveDispatcher(self.state)
        self.ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ssl_ctx.load_cert_chain(certfile=str(server_pem), keyfile=str(server_key))

        dispatcher = self.dispatcher
        ssl_ctx = self.ssl_ctx

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _handle_plain(self, method: str) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(length) if length > 0 else b""
                hdr_dict = {k: v for k, v in self.headers.items()}
                status, resp_hdrs, resp_body = dispatcher.dispatch(
                    method, self.path, hdr_dict, body, via_tls=False
                )
                self.send_response(status)
                for k, v in resp_hdrs.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(resp_body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if resp_body:
                    self.wfile.write(resp_body)

            def do_GET(self) -> None:
                self._handle_plain("GET")

            def do_POST(self) -> None:
                self._handle_plain("POST")

            def do_PATCH(self) -> None:
                self._handle_plain("PATCH")

            def do_PUT(self) -> None:
                self._handle_plain("PUT")

            def do_DELETE(self) -> None:
                self._handle_plain("DELETE")

            def do_CONNECT(self) -> None:
                self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                self.wfile.flush()
                tls_sock = ssl_ctx.wrap_socket(self.connection, server_side=True)
                try:
                    rfile = tls_sock.makefile("rb")
                    wfile = tls_sock.makefile("wb")
                    while True:
                        msg = _read_http_message(rfile)
                        if msg is None:
                            break
                        req_line, hdrs, body = msg
                        parts = req_line.split(" ")
                        if len(parts) < 2:
                            break
                        method, target = parts[0], parts[1]
                        status, resp_hdrs, resp_body = dispatcher.dispatch(
                            method, target, hdrs, body, via_tls=True
                        )
                        try:
                            reason = HTTPStatus(status).phrase
                        except ValueError:
                            reason = "Status"
                        lines = [f"HTTP/1.1 {status} {reason}\r\n"]
                        for k, v in resp_hdrs.items():
                            lines.append(f"{k}: {v}\r\n")
                        lines.append(f"Content-Length: {len(resp_body)}\r\n")
                        lines.append("Connection: close\r\n\r\n")
                        wfile.write("".join(lines).encode("latin-1"))
                        if resp_body:
                            wfile.write(resp_body)
                        wfile.flush()
                        break
                except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, ssl.SSLError):
                    pass
                except OSError as exc:
                    if getattr(exc, "winerror", None) not in (10038, 10053, 10054, 10057, 10058):
                        raise
                finally:
                    try:
                        tls_sock.close()
                    except Exception:
                        pass

        class _Server(ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = True

            def handle_error(self, request: Any, client_address: Any) -> None:
                exc = sys.exc_info()[1]
                if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, ssl.SSLError)):
                    return
                if isinstance(exc, OSError) and getattr(exc, "winerror", None) in (10038, 10053, 10054, 10057, 10058):
                    return
                super().handle_error(request, client_address)

        self._httpd = _Server(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def proxy_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> "FakeDriveServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=3.0)
