"""Unit tests for antigravity_chrome_sync.proxy_env."""

from __future__ import annotations

import ipaddress
import os
import socket
import ssl
import struct
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from antigravity_chrome_sync.proxy_env import (
    DEFAULT_NO_PROXY,
    DEFAULT_PROXY_URL,
    BypassLocalProxyHandler,
    build_proxy_env,
    build_urllib_opener,
    build_urllib_proxy_handler,
    detect_env_proxy,
    detect_system_proxy,
    probe_google_connectivity,
)


def test_default_proxy_env_is_direct_by_default() -> None:
    assert DEFAULT_PROXY_URL == ""
    base = {"PATH": "C:\\Windows", "UNRELATED": "keep-me"}
    env = build_proxy_env(base_env=base)

    for key in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        assert key not in env
    assert env["NO_PROXY"] == DEFAULT_NO_PROXY
    assert env["no_proxy"] == DEFAULT_NO_PROXY
    assert env["UNRELATED"] == "keep-me"
    assert base == {"PATH": "C:\\Windows", "UNRELATED": "keep-me"}


def test_detect_env_proxy_precedence() -> None:
    assert detect_env_proxy({}) == ""
    assert detect_env_proxy({"HTTPS_PROXY": "socks5://127.0.0.1:7890"}) == ""
    assert detect_env_proxy({"HTTPS_PROXY": "socks5://127.0.0.1:7890", "HTTP_PROXY": "http://127.0.0.1:7890"}) == "http://127.0.0.1:7890"
    assert detect_env_proxy({"http_proxy": "http://127.0.0.1:1080"}) == "http://127.0.0.1:1080"
    assert (
        detect_env_proxy({"HTTP_PROXY": "http://127.0.0.1:1080", "HTTPS_PROXY": "http://127.0.0.1:7890"})
        == "http://127.0.0.1:7890"
    )
    assert (
        detect_env_proxy({"HTTPS_PROXY": "http://127.0.0.1:7890", "ACSYNC_PROXY_URL": "http://127.0.0.1:9000"})
        == "http://127.0.0.1:9000"
    )


def test_detect_system_proxy_os_registry_and_socks5_fallback() -> None:
    # 1. Explicit HTTP(S) env var wins first
    assert (
        detect_system_proxy(
            {"HTTPS_PROXY": "http://127.0.0.1:8888", "ALL_PROXY": "socks5://127.0.0.1:7890"},
            system_proxies={"https": "http://127.0.0.1:7890"},
        )
        == "http://127.0.0.1:8888"
    )

    # 2. OS system proxy (Windows Registry / macOS sysconf) wins over socks5:// env and normalizes bare host:port
    assert (
        detect_system_proxy(
            {"HTTPS_PROXY": "socks5://127.0.0.1:7890"},
            system_proxies={"http": "127.0.0.1:7890", "https": "http://127.0.0.1:7890"},
        )
        == "http://127.0.0.1:7890"
    )
    assert (
        detect_system_proxy({}, system_proxies={"https": "127.0.0.1:7897"})
        == "http://127.0.0.1:7897"
    )
    assert (
        detect_system_proxy({}, system_proxies={"socks": "socks://127.0.0.1:10808"})
        == "socks5://127.0.0.1:10808"
    )

    # 3. Falls back to socks5 / socks5h in environment when OS system proxy is absent
    assert (
        detect_system_proxy({"ALL_PROXY": "socks5://127.0.0.1:7890"}, system_proxies={})
        == "socks5://127.0.0.1:7890"
    )
    assert detect_system_proxy({}, system_proxies={}) == ""


def test_probe_google_connectivity_three_stage_order() -> None:
    # Stage 1: Direct connection works -> uses direct ("") even if system proxy exists!
    res_direct = probe_google_connectivity(
        env={},
        system_proxies={"https": "http://127.0.0.1:7890"},
        reachability_fn=lambda proxy, _t: proxy == "",
    )
    assert res_direct["reachable"] is True
    assert res_direct["mode"] == "direct"
    assert res_direct["proxy_url"] == ""

    # Stage 2: Direct fails -> detects & verifies system proxy
    res_sys = probe_google_connectivity(
        env={},
        system_proxies={"https": "http://127.0.0.1:7890"},
        reachability_fn=lambda proxy, _t: proxy == "http://127.0.0.1:7890",
    )
    assert res_sys["reachable"] is True
    assert res_sys["mode"] == "system_proxy"
    assert res_sys["proxy_url"] == "http://127.0.0.1:7890"

    # Stage 3: Neither direct nor system proxy works -> prompts that proxy is required
    res_req = probe_google_connectivity(
        env={},
        system_proxies={},
        reachability_fn=lambda _p, _t: False,
    )
    assert res_req["reachable"] is False
    assert res_req["mode"] == "proxy_required"
    assert "必须先" in res_req["message"]


def test_strips_all_proxy_case_variants() -> None:
    base = {
        "ALL_PROXY": "socks5://127.0.0.1:7891",
        "all_proxy": "socks5://127.0.0.1:7891",
        "All_Proxy": "socks5://127.0.0.1:1080",
        "OTHER": "1",
    }
    snapshot = dict(base)
    env = build_proxy_env(base_env=base, proxy_url="http://127.0.0.1:7890")

    assert not any(k.lower() == "all_proxy" for k in env)
    assert env["HTTP_PROXY"] == "http://127.0.0.1:7890"
    assert env["HTTPS_PROXY"] == "http://127.0.0.1:7890"
    assert env["OTHER"] == "1"
    assert base == snapshot


def test_custom_proxy_url_overrides_stale_proxy() -> None:
    base = {
        "HTTP_PROXY": "http://10.0.0.1:3128",
        "Http_Proxy": "http://10.0.0.2:3128",
        "HTTPS_PROXY": "http://10.0.0.1:3128",
        "No_Proxy": "example.com",
    }
    env = build_proxy_env(base_env=base, proxy_url="http://127.0.0.1:8888")

    assert env["HTTP_PROXY"] == "http://127.0.0.1:8888"
    assert env["http_proxy"] == "http://127.0.0.1:8888"
    assert env["HTTPS_PROXY"] == "http://127.0.0.1:8888"
    assert env["https_proxy"] == "http://127.0.0.1:8888"
    assert env["NO_PROXY"] == DEFAULT_NO_PROXY
    assert env["no_proxy"] == DEFAULT_NO_PROXY
    assert "Http_Proxy" not in env
    assert "No_Proxy" not in env


@pytest.mark.parametrize("disabled_url", ["", "   ", None])
def test_empty_or_none_proxy_url_disables_proxy(disabled_url: str | None) -> None:
    base = {
        "HTTP_PROXY": "http://127.0.0.1:7890",
        "http_proxy": "http://127.0.0.1:7890",
        "HTTPS_PROXY": "http://127.0.0.1:7890",
        "https_proxy": "http://127.0.0.1:7890",
        "ALL_PROXY": "socks5://127.0.0.1:7891",
        "all_proxy": "socks5://127.0.0.1:7891",
        "KEEP": "yes",
    }
    env = build_proxy_env(base_env=base, proxy_url=disabled_url)

    for key in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        assert key not in env
    assert env["NO_PROXY"] == DEFAULT_NO_PROXY
    assert env["no_proxy"] == DEFAULT_NO_PROXY
    assert env["KEEP"] == "yes"


def test_base_env_none_reads_and_preserves_os_environ(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ALL_PROXY", "socks5://127.0.0.1:9999")
    monkeypatch.setenv("HTTP_PROXY", "http://stale.invalid:1234")
    monkeypatch.setenv("MY_CUSTOM_TEST_VAR", "abc")

    env = build_proxy_env()
    assert "ALL_PROXY" not in env
    assert "HTTP_PROXY" not in env
    assert env["MY_CUSTOM_TEST_VAR"] == "abc"
    # os.environ must not be mutated
    assert os.environ["ALL_PROXY"] == "socks5://127.0.0.1:9999"
    assert os.environ["HTTP_PROXY"] == "http://stale.invalid:1234"


def test_build_urllib_proxy_handler_enabled_and_disabled() -> None:
    enabled = build_urllib_proxy_handler("http://127.0.0.1:7890")
    assert isinstance(enabled, BypassLocalProxyHandler)
    assert enabled.proxies == {
        "http": "http://127.0.0.1:7890",
        "https": "http://127.0.0.1:7890",
    }

    disabled_empty = build_urllib_proxy_handler("")
    assert isinstance(disabled_empty, BypassLocalProxyHandler)
    assert disabled_empty.proxies == {}

    disabled_none = build_urllib_proxy_handler(None)
    assert isinstance(disabled_none, BypassLocalProxyHandler)
    assert disabled_none.proxies == {}


def test_urllib_handler_bypasses_local_hosts_and_proxies_remote() -> None:
    handler = build_urllib_proxy_handler("http://127.0.0.1:7890")

    local_ip_req = urllib.request.Request("http://127.0.0.1:9999/cb")
    assert handler.proxy_open(local_ip_req, "127.0.0.1:7890", "http") is None
    assert local_ip_req.host == "127.0.0.1:9999"

    localhost_req = urllib.request.Request("http://localhost:9999/cb")
    assert handler.proxy_open(localhost_req, "127.0.0.1:7890", "http") is None
    assert localhost_req.host == "localhost:9999"

    remote_req = urllib.request.Request("https://www.googleapis.com/drive/v3/files")
    assert handler.https_open(remote_req) is None
    assert remote_req.host == "127.0.0.1:7890"
    assert remote_req.get_full_url() == "https://www.googleapis.com/drive/v3/files"


def test_build_urllib_opener_reaches_local_server_directly() -> None:
    class _OkHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = b"local-ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _OkHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        opener = build_urllib_opener(proxy_url="http://127.0.0.1:7890")
        with opener.open(f"http://127.0.0.1:{port}/ping", timeout=3) as resp:
            assert resp.status == 200
            assert resp.read() == b"local-ok"
    finally:
        server.shutdown()
        server.server_close()


def test_urllib_handler_bypasses_userinfo_local_urls_and_reused_requests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Hostile NO_PROXY=* in os.environ must NOT bypass configured proxy_url, and os.environ must never mutate
    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setenv("HTTP_PROXY", "http://env-should-be-ignored:9999")
    env_snapshot = dict(os.environ)

    handler = build_urllib_proxy_handler("http://127.0.0.1:7890")

    userinfo_ip_req = urllib.request.Request("http://user:pass@127.0.0.1:8080/cb")
    assert handler.proxy_open(userinfo_ip_req, "127.0.0.1:7890", "http") is None
    assert userinfo_ip_req.host != "127.0.0.1:7890"

    userinfo_localhost_req = urllib.request.Request("http://user:p@ss@localhost:9090/cb")
    assert handler.proxy_open(userinfo_localhost_req, "127.0.0.1:7890", "http") is None
    assert userinfo_localhost_req.host != "127.0.0.1:7890"

    ipv6_loopback_req = urllib.request.Request("http://[::1]:8080/cb")
    assert handler.proxy_open(ipv6_loopback_req, "127.0.0.1:7890", "http") is None
    assert ipv6_loopback_req.host == "[::1]:8080"

    # Fallback when full_url is empty uses req.host with userinfo@ stripped (never calls set_proxy)
    class _StubReq:
        full_url = ""
        host = "user:pass@127.0.0.1:8080"

        def set_proxy(self, *args) -> None:
            raise AssertionError("local userinfo host should bypass without set_proxy")

    assert handler.proxy_open(_StubReq(), "127.0.0.1:7890", "http") is None  # type: ignore[arg-type]

    # Remote request routes through proxy even when NO_PROXY=* is in os.environ
    remote_fresh = urllib.request.Request("https://www.googleapis.com/drive/v3/files")
    assert handler.proxy_open(remote_fresh, "http://alice:sec@127.0.0.1:7890", "https") is None
    assert remote_fresh.host == "127.0.0.1:7890"
    assert getattr(remote_fresh, "_tunnel_host", None) == "www.googleapis.com"
    assert remote_fresh.type == "https"
    assert "Proxy-authorization" in remote_fresh.headers

    # Reused remote Request preserves _tunnel_host and https scheme without clobbering selector
    remote_reused = urllib.request.Request("https://www.googleapis.com/drive/v3/files")
    remote_reused.set_proxy("127.0.0.1:7890", "https")
    assert handler.proxy_open(remote_reused, "http://127.0.0.1:7890", "https") is None
    assert remote_reused.host == "127.0.0.1:7890"
    assert getattr(remote_reused, "_tunnel_host", None) == "www.googleapis.com"
    assert remote_reused.type == "https"
    assert dict(os.environ) == env_snapshot


def test_multithreaded_loopback_bypass_never_mutates_os_environ(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NO_PROXY", "sentinel.local")
    monkeypatch.setenv("HTTP_PROXY", "http://sentinel-proxy:3128")

    class _TrackingEnvDict(dict):
        mutated = False

        def __setitem__(self, k, v):
            self.mutated = True
            return super().__setitem__(k, v)

        def pop(self, *args):
            self.mutated = True
            return super().pop(*args)

    class _LocalEchoHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            payload = self.path.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _LocalEchoHandler)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    env_before = dict(os.environ)
    errors: list[BaseException] = []
    barrier = threading.Barrier(12)

    def _worker(tid: int) -> None:
        try:
            opener = build_urllib_opener("http://127.0.0.1:1")  # Dead proxy port; local MUST bypass!
            handler = build_urllib_proxy_handler("http://127.0.0.1:7890")
            barrier.wait(timeout=5)
            for step in range(5):
                assert os.environ.get("NO_PROXY") == "sentinel.local"
                assert os.environ.get("HTTP_PROXY") == "http://sentinel-proxy:3128"
                with opener.open(f"http://127.0.0.1:{port}/t{tid}_{step}", timeout=3) as resp:
                    assert resp.read() == f"/t{tid}_{step}".encode("utf-8")
                rem = urllib.request.Request(f"https://api.example.com/v{tid}/{step}")
                handler.https_open(rem)
                assert rem.host == "127.0.0.1:7890"
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    try:
        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)
        assert errors == []
        assert dict(os.environ) == env_before
    finally:
        server.shutdown()
        server.server_close()


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF")
        buf.extend(chunk)
    return bytes(buf)


class _MockSocks5Server:
    """Minimal ephemeral TCP SOCKS5 server forwarding traffic to a local HTTP backend."""

    def __init__(
        self,
        backend_port: int,
        *,
        expected_auth: tuple[str, str] | None = None,
    ) -> None:
        self.backend_port = backend_port
        self.expected_auth = expected_auth
        self.recorded_requests: list[tuple[int, str, int]] = []
        self._lock = threading.Lock()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self.port = self._sock.getsockname()[1]
        self._closed = False
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._closed = True
        try:
            self._sock.close()
        except OSError:
            pass

    def _accept_loop(self) -> None:
        while not self._closed:
            try:
                client, _ = self._sock.accept()
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(client,), daemon=True).start()

    def _handle_client(self, client: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            client.settimeout(5.0)
            ver, nmethods = _recv_exact(client, 2)
            assert ver == 0x05
            methods = _recv_exact(client, nmethods)

            if self.expected_auth is not None:
                if 0x02 not in methods:
                    client.sendall(b"\x05\xff")
                    return
                client.sendall(b"\x05\x02")
                aver, ulen = _recv_exact(client, 2)
                assert aver == 0x01
                uname = _recv_exact(client, ulen).decode("utf-8")
                plen = _recv_exact(client, 1)[0]
                passwd = _recv_exact(client, plen).decode("utf-8")
                if (uname, passwd) != self.expected_auth:
                    client.sendall(b"\x01\x01")
                    return
                client.sendall(b"\x01\x00")
            else:
                if 0x00 not in methods:
                    client.sendall(b"\x05\xff")
                    return
                client.sendall(b"\x05\x00")

            c_ver, cmd, _rsv, atyp = _recv_exact(client, 4)
            assert c_ver == 0x05 and cmd == 0x01
            if atyp == 0x01:
                dst_host = str(ipaddress.IPv4Address(_recv_exact(client, 4)))
            elif atyp == 0x04:
                dst_host = str(ipaddress.IPv6Address(_recv_exact(client, 16)))
            elif atyp == 0x03:
                dlen = _recv_exact(client, 1)[0]
                dst_host = _recv_exact(client, dlen).decode("ascii")
            else:
                client.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            dst_port = struct.unpack("!H", _recv_exact(client, 2))[0]

            with self._lock:
                self.recorded_requests.append((atyp, dst_host, dst_port))

            upstream = socket.create_connection(("127.0.0.1", self.backend_port), timeout=5.0)
            client.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", self.backend_port))

            def _pipe(src: socket.socket, dst: socket.socket) -> None:
                try:
                    while True:
                        data = src.recv(4096)
                        if not data:
                            break
                        dst.sendall(data)
                except OSError:
                    pass
                finally:
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            t1 = threading.Thread(target=_pipe, args=(client, upstream), daemon=True)
            t2 = threading.Thread(target=_pipe, args=(upstream, client), daemon=True)
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
        except Exception:
            pass
        finally:
            client.close()
            if upstream is not None:
                upstream.close()


def test_socks5_and_socks5h_opener_no_auth_rfc1929_ip_literals_and_loopback_bypass() -> None:
    class _BackendHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            host_hdr = self.headers.get("Host", "")
            body = f"proxied:{host_hdr}:{self.path}".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

    backend = ThreadingHTTPServer(("127.0.0.1", 0), _BackendHandler)
    backend_port = backend.server_address[1]
    threading.Thread(target=backend.serve_forever, daemon=True).start()

    socks_no_auth = _MockSocks5Server(backend_port)
    socks_auth = _MockSocks5Server(backend_port, expected_auth=("alice", "s3cr3t!"))
    try:
        # 1. No-auth socks5h:// with hostname (ATYP 0x03), IPv4 literal (ATYP 0x01), IPv6 literal (ATYP 0x04)
        opener_no_auth = build_urllib_opener(f"socks5h://127.0.0.1:{socks_no_auth.port}")
        with opener_no_auth.open("http://remote.example.test:8080/hello", timeout=5) as resp:
            assert resp.status == 200
            assert resp.read() == b"proxied:remote.example.test:8080:/hello"

        with opener_no_auth.open("http://93.184.216.34:8081/ip4", timeout=5) as resp:
            assert resp.read() == b"proxied:93.184.216.34:8081:/ip4"

        with opener_no_auth.open("http://[2001:db8::1]:8082/ip6", timeout=5) as resp:
            assert resp.read() == b"proxied:[2001:db8::1]:8082:/ip6"

        assert socks_no_auth.recorded_requests == [
            (0x03, "remote.example.test", 8080),
            (0x01, "93.184.216.34", 8081),
            (0x04, "2001:db8::1", 8082),
        ]

        # 2. Loopback bypass with socks5:// must hit local backend directly without touching SOCKS5 server
        before_count = len(socks_no_auth.recorded_requests)
        opener_socks5 = build_urllib_opener(f"socks5://127.0.0.1:{socks_no_auth.port}")
        with opener_socks5.open(f"http://127.0.0.1:{backend_port}/direct", timeout=5) as resp:
            assert resp.read() == f"proxied:127.0.0.1:{backend_port}:/direct".encode("utf-8")
        assert len(socks_no_auth.recorded_requests) == before_count

        # 3. RFC 1929 username/password auth (valid credentials succeed, wrong credentials raise URLError)
        custom_ctx = ssl.create_default_context()
        opener_auth_ok = build_urllib_opener(
            f"socks5h://alice:s3cr3t%21@127.0.0.1:{socks_auth.port}",
            ssl_context=custom_ctx,
        )
        with opener_auth_ok.open("http://drive.googleapis.test/files", timeout=5) as resp:
            assert resp.read() == b"proxied:drive.googleapis.test:/files"
        assert socks_auth.recorded_requests == [(0x03, "drive.googleapis.test", 80)]

        opener_auth_bad = build_urllib_opener(f"socks5://alice:wrongpass@127.0.0.1:{socks_auth.port}")
        with pytest.raises(urllib.error.URLError):
            opener_auth_bad.open("http://drive.googleapis.test/files", timeout=5)
    finally:
        socks_no_auth.close()
        socks_auth.close()
        backend.shutdown()
        backend.server_close()
