"""Unit tests for antigravity_chrome_sync.proxy_env."""

from __future__ import annotations

import os
import threading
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
    handler = build_urllib_proxy_handler("http://127.0.0.1:7890")

    userinfo_ip_req = urllib.request.Request("http://user:pass@127.0.0.1:8080/cb")
    assert handler.proxy_open(userinfo_ip_req, "127.0.0.1:7890", "http") is None
    assert userinfo_ip_req.host != "127.0.0.1:7890"

    userinfo_localhost_req = urllib.request.Request("http://user:p@ss@localhost:9090/cb")
    assert handler.proxy_open(userinfo_localhost_req, "127.0.0.1:7890", "http") is None
    assert userinfo_localhost_req.host != "127.0.0.1:7890"

    # Fallback when full_url is empty uses req.host with userinfo@ stripped (never calls set_proxy)
    class _StubReq:
        full_url = ""
        host = "user:pass@127.0.0.1:8080"

        def set_proxy(self, *args) -> None:
            raise AssertionError("local userinfo host should bypass without set_proxy")

    assert handler.proxy_open(_StubReq(), "127.0.0.1:7890", "http") is None  # type: ignore[arg-type]

    # When Request already had set_proxy called, target hostname must still come from full_url
    super_calls: list[str] = []
    real_super_proxy_open = urllib.request.ProxyHandler.proxy_open

    def spy_super_proxy_open(self, req, proxy, type):  # noqa: A002
        super_calls.append(req.full_url)
        return real_super_proxy_open(self, req, proxy, type)

    monkeypatch.setattr(urllib.request.ProxyHandler, "proxy_open", spy_super_proxy_open)

    # Local URL with userinfo@ must NOT reach super().proxy_open
    assert handler.proxy_open(userinfo_ip_req, "127.0.0.1:7890", "http") is None
    assert super_calls == []

    # Reused remote Request (req.host == "127.0.0.1:7890") MUST reach super().proxy_open
    remote_reused = urllib.request.Request("https://www.googleapis.com/drive/v3/files")
    remote_reused.set_proxy("127.0.0.1:7890", "https")
    handler.proxy_open(remote_reused, "http://127.0.0.1:7890", "https")
    assert super_calls == ["https://www.googleapis.com/drive/v3/files"]
