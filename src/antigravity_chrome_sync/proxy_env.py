"""Proxy environment normalization and isolated urllib HTTP/HTTPS/SOCKS5 utilities."""

from __future__ import annotations

import base64
import http.client
import ipaddress
import os
import socket
import ssl
import struct
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

DEFAULT_PROXY_URL = ""
DEFAULT_NO_PROXY = "127.0.0.1,localhost"
_DEFAULT_LOOPBACK_HOSTS: tuple[str, ...] = ("127.0.0.1", "localhost", "::1")

_PROXY_VAR_LOWER_NAMES = frozenset({"http_proxy", "https_proxy", "all_proxy", "no_proxy"})


def detect_env_proxy(env: Mapping[str, str] | None = None) -> str:
    """Detect a stdlib-compatible HTTP(S) proxy URL from environment variables if present."""
    src = os.environ if env is None else env
    for key in ("ACSYNC_PROXY_URL", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        val = str(src.get(key, "") or "").strip()
        if not val:
            continue
        parsed = urllib.parse.urlsplit(val)
        if parsed.scheme.lower() in {"http", "https"} and parsed.hostname:
            return val
    return ""


def _normalize_proxy_candidate(raw: str, *, default_scheme: str = "http") -> str:
    val = str(raw or "").strip()
    if not val or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in val):
        return ""
    if "://" not in val:
        val = f"{default_scheme}://{val}"
    elif val.lower().startswith("socks://"):
        val = "socks5://" + val[len("socks://") :]
    parsed = urllib.parse.urlsplit(val)
    if parsed.scheme.lower() not in {"http", "https", "socks5", "socks5h"} or not parsed.hostname:
        return ""
    try:
        port = parsed.port
    except ValueError:
        return ""
    if port is not None and not (1 <= port <= 65535):
        return ""
    return val


def _read_os_system_proxies() -> Mapping[str, str]:
    for getter_name in ("getproxies_registry", "getproxies_macosx_sysconf"):
        getter = getattr(urllib.request, getter_name, None)
        if callable(getter):
            try:
                res = getter()
                if isinstance(res, Mapping) and res:
                    return res
            except Exception:
                continue
    return {}


def detect_system_proxy(
    env: Mapping[str, str] | None = None,
    *,
    system_proxies: Mapping[str, str] | None = None,
) -> str:
    """Detect an active HTTP(S) or SOCKS5 proxy from environment variables or OS system settings."""
    http_env = detect_env_proxy(env)
    if http_env:
        return http_env

    os_proxies = (
        system_proxies
        if system_proxies is not None
        else (_read_os_system_proxies() if env is None else {})
    )
    for scheme_key in ("https", "http", "socks", "all"):
        raw_sys = ""
        for k, v in os_proxies.items():
            if str(k).strip().lower() == scheme_key and v:
                raw_sys = str(v)
                break
        if not raw_sys:
            continue
        default_scheme = "socks5" if scheme_key == "socks" else "http"
        cand = _normalize_proxy_candidate(raw_sys, default_scheme=default_scheme)
        if cand:
            return cand

    src = os.environ if env is None else env
    for key in (
        "ACSYNC_PROXY_URL",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ):
        cand = _normalize_proxy_candidate(str(src.get(key, "") or ""))
        if cand:
            return cand

    return ""


def build_proxy_env(
    base_env: Mapping[str, str] | None = None,
    proxy_url: str | None = DEFAULT_PROXY_URL,
) -> dict[str, str]:
    """Return a normalized copy of environment variables for Google Drive / rclone.

    - Never mutates ``base_env`` or ``os.environ``.
    - Strips all case variants of ``ALL_PROXY``.
    - Normalizes ``HTTP_PROXY``, ``http_proxy``, ``HTTPS_PROXY``, ``https_proxy`` to
      ``proxy_url`` when non-empty; otherwise removes them cleanly.
    - Sets ``NO_PROXY`` and ``no_proxy`` to ``127.0.0.1,localhost``.
    """
    env: dict[str, str] = dict(os.environ if base_env is None else base_env)

    # Remove all case variants of proxy keys to prevent stale duplicates
    for key in [k for k in env if k.lower() in _PROXY_VAR_LOWER_NAMES]:
        env.pop(key, None)

    normalized = (proxy_url or "").strip()
    if normalized:
        env["HTTP_PROXY"] = normalized
        env["http_proxy"] = normalized
        env["HTTPS_PROXY"] = normalized
        env["https_proxy"] = normalized

    env["NO_PROXY"] = DEFAULT_NO_PROXY
    env["no_proxy"] = DEFAULT_NO_PROXY
    return env


def _normalize_no_proxy_hosts(no_proxy_hosts: Iterable[str]) -> frozenset[str]:
    return frozenset(
        h.strip().strip("[]").lower()
        for h in no_proxy_hosts
        if h and h.strip().strip("[]")
    )


def _extract_request_hostname(req: urllib.request.Request) -> str:
    hostname = ""
    full_url = getattr(req, "full_url", "") or ""
    if full_url:
        parsed_host = urllib.parse.urlsplit(full_url).hostname
        if parsed_host:
            hostname = parsed_host.strip("[]").lower()
    if not hostname:
        raw_host = (getattr(req, "host", "") or "").rsplit("@", 1)[-1]
        if raw_host.startswith("["):
            hostname = raw_host[1:].split("]", 1)[0].lower()
        else:
            hostname = raw_host.split(":", 1)[0].lower()
    return hostname


def _parse_http_proxy_spec(
    proxy: str,
    default_scheme: str = "http",
) -> tuple[str, str | None, str | None, str]:
    raw = (proxy or "").strip()
    fallback_scheme = (default_scheme or "http").lower()
    if "://" not in raw:
        parsed = urllib.parse.urlsplit(f"{fallback_scheme}://{raw}")
        scheme = fallback_scheme
    else:
        parsed = urllib.parse.urlsplit(raw)
        scheme = (parsed.scheme or fallback_scheme).lower()

    hostname = parsed.hostname or ""
    host_part = f"[{hostname}]" if (":" in hostname and not hostname.startswith("[")) else hostname
    port = parsed.port
    hostport = f"{host_part}:{port}" if port is not None else host_part
    return scheme, parsed.username, parsed.password, hostport


class BypassLocalProxyHandler(urllib.request.ProxyHandler):
    """Thread-safe ProxyHandler enforcing explicit loopback bypass without touching os.environ."""

    def __init__(
        self,
        proxies: dict[str, str] | None = None,
        no_proxy_hosts: tuple[str, ...] = _DEFAULT_LOOPBACK_HOSTS,
    ) -> None:
        # Pass {} (never None) so urllib does not fall back to os.environ/Windows registry
        super().__init__({} if proxies is None else dict(proxies))
        self.no_proxy_hosts = _normalize_no_proxy_hosts(no_proxy_hosts)

    def proxy_open(
        self,
        req: urllib.request.Request,
        proxy: str,
        type: str,  # noqa: A002 - matches urllib.request.ProxyHandler signature
    ):
        hostname = _extract_request_hostname(req)
        if hostname in self.no_proxy_hosts:
            return None

        orig_type = getattr(req, "type", "") or type
        proxy_type, user, password, hostport = _parse_http_proxy_spec(proxy, default_scheme=orig_type or type)
        if not hostport:
            return None

        if user is not None:
            user_pass = f"{urllib.parse.unquote(user)}:{urllib.parse.unquote(password or '')}"
            creds = base64.b64encode(user_pass.encode("utf-8")).decode("ascii")
            req.add_header("Proxy-authorization", f"Basic {creds}")

        hostport = urllib.parse.unquote(hostport)
        if orig_type == "https" and getattr(req, "_tunnel_host", None):
            req.host = hostport
        else:
            req.set_proxy(hostport, proxy_type)

        if orig_type == proxy_type or orig_type == "https":
            return None
        return self.parent.open(req, timeout=req.timeout)


@dataclass(frozen=True)
class _Socks5Endpoint:
    scheme: str
    proxy_host: str
    proxy_port: int
    username: str | None = None
    password: str = ""
    no_proxy_hosts: frozenset[str] = frozenset(_DEFAULT_LOOPBACK_HOSTS)


def _parse_socks5_endpoint(
    proxy_url: str,
    no_proxy_hosts: Iterable[str],
) -> _Socks5Endpoint:
    parsed = urllib.parse.urlsplit(proxy_url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in {"socks5", "socks5h"} or not parsed.hostname:
        raise ValueError(f"Invalid SOCKS5 proxy URL: {proxy_url!r}")
    port = parsed.port if parsed.port is not None else 1080
    if not (1 <= port <= 65535):
        raise ValueError(f"SOCKS5 port out of range in {proxy_url!r}")
    username = urllib.parse.unquote(parsed.username) if parsed.username is not None else None
    password = urllib.parse.unquote(parsed.password) if parsed.password is not None else ""
    return _Socks5Endpoint(
        scheme=scheme,
        proxy_host=parsed.hostname,
        proxy_port=port,
        username=username,
        password=password,
        no_proxy_hosts=_normalize_no_proxy_hosts(no_proxy_hosts),
    )


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            raise OSError("Unexpected EOF during SOCKS5 handshake")
        buf.extend(chunk)
    return bytes(buf)


def _socks5_create_connection(
    endpoint: _Socks5Endpoint,
    address: tuple[str, int],
    timeout: Any = socket._GLOBAL_DEFAULT_TIMEOUT,  # type: ignore[attr-defined]
    source_address: Any = None,
) -> socket.socket:
    target_host, target_port = address[0], int(address[1])
    norm_host = target_host.strip().strip("[]").lower()
    if norm_host in endpoint.no_proxy_hosts:
        return socket.create_connection((target_host, target_port), timeout, source_address)

    sock = socket.create_connection((endpoint.proxy_host, endpoint.proxy_port), timeout, source_address)
    try:
        if endpoint.username is not None:
            sock.sendall(b"\x05\x02\x00\x02")
        else:
            sock.sendall(b"\x05\x01\x00")

        ver, method = _recv_exact(sock, 2)
        if ver != 0x05:
            raise OSError(f"Invalid SOCKS5 greeting version: {ver:#x}")
        if method == 0xFF:
            raise OSError("SOCKS5 proxy rejected authentication methods")
        if method == 0x02:
            if endpoint.username is None:
                raise OSError("SOCKS5 proxy requires username/password authentication")
            u_bytes = endpoint.username.encode("utf-8")
            p_bytes = endpoint.password.encode("utf-8")
            if len(u_bytes) > 255 or len(p_bytes) > 255:
                raise OSError("SOCKS5 username/password exceeds 255 bytes")
            sock.sendall(b"\x01" + bytes([len(u_bytes)]) + u_bytes + bytes([len(p_bytes)]) + p_bytes)
            auth_ver, auth_status = _recv_exact(sock, 2)
            if auth_ver != 0x01 or auth_status != 0x00:
                raise OSError(f"SOCKS5 authentication failed (status={auth_status:#x})")
        elif method != 0x00:
            raise OSError(f"Unsupported SOCKS5 authentication method: {method:#x}")

        clean_host = target_host.strip().strip("[]")
        try:
            ip_obj = ipaddress.ip_address(clean_host)
        except ValueError:
            host_bytes = clean_host.encode("idna")
            if not (1 <= len(host_bytes) <= 255):
                raise OSError(f"Invalid SOCKS5 target hostname: {target_host!r}")
            addr_wire = b"\x03" + bytes([len(host_bytes)]) + host_bytes
        else:
            if ip_obj.version == 4:
                addr_wire = b"\x01" + ip_obj.packed
            else:
                addr_wire = b"\x04" + ip_obj.packed

        sock.sendall(b"\x05\x01\x00" + addr_wire + struct.pack("!H", target_port))
        rep_ver, rep_code, _rsv, rep_atyp = _recv_exact(sock, 4)
        if rep_ver != 0x05:
            raise OSError(f"Invalid SOCKS5 reply version: {rep_ver:#x}")
        if rep_code != 0x00:
            raise OSError(f"SOCKS5 CONNECT failed with reply code {rep_code:#x}")

        if rep_atyp == 0x01:
            _recv_exact(sock, 6)
        elif rep_atyp == 0x04:
            _recv_exact(sock, 18)
        elif rep_atyp == 0x03:
            domain_len = _recv_exact(sock, 1)[0]
            _recv_exact(sock, domain_len + 2)
        else:
            raise OSError(f"Unknown SOCKS5 reply address type: {rep_atyp:#x}")

        return sock
    except BaseException:
        sock.close()
        raise


class _Socks5HTTPConnection(http.client.HTTPConnection):
    """HTTPConnection tunneling non-loopback TCP sockets through a SOCKS5 proxy."""

    def __init__(self, *args: Any, socks5_endpoint: _Socks5Endpoint, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._socks5_endpoint = socks5_endpoint
        self._create_connection = self._open_socks5_socket  # type: ignore[assignment]

    def _open_socks5_socket(
        self,
        address: tuple[str, int],
        timeout: Any = socket._GLOBAL_DEFAULT_TIMEOUT,  # type: ignore[attr-defined]
        source_address: Any = None,
    ) -> socket.socket:
        return _socks5_create_connection(self._socks5_endpoint, address, timeout, source_address)


class _Socks5HTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection tunneling non-loopback TLS connections through a SOCKS5 proxy."""

    def __init__(self, *args: Any, socks5_endpoint: _Socks5Endpoint, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._socks5_endpoint = socks5_endpoint
        self._create_connection = self._open_socks5_socket  # type: ignore[assignment]

    def _open_socks5_socket(
        self,
        address: tuple[str, int],
        timeout: Any = socket._GLOBAL_DEFAULT_TIMEOUT,  # type: ignore[attr-defined]
        source_address: Any = None,
    ) -> socket.socket:
        return _socks5_create_connection(self._socks5_endpoint, address, timeout, source_address)


class _Socks5HTTPHandler(urllib.request.HTTPHandler):
    """urllib HTTPHandler backed by _Socks5HTTPConnection."""

    def __init__(self, endpoint: _Socks5Endpoint, debuglevel: int = 0) -> None:
        super().__init__(debuglevel=debuglevel)
        self._endpoint = endpoint

    def http_open(self, req: urllib.request.Request):
        return self.do_open(self._build_connection, req)

    def _build_connection(self, host: str, **kwargs: Any) -> _Socks5HTTPConnection:
        return _Socks5HTTPConnection(host, socks5_endpoint=self._endpoint, **kwargs)


class _Socks5HTTPSHandler(urllib.request.HTTPSHandler):
    """urllib HTTPSHandler backed by _Socks5HTTPSConnection."""

    def __init__(
        self,
        endpoint: _Socks5Endpoint,
        debuglevel: int | None = None,
        context: ssl.SSLContext | None = None,
    ) -> None:
        super().__init__(debuglevel=debuglevel, context=context)
        self._endpoint = endpoint

    def https_open(self, req: urllib.request.Request):
        return self.do_open(self._build_connection, req, context=self._context)

    def _build_connection(self, host: str, **kwargs: Any) -> _Socks5HTTPSConnection:
        return _Socks5HTTPSConnection(host, socks5_endpoint=self._endpoint, **kwargs)


def build_urllib_proxy_handler(
    proxy_url: str | None = DEFAULT_PROXY_URL,
    no_proxy_hosts: tuple[str, ...] = _DEFAULT_LOOPBACK_HOSTS,
) -> BypassLocalProxyHandler:
    """Build an isolated urllib ProxyHandler for ``proxy_url`` (or disabled if empty)."""
    normalized = (proxy_url or "").strip()
    proxies = {"http": normalized, "https": normalized} if normalized else {}
    return BypassLocalProxyHandler(proxies, no_proxy_hosts=no_proxy_hosts)


def build_urllib_opener(
    proxy_url: str | None = DEFAULT_PROXY_URL,
    ssl_context: ssl.SSLContext | None = None,
    *,
    no_proxy_hosts: tuple[str, ...] = _DEFAULT_LOOPBACK_HOSTS,
) -> urllib.request.OpenerDirector:
    """Build an isolated urllib OpenerDirector supporting direct, HTTP(S), and SOCKS5/SOCKS5H proxies."""
    normalized = (proxy_url or "").strip()
    if normalized:
        scheme = urllib.parse.urlsplit(normalized).scheme.lower()
        if scheme in {"socks5", "socks5h"}:
            endpoint = _parse_socks5_endpoint(normalized, no_proxy_hosts=no_proxy_hosts)
            return urllib.request.build_opener(
                BypassLocalProxyHandler({}, no_proxy_hosts=no_proxy_hosts),
                _Socks5HTTPHandler(endpoint),
                _Socks5HTTPSHandler(endpoint, context=ssl_context),
            )

    handlers: list[urllib.request.BaseHandler] = [
        build_urllib_proxy_handler(normalized, no_proxy_hosts=no_proxy_hosts),
    ]
    if ssl_context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=ssl_context))
    return urllib.request.build_opener(*handlers)


_GOOGLE_PROBE_URL = "https://oauth2.googleapis.com/token"


def can_reach_google(
    proxy_url: str | None = DEFAULT_PROXY_URL,
    *,
    timeout: float = 2.5,
    probe_url: str = _GOOGLE_PROBE_URL,
) -> bool:
    """Return True if Google's OAuth endpoint is reachable (direct when proxy_url is empty)."""
    try:
        opener = build_urllib_opener(proxy_url=proxy_url)
    except Exception:
        return False

    req = urllib.request.Request(
        probe_url,
        headers={"User-Agent": "antigravity-chrome-sync/0.1"},
        method="GET",
    )
    try:
        with opener.open(req, timeout=max(0.2, float(timeout))) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            return 200 <= status < 500 and status != 407
    except urllib.error.HTTPError as exc:
        return 200 <= int(exc.code) < 500 and int(exc.code) != 407
    except Exception:
        return False


def probe_google_connectivity(
    *,
    configured_proxy: str = "",
    direct_timeout: float = 2.0,
    proxy_timeout: float = 3.0,
    env: Mapping[str, str] | None = None,
    system_proxies: Mapping[str, str] | None = None,
    reachability_fn: Callable[[str, float], bool] | None = None,
) -> dict[str, Any]:
    """Probe Google connectivity in order: direct -> detected system proxy -> require proxy."""
    check_fn = reachability_fn or (lambda p, t: can_reach_google(p, timeout=t))
    clean_cfg_proxy = (configured_proxy or "").strip()

    if clean_cfg_proxy:
        if check_fn(clean_cfg_proxy, proxy_timeout):
            return {
                "reachable": True,
                "mode": "configured_proxy",
                "proxy_url": clean_cfg_proxy,
                "detected_system_proxy": clean_cfg_proxy,
                "message": f"✓ 当前配置的代理（{clean_cfg_proxy}）可正常连接谷歌。",
            }
        return {
            "reachable": False,
            "mode": "configured_proxy_failed",
            "proxy_url": clean_cfg_proxy,
            "detected_system_proxy": detect_system_proxy(env=env, system_proxies=system_proxies),
            "message": f"⚠️ 当前填写的代理（{clean_cfg_proxy}）无法连接谷歌，请确认代理软件已开启且端口正确。",
        }

    # 1. Try direct connectivity first
    if check_fn("", direct_timeout):
        return {
            "reachable": True,
            "mode": "direct",
            "proxy_url": "",
            "detected_system_proxy": "",
            "message": "✓ 当前网络可直接连接谷歌（无需填写代理）。",
        }

    # 2. Direct failed -> detect & probe OS system / env proxy
    detected = detect_system_proxy(env=env, system_proxies=system_proxies)
    if detected:
        if check_fn(detected, proxy_timeout):
            return {
                "reachable": True,
                "mode": "system_proxy",
                "proxy_url": detected,
                "detected_system_proxy": detected,
                "message": f"✓ 直连谷歌不通，已自动探测并启用本机系统代理（{detected}）。",
            }
        return {
            "reachable": False,
            "mode": "proxy_required",
            "proxy_url": "",
            "detected_system_proxy": detected,
            "message": (
                f"⚠️ 当前网络无法直连谷歌，且检测到的系统代理（{detected}）也连不上谷歌——"
                "请先启动代理软件并填写可用的本地代理地址（如 http://127.0.0.1:7890）。"
            ),
        }

    # 3. Neither direct nor system proxy available -> must provide proxy
    return {
        "reachable": False,
        "mode": "proxy_required",
        "proxy_url": "",
        "detected_system_proxy": "",
        "message": (
            "⚠️ 当前网络无法直连谷歌，且未检测到系统代理——"
            "必须先在上方填写可用的本地代理地址（如 http://127.0.0.1:7890）才能连接谷歌网盘。"
        ),
    }


__all__ = [
    "BypassLocalProxyHandler",
    "DEFAULT_NO_PROXY",
    "DEFAULT_PROXY_URL",
    "build_proxy_env",
    "build_urllib_opener",
    "build_urllib_proxy_handler",
    "can_reach_google",
    "detect_env_proxy",
    "detect_system_proxy",
    "probe_google_connectivity",
]
