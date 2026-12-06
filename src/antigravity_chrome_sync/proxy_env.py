"""Proxy environment normalization and isolated urllib ProxyHandler utilities."""

from __future__ import annotations

import os
import threading
import urllib.parse
import urllib.request
from typing import Mapping

DEFAULT_PROXY_URL = ""
DEFAULT_NO_PROXY = "127.0.0.1,localhost"

_PROXY_VAR_LOWER_NAMES = frozenset({"http_proxy", "https_proxy", "all_proxy", "no_proxy"})
_ENV_PROXY_LOCK = threading.RLock()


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


class BypassLocalProxyHandler(urllib.request.ProxyHandler):
    """ProxyHandler that enforces explicit local-host bypass independent of os.environ."""

    def __init__(
        self,
        proxies: dict[str, str] | None = None,
        no_proxy_hosts: tuple[str, ...] = ("127.0.0.1", "localhost"),
    ) -> None:
        # Pass {} (never None) so urllib does not fall back to os.environ/Windows registry
        super().__init__({} if proxies is None else dict(proxies))
        self.no_proxy_hosts = frozenset(h.strip().lower() for h in no_proxy_hosts if h.strip())

    def proxy_open(
        self,
        req: urllib.request.Request,
        proxy: str,
        type: str,  # noqa: A002 - matches urllib.request.ProxyHandler signature
    ):
        hostname = ""
        if req.full_url:
            parsed_host = urllib.parse.urlsplit(req.full_url).hostname
            if parsed_host:
                hostname = parsed_host.lower()
        if not hostname:
            raw_host = (req.host or "").rsplit("@", 1)[-1]
            # Handle IPv6 brackets like [::1]:8080 and host:port
            if raw_host.startswith("["):
                hostname = raw_host[1:].split("]", 1)[0].lower()
            else:
                hostname = raw_host.split(":", 1)[0].lower()

        if hostname in self.no_proxy_hosts:
            return None

        # Python stdlib ProxyHandler.proxy_open calls urllib.request.proxy_bypass(req.host),
        # which reads os.environ NO_PROXY/no_proxy (and Windows registry if env has no proxies).
        # Temporarily isolate those env vars under lock so hostile NO_PROXY=* cannot bypass proxy_url.
        with _ENV_PROXY_LOCK:
            env_keys_lower = {"no_proxy", "http_proxy", "https_proxy"}
            saved = {
                k: os.environ.pop(k)
                for k in list(os.environ)
                if k.lower() in env_keys_lower
            }
            try:
                no_proxy_val = ",".join(sorted(self.no_proxy_hosts)) or DEFAULT_NO_PROXY
                os.environ["no_proxy"] = no_proxy_val
                os.environ["NO_PROXY"] = no_proxy_val
                proxy_hint = (proxy or DEFAULT_PROXY_URL).strip()
                if proxy_hint:
                    os.environ["http_proxy"] = proxy_hint
                    os.environ["https_proxy"] = proxy_hint
                return super().proxy_open(req, proxy, type)
            finally:
                for k in [k for k in os.environ if k.lower() in env_keys_lower]:
                    os.environ.pop(k, None)
                os.environ.update(saved)


def build_urllib_proxy_handler(
    proxy_url: str | None = DEFAULT_PROXY_URL,
    no_proxy_hosts: tuple[str, ...] = ("127.0.0.1", "localhost"),
) -> BypassLocalProxyHandler:
    """Build an isolated urllib ProxyHandler for ``proxy_url`` (or disabled if empty)."""
    normalized = (proxy_url or "").strip()
    proxies = {"http": normalized, "https": normalized} if normalized else {}
    return BypassLocalProxyHandler(proxies, no_proxy_hosts=no_proxy_hosts)


def build_urllib_opener(proxy_url: str | None = DEFAULT_PROXY_URL) -> urllib.request.OpenerDirector:
    """Build an isolated urllib OpenerDirector using ``build_urllib_proxy_handler``."""
    return urllib.request.build_opener(build_urllib_proxy_handler(proxy_url))


__all__ = [
    "BypassLocalProxyHandler",
    "DEFAULT_NO_PROXY",
    "DEFAULT_PROXY_URL",
    "build_proxy_env",
    "build_urllib_opener",
    "build_urllib_proxy_handler",
    "detect_env_proxy",
]
