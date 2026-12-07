"""URL validation, SSRF / private-network guard, and canonical URL normalization."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

_TRACKING_PARAMS: frozenset[str] = frozenset({
    "fbclid",
    "gclid",
    "dclid",
    "msclkid",
    "mc_cid",
    "mc_eid",
    "yclid",
    "igshid",
    "ref_src",
    "ref_url",
    "si",
})


class UnsafeURLError(ValueError):
    """Raised when a URL fails scheme or private-network safety validation."""


def _is_blocked_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_url(
    url: str,
    *,
    allow_private_network: bool = False,
    resolve_dns: bool = True,
) -> str:
    """Validate URL scheme and optionally block private/loopback/link-local targets.

    Raises :class:`UnsafeURLError` on disallowed schemes or private targets.
    """
    cleaned = str(url or "").strip()
    if not cleaned:
        raise UnsafeURLError("URL must not be empty.")
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise UnsafeURLError(f"Unsupported URL scheme {parsed.scheme!r}; only http/https are allowed.")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise UnsafeURLError("URL must include a hostname.")

    if allow_private_network:
        return cleaned

    if host in ("localhost", "0.0.0.0", "ip6-localhost") or host.endswith(".localhost") or host.endswith(".local"):
        raise UnsafeURLError(
            f"Blocked local/private host {host!r} (enable web_search.allow_private_network in /config to allow)."
        )

    # Literal IP check first.
    parsed_ip = None
    try:
        parsed_ip = ipaddress.ip_address(host)
    except ValueError:
        parsed_ip = None

    if parsed_ip is not None:
        if _is_blocked_ip(host):
            raise UnsafeURLError(
                f"Blocked private/loopback IP {host!r} (enable web_search.allow_private_network in /config to allow)."
            )
        return cleaned

    if resolve_dns:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror:
            # Let the actual HTTP/browser stack report DNS failures cleanly.
            return cleaned
        for info in infos:
            sockaddr = info[4]
            if not sockaddr:
                continue
            resolved_ip = str(sockaddr[0])
            if _is_blocked_ip(resolved_ip):
                raise UnsafeURLError(
                    f"Host {host!r} resolves to private/loopback IP {resolved_ip!r} "
                    "(enable web_search.allow_private_network in /config to allow)."
                )
    return cleaned


def extract_domain(url: str) -> str:
    """Extract normalized lowercase hostname from a URL."""
    parsed = urlparse(str(url or "").strip())
    return (parsed.hostname or "").strip().lower().rstrip(".")


def canonicalize_url(url: str) -> str:
    """Normalize a URL for cross-engine deduplication."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "https").lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return raw
    port = parsed.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    netloc = f"{host}:{port}" if port else host
    path = parsed.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    kept_params = [
        (k, v)
        for k, v in parse_qsl(parsed.query, keep_blank_values=False)
        if not k.lower().startswith("utm_") and k.lower() not in _TRACKING_PARAMS
    ]
    kept_params.sort()
    query = urlencode(kept_params)
    return urlunparse((scheme, netloc, path, "", query, ""))
