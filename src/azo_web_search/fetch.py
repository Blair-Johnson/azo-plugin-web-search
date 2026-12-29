"""Tier 1 fast stealth HTTP fetcher (`curl_cffi`), Markdown extraction, and gate detection."""

from __future__ import annotations

import base64
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from html.parser import HTMLParser
import mimetypes
import os
from pathlib import Path
import re
import tempfile
import threading
import time
from typing import Any
from urllib.parse import unquote, urljoin, urlparse

from azo_web_search.security import UnsafeURLError, validate_url

MAX_RESPONSE_BYTES = 5 * 1024 * 1024
MAX_BINARY_ATTACHMENT_BYTES = 20 * 1024 * 1024
DEFAULT_MAX_DOWNLOAD_BYTES = 500 * 1024 * 1024
DOWNLOAD_CHUNK_BYTES = 64 * 1024
HTML_DOWNLOAD_PROBE_BYTES = 128 * 1024
MAX_REDIRECTS = 8

_CHALLENGE_TITLE_RE = re.compile(
    r"(just a moment|attention required|verify you are human|are you a robot|human verification|access denied|security check)",
    re.IGNORECASE,
)
_CHALLENGE_BODY_MARKERS: tuple[str, ...] = (
    "challenges.cloudflare.com/turnstile",
    "cf-challenge",
    "cf_chl_opt",
    "__cf_chl_",
    "g-recaptcha",
    "google.com/recaptcha/api.js",
    "recaptcha.net/recaptcha/api.js",
    "h-captcha",
    "hcaptcha.com/1/api.js",
    "captcha-delivery.com",
    "px-captcha",
    "verify you are human",
)
_CHALLENGE_FRAME_MARKERS: tuple[str, ...] = (
    "google.com/recaptcha",
    "recaptcha.net/recaptcha",
    "challenges.cloudflare.com",
    "hcaptcha.com/captcha",
    "newassets.hcaptcha.com",
    "arkoselabs.com",
    "funcaptcha.com",
    "geo.captcha-delivery.com",
)
_LOGIN_PATH_MARKERS: tuple[str, ...] = ("/login", "/signin", "/sign-in", "/auth/login", "/sso/")
_JS_CHALLENGE_MARKERS: tuple[str, ...] = (
    "pow_challenge_data",
    "js_challenge",
    "anubis_challenge",
    "checking your browser before accessing",
)
_JS_SHELL_MARKERS: tuple[str, ...] = (
    "you need to enable javascript to run this app",
    "please enable javascript",
    "javascript is required",
    "enable javascript and cookies to continue",
    "__next_data__",
)

_ESCALATABLE_CURL_CODES: frozenset[int] = frozenset({16, 35, 52, 56, 92})
_ESCALATABLE_CURL_MSG_RE = re.compile(
    r"(curl:\s*\((?:16|35|52|56|92)\)|http/2\s+stream\s+\d+\s+reset|err_http2_protocol_error)",
    re.IGNORECASE,
)


def is_escalatable_http_error(exc: BaseException) -> bool:
    """Return True iff *exc* is a transport/protocol anti-bot reset safe to retry via Camoufox."""
    if isinstance(exc, (UnsafeURLError, FileExistsError, PermissionError, ValueError, TimeoutError)):
        return False
    code = getattr(exc, "code", None)
    if isinstance(code, int):
        if code == 60:  # CURLE_PEER_FAILED_VERIFICATION / CertificateVerifyError
            return False
        if code in _ESCALATABLE_CURL_CODES:
            return True
    msg = str(exc)
    if "cancelled" in msg.lower():
        return False
    return bool(_ESCALATABLE_CURL_MSG_RE.search(msg))


@dataclass
class GateInspection:
    needs_browser: bool = False
    needs_human_handoff: bool = False
    reason: str = ""


@dataclass
class HttpFetchResult:
    url: str
    status: int
    content_type: str
    title: str
    content: str
    raw_html: str = ""
    gate: GateInspection | None = None
    attachments: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class DownloadResult:
    url: str
    status: int
    path: str = ""
    filename: str = ""
    content_type: str = ""
    bytes_written: int = 0
    total_bytes: int | None = None
    elapsed_seconds: float = 0.0
    tier: str = "curl_cffi"
    gate: GateInspection | None = None


_CD_FILENAME_STAR_RE = re.compile(r"filename\*\s*=\s*(?:[^']*''|\"[^']*''?)([^;\r\n\"]+)", re.IGNORECASE)
_CD_FILENAME_QUOTED_RE = re.compile(r'filename\s*=\s*"([^"\r\n]+)"', re.IGNORECASE)
_CD_FILENAME_PLAIN_RE = re.compile(r"filename\s*=\s*([^;\r\n\"']+)", re.IGNORECASE)


def _truncate_utf8(name: str, max_bytes: int = 200) -> str:
    encoded = name.encode("utf-8")
    if len(encoded) <= max_bytes:
        return name
    stem, suffix = _split_stem_and_suffix(name)
    suf_bytes = suffix.encode("utf-8")
    if len(suf_bytes) < max_bytes:
        budget = max_bytes - len(suf_bytes)
        trimmed_stem = stem.encode("utf-8")[:budget].decode("utf-8", errors="ignore").rstrip("._- ")
        if trimmed_stem:
            return f"{trimmed_stem}{suffix}"
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def _sanitize_filename(raw: str) -> str:
    cleaned = unquote(str(raw or "")).strip().strip('"').strip("'")
    cleaned = cleaned.replace("\\", "/")
    base = cleaned.rsplit("/", 1)[-1].strip()
    base = re.sub(r"[\x00-\x1f]", "", base)
    # Strip leading dots so untrusted servers cannot drop hidden dotfiles (e.g. .bashrc, .env).
    base = base.lstrip(".").strip()
    if not base or base in {".", ".."}:
        return ""
    return _truncate_utf8(base, 200)


def parse_content_disposition_filename(header: str) -> str:
    """Extract and sanitize a filename from an HTTP Content-Disposition header."""
    if not header:
        return ""
    for pattern in (_CD_FILENAME_STAR_RE, _CD_FILENAME_QUOTED_RE, _CD_FILENAME_PLAIN_RE):
        m = pattern.search(header)
        if m:
            candidate = _sanitize_filename(m.group(1))
            if candidate:
                return candidate
    return ""


_COMPOUND_SUFFIXES: tuple[str, ...] = (
    ".tar.gz",
    ".tar.bz2",
    ".tar.xz",
    ".tar.zst",
    ".tar.lz4",
    ".tar.lzma",
    ".tar.br",
)


def _split_stem_and_suffix(name: str) -> tuple[str, str]:
    lower = name.lower()
    for compound in _COMPOUND_SUFFIXES:
        if lower.endswith(compound) and len(name) > len(compound):
            return name[: -len(compound)], name[-len(compound) :]
    p = Path(name)
    return p.stem, p.suffix


def _uniquify_path(dest: Path) -> Path:
    if not os.path.lexists(dest):
        return dest
    stem, suffix = _split_stem_and_suffix(dest.name)
    parent = dest.parent
    for idx in range(1, 10_000):
        candidate = parent / f"{stem}_{idx}{suffix}"
        if not os.path.lexists(candidate):
            return candidate
    raise FileExistsError(f"Could not find a free filename next to {dest}.")


def is_directory_save_target(path: str, *, cwd: str = "") -> bool:
    raw = str(path or "").strip()
    if not raw:
        return True
    if raw.endswith("/") or (os.sep != "/" and raw.endswith(os.sep)):
        return True
    base_dir = Path(cwd).expanduser() if cwd else Path.cwd()
    expanded = Path(raw).expanduser()
    resolved = expanded if expanded.is_absolute() else (base_dir / expanded)
    return resolved.exists() and resolved.is_dir()


def create_temp_part_file(dest_dir: Path) -> Path:
    """Create an unpredictable, O_EXCL 0o600 sibling .part file safely."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(dest_dir), prefix=".azo-", suffix=".part")
    os.close(fd)
    return Path(tmp_name)


def commit_temp_file(part_path: Path, dest: Path, *, overwrite: bool, auto_uniquify: bool) -> Path:
    """Move a finished .part file to dest atomically without TOCTOU overwrite when overwrite=False."""
    if overwrite:
        os.replace(part_path, dest)
        return dest

    candidate = dest
    for _ in range(10_000):
        try:
            os.link(part_path, candidate)
            os.unlink(part_path)
            return candidate
        except FileExistsError:
            if not auto_uniquify:
                raise FileExistsError(
                    f"Destination already exists: {candidate} (pass overwrite=true to replace it)."
                ) from None
            candidate = _uniquify_path(dest)
        except OSError:
            # Filesystems without hardlink support (e.g. FAT/FUSE): re-check lexists before replace.
            if os.path.lexists(candidate):
                if not auto_uniquify:
                    raise FileExistsError(
                        f"Destination already exists: {candidate} (pass overwrite=true to replace it)."
                    ) from None
                candidate = _uniquify_path(dest)
            os.replace(part_path, candidate)
            return candidate
    raise FileExistsError(f"Could not allocate a unique filename next to {dest}.")


def resolve_download_path(
    path: str,
    *,
    cwd: str = "",
    url: str = "",
    content_disposition: str = "",
    content_type: str = "",
    suggested_filename: str = "",
    overwrite: bool = False,
) -> Path:
    """Resolve destination path on disk from user path, session cwd, and server filename hints."""
    base_dir = Path(cwd).expanduser() if cwd else Path.cwd()
    mime = content_type.split(";", 1)[0].strip().lower()
    derived = (
        _sanitize_filename(suggested_filename)
        or parse_content_disposition_filename(content_disposition)
        or _sanitize_filename(_filename_from_url(url, mime or "application/octet-stream"))
        or "download"
    )

    raw = str(path or "").strip()
    if not raw:
        target_dir = base_dir
        dest = target_dir / derived
        return dest if overwrite else _uniquify_path(dest)

    trailing_dir = raw.endswith("/") or (os.sep != "/" and raw.endswith(os.sep))
    expanded = Path(raw).expanduser()
    resolved = expanded if expanded.is_absolute() else (base_dir / expanded)
    if trailing_dir or (resolved.exists() and resolved.is_dir()):
        dest = resolved / derived
        return dest if overwrite else _uniquify_path(dest)

    if os.path.lexists(resolved) and not overwrite:
        raise FileExistsError(f"Destination already exists: {resolved} (pass overwrite=true to replace it).")
    return resolved


def preflight_download_path(path: str, *, cwd: str = "", overwrite: bool = False) -> None:
    """Fail fast before starting network I/O if an explicit file path already exists."""
    raw = str(path or "").strip()
    if not raw or overwrite:
        return
    if raw.endswith("/") or (os.sep != "/" and raw.endswith(os.sep)):
        return
    base_dir = Path(cwd).expanduser() if cwd else Path.cwd()
    expanded = Path(raw).expanduser()
    resolved = expanded if expanded.is_absolute() else (base_dir / expanded)
    if os.path.lexists(resolved) and not resolved.is_dir():
        raise FileExistsError(f"Destination already exists: {resolved} (pass overwrite=true to replace it).")


def _filename_from_url(url: str, mime: str) -> str:
    parsed = urlparse(url)
    if mime == "text/html":
        ext = ".html"
    elif mime == "image/jpeg":
        ext = ".jpg"
    elif mime == "application/octet-stream":
        ext = ""
    else:
        ext = mimetypes.guess_extension(mime) or ""

    candidate = parsed.path.rsplit("/", 1)[-1].strip()
    if candidate and candidate not in {".", ".."} and "/" not in candidate and "\\" not in candidate:
        name = candidate[:120]
        if ext and not name.lower().endswith(ext) and mimetypes.guess_type(name)[0] is None:
            name = f"{name}{ext}"
        return name

    host = (parsed.hostname or "").strip().lower()
    if host.startswith("www."):
        host = host[4:]
    safe_host = re.sub(r"[^a-z0-9._-]+", "_", host).strip("._-")
    if safe_host:
        return f"{safe_host[:100]}{ext}"
    return f"download{ext}"


def _is_binary_attachment_mime(content_type: str, url: str) -> str | None:
    mime = content_type.split(";", 1)[0].strip().lower()
    if mime == "image/jpg":
        mime = "image/jpeg"
    if not mime or mime == "application/octet-stream":
        guessed = (mimetypes.guess_type(url)[0] or "").strip().lower()
        if guessed:
            mime = "image/jpeg" if guessed == "image/jpg" else guessed
    if mime.startswith(("image/", "audio/", "video/")) and mime != "image/svg+xml":
        return mime
    if mime == "application/pdf":
        return mime
    return None


def extract_title(html: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    if not m:
        return ""
    return re.sub(r"\s+", " ", m.group(1)).strip()


def _normalize_html_tables(html: str) -> str:
    """Flatten nested lists and block wrappers inside table cells so trafilatura preserves them."""
    if "<table" not in html.lower():
        return html
    try:
        from bs4 import BeautifulSoup

        soup = BeautifulSoup(html, "lxml")
        changed = False
        for cell in soup.find_all(["td", "th"]):
            if cell.find("table") is not None:
                continue
            for lst in list(cell.find_all(["ul", "ol"])):
                items = [
                    li.get_text(" ", strip=True)
                    for li in lst.find_all("li", recursive=False)
                    if li.get_text(" ", strip=True)
                ]
                if items:
                    lst.replace_with("; ".join(items))
                    changed = True
            for blk in list(cell.find_all(["div", "p"])):
                blk.insert_before(" ")
                blk.unwrap()
                changed = True
        return str(soup) if changed else html
    except Exception:
        return html


def extract_markdown(html: str, url: str = "") -> str:
    """Extract clean readable Markdown from HTML using trafilatura + markdownify fallback."""
    if not html or not html.strip():
        return ""

    prepared = _normalize_html_tables(html)

    extracted = ""
    try:
        import trafilatura

        extracted = (
            trafilatura.extract(
                prepared,
                url=url or None,
                output_format="markdown",
                include_links=True,
                include_tables=True,
                include_formatting=True,
                favor_recall=True,
            )
            or ""
        ).strip()
    except Exception:
        extracted = ""

    if len(extracted) >= 250:
        return extracted

    # Fallback: strip boilerplate tags and convert remaining DOM via markdownify.
    try:
        from bs4 import BeautifulSoup
        from markdownify import markdownify as md

        soup = BeautifulSoup(prepared, "lxml")
        for tag in soup(["script", "style", "noscript", "svg", "iframe", "template"]):
            tag.decompose()
        main = soup.find("main") or soup.find("article") or soup.body or soup
        fallback = md(str(main), heading_style="ATX", strip=["img"]).strip()
        fallback = re.sub(r"\n{3,}", "\n\n", fallback)
        if len(fallback) > len(extracted):
            return fallback
    except Exception:
        pass

    if extracted:
        return extracted

    # Pure-stdlib text fallback if trafilatura/markdownify are unavailable or return empty.
    return _strip_html_stdlib(html)


class _TextExtractor(HTMLParser):
    _SKIP = frozenset({"script", "style", "noscript", "svg", "template"})

    def __init__(self) -> None:
        super().__init__()
        self._skip_depth = 0
        self._parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in self._SKIP:
            self._skip_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in self._SKIP and self._skip_depth > 0:
            self._skip_depth -= 1
        elif tag.lower() in ("p", "div", "h1", "h2", "h3", "h4", "li", "br", "tr"):
            self._parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._parts.append(data)

    def get_text(self) -> str:
        raw = "".join(self._parts)
        lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in raw.splitlines()]
        return re.sub(r"\n{3,}", "\n\n", "\n".join(ln for ln in lines if ln)).strip()


def _strip_html_stdlib(html: str) -> str:
    parser = _TextExtractor()
    parser.feed(html)
    parser.close()
    return parser.get_text()


def inspect_page_gate(
    *,
    status: int,
    url: str,
    html: str,
    extracted_text: str,
    frame_urls: Sequence[str] = (),
    allow_thin_script_escalation: bool = True,
) -> GateInspection:
    """Classify whether a page is normal, needs headless JS render, or needs user handoff."""
    lower_html = (html or "").lower()
    title = extract_title(html or "")
    text_len = len((extracted_text or "").strip())
    lower_frames = [str(u or "").lower() for u in (frame_urls or ())]
    has_challenge_frame = any(
        marker in furl for furl in lower_frames for marker in _CHALLENGE_FRAME_MARKERS
    )

    # 1. Explicit CAPTCHA / Turnstile / human-verification challenge (main HTML or child iframe).
    if (
        has_challenge_frame
        or _CHALLENGE_TITLE_RE.search(title)
        or any(marker in lower_html for marker in _CHALLENGE_BODY_MARKERS)
    ):
        if text_len < 1200 or status in (401, 403, 429, 503):
            return GateInspection(
                needs_browser=True,
                needs_human_handoff=True,
                reason=f"Verification/CAPTCHA gate detected (HTTP {status}, title={title!r}).",
            )

    # 2. Explicit login redirect / auth wall with little readable content.
    lower_url = (url or "").lower()
    if status == 401 or (any(p in lower_url for p in _LOGIN_PATH_MARKERS) and text_len < 800):
        return GateInspection(
            needs_browser=True,
            needs_human_handoff=True,
            reason=f"Login wall detected (HTTP {status}).",
        )

    # 3. Anti-bot 403/503/429 without explicit CAPTCHA: try headless Camoufox first.
    if status in (403, 429, 503) and text_len < 800:
        return GateInspection(
            needs_browser=True,
            needs_human_handoff=False,
            reason=f"HTTP {status} response with thin content; escalating to Camoufox.",
        )

    # 3b. Automated JS/PoW challenge (solvable by headless Camoufox without human handoff).
    if (
        any(marker in lower_html for marker in _JS_CHALLENGE_MARKERS)
        or "js_challenge=" in lower_url
    ) and text_len < 1200:
        return GateInspection(
            needs_browser=True,
            needs_human_handoff=False,
            reason="JavaScript/PoW challenge detected; escalating to Camoufox.",
        )

    # 4. JS-only SPA shell or ultra-thin scripted HTML with minimal extracted text.
    if text_len < 220 and (
        any(marker in lower_html for marker in _JS_SHELL_MARKERS)
        or ('id="root"' in lower_html or 'id="app"' in lower_html or 'id="__next"' in lower_html)
    ):
        return GateInspection(
            needs_browser=True,
            needs_human_handoff=False,
            reason="JavaScript-rendered shell detected; escalating to Camoufox.",
        )

    if (
        allow_thin_script_escalation
        and status < 400
        and text_len < 50
        and ("<script" in lower_html or "<noscript" in lower_html)
    ):
        return GateInspection(
            needs_browser=True,
            needs_human_handoff=False,
            reason="Ultra-thin scripted HTML shell detected; escalating to Camoufox.",
        )

    return GateInspection(needs_browser=False, needs_human_handoff=False)


_RAW_TEXT_MIME_TYPES: frozenset[str] = frozenset({
    "text/plain",
    "text/markdown",
    "text/csv",
    "text/xml",
    "text/css",
    "text/javascript",
    "application/json",
    "application/xml",
    "application/javascript",
    "image/svg+xml",
})


def _is_raw_text_response(content_type: str, url: str) -> bool:
    mime = content_type.split(";", 1)[0].strip().lower()
    if mime in _RAW_TEXT_MIME_TYPES or (
        mime != "application/xhtml+xml" and mime.endswith(("+xml", "+json"))
    ):
        return True
    if not mime or mime == "application/octet-stream":
        lower_path = urlparse(url).path.lower()
        return lower_path.endswith((".svg", ".xml", ".json", ".txt", ".md", ".csv"))
    return False


class CurlCffiFetcher:
    """Fast TLS-impersonating HTTP fetcher (Tier 1) with hop-by-hop SSRF validation."""

    def __init__(self, *, impersonate: str = "chrome", timeout: float = 20.0) -> None:
        self.impersonate = impersonate
        self.timeout = timeout

    def fetch(
        self,
        url: str,
        *,
        allow_private_network: bool = False,
        session: Any | None = None,
    ) -> HttpFetchResult:
        current = validate_url(url, allow_private_network=allow_private_network)
        if session is None:
            from curl_cffi import requests as cffi_requests

            http_client = cffi_requests.Session(impersonate=self.impersonate)
            close_client = True
        else:
            http_client = session
            close_client = False

        resp: Any = None
        try:
            for _ in range(MAX_REDIRECTS + 1):
                resp = http_client.get(
                    current,
                    timeout=self.timeout,
                    allow_redirects=False,
                    stream=True,
                    headers={
                        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                        "Accept-Language": "en-US,en;q=0.9",
                    },
                )
                status = int(resp.status_code)
                if status in (301, 302, 303, 307, 308):
                    location = resp.headers.get("location") or resp.headers.get("Location")
                    if not location:
                        break
                    if hasattr(resp, "close"):
                        resp.close()
                    resp = None
                    current = validate_url(
                        urljoin(current, location),
                        allow_private_network=allow_private_network,
                    )
                    continue
                break
            else:
                raise RuntimeError(f"Too many redirects (>{MAX_REDIRECTS}) fetching {url}")

            assert resp is not None
            resp_headers = getattr(resp, "headers", None) or {}
            content_type = str(resp_headers.get("content-type") or resp_headers.get("Content-Type") or "").lower()
            status = int(resp.status_code)
            declared_len = self._parse_content_length(resp_headers)

            binary_mime = _is_binary_attachment_mime(content_type, current)
            if binary_mime is not None:
                filename = _filename_from_url(current, binary_mime)
                limit_mib = MAX_BINARY_ATTACHMENT_BYTES // (1024 * 1024)
                if declared_len is not None and declared_len > MAX_BINARY_ATTACHMENT_BYTES:
                    size_mib = declared_len / (1024 * 1024)
                    return HttpFetchResult(
                        url=current,
                        status=status,
                        content_type=binary_mime,
                        title=filename,
                        content=(
                            f"File is {size_mib:.1f} MiB ({binary_mime}), which exceeds the {limit_mib} MiB "
                            "inline attachment limit. Pass save_path to save it to disk instead."
                        ),
                        gate=GateInspection(),
                        attachments=[],
                    )
                full_bytes, exceeded = self._read_bounded_bytes(resp, MAX_BINARY_ATTACHMENT_BYTES)
                if exceeded:
                    size_hint = (
                        f"{declared_len / (1024 * 1024):.1f} MiB"
                        if declared_len is not None
                        else f">{limit_mib} MiB"
                    )
                    return HttpFetchResult(
                        url=current,
                        status=status,
                        content_type=binary_mime,
                        title=filename,
                        content=(
                            f"File is {size_hint} ({binary_mime}), which exceeds the {limit_mib} MiB "
                            "inline attachment limit. Pass save_path to save it to disk instead."
                        ),
                        gate=GateInspection(),
                        attachments=[],
                    )
                attachment = {
                    "data": base64.b64encode(full_bytes).decode("ascii"),
                    "mime_type": binary_mime,
                    "filename": filename,
                    "source_url": current,
                }
                return HttpFetchResult(
                    url=current,
                    status=status,
                    content_type=binary_mime,
                    title=filename,
                    content=f"[Attached {binary_mime} ({len(full_bytes):,} bytes): {filename}]",
                    gate=GateInspection(),
                    attachments=[attachment],
                )

            raw_bytes, _ = self._read_bounded_bytes(resp, MAX_RESPONSE_BYTES)
            text_body = raw_bytes.decode("utf-8", errors="replace")
            if _is_raw_text_response(content_type, current):
                return HttpFetchResult(
                    url=current,
                    status=status,
                    content_type=content_type or "text/plain",
                    title=_filename_from_url(current, content_type.split(";", 1)[0].strip() or "text/plain"),
                    content=text_body,
                    gate=GateInspection(),
                )

            title = extract_title(text_body)
            markdown = extract_markdown(text_body, url=current)
            gate = inspect_page_gate(
                status=status,
                url=current,
                html=text_body,
                extracted_text=markdown,
            )
            return HttpFetchResult(
                url=current,
                status=status,
                content_type=content_type or "text/html",
                title=title,
                content=markdown,
                raw_html=text_body,
                gate=gate,
            )
        finally:
            if resp is not None and hasattr(resp, "close"):
                try:
                    resp.close()
                except Exception:
                    pass
            if close_client and hasattr(http_client, "close"):
                http_client.close()

    def download(
        self,
        url: str,
        *,
        path: str = "",
        cwd: str = "",
        overwrite: bool = False,
        max_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES,
        allow_private_network: bool = False,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        cancel_event: threading.Event | None = None,
        session: Any | None = None,
    ) -> DownloadResult:
        """Stream a URL directly to disk with SSRF checks, atomic writes, and live byte progress."""
        preflight_download_path(path, cwd=cwd, overwrite=overwrite)
        current = validate_url(url, allow_private_network=allow_private_network)
        if session is None:
            from curl_cffi import requests as cffi_requests

            http_client = cffi_requests.Session(impersonate=self.impersonate)
            close_client = True
        else:
            http_client = session
            close_client = False

        req_headers = {
            "Accept": "*/*",
            "Accept-Language": "en-US,en;q=0.9",
        }
        if headers:
            req_headers.update(headers)

        initial_origin = self._url_origin(current)
        send_cookies = dict(cookies) if cookies else None
        part_path: Path | None = None
        resp: Any = None
        started = time.monotonic()
        try:
            for _ in range(MAX_REDIRECTS + 1):
                if cancel_event is not None and cancel_event.is_set():
                    raise RuntimeError("Download cancelled.")
                get_kwargs: dict[str, Any] = {
                    "timeout": max(self.timeout, 60.0),
                    "allow_redirects": False,
                    "headers": req_headers,
                    "stream": True,
                }
                # Never forward authenticated origin cookies across cross-origin redirects.
                if send_cookies and self._url_origin(current) == initial_origin:
                    get_kwargs["cookies"] = send_cookies
                resp = http_client.get(current, **get_kwargs)
                status = int(resp.status_code)
                if status in (301, 302, 303, 307, 308):
                    location = resp.headers.get("location") or resp.headers.get("Location")
                    if not location:
                        break
                    if hasattr(resp, "close"):
                        resp.close()
                    resp = None
                    current = validate_url(
                        urljoin(current, location),
                        allow_private_network=allow_private_network,
                    )
                    if send_cookies and self._url_origin(current) != initial_origin:
                        send_cookies = None
                        if hasattr(http_client, "cookies") and hasattr(http_client.cookies, "clear"):
                            try:
                                http_client.cookies.clear()
                            except Exception:
                                pass
                    continue
                break
            else:
                raise RuntimeError(f"Too many redirects (>{MAX_REDIRECTS}) downloading {url}")

            assert resp is not None
            status = int(resp.status_code)
            resp_headers = getattr(resp, "headers", None) or {}
            content_type = str(
                resp_headers.get("content-type") or resp_headers.get("Content-Type") or ""
            ).strip()
            mime = content_type.split(";", 1)[0].strip().lower() or "application/octet-stream"
            content_disp = str(
                resp_headers.get("content-disposition") or resp_headers.get("Content-Disposition") or ""
            )

            if status in (401, 403, 429, 503):
                snippet = self._read_small_snippet(resp)
                gate = inspect_page_gate(
                    status=status,
                    url=current,
                    html=snippet,
                    extracted_text=extract_markdown(snippet, url=current) if snippet else "",
                )
                if not gate.needs_browser:
                    gate = GateInspection(
                        needs_browser=True,
                        needs_human_handoff=(status == 401),
                        reason=f"HTTP {status} response while downloading {current}.",
                    )
                return DownloadResult(
                    url=current,
                    status=status,
                    content_type=mime,
                    gate=gate,
                )

            if status >= 400:
                raise RuntimeError(f"HTTP {status} downloading {current}")

            total_bytes: int | None = None
            raw_cl = resp_headers.get("content-length") or resp_headers.get("Content-Length")
            if raw_cl is not None:
                try:
                    parsed_cl = int(str(raw_cl).strip())
                    if parsed_cl > 0:
                        total_bytes = parsed_cl
                except ValueError:
                    total_bytes = None

            if max_bytes > 0 and total_bytes is not None and total_bytes > max_bytes:
                limit_mb = max_bytes / (1024 * 1024)
                size_mb = total_bytes / (1024 * 1024)
                raise ValueError(
                    f"Remote file is {size_mb:.1f} MB, which exceeds web_search.max_download_mb ({limit_mb:g} MB)."
                )

            chunks_iter = self._iter_response_chunks(resp)
            initial_chunks: list[bytes] = []
            buffered_bytes = 0
            probe_reached_eof = False
            if mime == "text/html":
                probe_reached_eof = True
                for chunk in chunks_iter:
                    if cancel_event is not None and cancel_event.is_set():
                        raise RuntimeError("Download cancelled.")
                    if not chunk:
                        continue
                    initial_chunks.append(chunk)
                    buffered_bytes += len(chunk)
                    if max_bytes > 0 and buffered_bytes > max_bytes:
                        limit_mb = max_bytes / (1024 * 1024)
                        raise ValueError(
                            f"Download exceeded web_search.max_download_mb ({limit_mb:g} MB) and was aborted."
                        )
                    if buffered_bytes >= HTML_DOWNLOAD_PROBE_BYTES:
                        probe_reached_eof = False
                        break
            else:
                for chunk in chunks_iter:
                    if chunk:
                        initial_chunks.append(chunk)
                        break

            # If a download URL returned an HTML challenge/login/PoW gate instead of the target content,
            # signal browser escalation rather than saving a challenge page to disk.
            if mime == "text/html" and initial_chunks:
                probe_bytes = b"".join(initial_chunks)[:HTML_DOWNLOAD_PROBE_BYTES]
                probe_text = probe_bytes.decode("utf-8", errors="replace")
                allow_thin = probe_reached_eof or ("</body>" in probe_text.lower())
                gate = inspect_page_gate(
                    status=status,
                    url=current,
                    html=probe_text,
                    extracted_text=extract_markdown(probe_text, url=current),
                    allow_thin_script_escalation=allow_thin,
                )
                if gate.needs_browser or gate.needs_human_handoff:
                    return DownloadResult(
                        url=current,
                        status=status,
                        content_type=mime,
                        gate=gate,
                    )

            auto_uniquify = is_directory_save_target(path, cwd=cwd)
            dest = resolve_download_path(
                path,
                cwd=cwd,
                url=current,
                content_disposition=content_disp,
                content_type=mime,
                overwrite=overwrite,
            )
            part_path = create_temp_part_file(dest.parent)

            bytes_written = 0
            last_progress_at = 0.0

            def _emit_progress(force: bool = False) -> None:
                nonlocal last_progress_at
                if on_progress is None:
                    return
                now = time.monotonic()
                if not force and (now - last_progress_at) < 0.5:
                    return
                elapsed = max(0.001, now - started)
                speed_bps = bytes_written / elapsed
                eta_seconds = (
                    max(0.0, (total_bytes - bytes_written) / speed_bps)
                    if total_bytes and speed_bps > 0 and bytes_written < total_bytes
                    else None
                )
                on_progress({
                    "kind": "download_progress",
                    "url": current,
                    "path": str(dest),
                    "filename": dest.name,
                    "content_type": mime,
                    "bytes_downloaded": bytes_written,
                    "total_bytes": total_bytes,
                    "speed_bps": speed_bps,
                    "eta_seconds": eta_seconds,
                })
                last_progress_at = now

            _emit_progress(force=True)
            with part_path.open("wb") as fh:
                for chunk in initial_chunks:
                    if cancel_event is not None and cancel_event.is_set():
                        raise RuntimeError("Download cancelled.")
                    bytes_written += len(chunk)
                    if max_bytes > 0 and bytes_written > max_bytes:
                        limit_mb = max_bytes / (1024 * 1024)
                        raise ValueError(
                            f"Download exceeded web_search.max_download_mb ({limit_mb:g} MB) and was aborted."
                        )
                    fh.write(chunk)
                    _emit_progress()

                for chunk in chunks_iter:
                    if cancel_event is not None and cancel_event.is_set():
                        raise RuntimeError("Download cancelled.")
                    if not chunk:
                        continue
                    bytes_written += len(chunk)
                    if max_bytes > 0 and bytes_written > max_bytes:
                        limit_mb = max_bytes / (1024 * 1024)
                        raise ValueError(
                            f"Download exceeded web_search.max_download_mb ({limit_mb:g} MB) and was aborted."
                        )
                    fh.write(chunk)
                    _emit_progress()

            dest = commit_temp_file(part_path, dest, overwrite=overwrite, auto_uniquify=auto_uniquify)
            part_path = None
            elapsed = max(0.0, time.monotonic() - started)
            _emit_progress(force=True)
            return DownloadResult(
                url=current,
                status=status,
                path=str(dest),
                filename=dest.name,
                content_type=mime,
                bytes_written=bytes_written,
                total_bytes=total_bytes or bytes_written,
                elapsed_seconds=elapsed,
                tier="curl_cffi",
                gate=GateInspection(),
            )
        finally:
            if resp is not None and hasattr(resp, "close"):
                try:
                    resp.close()
                except Exception:
                    pass
            if part_path is not None and part_path.exists():
                try:
                    part_path.unlink()
                except OSError:
                    pass
            if close_client and hasattr(http_client, "close"):
                http_client.close()

    @staticmethod
    def _url_origin(raw_url: str) -> tuple[str, str, int]:
        parsed = urlparse(raw_url)
        scheme = (parsed.scheme or "https").lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        try:
            port = parsed.port or (443 if scheme == "https" else 80)
        except ValueError:
            port = 443 if scheme == "https" else 80
        return scheme, host, port

    @staticmethod
    def _parse_content_length(headers: Any) -> int | None:
        if not headers:
            return None
        raw = headers.get("content-length") or headers.get("Content-Length")
        if raw is None:
            return None
        try:
            val = int(str(raw).strip())
            return val if val >= 0 else None
        except ValueError:
            return None

    @classmethod
    def _read_bounded_bytes(cls, resp: Any, limit: int) -> tuple[bytes, bool]:
        """Read at most ``limit`` bytes from ``resp``, returning ``(data, exceeded)``."""
        buf = bytearray()
        for chunk in cls._iter_response_chunks(resp):
            if not chunk:
                continue
            remaining = (limit + 1) - len(buf)
            if remaining <= 0:
                return bytes(buf[:limit]), True
            buf.extend(chunk[:remaining])
            if len(buf) > limit:
                return bytes(buf[:limit]), True
        return bytes(buf), False

    @staticmethod
    def _iter_response_chunks(resp: Any):
        iter_fn = getattr(resp, "iter_content", None)
        if callable(iter_fn):
            try:
                yield from iter_fn(chunk_size=DOWNLOAD_CHUNK_BYTES)
                return
            except TypeError:
                yield from iter_fn()
                return
        raw = getattr(resp, "content", b"") or b""
        for i in range(0, len(raw), DOWNLOAD_CHUNK_BYTES):
            yield raw[i : i + DOWNLOAD_CHUNK_BYTES]

    @staticmethod
    def _read_small_snippet(resp: Any, limit: int = 32768) -> str:
        try:
            buf = bytearray()
            for chunk in CurlCffiFetcher._iter_response_chunks(resp):
                if not chunk:
                    continue
                buf.extend(chunk[: max(0, limit - len(buf))])
                if len(buf) >= limit:
                    break
            return buf.decode("utf-8", errors="replace")
        except Exception:
            return ""
