"""Agent Zoo web search & Camoufox browsing plugin (Sans-I/O host layer).

This file runs inside the host Agent Zoo Python interpreter and intentionally
imports only the Python standard library plus Agent Zoo / agent-utils host
packages. All heavy dependencies (`ddgs`, `curl_cffi`, `camoufox`, `playwright`,
`trafilatura`, `markdownify`) live in the plugin's private Pixi workspace and
execute inside a lazily started NDJSON sidecar subprocess.
"""

from __future__ import annotations

import base64
import binascii
from collections import deque
from collections.abc import Callable, Generator, Mapping
from dataclasses import dataclass, field
import ipaddress
import json
import logging
import mimetypes
import os
from pathlib import Path
import queue
import re
import signal
import subprocess
import sys
import threading
import time
from typing import Any
from urllib.parse import urlparse

from agent_utils.core.events import (
    Event,
    IoCompleted,
    IoFailed,
    IoInterrupted,
    IoLost,
    IoProgress,
    ReadinessReady,
    RenderRequested,
    SessionRestored,
    ToolCallFinished,
    TurnSettled,
)
from agent_utils.core.io import IoCall, IoRequest, OpId
from agent_utils.core.pipeline import EmitFn, Feature
from agent_utils.core.state import DurableSpec, State, ToolCall
from agent_utils.core.tool import Tool
from agent_utils.features.core import IoFence, SchemaPublisher, UnknownToolFallback
from agent_utils.features.interrupts import InterruptDelivery, InterruptQueued
from agent_zoo.durability import (
    PluginConfigBox,
    PluginStorage,
    ThreadPoolDriver,
)
from agent_zoo.events import EmitNotice, SetStatus
from agent_zoo.features.settings import Setting, SettingError

log = logging.getLogger("agent_zoo_user_plugin.web_search")

PLUGIN_NAME = "web_search"
REPO_PLUGIN_NAME = "azo-plugin-web-search"
CONFIG_FILENAME = "settings.json"
IO_TAG = "web_search"

ACTIVATION_CHOICES: tuple[str, ...] = ("always", "local_only", "off")
SEARCH_MODE_CHOICES: tuple[str, ...] = ("fallback", "merge", "searxng", "ddgs")
LOCAL_PROVIDERS: frozenset[str] = frozenset({
    "ollama",
    "llama.cpp",
    "llamacpp",
    "llama_cpp",
    "vllm",
    "lmstudio",
    "lm_studio",
    "local",
    "mlx",
    "sglang",
    "koboldcpp",
})
LOCAL_TAGS: frozenset[str] = frozenset({"local", "local-llm", "web-search", "web_search"})

DEFAULT_INLINE_MAX_CHARS = 6000
MIN_INLINE_MAX_CHARS = 1000
MAX_INLINE_MAX_CHARS = 50000
DEFAULT_IDLE_SECONDS = 600
MIN_IDLE_SECONDS = 30
MAX_IDLE_SECONDS = 86400
DEFAULT_MAX_DOWNLOAD_MB = 500
MIN_MAX_DOWNLOAD_MB = 0
MAX_MAX_DOWNLOAD_MB = 10240
DEFAULT_HANDOFF_TIMEOUT = 300.0
DEFAULT_DOWNLOAD_TIMEOUT = 1800.0
STARTUP_TIMEOUT = 15.0
SHUTDOWN_TIMEOUT = 5.0
_DEFAULT_MAX_ATTACHMENTS = 10
_DEFAULT_MAX_ATTACHMENT_BYTES_EACH = 20 * 1024 * 1024
_DEFAULT_MAX_ATTACHMENT_BYTES_TOTAL = 40 * 1024 * 1024
_STANDARD_MIME_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*$")

DEFAULT_SETTINGS: dict[str, Any] = {
    "activation": "always",
    "search_mode": "fallback",
    "searxng_url": "",
    "auto_escalate": True,
    "auto_handoff": True,
    "browser_enabled": True,
    "allow_private_network": False,
    "inline_max_chars": DEFAULT_INLINE_MAX_CHARS,
    "idle_seconds": DEFAULT_IDLE_SECONDS,
    "max_download_mb": DEFAULT_MAX_DOWNLOAD_MB,
    "download_dir": "",
}


# ---------------------------------------------------------------------------
# Configuration validation & local-model detection
# ---------------------------------------------------------------------------


def _validate_searxng_url(value: Any) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise SettingError("SearXNG URL must be a string.")
    cleaned = value.strip().rstrip("/")
    if not cleaned:
        return ""
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise SettingError("SearXNG URL must be an http:// or https:// URL (or empty to disable).")
    return cleaned


def _validate_choice(value: Any, choices: tuple[str, ...], label: str) -> str:
    text = str(value or "").strip()
    if text not in choices:
        raise SettingError(f"{label} must be one of: {', '.join(choices)}.")
    return text


def _validate_int_range(value: Any, *, lo: int, hi: int, label: str) -> int:
    if type(value) is not int or not (lo <= value <= hi):
        raise SettingError(f"{label} must be an integer between {lo} and {hi}.")
    return value


def _validate_config_doc(document: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(document, dict):
        raise ValueError("Web search plugin config must be a JSON object.")
    section = document.get(PLUGIN_NAME, {})
    if not isinstance(section, dict):
        raise ValueError("Web search plugin config section must be a JSON object.")
    merged = dict(DEFAULT_SETTINGS)
    merged.update(section)
    # Normalize known keys strictly enough to prevent bad persisted state.
    if merged["activation"] not in ACTIVATION_CHOICES:
        merged["activation"] = DEFAULT_SETTINGS["activation"]
    if merged["search_mode"] not in SEARCH_MODE_CHOICES:
        merged["search_mode"] = DEFAULT_SETTINGS["search_mode"]
    try:
        merged["searxng_url"] = _validate_searxng_url(merged.get("searxng_url", ""))
    except SettingError:
        merged["searxng_url"] = ""
    for bkey in ("auto_escalate", "auto_handoff", "browser_enabled", "allow_private_network"):
        merged[bkey] = bool(merged.get(bkey, DEFAULT_SETTINGS[bkey]))
    for ikey, lo, hi in (
        ("inline_max_chars", MIN_INLINE_MAX_CHARS, MAX_INLINE_MAX_CHARS),
        ("idle_seconds", MIN_IDLE_SECONDS, MAX_IDLE_SECONDS),
        ("max_download_mb", MIN_MAX_DOWNLOAD_MB, MAX_MAX_DOWNLOAD_MB),
    ):
        raw = merged.get(ikey, DEFAULT_SETTINGS[ikey])
        merged[ikey] = raw if type(raw) is int and lo <= raw <= hi else DEFAULT_SETTINGS[ikey]
    merged["download_dir"] = str(merged.get("download_dir") or "").strip()
    out = dict(document)
    out[PLUGIN_NAME] = merged
    return out


def _load_config_box(state_root: str | Path | None = None) -> PluginConfigBox:
    return PluginConfigBox(
        REPO_PLUGIN_NAME,
        config_filename=CONFIG_FILENAME,
        state_root=state_root,
        default={PLUGIN_NAME: dict(DEFAULT_SETTINGS)},
        validate=_validate_config_doc,
    )


def _current_settings(box: PluginConfigBox, runtime_config: Mapping[str, Any] | None = None) -> dict[str, Any]:
    merged = dict(DEFAULT_SETTINGS)
    # Apply static runtime_config defaults first so live /config edits persisted in box.data win.
    if isinstance(runtime_config, Mapping):
        cfg_sec = runtime_config.get(PLUGIN_NAME)
        if isinstance(cfg_sec, Mapping):
            merged.update(cfg_sec)
    if box.load_error is None:
        sec = box.data.get(PLUGIN_NAME)
        if isinstance(sec, Mapping):
            merged.update(sec)
    return _validate_config_doc({PLUGIN_NAME: merged})[PLUGIN_NAME]


def _is_local_host(hostname: str) -> bool:
    host = hostname.strip().lower().rstrip(".")
    if not host:
        return False
    if host in ("localhost", "0.0.0.0") or host.endswith(".local") or host.endswith(".lan"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return bool(ip.is_loopback or ip.is_private or ip.is_link_local)


def _iter_candidate_urls(model_cfg: Mapping[str, Any]) -> list[str]:
    urls: list[str] = []

    def _collect(mapping: Mapping[str, Any]) -> None:
        for url_key in ("base_url", "api_base", "endpoint", "url"):
            raw = mapping.get(url_key)
            if isinstance(raw, str) and raw.strip():
                urls.append(raw.strip())

    _collect(model_cfg)
    for val in model_cfg.values():
        if isinstance(val, Mapping):
            _collect(val)
            for sub_key in ("client", "request"):
                sub = val.get(sub_key)
                if isinstance(sub, Mapping):
                    _collect(sub)
    return urls


def is_local_model_active(state: State, config: Mapping[str, Any] | None = None) -> bool:
    """Return True if the session's active LLM profile targets a local endpoint."""
    try:
        from agent_zoo.llm.inference import resolve_profile

        profile = resolve_profile(state, config=config)
    except Exception:
        # When no model registry is configured (e.g., minimal/unit test pipelines),
        # treat as local so tools remain testable unless explicitly disabled.
        return True

    provider = str(getattr(profile, "provider", "") or "").strip().lower()
    if provider in LOCAL_PROVIDERS:
        return True

    model_cfg = getattr(profile, "model_config", None)
    if isinstance(model_cfg, Mapping):
        # resolve_profile wraps the selected model entry under model_config["llm"]["models"][name].
        llm_sec = model_cfg.get("llm")
        profile_name = str(getattr(profile, "name", "") or "")
        if isinstance(llm_sec, Mapping):
            models_map = llm_sec.get("models")
            if isinstance(models_map, Mapping):
                if profile_name and isinstance(models_map.get(profile_name), Mapping):
                    model_cfg = models_map[profile_name]
                elif len(models_map) == 1:
                    only = next(iter(models_map.values()))
                    if isinstance(only, Mapping):
                        model_cfg = only
        if model_cfg.get("local") is True:
            return True
        tags = model_cfg.get("tags", [])
        if isinstance(tags, str):
            tags = [tags]
        if isinstance(tags, (list, tuple, set)):
            lowered = {str(t).strip().lower() for t in tags}
            if lowered & LOCAL_TAGS:
                return True
        for raw_url in _iter_candidate_urls(model_cfg):
            parsed = urlparse(raw_url)
            if parsed.hostname and _is_local_host(parsed.hostname):
                return True
    return False


# ---------------------------------------------------------------------------
# Typed IO requests & plugin state
# ---------------------------------------------------------------------------


@dataclass
class WebSearchRequest(IoRequest):
    query: str = ""
    max_results: int = 8
    topic: str = "general"
    time_range: str = ""
    config: dict[str, Any] = field(default_factory=dict)


@dataclass
class WebFetchRequest(IoRequest):
    url: str = ""
    render: bool = False
    save_path: str = ""
    cwd: str = ""
    overwrite: bool = False
    config: dict[str, Any] = field(default_factory=dict)


@dataclass
class BrowserOpenRequest(IoRequest):
    url: str = ""
    wait_until: str = "domcontentloaded"
    config: dict[str, Any] = field(default_factory=dict)


@dataclass
class BrowserSnapshotRequest(IoRequest):
    mode: str = "aria"
    config: dict[str, Any] = field(default_factory=dict)


@dataclass
class BrowserActRequest(IoRequest):
    action: str = ""
    ref: str = ""
    text: str = ""
    key: str = ""
    pixels: int = 600
    url: str = ""
    wait_ms: int = 1000
    save_path: str = ""
    cwd: str = ""
    overwrite: bool = False
    config: dict[str, Any] = field(default_factory=dict)


@dataclass
class BrowserCloseRequest(IoRequest):
    config: dict[str, Any] = field(default_factory=dict)


@dataclass
class WebSearchDurableState:
    """Small durable history of fetched page buffers in this session."""

    recent_pages: list[dict[str, str]] = field(default_factory=list)


@dataclass
class WebSearchRuntimeState:
    """Process-local runtime tracking for detached background ops, handoffs, downloads, and MIME attachments."""

    active_handoff_ops: set[str] = field(default_factory=set)
    active_download_ops: set[str] = field(default_factory=set)
    last_browser_url: str = ""
    detached_ops: dict[str, dict[str, Any]] = field(default_factory=dict)
    inflight_download_progress: dict[str, dict[str, Any]] = field(default_factory=dict)
    pending_interrupt_attachments: list[tuple[str, list[dict[str, Any]]]] = field(default_factory=list)
    invocation_seq: int = 0


@dataclass(frozen=True)
class WebAttachment:
    """Validated binary attachment decoded from a sidecar web/browser result."""

    media_type: str
    data: bytes
    filename: str | None = None
    source_path: str = ""


def _attachment_limits() -> tuple[int, int, int]:
    try:
        from agent_zoo.features.attachments.validation import (
            MAX_USER_ATTACHMENT_BYTES_EACH,
            MAX_USER_ATTACHMENT_BYTES_TOTAL,
            MAX_USER_ATTACHMENTS,
        )

        return int(MAX_USER_ATTACHMENTS), int(MAX_USER_ATTACHMENT_BYTES_EACH), int(MAX_USER_ATTACHMENT_BYTES_TOTAL)
    except Exception:
        return _DEFAULT_MAX_ATTACHMENTS, _DEFAULT_MAX_ATTACHMENT_BYTES_EACH, _DEFAULT_MAX_ATTACHMENT_BYTES_TOTAL


def _normalize_mime(raw: Any) -> str:
    mt = str(raw or "").split(";", 1)[0].strip().lower()
    return "image/jpeg" if mt == "image/jpg" else mt


def _decode_web_attachment(item: Mapping[str, Any]) -> tuple[WebAttachment | None, str]:
    raw_data = item.get("data")
    raw_mime = item.get("mime_type") or item.get("mimeType") or item.get("media_type")
    source_uri = str(item.get("source_url") or item.get("source_path") or "").strip()
    raw_filename = str(item.get("filename") or "").strip()

    if not isinstance(raw_data, str) or not raw_data.strip():
        return None, "missing base64 payload"
    b64 = raw_data.strip()
    mime = _normalize_mime(raw_mime)
    if b64.startswith("data:") and ";base64," in b64[:128]:
        header, b64 = b64.split(";base64,", 1)
        if not mime or mime.endswith("/*"):
            mime = _normalize_mime(header[5:])
    b64 = re.sub(r"\s+", "", b64)
    _, max_each, _ = _attachment_limits()
    if not b64:
        return None, "missing base64 payload"
    if len(b64) > (max_each * 4 // 3) + 64:
        return None, f"payload exceeds {max_each:,}-byte attachment limit"
    try:
        raw_bytes = base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError):
        return None, "invalid base64 data"
    if not raw_bytes:
        return None, "empty payload"
    if len(raw_bytes) > max_each:
        return None, f"payload ({len(raw_bytes):,} bytes) exceeds {max_each:,}-byte limit"

    try:
        from agent_zoo.features.attachments.validation import (
            NATIVE_BLOB_MEDIA_TYPES,
            sniff_media_type,
            validate_tool_blob_data,
        )
    except Exception:
        sniff_media_type = None
        validate_tool_blob_data = None
        NATIVE_BLOB_MEDIA_TYPES = ()

    sniffed = sniff_media_type(raw_bytes) if callable(sniff_media_type) else None
    if not mime or mime.endswith("/*") or mime == "application/octet-stream":
        if sniffed:
            mime = sniffed
        elif source_uri:
            guessed = _normalize_mime(mimetypes.guess_type(source_uri)[0])
            if guessed:
                mime = guessed
    elif sniffed in NATIVE_BLOB_MEDIA_TYPES and mime in NATIVE_BLOB_MEDIA_TYPES and mime != sniffed:
        mime = sniffed

    if not mime or mime == "application/octet-stream" or not _STANDARD_MIME_RE.match(mime):
        return None, f"unsupported or missing media type {mime or 'unknown'!r}"

    filename: str | None = None
    candidate = raw_filename or (
        source_uri.rsplit("/", 1)[-1].split("?", 1)[0].split("#", 1)[0].strip() if source_uri else ""
    )
    if (
        candidate
        and candidate not in {".", ".."}
        and "/" not in candidate
        and "\\" not in candidate
        and "\x00" not in candidate
    ):
        filename = candidate[:120]

    if callable(validate_tool_blob_data) and mime in NATIVE_BLOB_MEDIA_TYPES:
        try:
            validate_tool_blob_data(mime, raw_bytes, filename or "attachment")
        except ValueError as exc:
            return None, str(exc)

    return WebAttachment(media_type=mime, data=raw_bytes, filename=filename, source_path=source_uri), ""


def _decode_payload_attachments(payload: Mapping[str, Any]) -> tuple[tuple[WebAttachment, ...], list[str]]:
    raw_items = payload.get("attachments")
    if not isinstance(raw_items, list) or not raw_items:
        return (), []
    max_count, _, max_total = _attachment_limits()
    attachments: list[WebAttachment] = []
    notes: list[str] = []
    total_bytes = 0
    for item in raw_items:
        if not isinstance(item, Mapping):
            continue
        if len(attachments) >= max_count:
            notes.append(f"[attachment omitted: exceeds {max_count}-attachment limit per tool call]")
            break
        att, reason = _decode_web_attachment(item)
        if att is None:
            notes.append(f"[attachment omitted: {reason}]")
            continue
        if total_bytes + len(att.data) > max_total:
            notes.append(f"[attachment omitted: total attachments exceed {max_total:,}-byte limit]")
            continue
        total_bytes += len(att.data)
        attachments.append(att)
    return tuple(attachments), notes


def _store_web_attachments(
    state: State, attachments: tuple[WebAttachment, ...]
) -> list[dict[str, Any]]:
    """Persist decoded binary attachments into ``state.attachment_store`` and return link dicts."""
    if not attachments:
        return []
    try:
        from agent_zoo.features.attachments.store import AttachmentStore
    except Exception:
        return []
    store = getattr(state, "attachment_store", None)
    if not isinstance(store, AttachmentStore):
        store = AttachmentStore()
        state.attachment_store = store
    links: list[dict[str, Any]] = []
    for att in attachments:
        ref = store.put_bytes(
            att.data,
            media_type=att.media_type,
            filename=att.filename,
            source_path=att.source_path or None,
        )
        links.append({
            "ref": ref,
            "media_type": att.media_type,
            "filename": att.filename,
            "source_path": att.source_path or None,
        })
    return links


def _link_web_attachments(
    state: State, tool_call_id: str | None, attachments: tuple[WebAttachment, ...]
) -> None:
    """Link stored binary attachments onto a synchronous ``ToolCall`` entry for native model rendering."""
    if not attachments or not tool_call_id:
        return
    entry = next(
        (
            e
            for e in reversed(getattr(state, "entries", None) or ())
            if any(getattr(tc, "id", None) == tool_call_id for tc in (getattr(e, "tool_calls", None) or ()))
        ),
        None,
    )
    if entry is None:
        return
    links = _store_web_attachments(state, attachments)
    if links:
        state.attachment_store.link_tool_result(entry.index, tool_call_id, links)


# ---------------------------------------------------------------------------
# Formatting & Agent Zoo buffer spilling helpers (pure Sans-I/O)
# ---------------------------------------------------------------------------


def _ensure_blank_line_before_fences(text: str) -> str:
    """Ensure opening backtick fences follow a blank line so Markdown renderers preserve block order."""
    lines = text.splitlines()
    out: list[str] = []
    in_fence = False
    for line in lines:
        stripped = line.lstrip()
        is_fence = stripped.startswith("```")
        if is_fence and not in_fence and out and out[-1].strip() != "":
            out.append("")
        out.append(line)
        if is_fence:
            in_fence = not in_fence
    return "\n".join(out)


def _format_title_url_line(title: str, url: str, *, status: int | None = None) -> str:
    clean_title = title.strip()
    clean_url = url.strip()
    if clean_title and clean_url and clean_title != clean_url:
        base = f"{clean_title} — {clean_url}"
    else:
        base = clean_title or clean_url or "(page)"
    if status is not None and status != 200:
        base = f"{base} (HTTP {status})"
    return base


def _spill_or_inline(
    state: State,
    *,
    headline: str,
    title: str,
    url: str,
    content: str,
    meta_lines: list[str],
    inline_max_chars: int,
    label: str = "page",
) -> str:
    """Return bounded text inline, spilling full content into a session buffer if large."""
    cleaned = content.strip()
    header_parts = [headline]
    header_parts.extend(m for m in meta_lines if m)

    if not cleaned:
        return "\n".join(header_parts)

    if len(cleaned) <= inline_max_chars:
        return _ensure_blank_line_before_fences("\n".join(header_parts) + "\n\n" + cleaned)

    bm = getattr(state, "buffer_manager", None)
    if bm is not None and callable(getattr(bm, "create_scratch_buffer", None)):
        full_doc = "\n".join(header_parts) + "\n\n" + cleaned + "\n"
        turn = int(getattr(state, "step", 0) or 0)
        buf_path = f"web://{url}" if url else f"web://{label}"
        buf_id, _ = bm.create_scratch_buffer(full_doc, path=buf_path, turn=turn)

        durable = state.durable(PLUGIN_NAME, WebSearchDurableState)
        durable.recent_pages.append({"url": url, "title": title, "buffer_id": buf_id})
        if len(durable.recent_pages) > 32:
            del durable.recent_pages[:-32]

        preview_budget = max(1200, min(inline_max_chars // 2, 3000))
        preview = cleaned[:preview_budget].rstrip()
        header_parts.append(
            f"Saved in buffer {buf_id} ({len(cleaned):,} chars; use view/grep on '{buf_id}' for the full page)."
        )
        return _ensure_blank_line_before_fences(
            "\n".join(header_parts) + "\n\n" + preview + f"\n\n[Truncated — full text in buffer {buf_id}]"
        )

    preview = cleaned[:inline_max_chars].rstrip()
    header_parts.append(f"Truncated to {inline_max_chars:,} of {len(cleaned):,} chars.")
    return _ensure_blank_line_before_fences("\n".join(header_parts) + "\n\n" + preview)


def _format_search_results(payload: Mapping[str, Any]) -> str:
    results = payload.get("results") or []
    warnings = payload.get("warnings") or []
    query = str(payload.get("query") or "").strip()

    count_label = f"{len(results)} result{'s' if len(results) != 1 else ''}" if results else "no results"
    lines = [f"Search: {query} ({count_label})"]
    if warnings:
        lines.append(f"Warning: {'; '.join(str(w) for w in warnings)}")

    if not results:
        return "\n".join(lines)

    lines.append("")
    for idx, item in enumerate(results, start=1):
        title = str(item.get("title") or "(untitled)").strip()
        url = str(item.get("url") or "").strip()
        snippet = str(item.get("snippet") or "").strip()
        lines.append(f"{idx}. {title}")
        if url:
            lines.append(f"   {url}")
        if snippet:
            lines.append(f"   {snippet}")
    return "\n".join(lines)


def _next_invocation_id(rt: WebSearchRuntimeState) -> str:
    rt.invocation_seq += 1
    return f"web_{rt.invocation_seq}"


def _format_detach_message(*, invocation_id: str, buffer_id: str = "") -> str:
    base = f"Running in background (auto-notifies on completion) | id={invocation_id}"
    return f"{base} | buffer={buffer_id}" if buffer_id else base


def _format_interrupt_message(
    meta: Mapping[str, Any],
    body: str,
    *,
    kind: str = "completed",
) -> str:
    """Format a background interrupt with a concise, informative first line for TUI previews."""
    tool_name = str(meta.get("tool") or "web")
    inv_id = str(meta.get("invocation_id") or "").strip()
    prefix = f"[{tool_name} | {inv_id}]" if inv_id else f"[{tool_name}]"
    trimmed = (body or "").strip()
    if not trimmed:
        return prefix if kind == "completed" else f"{prefix} ({kind})"
    first_line, sep, rest = trimmed.partition("\n")
    headline = f"{prefix} {first_line}"
    if not sep or not rest.strip():
        return headline
    return _ensure_blank_line_before_fences(f"{headline}\n{rest.lstrip(chr(10))}")


def _format_bytes(num_bytes: int | float | None) -> str:
    if num_bytes is None:
        return "?"
    size = float(max(0, num_bytes))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024.0 or unit == "TiB":
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{size:.1f} TiB"


def _format_duration(seconds: float | None) -> str:
    if seconds is None or seconds < 0:
        return ""
    secs = int(round(seconds))
    if secs < 60:
        return f"{secs}s"
    mins, rem = divmod(secs, 60)
    if mins < 60:
        return f"{mins}m {rem}s"
    hrs, rem_m = divmod(mins, 60)
    return f"{hrs}h {rem_m}m"


def _format_download_status_bar(rec: Mapping[str, Any]) -> str:
    label = str(rec.get("filename") or "").strip()
    if not label and rec.get("path"):
        label = Path(str(rec["path"])).name
    if not label:
        label = urlparse(str(rec.get("url") or "")).path.rsplit("/", 1)[-1] or "file"
    done = int(rec.get("bytes_downloaded") or 0)
    total = rec.get("total_bytes")
    speed = float(rec.get("speed_bps") or 0.0)
    eta = rec.get("eta_seconds")
    if isinstance(total, int) and total > 0:
        pct = min(100, int((done * 100) / total))
        parts = [f"{pct}% ({_format_bytes(done)} / {_format_bytes(total)})"]
    else:
        parts = [_format_bytes(done)]
    if speed > 0:
        parts.append(f"{_format_bytes(speed)}/s")
    eta_str = _format_duration(float(eta)) if isinstance(eta, (int, float)) and eta > 0 else ""
    if eta_str:
        parts.append(f"~{eta_str} left")
    return f"Downloading {label} — {', '.join(parts)}"


def _render_download_progress_buffer(rec: Mapping[str, Any]) -> str:
    status = str(rec.get("status") or "downloading")
    url = str(rec.get("url") or "")
    target = str(rec.get("path") or rec.get("filename") or "")
    done = int(rec.get("bytes_downloaded") or 0)
    total = rec.get("total_bytes")
    speed = float(rec.get("speed_bps") or 0.0)
    eta = rec.get("eta_seconds")
    ct = str(rec.get("content_type") or "").strip()
    err = str(rec.get("error") or "").strip()

    lines = [f"status: {status}"]
    if target:
        lines.append(f"path: {target}")
    if url:
        lines.append(f"url: {url}")
    if ct:
        lines.append(f"content_type: {ct}")

    if status == "downloading":
        if isinstance(total, int) and total > 0:
            pct = min(100, int((done * 100) / total))
            lines.append(f"progress: {pct}% ({_format_bytes(done)} / {_format_bytes(total)})")
        else:
            lines.append(f"progress: {_format_bytes(done)}")
        if speed > 0:
            lines.append(f"speed: {_format_bytes(speed)}/s")
        eta_str = _format_duration(float(eta)) if isinstance(eta, (int, float)) and eta > 0 else ""
        if eta_str:
            lines.append(f"eta: ~{eta_str}")
    elif status == "completed":
        lines.append(f"size: {_format_bytes(done)}")
    elif err:
        lines.append(f"error: {err}")
    return "\n".join(lines) + "\n"


def _update_progress_buffer(state: State, buffer_id: str, rec: Mapping[str, Any]) -> None:
    if not buffer_id:
        return
    bm = getattr(state, "buffer_manager", None)
    if bm is None or not callable(getattr(bm, "get", None)):
        return
    buf = bm.get(buffer_id)
    if buf is not None:
        buf.text = _render_download_progress_buffer(rec)


def _handoff_note(payload: Mapping[str, Any]) -> str:
    if not payload.get("handoff_used"):
        return ""
    if str(payload.get("handoff_reason") or "").strip().lower() == "verification":
        return "User completed verification in a visible browser window."
    return "User completed interaction in a visible browser window."


def _format_tool_payload(
    state: State,
    *,
    tool_name: str,
    args: Mapping[str, Any],
    payload: Mapping[str, Any],
    inline_max_chars: int,
) -> tuple[str, tuple[WebAttachment, ...]]:
    """Format any sidecar payload into clean tool/interrupt text + validated MIME attachments."""
    attachments, att_notes = _decode_payload_attachments(payload)

    def _with_notes(text: str) -> str:
        if not att_notes:
            return text
        return text + "\n" + "\n".join(att_notes)

    if tool_name in ("web_search_local", "web_search"):
        return _with_notes(_format_search_results(payload)), attachments

    if tool_name in ("web_fetch_local", "web_fetch"):
        target = str(args.get("url") or "")
        final_url = str(payload.get("url") or target)
        title = str(payload.get("title") or "")
        raw_status = payload.get("status")
        status = int(raw_status) if isinstance(raw_status, int) else None
        if payload.get("blocked"):
            reason = str(payload.get("block_reason") or "Site requires human verification or login.")
            return f"Blocked: {final_url}\n{reason}", ()
        if payload.get("saved_to_disk") or payload.get("path"):
            saved_path = str(payload.get("path") or "")
            size_bytes = int(payload.get("bytes_written") or 0)
            mime = str(payload.get("content_type") or "").strip()
            details = f"{_format_bytes(size_bytes)}, {mime}" if mime else _format_bytes(size_bytes)
            lines = [f"Saved: {saved_path} ({details}) — {final_url}"]
            handoff_note = _handoff_note(payload)
            if handoff_note:
                lines.append(handoff_note)
            return _with_notes("\n".join(lines)), ()
        if attachments:
            att_desc = ", ".join(
                f"{a.filename or 'attachment'} ({a.media_type}, {len(a.data):,} bytes)" for a in attachments
            )
            line = f"{att_desc} — {final_url}" if final_url else att_desc
            if status is not None and status != 200:
                line = f"{line} (HTTP {status})"
            return _with_notes(line), attachments

        headline = _format_title_url_line(title, final_url, status=status)
        handoff_note = _handoff_note(payload)
        meta_lines = [handoff_note] if handoff_note else []
        text = _spill_or_inline(
            state,
            headline=headline,
            title=title,
            url=final_url,
            content=str(payload.get("content") or ""),
            meta_lines=meta_lines,
            inline_max_chars=inline_max_chars,
            label="fetch",
        )
        return _with_notes(text), attachments

    if tool_name == "browser_open":
        target = str(args.get("url") or "")
        rt = state.runtime(PLUGIN_NAME, WebSearchRuntimeState)
        rt.last_browser_url = str(payload.get("url") or target)
        title = str(payload.get("title") or "")
        if payload.get("blocked"):
            reason = str(payload.get("block_reason") or "Verification required.")
            return f"Blocked: {rt.last_browser_url}\n{reason}", ()
        dl_info = payload.get("download")
        if isinstance(dl_info, Mapping) and dl_info.get("path"):
            dl_path = str(dl_info.get("path") or "")
            dl_size = int(dl_info.get("bytes_written") or 0)
            dl_url = str(dl_info.get("url") or rt.last_browser_url)
            return _with_notes(f"Downloaded: {dl_path} ({_format_bytes(dl_size)}) — {dl_url}"), ()
        meta_lines: list[str] = []
        handoff_note = _handoff_note(payload)
        if handoff_note:
            meta_lines.append(handoff_note)
        if payload.get("post_result_preserved"):
            meta_lines.append(
                "Captured from the submitted page in the visible window (read-only; call browser_snapshot() to view the headless tab)."
            )
        text = _spill_or_inline(
            state,
            headline=_format_title_url_line(title, rt.last_browser_url),
            title=title,
            url=rt.last_browser_url,
            content=str(payload.get("snapshot") or ""),
            meta_lines=meta_lines,
            inline_max_chars=inline_max_chars,
            label="browser",
        )
        return _with_notes(text), attachments

    if tool_name == "browser_snapshot":
        mode = str(args.get("mode") or "aria").strip().lower()
        url = str(payload.get("url") or "")
        title = str(payload.get("title") or "")
        if mode == "screenshot" and attachments:
            att = attachments[0]
            base = _format_title_url_line(title, url)
            return _with_notes(f"Screenshot: {base} ({att.media_type}, {len(att.data):,} bytes)"), attachments
        text = _spill_or_inline(
            state,
            headline=_format_title_url_line(title, url),
            title=title,
            url=url,
            content=str(payload.get("content") or ""),
            meta_lines=[],
            inline_max_chars=inline_max_chars,
            label=f"browser-{mode}",
        )
        return _with_notes(text), attachments

    if tool_name == "browser_act":
        rt = state.runtime(PLUGIN_NAME, WebSearchRuntimeState)
        rt.last_browser_url = str(payload.get("url") or rt.last_browser_url)
        title = str(payload.get("title") or "")
        if payload.get("blocked"):
            reason = str(payload.get("block_reason") or "Verification required.")
            return f"Blocked: {rt.last_browser_url}\n{reason}", ()
        dl_info = payload.get("download")
        snapshot_text = str(payload.get("snapshot") or "")
        if isinstance(dl_info, Mapping) and dl_info.get("path") and not snapshot_text.strip():
            dl_path = str(dl_info.get("path") or "")
            dl_size = int(dl_info.get("bytes_written") or 0)
            dl_url = str(dl_info.get("url") or rt.last_browser_url)
            return _with_notes(f"Downloaded: {dl_path} ({_format_bytes(dl_size)}) — {dl_url}"), ()
        meta_lines = []
        if isinstance(dl_info, Mapping) and dl_info.get("path"):
            dl_path = str(dl_info.get("path") or "")
            dl_size = int(dl_info.get("bytes_written") or 0)
            meta_lines.append(f"Downloaded: {dl_path} ({_format_bytes(dl_size)})")
        handoff_note = _handoff_note(payload)
        if handoff_note:
            meta_lines.append(handoff_note)
        if payload.get("post_result_preserved"):
            meta_lines.append(
                "Captured from the submitted page in the visible window (read-only; call browser_snapshot() to view the headless tab)."
            )
        text = _spill_or_inline(
            state,
            headline=_format_title_url_line(title, rt.last_browser_url),
            title=title,
            url=rt.last_browser_url,
            content=str(payload.get("snapshot") or ""),
            meta_lines=meta_lines,
            inline_max_chars=inline_max_chars,
            label="browser-act",
        )
        return _with_notes(text), attachments

    if tool_name == "browser_close":
        rt = state.runtime(PLUGIN_NAME, WebSearchRuntimeState)
        rt.last_browser_url = ""
        return _with_notes(str(payload.get("message") or "Browser closed.")), attachments

    return _with_notes(str(payload)), attachments


# ---------------------------------------------------------------------------
# Sans-I/O Tools
# ---------------------------------------------------------------------------


class _BaseWebTool(Tool):
    io_tag = IO_TAG
    requires_browser: bool = False
    optional_reads = {"attachment_store", "buffer_manager"}
    writes = {"attachment_store"}

    def __init__(
        self,
        box: PluginConfigBox,
        runtime_config: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__()
        self._box = box
        self._runtime_config = dict(runtime_config or {})

    def _settings(self) -> dict[str, Any]:
        return _current_settings(self._box, self._runtime_config)

    def available(self, state: State) -> bool:
        settings = self._settings()
        activation = settings.get("activation", "always")
        if activation == "off":
            return False
        if self.requires_browser and not settings.get("browser_enabled", True):
            return False
        if activation == "always":
            return True
        return is_local_model_active(state, self._runtime_config)

    def _current_tool_call_id(self, state: State) -> str | None:
        pending = getattr(state, "pending_tool_calls", None) or ()
        cursor = getattr(state, "tool_cursor", -1)
        if 0 <= cursor < len(pending):
            tc = pending[cursor]
            if tc._owner is self and tc.result is None:
                return tc.id
        for tc in pending:
            if tc._owner is self and tc.result is None and tc.waiting_op is None:
                return tc.id
        return None

    def _deliver_sync_payload(
        self,
        state: State,
        *,
        args: Mapping[str, Any],
        payload: Mapping[str, Any],
        inline_max_chars: int,
    ) -> str:
        text, attachments = _format_tool_payload(
            state,
            tool_name=self.name,
            args=args,
            payload=payload,
            inline_max_chars=inline_max_chars,
        )
        if attachments:
            _link_web_attachments(state, self._current_tool_call_id(state), attachments)
        return text

    def on_deadline(self, tc: ToolCall, state: State, emit: EmitFn) -> bool:
        """Detach long-running web/browser ops cleanly for delayed interrupt delivery."""
        op_id = tc.waiting_op
        if op_id is None:
            return False
        rt = state.runtime(PLUGIN_NAME, WebSearchRuntimeState)
        args = dict(tc.parsed_args or {})
        invocation_id = _next_invocation_id(rt)
        settings = self._settings()
        op_key = str(op_id)
        inflight_dl = rt.inflight_download_progress.pop(op_key, None)

        buffer_id = ""
        is_download = bool(
            inflight_dl is not None
            or (tc.name in ("web_fetch_local", "browser_act") and str(args.get("save_path") or "").strip())
        )
        if is_download:
            bm = getattr(state, "buffer_manager", None)
            if bm is not None and callable(getattr(bm, "create_scratch_buffer", None)):
                seed = inflight_dl or {
                    "status": "downloading",
                    "url": str(args.get("url") or ""),
                    "path": str(args.get("save_path") or ""),
                    "bytes_downloaded": 0,
                }
                buf_label = str(seed.get("path") or seed.get("url") or invocation_id)
                turn = int(getattr(state, "step", 0) or 0)
                buffer_id, _ = bm.create_scratch_buffer(
                    _render_download_progress_buffer(seed),
                    path=f"download://{buf_label}",
                    turn=turn,
                )

        rt.detached_ops[op_id] = {
            "tool": tc.name,
            "args": args,
            "invocation_id": invocation_id,
            "buffer_id": buffer_id,
            "inline_max_chars": int(settings.get("inline_max_chars", DEFAULT_INLINE_MAX_CHARS)),
        }
        if tc._gen is not None:
            try:
                tc._gen.close()
            except Exception:
                pass
            tc._gen = None
        tc.waiting_op = None
        tc._owner = None
        tc.error = False
        tc.result = _format_detach_message(invocation_id=invocation_id, buffer_id=buffer_id)
        emit(ToolCallFinished(tc))
        return True


class WebSearchTool(_BaseWebTool):
    name = "web_search_local"
    description = (
        "Search the web locally (via built-in ddgs and/or configured SearXNG) and return ranked "
        "titles, URLs, and snippets without relying on provider server-side search."
    )

    def call(
        self,
        state: State,
        query: str,
        max_results: int = 8,
        topic: str = "general",
        time_range: str = "",
    ) -> Generator[IoRequest | IoCall, Any, str]:
        """Search the web.

        Args:
            query: Search query string.
            max_results: Maximum results to return (1-20, default 8).
            topic: Search category: 'general' or 'news'.
            time_range: Optional recency filter: '', 'day', 'week', 'month', or 'year'.
        """
        q = str(query or "").strip()
        if not q:
            return "ERROR: query must not be empty."
        limit = max(1, min(20, int(max_results)))
        cat = str(topic or "general").strip().lower()
        if cat not in ("general", "news"):
            cat = "general"
        tr = str(time_range or "").strip().lower()
        if tr not in ("", "day", "week", "month", "year"):
            return "ERROR: time_range must be one of '', 'day', 'week', 'month', 'year'."

        settings = self._settings()
        payload = yield IoCall(
            WebSearchRequest(
                query=q,
                max_results=limit,
                topic=cat,
                time_range=tr,
                config=settings,
            ),
            tag=IO_TAG,
            timeout=45.0,
        )
        return self._deliver_sync_payload(
            state,
            args={"query": q, "max_results": limit, "topic": cat, "time_range": tr},
            payload=payload,
            inline_max_chars=int(settings.get("inline_max_chars", DEFAULT_INLINE_MAX_CHARS)),
        )


class WebFetchTool(_BaseWebTool):
    name = "web_fetch_local"
    description = (
        "Fetch a web page (clean Markdown) or binary media (PNG/JPEG/WebP/GIF/PDF attached natively) "
        "from the local machine, or stream any URL directly to disk by passing save_path (file or directory, "
        "supporting large files up to web_search.max_download_mb). Uses fast curl_cffi HTTP by default and "
        "escalates to Camoufox automatically for JS-heavy or gated pages. Large inline pages spill into a "
        "session buffer; long-running disk saves detach with a live progress buffer."
    )

    def call(
        self,
        state: State,
        url: str,
        render: bool = False,
        save_path: str = "",
        overwrite: bool = False,
    ) -> Generator[IoRequest | IoCall, Any, str]:
        """Fetch a URL inline (Markdown/media) or save its response directly to disk.

        Args:
            url: Full http:// or https:// URL to fetch.
            render: Set true to use Camoufox (with persistent profile cookies) instead of fast HTTP first.
            save_path: Optional file path or directory (e.g. 'papers/foo.pdf' or '.') to stream the response directly to disk instead of returning it inline. Relative paths resolve against the session working directory.
            overwrite: Set true to overwrite an existing file at an explicit save_path (default false).
        """
        target = str(url or "").strip()
        if not target:
            return "ERROR: url must not be empty."
        dest_arg = str(save_path or "").strip()
        cwd = str(getattr(state, "cwd", "") or "") if dest_arg else ""
        settings = self._settings()
        if dest_arg:
            timeout = DEFAULT_DOWNLOAD_TIMEOUT
        else:
            timeout = DEFAULT_HANDOFF_TIMEOUT + 45.0 if settings.get("auto_handoff", True) else 60.0
        payload = yield IoCall(
            WebFetchRequest(
                url=target,
                render=bool(render),
                save_path=dest_arg,
                cwd=cwd,
                overwrite=bool(overwrite),
                config=settings,
            ),
            tag=IO_TAG,
            timeout=timeout,
        )
        return self._deliver_sync_payload(
            state,
            args={"url": target, "render": bool(render), "save_path": dest_arg, "overwrite": bool(overwrite)},
            payload=payload,
            inline_max_chars=int(settings.get("inline_max_chars", DEFAULT_INLINE_MAX_CHARS)),
        )


class BrowserOpenTool(_BaseWebTool):
    name = "browser_open"
    requires_browser = True
    description = (
        "Open a URL in the persistent browser and return its ARIA snapshot with [ref=eN] tags. "
        "Refs are ephemeral and renumbered on every snapshot or action."
    )

    def call(
        self,
        state: State,
        url: str,
    ) -> Generator[IoRequest | IoCall, Any, str]:
        """Open a URL in Camoufox and inspect the page.

        Args:
            url: Full http:// or https:// URL to open.
        """
        target = str(url or "").strip()
        if not target:
            return "ERROR: url must not be empty."
        settings = self._settings()
        timeout = DEFAULT_HANDOFF_TIMEOUT + 60.0 if settings.get("auto_handoff", True) else 90.0
        payload = yield IoCall(
            BrowserOpenRequest(url=target, config=settings),
            tag=IO_TAG,
            timeout=timeout,
        )
        return self._deliver_sync_payload(
            state,
            args={"url": target},
            payload=payload,
            inline_max_chars=int(settings.get("inline_max_chars", DEFAULT_INLINE_MAX_CHARS)),
        )


class BrowserSnapshotTool(_BaseWebTool):
    name = "browser_snapshot"
    requires_browser = True
    description = (
        "Capture the current browser page as 'aria' (ephemeral [ref=eN] tags valid until the next "
        "snapshot/action), 'markdown', or 'screenshot' (PNG image)."
    )

    def call(
        self,
        state: State,
        mode: str = "aria",
    ) -> Generator[IoRequest | IoCall, Any, str]:
        """Capture the current browser page.

        Args:
            mode: Output representation: 'aria' (interactive refs), 'markdown' (readable text), or 'screenshot' (image/png attachment).
        """
        m = str(mode or "aria").strip().lower()
        if m not in ("aria", "markdown", "screenshot"):
            return "ERROR: mode must be 'aria', 'markdown', or 'screenshot'."
        settings = self._settings()
        payload = yield IoCall(
            BrowserSnapshotRequest(mode=m, config=settings),
            tag=IO_TAG,
            timeout=45.0,
        )
        return self._deliver_sync_payload(
            state,
            args={"mode": m},
            payload=payload,
            inline_max_chars=int(settings.get("inline_max_chars", DEFAULT_INLINE_MAX_CHARS)),
        )


class BrowserActTool(_BaseWebTool):
    name = "browser_act"
    requires_browser = True
    description = (
        "Interact with the open browser page and return a fresh ARIA snapshot. Always use refs from "
        "the latest snapshot (refs change after every action) or a CSS selector. "
        "Supported actions: click, fill, type, press, scroll, back, forward, goto, wait, handoff "
        "(opens a visible browser window for the user to complete a CAPTCHA or login, then resumes headless)."
    )

    def call(
        self,
        state: State,
        action: str,
        ref: str = "",
        text: str = "",
        key: str = "",
        pixels: int = 600,
        url: str = "",
        wait_ms: int = 1000,
        save_path: str = "",
        overwrite: bool = False,
    ) -> Generator[IoRequest | IoCall, Any, str]:
        """Interact with the open Camoufox browser page.

        Args:
            action: One of click, fill, type, press, scroll, back, forward, goto, wait, handoff.
            ref: Element ref from browser_snapshot (e.g. 'e12') or CSS selector for click/fill/type.
            text: Text to enter for fill/type actions.
            key: Key name for press action (e.g. 'Enter', 'Tab', 'Escape').
            pixels: Vertical scroll delta in pixels (positive scrolls down, negative scrolls up).
            url: Target URL for goto or handoff action.
            wait_ms: Milliseconds to wait for the wait action (100-15000, default 1000).
            save_path: Optional file path or directory when click/press/goto triggers a browser file download.
            overwrite: Set true to overwrite an existing file at an explicit save_path (default false).
        """
        act = str(action or "").strip().lower()
        allowed = ("click", "fill", "type", "press", "scroll", "back", "forward", "goto", "wait", "handoff")
        if act not in allowed:
            return f"ERROR: action must be one of: {', '.join(allowed)}."
        settings = self._settings()
        dest_arg = str(save_path or "").strip()
        if dest_arg:
            timeout = DEFAULT_DOWNLOAD_TIMEOUT
        else:
            timeout = DEFAULT_HANDOFF_TIMEOUT + 60.0 if settings.get("auto_handoff", True) else 90.0
        cwd = str(getattr(state, "cwd", "") or "")
        payload = yield IoCall(
            BrowserActRequest(
                action=act,
                ref=str(ref or "").strip(),
                text=str(text or ""),
                key=str(key or "").strip(),
                pixels=int(pixels),
                url=str(url or "").strip(),
                wait_ms=max(100, min(15_000, int(wait_ms))),
                save_path=dest_arg,
                cwd=cwd,
                overwrite=bool(overwrite),
                config=settings,
            ),
            tag=IO_TAG,
            timeout=timeout,
        )
        return self._deliver_sync_payload(
            state,
            args={"action": act, "ref": ref, "url": url, "save_path": dest_arg},
            payload=payload,
            inline_max_chars=int(settings.get("inline_max_chars", DEFAULT_INLINE_MAX_CHARS)),
        )


class BrowserCloseTool(_BaseWebTool):
    name = "browser_close"
    requires_browser = True
    description = "Close the active Camoufox browser instance cleanly, saving persistent profile cookies."

    def call(self, state: State) -> Generator[IoRequest | IoCall, Any, str]:
        """Close the active Camoufox browser session."""
        settings = self._settings()
        payload = yield IoCall(
            BrowserCloseRequest(config=settings),
            tag=IO_TAG,
            timeout=20.0,
        )
        return self._deliver_sync_payload(
            state,
            args={},
            payload=payload,
            inline_max_chars=int(settings.get("inline_max_chars", DEFAULT_INLINE_MAX_CHARS)),
        )


# ---------------------------------------------------------------------------
# Sans-I/O Progress Notices & Detached Interrupt Completion Handler
# ---------------------------------------------------------------------------


class WebSearchCompletionHandler:
    """Delivers live handoff notices and delayed detached web results (+ MIME attachments) via interrupts."""

    handles = (
        IoProgress,
        IoCompleted,
        IoFailed,
        IoInterrupted,
        IoLost,
        InterruptQueued,
        TurnSettled,
        ReadinessReady,
        SessionRestored,
        RenderRequested,
    )
    optional_reads = {"pending_interrupts", "attachment_store", "buffer_manager"}
    writes = {"pending_interrupts", "attachment_store"}

    @staticmethod
    def _queue_interrupt(state: State, message: str, emit: EmitFn) -> None:
        pending = getattr(state, "pending_interrupts", None)
        if not isinstance(pending, list):
            pending = list(pending) if pending else []
            state.pending_interrupts = pending
        pending.append(message)
        emit(InterruptQueued(source="web_search_completion"))

    def _flush_interrupt_attachments(self, state: State) -> None:
        rt = state.runtime(PLUGIN_NAME, WebSearchRuntimeState)
        if not rt.pending_interrupt_attachments:
            return
        pending = getattr(state, "pending_interrupts", None) or ()
        entries = getattr(state, "entries", None) or ()
        if not entries:
            return
        last = entries[-1]
        if not getattr(last, "system_generated", False) or getattr(last, "role", None) != "user":
            return
        msgs = getattr(last, "messages", None) or ()
        content = str(msgs[0].get("content", "")) if msgs and isinstance(msgs[0], dict) else ""
        if not content:
            return
        store = getattr(state, "attachment_store", None)
        if store is None or not callable(getattr(store, "append_user_entry_links", None)):
            rt.pending_interrupt_attachments.clear()
            return
        remaining: list[tuple[str, list[dict[str, Any]]]] = []
        flat_links: list[dict[str, Any]] = []
        for inv_id, batch in rt.pending_interrupt_attachments:
            marker = f"| {inv_id}]"
            if any(marker in str(item) for item in pending):
                remaining.append((inv_id, batch))
            elif marker in content:
                flat_links.extend(batch)
            else:
                remaining.append((inv_id, batch))
        rt.pending_interrupt_attachments = remaining
        if flat_links:
            store.append_user_entry_links(last.index, flat_links)

    def handle(self, event: Event, state: State, emit: EmitFn) -> None:
        rt = state.runtime(PLUGIN_NAME, WebSearchRuntimeState)
        if isinstance(event, SessionRestored):
            rt.detached_ops.clear()
            rt.pending_interrupt_attachments.clear()
            rt.active_handoff_ops.clear()
            rt.active_download_ops.clear()
            rt.inflight_download_progress.clear()
            return

        if isinstance(event, (InterruptQueued, TurnSettled, ReadinessReady, RenderRequested)):
            self._flush_interrupt_attachments(state)
            return

        if getattr(event, "tag", "") != IO_TAG:
            return
        op_id = str(getattr(event, "op_id", "") or "")

        if isinstance(event, IoProgress):
            payload = event.payload
            if not isinstance(payload, Mapping):
                return
            kind = str(payload.get("kind") or "")
            if kind == "handoff_started":
                domain = str(payload.get("domain") or payload.get("url") or "website")
                reason = str(payload.get("reason") or "verification").strip().lower()
                rt.active_handoff_ops.add(op_id)
                if reason == "verification":
                    notice_msg = (
                        f"Browser verification needed for {domain} — complete it in the visible Camoufox window, "
                        "then close the window to resume headless."
                    )
                    status_label = f"Waiting for browser verification ({domain})..."
                else:
                    notice_msg = (
                        f"Browser handoff opened for {domain} — interact in the visible Camoufox window, "
                        "then close the window to resume headless."
                    )
                    status_label = f"Waiting for browser interaction ({domain})..."
                emit(EmitNotice(notice_msg, level="warning"))
                emit(SetStatus(active=True, label=status_label, style="yellow"))
            elif kind == "handoff_resumed":
                reason = str(payload.get("reason") or "verification").strip().lower()
                rt.active_handoff_ops.discard(op_id)
                done_msg = (
                    "Browser verification complete; resuming headless."
                    if reason == "verification"
                    else "Browser interaction complete; resuming headless."
                )
                emit(EmitNotice(done_msg, level="info"))
                if not rt.active_handoff_ops and not rt.active_download_ops:
                    emit(SetStatus(active=False))
            elif kind == "handoff_failed":
                domain = str(payload.get("domain") or payload.get("url") or "website")
                rt.active_handoff_ops.discard(op_id)
                emit(
                    EmitNotice(
                        f"Could not open visible browser window for {domain}.",
                        level="warning",
                    )
                )
                if not rt.active_handoff_ops and not rt.active_download_ops:
                    emit(SetStatus(active=False))
            elif kind == "download_progress":
                rec = {
                    "status": "downloading",
                    "url": str(payload.get("url") or ""),
                    "path": str(payload.get("path") or ""),
                    "filename": str(payload.get("filename") or ""),
                    "content_type": str(payload.get("content_type") or ""),
                    "bytes_downloaded": int(payload.get("bytes_downloaded") or 0),
                    "total_bytes": payload.get("total_bytes"),
                    "speed_bps": float(payload.get("speed_bps") or 0.0),
                    "eta_seconds": payload.get("eta_seconds"),
                }
                rt.active_download_ops.add(op_id)
                meta = rt.detached_ops.get(op_id)
                if isinstance(meta, Mapping) and meta.get("buffer_id"):
                    _update_progress_buffer(state, str(meta["buffer_id"]), rec)
                else:
                    rt.inflight_download_progress[op_id] = rec
                if not rt.active_handoff_ops:
                    emit(SetStatus(active=True, label=_format_download_status_bar(rec), style="cyan"))
            return

        rt.inflight_download_progress.pop(op_id, None)
        status_cleared = False
        if op_id in rt.active_handoff_ops:
            rt.active_handoff_ops.discard(op_id)
            status_cleared = True
        if op_id in rt.active_download_ops:
            rt.active_download_ops.discard(op_id)
            status_cleared = True
        if status_cleared and not rt.active_handoff_ops and not rt.active_download_ops:
            emit(SetStatus(active=False))

        meta = rt.detached_ops.pop(op_id, None)
        if meta is None or getattr(state, "shutdown", False):
            return

        progress_buf_id = str(meta.get("buffer_id") or "")
        if progress_buf_id:
            if isinstance(event, IoCompleted):
                done_payload = event.value if isinstance(event.value, Mapping) else {}
                dl_payload = (
                    done_payload.get("download")
                    if isinstance(done_payload.get("download"), Mapping)
                    else done_payload
                )
                _update_progress_buffer(
                    state,
                    progress_buf_id,
                    {
                        "status": "failed" if done_payload.get("blocked") else "completed",
                        "url": str(dl_payload.get("url") or done_payload.get("url") or (meta.get("args") or {}).get("url") or ""),
                        "path": str(dl_payload.get("path") or (meta.get("args") or {}).get("save_path") or ""),
                        "content_type": str(dl_payload.get("content_type") or ""),
                        "bytes_downloaded": int(dl_payload.get("bytes_written") or 0),
                        "error": str(done_payload.get("block_reason") or "") if done_payload.get("blocked") else "",
                    },
                )
            else:
                if isinstance(event, IoFailed):
                    err = event.error
                    err_msg = f"{type(err).__name__}: {err}" if isinstance(err, BaseException) else str(err)
                elif isinstance(event, IoInterrupted):
                    err_msg = str(event.reason or "interrupted")
                else:
                    err_msg = "background operation lost before completing"
                _update_progress_buffer(
                    state,
                    progress_buf_id,
                    {
                        "status": "failed" if isinstance(event, IoFailed) else "cancelled",
                        "url": str((meta.get("args") or {}).get("url") or ""),
                        "path": str((meta.get("args") or {}).get("save_path") or ""),
                        "error": err_msg,
                    },
                )

        inv_id = str(meta.get("invocation_id") or "")
        if isinstance(event, IoCompleted):
            payload = event.value if isinstance(event.value, Mapping) else {"value": event.value}
            text, attachments = _format_tool_payload(
                state,
                tool_name=str(meta.get("tool") or ""),
                args=meta.get("args") if isinstance(meta.get("args"), Mapping) else {},
                payload=payload,
                inline_max_chars=int(meta.get("inline_max_chars", DEFAULT_INLINE_MAX_CHARS)),
            )
            if attachments and inv_id:
                links = _store_web_attachments(state, attachments)
                if links:
                    rt.pending_interrupt_attachments.append((inv_id, links))
                    if len(rt.pending_interrupt_attachments) > 16:
                        del rt.pending_interrupt_attachments[:-16]
            self._queue_interrupt(state, _format_interrupt_message(meta, text), emit)
            return

        if isinstance(event, IoFailed):
            err = event.error
            detail = f"{type(err).__name__}: {err}" if isinstance(err, BaseException) else str(err)
            msg = _format_interrupt_message(meta, f"Error: {detail}", kind="error")
        elif isinstance(event, IoInterrupted):
            reason = str(event.reason or "interrupted")
            msg = _format_interrupt_message(meta, f"Interrupted: {reason}", kind="interrupted")
        else:
            msg = _format_interrupt_message(
                meta,
                "Interrupted: background web operation was lost before completing.",
                kind="interrupted",
            )
        self._queue_interrupt(state, msg, emit)


# ---------------------------------------------------------------------------
# External I/O Layer: Lazy NDJSON Sidecar Worker & ThreadPoolDriver
# ---------------------------------------------------------------------------


class SidecarClient:
    """Owns the lazily spawned private-Pixi Python sidecar process."""

    def __init__(
        self,
        root: str | Path | None = None,
        *,
        profile_dir: str | Path | None = None,
        python_executable: str | None = None,
    ) -> None:
        self.root = Path(root) if root is not None else Path(__file__).resolve().parents[1]
        self._explicit_python = python_executable
        if profile_dir is not None:
            self.profile_dir = Path(profile_dir)
        else:
            storage = PluginStorage(REPO_PLUGIN_NAME, config_filename=CONFIG_FILENAME)
            self.profile_dir = storage.data_dir / "camoufox-profile"
        self._lock = threading.RLock()
        self._start_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._pending: dict[str, queue.Queue[dict[str, Any]]] = {}
        self._seq = 0
        self._closed = False

    def _resolve_python(self) -> tuple[str, Path | None]:
        if self._explicit_python:
            return self._explicit_python, None
        env_override = os.environ.get("AZO_WEB_SEARCH_PYTHON", "").strip()
        if env_override:
            return env_override, None
        plugin_env = self.root / ".pixi" / "envs" / "default"
        local_py = plugin_env / "bin" / "python"
        if local_py.is_file() and os.access(local_py, os.X_OK):
            return str(local_py), plugin_env
        if not (self.root / "src" / "azo_web_search").is_dir():
            raise RuntimeError(
                f"Web search plugin workspace not found at {self.root}. "
                "Reinstall with `azo-plugin install <path>` (linked mode, not --copy)."
            )
        return sys.executable, None

    def _ensure_started(self) -> subprocess.Popen[bytes]:
        with self._lock:
            if self._closed:
                raise RuntimeError("Web search sidecar is closed.")
            if self._proc is not None and self._proc.poll() is None:
                return self._proc
        with self._start_lock:
            with self._lock:
                if self._closed:
                    raise RuntimeError("Web search sidecar is closed.")
                if self._proc is not None and self._proc.poll() is None:
                    return self._proc
            return self._start_process()

    def _start_process(self) -> subprocess.Popen[bytes]:
        py, plugin_env = self._resolve_python()
        env = dict(os.environ)
        # Keep host Python/Pixi interpreter paths and shared-lib overrides out of the sidecar env.
        for host_var in (
            "PYTHONHOME",
            "VIRTUAL_ENV",
            "LD_LIBRARY_PATH",
            "DYLD_LIBRARY_PATH",
            "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE",
        ):
            env.pop(host_var, None)
        for key in [k for k in env if k.startswith("PIXI_")]:
            env.pop(key, None)
        if plugin_env is not None:
            env["CONDA_PREFIX"] = str(plugin_env)
            env_bin = str(plugin_env / "bin")
            existing_path = env.get("PATH", "")
            env["PATH"] = f"{env_bin}{os.pathsep}{existing_path}" if existing_path else env_bin
        env["PYTHONPATH"] = str(self.root / "src")
        env["AZO_WEB_SEARCH_PROFILE_DIR"] = str(self.profile_dir)
        env["PYTHONUNBUFFERED"] = "1"

        proc = subprocess.Popen(
            [py, "-m", "azo_web_search.worker"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            start_new_session=True,
            bufsize=0,
        )
        ready_queue: queue.Queue[dict[str, Any]] = queue.Queue()
        stderr_tail: deque[str] = deque(maxlen=64)
        stderr_thread = threading.Thread(
            target=self._stderr_drain_loop,
            args=(proc, stderr_tail),
            name="azo-web-search-stderr",
            daemon=True,
        )
        stderr_thread.start()
        reader_thread = threading.Thread(
            target=self._reader_loop,
            args=(proc, ready_queue, stderr_tail, stderr_thread),
            name="azo-web-search-reader",
            daemon=True,
        )
        reader_thread.start()

        # Wait for ready WITHOUT holding self._lock so immediate crash diagnostics never deadlock.
        try:
            msg = ready_queue.get(timeout=STARTUP_TIMEOUT)
        except queue.Empty:
            self._terminate_proc(proc)
            raise RuntimeError("Web search sidecar timed out during startup.") from None
        if not msg.get("ok"):
            err = msg.get("error") or "Web search sidecar failed to start."
            self._terminate_proc(proc)
            raise RuntimeError(str(err))

        with self._lock:
            if self._closed:
                self._terminate_proc(proc)
                raise RuntimeError("Web search sidecar is closed.")
            self._proc = proc
        return proc

    @staticmethod
    def _stderr_drain_loop(proc: subprocess.Popen[bytes], stderr_tail: deque[str]) -> None:
        """Continuously drain sidecar stderr so noisy GTK/Mesa/Firefox logs on Linux never fill the pipe buffer."""
        stream = proc.stderr
        if stream is None:
            return
        try:
            for raw_line in stream:
                text = raw_line.decode("utf-8", errors="replace").rstrip()
                if text:
                    stderr_tail.append(text[:500])
        except Exception:
            pass

    def _reader_loop(
        self,
        proc: subprocess.Popen[bytes],
        ready_queue: queue.Queue[dict[str, Any]],
        stderr_tail: deque[str],
        stderr_thread: threading.Thread,
    ) -> None:
        assert proc.stdout is not None
        ready_delivered = False
        try:
            for raw_line in proc.stdout:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except ValueError:
                    log.debug("Ignoring non-JSON sidecar line: %s", line[:200])
                    continue
                if not isinstance(msg, dict):
                    continue
                if msg.get("type") == "ready":
                    ready_delivered = True
                    ready_queue.put({"ok": True, **msg})
                    continue
                req_id = str(msg.get("id") or "")
                with self._lock:
                    q = self._pending.get(req_id) if self._proc is proc else None
                if q is not None:
                    q.put(msg)
        finally:
            if stderr_thread.is_alive():
                stderr_thread.join(timeout=0.3)
            err_tail = "\n".join(list(stderr_tail)[-12:]).strip()
            failure = {
                "type": "result",
                "ok": False,
                "error": f"Web search sidecar exited unexpectedly.{(' ' + err_tail) if err_tail else ''}",
            }
            if not ready_delivered:
                ready_queue.put(failure)
            with self._lock:
                if self._proc is proc:
                    self._proc = None
                    for q in list(self._pending.values()):
                        q.put(failure)

    def rpc(
        self,
        method: str,
        params: dict[str, Any],
        *,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        is_cancelled: Callable[[], bool] | None = None,
        timeout: float = 120.0,
    ) -> dict[str, Any]:
        proc = self._ensure_started()
        with self._lock:
            if self._proc is not proc:
                proc = self._ensure_started()
            self._seq += 1
            req_id = f"req_{self._seq}"
            resp_q: queue.Queue[dict[str, Any]] = queue.Queue()
            self._pending[req_id] = resp_q

        assert proc is not None and proc.stdin is not None
        frame = json.dumps({"id": req_id, "method": method, "params": params}, ensure_ascii=False) + "\n"
        try:
            with self._write_lock:
                proc.stdin.write(frame.encode("utf-8"))
                proc.stdin.flush()
            deadline = time.monotonic() + timeout
            while True:
                if is_cancelled is not None and is_cancelled():
                    self._send_cancel(proc, req_id)
                    raise RuntimeError("Web search operation cancelled.")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._send_cancel(proc, req_id)
                    raise TimeoutError(f"Web search sidecar timed out executing '{method}'.")
                try:
                    msg = resp_q.get(timeout=min(0.25, remaining))
                except queue.Empty:
                    continue
                mtype = msg.get("type")
                if mtype == "progress":
                    if on_progress is not None and isinstance(msg.get("payload"), dict):
                        on_progress(msg["payload"])
                    continue
                if mtype == "result":
                    if not msg.get("ok"):
                        raise RuntimeError(str(msg.get("error") or f"Sidecar '{method}' failed."))
                    result = msg.get("result")
                    return result if isinstance(result, dict) else {"value": result}
        finally:
            with self._lock:
                self._pending.pop(req_id, None)

    def _send_cancel(self, proc: subprocess.Popen[bytes], req_id: str) -> None:
        if proc.poll() is not None or proc.stdin is None:
            return
        try:
            frame = json.dumps({"id": req_id, "method": "__cancel__", "params": {"target_id": req_id}}) + "\n"
            with self._write_lock:
                proc.stdin.write(frame.encode("utf-8"))
                proc.stdin.flush()
        except OSError:
            pass

    def _terminate_proc(self, proc: subprocess.Popen[bytes] | None) -> None:
        if proc is None:
            return
        try:
            if proc.stdin is not None:
                with self._write_lock:
                    try:
                        proc.stdin.write(b'{"id":"__shutdown__","method":"__shutdown__","params":{}}\n')
                        proc.stdin.flush()
                    except OSError:
                        pass
                    try:
                        proc.stdin.close()
                    except OSError:
                        pass
            proc.wait(timeout=SHUTDOWN_TIMEOUT)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except OSError:
                proc.terminate()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    proc.kill()
                try:
                    proc.wait(timeout=2.0)
                except Exception:
                    pass
        except OSError:
            pass
        finally:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass

    def close(self) -> None:
        with self._lock:
            self._closed = True
            proc = self._proc
            self._proc = None
        self._terminate_proc(proc)


class WebSearchDriver(ThreadPoolDriver):
    """Process-bound Agent Zoo driver owning the lazy web-search sidecar."""

    request_types = (
        WebSearchRequest,
        WebFetchRequest,
        BrowserOpenRequest,
        BrowserSnapshotRequest,
        BrowserActRequest,
        BrowserCloseRequest,
    )
    durability = "process_bound"
    max_workers = 4
    worker_prefix = "azo-web-search"
    interrupt_on_quiesce = True

    def __init__(self, *, client: SidecarClient | None = None, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._client = client if client is not None else SidecarClient()

    def execute_op(self, op_id: OpId, req: IoRequest) -> dict[str, Any]:
        def _on_progress(payload: dict[str, Any]) -> None:
            if not self.is_fenced(op_id):
                self._safe_emit(IoProgress(op_id=op_id, payload=payload))

        def _is_cancelled() -> bool:
            return self.is_fenced(op_id)

        if isinstance(req, WebSearchRequest):
            return self._client.rpc(
                "web_search",
                {
                    "query": req.query,
                    "max_results": req.max_results,
                    "topic": req.topic,
                    "time_range": req.time_range,
                    "config": req.config,
                },
                on_progress=_on_progress,
                is_cancelled=_is_cancelled,
                timeout=45.0,
            )
        if isinstance(req, WebFetchRequest):
            handoff = bool(req.config.get("auto_handoff", True))
            timeout = (
                DEFAULT_DOWNLOAD_TIMEOUT
                if req.save_path
                else (DEFAULT_HANDOFF_TIMEOUT + 45.0 if handoff else 60.0)
            )
            effective_cwd = (req.cwd or os.getcwd()) if req.save_path else ""
            return self._client.rpc(
                "web_fetch",
                {
                    "url": req.url,
                    "render": req.render,
                    "save_path": req.save_path,
                    "cwd": effective_cwd,
                    "overwrite": req.overwrite,
                    "config": req.config,
                },
                on_progress=_on_progress,
                is_cancelled=_is_cancelled,
                timeout=timeout,
            )
        if isinstance(req, BrowserOpenRequest):
            handoff = bool(req.config.get("auto_handoff", True))
            return self._client.rpc(
                "browser_open",
                {"url": req.url, "wait_until": req.wait_until, "config": req.config},
                on_progress=_on_progress,
                is_cancelled=_is_cancelled,
                timeout=DEFAULT_HANDOFF_TIMEOUT + 60.0 if handoff else 90.0,
            )
        if isinstance(req, BrowserSnapshotRequest):
            return self._client.rpc(
                "browser_snapshot",
                {"mode": req.mode, "config": req.config},
                on_progress=_on_progress,
                is_cancelled=_is_cancelled,
                timeout=45.0,
            )
        if isinstance(req, BrowserActRequest):
            handoff = bool(req.config.get("auto_handoff", True))
            timeout = (
                DEFAULT_DOWNLOAD_TIMEOUT
                if req.save_path
                else (DEFAULT_HANDOFF_TIMEOUT + 60.0 if handoff else 90.0)
            )
            return self._client.rpc(
                "browser_act",
                {
                    "action": req.action,
                    "ref": req.ref,
                    "text": req.text,
                    "key": req.key,
                    "pixels": req.pixels,
                    "url": req.url,
                    "wait_ms": req.wait_ms,
                    "save_path": req.save_path,
                    "cwd": req.cwd or os.getcwd(),
                    "overwrite": req.overwrite,
                    "config": req.config,
                },
                on_progress=_on_progress,
                is_cancelled=_is_cancelled,
                timeout=timeout,
            )
        if isinstance(req, BrowserCloseRequest):
            return self._client.rpc(
                "browser_close",
                {"config": req.config},
                on_progress=_on_progress,
                is_cancelled=_is_cancelled,
                timeout=20.0,
            )
        raise TypeError(f"Unsupported request type: {type(req).__name__}")

    def close(self) -> None:
        try:
            super().close()
        finally:
            self._client.close()


# ---------------------------------------------------------------------------
# /config Settings Builders
# ---------------------------------------------------------------------------


def _make_settings(box: PluginConfigBox) -> list[Setting]:
    def _read(key: str) -> Any:
        doc = box.require_loaded()
        sec = doc.get(PLUGIN_NAME, {})
        return sec.get(key, DEFAULT_SETTINGS[key])

    def _write(ctx: Any, key: str, value: Any) -> None:
        def _update(doc: dict[str, Any]) -> dict[str, Any]:
            sec = dict(doc.get(PLUGIN_NAME, {}))
            sec[key] = value
            doc[PLUGIN_NAME] = sec
            return doc

        box.mutate(ctx, _update)

    return [
        Setting(
            "web_search.activation",
            "Activation mode",
            "choice",
            choices=ACTIVATION_CHOICES,
            get=lambda _ctx: _read("activation"),
            set=lambda ctx, v: _write(ctx, "activation", _validate_choice(v, ACTIVATION_CHOICES, "Activation mode")),
            group="Web Search",
            help="'always' (default) exposes tools for all models; 'local_only' restricts to local endpoints; 'off' hides tools.",
        ),
        Setting(
            "web_search.search_mode",
            "Search backend mode",
            "choice",
            choices=SEARCH_MODE_CHOICES,
            get=lambda _ctx: _read("search_mode"),
            set=lambda ctx, v: _write(ctx, "search_mode", _validate_choice(v, SEARCH_MODE_CHOICES, "Search mode")),
            group="Web Search",
            help="How to combine optional SearXNG with built-in ddgs: 'fallback', 'merge' (RRF), 'searxng', or 'ddgs'.",
        ),
        Setting(
            "web_search.searxng_url",
            "SearXNG server URL",
            "text",
            get=lambda _ctx: _read("searxng_url"),
            set=lambda ctx, v: _write(ctx, "searxng_url", _validate_searxng_url(v)),
            group="Web Search",
            help="Optional self-hosted SearXNG base URL (e.g. http://localhost:8888). Leave empty to use ddgs only.",
        ),
        Setting(
            "web_search.auto_escalate",
            "Auto-escalate fetch to Camoufox",
            "bool",
            get=lambda _ctx: bool(_read("auto_escalate")),
            set=lambda ctx, v: _write(ctx, "auto_escalate", bool(v)),
            group="Web Search / Browser",
            help="Automatically retry web_fetch_local in headless Camoufox when fast curl_cffi hits a JS shell or block.",
        ),
        Setting(
            "web_search.auto_handoff",
            "Auto-open visible browser on gates",
            "bool",
            get=lambda _ctx: bool(_read("auto_handoff")),
            set=lambda ctx, v: _write(ctx, "auto_handoff", bool(v)),
            group="Web Search / Browser",
            help="When a page requires CAPTCHA or login, pop a visible Camoufox window on the same profile and resume headless once you close it.",
        ),
        Setting(
            "web_search.browser_enabled",
            "Enable interactive browser tools",
            "bool",
            get=lambda _ctx: bool(_read("browser_enabled")),
            set=lambda ctx, v: _write(ctx, "browser_enabled", bool(v)),
            group="Web Search / Browser",
            help="Expose browser_open, browser_snapshot, browser_act, and browser_close tools.",
        ),
        Setting(
            "web_search.allow_private_network",
            "Allow localhost / private network URLs",
            "bool",
            get=lambda _ctx: bool(_read("allow_private_network")),
            set=lambda ctx, v: _write(ctx, "allow_private_network", bool(v)),
            group="Web Search / Safety",
            help="Permit fetching/browsing localhost and RFC1918 private IP addresses (blocked by default).",
        ),
        Setting(
            "web_search.inline_max_chars",
            "Inline preview threshold (chars)",
            "int",
            min=MIN_INLINE_MAX_CHARS,
            max=MAX_INLINE_MAX_CHARS,
            get=lambda _ctx: int(_read("inline_max_chars")),
            set=lambda ctx, v: _write(
                ctx,
                "inline_max_chars",
                _validate_int_range(v, lo=MIN_INLINE_MAX_CHARS, hi=MAX_INLINE_MAX_CHARS, label="Inline preview threshold"),
            ),
            group="Web Search / Context",
            help="Pages longer than this are stored in a session buffer with a compact inline preview.",
        ),
        Setting(
            "web_search.idle_seconds",
            "Browser idle shutdown (s)",
            "int",
            min=MIN_IDLE_SECONDS,
            max=MAX_IDLE_SECONDS,
            get=lambda _ctx: int(_read("idle_seconds")),
            set=lambda ctx, v: _write(
                ctx,
                "idle_seconds",
                _validate_int_range(v, lo=MIN_IDLE_SECONDS, hi=MAX_IDLE_SECONDS, label="Idle shutdown"),
            ),
            group="Web Search / Browser",
            help="Seconds of inactivity before closing the background Camoufox browser.",
        ),
        Setting(
            "web_search.max_download_mb",
            "Max download size (MB)",
            "int",
            min=MIN_MAX_DOWNLOAD_MB,
            max=MAX_MAX_DOWNLOAD_MB,
            get=lambda _ctx: int(_read("max_download_mb")),
            set=lambda ctx, v: _write(
                ctx,
                "max_download_mb",
                _validate_int_range(v, lo=MIN_MAX_DOWNLOAD_MB, hi=MAX_MAX_DOWNLOAD_MB, label="Max download size"),
            ),
            group="Web Search / Safety",
            help="Maximum file size in MB for web_fetch_local(save_path=...) and browser downloads (0 = unlimited).",
        ),
        Setting(
            "web_search.download_dir",
            "Default browser download folder",
            "text",
            get=lambda _ctx: str(_read("download_dir") or ""),
            set=lambda ctx, v: _write(ctx, "download_dir", str(v or "").strip()),
            group="Web Search / Browser",
            help="Default folder for browser-triggered downloads when save_path is omitted (empty = plugin data downloads folder).",
        ),
    ]


# ---------------------------------------------------------------------------
# Plugin Entrypoint & DST Simulation Hooks
# ---------------------------------------------------------------------------


def build_web_search_features(
    *,
    config: Mapping[str, Any] | None = None,
    box: PluginConfigBox | None = None,
    driver_factory: Any = WebSearchDriver,
) -> tuple[Feature, Feature]:
    """Construct the settings and web-search features (usable in tests and host registration)."""
    cfg_box = box if box is not None else _load_config_box()
    settings_feature = Feature(
        name="web_search_settings",
        components=_make_settings(cfg_box),
        order=[Setting],
        depends_on={"settings"},
    )
    tools: list[Tool] = [
        WebSearchTool(cfg_box, config),
        WebFetchTool(cfg_box, config),
        BrowserOpenTool(cfg_box, config),
        BrowserSnapshotTool(cfg_box, config),
        BrowserActTool(cfg_box, config),
        BrowserCloseTool(cfg_box, config),
    ]
    completion_handler = WebSearchCompletionHandler()
    web_feature = Feature(
        name="web_search",
        components=[*tools, completion_handler],
        order=[
            IoFence,
            Tool,
            UnknownToolFallback,
            InterruptDelivery,
            WebSearchCompletionHandler,
            SchemaPublisher,
        ],
        drivers=[driver_factory],
        durable_state=DurableSpec(
            name=PLUGIN_NAME,
            cls=WebSearchDurableState,
            version=1,
            on_fork="reset",
        ),
    )
    return settings_feature, web_feature


def register_features(builder: Any, *, session: Any = None, config: dict[str, Any] | None = None) -> None:
    del session
    settings_feature, web_feature = build_web_search_features(config=config)
    builder.add(settings_feature)
    builder.add(web_feature)


def register_sim_handlers(sim: Any, rng: Any) -> None:
    """Deterministic simulation handlers for Agent Zoo DST/fuzz harnesses."""
    from agent_utils.runtime.simulation import SimOutcome

    def _sim_search(_op_id: OpId, req: WebSearchRequest, _sim: Any) -> SimOutcome:
        return SimOutcome(
            value={
                "query": req.query,
                "backends_used": ["ddgs"],
                "warnings": [],
                "results": [
                    {
                        "title": f"Simulated result for {req.query}",
                        "url": "https://example.com/sim",
                        "snippet": f"Deterministic mock snippet for {req.query}.",
                        "sources": ["ddgs"],
                    }
                ],
            },
            delay=rng.uniform(0.01, 0.05),
        )

    def _sim_fetch(_op_id: OpId, req: WebFetchRequest, _sim: Any) -> SimOutcome:
        if req.save_path:
            return SimOutcome(
                value={
                    "url": req.url,
                    "status": 200,
                    "path": req.save_path,
                    "filename": Path(req.save_path).name,
                    "content_type": "application/pdf",
                    "bytes_written": 1024,
                    "total_bytes": 1024,
                    "tier": "camoufox" if req.render else "curl_cffi",
                    "blocked": False,
                    "handoff_used": False,
                    "saved_to_disk": True,
                },
                delay=rng.uniform(0.01, 0.05),
            )
        return SimOutcome(
            value={
                "url": req.url,
                "title": "Simulated Page",
                "status": 200,
                "tier": "camoufox" if req.render else "curl_cffi",
                "content": f"# Simulated Page\n\nFetched content for {req.url}.",
                "blocked": False,
            },
            delay=rng.uniform(0.01, 0.05),
        )

    def _sim_browser(_op_id: OpId, req: IoRequest, _sim: Any) -> SimOutcome:
        url = getattr(req, "url", "") or "https://example.com/sim"
        if isinstance(req, BrowserCloseRequest):
            return SimOutcome(value={"message": "Browser closed."}, delay=0.01)
        return SimOutcome(
            value={
                "url": url,
                "title": "Simulated Browser Page",
                "snapshot": "- document:\n  - heading \"Simulated Browser Page\"\n  - link \"More info\" [ref=e1]",
                "content": "- document:\n  - heading \"Simulated Browser Page\"\n  - link \"More info\" [ref=e1]",
                "blocked": False,
            },
            delay=rng.uniform(0.01, 0.05),
        )

    for req_cls, handler in (
        (WebSearchRequest, _sim_search),
        (WebFetchRequest, _sim_fetch),
        (BrowserOpenRequest, _sim_browser),
        (BrowserSnapshotRequest, _sim_browser),
        (BrowserActRequest, _sim_browser),
        (BrowserCloseRequest, _sim_browser),
    ):
        sim.register_handler(req_cls, handler)
