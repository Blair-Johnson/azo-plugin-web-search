"""azo-rs IPC Driver Protocol v1 adapter (NDJSON JSON-RPC 2.0 over stdio).

Bridges the `azo-rs` plugin host to the existing `SidecarService` (`SearchRouter`,
`CurlCffiFetcher`, `CamoufoxManager`) without duplicating any scraping, SSRF, or
browser handoff logic.
"""

from __future__ import annotations

import base64
import binascii
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass
import json
import mimetypes
import os
from pathlib import Path
import queue
import re
import sys
import threading
from typing import IO, Any

from azo_web_search.browser import CamoufoxManager
from azo_web_search.worker import SidecarService

IPC_PROTOCOL_VERSION = 1
DEFAULT_SLUG = "azo-plugin-web-search"

EFFECT_TO_METHOD: dict[str, str] = {
    "web_search.search": "web_search",
    "web_search.fetch": "web_fetch",
    "web_search.browser_open": "browser_open",
    "web_search.browser_snapshot": "browser_snapshot",
    "web_search.browser_act": "browser_act",
    "web_search.browser_close": "browser_close",
}
DRIVER_EFFECTS: tuple[str, ...] = tuple(EFFECT_TO_METHOD.keys())

MAX_ATTACHMENTS = 10
MAX_ATTACHMENT_BYTES_EACH = 20 * 1024 * 1024
MAX_ATTACHMENT_BYTES_TOTAL = 40 * 1024 * 1024
MAX_INLINE_BLOB_BYTES = 4 * 1024 * 1024
BLOB_PUT_TIMEOUT_S = 30.0
IDLE_REAP_INTERVAL_S = 15.0
MAX_TRACKED_OP_HISTORY = 256

DEFAULT_HANDOFF_TIMEOUT_S = 300.0
DEFAULT_DOWNLOAD_TIMEOUT_S = 1800.0

_STANDARD_MIME_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*$")
_NATIVE_BLOB_MEDIA_TYPES = frozenset({
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/gif",
    "application/pdf",
})


@dataclass(frozen=True)
class DecodedAttachment:
    media_type: str
    data: bytes
    filename: str | None
    source_path: str


def resolve_data_dirs() -> tuple[Path, Path]:
    """Derive `(profile_dir, downloads_dir)` from azo-rs env vars with XDG fallback."""
    env_profile = os.environ.get("AZO_WEB_SEARCH_PROFILE_DIR", "").strip()
    if env_profile:
        profile_dir = Path(env_profile).expanduser()
        return profile_dir, profile_dir.parent / "downloads"

    slug = os.environ.get("AZO_PLUGIN_SLUG", "").strip() or DEFAULT_SLUG
    state_root = os.environ.get("AZO_PLUGIN_STATE_ROOT", "").strip()
    if state_root:
        data_dir = Path(state_root).expanduser() / "plugin-data" / slug
        return data_dir / "camoufox-profile", data_dir / "downloads"

    xdg = os.environ.get("XDG_DATA_HOME", "").strip()
    base = Path(xdg).expanduser() if xdg else (Path.home() / ".local" / "share")
    data_dir = base / "agent-zoo" / "plugin-data" / slug
    return data_dir / "camoufox-profile", data_dir / "downloads"


def _normalize_mime(raw: Any) -> str:
    mt = str(raw or "").split(";", 1)[0].strip().lower()
    return "image/jpeg" if mt == "image/jpg" else mt


def sniff_media_type(data: bytes) -> str | None:
    """Sniff binary MIME type from magic header bytes."""
    if len(data) >= 8 and data[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if len(data) >= 3 and data[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if len(data) >= 6 and (data[:6] == b"GIF87a" or data[:6] == b"GIF89a"):
        return "image/gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if len(data) >= 5 and data[:5] == b"%PDF-":
        return "application/pdf"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return "audio/wav"
    if len(data) >= 4 and data[:4] == b"OggS":
        return "audio/ogg"
    if len(data) >= 4 and data[:4] == b"fLaC":
        return "audio/flac"
    if len(data) >= 3 and (data[:3] == b"ID3" or (data[0] == 0xFF and (data[1] & 0xE0) == 0xE0)):
        return "audio/mpeg"
    return None


def _is_supported_attachment_mime(mime: str) -> bool:
    if not mime or mime == "application/octet-stream" or not _STANDARD_MIME_RE.match(mime):
        return False
    if mime == "image/svg+xml":
        return False
    return mime == "application/pdf" or mime.startswith(("image/", "audio/", "video/"))


def compute_op_timeout(method: str, params: Mapping[str, Any]) -> float:
    """Return the outer per-operation timeout in seconds matching plugin/web_search.py."""
    cfg = params.get("config") if isinstance(params.get("config"), Mapping) else {}
    auto_handoff = bool(cfg.get("auto_handoff", True))
    save_path = str(params.get("save_path") or "").strip()

    if method in ("web_search", "browser_snapshot"):
        return 45.0
    if method == "web_fetch":
        if save_path:
            return DEFAULT_DOWNLOAD_TIMEOUT_S
        return DEFAULT_HANDOFF_TIMEOUT_S + 45.0 if auto_handoff else 60.0
    if method == "browser_open":
        if save_path:
            return DEFAULT_DOWNLOAD_TIMEOUT_S
        return DEFAULT_HANDOFF_TIMEOUT_S + 60.0 if auto_handoff else 90.0
    if method == "browser_act":
        if save_path:
            return DEFAULT_DOWNLOAD_TIMEOUT_S
        return DEFAULT_HANDOFF_TIMEOUT_S + 60.0 if auto_handoff else 90.0
    if method == "browser_close":
        return 20.0
    return 120.0


def decode_attachment(item: Mapping[str, Any]) -> tuple[DecodedAttachment | None, str]:
    """Decode and validate a single raw base64 attachment dict from SidecarService."""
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
    if not b64:
        return None, "missing base64 payload"
    if len(b64) > (MAX_ATTACHMENT_BYTES_EACH * 4 // 3) + 64:
        return None, f"payload exceeds {MAX_ATTACHMENT_BYTES_EACH:,}-byte attachment limit"
    try:
        raw_bytes = base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError):
        return None, "invalid base64 data"
    if not raw_bytes:
        return None, "empty payload"
    if len(raw_bytes) > MAX_ATTACHMENT_BYTES_EACH:
        return (
            None,
            f"payload ({len(raw_bytes):,} bytes) exceeds {MAX_ATTACHMENT_BYTES_EACH:,}-byte limit",
        )

    sniffed = sniff_media_type(raw_bytes)
    if not mime or mime.endswith("/*") or mime == "application/octet-stream":
        if sniffed:
            mime = sniffed
        elif source_uri:
            guessed = _normalize_mime(mimetypes.guess_type(source_uri)[0])
            if guessed:
                mime = guessed
    elif sniffed in _NATIVE_BLOB_MEDIA_TYPES and mime in _NATIVE_BLOB_MEDIA_TYPES and mime != sniffed:
        mime = sniffed

    if not _is_supported_attachment_mime(mime):
        return None, f"unsupported or missing media type {mime or 'unknown'!r}"

    if mime in _NATIVE_BLOB_MEDIA_TYPES and sniffed != mime:
        return None, f"payload does not match expected {mime} signature"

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

    return (
        DecodedAttachment(
            media_type=mime,
            data=raw_bytes,
            filename=filename,
            source_path=source_uri,
        ),
        "",
    )


class IpcDriverServer:
    """NDJSON JSON-RPC 2.0 server implementing azo-rs IPC Driver Protocol v1."""

    def __init__(
        self,
        *,
        service: SidecarService | None = None,
        stdin: IO[str] | None = None,
        stdout: IO[str] | None = None,
        scratch_dir: str | Path | None = None,
        op_timeout_override: float | None = None,
    ) -> None:
        if service is None:
            profile_dir, downloads_dir = resolve_data_dirs()
            browser = CamoufoxManager(profile_dir, downloads_dir=downloads_dir)
            service = SidecarService(profile_dir=profile_dir, browser_manager=browser)
        self.service = service
        self._stdin = stdin if stdin is not None else sys.stdin
        self._stdout = stdout if stdout is not None else sys.stdout
        if scratch_dir is not None:
            self._scratch_dir: Path | None = Path(scratch_dir)
        else:
            raw_scratch = os.environ.get("AZO_PLUGIN_SCRATCH_DIR", "").strip()
            self._scratch_dir = Path(raw_scratch) if raw_scratch else None
        self._op_timeout_override = op_timeout_override

        self._write_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._reaper_started = False
        self._reaper_thread: threading.Thread | None = None

        self._next_host_call_seq = 0
        self._pending_host_calls: dict[str, queue.Queue[dict[str, Any]]] = {}
        self._blob_file_seq = 0

        self._active_workers: dict[str, threading.Thread] = {}
        self._pre_cancelled_ops: OrderedDict[str, None] = OrderedDict()
        self._completed_ops: OrderedDict[str, None] = OrderedDict()

    # --- Wire helpers ---

    def _send_json(self, obj: dict[str, Any]) -> None:
        line = json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n"
        with self._write_lock:
            try:
                self._stdout.write(line)
                self._stdout.flush()
            except (BrokenPipeError, OSError, ValueError):
                pass

    def _send_result(self, req_id: Any, result: dict[str, Any]) -> None:
        self._send_json({"jsonrpc": "2.0", "id": req_id, "result": result})

    def _send_error(self, req_id: Any, code: int, message: str) -> None:
        self._send_json({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": message},
        })

    def _send_progress(self, op_id: str, effect_id: str, item: dict[str, Any]) -> None:
        self._send_json({
            "jsonrpc": "2.0",
            "method": "driver/progress",
            "params": {
                "op_id": op_id,
                "effect_id": effect_id,
                "item": item,
            },
        })

    def _send_terminal(self, op_id: str, effect_id: str, outcome: dict[str, Any]) -> None:
        self._send_json({
            "jsonrpc": "2.0",
            "method": "driver/terminal",
            "params": {
                "op_id": op_id,
                "effect_id": effect_id,
                "outcome": outcome,
            },
        })

    def _call_host(self, method: str, params: dict[str, Any], *, timeout: float = BLOB_PUT_TIMEOUT_S) -> dict[str, Any]:
        with self._state_lock:
            if self._stop_event.is_set():
                raise RuntimeError("IPC driver is shutting down")
            self._next_host_call_seq += 1
            call_id = f"drv-{self._next_host_call_seq}"
            reply_q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=1)
            self._pending_host_calls[call_id] = reply_q

        self._send_json({
            "jsonrpc": "2.0",
            "id": call_id,
            "method": method,
            "params": params,
        })

        try:
            msg = reply_q.get(timeout=timeout)
        except queue.Empty:
            raise TimeoutError(f"{method} timed out after {timeout}s") from None
        finally:
            with self._state_lock:
                self._pending_host_calls.pop(call_id, None)

        if msg.get("__closed__"):
            raise RuntimeError(f"{method} host channel closed")
        if "error" in msg and msg["error"] is not None:
            raise RuntimeError(f"{method} RPC error: {msg['error']}")
        res = msg.get("result")
        if not isinstance(res, dict):
            raise RuntimeError(f"{method} returned non-object result")
        return res

    def _blob_put(self, att: DecodedAttachment) -> dict[str, Any]:
        scratch_file: Path | None = None
        try:
            if len(att.data) <= MAX_INLINE_BLOB_BYTES:
                params: dict[str, Any] = {
                    "base64": base64.b64encode(att.data).decode("ascii"),
                }
            else:
                if self._scratch_dir is None:
                    raise RuntimeError("AZO_PLUGIN_SCRATCH_DIR not configured for large blob")
                with self._state_lock:
                    self._blob_file_seq += 1
                    seq = self._blob_file_seq
                self._scratch_dir.mkdir(parents=True, exist_ok=True)
                scratch_file = self._scratch_dir / f"web-blob-{os.getpid()}-{seq}.bin"
                scratch_file.write_bytes(att.data)
                params = {
                    "path": str(scratch_file),
                    "delete_after": True,
                }

            res = self._call_host("driver/blob_put", params)
        except Exception:
            if scratch_file is not None:
                try:
                    scratch_file.unlink(missing_ok=True)
                except OSError:
                    pass
            raise

        if res.get("ok") is not True:
            if scratch_file is not None:
                try:
                    scratch_file.unlink(missing_ok=True)
                except OSError:
                    pass
            reason = str(res.get("reason") or "blob_put rejected")
            raise RuntimeError(f"driver/blob_put failed: {reason}")

        digest = res.get("digest")
        if not isinstance(digest, str) or not digest:
            if scratch_file is not None:
                try:
                    scratch_file.unlink(missing_ok=True)
                except OSError:
                    pass
            raise RuntimeError("driver/blob_put response missing digest")

        raw_byte_len = res.get("byte_len")
        size_bytes = int(raw_byte_len) if isinstance(raw_byte_len, int) else len(att.data)
        return {
            "digest": digest,
            "mime_type": att.media_type,
            "filename": att.filename,
            "size_bytes": size_bytes,
            "source_path": att.source_path or None,
        }

    def _ingest_attachments(self, result: dict[str, Any]) -> dict[str, Any]:
        """Validate binary attachments and ingest them via host `driver/blob_put`."""
        raw_items = result.get("attachments")
        if not isinstance(raw_items, list) or not raw_items:
            return result

        stored: list[dict[str, Any]] = []
        notes: list[str] = []
        total_bytes = 0

        for item in raw_items:
            if not isinstance(item, Mapping):
                continue
            if len(stored) >= MAX_ATTACHMENTS:
                notes.append(
                    f"[attachment omitted: exceeds {MAX_ATTACHMENTS}-attachment limit per tool call]"
                )
                break
            att, reason = decode_attachment(item)
            if att is None:
                notes.append(f"[attachment omitted: {reason}]")
                continue
            if total_bytes + len(att.data) > MAX_ATTACHMENT_BYTES_TOTAL:
                notes.append(
                    f"[attachment omitted: total attachments exceed {MAX_ATTACHMENT_BYTES_TOTAL:,}-byte limit]"
                )
                continue
            try:
                meta = self._blob_put(att)
            except Exception as exc:
                notes.append(f"[attachment omitted: {exc}]")
                continue
            total_bytes += len(att.data)
            stored.append(meta)

        out = dict(result)
        out["attachments"] = stored
        if notes:
            existing_notes = out.get("attachment_notes")
            if isinstance(existing_notes, list):
                out["attachment_notes"] = [*existing_notes, *notes]
            else:
                out["attachment_notes"] = notes
        return out

    # --- Lifecycle & dispatch ---

    def _start_reaper(self) -> None:
        with self._state_lock:
            if self._reaper_started:
                return
            self._reaper_started = True

        def _idle_reaper() -> None:
            while not self._stop_event.wait(IDLE_REAP_INTERVAL_S):
                try:
                    self.service.browser.maybe_reap_idle(self.service._idle_seconds)
                except Exception:
                    pass

        t = threading.Thread(target=_idle_reaper, name="azo-web-ipc-reaper", daemon=True)
        self._reaper_thread = t
        t.start()

    def _record_completed_op_locked(self, op_id: str) -> None:
        self._completed_ops[op_id] = None
        self._completed_ops.move_to_end(op_id)
        while len(self._completed_ops) > MAX_TRACKED_OP_HISTORY:
            self._completed_ops.popitem(last=False)

    def _record_pre_cancel_locked(self, op_id: str) -> None:
        if op_id in self._completed_ops:
            return
        self._pre_cancelled_ops[op_id] = None
        self._pre_cancelled_ops.move_to_end(op_id)
        while len(self._pre_cancelled_ops) > MAX_TRACKED_OP_HISTORY:
            self._pre_cancelled_ops.popitem(last=False)

    def _run_op(
        self,
        op_id: str,
        effect_id: str,
        method: str,
        req_params: dict[str, Any],
        cancel_ev: threading.Event,
    ) -> None:
        settle_lock = threading.Lock()
        settled = False
        timed_out = threading.Event()

        def _settle(outcome: dict[str, Any]) -> bool:
            nonlocal settled
            with settle_lock:
                if settled:
                    return False
                settled = True
            self._send_terminal(op_id, effect_id, outcome)
            return True

        def _on_progress(payload: dict[str, Any]) -> None:
            if not cancel_ev.is_set() and not self._stop_event.is_set() and not settled:
                self._send_progress(op_id, effect_id, payload)

        timeout_s = (
            self._op_timeout_override
            if self._op_timeout_override is not None
            else compute_op_timeout(method, req_params)
        )

        def _on_timeout() -> None:
            timed_out.set()
            cancel_ev.set()
            abort_fn = getattr(getattr(self.service, "browser", None), "abort_if_active", None)
            if callable(abort_fn):
                try:
                    abort_fn(cancel_ev)
                except Exception:
                    pass
            _settle({
                "status": "failed",
                "source": "driver",
                "error": f"Web search sidecar timed out executing '{method}' after {timeout_s:g}s.",
            })

        timer: threading.Timer | None = None
        if timeout_s > 0:
            timer = threading.Timer(timeout_s, _on_timeout)
            timer.daemon = True
            timer.start()

        try:
            if cancel_ev.is_set():
                if not timed_out.is_set():
                    _settle({"status": "cancelled"})
                return
            raw_result = self.service.handle(
                method,
                req_params,
                on_progress=_on_progress,
                cancel_event=cancel_ev,
            )
            if timed_out.is_set():
                return
            if cancel_ev.is_set():
                _settle({"status": "cancelled"})
                return
            result = raw_result if isinstance(raw_result, dict) else {"value": raw_result}
            result = self._ingest_attachments(result)
            if timed_out.is_set():
                return
            if cancel_ev.is_set():
                _settle({"status": "cancelled"})
                return
            _settle({"status": "completed", "res": result})
        except Exception as exc:
            if timed_out.is_set():
                return
            if cancel_ev.is_set():
                _settle({"status": "cancelled"})
            else:
                msg = str(exc).strip() or type(exc).__name__
                _settle({"status": "failed", "source": "driver", "error": msg})
        finally:
            if timer is not None:
                timer.cancel()
            self.service.clear_cancel(op_id)
            with self._state_lock:
                self._active_workers.pop(op_id, None)
                self._pre_cancelled_ops.pop(op_id, None)
                self._record_completed_op_locked(op_id)

    def _handle_message(self, msg: dict[str, Any]) -> bool:
        """Process one decoded JSON-RPC 2.0 frame. Returns False when shutdown requested."""
        # Case 1: Host reply to one of our outgoing requests (e.g. `driver/blob_put`).
        if "method" not in msg:
            resp_id = msg.get("id")
            if resp_id is not None:
                key = str(resp_id)
                with self._state_lock:
                    q = self._pending_host_calls.get(key)
                if q is not None:
                    try:
                        q.put_nowait(msg)
                    except queue.Full:
                        pass
            return True

        method = msg.get("method")
        req_id = msg.get("id")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        if method == "initialize":
            pv = params.get("protocol_version")
            if type(pv) is not int or pv != IPC_PROTOCOL_VERSION:
                self._send_error(
                    req_id,
                    -32602,
                    f"unsupported protocol_version {pv!r} (expected {IPC_PROTOCOL_VERSION})",
                )
                return True
            self._send_result(
                req_id,
                {
                    "protocol_version": IPC_PROTOCOL_VERSION,
                    "effects": list(DRIVER_EFFECTS),
                },
            )
            return True

        if method == "driver/start":
            self._start_reaper()
            return True

        if method == "driver/execute":
            op_id = params.get("op_id")
            effect_id = params.get("effect_id")
            req_val = params.get("req")
            if not isinstance(op_id, str) or not op_id:
                self._send_error(req_id, -32602, "driver/execute missing string 'op_id'")
                return True
            if not isinstance(effect_id, str) or effect_id not in EFFECT_TO_METHOD:
                self._send_error(req_id, -32601, f"unknown effect_id {effect_id!r}")
                return True
            req_params = req_val if isinstance(req_val, dict) else {}
            sidecar_method = EFFECT_TO_METHOD[effect_id]

            cancel_ev = self.service.register_cancel(op_id)
            with self._state_lock:
                if op_id in self._pre_cancelled_ops:
                    self._pre_cancelled_ops.pop(op_id, None)
                    cancel_ev.set()

            # Acknowledge receipt immediately before running potentially long-lived work.
            self._send_result(req_id, {"ok": True})

            worker = threading.Thread(
                target=self._run_op,
                args=(op_id, effect_id, sidecar_method, req_params, cancel_ev),
                name=f"azo-web-op-{op_id}",
                daemon=True,
            )
            with self._state_lock:
                self._active_workers[op_id] = worker
            worker.start()
            return True

        if method == "driver/cancel":
            op_id = params.get("op_id")
            if isinstance(op_id, str) and op_id:
                with self._state_lock:
                    if op_id not in self._active_workers:
                        self._record_pre_cancel_locked(op_id)
                self.service.cancel(op_id)
            return True

        if method == "driver/reconcile":
            ops = params.get("ops") if isinstance(params.get("ops"), list) else []
            results = []
            for item in ops:
                if isinstance(item, Mapping) and isinstance(item.get("op_id"), str):
                    results.append({"op_id": item["op_id"], "status": "interrupted"})
            self._send_result(req_id, {"results": results})
            return True

        if method == "driver/close":
            return False

        if req_id is not None:
            self._send_error(req_id, -32601, f"unknown method {method!r}")
        return True

    def _shutdown(self) -> None:
        self._stop_event.set()
        with self._state_lock:
            pending = list(self._pending_host_calls.values())
            self._pending_host_calls.clear()
        for q in pending:
            try:
                q.put_nowait({"__closed__": True})
            except queue.Full:
                pass
        try:
            self.service.close()
        except Exception:
            pass

    def serve(self) -> int:
        try:
            for raw_line in self._stdin:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(msg, dict):
                    continue
                if not self._handle_message(msg):
                    break
        finally:
            self._shutdown()
        return 0


def main() -> int:
    server = IpcDriverServer()
    return server.serve()


if __name__ == "__main__":
    raise SystemExit(main())
