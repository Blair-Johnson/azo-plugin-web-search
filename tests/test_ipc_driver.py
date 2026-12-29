"""Unit and subprocess tests for the azo-rs IPC Driver Protocol v1 adapter."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading
import time
from typing import Any

from azo_web_search import ipc_driver
from azo_web_search.ipc_driver import (
    DRIVER_EFFECTS,
    IpcDriverServer,
    MAX_INLINE_BLOB_BYTES,
    compute_op_timeout,
    decode_attachment,
    resolve_data_dirs,
    sniff_media_type,
)

# Minimal valid 1x1 PNG bytes.
_TINY_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
)
_TINY_PNG_B64 = base64.b64encode(_TINY_PNG).decode("ascii")


class _FakeBrowser:
    def __init__(self) -> None:
        self.reap_calls = 0
        self.closed = False

    def maybe_reap_idle(self, idle_seconds: float) -> None:
        del idle_seconds
        self.reap_calls += 1

    def close(self, *, shutdown_actor: bool = False) -> str:
        del shutdown_actor
        self.closed = True
        return "Browser closed."


class _StubService:
    """Fake SidecarService exercising all 6 methods, progress callbacks, cancellation, and attachments."""

    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self._idle_seconds = 600.0
        self.browser = _FakeBrowser()
        self._cancel_events: dict[str, threading.Event] = {}
        self._lock = threading.Lock()
        self.closed = False

    def register_cancel(self, op_id: str) -> threading.Event:
        ev = threading.Event()
        with self._lock:
            self._cancel_events[op_id] = ev
        return ev

    def clear_cancel(self, op_id: str) -> None:
        with self._lock:
            self._cancel_events.pop(op_id, None)

    def cancel(self, op_id: str) -> None:
        with self._lock:
            ev = self._cancel_events.get(op_id)
            if ev is not None:
                ev.set()

    def close(self) -> None:
        self.closed = True
        with self._lock:
            for ev in self._cancel_events.values():
                ev.set()
        self.browser.close(shutdown_actor=True)

    def handle(
        self,
        method: str,
        params: dict[str, Any],
        *,
        on_progress: Any = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        return self._handler(method, params, on_progress, cancel_event)


class _PipeHarness:
    """Connects an in-process IpcDriverServer via real OS pipes for lockstep RPC tests."""

    def __init__(
        self,
        service: Any,
        scratch_dir: Path | None = None,
        op_timeout_override: float | None = None,
    ) -> None:
        r_in, w_in = os.pipe()
        r_out, w_out = os.pipe()
        self._host_writer = os.fdopen(w_in, "w", encoding="utf-8", buffering=1)
        self._host_reader = os.fdopen(r_out, "r", encoding="utf-8", buffering=1)
        self._srv_stdin = os.fdopen(r_in, "r", encoding="utf-8", buffering=1)
        self._srv_stdout = os.fdopen(w_out, "w", encoding="utf-8", buffering=1)

        self.server = IpcDriverServer(
            service=service,
            stdin=self._srv_stdin,
            stdout=self._srv_stdout,
            scratch_dir=scratch_dir,
            op_timeout_override=op_timeout_override,
        )
        self._incoming: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self._server_thread = threading.Thread(target=self._run_server, daemon=True)
        self._reader_thread = threading.Thread(target=self._read_loop, daemon=True)
        self._server_thread.start()
        self._reader_thread.start()

    def _run_server(self) -> None:
        try:
            self.server.serve()
        finally:
            try:
                self._srv_stdout.close()
            except OSError:
                pass
            try:
                self._srv_stdin.close()
            except OSError:
                pass

    def _read_loop(self) -> None:
        try:
            for line in self._host_reader:
                stripped = line.strip()
                if stripped:
                    self._incoming.put(json.loads(stripped))
        finally:
            self._incoming.put(None)

    def send(self, msg: dict[str, Any]) -> None:
        self._host_writer.write(json.dumps(msg) + "\n")
        self._host_writer.flush()

    def recv(self, timeout: float = 5.0) -> dict[str, Any]:
        item = self._incoming.get(timeout=timeout)
        assert item is not None, "driver closed stdout unexpectedly"
        return item

    def close(self) -> None:
        try:
            self.send({"jsonrpc": "2.0", "method": "driver/close", "params": {"mode": "terminate"}})
        except OSError:
            pass
        try:
            self._host_writer.close()
        except OSError:
            pass
        self._server_thread.join(timeout=5.0)
        assert not self._server_thread.is_alive(), "driver thread did not exit promptly"
        self._reader_thread.join(timeout=2.0)
        try:
            self._host_reader.close()
        except OSError:
            pass


def test_resolve_data_dirs_env_precedence(monkeypatch: Any, tmp_path: Path) -> None:
    monkeypatch.delenv("AZO_WEB_SEARCH_PROFILE_DIR", raising=False)
    monkeypatch.setenv("AZO_PLUGIN_STATE_ROOT", str(tmp_path / "state"))
    monkeypatch.setenv("AZO_PLUGIN_SLUG", "azo-plugin-web-search")
    profile_dir, downloads_dir = resolve_data_dirs()
    assert profile_dir == tmp_path / "state" / "plugin-data" / "azo-plugin-web-search" / "camoufox-profile"
    assert downloads_dir == tmp_path / "state" / "plugin-data" / "azo-plugin-web-search" / "downloads"

    monkeypatch.setenv("AZO_WEB_SEARCH_PROFILE_DIR", str(tmp_path / "custom" / "prof"))
    profile_dir2, downloads_dir2 = resolve_data_dirs()
    assert profile_dir2 == tmp_path / "custom" / "prof"
    assert downloads_dir2 == tmp_path / "custom" / "downloads"


def test_initialize_all_six_effects_progress_and_close() -> None:
    seen_methods: list[str] = []

    def _handle(
        method: str,
        params: dict[str, Any],
        on_progress: Any,
        cancel_event: threading.Event | None,
    ) -> dict[str, Any]:
        del cancel_event
        seen_methods.append(method)
        if method == "web_fetch":
            on_progress({"kind": "handoff_started", "reason": "verification", "domain": "example.com"})
            on_progress({"kind": "handoff_resumed", "reason": "verification", "domain": "example.com"})
            on_progress({
                "kind": "download_progress",
                "url": params.get("url", ""),
                "filename": "report.pdf",
                "bytes_downloaded": 512,
                "total_bytes": 1024,
            })
        return {"method": method, "echo": params}

    service = _StubService(_handle)
    harness = _PipeHarness(service)
    try:
        # Unsupported protocol_version rejected cleanly.
        harness.send({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "initialize",
            "params": {"protocol_version": 2, "session_id": "s1", "driver_id": "d1", "effects": [], "posts": []},
        })
        bad_init = harness.recv()
        assert bad_init["id"] == 99 and "error" in bad_init

        # Valid initialize returns all 6 effects.
        harness.send({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocol_version": 1,
                "session_id": "s1",
                "driver_id": "drv.plugin.azo-plugin-web-search.web",
                "effects": list(DRIVER_EFFECTS),
                "posts": [],
            },
        })
        init_res = harness.recv()
        assert init_res["id"] == 1
        assert init_res["result"]["protocol_version"] == 1
        assert init_res["result"]["effects"] == list(DRIVER_EFFECTS)

        harness.send({"jsonrpc": "2.0", "method": "driver/start", "params": {}})

        # Execute every declared effect.
        for idx, effect_id in enumerate(DRIVER_EFFECTS, start=2):
            op_id = f"1:{idx}"
            harness.send({
                "jsonrpc": "2.0",
                "id": idx,
                "method": "driver/execute",
                "params": {"op_id": op_id, "effect_id": effect_id, "req": {"url": "https://example.com"}},
            })
            ack = harness.recv()
            assert ack == {"jsonrpc": "2.0", "id": idx, "result": {"ok": True}}

            progress_kinds: list[str] = []
            while True:
                msg = harness.recv()
                if msg.get("method") == "driver/progress":
                    assert msg["params"]["op_id"] == op_id
                    assert msg["params"]["effect_id"] == effect_id
                    progress_kinds.append(msg["params"]["item"]["kind"])
                    continue
                assert msg.get("method") == "driver/terminal"
                assert msg["params"]["op_id"] == op_id
                assert msg["params"]["effect_id"] == effect_id
                assert msg["params"]["outcome"]["status"] == "completed"
                assert msg["params"]["outcome"]["res"]["method"] == ipc_driver.EFFECT_TO_METHOD[effect_id]
                break

            if effect_id == "web_search.fetch":
                assert progress_kinds == ["handoff_started", "handoff_resumed", "download_progress"]

        assert len(seen_methods) == 6
    finally:
        harness.close()
    assert service.closed is True
    assert service.browser.closed is True


def test_driver_cancel_sets_cancel_event_and_reports_cancelled() -> None:
    started = threading.Event()

    def _handle(
        method: str,
        params: dict[str, Any],
        on_progress: Any,
        cancel_event: threading.Event | None,
    ) -> dict[str, Any]:
        del method, params, on_progress
        started.set()
        assert cancel_event is not None
        assert cancel_event.wait(timeout=5.0)
        return {"should_not_complete": True}

    service = _StubService(_handle)
    harness = _PipeHarness(service)
    try:
        harness.send({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "driver/execute",
            "params": {"op_id": "1:50", "effect_id": "web_search.fetch", "req": {"url": "https://example.com"}},
        })
        assert harness.recv()["result"] == {"ok": True}
        assert started.wait(timeout=5.0)

        harness.send({
            "jsonrpc": "2.0",
            "method": "driver/cancel",
            "params": {"op_id": "1:50", "effect_id": "web_search.fetch"},
        })
        term = harness.recv()
        assert term["method"] == "driver/terminal"
        assert term["params"]["op_id"] == "1:50"
        assert term["params"]["outcome"] == {"status": "cancelled"}
    finally:
        harness.close()


def test_blob_put_inline_base64_and_large_scratch_file_with_delete_after(tmp_path: Path) -> None:
    # Build a >4 MiB valid PDF payload to trigger scratch-file path + delete_after=true.
    large_pdf = b"%PDF-1.7\n" + (b"0" * (MAX_INLINE_BLOB_BYTES + 128))
    large_pdf_b64 = base64.b64encode(large_pdf).decode("ascii")
    png_digest = hashlib.sha256(_TINY_PNG).hexdigest()
    pdf_digest = hashlib.sha256(large_pdf).hexdigest()

    def _handle(method: str, params: dict[str, Any], on_progress: Any, cancel_event: Any) -> dict[str, Any]:
        del method, params, on_progress, cancel_event
        return {
            "url": "https://example.com/bundle",
            "title": "Bundle",
            "status": 200,
            "content": "",
            "attachments": [
                # Intentionally mislabeled as image/jpeg; magic bytes must sniff to image/png!
                {
                    "data": _TINY_PNG_B64,
                    "mime_type": "image/jpeg",
                    "filename": "shot.png",
                    "source_url": "https://example.com/shot.png",
                },
                {
                    "data": large_pdf_b64,
                    "mime_type": "application/pdf",
                    "filename": "paper.pdf",
                    "source_url": "https://example.com/paper.pdf",
                },
                # Invalid PNG signature must be omitted with a clean note.
                {
                    "data": base64.b64encode(b"not a real png").decode("ascii"),
                    "mime_type": "image/png",
                    "filename": "corrupt.png",
                },
            ],
        }

    scratch = tmp_path / "scratch"
    service = _StubService(_handle)
    harness = _PipeHarness(service, scratch_dir=scratch)
    try:
        harness.send({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "driver/execute",
            "params": {"op_id": "1:2", "effect_id": "web_search.fetch", "req": {"url": "https://example.com/bundle"}},
        })
        assert harness.recv()["result"] == {"ok": True}

        # 1. Host receives inline base64 driver/blob_put for the tiny PNG.
        req1 = harness.recv()
        assert req1["method"] == "driver/blob_put"
        assert "base64" in req1["params"] and "path" not in req1["params"]
        assert base64.b64decode(req1["params"]["base64"]) == _TINY_PNG
        harness.send({
            "jsonrpc": "2.0",
            "id": req1["id"],
            "result": {"ok": True, "digest": png_digest, "byte_len": len(_TINY_PNG)},
        })

        # 2. Host receives scratch-file driver/blob_put with delete_after=True for the >4 MiB PDF.
        req2 = harness.recv()
        assert req2["method"] == "driver/blob_put"
        assert req2["params"]["delete_after"] is True
        blob_path = Path(req2["params"]["path"])
        assert blob_path.parent == scratch
        assert blob_path.read_bytes() == large_pdf
        # Host deletes the scratch file on delete_after=True.
        blob_path.unlink()
        harness.send({
            "jsonrpc": "2.0",
            "id": req2["id"],
            "result": {"ok": True, "digest": pdf_digest, "byte_len": len(large_pdf)},
        })

        # 3. Terminal result replaces raw base64 with compact stored metadata + notes!
        term = harness.recv()
        assert term["method"] == "driver/terminal"
        res = term["params"]["outcome"]["res"]
        atts = res["attachments"]
        assert len(atts) == 2
        assert atts[0] == {
            "digest": png_digest,
            "mime_type": "image/png",
            "filename": "shot.png",
            "size_bytes": len(_TINY_PNG),
            "source_path": "https://example.com/shot.png",
        }
        assert atts[1] == {
            "digest": pdf_digest,
            "mime_type": "application/pdf",
            "filename": "paper.pdf",
            "size_bytes": len(large_pdf),
            "source_path": "https://example.com/paper.pdf",
        }
        assert "data" not in atts[0] and "data" not in atts[1]
        assert any("signature" in note for note in res.get("attachment_notes", []))
    finally:
        harness.close()


def test_sniff_and_decode_attachment_edge_cases() -> None:
    assert sniff_media_type(_TINY_PNG) == "image/png"
    assert sniff_media_type(b"%PDF-1.4 rest") == "application/pdf"
    assert sniff_media_type(b"RIFF\x00\x00\x00\x00WAVEfmt ") == "audio/wav"

    att, err = decode_attachment({
        "data": f"data:image/png;base64,{_TINY_PNG_B64}",
        "source_url": "https://example.com/img.png?x=1",
    })
    assert err == "" and att is not None
    assert att.media_type == "image/png"
    assert att.filename == "img.png"

    bad_att, bad_err = decode_attachment({"data": "!!!notbase64!!!", "mime_type": "image/png"})
    assert bad_att is None and "invalid base64" in bad_err

    # Match fetch.py: allow standard image/* (except image/svg+xml), audio/*, video/*, application/pdf.
    avif_att, avif_err = decode_attachment({
        "data": base64.b64encode(b"fake-avif-payload").decode("ascii"),
        "mime_type": "image/avif",
        "filename": "photo.avif",
    })
    assert avif_err == "" and avif_att is not None and avif_att.media_type == "image/avif"

    mp4_att, mp4_err = decode_attachment({
        "data": base64.b64encode(b"fake-mp4-payload").decode("ascii"),
        "mime_type": "video/mp4",
        "filename": "clip.mp4",
    })
    assert mp4_err == "" and mp4_att is not None and mp4_att.media_type == "video/mp4"

    svg_att, svg_err = decode_attachment({
        "data": base64.b64encode(b"<svg/>").decode("ascii"),
        "mime_type": "image/svg+xml",
    })
    assert svg_att is None and "unsupported" in svg_err


def test_initialize_rejects_bool_protocol_version_and_post_completion_cancel_not_leaked() -> None:
    def _handle(method: str, params: dict[str, Any], on_progress: Any, cancel_event: Any) -> dict[str, Any]:
        del method, params, on_progress, cancel_event
        return {"ok": True}

    service = _StubService(_handle)
    harness = _PipeHarness(service)
    try:
        # Boolean True must NOT satisfy protocol_version == 1!
        harness.send({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocol_version": True, "session_id": "s1", "driver_id": "d1", "effects": [], "posts": []},
        })
        err_msg = harness.recv()
        assert err_msg["id"] == 1 and "error" in err_msg

        harness.send({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "driver/execute",
            "params": {"op_id": "1:200", "effect_id": "web_search.browser_close", "req": {}},
        })
        assert harness.recv()["result"] == {"ok": True}
        assert harness.recv()["params"]["outcome"]["status"] == "completed"

        # Late cancel for already-completed op must NOT be retained in _pre_cancelled_ops.
        harness.send({
            "jsonrpc": "2.0",
            "method": "driver/cancel",
            "params": {"op_id": "1:200", "effect_id": "web_search.browser_close"},
        })
        # Synchronize via a follow-up request so driver/cancel has been processed.
        harness.send({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "driver/reconcile",
            "params": {"ops": []},
        })
        assert harness.recv()["id"] == 3
        assert "1:200" not in harness.server._pre_cancelled_ops
    finally:
        harness.close()


def test_outer_per_operation_timeout_cancels_and_settles_once() -> None:
    assert compute_op_timeout("web_search", {}) == 45.0
    assert compute_op_timeout("browser_snapshot", {}) == 45.0
    assert compute_op_timeout("web_fetch", {"config": {"auto_handoff": False}}) == 60.0
    assert compute_op_timeout("web_fetch", {"config": {"auto_handoff": True}}) == 345.0
    assert compute_op_timeout("web_fetch", {"save_path": "out.pdf"}) == 1800.0
    assert compute_op_timeout("browser_open", {"config": {"auto_handoff": False}}) == 90.0
    assert compute_op_timeout("browser_open", {"config": {"auto_handoff": True}}) == 360.0
    assert compute_op_timeout("browser_act", {"save_path": "out.bin"}) == 1800.0
    assert compute_op_timeout("browser_close", {}) == 20.0

    saw_cancel = threading.Event()

    def _slow_handle(method: str, params: dict[str, Any], on_progress: Any, cancel_event: Any) -> dict[str, Any]:
        del method, params, on_progress
        assert cancel_event is not None
        if cancel_event.wait(timeout=3.0):
            saw_cancel.set()
        return {"late": True}

    service = _StubService(_slow_handle)
    harness = _PipeHarness(service, op_timeout_override=0.1)
    try:
        harness.send({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "driver/execute",
            "params": {"op_id": "1:77", "effect_id": "web_search.search", "req": {"query": "slow"}},
        })
        assert harness.recv()["result"] == {"ok": True}
        term = harness.recv(timeout=3.0)
        assert term["method"] == "driver/terminal"
        assert term["params"]["op_id"] == "1:77"
        assert term["params"]["outcome"]["status"] == "failed"
        assert "timed out" in term["params"]["outcome"]["error"]
        assert saw_cancel.wait(timeout=2.0)

        # Ensure worker unwinding does NOT emit a duplicate terminal frame.
        harness.send({"jsonrpc": "2.0", "id": 8, "method": "driver/reconcile", "params": {"ops": []}})
        next_msg = harness.recv(timeout=2.0)
        assert next_msg["id"] == 8
    finally:
        harness.close()


def test_run_driver_shell_launcher_roundtrip(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    launcher = root / "scripts" / "run-driver.sh"
    env = dict(os.environ)
    env["AZO_WEB_SEARCH_PYTHON"] = sys.executable
    env["AZO_PLUGIN_STATE_ROOT"] = str(tmp_path / "state")
    env["AZO_PLUGIN_SLUG"] = "azo-plugin-web-search"
    env["AZO_PLUGIN_SCRATCH_DIR"] = str(tmp_path / "scratch")
    # Multi-line env var + real PIXI_* var to verify safe scrubbing under set -e.
    env["MULTILINE_TEST_VAR"] = "first line\nPIXI_FAKE=should_not_break\nthird line"
    env["PIXI_PROJECT_ROOT"] = "/tmp/host-pixi"

    proc = subprocess.Popen(
        [str(launcher)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    assert proc.stdin is not None and proc.stdout is not None
    try:
        proc.stdin.write(
            json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocol_version": 1,
                    "session_id": "subproc-1",
                    "driver_id": "drv.plugin.azo-plugin-web-search.web",
                    "effects": list(DRIVER_EFFECTS),
                    "posts": [],
                },
            })
            + "\n"
        )
        proc.stdin.flush()
        init_line = proc.stdout.readline()
        init_msg = json.loads(init_line)
        assert init_msg["result"]["protocol_version"] == 1
        assert init_msg["result"]["effects"] == list(DRIVER_EFFECTS)

        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "driver/start", "params": {}}) + "\n")
        proc.stdin.write(
            json.dumps({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "driver/execute",
                "params": {"op_id": "1:2", "effect_id": "web_search.browser_close", "req": {"config": {}}},
            })
            + "\n"
        )
        proc.stdin.flush()

        ack = json.loads(proc.stdout.readline())
        assert ack == {"jsonrpc": "2.0", "id": 2, "result": {"ok": True}}
        term = json.loads(proc.stdout.readline())
        assert term["method"] == "driver/terminal"
        assert term["params"]["outcome"]["status"] == "completed"
        assert "No active Camoufox browser" in term["params"]["outcome"]["res"]["message"]

        proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "method": "driver/close", "params": {"mode": "terminate"}}) + "\n"
        )
        proc.stdin.flush()
        proc.stdin.close()
        t0 = time.monotonic()
        rc = proc.wait(timeout=5.0)
        assert rc == 0
        assert (time.monotonic() - t0) < 4.5
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2.0)


def test_op_timeout_invokes_browser_abort_if_active(tmp_path: Path) -> None:
    aborted: list[threading.Event] = []
    release = threading.Event()

    def _handler(
        method: str,
        _params: dict[str, Any],
        _on_progress: Any,
        cancel_event: threading.Event | None,
    ) -> dict[str, Any]:
        del method, cancel_event
        release.wait(timeout=5.0)
        return {"ok": True}

    svc = _StubService(_handler)
    svc.browser.abort_if_active = lambda ev: aborted.append(ev) or True  # type: ignore[attr-defined]
    harness = _PipeHarness(svc, scratch_dir=tmp_path / "scratch", op_timeout_override=0.15)
    try:
        harness.send({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "driver/execute",
            "params": {"op_id": "t:1", "effect_id": "web_search.browser_open", "req": {"url": "https://example.com"}},
        })
        assert harness.recv()["result"] == {"ok": True}
        term = harness.recv(timeout=2.0)
        assert term["params"]["outcome"]["status"] == "failed"
        assert "timed out" in term["params"]["outcome"]["error"]
        assert len(aborted) == 1
        assert aborted[0].is_set()
    finally:
        release.set()
        harness.close()
