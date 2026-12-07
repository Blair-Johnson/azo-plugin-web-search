"""Host-side Sans-I/O plugin tests (runs inside Agent Zoo's Python environment)."""

from __future__ import annotations

import base64
import importlib.util
from pathlib import Path
import sys
from typing import Any

from agent_utils.core.events import IoCompleted, IoFailed, IoProgress, RenderRequested, RunToolCall, ToolBatchStarted
from agent_utils.core.pipeline import PipelineBuilder
from agent_utils.core.session import Session
from agent_utils.core.state import Entry, State, ToolCall
from agent_utils.features.buffers.manager import BufferManager
from agent_utils.features.core import core_feature
from agent_utils.features.interrupts import interrupts_feature
from agent_utils.runtime.simulation import SimOutcome, SimulationRuntime
from agent_zoo.durability import PluginConfigBox
from agent_zoo.events import EmitNotice, SetStatus
from agent_zoo.features.attachments.store import AttachmentStore
from agent_zoo.features.settings import settings_feature

# Valid minimal 1x1 PNG bytes for MIME validation tests.
_TINY_PNG_BYTES = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
)
_TINY_PNG_B64 = base64.b64encode(_TINY_PNG_BYTES).decode("ascii")


def _load_plugin_module() -> Any:
    path = Path(__file__).resolve().parents[1] / "plugin" / "web_search.py"
    spec = importlib.util.spec_from_file_location("azo_web_search_plugin_under_test", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_activation_defaults_to_always_and_supports_local_only(tmp_path: Path) -> None:
    mod = _load_plugin_module()
    default_box = PluginConfigBox(
        mod.REPO_PLUGIN_NAME,
        config_filename=mod.CONFIG_FILENAME,
        state_root=tmp_path / "default",
        default={mod.PLUGIN_NAME: dict(mod.DEFAULT_SETTINGS)},
        validate=mod._validate_config_doc,
    )
    local_only_box = PluginConfigBox(
        mod.REPO_PLUGIN_NAME,
        config_filename=mod.CONFIG_FILENAME,
        state_root=tmp_path / "local_only",
        default={mod.PLUGIN_NAME: {**mod.DEFAULT_SETTINGS, "activation": "local_only"}},
        validate=mod._validate_config_doc,
    )

    cloud_cfg = {
        "llm": {
            "default": "claude",
            "models": {
                "claude": {
                    "tags": ["commercial"],
                    "anthropic": {
                        "request": {"model": "claude-sonnet-4"},
                    },
                }
            },
        }
    }
    local_cfg = {
        "llm": {
            "default": "qwen-local",
            "models": {
                "qwen-local": {
                    "openai": {
                        "client": {"base_url": "http://127.0.0.1:8080/v1"},
                        "request": {"model": "qwen3-32b"},
                    },
                }
            },
        }
    }

    # Default activation is 'always' (available for both cloud and local models).
    assert mod.WebSearchTool(default_box, cloud_cfg).available(State()) is True
    assert mod.WebSearchTool(default_box, local_cfg).available(State()) is True

    # Opt-in 'local_only' hides tools for cloud models and shows them for local endpoints.
    assert mod.WebSearchTool(local_only_box, cloud_cfg).available(State()) is False
    assert mod.WebSearchTool(local_only_box, local_cfg).available(State()) is True


def test_web_fetch_spills_large_page_into_agent_zoo_buffer(tmp_path: Path) -> None:
    mod = _load_plugin_module()
    box = PluginConfigBox(
        mod.REPO_PLUGIN_NAME,
        config_filename=mod.CONFIG_FILENAME,
        state_root=tmp_path,
        default={mod.PLUGIN_NAME: {**mod.DEFAULT_SETTINGS, "activation": "always", "inline_max_chars": 1500}},
        validate=mod._validate_config_doc,
    )

    builder = PipelineBuilder()
    builder.add(core_feature())
    builder.add(settings_feature())
    settings_feat, web_feat = mod.build_web_search_features(config={}, box=box)
    builder.add(settings_feat)
    builder.add(web_feat)
    pipeline = builder.build()

    state = State()
    state.buffer_manager = BufferManager()
    session = Session(pipeline, state=state)
    sim = SimulationRuntime(session)
    long_body = "# Huge Article\n\n" + ("Detailed paragraph content. " * 200)
    sim.register_handler(
        mod.WebFetchRequest,
        lambda _op, req, _sim: SimOutcome(
            value={
                "url": req.url,
                "title": "Huge Article",
                "status": 200,
                "tier": "curl_cffi",
                "content": long_body,
                "blocked": False,
            },
            delay=0.01,
        ),
    )

    sim.inject(RenderRequested())
    sim.run_until_idle()
    assert state.tool_schemas["web_fetch_local"]["available"] is True
    assert state.tool_schemas["web_search_local"]["available"] is True

    tc = ToolCall(
        id="tc_1",
        name="web_fetch_local",
        raw_args='{"url": "https://example.com/huge"}',
        parsed_args={"url": "https://example.com/huge"},
    )
    state.pending_tool_calls.append(tc)
    sim.inject(RunToolCall(tool_call=tc))
    sim.run_until_idle()

    assert tc.error is False
    assert tc.result is not None
    assert tc.result.startswith("Huge Article — https://example.com/huge")
    assert "Saved in buffer" in tc.result
    assert "[Truncated" in tc.result
    assert "untrusted" not in tc.result.lower()

    durable = state.durable(mod.PLUGIN_NAME, mod.WebSearchDurableState)
    assert len(durable.recent_pages) == 1
    buf_id = durable.recent_pages[0]["buffer_id"]
    buf = state.buffer_manager.get(buf_id)
    assert buf is not None
    assert long_body.strip() in buf.text


def test_notice_handler_emits_tui_banner_for_handoff_progress() -> None:
    mod = _load_plugin_module()
    handler = mod.WebSearchCompletionHandler()
    state = State()
    emitted: list[Any] = []

    handler.handle(
        IoProgress(
            op_id="g1:op_1",
            tag=mod.IO_TAG,
            payload={"kind": "handoff_started", "domain": "example.com", "url": "https://example.com"},
        ),
        state,
        emitted.append,
    )
    assert any(isinstance(e, EmitNotice) and "example.com" in e.text for e in emitted)
    assert any(isinstance(e, SetStatus) and e.active is True for e in emitted)

    emitted.clear()
    handler.handle(IoCompleted(op_id="g1:op_1", tag=mod.IO_TAG, value={}), state, emitted.append)
    assert any(isinstance(e, SetStatus) and e.active is False for e in emitted)


def test_sync_tool_links_binary_mime_attachment_to_tool_entry(tmp_path: Path) -> None:
    mod = _load_plugin_module()
    box = PluginConfigBox(
        mod.REPO_PLUGIN_NAME,
        config_filename=mod.CONFIG_FILENAME,
        state_root=tmp_path,
        default={mod.PLUGIN_NAME: {**mod.DEFAULT_SETTINGS, "activation": "always"}},
        validate=mod._validate_config_doc,
    )
    builder = PipelineBuilder()
    builder.add(core_feature())
    builder.add(interrupts_feature())
    builder.add(settings_feature())
    settings_feat, web_feat = mod.build_web_search_features(config={}, box=box)
    builder.add(settings_feat)
    builder.add(web_feat)
    pipeline = builder.build()

    state = State()
    state.attachment_store = AttachmentStore()
    session = Session(pipeline, state=state)
    sim = SimulationRuntime(session)
    sim.register_handler(
        mod.WebFetchRequest,
        lambda _op, req, _sim: SimOutcome(
            value={
                "url": req.url,
                "title": "diagram.png",
                "status": 200,
                "tier": "curl_cffi",
                "content": "[Attached image/png]",
                "blocked": False,
                "attachments": [
                    {
                        "data": _TINY_PNG_B64,
                        "mime_type": "image/png",
                        "filename": "diagram.png",
                        "source_url": req.url,
                    }
                ],
            },
            delay=0.01,
        ),
    )

    tc = ToolCall(
        id="tc_img",
        name="web_fetch_local",
        raw_args='{"url": "https://example.com/diagram.png"}',
        parsed_args={"url": "https://example.com/diagram.png"},
    )
    state.entries.append(
        Entry(
            messages=[{"role": "assistant", "content": ""}],
            index=0,
            step=0,
            tool_calls=[tc],
        )
    )
    state.pending_tool_calls.append(tc)
    sim.inject(RunToolCall(tool_call=tc))
    sim.run_until_idle()

    assert tc.error is False
    assert "image/png" in (tc.result or "")
    linked = state.attachment_store.linked_attachments({0})
    assert len(linked) == 1
    assert linked[0]["media_type"] == "image/png"
    assert linked[0]["filename"] == "diagram.png"


def test_delayed_delivery_via_on_deadline_delivers_interrupt_and_mime_attachments(tmp_path: Path) -> None:
    mod = _load_plugin_module()
    box = PluginConfigBox(
        mod.REPO_PLUGIN_NAME,
        config_filename=mod.CONFIG_FILENAME,
        state_root=tmp_path,
        default={mod.PLUGIN_NAME: {**mod.DEFAULT_SETTINGS, "activation": "always"}},
        validate=mod._validate_config_doc,
    )
    builder = PipelineBuilder()
    builder.add(core_feature())
    builder.add(interrupts_feature())
    builder.add(settings_feature())
    settings_feat, web_feat = mod.build_web_search_features(config={}, box=box)
    builder.add(settings_feat)
    builder.add(web_feat)
    pipeline = builder.build()

    state = State(batch_deadline_s=0.05)
    state.attachment_store = AttachmentStore()
    session = Session(pipeline, state=state)
    sim = SimulationRuntime(session)
    # Takes longer than batch_deadline_s=0.05 so on_deadline detaches it cleanly!
    sim.register_handler(
        mod.BrowserSnapshotRequest,
        lambda _op, _req, _sim: SimOutcome(
            value={
                "url": "https://example.com/chart",
                "title": "Chart",
                "content": "[Attached page screenshot image/png]",
                "attachments": [
                    {
                        "data": _TINY_PNG_B64,
                        "mime_type": "image/png",
                        "filename": "screenshot.png",
                        "source_url": "https://example.com/chart",
                    }
                ],
            },
            delay=0.25,
        ),
    )

    tc = ToolCall(
        id="tc_slow",
        name="browser_snapshot",
        raw_args='{"mode": "screenshot"}',
        parsed_args={"mode": "screenshot"},
    )
    state.entries.append(
        Entry(
            messages=[{"role": "assistant", "content": ""}],
            index=0,
            step=0,
            tool_calls=[tc],
        )
    )
    state.pending_tool_calls.append(tc)
    sim.inject(ToolBatchStarted())
    sim.run_until_idle()

    # Synchronous tool call detached instead of timing out with an error.
    assert tc.error is False
    assert tc.result == "Running in background (auto-notifies on completion) | id=web_1"

    # Delayed result was delivered as a system-generated user interrupt entry with a clean preview line + PNG attached!
    interrupt_entries = [
        e for e in state.entries if getattr(e, "system_generated", False) and getattr(e, "role", None) == "user"
    ]
    assert len(interrupt_entries) == 1
    delivered = interrupt_entries[0]
    content = str(delivered.messages[0]["content"])
    first_line = content.splitlines()[0]
    assert first_line.startswith("[browser_snapshot | web_1] Screenshot: Chart — https://example.com/chart")
    assert "untrusted" not in content.lower()
    assert "image/png" in content

    user_links = state.attachment_store.linked_attachments({delivered.index})
    assert len(user_links) == 1
    assert user_links[0]["media_type"] == "image/png"
    assert user_links[0]["filename"] == "screenshot.png"


def test_detached_failure_delivers_error_interrupt() -> None:
    mod = _load_plugin_module()
    handler = mod.WebSearchCompletionHandler()
    state = State()
    rt = state.runtime(mod.PLUGIN_NAME, mod.WebSearchRuntimeState)
    rt.detached_ops["g1:op_9"] = {"tool": "web_search_local", "args": {"query": "test"}, "invocation_id": "web_1"}
    emitted: list[Any] = []

    handler.handle(
        IoFailed(op_id="g1:op_9", tag=mod.IO_TAG, error=RuntimeError("network down")),
        state,
        emitted.append,
    )
    assert any("[web_search_local | web_1] Error: RuntimeError: network down" in str(m) for m in state.pending_interrupts)
    assert any(type(e).__name__ == "InterruptQueued" for e in emitted)


def test_handoff_used_flag_surfaces_concise_note() -> None:
    mod = _load_plugin_module()
    state = State()
    # Auto-gate CAPTCHA handoff gets the verification prose.
    auto_text, _ = mod._format_tool_payload(
        state,
        tool_name="browser_open",
        args={"url": "https://example.com/demo"},
        payload={
            "url": "https://example.com/demo",
            "title": "Demo",
            "snapshot": "Verification Success",
            "blocked": False,
            "handoff_used": True,
            "handoff_reason": "verification",
        },
        inline_max_chars=6000,
    )
    assert "User completed verification in a visible browser window." in auto_text
    assert "Verification Success" in auto_text

    # Manual browser_act(action="handoff") gets the general interaction prose.
    manual_text, _ = mod._format_tool_payload(
        state,
        tool_name="browser_act",
        args={"action": "handoff"},
        payload={
            "url": "https://example.com/app",
            "title": "App",
            "snapshot": "Dashboard",
            "blocked": False,
            "handoff_used": True,
            "handoff_reason": "interaction",
        },
        inline_max_chars=6000,
    )
    assert "User completed interaction in a visible browser window." in manual_text
    assert "Dashboard" in manual_text


def test_save_path_detach_reports_per_op_progress_buffer_and_completes(tmp_path: Path) -> None:
    mod = _load_plugin_module()
    box = PluginConfigBox(
        mod.REPO_PLUGIN_NAME,
        config_filename=mod.CONFIG_FILENAME,
        state_root=tmp_path,
        default={mod.PLUGIN_NAME: dict(mod.DEFAULT_SETTINGS)},
        validate=mod._validate_config_doc,
    )
    state = State()
    state.buffer_manager = BufferManager()
    fetch_tool = mod.WebFetchTool(box, {})
    handler = mod.WebSearchCompletionHandler()

    # 1. Detach a slow save_path fetch via on_deadline -> returns id=web_1 + per-op progress buffer.
    tc = ToolCall(
        id="tc_dl",
        name="web_fetch_local",
        raw_args='{"url": "https://example.com/big.pdf", "save_path": "big.pdf"}',
        parsed_args={"url": "https://example.com/big.pdf", "save_path": "big.pdf"},
    )
    tc.waiting_op = "op_dl_1"
    emitted: list[Any] = []
    assert fetch_tool.on_deadline(tc, state, emitted.append) is True
    assert tc.result is not None
    assert "Running in background (auto-notifies on completion) | id=web_1 | buffer=" in tc.result
    buf_id = tc.result.rsplit("buffer=", 1)[1].strip()
    buf = state.buffer_manager.get(buf_id)
    assert buf is not None
    assert "status: downloading" in buf.text

    # 2. Progress frame updates both TUI SetStatus bar and the per-op scratch buffer in place.
    emitted.clear()
    handler.handle(
        IoProgress(
            op_id="op_dl_1",
            tag=mod.IO_TAG,
            payload={
                "kind": "download_progress",
                "url": "https://example.com/big.pdf",
                "path": str(tmp_path / "big.pdf"),
                "filename": "big.pdf",
                "content_type": "application/pdf",
                "bytes_downloaded": 5 * 1024 * 1024,
                "total_bytes": 10 * 1024 * 1024,
                "speed_bps": 2 * 1024 * 1024,
                "eta_seconds": 2.5,
            },
        ),
        state,
        emitted.append,
    )
    statuses = [e for e in emitted if isinstance(e, SetStatus)]
    assert statuses and statuses[-1].active is True
    assert "50%" in statuses[-1].label and "big.pdf" in statuses[-1].label
    assert "progress: 50% (5.0 MiB / 10.0 MiB)" in buf.text
    assert "speed: 2.0 MiB/s" in buf.text

    # 3. Completion clears SetStatus, finalizes the progress buffer, and delivers concise interrupt.
    emitted.clear()
    handler.handle(
        IoCompleted(
            op_id="op_dl_1",
            tag=mod.IO_TAG,
            value={
                "url": "https://example.com/big.pdf",
                "status": 200,
                "path": str(tmp_path / "big.pdf"),
                "filename": "big.pdf",
                "content_type": "application/pdf",
                "bytes_written": 10 * 1024 * 1024,
                "blocked": False,
                "handoff_used": False,
                "saved_to_disk": True,
            },
        ),
        state,
        emitted.append,
    )
    assert any(isinstance(e, SetStatus) and not e.active for e in emitted)
    assert any(
        "[web_fetch_local | web_1] Saved:" in str(m) and "10.0 MiB" in str(m)
        for m in state.pending_interrupts
    )
    assert "status: completed" in buf.text
    assert "size: 10.0 MiB" in buf.text


def test_sidecar_client_ndjson_roundtrip(tmp_path: Path) -> None:
    mod = _load_plugin_module()
    root = Path(__file__).resolve().parents[1]
    client = mod.SidecarClient(
        root=root,
        profile_dir=tmp_path / "profile",
        python_executable=sys.executable,
    )
    try:
        res = client.rpc("browser_close", {"config": {}}, timeout=10.0)
        assert "No active Camoufox browser" in res["message"]
    finally:
        client.close()


def test_plugin_passes_agent_zoo_sans_io_audit() -> None:
    from agent_zoo.testing import audit_module_sans_io

    plugin_path = Path(__file__).resolve().parents[1] / "plugin" / "web_search.py"
    violations = audit_module_sans_io(plugin_path)
    assert violations == [], f"Sans-I/O violations: {violations}"


def test_sidecar_client_startup_crash_fails_fast_with_stderr(tmp_path: Path) -> None:
    import time as _time

    mod = _load_plugin_module()
    bad_root = tmp_path / "broken_plugin"
    (bad_root / "src" / "azo_web_search").mkdir(parents=True)
    (bad_root / "src" / "azo_web_search" / "__init__.py").write_text("", encoding="utf-8")
    (bad_root / "src" / "azo_web_search" / "worker.py").write_text(
        "import sys; sys.stderr.write('BOOM_IMPORT_ERROR\\n'); sys.exit(2)\n",
        encoding="utf-8",
    )
    client = mod.SidecarClient(
        root=bad_root,
        profile_dir=tmp_path / "profile",
        python_executable=sys.executable,
    )
    t0 = _time.monotonic()
    try:
        try:
            client.rpc("web_search", {"query": "hi"}, timeout=10.0)
            raise AssertionError("Expected RuntimeError on sidecar startup crash")
        except RuntimeError as exc:
            elapsed = _time.monotonic() - t0
            assert elapsed < 5.0, f"Startup crash deadlocked ({elapsed:.1f}s): {exc}"
            assert "BOOM_IMPORT_ERROR" in str(exc)
    finally:
        client.close()


def test_detached_browser_act_download_finalizes_nested_progress_buffer(tmp_path: Path) -> None:
    mod = _load_plugin_module()
    box = PluginConfigBox(
        mod.REPO_PLUGIN_NAME,
        config_filename=mod.CONFIG_FILENAME,
        state_root=tmp_path,
        default={mod.PLUGIN_NAME: dict(mod.DEFAULT_SETTINGS)},
        validate=mod._validate_config_doc,
    )
    state = State()
    state.buffer_manager = BufferManager()
    act_tool = mod.BrowserActTool(box, {})
    handler = mod.WebSearchCompletionHandler()

    tc = ToolCall(
        id="tc_act_dl",
        name="browser_act",
        raw_args='{"action": "click", "ref": "e1", "save_path": "out.tar.gz"}',
        parsed_args={"action": "click", "ref": "e1", "save_path": "out.tar.gz"},
    )
    tc.waiting_op = "op_act_dl"
    emitted: list[Any] = []
    assert act_tool.on_deadline(tc, state, emitted.append) is True
    assert tc.result is not None and "buffer=" in tc.result
    buf_id = tc.result.rsplit("buffer=", 1)[1].strip()
    buf = state.buffer_manager.get(buf_id)
    assert buf is not None

    handler.handle(
        IoCompleted(
            op_id="op_act_dl",
            tag=mod.IO_TAG,
            value={
                "url": "https://example.com/files",
                "title": "Files",
                "snapshot": "- document:",
                "blocked": False,
                "download": {
                    "url": "https://example.com/out.tar.gz",
                    "path": str(tmp_path / "out.tar.gz"),
                    "bytes_written": 2 * 1024 * 1024,
                    "content_type": "application/gzip",
                },
            },
        ),
        state,
        emitted.append,
    )
    assert "status: completed" in buf.text
    assert "size: 2.0 MiB" in buf.text
    assert str(tmp_path / "out.tar.gz") in buf.text
