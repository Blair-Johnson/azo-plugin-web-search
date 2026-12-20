#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use azo_plugin_sdk::{
    CONTROL_CONTINUE, CONTROL_STOP, JsonValue, UniqueId, cancel, decode_base64, emit_json,
    encode_base64, has_tag, json_i64, json_obj, json_str, json_u64, next_id, parse_json,
    parse_json_str, query_json, session_id, stringify_json, submit_json, write_output_json,
};

use crate::format::{
    derive_buffer_id_with, format_detach_message, format_download_status_bar,
    format_interrupt_message, format_tool_payload, render_download_progress_buffer,
};
use crate::local_detect::is_local_model_active;
use crate::settings::{
    WebSearchSettings, build_config_specs, build_setting_ui_meta, validate_setting_req,
};
use crate::state::{
    ActiveCall, DetachedOp, DownloadProgress, StatusEntry, StoredAttachment,
    WebSearchDurableState, WebSearchRuntimeState,
};

pub const EFFECT_SEARCH: &str = "web_search.search";
pub const EFFECT_FETCH: &str = "web_search.fetch";
pub const EFFECT_BROWSER_OPEN: &str = "web_search.browser_open";
pub const EFFECT_BROWSER_SNAPSHOT: &str = "web_search.browser_snapshot";
pub const EFFECT_BROWSER_ACT: &str = "web_search.browser_act";
pub const EFFECT_BROWSER_CLOSE: &str = "web_search.browser_close";

const TAG_BUFFER_CORE: &str = "l3.buffers.core";
const INTERRUPT_CHANNEL: &str = "web_search";
const INTERRUPT_SOURCE: &str = "web_search_completion";
const OVERFLOW_EXISTING_BUFFER_META_KEY: &str = "overflow.existing_buffer_id";

const BROWSER_ACTIONS: &[&str] = &[
    "click", "fill", "type", "press", "scroll", "back", "forward", "goto", "wait", "handoff",
];

// --- Pure Tool Availability & Access Helpers ---

pub fn is_plugin_active(settings: &WebSearchSettings, is_local_model: bool) -> bool {
    match settings.activation.as_str() {
        "off" => false,
        "local_only" => is_local_model,
        _ => true,
    }
}

pub fn tool_access_for_name(
    name: &str,
    arguments_json: &str,
    settings: &WebSearchSettings,
    is_local_model: bool,
) -> Option<&'static str> {
    if !is_plugin_active(settings, is_local_model) {
        return None;
    }
    match name {
        "web_search_local" => Some("read_only"),
        "web_fetch_local" => {
            let has_save_path = parse_json_str(arguments_json)
                .ok()
                .and_then(|v| {
                    v.get("save_path")
                        .and_then(JsonValue::as_str)
                        .map(|s| !s.trim().is_empty())
                })
                .unwrap_or(false);
            if has_save_path {
                Some("exclusive")
            } else {
                Some("read_only")
            }
        }
        "browser_open" | "browser_act" | "browser_close" if settings.browser_enabled => {
            Some("exclusive")
        }
        "browser_snapshot" if settings.browser_enabled => Some("read_only"),
        _ => None,
    }
}

pub fn build_tools_catalog(settings: &WebSearchSettings, is_local_model: bool) -> JsonValue {
    if !is_plugin_active(settings, is_local_model) {
        return JsonValue::Array(Vec::new());
    }

    let mut specs = Vec::new();

    // 1. web_search_local
    let search_params = json_obj([
        ("type", json_str("object")),
        (
            "properties",
            json_obj([
                (
                    "query",
                    json_obj([
                        ("type", json_str("string")),
                        ("description", json_str("Search query string.")),
                    ]),
                ),
                (
                    "max_results",
                    json_obj([
                        ("type", json_str("integer")),
                        ("minimum", json_u64(1)),
                        ("maximum", json_u64(20)),
                        ("default", json_u64(8)),
                        (
                            "description",
                            json_str("Maximum results to return (1-20, default 8)."),
                        ),
                    ]),
                ),
                (
                    "topic",
                    json_obj([
                        ("type", json_str("string")),
                        (
                            "enum",
                            JsonValue::Array(vec![json_str("general"), json_str("news")]),
                        ),
                        ("default", json_str("general")),
                        (
                            "description",
                            json_str("Search category: 'general' or 'news'."),
                        ),
                    ]),
                ),
                (
                    "time_range",
                    json_obj([
                        ("type", json_str("string")),
                        (
                            "enum",
                            JsonValue::Array(vec![
                                json_str(""),
                                json_str("day"),
                                json_str("week"),
                                json_str("month"),
                                json_str("year"),
                            ]),
                        ),
                        ("default", json_str("")),
                        (
                            "description",
                            json_str(
                                "Optional recency filter: '', 'day', 'week', 'month', or 'year'.",
                            ),
                        ),
                    ]),
                ),
            ]),
        ),
        ("required", JsonValue::Array(vec![json_str("query")])),
    ]);
    specs.push(json_obj([
        ("name", json_str("web_search_local")),
        (
            "description",
            json_str(
                "Search the web locally (via built-in ddgs and/or configured SearXNG) and return ranked titles, URLs, and snippets without relying on provider server-side search.",
            ),
        ),
        ("parameters_json", json_str(stringify_json(&search_params))),
        ("default_access", json_str("read_only")),
    ]));

    // 2. web_fetch_local
    let fetch_params = json_obj([
        ("type", json_str("object")),
        (
            "properties",
            json_obj([
                (
                    "url",
                    json_obj([
                        ("type", json_str("string")),
                        ("description", json_str("Full http:// or https:// URL to fetch.")),
                    ]),
                ),
                (
                    "render",
                    json_obj([
                        ("type", json_str("boolean")),
                        ("default", JsonValue::Bool(false)),
                        (
                            "description",
                            json_str(
                                "Set true to use Camoufox (with persistent profile cookies) instead of fast HTTP first.",
                            ),
                        ),
                    ]),
                ),
                (
                    "save_path",
                    json_obj([
                        ("type", json_str("string")),
                        ("default", json_str("")),
                        (
                            "description",
                            json_str(
                                "Optional file path or directory (e.g. 'papers/foo.pdf' or '.') to stream the response directly to disk instead of returning it inline. Relative paths resolve against the session working directory.",
                            ),
                        ),
                    ]),
                ),
                (
                    "overwrite",
                    json_obj([
                        ("type", json_str("boolean")),
                        ("default", JsonValue::Bool(false)),
                        (
                            "description",
                            json_str(
                                "Set true to overwrite an existing file at an explicit save_path (default false).",
                            ),
                        ),
                    ]),
                ),
            ]),
        ),
        ("required", JsonValue::Array(vec![json_str("url")])),
    ]);
    specs.push(json_obj([
        ("name", json_str("web_fetch_local")),
        (
            "description",
            json_str(
                "Fetch a web page (clean Markdown) or binary media (PNG/JPEG/WebP/GIF/PDF attached natively) from the local machine, or stream any URL directly to disk by passing save_path (file or directory, supporting large files up to web_search.max_download_mb). Uses fast curl_cffi HTTP by default and escalates to Camoufox automatically for JS-heavy or gated pages. Large inline pages spill into a session buffer; long-running disk saves detach with a live progress buffer.",
            ),
        ),
        ("parameters_json", json_str(stringify_json(&fetch_params))),
        ("default_access", json_str("read_only")),
    ]));

    if settings.browser_enabled {
        // 3. browser_open
        let open_params = json_obj([
            ("type", json_str("object")),
            (
                "properties",
                json_obj([(
                    "url",
                    json_obj([
                        ("type", json_str("string")),
                        ("description", json_str("Full http:// or https:// URL to open.")),
                    ]),
                )]),
            ),
            ("required", JsonValue::Array(vec![json_str("url")])),
        ]);
        specs.push(json_obj([
            ("name", json_str("browser_open")),
            (
                "description",
                json_str(
                    "Open a URL in the persistent browser and return its ARIA snapshot with [ref=eN] tags. Refs are ephemeral and renumbered on every snapshot or action.",
                ),
            ),
            ("parameters_json", json_str(stringify_json(&open_params))),
            ("default_access", json_str("exclusive")),
        ]));

        // 4. browser_snapshot
        let snap_params = json_obj([
            ("type", json_str("object")),
            (
                "properties",
                json_obj([(
                    "mode",
                    json_obj([
                        ("type", json_str("string")),
                        (
                            "enum",
                            JsonValue::Array(vec![
                                json_str("aria"),
                                json_str("markdown"),
                                json_str("screenshot"),
                            ]),
                        ),
                        ("default", json_str("aria")),
                        (
                            "description",
                            json_str(
                                "Output representation: 'aria' (interactive refs), 'markdown' (readable text), or 'screenshot' (image/png attachment).",
                            ),
                        ),
                    ]),
                )]),
            ),
        ]);
        specs.push(json_obj([
            ("name", json_str("browser_snapshot")),
            (
                "description",
                json_str(
                    "Capture the current browser page as 'aria' (ephemeral [ref=eN] tags valid until the next snapshot/action), 'markdown', or 'screenshot' (PNG image).",
                ),
            ),
            ("parameters_json", json_str(stringify_json(&snap_params))),
            ("default_access", json_str("read_only")),
        ]));

        // 5. browser_act
        let act_params = json_obj([
            ("type", json_str("object")),
            (
                "properties",
                json_obj([
                    (
                        "action",
                        json_obj([
                            ("type", json_str("string")),
                            (
                                "enum",
                                JsonValue::Array(
                                    BROWSER_ACTIONS.iter().map(|s| json_str(*s)).collect(),
                                ),
                            ),
                            (
                                "description",
                                json_str(
                                    "One of click, fill, type, press, scroll, back, forward, goto, wait, handoff.",
                                ),
                            ),
                        ]),
                    ),
                    (
                        "ref",
                        json_obj([
                            ("type", json_str("string")),
                            ("default", json_str("")),
                            (
                                "description",
                                json_str(
                                    "Element ref from browser_snapshot (e.g. 'e12') or CSS selector for click/fill/type.",
                                ),
                            ),
                        ]),
                    ),
                    (
                        "text",
                        json_obj([
                            ("type", json_str("string")),
                            ("default", json_str("")),
                            ("description", json_str("Text to enter for fill/type actions.")),
                        ]),
                    ),
                    (
                        "key",
                        json_obj([
                            ("type", json_str("string")),
                            ("default", json_str("")),
                            (
                                "description",
                                json_str("Key name for press action (e.g. 'Enter', 'Tab', 'Escape')."),
                            ),
                        ]),
                    ),
                    (
                        "pixels",
                        json_obj([
                            ("type", json_str("integer")),
                            ("default", json_i64(600)),
                            (
                                "description",
                                json_str(
                                    "Vertical scroll delta in pixels (positive scrolls down, negative scrolls up).",
                                ),
                            ),
                        ]),
                    ),
                    (
                        "url",
                        json_obj([
                            ("type", json_str("string")),
                            ("default", json_str("")),
                            (
                                "description",
                                json_str("Target URL for goto or handoff action."),
                            ),
                        ]),
                    ),
                    (
                        "wait_ms",
                        json_obj([
                            ("type", json_str("integer")),
                            ("minimum", json_u64(100)),
                            ("maximum", json_u64(15000)),
                            ("default", json_u64(1000)),
                            (
                                "description",
                                json_str("Milliseconds to wait for the wait action (100-15000, default 1000)."),
                            ),
                        ]),
                    ),
                    (
                        "save_path",
                        json_obj([
                            ("type", json_str("string")),
                            ("default", json_str("")),
                            (
                                "description",
                                json_str(
                                    "Optional file path or directory when click/press/goto triggers a browser file download.",
                                ),
                            ),
                        ]),
                    ),
                    (
                        "overwrite",
                        json_obj([
                            ("type", json_str("boolean")),
                            ("default", JsonValue::Bool(false)),
                            (
                                "description",
                                json_str(
                                    "Set true to overwrite an existing file at an explicit save_path (default false).",
                                ),
                            ),
                        ]),
                    ),
                ]),
            ),
            ("required", JsonValue::Array(vec![json_str("action")])),
        ]);
        specs.push(json_obj([
            ("name", json_str("browser_act")),
            (
                "description",
                json_str(
                    "Interact with the open browser page and return a fresh ARIA snapshot. Always use refs from the latest snapshot (refs change after every action) or a CSS selector. Supported actions: click, fill, type, press, scroll, back, forward, goto, wait, handoff (opens a visible browser window for the user to complete a CAPTCHA or login, then resumes headless).",
                ),
            ),
            ("parameters_json", json_str(stringify_json(&act_params))),
            ("default_access", json_str("exclusive")),
        ]));

        // 6. browser_close
        specs.push(json_obj([
            ("name", json_str("browser_close")),
            (
                "description",
                json_str(
                    "Close the active Camoufox browser instance cleanly, saving persistent profile cookies.",
                ),
            ),
            (
                "parameters_json",
                json_str(r#"{"type":"object","properties":{}}"#),
            ),
            ("default_access", json_str("exclusive")),
        ]));
    }

    JsonValue::Array(specs)
}

// --- Pure Interrupt Channel & Status Helpers (unit-testable) ---

pub fn format_interrupt_channel_items(req: &JsonValue) -> JsonValue {
    let channel = req.get("channel").and_then(JsonValue::as_str).unwrap_or("");
    if channel != INTERRUPT_CHANNEL {
        return JsonValue::Array(Vec::new());
    }
    let items = req
        .get("items")
        .and_then(JsonValue::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut parts: Vec<JsonValue> = Vec::new();
    for item in items {
        let body = item.get("body").and_then(JsonValue::as_str).unwrap_or("");
        if !body.is_empty() {
            parts.push(json_obj([
                ("kind", json_str("text")),
                ("text", json_str(body)),
            ]));
        }
        if let Some(b64) = item
            .get("metadata")
            .and_then(|m| m.get("attachments"))
            .and_then(JsonValue::as_str)
            && let Ok(raw) = decode_base64(b64)
            && let Ok(JsonValue::Array(att_arr)) = parse_json(&raw)
        {
            for att_v in &att_arr {
                if let Some(att) = StoredAttachment::from_json(att_v) {
                    parts.push(att.to_media_part());
                }
            }
        }
    }
    if parts.is_empty() {
        JsonValue::Array(Vec::new())
    } else {
        JsonValue::Array(vec![json_obj([("parts", JsonValue::Array(parts))])])
    }
}

pub fn active_interrupt_sources_for_runtime(rt: &WebSearchRuntimeState) -> JsonValue {
    let items: Vec<JsonValue> = rt
        .detached_ops
        .values()
        .map(|d| {
            let detail = detached_op_label(d);
            json_obj([
                ("kind", json_str(INTERRUPT_CHANNEL)),
                ("id", json_str(&d.invocation_id)),
                ("label", json_str(detail)),
            ])
        })
        .collect();
    JsonValue::Array(items)
}

pub fn detached_op_label(d: &DetachedOp) -> String {
    let target = ["url", "query", "action"]
        .into_iter()
        .find_map(|key| {
            d.args
                .get(key)
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("");
    if target.is_empty() {
        d.tool_name.clone()
    } else {
        format!("{}: {target}", d.tool_name)
    }
}

/// Pure side-effect plan produced by `apply_session_stopping`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionStopPlan {
    pub cancel_op_ids: Vec<String>,
    pub finalize_buffers: Vec<(String, String, String, DownloadProgress)>,
    pub clear_handoff_notice: bool,
    pub mark_status_dirty: bool,
}

/// Pure state transition for `kernel.session_stopping`.
pub fn apply_session_stopping(rt: &mut WebSearchRuntimeState) -> SessionStopPlan {
    rt.stopping = true;
    let active = std::mem::take(&mut rt.active_calls);
    let detached = std::mem::take(&mut rt.detached_ops);
    rt.inflight_download_progress.clear();
    let had_handoff = !rt.active_handoff_ops.is_empty();
    let had_status = had_handoff || !rt.active_download_ops.is_empty();
    rt.active_handoff_ops.clear();
    rt.active_download_ops.clear();

    let mut cancel_op_ids = Vec::new();
    for call in active {
        cancel_op_ids.push(call.op_id);
        if let Some(tid) = call.timer_op_id {
            cancel_op_ids.push(tid);
        }
    }

    let mut finalize_buffers = Vec::new();
    for (op_id, d) in detached {
        if !d.buffer_id.is_empty() {
            let final_rec = build_final_download_progress(&d, None, "cancelled");
            finalize_buffers.push((d.buffer_id, op_id.clone(), d.invocation_id, final_rec));
        }
        cancel_op_ids.push(op_id);
    }

    SessionStopPlan {
        cancel_op_ids,
        finalize_buffers,
        clear_handoff_notice: had_handoff,
        mark_status_dirty: had_status,
    }
}

/// Pure side-effect plan produced by `apply_tool_cancel`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolCancelPlan {
    pub call: ActiveCall,
    pub clear_handoff_notice: bool,
    pub mark_status_dirty: bool,
}

/// Pure state transition for `l1.tools.cancel`.
pub fn apply_tool_cancel(
    rt: &mut WebSearchRuntimeState,
    batch_id: &str,
    call_index: usize,
) -> Option<ToolCancelPlan> {
    let pos = rt
        .active_calls
        .iter()
        .position(|c| c.batch_id == batch_id && c.call_index == call_index)?;
    let call = rt.active_calls.remove(pos);
    rt.inflight_download_progress.remove(&call.op_id);
    let had_handoff = rt.active_handoff_ops.remove(&call.op_id).is_some();
    let had_download = rt.active_download_ops.remove(&call.op_id).is_some();
    Some(ToolCancelPlan {
        call,
        clear_handoff_notice: had_handoff && rt.active_handoff_ops.is_empty(),
        mark_status_dirty: had_handoff || had_download,
    })
}

/// Pure side-effect plan produced by `apply_terminal_status_cleanup`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminalStatusCleanup {
    pub clear_handoff_notice: bool,
    pub mark_status_dirty: bool,
}

/// Removes active status indicators for a settling `op_id` and computes notice/dirty actions.
pub fn apply_terminal_status_cleanup(
    rt: &mut WebSearchRuntimeState,
    op_id: &str,
) -> TerminalStatusCleanup {
    rt.inflight_download_progress.remove(op_id);
    let had_handoff = rt.active_handoff_ops.remove(op_id).is_some();
    let had_download = rt.active_download_ops.remove(op_id).is_some();
    TerminalStatusCleanup {
        clear_handoff_notice: had_handoff && rt.active_handoff_ops.is_empty(),
        mark_status_dirty: had_handoff || had_download,
    }
}

/// Pure side-effect plan produced by `apply_progress_item`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgressEffect {
    pub notice: Option<String>,
    pub update_live_buffer: Option<(String, String, DownloadProgress)>,
    pub mark_status_dirty: bool,
}

/// Pure state transition for `driver/progress` items.
/// Ignores stale progress frames when the session is stopping or `op_id` is no longer tracked.
pub fn apply_progress_item(
    rt: &mut WebSearchRuntimeState,
    op_id: &str,
    item: &JsonValue,
) -> ProgressEffect {
    let noop = ProgressEffect {
        notice: None,
        update_live_buffer: None,
        mark_status_dirty: false,
    };
    if rt.stopping {
        return noop;
    }
    let is_foreground = rt.active_calls.iter().any(|c| c.op_id == op_id);
    let is_detached = rt.detached_ops.contains_key(op_id);
    if !is_foreground && !is_detached {
        return noop;
    }

    let kind = item.get("kind").and_then(JsonValue::as_str).unwrap_or("");
    match kind {
        "handoff_started" => {
            let domain = item
                .get("domain")
                .or_else(|| item.get("url"))
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("website");
            let reason = item
                .get("reason")
                .and_then(JsonValue::as_str)
                .unwrap_or("verification")
                .trim()
                .to_ascii_lowercase();
            let (notice_msg, status_label) = if reason == "verification" {
                (
                    format!(
                        "Browser verification needed for {domain} — complete it in the visible Camoufox window (auto-resumes once verified; close it anytime to return to headless)."
                    ),
                    format!("Waiting for browser verification ({domain})..."),
                )
            } else {
                (
                    format!(
                        "Browser handoff opened for {domain} — visible Camoufox window stays open for collaboration (close anytime to return to headless)."
                    ),
                    format!("Opening visible browser window ({domain})..."),
                )
            };
            // Only override the TUI spinner while this call is blocking the foreground turn;
            // detached background ops must not hijack the status bar while the user chats.
            if is_foreground {
                rt.active_handoff_ops.insert(
                    op_id.to_string(),
                    StatusEntry {
                        label: status_label,
                        style: String::from("yellow"),
                    },
                );
            }
            ProgressEffect {
                notice: Some(notice_msg),
                update_live_buffer: None,
                mark_status_dirty: is_foreground,
            }
        }
        "handoff_resumed" => {
            let reason = item
                .get("reason")
                .and_then(JsonValue::as_str)
                .unwrap_or("verification")
                .trim()
                .to_ascii_lowercase();
            let window_kept_open = item
                .get("window_kept_open")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            rt.active_handoff_ops.remove(op_id);
            let done_msg = match (reason == "verification", window_kept_open) {
                (true, true) => {
                    "Browser verification complete; keeping visible window open for collaboration (close anytime to return to headless)."
                }
                (false, true) => {
                    "Browser handoff settled; keeping visible window open for collaboration (close anytime to return to headless)."
                }
                (true, false) => "Browser verification complete; resuming headless.",
                (false, false) => "Browser interaction complete; resuming headless.",
            };
            ProgressEffect {
                notice: Some(done_msg.to_string()),
                update_live_buffer: None,
                mark_status_dirty: true,
            }
        }
        "handoff_failed" => {
            let domain = item
                .get("domain")
                .or_else(|| item.get("url"))
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("website");
            rt.active_handoff_ops.remove(op_id);
            ProgressEffect {
                notice: Some(format!("Could not open visible browser window for {domain}.")),
                update_live_buffer: None,
                mark_status_dirty: true,
            }
        }
        "download_progress" => {
            let rec = DownloadProgress::from_progress_item(item);
            let status_label = format_download_status_bar(&rec);
            if is_foreground {
                rt.active_download_ops.insert(
                    op_id.to_string(),
                    StatusEntry {
                        label: status_label,
                        style: String::from("cyan"),
                    },
                );
            }
            let detached_info = rt
                .detached_ops
                .get(op_id)
                .filter(|d| !d.buffer_id.is_empty())
                .map(|d| (d.buffer_id.clone(), d.invocation_id.clone()));
            let update_live_buffer = if let Some((buf_id, inv_id)) = detached_info {
                Some((buf_id, inv_id, rec))
            } else {
                rt.inflight_download_progress
                    .insert(op_id.to_string(), rec);
                None
            };
            ProgressEffect {
                notice: None,
                update_live_buffer,
                mark_status_dirty: is_foreground,
            }
        }
        _ => noop,
    }
}

pub fn fold_status_extras(fold_env: &JsonValue, rt: &WebSearchRuntimeState) -> Option<JsonValue> {
    let status = rt.active_status()?;
    let mut acc_map = fold_env
        .get("acc")
        .and_then(JsonValue::as_object)
        .cloned()
        .unwrap_or_default();
    acc_map.insert("extra_spinner_label".into(), json_str(&status.label));
    acc_map.insert("extra_spinner_style".into(), json_str(&status.style));
    Some(JsonValue::Object(acc_map))
}

// --- Host ABI Helpers ---

fn cancel_wire_op(op_id: &str) {
    if let Some(uid) = UniqueId::from_wire(op_id) {
        let _ = cancel(uid);
    }
}

fn resolve_session_cwd() -> String {
    query_json("l3.cwd.resolve", &JsonValue::Null)
        .ok()
        .and_then(|v| v.get("cwd").and_then(JsonValue::as_str).map(String::from))
        .unwrap_or_default()
}

fn emit_notice(msg: &str) {
    let _ = emit_json("l3.frontend.set_notice", &json_str(msg));
}

fn mark_status_dirty() {
    let _ = emit_json("l3.frontend.mark_status_dirty", &JsonValue::Null);
}

fn allocate_scratch_buffer_id() -> Option<String> {
    if !has_tag(TAG_BUFFER_CORE) {
        return None;
    }
    let uid = next_id().ok()?;
    let sid = session_id().unwrap_or_else(|| String::from("session"));
    Some(derive_buffer_id_with(uid, &sid, |cand| {
        matches!(
            query_json("l3.buffers.get", &json_str(cand)),
            Ok(JsonValue::Object(_))
        )
    }))
}

fn put_page_scratch_buffer(
    full_doc: &str,
    source_label: &str,
    url: &str,
    title: &str,
) -> Option<String> {
    let buf_id = allocate_scratch_buffer_id()?;
    let payload = json_obj([
        ("op", json_str("put_scratch")),
        ("id", json_str(&buf_id)),
        ("text", json_str(full_doc)),
        ("source_label", json_str(source_label)),
        ("editable", JsonValue::Bool(false)),
        ("mirrorable", JsonValue::Bool(true)),
        ("live", JsonValue::Null),
    ]);
    if emit_json("l3.buffers.mutate", &payload).is_err() {
        return None;
    }
    let mut durable = WebSearchDurableState::load();
    durable.push_recent_page(url.to_string(), title.to_string(), buf_id.clone());
    durable.save();
    Some(buf_id)
}

fn put_download_live_buffer(
    op_id: &str,
    invocation_id: &str,
    seed: &DownloadProgress,
) -> Option<String> {
    let buf_id = allocate_scratch_buffer_id()?;
    let label_tail = if !seed.path.is_empty() {
        seed.path.as_str()
    } else if !seed.url.is_empty() {
        seed.url.as_str()
    } else {
        invocation_id
    };
    let rendered = render_download_progress_buffer(seed);
    let payload = json_obj([
        ("op", json_str("put_scratch")),
        ("id", json_str(&buf_id)),
        ("text", json_str(rendered)),
        ("source_label", json_str(format!("download://{label_tail}"))),
        ("editable", JsonValue::Bool(false)),
        ("mirrorable", JsonValue::Bool(true)),
        (
            "live",
            json_obj([
                ("scheme", json_str("web_download")),
                ("target", json_str(op_id)),
                ("command_id", json_str(invocation_id)),
                ("running", JsonValue::Bool(true)),
            ]),
        ),
    ]);
    if emit_json("l3.buffers.mutate", &payload).is_err() {
        return None;
    }
    Some(buf_id)
}

fn update_download_live_buffer(
    buf_id: &str,
    op_id: &str,
    invocation_id: &str,
    rec: &DownloadProgress,
    finalize: bool,
) {
    if buf_id.is_empty() || !has_tag(TAG_BUFFER_CORE) {
        return;
    }
    let rendered = render_download_progress_buffer(rec);
    let live = if finalize {
        JsonValue::Null
    } else {
        json_obj([
            ("scheme", json_str("web_download")),
            ("target", json_str(op_id)),
            ("command_id", json_str(invocation_id)),
            ("running", JsonValue::Bool(true)),
        ])
    };
    let payload = json_obj([
        ("op", json_str("update_live")),
        ("id", json_str(buf_id)),
        ("text", json_str(rendered)),
        ("live", live),
        ("finalize", JsonValue::Bool(finalize)),
    ]);
    let _ = emit_json("l3.buffers.mutate", &payload);
}

fn emit_tools_accepted(batch_id: &str, call_index: usize) {
    let _ = emit_json(
        "l1.tools.accepted",
        &json_obj([
            ("batch_id", json_str(batch_id)),
            ("call_index", json_u64(call_index as u64)),
        ]),
    );
}

fn build_finished_meta(existing_buffer_id: Option<&str>) -> JsonValue {
    let mut meta = BTreeMap::new();
    if let Some(bid) = existing_buffer_id
        && !bid.is_empty()
    {
        meta.insert(
            String::from(OVERFLOW_EXISTING_BUFFER_META_KEY),
            json_str(encode_base64(bid.as_bytes())),
        );
    }
    JsonValue::Object(meta)
}

fn emit_tools_finished_parts(
    batch_id: &str,
    call_id: &str,
    call_index: usize,
    content: Vec<JsonValue>,
    is_error: bool,
    existing_buffer_id: Option<&str>,
) {
    let _ = emit_json(
        "l1.tools.finished",
        &json_obj([
            ("batch_id", json_str(batch_id)),
            ("call_id", json_str(call_id)),
            ("call_index", json_u64(call_index as u64)),
            (
                "outcome",
                json_obj([
                    ("kind", json_str("output")),
                    ("content", JsonValue::Array(content)),
                    ("is_error", JsonValue::Bool(is_error)),
                ]),
            ),
            ("meta", build_finished_meta(existing_buffer_id)),
        ]),
    );
}

fn emit_tools_finished_text(
    batch_id: &str,
    call_id: &str,
    call_index: usize,
    text: &str,
    is_error: bool,
    existing_buffer_id: Option<&str>,
) {
    let parts = vec![json_obj([
        ("kind", json_str("text")),
        ("text", json_str(text)),
    ])];
    emit_tools_finished_parts(
        batch_id,
        call_id,
        call_index,
        parts,
        is_error,
        existing_buffer_id,
    );
}

fn emit_tools_finished_cancelled(
    batch_id: &str,
    call_id: &str,
    call_index: usize,
    reason: &str,
) {
    let _ = emit_json(
        "l1.tools.finished",
        &json_obj([
            ("batch_id", json_str(batch_id)),
            ("call_id", json_str(call_id)),
            ("call_index", json_u64(call_index as u64)),
            (
                "outcome",
                json_obj([
                    ("kind", json_str("cancelled")),
                    ("reason", json_str(reason)),
                ]),
            ),
            ("meta", JsonValue::Object(BTreeMap::new())),
        ]),
    );
}

fn emit_tools_finished_interrupted(batch_id: &str, call_id: &str, call_index: usize) {
    let _ = emit_json(
        "l1.tools.finished",
        &json_obj([
            ("batch_id", json_str(batch_id)),
            ("call_id", json_str(call_id)),
            ("call_index", json_u64(call_index as u64)),
            ("outcome", json_obj([("kind", json_str("interrupted"))])),
            ("meta", JsonValue::Object(BTreeMap::new())),
        ]),
    );
}

fn register_attachments(atts: &[StoredAttachment]) {
    for att in atts {
        let _ = emit_json("l1.attachments.register", &att.to_register_payload());
    }
}

fn enqueue_web_interrupt(body: &str, atts: &[StoredAttachment]) {
    let mut metadata = BTreeMap::new();
    if !atts.is_empty() {
        let arr = JsonValue::Array(
            atts.iter()
                .map(StoredAttachment::to_interrupt_meta_json)
                .collect(),
        );
        let encoded = encode_base64(stringify_json(&arr).as_bytes());
        metadata.insert(String::from("attachments"), json_str(encoded));
    }
    let _ = emit_json(
        "l1.interrupts.enqueue",
        &json_obj([
            ("channel", json_str(INTERRUPT_CHANNEL)),
            ("source", json_str(INTERRUPT_SOURCE)),
            ("body", json_str(body)),
            ("metadata", JsonValue::Object(metadata)),
        ]),
    );
}

// --- Query Dispatcher ---

pub fn on_query(query_idx: i32, input: &JsonValue) -> i32 {
    match query_idx {
        // 0: l1.tools.catalog
        0 => {
            let settings = WebSearchSettings::resolve();
            let is_local = if settings.activation == "local_only" {
                is_local_model_active()
            } else {
                true
            };
            write_output_json(&build_tools_catalog(&settings, is_local));
            CONTROL_CONTINUE
        }
        // 1: l1.tools.access (Fold)
        1 => {
            let name = input
                .get("input")
                .and_then(|i| i.get("name"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let args_json = input
                .get("input")
                .and_then(|i| i.get("arguments_json"))
                .and_then(JsonValue::as_str)
                .unwrap_or("{}");
            let settings = WebSearchSettings::resolve();
            let is_local = if settings.activation == "local_only" {
                is_local_model_active()
            } else {
                true
            };
            if let Some(access) = tool_access_for_name(name, args_json, &settings, is_local) {
                write_output_json(&json_str(access));
                CONTROL_STOP
            } else {
                CONTROL_CONTINUE
            }
        }
        // 2: l1.tools.active_calls
        2 => {
            let rt = WebSearchRuntimeState::load();
            let items: Vec<JsonValue> = rt
                .active_calls
                .iter()
                .map(|c| {
                    JsonValue::Array(vec![
                        json_str(&c.batch_id),
                        json_u64(c.call_index as u64),
                    ])
                })
                .collect();
            write_output_json(&JsonValue::Array(items));
            CONTROL_CONTINUE
        }
        // 3: l1.config.specs
        3 => {
            write_output_json(&build_config_specs());
            CONTROL_CONTINUE
        }
        // 4: l1.config.validate
        4 => {
            let errs: Vec<JsonValue> = validate_setting_req(input)
                .into_iter()
                .map(json_str)
                .collect();
            write_output_json(&JsonValue::Array(errs));
            CONTROL_CONTINUE
        }
        // 5: l1.interrupts.format_channel
        5 => {
            write_output_json(&format_interrupt_channel_items(input));
            CONTROL_CONTINUE
        }
        // 6: l1.interrupts.active_sources
        6 => {
            let rt = WebSearchRuntimeState::load();
            write_output_json(&active_interrupt_sources_for_runtime(&rt));
            CONTROL_CONTINUE
        }
        // 7: l3.frontend.plugin_settings.ui_meta
        7 => {
            write_output_json(&build_setting_ui_meta());
            CONTROL_CONTINUE
        }
        // 8: l3.frontend.status_extras (Fold)
        8 => {
            let rt = WebSearchRuntimeState::load();
            if let Some(updated) = fold_status_extras(input, &rt) {
                write_output_json(&updated);
            }
            CONTROL_CONTINUE
        }
        _ => CONTROL_CONTINUE,
    }
}

// --- Message Dispatcher ---

pub fn on_message(msg_idx: i32, payload: &JsonValue) -> i32 {
    match msg_idx {
        // 0: kernel.session_started
        0 => {
            let rt = WebSearchRuntimeState::default();
            rt.save();
            CONTROL_CONTINUE
        }
        // 1: kernel.session_stopping
        1 => {
            let mut rt = WebSearchRuntimeState::load();
            let plan = apply_session_stopping(&mut rt);
            rt.save();

            for (buf_id, op_id, inv_id, final_rec) in plan.finalize_buffers {
                update_download_live_buffer(&buf_id, &op_id, &inv_id, &final_rec, true);
            }
            for op_id in plan.cancel_op_ids {
                cancel_wire_op(&op_id);
            }
            if plan.clear_handoff_notice {
                emit_notice("");
            }
            if plan.mark_status_dirty {
                mark_status_dirty();
            }
            CONTROL_CONTINUE
        }
        // 2: l1.tools.start
        2 => on_tools_start(payload),
        // 3: l1.tools.cancel
        3 => on_tools_cancel(payload),
        _ => CONTROL_CONTINUE,
    }
}

fn on_tools_cancel(payload: &JsonValue) -> i32 {
    let batch_id = payload
        .get("batch_id")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let call_index = payload
        .get("call_index")
        .and_then(JsonValue::as_u64)
        .unwrap_or(usize::MAX as u64) as usize;
    let reason = payload
        .get("reason")
        .and_then(JsonValue::as_str)
        .unwrap_or("cancelled");

    let mut rt = WebSearchRuntimeState::load();
    let Some(plan) = apply_tool_cancel(&mut rt, batch_id, call_index) else {
        return CONTROL_CONTINUE;
    };
    rt.save();

    cancel_wire_op(&plan.call.op_id);
    if let Some(ref tid) = plan.call.timer_op_id {
        cancel_wire_op(tid);
    }
    if plan.clear_handoff_notice {
        emit_notice("Browser handoff cancelled.");
    }
    if plan.mark_status_dirty {
        mark_status_dirty();
    }
    emit_tools_finished_cancelled(
        &plan.call.batch_id,
        &plan.call.call_id,
        plan.call.call_index,
        reason,
    );
    CONTROL_CONTINUE
}

fn on_tools_start(payload: &JsonValue) -> i32 {
    let name = payload.get("name").and_then(JsonValue::as_str).unwrap_or("");
    let arguments_json = payload
        .get("arguments_json")
        .and_then(JsonValue::as_str)
        .unwrap_or("{}");
    let settings = WebSearchSettings::resolve();
    let is_local = if settings.activation == "local_only" {
        is_local_model_active()
    } else {
        true
    };
    if tool_access_for_name(name, arguments_json, &settings, is_local).is_none() {
        return CONTROL_CONTINUE;
    }

    let batch_id = payload
        .get("batch_id")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let call_id = payload
        .get("call_id")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let call_index = payload
        .get("call_index")
        .and_then(JsonValue::as_u64)
        .unwrap_or(0) as usize;

    if WebSearchRuntimeState::load().stopping {
        emit_tools_finished_interrupted(&batch_id, &call_id, call_index);
        return CONTROL_STOP;
    }

    let parsed_args = if arguments_json.trim().is_empty() {
        JsonValue::Object(BTreeMap::new())
    } else {
        match parse_json_str(arguments_json) {
            Ok(v) if matches!(v, JsonValue::Object(_)) => v,
            Ok(_) => {
                emit_tools_finished_text(
                    &batch_id,
                    &call_id,
                    call_index,
                    "ERROR: tool arguments must be a JSON object.",
                    true,
                    None,
                );
                return CONTROL_STOP;
            }
            Err(e) => {
                emit_tools_finished_text(
                    &batch_id,
                    &call_id,
                    call_index,
                    &format!("ERROR: invalid JSON arguments: {e}"),
                    true,
                    None,
                );
                return CONTROL_STOP;
            }
        }
    };

    let cfg_json = settings.to_sidecar_config_json();

    match name {
        "web_search_local" => {
            let query = parsed_args
                .get("query")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if query.is_empty() {
                emit_tools_finished_text(
                    &batch_id,
                    &call_id,
                    call_index,
                    "ERROR: query must not be empty.",
                    true,
                    None,
                );
                return CONTROL_STOP;
            }
            let max_results = parsed_args
                .get("max_results")
                .and_then(JsonValue::as_i64)
                .unwrap_or(8)
                .clamp(1, 20) as u64;
            let raw_topic = parsed_args
                .get("topic")
                .and_then(JsonValue::as_str)
                .unwrap_or("general")
                .trim()
                .to_ascii_lowercase();
            let topic = if raw_topic == "news" {
                String::from("news")
            } else {
                String::from("general")
            };
            let time_range = parsed_args
                .get("time_range")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if !matches!(time_range.as_str(), "" | "day" | "week" | "month" | "year") {
                emit_tools_finished_text(
                    &batch_id,
                    &call_id,
                    call_index,
                    "ERROR: time_range must be one of '', 'day', 'week', 'month', 'year'.",
                    true,
                    None,
                );
                return CONTROL_STOP;
            }
            let norm_args = json_obj([
                ("query", json_str(&query)),
                ("max_results", json_u64(max_results)),
                ("topic", json_str(&topic)),
                ("time_range", json_str(&time_range)),
            ]);
            let req = json_obj([
                ("query", json_str(query)),
                ("max_results", json_u64(max_results)),
                ("topic", json_str(topic)),
                ("time_range", json_str(time_range)),
                ("config", cfg_json),
            ]);
            start_async_call(
                EFFECT_SEARCH,
                req,
                batch_id,
                call_id,
                call_index,
                String::from("web_search_local"),
                norm_args,
                &settings,
            );
        }
        "web_fetch_local" => {
            let url = parsed_args
                .get("url")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if url.is_empty() {
                emit_tools_finished_text(
                    &batch_id,
                    &call_id,
                    call_index,
                    "ERROR: url must not be empty.",
                    true,
                    None,
                );
                return CONTROL_STOP;
            }
            let render = parsed_args
                .get("render")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let save_path = parsed_args
                .get("save_path")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let overwrite = parsed_args
                .get("overwrite")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let cwd = if save_path.is_empty() {
                String::new()
            } else {
                resolve_session_cwd()
            };
            let norm_args = json_obj([
                ("url", json_str(&url)),
                ("render", JsonValue::Bool(render)),
                ("save_path", json_str(&save_path)),
                ("overwrite", JsonValue::Bool(overwrite)),
            ]);
            let req = json_obj([
                ("url", json_str(url)),
                ("render", JsonValue::Bool(render)),
                ("save_path", json_str(save_path)),
                ("cwd", json_str(cwd)),
                ("overwrite", JsonValue::Bool(overwrite)),
                ("config", cfg_json),
            ]);
            start_async_call(
                EFFECT_FETCH,
                req,
                batch_id,
                call_id,
                call_index,
                String::from("web_fetch_local"),
                norm_args,
                &settings,
            );
        }
        "browser_open" => {
            let url = parsed_args
                .get("url")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if url.is_empty() {
                emit_tools_finished_text(
                    &batch_id,
                    &call_id,
                    call_index,
                    "ERROR: url must not be empty.",
                    true,
                    None,
                );
                return CONTROL_STOP;
            }
            let cwd = resolve_session_cwd();
            let norm_args = json_obj([("url", json_str(&url))]);
            let req = json_obj([
                ("url", json_str(url)),
                ("wait_until", json_str("domcontentloaded")),
                ("cwd", json_str(cwd)),
                ("config", cfg_json),
            ]);
            start_async_call(
                EFFECT_BROWSER_OPEN,
                req,
                batch_id,
                call_id,
                call_index,
                String::from("browser_open"),
                norm_args,
                &settings,
            );
        }
        "browser_snapshot" => {
            let mode = parsed_args
                .get("mode")
                .and_then(JsonValue::as_str)
                .unwrap_or("aria")
                .trim()
                .to_ascii_lowercase();
            if !matches!(mode.as_str(), "aria" | "markdown" | "screenshot") {
                emit_tools_finished_text(
                    &batch_id,
                    &call_id,
                    call_index,
                    "ERROR: mode must be 'aria', 'markdown', or 'screenshot'.",
                    true,
                    None,
                );
                return CONTROL_STOP;
            }
            let norm_args = json_obj([("mode", json_str(&mode))]);
            let req = json_obj([("mode", json_str(mode)), ("config", cfg_json)]);
            start_async_call(
                EFFECT_BROWSER_SNAPSHOT,
                req,
                batch_id,
                call_id,
                call_index,
                String::from("browser_snapshot"),
                norm_args,
                &settings,
            );
        }
        "browser_act" => {
            let action = parsed_args
                .get("action")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if !BROWSER_ACTIONS.contains(&action.as_str()) {
                emit_tools_finished_text(
                    &batch_id,
                    &call_id,
                    call_index,
                    &format!("ERROR: action must be one of: {}.", BROWSER_ACTIONS.join(", ")),
                    true,
                    None,
                );
                return CONTROL_STOP;
            }
            let elem_ref = parsed_args
                .get("ref")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let text = parsed_args
                .get("text")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let key = parsed_args
                .get("key")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let pixels = parsed_args
                .get("pixels")
                .and_then(JsonValue::as_i64)
                .unwrap_or(600);
            let url = parsed_args
                .get("url")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let wait_ms = parsed_args
                .get("wait_ms")
                .and_then(JsonValue::as_i64)
                .unwrap_or(1000)
                .clamp(100, 15_000);
            let save_path = parsed_args
                .get("save_path")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let overwrite = parsed_args
                .get("overwrite")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let cwd = resolve_session_cwd();
            let norm_args = json_obj([
                ("action", json_str(&action)),
                ("ref", json_str(&elem_ref)),
                ("url", json_str(&url)),
                ("save_path", json_str(&save_path)),
            ]);
            let req = json_obj([
                ("action", json_str(action)),
                ("ref", json_str(elem_ref)),
                ("text", json_str(text)),
                ("key", json_str(key)),
                ("pixels", json_i64(pixels)),
                ("url", json_str(url)),
                ("wait_ms", json_i64(wait_ms)),
                ("save_path", json_str(save_path)),
                ("cwd", json_str(cwd)),
                ("overwrite", JsonValue::Bool(overwrite)),
                ("config", cfg_json),
            ]);
            start_async_call(
                EFFECT_BROWSER_ACT,
                req,
                batch_id,
                call_id,
                call_index,
                String::from("browser_act"),
                norm_args,
                &settings,
            );
        }
        "browser_close" => {
            let req = json_obj([("config", cfg_json)]);
            start_async_call(
                EFFECT_BROWSER_CLOSE,
                req,
                batch_id,
                call_id,
                call_index,
                String::from("browser_close"),
                JsonValue::Object(BTreeMap::new()),
                &settings,
            );
        }
        _ => {}
    }

    CONTROL_STOP
}

#[allow(clippy::too_many_arguments)]
fn start_async_call(
    effect_id: &str,
    req: JsonValue,
    batch_id: String,
    call_id: String,
    call_index: usize,
    tool_name: String,
    args: JsonValue,
    settings: &WebSearchSettings,
) {
    let op_id = match submit_json(effect_id, &req) {
        Ok(uid) => uid.to_wire(),
        Err(rc) => {
            emit_tools_finished_text(
                &batch_id,
                &call_id,
                call_index,
                &format!("ERROR: failed to submit {effect_id} (code {rc})"),
                true,
                None,
            );
            return;
        }
    };
    emit_tools_accepted(&batch_id, call_index);
    let timer_op_id = if settings.call_wait_ms == 0 {
        None
    } else {
        submit_json("l1.timer.sleep", &json_u64(settings.call_wait_ms))
            .ok()
            .map(|uid| uid.to_wire())
    };
    let mut rt = WebSearchRuntimeState::load();
    rt.active_calls.push(ActiveCall {
        op_id,
        timer_op_id,
        batch_id,
        call_id,
        call_index,
        tool_name,
        args,
        inline_max_chars: settings.inline_max_chars,
    });
    rt.save();
}

// --- I/O Dispatcher ---

pub fn on_io(eff_idx: i32, op_id: UniqueId, frame: &JsonValue) -> i32 {
    let op_id_str = op_id.to_wire();
    match eff_idx {
        // 0: l1.timer.sleep
        0 => {
            handle_timer_detach(&op_id_str, frame);
            CONTROL_CONTINUE
        }
        // 1..=6: web_search.* effects
        1..=6 => {
            handle_web_io(&op_id_str, frame);
            CONTROL_CONTINUE
        }
        _ => CONTROL_CONTINUE,
    }
}

fn handle_timer_detach(timer_op_id: &str, frame: &JsonValue) {
    if frame.get("kind").and_then(JsonValue::as_str) != Some("terminal") {
        return;
    }
    let status = frame
        .get("outcome")
        .and_then(|o| o.get("status"))
        .and_then(JsonValue::as_str);
    if status != Some("completed") {
        return;
    }

    let mut rt = WebSearchRuntimeState::load();
    let Some(pos) = rt
        .active_calls
        .iter()
        .position(|c| c.timer_op_id.as_deref() == Some(timer_op_id))
    else {
        return;
    };
    let call = rt.active_calls.remove(pos);
    let invocation_id = rt.alloc_invocation_id();
    let inflight_dl = rt.inflight_download_progress.remove(&call.op_id);

    let has_save_path = matches!(call.tool_name.as_str(), "web_fetch_local" | "browser_act")
        && call
            .args
            .get("save_path")
            .and_then(JsonValue::as_str)
            .is_some_and(|s| !s.trim().is_empty());
    let is_download = inflight_dl.is_some() || has_save_path;

    let buffer_id = if is_download {
        let seed = inflight_dl.unwrap_or_else(|| DownloadProgress {
            status: String::from("downloading"),
            url: call
                .args
                .get("url")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            path: call
                .args
                .get("save_path")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            ..DownloadProgress::default()
        });
        put_download_live_buffer(&call.op_id, &invocation_id, &seed).unwrap_or_default()
    } else {
        String::new()
    };

    let detach_msg = format_detach_message(&invocation_id, &buffer_id);
    let existing_buf = if buffer_id.is_empty() {
        None
    } else {
        Some(buffer_id.clone())
    };
    let had_spinner = rt.active_handoff_ops.remove(&call.op_id).is_some()
        || rt.active_download_ops.remove(&call.op_id).is_some();
    rt.detached_ops.insert(
        call.op_id.clone(),
        DetachedOp {
            tool_name: call.tool_name,
            args: call.args,
            invocation_id,
            buffer_id,
            inline_max_chars: call.inline_max_chars,
        },
    );
    rt.save();
    if had_spinner {
        mark_status_dirty();
    }

    // Do NOT cancel call.op_id; let sidecar op finish and deliver via interrupt!
    emit_tools_finished_text(
        &call.batch_id,
        &call.call_id,
        call.call_index,
        &detach_msg,
        false,
        existing_buf.as_deref(),
    );
}

fn handle_web_io(op_id: &str, frame: &JsonValue) {
    let kind = frame.get("kind").and_then(JsonValue::as_str).unwrap_or("");
    if kind == "progress" {
        if let Some(item) = frame.get("item") {
            handle_progress_item(op_id, item);
        }
        return;
    }
    if kind != "terminal" {
        return;
    }

    let mut rt = WebSearchRuntimeState::load();
    let cleanup = apply_terminal_status_cleanup(&mut rt, op_id);

    let outcome = frame.get("outcome");
    let status = outcome
        .and_then(|o| o.get("status"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");

    // Case 1: Attached synchronous tool call
    if let Some(pos) = rt.active_calls.iter().position(|c| c.op_id == op_id) {
        let call = rt.active_calls.remove(pos);
        let last_url = rt.last_browser_url.clone();
        rt.save();
        if cleanup.clear_handoff_notice {
            emit_notice(if status == "cancelled" {
                "Browser handoff cancelled."
            } else {
                ""
            });
        }
        if cleanup.mark_status_dirty {
            mark_status_dirty();
        }
        if let Some(ref tid) = call.timer_op_id {
            cancel_wire_op(tid);
        }
        finish_attached_call(call, outcome, status, &last_url);
        return;
    }

    // Case 2: Detached background op
    let Some(detached) = rt.detached_ops.remove(op_id) else {
        rt.save();
        if cleanup.clear_handoff_notice {
            emit_notice("");
        }
        if cleanup.mark_status_dirty {
            mark_status_dirty();
        }
        return;
    };
    let stopping = rt.stopping;
    let last_url = rt.last_browser_url.clone();
    rt.save();
    if cleanup.clear_handoff_notice {
        emit_notice(if status == "cancelled" {
            "Browser handoff cancelled."
        } else {
            ""
        });
    }
    if cleanup.mark_status_dirty {
        mark_status_dirty();
    }
    if stopping {
        return;
    }
    finish_detached_call(op_id, detached, outcome, status, &last_url);
}

fn handle_progress_item(op_id: &str, item: &JsonValue) {
    let mut rt = WebSearchRuntimeState::load();
    let effect = apply_progress_item(&mut rt, op_id, item);
    if effect.notice.is_none() && effect.update_live_buffer.is_none() && !effect.mark_status_dirty {
        return;
    }
    rt.save();
    if let Some(msg) = effect.notice {
        emit_notice(&msg);
    }
    if let Some((buf_id, inv_id, rec)) = effect.update_live_buffer {
        update_download_live_buffer(&buf_id, op_id, &inv_id, &rec, false);
    }
    if effect.mark_status_dirty {
        mark_status_dirty();
    }
}

fn finish_attached_call(
    call: ActiveCall,
    outcome: Option<&JsonValue>,
    status: &str,
    last_url: &str,
) {
    match status {
        "completed" => {
            let empty_obj = JsonValue::Object(BTreeMap::new());
            let res = outcome.and_then(|o| o.get("res")).unwrap_or(&empty_obj);
            let formatted = format_tool_payload(
                &call.tool_name,
                &call.args,
                res,
                call.inline_max_chars,
                last_url,
                put_page_scratch_buffer,
            );
            if let Some(ref new_url) = formatted.updated_browser_url {
                let mut rt = WebSearchRuntimeState::load();
                rt.last_browser_url = new_url.clone();
                rt.save();
            }
            register_attachments(&formatted.attachments);
            let mut parts = vec![json_obj([
                ("kind", json_str("text")),
                ("text", json_str(&formatted.text)),
            ])];
            for att in &formatted.attachments {
                parts.push(att.to_media_part());
            }
            emit_tools_finished_parts(
                &call.batch_id,
                &call.call_id,
                call.call_index,
                parts,
                false,
                formatted.spilled_buffer_id.as_deref(),
            );
        }
        "failed" => {
            let err = outcome
                .and_then(|o| o.get("error"))
                .and_then(JsonValue::as_str)
                .unwrap_or("web search driver operation failed");
            emit_tools_finished_text(
                &call.batch_id,
                &call.call_id,
                call.call_index,
                &format!("ERROR: {err}"),
                true,
                None,
            );
        }
        "cancelled" => {
            emit_tools_finished_cancelled(&call.batch_id, &call.call_id, call.call_index, "cancelled");
        }
        _ => {
            emit_tools_finished_text(
                &call.batch_id,
                &call.call_id,
                call.call_index,
                "ERROR: web search operation interrupted",
                true,
                None,
            );
        }
    }
}

fn finish_detached_call(
    op_id: &str,
    detached: DetachedOp,
    outcome: Option<&JsonValue>,
    status: &str,
    last_url: &str,
) {
    if !detached.buffer_id.is_empty() {
        let final_rec = build_final_download_progress(&detached, outcome, status);
        update_download_live_buffer(
            &detached.buffer_id,
            op_id,
            &detached.invocation_id,
            &final_rec,
            true,
        );
    }

    match status {
        "completed" => {
            let empty_obj = JsonValue::Object(BTreeMap::new());
            let res = outcome.and_then(|o| o.get("res")).unwrap_or(&empty_obj);
            let formatted = format_tool_payload(
                &detached.tool_name,
                &detached.args,
                res,
                detached.inline_max_chars,
                last_url,
                put_page_scratch_buffer,
            );
            if let Some(ref new_url) = formatted.updated_browser_url {
                let mut rt = WebSearchRuntimeState::load();
                rt.last_browser_url = new_url.clone();
                rt.save();
            }
            register_attachments(&formatted.attachments);
            let msg = format_interrupt_message(
                &detached.tool_name,
                &detached.invocation_id,
                &formatted.text,
                "completed",
            );
            enqueue_web_interrupt(&msg, &formatted.attachments);
        }
        "failed" => {
            let detail = outcome
                .and_then(|o| o.get("error"))
                .and_then(JsonValue::as_str)
                .unwrap_or("driver failed");
            let msg = format_interrupt_message(
                &detached.tool_name,
                &detached.invocation_id,
                &format!("Error: {detail}"),
                "error",
            );
            enqueue_web_interrupt(&msg, &[]);
        }
        "cancelled" => {
            let msg = format_interrupt_message(
                &detached.tool_name,
                &detached.invocation_id,
                "Interrupted: cancelled",
                "interrupted",
            );
            enqueue_web_interrupt(&msg, &[]);
        }
        _ => {
            let msg = format_interrupt_message(
                &detached.tool_name,
                &detached.invocation_id,
                "Interrupted: background web operation was lost before completing.",
                "interrupted",
            );
            enqueue_web_interrupt(&msg, &[]);
        }
    }
}

fn build_final_download_progress(
    detached: &DetachedOp,
    outcome: Option<&JsonValue>,
    status: &str,
) -> DownloadProgress {
    let arg_url = detached
        .args
        .get("url")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let arg_path = detached
        .args
        .get("save_path")
        .and_then(JsonValue::as_str)
        .unwrap_or("");

    if status == "completed" {
        let empty = JsonValue::Object(BTreeMap::new());
        let done_payload = outcome.and_then(|o| o.get("res")).unwrap_or(&empty);
        let dl_payload = done_payload
            .get("download")
            .filter(|v| v.as_object().is_some())
            .unwrap_or(done_payload);
        let blocked = done_payload.get("blocked").and_then(JsonValue::as_bool) == Some(true);
        let url = dl_payload
            .get("url")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                done_payload
                    .get("url")
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or(arg_url);
        let path = dl_payload
            .get("path")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(arg_path);
        return DownloadProgress {
            status: if blocked {
                String::from("failed")
            } else {
                String::from("completed")
            },
            url: url.to_string(),
            path: path.to_string(),
            filename: String::new(),
            content_type: dl_payload
                .get("content_type")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            bytes_downloaded: dl_payload
                .get("bytes_written")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0),
            total_bytes: None,
            speed_bps_x10: 0,
            eta_ms: None,
            error: if blocked {
                done_payload
                    .get("block_reason")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string()
            } else {
                String::new()
            },
        };
    }

    let err_msg = match status {
        "failed" => outcome
            .and_then(|o| o.get("error"))
            .and_then(JsonValue::as_str)
            .unwrap_or("download failed"),
        "cancelled" => "cancelled",
        _ => "background operation lost before completing",
    };
    DownloadProgress {
        status: if status == "failed" {
            String::from("failed")
        } else {
            String::from("cancelled")
        },
        url: arg_url.to_string(),
        path: arg_path.to_string(),
        error: err_msg.to_string(),
        ..DownloadProgress::default()
    }
}
