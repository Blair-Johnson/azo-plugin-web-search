#![deny(unsafe_code)]

pub mod format;
pub mod local_detect;
pub mod settings;
pub mod state;
pub mod tools;

use azo_plugin_sdk::{
    ABI_VERSION, CONTROL_CONTINUE, JsonValue, UniqueId, json_obj, json_str, json_u64, parse_json,
    read_input, write_error, write_output_json,
};

use state::{SLICE_DURABLE, SLICE_RUNTIME};
use tools::{
    EFFECT_BROWSER_ACT, EFFECT_BROWSER_CLOSE, EFFECT_BROWSER_OPEN, EFFECT_BROWSER_SNAPSHOT,
    EFFECT_FETCH, EFFECT_SEARCH,
};

pub fn build_registration_json() -> JsonValue {
    let coordinator_comp = json_obj([
        ("id", json_str("web_search.coordinator")),
        ("tags", JsonValue::Array(vec![json_str("l1.tools")])),
        (
            "emits",
            JsonValue::Array(vec![
                json_str("l1.timer.sleep"),
                json_str(EFFECT_SEARCH),
                json_str(EFFECT_FETCH),
                json_str(EFFECT_BROWSER_OPEN),
                json_str(EFFECT_BROWSER_SNAPSHOT),
                json_str(EFFECT_BROWSER_ACT),
                json_str(EFFECT_BROWSER_CLOSE),
            ]),
        ),
        (
            "on_messages",
            JsonValue::Array(vec![
                json_str("kernel.session_started"),
                json_str("kernel.session_stopping"),
                json_str("l1.tools.start"),
                json_str("l1.tools.cancel"),
            ]),
        ),
        (
            "on_io",
            JsonValue::Array(vec![
                json_str("l1.timer.sleep"),
                json_str(EFFECT_SEARCH),
                json_str(EFFECT_FETCH),
                json_str(EFFECT_BROWSER_OPEN),
                json_str(EFFECT_BROWSER_SNAPSHOT),
                json_str(EFFECT_BROWSER_ACT),
                json_str(EFFECT_BROWSER_CLOSE),
            ]),
        ),
        (
            "on_queries",
            JsonValue::Array(vec![
                json_obj([("kind", json_str("collect")), ("id", json_str("l1.tools.catalog"))]),
                json_obj([("kind", json_str("fold")), ("id", json_str("l1.tools.access"))]),
                json_obj([
                    ("kind", json_str("collect")),
                    ("id", json_str("l1.tools.active_calls")),
                ]),
                json_obj([("kind", json_str("collect")), ("id", json_str("l1.config.specs"))]),
                json_obj([
                    ("kind", json_str("collect")),
                    ("id", json_str("l1.config.validate")),
                ]),
                json_obj([
                    ("kind", json_str("collect")),
                    ("id", json_str("l1.interrupts.format_channel")),
                ]),
                json_obj([
                    ("kind", json_str("collect")),
                    ("id", json_str("l1.interrupts.active_sources")),
                ]),
                json_obj([
                    ("kind", json_str("collect")),
                    ("id", json_str("l3.frontend.plugin_settings.ui_meta")),
                ]),
                json_obj([
                    ("kind", json_str("fold")),
                    ("id", json_str("l3.frontend.status_extras")),
                ]),
            ]),
        ),
    ]);

    let feature = json_obj([
        ("id", json_str("web_search")),
        ("requires", JsonValue::Array(Vec::new())),
        ("unique_tags", JsonValue::Array(Vec::new())),
        (
            "slices",
            JsonValue::Array(vec![
                json_obj([
                    ("id", json_str(SLICE_DURABLE)),
                    ("durable", JsonValue::Bool(true)),
                    ("schema_version", json_u64(1)),
                    ("on_fork", json_str("reset")),
                ]),
                json_obj([
                    ("id", json_str(SLICE_RUNTIME)),
                    ("durable", JsonValue::Bool(false)),
                    ("schema_version", json_u64(1)),
                    ("on_fork", json_str("reset")),
                ]),
            ]),
        ),
        ("ordering", JsonValue::Array(Vec::new())),
        ("components", JsonValue::Array(vec![coordinator_comp])),
    ]);

    json_obj([
        ("features", JsonValue::Array(vec![feature])),
        ("custom_messages", JsonValue::Array(Vec::new())),
        ("custom_queries", JsonValue::Array(Vec::new())),
        (
            "custom_effects",
            JsonValue::Array(vec![
                json_obj([
                    ("id", json_str(EFFECT_SEARCH)),
                    ("survivable", JsonValue::Bool(false)),
                ]),
                json_obj([
                    ("id", json_str(EFFECT_FETCH)),
                    ("survivable", JsonValue::Bool(false)),
                ]),
                json_obj([
                    ("id", json_str(EFFECT_BROWSER_OPEN)),
                    ("survivable", JsonValue::Bool(false)),
                ]),
                json_obj([
                    ("id", json_str(EFFECT_BROWSER_SNAPSHOT)),
                    ("survivable", JsonValue::Bool(false)),
                ]),
                json_obj([
                    ("id", json_str(EFFECT_BROWSER_ACT)),
                    ("survivable", JsonValue::Bool(false)),
                ]),
                json_obj([
                    ("id", json_str(EFFECT_BROWSER_CLOSE)),
                    ("survivable", JsonValue::Bool(false)),
                ]),
            ]),
        ),
    ])
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn azo_abi_version() -> i32 {
    ABI_VERSION
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn azo_register(input_len: i32) -> i32 {
    let _ = read_input(input_len);
    let reg = build_registration_json();
    let rc = write_output_json(&reg);
    if rc < 0 { rc } else { 0 }
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn azo_on_message(comp_idx: i32, msg_idx: i32, input_len: i32) -> i32 {
    let raw = read_input(input_len);
    let payload = if raw.is_empty() {
        JsonValue::Null
    } else {
        match parse_json(&raw) {
            Ok(v) => v,
            Err(e) => return write_error(&format!("invalid message json: {e}")),
        }
    };
    match comp_idx {
        0 => tools::on_message(msg_idx, &payload),
        _ => CONTROL_CONTINUE,
    }
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn azo_on_io(
    comp_idx: i32,
    eff_idx: i32,
    op_gen: i64,
    op_seq: i64,
    input_len: i32,
) -> i32 {
    let raw = read_input(input_len);
    let frame = match parse_json(&raw) {
        Ok(v) => v,
        Err(e) => return write_error(&format!("invalid io frame json: {e}")),
    };
    let op_id = UniqueId {
        generation: op_gen as u64,
        seq: op_seq as u64,
    };
    match comp_idx {
        0 => tools::on_io(eff_idx, op_id, &frame),
        _ => CONTROL_CONTINUE,
    }
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn azo_on_query(comp_idx: i32, query_idx: i32, input_len: i32) -> i32 {
    let raw = read_input(input_len);
    let input = if raw.is_empty() {
        JsonValue::Null
    } else {
        match parse_json(&raw) {
            Ok(v) => v,
            Err(e) => return write_error(&format!("invalid query input json: {e}")),
        }
    };
    match comp_idx {
        0 => tools::on_query(query_idx, &input),
        _ => CONTROL_CONTINUE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    use azo_plugin_sdk::{encode_base64, json_i64, parse_json_str, stringify_json};

    use crate::format::{
        derive_buffer_id_with, ensure_blank_line_before_fences, format_bytes, format_commas,
        format_detach_message, format_download_status_bar, format_interrupt_message,
        format_search_results, format_tool_payload, render_download_progress_buffer, sha256_hex,
        spill_or_inline,
    };
    use crate::local_detect::{extract_url_host, is_local_host, is_local_llm_config};
    use crate::settings::{
        KEY_ACTIVATION, KEY_ALLOW_PRIVATE_NETWORK, KEY_AUTO_ESCALATE, KEY_AUTO_HANDOFF,
        KEY_BROWSER_ENABLED, KEY_CALL_WAIT_MS, KEY_DOWNLOAD_DIR, KEY_IDLE_SECONDS,
        KEY_INLINE_MAX_CHARS, KEY_MAX_DOWNLOAD_MB, KEY_SEARCH_MODE, KEY_SEARXNG_URL,
        WebSearchSettings, build_config_specs, build_setting_ui_meta, validate_setting_req,
    };
    use crate::state::{
        ActiveCall, DetachedOp, DownloadProgress, MAX_RECENT_PAGES, StatusEntry, StoredAttachment,
        WebSearchDurableState, WebSearchRuntimeState,
    };
    use crate::tools::{
        active_interrupt_sources_for_runtime, apply_progress_item, apply_session_stopping,
        apply_terminal_status_cleanup, apply_tool_cancel, build_tools_catalog, detached_op_label,
        fold_status_extras, format_interrupt_channel_items, tool_access_for_name,
    };

    #[test]
    fn registration_ir_declares_slices_component_queries_and_custom_effects() {
        let reg = build_registration_json();
        let features = reg.get("features").unwrap().as_array().unwrap();
        assert_eq!(features.len(), 1);
        let feat = &features[0];
        assert_eq!(feat.get("id").unwrap().as_str(), Some("web_search"));

        let slices = feat.get("slices").unwrap().as_array().unwrap();
        assert_eq!(slices.len(), 2);
        assert_eq!(slices[0].get("id").unwrap().as_str(), Some(SLICE_DURABLE));
        assert_eq!(slices[0].get("durable").unwrap().as_bool(), Some(true));
        assert_eq!(slices[0].get("on_fork").unwrap().as_str(), Some("reset"));
        assert_eq!(slices[1].get("id").unwrap().as_str(), Some(SLICE_RUNTIME));
        assert_eq!(slices[1].get("durable").unwrap().as_bool(), Some(false));
        assert_eq!(slices[1].get("on_fork").unwrap().as_str(), Some("reset"));

        let comps = feat.get("components").unwrap().as_array().unwrap();
        assert_eq!(comps.len(), 1);
        let comp = &comps[0];
        assert_eq!(comp.get("id").unwrap().as_str(), Some("web_search.coordinator"));
        assert_eq!(
            comp.get("on_messages").unwrap().as_array().unwrap().len(),
            4
        );
        assert_eq!(comp.get("on_io").unwrap().as_array().unwrap().len(), 7);
        assert_eq!(comp.get("on_queries").unwrap().as_array().unwrap().len(), 9);

        let custom_effs = reg.get("custom_effects").unwrap().as_array().unwrap();
        assert_eq!(custom_effs.len(), 6);
        for ce in custom_effs {
            assert_eq!(ce.get("survivable").unwrap().as_bool(), Some(false));
        }
    }

    #[test]
    fn settings_specs_validation_and_ui_meta_cover_all_12_keys() {
        let specs = build_config_specs();
        let spec_arr = specs.as_array().unwrap();
        assert_eq!(spec_arr.len(), 12);

        let ui = build_setting_ui_meta();
        let ui_arr = ui.as_array().unwrap();
        assert_eq!(ui_arr.len(), 12);

        let spec_keys: BTreeSet<&str> = spec_arr
            .iter()
            .map(|s| s.get("key").unwrap().as_str().unwrap())
            .collect();
        let ui_keys: BTreeSet<&str> = ui_arr
            .iter()
            .map(|u| u.get("setting_key").unwrap().as_str().unwrap())
            .collect();
        assert_eq!(spec_keys, ui_keys);

        let groups: BTreeSet<&str> = ui_arr
            .iter()
            .map(|u| {
                assert_eq!(u.get("persist_global").unwrap().as_bool(), Some(true));
                u.get("group").unwrap().as_str().unwrap()
            })
            .collect();
        assert_eq!(
            groups,
            BTreeSet::from([
                "Web Search",
                "Web Search / Browser",
                "Web Search / Safety",
                "Web Search / Context",
            ])
        );

        let req = |k: &str, v: JsonValue| json_obj([("key", json_str(k)), ("value", v)]);
        let s_val = |s: &str| json_obj([("type", json_str("str")), ("v", json_str(s))]);
        let b_val = |b: bool| json_obj([("type", json_str("bool")), ("v", JsonValue::Bool(b))]);
        let i_val = |n: i64| json_obj([("type", json_str("int")), ("v", json_i64(n))]);

        assert!(validate_setting_req(&req(KEY_ACTIVATION, s_val("always"))).is_empty());
        assert!(validate_setting_req(&req(KEY_ACTIVATION, s_val("local_only"))).is_empty());
        assert!(validate_setting_req(&req(KEY_ACTIVATION, s_val("off"))).is_empty());
        assert!(!validate_setting_req(&req(KEY_ACTIVATION, s_val("bad"))).is_empty());

        assert!(validate_setting_req(&req(KEY_SEARCH_MODE, s_val("merge"))).is_empty());
        assert!(!validate_setting_req(&req(KEY_SEARCH_MODE, s_val("bing"))).is_empty());

        assert!(validate_setting_req(&req(KEY_SEARXNG_URL, s_val(""))).is_empty());
        assert!(validate_setting_req(&req(KEY_SEARXNG_URL, s_val("http://localhost:8888/"))).is_empty());
        assert!(validate_setting_req(&req(KEY_SEARXNG_URL, s_val("https://search.example.com"))).is_empty());
        assert!(!validate_setting_req(&req(KEY_SEARXNG_URL, s_val("ftp://bad.host"))).is_empty());
        assert!(!validate_setting_req(&req(KEY_SEARXNG_URL, s_val("http://"))).is_empty());

        for bk in [
            KEY_AUTO_ESCALATE,
            KEY_AUTO_HANDOFF,
            KEY_BROWSER_ENABLED,
            KEY_ALLOW_PRIVATE_NETWORK,
        ] {
            assert!(validate_setting_req(&req(bk, b_val(true))).is_empty());
            assert!(!validate_setting_req(&req(bk, s_val("true"))).is_empty());
        }

        assert!(validate_setting_req(&req(KEY_INLINE_MAX_CHARS, i_val(6000))).is_empty());
        assert!(!validate_setting_req(&req(KEY_INLINE_MAX_CHARS, i_val(999))).is_empty());
        assert!(!validate_setting_req(&req(KEY_INLINE_MAX_CHARS, i_val(50001))).is_empty());

        assert!(validate_setting_req(&req(KEY_IDLE_SECONDS, i_val(30))).is_empty());
        assert!(!validate_setting_req(&req(KEY_IDLE_SECONDS, i_val(10))).is_empty());
        assert!(!validate_setting_req(&req(KEY_IDLE_SECONDS, i_val(90000))).is_empty());

        assert!(validate_setting_req(&req(KEY_MAX_DOWNLOAD_MB, i_val(0))).is_empty());
        assert!(validate_setting_req(&req(KEY_MAX_DOWNLOAD_MB, i_val(10240))).is_empty());
        assert!(!validate_setting_req(&req(KEY_MAX_DOWNLOAD_MB, i_val(-1))).is_empty());
        assert!(!validate_setting_req(&req(KEY_MAX_DOWNLOAD_MB, i_val(10241))).is_empty());

        assert!(validate_setting_req(&req(KEY_DOWNLOAD_DIR, s_val("/tmp/dl"))).is_empty());
        assert!(!validate_setting_req(&req(KEY_DOWNLOAD_DIR, i_val(42))).is_empty());

        assert!(validate_setting_req(&req(KEY_CALL_WAIT_MS, i_val(0))).is_empty());
        assert!(validate_setting_req(&req(KEY_CALL_WAIT_MS, i_val(15000))).is_empty());
        assert!(!validate_setting_req(&req(KEY_CALL_WAIT_MS, i_val(-5))).is_empty());
        assert!(validate_setting_req(&req(KEY_CALL_WAIT_MS, JsonValue::Null)).is_empty());
    }

    #[test]
    fn local_only_detection_matrix() {
        assert_eq!(
            extract_url_host("http://127.0.0.1:8080/v1").as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(
            extract_url_host("http://[::1]:11434/api").as_deref(),
            Some("::1")
        );
        assert_eq!(
            extract_url_host("https://api.anthropic.com/v1").as_deref(),
            Some("api.anthropic.com")
        );

        for host in [
            "localhost",
            "LOCALHOST.",
            "127.0.0.1",
            "10.0.1.5",
            "172.16.0.10",
            "192.168.1.42",
            "169.254.1.1",
            "::1",
            "fd12:3456::1",
            "fe80::1",
            "macbook.local",
            "gpu-box.lan",
        ] {
            assert!(is_local_host(host), "expected {host} to be local");
        }
        for host in ["api.openai.com", "api.anthropic.com", "8.8.8.8", "example.com"] {
            assert!(!is_local_host(host), "expected {host} NOT to be local");
        }

        let ollama = parse_json_str(
            r#"{"target":{"provider":"ollama","api":"openai_compat","endpoint":"https://remote.example/v1","model":"qwen3"}}"#,
        )
        .unwrap();
        assert!(is_local_llm_config(&ollama));

        let local_ep = parse_json_str(
            r#"{"target":{"provider":"openai_compat","api":"openai_compat","endpoint":"http://127.0.0.1:8080/v1","model":"qwen3-32b"}}"#,
        )
        .unwrap();
        assert!(is_local_llm_config(&local_ep));

        let extra_tagged = parse_json_str(
            r#"{"target":{"provider":"custom","api":"openai_compat","endpoint":"https://gw.example/v1","model":"m"},"extra_json":"{\"tags\":[\"local-llm\"]}"}"#,
        )
        .unwrap();
        assert!(is_local_llm_config(&extra_tagged));

        let extra_nested_url = parse_json_str(
            r#"{"target":{"provider":"custom","api":"openai_compat","endpoint":"","model":"m"},"extra_json":"{\"openai\":{\"client\":{\"base_url\":\"http://192.168.1.5:8000/v1\"}}}"}"#,
        )
        .unwrap();
        assert!(is_local_llm_config(&extra_nested_url));

        let cloud = parse_json_str(
            r#"{"target":{"provider":"anthropic","api":"anthropic","endpoint":"https://api.anthropic.com","model":"claude-sonnet-4"},"extra_json":"{\"tags\":[\"commercial\"]}"}"#,
        )
        .unwrap();
        assert!(!is_local_llm_config(&cloud));
    }

    #[test]
    fn tools_catalog_and_access_modes_respect_activation_and_browser_gating() {
        let mut s = WebSearchSettings::default();
        let all = build_tools_catalog(&s, false);
        assert_eq!(all.as_array().unwrap().len(), 6);
        for spec in all.as_array().unwrap() {
            let pj = spec.get("parameters_json").unwrap().as_str().unwrap();
            assert!(parse_json_str(pj).is_ok());
        }

        assert_eq!(
            tool_access_for_name("web_search_local", "{}", &s, false),
            Some("read_only")
        );
        assert_eq!(
            tool_access_for_name("web_fetch_local", r#"{"url":"https://a.com"}"#, &s, false),
            Some("read_only")
        );
        assert_eq!(
            tool_access_for_name(
                "web_fetch_local",
                r#"{"url":"https://a.com","save_path":"out.pdf"}"#,
                &s,
                false
            ),
            Some("exclusive")
        );
        assert_eq!(
            tool_access_for_name("browser_open", "{}", &s, false),
            Some("exclusive")
        );
        assert_eq!(
            tool_access_for_name("browser_snapshot", "{}", &s, false),
            Some("read_only")
        );
        assert_eq!(
            tool_access_for_name("browser_act", "{}", &s, false),
            Some("exclusive")
        );
        assert_eq!(
            tool_access_for_name("browser_close", "{}", &s, false),
            Some("exclusive")
        );

        // Disable browser tools
        s.browser_enabled = false;
        assert_eq!(build_tools_catalog(&s, false).as_array().unwrap().len(), 2);
        assert_eq!(tool_access_for_name("browser_open", "{}", &s, false), None);

        // local_only hides on cloud, exposes on local
        s.browser_enabled = true;
        s.activation = String::from("local_only");
        assert!(build_tools_catalog(&s, false).as_array().unwrap().is_empty());
        assert_eq!(build_tools_catalog(&s, true).as_array().unwrap().len(), 6);

        // off hides always
        s.activation = String::from("off");
        assert!(build_tools_catalog(&s, true).as_array().unwrap().is_empty());
    }

    #[test]
    fn markdown_fence_normalization_inserts_blank_line_before_opening_fence_only() {
        let raw = "Headline\n```rust\nfn main() {}\n```\nNext\n\n```py\nprint(1)\n```";
        let norm = ensure_blank_line_before_fences(raw);
        assert_eq!(
            norm,
            "Headline\n\n```rust\nfn main() {}\n```\nNext\n\n```py\nprint(1)\n```"
        );
    }

    #[test]
    fn buffer_id_derivation_and_page_spilling_match_contract() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let uid = UniqueId {
            generation: 1,
            seq: 7,
        };
        let id1 = derive_buffer_id_with(uid, "sess-1", |_| false);
        assert!(id1.starts_with("buf_"));
        assert_eq!(id1.len(), 10);
        // Collision skips salt 0 and picks a different deterministic ID.
        let id2 = derive_buffer_id_with(uid, "sess-1", |c| c == id1);
        assert_ne!(id1, id2);
        assert_eq!(id2.len(), 10);

        let long_body = "Detailed paragraph content. ".repeat(150);
        let (text, spilled) = spill_or_inline(
            "Huge Article — https://example.com/huge",
            "https://example.com/huge",
            &long_body,
            &[],
            1500,
            "fetch",
            |doc, source_label| {
                assert_eq!(source_label, "web://https://example.com/huge");
                assert!(doc.contains("Detailed paragraph content."));
                Some(String::from("buf_abcdef"))
            },
        );
        assert_eq!(spilled.as_deref(), Some("buf_abcdef"));
        assert!(text.starts_with("Huge Article — https://example.com/huge"));
        assert!(text.contains("Saved in buffer buf_abcdef"));
        assert!(text.contains("[Truncated — full text in buffer buf_abcdef]"));

        // Durable recent_pages capped at 32
        let mut durable = WebSearchDurableState::default();
        for i in 0..40 {
            durable.push_recent_page(
                format!("https://example.com/{i}"),
                format!("Title {i}"),
                format!("buf_{i:06}"),
            );
        }
        assert_eq!(durable.recent_pages.len(), MAX_RECENT_PAGES);
        assert_eq!(durable.recent_pages[0].buffer_id, "buf_000008");
        assert_eq!(durable.recent_pages[31].buffer_id, "buf_000039");
        assert_eq!(
            WebSearchDurableState::from_json(&durable.to_json()),
            durable
        );
    }

    #[test]
    fn download_progress_buffer_and_status_extras_priority() {
        let mut rec = DownloadProgress {
            status: String::from("downloading"),
            url: String::from("https://example.com/big.pdf"),
            path: String::from("/tmp/big.pdf"),
            filename: String::from("big.pdf"),
            content_type: String::from("application/pdf"),
            bytes_downloaded: 5 * 1024 * 1024,
            total_bytes: Some(10 * 1024 * 1024),
            speed_bps_x10: 2 * 1024 * 1024 * 10,
            eta_ms: Some(2500),
            error: String::new(),
        };
        let bar = format_download_status_bar(&rec);
        assert_eq!(
            bar,
            "Downloading big.pdf — 50% (5.0 MiB / 10.0 MiB), 2.0 MiB/s, ~3s left"
        );
        let buf = render_download_progress_buffer(&rec);
        assert!(buf.contains("status: downloading\n"));
        assert!(buf.contains("progress: 50% (5.0 MiB / 10.0 MiB)\n"));
        assert!(buf.contains("speed: 2.0 MiB/s\n"));
        assert!(buf.contains("eta: ~3s\n"));

        rec.status = String::from("completed");
        rec.bytes_downloaded = 10 * 1024 * 1024;
        let done_buf = render_download_progress_buffer(&rec);
        assert!(done_buf.contains("status: completed\n"));
        assert!(done_buf.contains("size: 10.0 MiB\n"));

        let mut rt = WebSearchRuntimeState::default();
        rt.active_download_ops.insert(
            String::from("1:1"),
            StatusEntry {
                label: bar.clone(),
                style: String::from("cyan"),
            },
        );
        let acc_env = parse_json_str(r#"{"input":null,"acc":{"model_name":"qwen3"}}"#).unwrap();
        let folded_dl = fold_status_extras(&acc_env, &rt).unwrap();
        assert_eq!(
            folded_dl.get("model_name").unwrap().as_str(),
            Some("qwen3")
        );
        assert_eq!(
            folded_dl.get("extra_spinner_label").unwrap().as_str(),
            Some(bar.as_str())
        );
        assert_eq!(
            folded_dl.get("extra_spinner_style").unwrap().as_str(),
            Some("cyan")
        );

        // Handoff ("yellow") takes priority over download ("cyan")
        rt.active_handoff_ops.insert(
            String::from("1:2"),
            StatusEntry {
                label: String::from("Waiting for browser verification (example.com)..."),
                style: String::from("yellow"),
            },
        );
        let folded_ho = fold_status_extras(&acc_env, &rt).unwrap();
        assert_eq!(
            folded_ho.get("extra_spinner_style").unwrap().as_str(),
            Some("yellow")
        );
        assert!(
            folded_ho
                .get("extra_spinner_label")
                .unwrap()
                .as_str()
                .unwrap()
                .contains("example.com")
        );
    }

    #[test]
    fn detach_interrupt_formatting_and_media_attachments() {
        assert_eq!(
            format_detach_message("web_1", ""),
            "Running in background (auto-notifies on completion) | id=web_1"
        );
        assert_eq!(
            format_detach_message("web_2", "buf_123456"),
            "Running in background (auto-notifies on completion) | id=web_2 | buffer=buf_123456"
        );

        let att = StoredAttachment {
            digest: String::from("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            mime_type: String::from("image/png"),
            filename: Some(String::from("screenshot.png")),
            size_bytes: 1234,
            source_path: Some(String::from("https://example.com/chart")),
        };
        let reg_payload = att.to_register_payload();
        assert_eq!(reg_payload.get("mime_type").unwrap().as_str(), Some("image/png"));
        assert_eq!(reg_payload.get("size_bytes").unwrap().as_u64(), Some(1234));

        let media_part = att.to_media_part();
        assert_eq!(media_part.get("kind").unwrap().as_str(), Some("media"));
        assert_eq!(
            media_part.get("source").unwrap().get("kind").unwrap().as_str(),
            Some("blob_ref")
        );

        let formatted = format_tool_payload(
            "browser_snapshot",
            &parse_json_str(r#"{"mode":"screenshot"}"#).unwrap(),
            &parse_json_str(
                r#"{"url":"https://example.com/chart","title":"Chart","attachments":[{"digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","mime_type":"image/png","filename":"screenshot.png","size_bytes":1234}]}"#,
            )
            .unwrap(),
            6000,
            "",
            |_, _, _, _| None,
        );
        assert_eq!(
            formatted.text,
            "Screenshot: Chart — https://example.com/chart (image/png, 1,234 bytes)"
        );
        assert_eq!(formatted.attachments.len(), 1);

        let intr_body = format_interrupt_message("browser_snapshot", "web_1", &formatted.text, "completed");
        assert!(intr_body.starts_with("[browser_snapshot | web_1] Screenshot: Chart"));

        let meta_arr = JsonValue::Array(vec![att.to_interrupt_meta_json()]);
        let meta_b64 = encode_base64(stringify_json(&meta_arr).as_bytes());
        let ch_req = json_obj([
            ("channel", json_str("web_search")),
            (
                "items",
                JsonValue::Array(vec![json_obj([
                    ("body", json_str(&intr_body)),
                    ("metadata", json_obj([("attachments", json_str(meta_b64))])),
                ])]),
            ),
        ]);
        let ch_res = format_interrupt_channel_items(&ch_req);
        let parts = ch_res.as_array().unwrap()[0]
            .get("parts")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].get("kind").unwrap().as_str(), Some("text"));
        assert_eq!(parts[1].get("kind").unwrap().as_str(), Some("media"));
        assert_eq!(parts[1].get("mime_type").unwrap().as_str(), Some("image/png"));

        // Active interrupt sources for await_interrupts
        let mut rt = WebSearchRuntimeState::default();
        rt.detached_ops.insert(
            String::from("1:9"),
            DetachedOp {
                tool_name: String::from("web_fetch_local"),
                args: parse_json_str(r#"{"url":"https://example.com/big.pdf"}"#).unwrap(),
                invocation_id: String::from("web_1"),
                buffer_id: String::from("buf_123456"),
                inline_max_chars: 6000,
            },
        );
        let srcs = active_interrupt_sources_for_runtime(&rt);
        let s_arr = srcs.as_array().unwrap();
        assert_eq!(s_arr.len(), 1);
        assert_eq!(s_arr[0].get("kind").unwrap().as_str(), Some("web_search"));
        assert_eq!(s_arr[0].get("id").unwrap().as_str(), Some("web_1"));
        assert!(
            s_arr[0]
                .get("label")
                .unwrap()
                .as_str()
                .unwrap()
                .contains("https://example.com/big.pdf")
        );

        // Search formatting & handoff note formatting
        let sr = format_search_results(
            &parse_json_str(
                r#"{"query":"rust wasm","warnings":["searxng timeout"],"results":[{"title":"Rust","url":"https://rust-lang.org","snippet":"Fast"}]}"#,
            )
            .unwrap(),
        );
        assert!(sr.contains("Search: rust wasm (1 result)"));
        assert!(sr.contains("Warning: searxng timeout"));
        assert!(sr.contains("1. Rust\n   https://rust-lang.org\n   Fast"));

        assert_eq!(format_commas(1234567), "1,234,567");
        assert_eq!(format_bytes(Some(512)), "512 B");
        assert_eq!(format_bytes(Some(2048)), "2.0 KiB");
    }

    #[test]
    fn stale_progress_frames_after_cancel_or_stop_are_ignored() {
        let mut rt = WebSearchRuntimeState::default();
        let handoff_item = parse_json_str(
            r#"{"kind":"handoff_started","reason":"verification","domain":"example.com"}"#,
        )
        .unwrap();
        let dl_item = parse_json_str(
            r#"{"kind":"download_progress","url":"https://example.com/a.bin","bytes_downloaded":100,"total_bytes":1000}"#,
        )
        .unwrap();

        // Untracked op_id (e.g. already cancelled or settled) -> complete no-op.
        let eff1 = apply_progress_item(&mut rt, "1:99", &handoff_item);
        assert_eq!(eff1.notice, None);
        assert!(!eff1.mark_status_dirty);
        assert!(rt.active_handoff_ops.is_empty());

        let eff2 = apply_progress_item(&mut rt, "1:99", &dl_item);
        assert!(!eff2.mark_status_dirty);
        assert!(rt.active_download_ops.is_empty());
        assert!(rt.inflight_download_progress.is_empty());

        // Tracked op_id accepts progress while running.
        rt.active_calls.push(ActiveCall {
            op_id: String::from("1:10"),
            timer_op_id: None,
            batch_id: String::from("1:1"),
            call_id: String::from("tc_1"),
            call_index: 0,
            tool_name: String::from("browser_open"),
            args: parse_json_str(r#"{"url":"https://example.com"}"#).unwrap(),
            inline_max_chars: 6000,
        });
        let eff3 = apply_progress_item(&mut rt, "1:10", &handoff_item);
        assert!(eff3.notice.as_deref().unwrap_or("").contains("example.com"));
        assert!(eff3.mark_status_dirty);
        assert!(rt.active_handoff_ops.contains_key("1:10"));

        // When session is stopping, even a tracked op ignores progress frames.
        rt.stopping = true;
        let eff4 = apply_progress_item(&mut rt, "1:10", &dl_item);
        assert!(!eff4.mark_status_dirty);
        assert!(rt.active_download_ops.is_empty());

        // Detached background ops must NOT hijack the TUI status bar spinner.
        let mut rt2 = WebSearchRuntimeState::default();
        rt2.detached_ops.insert(
            String::from("1:42"),
            DetachedOp {
                tool_name: String::from("browser_act"),
                args: parse_json_str(r#"{"action":"handoff"}"#).unwrap(),
                invocation_id: String::from("web_1"),
                buffer_id: String::new(),
                inline_max_chars: 6000,
            },
        );
        let eff_det = apply_progress_item(&mut rt2, "1:42", &handoff_item);
        assert!(eff_det.notice.is_some());
        assert!(!eff_det.mark_status_dirty);
        assert!(rt2.active_handoff_ops.is_empty());
        assert!(rt2.active_status().is_none());
    }

    #[test]
    fn handoff_notice_cleared_on_cancel_terminal_and_session_stop_and_live_buffers_finalized() {
        let mut rt = WebSearchRuntimeState::default();
        rt.active_calls.push(ActiveCall {
            op_id: String::from("1:10"),
            timer_op_id: Some(String::from("1:11")),
            batch_id: String::from("1:1"),
            call_id: String::from("tc_1"),
            call_index: 0,
            tool_name: String::from("browser_open"),
            args: parse_json_str(r#"{"url":"https://a.example"}"#).unwrap(),
            inline_max_chars: 6000,
        });
        rt.active_handoff_ops.insert(
            String::from("1:10"),
            StatusEntry {
                label: String::from("Waiting for browser verification (a.example)..."),
                style: String::from("yellow"),
            },
        );
        rt.active_handoff_ops.insert(
            String::from("1:20"),
            StatusEntry {
                label: String::from("Waiting for browser verification (b.example)..."),
                style: String::from("yellow"),
            },
        );

        // Cancelling 1:10 while 1:20 still has an active handoff keeps notice (clear_handoff_notice = false).
        let cancel_plan = apply_tool_cancel(&mut rt, "1:1", 0).unwrap();
        assert!(!cancel_plan.clear_handoff_notice);
        assert!(cancel_plan.mark_status_dirty);
        assert_eq!(rt.active_handoff_ops.len(), 1);

        // Terminal cleanup of last remaining handoff 1:20 clears the notice!
        let term_cleanup = apply_terminal_status_cleanup(&mut rt, "1:20");
        assert!(term_cleanup.clear_handoff_notice);
        assert!(term_cleanup.mark_status_dirty);
        assert!(rt.active_handoff_ops.is_empty());

        // Session stopping clears handoff notice AND finalizes detached live download buffers!
        rt.active_handoff_ops.insert(
            String::from("1:30"),
            StatusEntry {
                label: String::from("Waiting for browser verification (c.example)..."),
                style: String::from("yellow"),
            },
        );
        rt.detached_ops.insert(
            String::from("1:30"),
            DetachedOp {
                tool_name: String::from("web_fetch_local"),
                args: parse_json_str(
                    r#"{"url":"https://c.example/file.tar.gz","save_path":"file.tar.gz"}"#,
                )
                .unwrap(),
                invocation_id: String::from("web_1"),
                buffer_id: String::from("buf_deadbe"),
                inline_max_chars: 6000,
            },
        );
        let stop_plan = apply_session_stopping(&mut rt);
        assert!(rt.stopping);
        assert!(rt.detached_ops.is_empty());
        assert!(rt.active_handoff_ops.is_empty());
        assert!(stop_plan.clear_handoff_notice);
        assert!(stop_plan.mark_status_dirty);
        assert_eq!(stop_plan.cancel_op_ids, vec![String::from("1:30")]);
        assert_eq!(stop_plan.finalize_buffers.len(), 1);
        let (buf_id, op_id, inv_id, final_rec) = &stop_plan.finalize_buffers[0];
        assert_eq!(buf_id, "buf_deadbe");
        assert_eq!(op_id, "1:30");
        assert_eq!(inv_id, "web_1");
        assert_eq!(final_rec.status, "cancelled");
        assert_eq!(final_rec.path, "file.tar.gz");
    }

    #[test]
    fn detached_op_label_skips_empty_url_for_browser_act_and_size_bytes_is_u64() {
        let d = DetachedOp {
            tool_name: String::from("browser_act"),
            args: parse_json_str(r#"{"action":"handoff","ref":"","url":"","save_path":""}"#)
                .unwrap(),
            invocation_id: String::from("web_3"),
            buffer_id: String::new(),
            inline_max_chars: 6000,
        };
        assert_eq!(detached_op_label(&d), "browser_act: handoff");

        let d_click = DetachedOp {
            tool_name: String::from("browser_act"),
            args: parse_json_str(r#"{"action":"click","url":"   "}"#).unwrap(),
            invocation_id: String::from("web_4"),
            buffer_id: String::new(),
            inline_max_chars: 6000,
        };
        assert_eq!(detached_op_label(&d_click), "browser_act: click");

        let att = StoredAttachment {
            digest: String::from("0".repeat(64)),
            mime_type: String::from("application/pdf"),
            filename: Some(String::from("big.pdf")),
            size_bytes: 12_345_678,
            source_path: None,
        };
        let meta = att.to_interrupt_meta_json();
        assert_eq!(meta.get("size_bytes").and_then(JsonValue::as_u64), Some(12_345_678));
    }
}
