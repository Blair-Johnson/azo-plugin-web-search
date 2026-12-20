#![forbid(unsafe_code)]

use azo_plugin_sdk::{JsonValue, UniqueId};

use crate::state::{DownloadProgress, StoredAttachment};

/// Pure-Rust SHA-256 returning 64 lowercase hex characters (zero external deps).
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for word in h {
        for shift in (0..8).rev() {
            out.push(HEX[((word >> (shift * 4)) & 0xf) as usize] as char);
        }
    }
    out
}

/// Deterministic buffer ID derivation matching `azo_buffers::derive_buffer_id`.
pub fn derive_buffer_id_with(
    uid: UniqueId,
    session_id: &str,
    exists: impl Fn(&str) -> bool,
) -> String {
    for salt in 0u32..1024 {
        let seed = format!("buf:{session_id}:{}:{}:{salt}", uid.generation, uid.seq);
        let hex = sha256_hex(seed.as_bytes());
        let cand = format!("buf_{}", &hex[..6]);
        if !exists(&cand) {
            return cand;
        }
    }
    let mut salt: u32 = 1024;
    loop {
        let seed = format!("buf:{session_id}:{}:{}:{salt}", uid.generation, uid.seq);
        let hex = sha256_hex(seed.as_bytes());
        let cand = format!("buf_{}", &hex[..12]);
        if !exists(&cand) {
            return cand;
        }
        salt = salt.wrapping_add(1);
    }
}

/// Format an unsigned integer with comma thousands separators (`12345` -> `"12,345"`).
pub fn format_commas(n: u64) -> String {
    let digits = n.to_string();
    let bytes = digits.as_bytes();
    let len = bytes.len();
    if len <= 3 {
        return digits;
    }
    let mut out = String::with_capacity(len + (len - 1) / 3);
    for (idx, &b) in bytes.iter().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

/// Ensure opening backtick fences follow a blank line so Markdown renderers preserve block order.
pub fn ensure_blank_line_before_fences(text: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let mut in_fence = false;
    for line in text.lines() {
        let stripped = line.trim_start();
        let is_fence = stripped.starts_with("```");
        if is_fence && !in_fence && out.last().is_some_and(|prev| !prev.trim().is_empty()) {
            out.push("");
        }
        out.push(line);
        if is_fence {
            in_fence = !in_fence;
        }
    }
    out.join("\n")
}

pub fn format_title_url_line(title: &str, url: &str, status: Option<i64>) -> String {
    let clean_title = title.trim();
    let clean_url = url.trim();
    let mut base = if !clean_title.is_empty() && !clean_url.is_empty() && clean_title != clean_url {
        format!("{clean_title} — {clean_url}")
    } else if !clean_title.is_empty() {
        clean_title.to_string()
    } else if !clean_url.is_empty() {
        clean_url.to_string()
    } else {
        String::from("(page)")
    };
    if let Some(st) = status
        && st != 200
    {
        base.push_str(&format!(" (HTTP {st})"));
    }
    base
}

pub fn format_bytes(num_bytes: Option<u64>) -> String {
    let Some(n) = num_bytes else {
        return String::from("?");
    };
    format_bytes_f64(n as f64)
}

pub fn format_bytes_f64(num_bytes: f64) -> String {
    let mut size = if num_bytes.is_finite() && num_bytes > 0.0 {
        num_bytes
    } else {
        0.0
    };
    for unit in ["B", "KiB", "MiB", "GiB", "TiB"] {
        if size < 1024.0 || unit == "TiB" {
            return if unit == "B" {
                format!("{} {unit}", size as u64)
            } else {
                format!("{size:.1} {unit}")
            };
        }
        size /= 1024.0;
    }
    format!("{size:.1} TiB")
}

pub fn format_duration_ms(ms: Option<u64>) -> String {
    let Some(v) = ms else {
        return String::new();
    };
    let secs = (v + 500) / 1000;
    if secs < 60 {
        return format!("{secs}s");
    }
    let mins = secs / 60;
    let rem = secs % 60;
    if mins < 60 {
        return format!("{mins}m {rem}s");
    }
    let hrs = mins / 60;
    let rem_m = mins % 60;
    format!("{hrs}h {rem_m}m")
}

fn path_basename(raw: &str) -> &str {
    let trimmed = raw.trim().trim_end_matches(['/', '\\']);
    trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim()
}

fn url_basename(raw: &str) -> &str {
    let without_query = raw.split(['?', '#']).next().unwrap_or("");
    let path_part = match without_query.split_once("://") {
        Some((_, rest)) => match rest.find('/') {
            Some(idx) => &rest[idx + 1..],
            None => "",
        },
        None => without_query,
    };
    path_part.rsplit('/').next().unwrap_or("").trim()
}

pub fn format_download_status_bar(rec: &DownloadProgress) -> String {
    let mut label = rec.filename.trim();
    if label.is_empty() && !rec.path.trim().is_empty() {
        label = path_basename(&rec.path);
    }
    if label.is_empty() {
        label = url_basename(&rec.url);
    }
    if label.is_empty() {
        label = "file";
    }
    let mut parts = Vec::new();
    if let Some(total) = rec.total_bytes
        && total > 0
    {
        let pct = ((rec.bytes_downloaded as u128 * 100) / total as u128).min(100) as u64;
        parts.push(format!(
            "{pct}% ({} / {})",
            format_bytes(Some(rec.bytes_downloaded)),
            format_bytes(Some(total))
        ));
    } else {
        parts.push(format_bytes(Some(rec.bytes_downloaded)));
    }
    if rec.speed_bps_x10 > 0 {
        let speed = (rec.speed_bps_x10 as f64) / 10.0;
        parts.push(format!("{}/s", format_bytes_f64(speed)));
    }
    let eta_str = format_duration_ms(rec.eta_ms);
    if !eta_str.is_empty() {
        parts.push(format!("~{eta_str} left"));
    }
    format!("Downloading {label} — {}", parts.join(", "))
}

pub fn render_download_progress_buffer(rec: &DownloadProgress) -> String {
    let status = if rec.status.is_empty() {
        "downloading"
    } else {
        rec.status.as_str()
    };
    let target = if !rec.path.is_empty() {
        rec.path.as_str()
    } else {
        rec.filename.as_str()
    };
    let mut lines = vec![format!("status: {status}")];
    if !target.is_empty() {
        lines.push(format!("path: {target}"));
    }
    if !rec.url.is_empty() {
        lines.push(format!("url: {}", rec.url));
    }
    if !rec.content_type.trim().is_empty() {
        lines.push(format!("content_type: {}", rec.content_type.trim()));
    }

    if status == "downloading" {
        if let Some(total) = rec.total_bytes
            && total > 0
        {
            let pct = ((rec.bytes_downloaded as u128 * 100) / total as u128).min(100) as u64;
            lines.push(format!(
                "progress: {pct}% ({} / {})",
                format_bytes(Some(rec.bytes_downloaded)),
                format_bytes(Some(total))
            ));
        } else {
            lines.push(format!(
                "progress: {}",
                format_bytes(Some(rec.bytes_downloaded))
            ));
        }
        if rec.speed_bps_x10 > 0 {
            let speed = (rec.speed_bps_x10 as f64) / 10.0;
            lines.push(format!("speed: {}/s", format_bytes_f64(speed)));
        }
        let eta_str = format_duration_ms(rec.eta_ms);
        if !eta_str.is_empty() {
            lines.push(format!("eta: ~{eta_str}"));
        }
    } else if status == "completed" {
        lines.push(format!("size: {}", format_bytes(Some(rec.bytes_downloaded))));
    } else if !rec.error.trim().is_empty() {
        lines.push(format!("error: {}", rec.error.trim()));
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

pub fn format_detach_message(invocation_id: &str, buffer_id: &str) -> String {
    let base = format!("Running in background (auto-notifies on completion) | id={invocation_id}");
    if buffer_id.is_empty() {
        base
    } else {
        format!("{base} | buffer={buffer_id}")
    }
}

pub fn format_interrupt_message(
    tool_name: &str,
    invocation_id: &str,
    body: &str,
    kind: &str,
) -> String {
    let tool = if tool_name.is_empty() {
        "web"
    } else {
        tool_name
    };
    let inv = invocation_id.trim();
    let prefix = if inv.is_empty() {
        format!("[{tool}]")
    } else {
        format!("[{tool} | {inv}]")
    };
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return if kind == "completed" {
            prefix
        } else {
            format!("{prefix} ({kind})")
        };
    }
    match trimmed.split_once('\n') {
        None => format!("{prefix} {trimmed}"),
        Some((first_line, rest)) => {
            let headline = format!("{prefix} {first_line}");
            let rest_trimmed = rest.trim_start_matches('\n');
            if rest_trimmed.trim().is_empty() {
                headline
            } else {
                ensure_blank_line_before_fences(&format!("{headline}\n{rest_trimmed}"))
            }
        }
    }
}

pub fn format_search_results(payload: &JsonValue) -> String {
    let results = payload
        .get("results")
        .and_then(JsonValue::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let warnings = payload
        .get("warnings")
        .and_then(JsonValue::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let query = payload
        .get("query")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .trim();

    let count_label = if results.is_empty() {
        String::from("no results")
    } else if results.len() == 1 {
        String::from("1 result")
    } else {
        format!("{} results", results.len())
    };
    let mut lines = vec![format!("Search: {query} ({count_label})")];
    if !warnings.is_empty() {
        let joined: Vec<String> = warnings
            .iter()
            .map(|w| match w {
                JsonValue::String(s) => s.clone(),
                other => other.to_string(),
            })
            .collect();
        lines.push(format!("Warning: {}", joined.join("; ")));
    }
    if results.is_empty() {
        return lines.join("\n");
    }
    lines.push(String::new());
    for (idx, item) in results.iter().enumerate() {
        let title = item
            .get("title")
            .and_then(JsonValue::as_str)
            .unwrap_or("(untitled)")
            .trim();
        let title = if title.is_empty() { "(untitled)" } else { title };
        let url = item
            .get("url")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .trim();
        let snippet = item
            .get("snippet")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .trim();
        lines.push(format!("{}. {title}", idx + 1));
        if !url.is_empty() {
            lines.push(format!("   {url}"));
        }
        if !snippet.is_empty() {
            lines.push(format!("   {snippet}"));
        }
    }
    lines.join("\n")
}

pub fn handoff_note(payload: &JsonValue) -> &'static str {
    if payload.get("handoff_used").and_then(JsonValue::as_bool) != Some(true) {
        return "";
    }
    let reason = payload
        .get("handoff_reason")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let kept_open = payload
        .get("window_kept_open")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    match (reason == "verification", kept_open) {
        (true, true) => {
            "Verification complete — visible browser window remains open for collaboration (close anytime to return to headless)."
        }
        (false, true) => {
            "Visible browser window is open for live collaboration (user can interact directly or close it anytime to return to headless)."
        }
        (true, false) => "User completed verification in a visible browser window.",
        (false, false) => "User completed interaction in a visible browser window.",
    }
}

fn take_chars(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((byte_idx, _)) => &s[..byte_idx],
        None => s,
    }
}

/// Format inline content or spill full content into a scratch buffer if longer than `inline_max_chars`.
///
/// `create_scratch_buf(full_doc, source_label)` returns `Some(buf_id)` when a scratch buffer was
/// created and recorded, or `None` if buffers are unavailable.
///
/// Returns `(formatted_text, optional_buffer_id)`.
#[allow(clippy::too_many_arguments)]
pub fn spill_or_inline(
    headline: &str,
    url: &str,
    content: &str,
    meta_lines: &[&str],
    inline_max_chars: usize,
    label: &str,
    create_scratch_buf: impl FnOnce(&str, &str) -> Option<String>,
) -> (String, Option<String>) {
    let cleaned = content.trim();
    let mut header_parts: Vec<String> = vec![headline.to_string()];
    for m in meta_lines {
        if !m.is_empty() {
            header_parts.push((*m).to_string());
        }
    }
    if cleaned.is_empty() {
        return (header_parts.join("\n"), None);
    }

    let char_count = cleaned.chars().count();
    if char_count <= inline_max_chars {
        let joined = format!("{}\n\n{cleaned}", header_parts.join("\n"));
        return (ensure_blank_line_before_fences(&joined), None);
    }

    let full_doc = format!("{}\n\n{cleaned}\n", header_parts.join("\n"));
    let source_label = if !url.is_empty() {
        format!("web://{url}")
    } else {
        format!("web://{label}")
    };
    if let Some(buf_id) = create_scratch_buf(&full_doc, &source_label) {
        let preview_budget = (inline_max_chars / 2).clamp(1200, 3000);
        let preview = take_chars(cleaned, preview_budget).trim_end();
        header_parts.push(format!(
            "Saved in buffer {buf_id} ({} chars; use view/grep on '{buf_id}' for the full page).",
            format_commas(char_count as u64)
        ));
        let text = format!(
            "{}\n\n{preview}\n\n[Truncated — full text in buffer {buf_id}]",
            header_parts.join("\n")
        );
        return (ensure_blank_line_before_fences(&text), Some(buf_id));
    }

    let preview = take_chars(cleaned, inline_max_chars).trim_end();
    header_parts.push(format!(
        "Truncated to {} of {} chars.",
        format_commas(inline_max_chars as u64),
        format_commas(char_count as u64)
    ));
    let text = format!("{}\n\n{preview}", header_parts.join("\n"));
    (ensure_blank_line_before_fences(&text), None)
}

pub struct FormattedPayload {
    pub text: String,
    pub attachments: Vec<StoredAttachment>,
    pub spilled_buffer_id: Option<String>,
    pub updated_browser_url: Option<String>,
}

pub fn parse_payload_attachments(payload: &JsonValue) -> (Vec<StoredAttachment>, Vec<String>) {
    let atts = payload
        .get("attachments")
        .and_then(JsonValue::as_array)
        .map(|arr| arr.iter().filter_map(StoredAttachment::from_json).collect())
        .unwrap_or_default();
    let notes = payload
        .get("attachment_notes")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    (atts, notes)
}

fn append_notes(text: String, notes: &[String]) -> String {
    if notes.is_empty() {
        text
    } else {
        format!("{text}\n{}", notes.join("\n"))
    }
}

/// Format any sidecar result payload into tool/interrupt text + stored attachments + optional buffer ID.
#[allow(clippy::too_many_arguments)]
pub fn format_tool_payload(
    tool_name: &str,
    args: &JsonValue,
    payload: &JsonValue,
    inline_max_chars: usize,
    last_browser_url: &str,
    create_scratch_buf: impl FnOnce(&str, &str, &str, &str) -> Option<String>,
) -> FormattedPayload {
    let (attachments, att_notes) = parse_payload_attachments(payload);

    match tool_name {
        "web_search_local" | "web_search" => FormattedPayload {
            text: append_notes(format_search_results(payload), &att_notes),
            attachments,
            spilled_buffer_id: None,
            updated_browser_url: None,
        },
        "web_fetch_local" | "web_fetch" => {
            let target = args.get("url").and_then(JsonValue::as_str).unwrap_or("");
            let final_url = payload
                .get("url")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(target);
            let title = payload.get("title").and_then(JsonValue::as_str).unwrap_or("");
            let status = payload.get("status").and_then(JsonValue::as_i64);

            if payload.get("blocked").and_then(JsonValue::as_bool) == Some(true) {
                let reason = payload
                    .get("block_reason")
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Site requires human verification or login.");
                return FormattedPayload {
                    text: format!("Blocked: {final_url}\n{reason}"),
                    attachments: Vec::new(),
                    spilled_buffer_id: None,
                    updated_browser_url: None,
                };
            }

            let saved_to_disk =
                payload.get("saved_to_disk").and_then(JsonValue::as_bool) == Some(true);
            let saved_path = payload
                .get("path")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            if saved_to_disk || !saved_path.is_empty() {
                let size_bytes = payload
                    .get("bytes_written")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0);
                let mime = payload
                    .get("content_type")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .trim();
                let details = if mime.is_empty() {
                    format_bytes(Some(size_bytes))
                } else {
                    format!("{}, {mime}", format_bytes(Some(size_bytes)))
                };
                let mut lines = vec![format!("Saved: {saved_path} ({details}) — {final_url}")];
                let hn = handoff_note(payload);
                if !hn.is_empty() {
                    lines.push(hn.to_string());
                }
                return FormattedPayload {
                    text: append_notes(lines.join("\n"), &att_notes),
                    attachments: Vec::new(),
                    spilled_buffer_id: None,
                    updated_browser_url: None,
                };
            }

            if !attachments.is_empty() {
                let desc: Vec<String> = attachments
                    .iter()
                    .map(|a| {
                        let name = a.filename.as_deref().unwrap_or("attachment");
                        format!(
                            "{name} ({}, {} bytes)",
                            a.mime_type,
                            format_commas(a.size_bytes)
                        )
                    })
                    .collect();
                let joined = desc.join(", ");
                let mut line = if final_url.is_empty() {
                    joined
                } else {
                    format!("{joined} — {final_url}")
                };
                if let Some(st) = status
                    && st != 200
                {
                    line.push_str(&format!(" (HTTP {st})"));
                }
                return FormattedPayload {
                    text: append_notes(line, &att_notes),
                    attachments,
                    spilled_buffer_id: None,
                    updated_browser_url: None,
                };
            }

            let headline = format_title_url_line(title, final_url, status);
            let hn = handoff_note(payload);
            let meta_lines: Vec<&str> = if hn.is_empty() { Vec::new() } else { vec![hn] };
            let content = payload
                .get("content")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let (text, buf_id) = spill_or_inline(
                &headline,
                final_url,
                content,
                &meta_lines,
                inline_max_chars,
                "fetch",
                |doc, source_label| create_scratch_buf(doc, source_label, final_url, title),
            );
            FormattedPayload {
                text: append_notes(text, &att_notes),
                attachments,
                spilled_buffer_id: buf_id,
                updated_browser_url: None,
            }
        }
        "browser_open" => {
            let target = args.get("url").and_then(JsonValue::as_str).unwrap_or("");
            let current_url = payload
                .get("url")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(target);
            let title = payload.get("title").and_then(JsonValue::as_str).unwrap_or("");

            if payload.get("blocked").and_then(JsonValue::as_bool) == Some(true) {
                let reason = payload
                    .get("block_reason")
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Verification required.");
                return FormattedPayload {
                    text: format!("Blocked: {current_url}\n{reason}"),
                    attachments: Vec::new(),
                    spilled_buffer_id: None,
                    updated_browser_url: Some(current_url.to_string()),
                };
            }

            if let Some(dl) = payload.get("download").and_then(JsonValue::as_object)
                && let Some(dl_path) = dl
                    .get("path")
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.is_empty())
            {
                let dl_size = dl
                    .get("bytes_written")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0);
                let dl_url = dl
                    .get("url")
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(current_url);
                return FormattedPayload {
                    text: append_notes(
                        format!(
                            "Downloaded: {dl_path} ({}) — {dl_url}",
                            format_bytes(Some(dl_size))
                        ),
                        &att_notes,
                    ),
                    attachments: Vec::new(),
                    spilled_buffer_id: None,
                    updated_browser_url: Some(current_url.to_string()),
                };
            }

            let mut meta_lines = Vec::new();
            let hn = handoff_note(payload);
            if !hn.is_empty() {
                meta_lines.push(hn);
            }
            if payload
                .get("post_result_preserved")
                .and_then(JsonValue::as_bool)
                == Some(true)
            {
                meta_lines.push("Captured from the submitted page in the visible window (read-only; call browser_snapshot() to view the headless tab).");
            }
            let snapshot = payload
                .get("snapshot")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let headline = format_title_url_line(title, current_url, None);
            let (text, buf_id) = spill_or_inline(
                &headline,
                current_url,
                snapshot,
                &meta_lines,
                inline_max_chars,
                "browser",
                |doc, source_label| create_scratch_buf(doc, source_label, current_url, title),
            );
            FormattedPayload {
                text: append_notes(text, &att_notes),
                attachments,
                spilled_buffer_id: buf_id,
                updated_browser_url: Some(current_url.to_string()),
            }
        }
        "browser_snapshot" => {
            let mode = args
                .get("mode")
                .and_then(JsonValue::as_str)
                .unwrap_or("aria")
                .trim()
                .to_ascii_lowercase();
            let url = payload.get("url").and_then(JsonValue::as_str).unwrap_or("");
            let title = payload.get("title").and_then(JsonValue::as_str).unwrap_or("");

            if mode == "screenshot"
                && let Some(att) = attachments.first()
            {
                let base = format_title_url_line(title, url, None);
                return FormattedPayload {
                    text: append_notes(
                        format!(
                            "Screenshot: {base} ({}, {} bytes)",
                            att.mime_type,
                            format_commas(att.size_bytes)
                        ),
                        &att_notes,
                    ),
                    attachments,
                    spilled_buffer_id: None,
                    updated_browser_url: None,
                };
            }

            let content = payload
                .get("content")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let headline = format_title_url_line(title, url, None);
            let label = format!("browser-{mode}");
            let (text, buf_id) = spill_or_inline(
                &headline,
                url,
                content,
                &[],
                inline_max_chars,
                &label,
                |doc, source_label| create_scratch_buf(doc, source_label, url, title),
            );
            FormattedPayload {
                text: append_notes(text, &att_notes),
                attachments,
                spilled_buffer_id: buf_id,
                updated_browser_url: None,
            }
        }
        "browser_act" => {
            let current_url = payload
                .get("url")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(last_browser_url);
            let title = payload.get("title").and_then(JsonValue::as_str).unwrap_or("");

            if payload.get("blocked").and_then(JsonValue::as_bool) == Some(true) {
                let reason = payload
                    .get("block_reason")
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Verification required.");
                return FormattedPayload {
                    text: format!("Blocked: {current_url}\n{reason}"),
                    attachments: Vec::new(),
                    spilled_buffer_id: None,
                    updated_browser_url: Some(current_url.to_string()),
                };
            }

            let snapshot = payload
                .get("snapshot")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let dl_opt = payload.get("download").and_then(JsonValue::as_object);
            if let Some(dl) = dl_opt
                && let Some(dl_path) = dl
                    .get("path")
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.is_empty())
                && snapshot.trim().is_empty()
            {
                let dl_size = dl
                    .get("bytes_written")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0);
                let dl_url = dl
                    .get("url")
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(current_url);
                return FormattedPayload {
                    text: append_notes(
                        format!(
                            "Downloaded: {dl_path} ({}) — {dl_url}",
                            format_bytes(Some(dl_size))
                        ),
                        &att_notes,
                    ),
                    attachments: Vec::new(),
                    spilled_buffer_id: None,
                    updated_browser_url: Some(current_url.to_string()),
                };
            }

            let mut owned_meta: Vec<String> = Vec::new();
            if let Some(dl) = dl_opt
                && let Some(dl_path) = dl
                    .get("path")
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.is_empty())
            {
                let dl_size = dl
                    .get("bytes_written")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0);
                owned_meta.push(format!(
                    "Downloaded: {dl_path} ({})",
                    format_bytes(Some(dl_size))
                ));
            }
            let hn = handoff_note(payload);
            if !hn.is_empty() {
                owned_meta.push(hn.to_string());
            }
            if payload
                .get("post_result_preserved")
                .and_then(JsonValue::as_bool)
                == Some(true)
            {
                owned_meta.push(String::from("Captured from the submitted page in the visible window (read-only; call browser_snapshot() to view the headless tab)."));
            }
            let meta_refs: Vec<&str> = owned_meta.iter().map(String::as_str).collect();
            let headline = format_title_url_line(title, current_url, None);
            let (text, buf_id) = spill_or_inline(
                &headline,
                current_url,
                snapshot,
                &meta_refs,
                inline_max_chars,
                "browser-act",
                |doc, source_label| create_scratch_buf(doc, source_label, current_url, title),
            );
            FormattedPayload {
                text: append_notes(text, &att_notes),
                attachments,
                spilled_buffer_id: buf_id,
                updated_browser_url: Some(current_url.to_string()),
            }
        }
        "browser_close" => {
            let msg = payload
                .get("message")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("Browser closed.");
            FormattedPayload {
                text: append_notes(msg.to_string(), &att_notes),
                attachments,
                spilled_buffer_id: None,
                updated_browser_url: Some(String::new()),
            }
        }
        _ => FormattedPayload {
            text: append_notes(payload.to_string(), &att_notes),
            attachments,
            spilled_buffer_id: None,
            updated_browser_url: None,
        },
    }
}
