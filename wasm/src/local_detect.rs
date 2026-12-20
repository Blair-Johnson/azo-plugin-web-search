#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use azo_plugin_sdk::{JsonValue, decode_base64, parse_json, parse_json_str, query_json};

pub const LOCAL_PROVIDERS: &[&str] = &[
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
];

pub const LOCAL_TAGS: &[&str] = &["local", "local-llm", "web-search", "web_search"];

/// Query `l1.llm.config` and return true if the active LLM targets a local endpoint.
/// If no model config is available (e.g. minimal unit-test pipeline), returns true so tools
/// remain testable unless explicitly disabled.
pub fn is_local_model_active() -> bool {
    match query_json("l1.llm.config", &JsonValue::Null) {
        Ok(JsonValue::Null) | Err(_) => true,
        Ok(ref cfg) => is_local_llm_config(cfg),
    }
}

/// Pure classifier over an `l1.llm.config` JSON object.
pub fn is_local_llm_config(cfg: &JsonValue) -> bool {
    let Some(obj) = cfg.as_object() else {
        return true;
    };

    if let Some(target) = obj.get("target").and_then(JsonValue::as_object) {
        for key in ["provider", "api"] {
            if let Some(val) = target.get(key).and_then(JsonValue::as_str) {
                let norm = val.trim().to_ascii_lowercase();
                if LOCAL_PROVIDERS.contains(&norm.as_str()) {
                    return true;
                }
            }
        }
        if let Some(endpoint) = target.get("endpoint").and_then(JsonValue::as_str)
            && let Some(host) = extract_url_host(endpoint)
            && is_local_host(&host)
        {
            return true;
        }
    }

    if let Some(extra_val) = obj.get("extra_json")
        && let Some(extra) = decode_extra_json(extra_val)
        && is_local_extra_config(&extra)
    {
        return true;
    }

    false
}

fn decode_extra_json(v: &JsonValue) -> Option<JsonValue> {
    match v {
        JsonValue::String(s) => parse_json_str(s).ok(),
        JsonValue::Object(m) => {
            if let Some(b64) = m.get("base64").and_then(JsonValue::as_str) {
                let raw = decode_base64(b64).ok()?;
                parse_json(&raw).ok()
            } else {
                Some(JsonValue::Object(m.clone()))
            }
        }
        _ => None,
    }
}

fn is_local_extra_config(extra: &JsonValue) -> bool {
    let Some(obj) = extra.as_object() else {
        return false;
    };
    if obj.get("local").and_then(JsonValue::as_bool) == Some(true) {
        return true;
    }
    if let Some(tags) = obj.get("tags") {
        match tags {
            JsonValue::String(s) => {
                let norm = s.trim().to_ascii_lowercase();
                if LOCAL_TAGS.contains(&norm.as_str()) {
                    return true;
                }
            }
            JsonValue::Array(arr) => {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        let norm = s.trim().to_ascii_lowercase();
                        if LOCAL_TAGS.contains(&norm.as_str()) {
                            return true;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    let mut urls = Vec::new();
    collect_candidate_urls(extra, &mut urls);
    for raw_url in urls {
        if let Some(host) = extract_url_host(&raw_url)
            && is_local_host(&host)
        {
            return true;
        }
    }
    false
}

fn collect_urls_from_obj(v: &JsonValue, out: &mut Vec<String>) {
    let Some(obj) = v.as_object() else {
        return;
    };
    for key in ["base_url", "api_base", "endpoint", "url"] {
        if let Some(s) = obj.get(key).and_then(JsonValue::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
        }
    }
}

fn collect_candidate_urls(model_cfg: &JsonValue, out: &mut Vec<String>) {
    collect_urls_from_obj(model_cfg, out);
    let Some(obj) = model_cfg.as_object() else {
        return;
    };
    for val in obj.values() {
        if val.as_object().is_some() {
            collect_urls_from_obj(val, out);
            for sub_key in ["client", "request"] {
                if let Some(sub) = val.get(sub_key) {
                    collect_urls_from_obj(sub, out);
                }
            }
        }
    }
}

/// Extract host (without port, brackets stripped for IPv6) from an http(s):// URL or host[:port].
pub fn extract_url_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let after_scheme = if let Some((_, rest)) = trimmed.split_once("://") {
        rest
    } else {
        trimmed
    };
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let hostport = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };
    if hostport.is_empty() {
        return None;
    }
    if let Some(rest) = hostport.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        if host.is_empty() {
            None
        } else {
            Some(host.to_string())
        }
    } else if hostport.matches(':').count() == 1 {
        let (h, _) = hostport.split_once(':')?;
        if h.is_empty() {
            None
        } else {
            Some(h.to_string())
        }
    } else {
        Some(hostport.to_string())
    }
}

/// Return true if `hostname` refers to localhost, `.local`, `.lan`, or a loopback/private/link-local IP.
pub fn is_local_host(hostname: &str) -> bool {
    let host = hostname.trim().to_ascii_lowercase();
    let host = host.trim_end_matches('.');
    if host.is_empty() {
        return false;
    }
    if host == "localhost"
        || host == "0.0.0.0"
        || host == "::"
        || host.ends_with(".local")
        || host.ends_with(".lan")
    {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_local_ip(ip);
    }
    false
}

fn is_local_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_private() || ip.is_link_local() || ip.is_unspecified()
}

fn is_local_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    let segs = ip.segments();
    // Unique local fc00::/7 or link-local fe80::/10
    if (segs[0] & 0xfe00) == 0xfc00 || (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_local_ipv4(v4);
    }
    false
}

fn is_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_local_ipv4(v4),
        IpAddr::V6(v6) => is_local_ipv6(v6),
    }
}
