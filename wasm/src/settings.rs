#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use azo_plugin_sdk::{JsonValue, json_i64, json_obj, json_str, json_u64, query_json};

pub const ACTIVATION_CHOICES: &[&str] = &["always", "local_only", "off"];
pub const SEARCH_MODE_CHOICES: &[&str] = &["fallback", "merge", "searxng", "ddgs"];

pub const DEFAULT_ACTIVATION: &str = "always";
pub const DEFAULT_SEARCH_MODE: &str = "fallback";
pub const DEFAULT_SEARXNG_URL: &str = "";
pub const DEFAULT_AUTO_ESCALATE: bool = true;
pub const DEFAULT_AUTO_HANDOFF: bool = true;
pub const DEFAULT_BROWSER_ENABLED: bool = true;
pub const DEFAULT_ALLOW_PRIVATE_NETWORK: bool = false;
pub const DEFAULT_INLINE_MAX_CHARS: i64 = 6000;
pub const MIN_INLINE_MAX_CHARS: i64 = 1000;
pub const MAX_INLINE_MAX_CHARS: i64 = 50000;
pub const DEFAULT_IDLE_SECONDS: i64 = 600;
pub const MIN_IDLE_SECONDS: i64 = 30;
pub const MAX_IDLE_SECONDS: i64 = 86400;
pub const DEFAULT_MAX_DOWNLOAD_MB: i64 = 500;
pub const MIN_MAX_DOWNLOAD_MB: i64 = 0;
pub const MAX_MAX_DOWNLOAD_MB: i64 = 10240;
pub const DEFAULT_DOWNLOAD_DIR: &str = "";
pub const DEFAULT_CALL_WAIT_MS: u64 = 15_000;

pub const KEY_ACTIVATION: &str = "web_search.activation";
pub const KEY_SEARCH_MODE: &str = "web_search.search_mode";
pub const KEY_SEARXNG_URL: &str = "web_search.searxng_url";
pub const KEY_AUTO_ESCALATE: &str = "web_search.auto_escalate";
pub const KEY_AUTO_HANDOFF: &str = "web_search.auto_handoff";
pub const KEY_BROWSER_ENABLED: &str = "web_search.browser_enabled";
pub const KEY_ALLOW_PRIVATE_NETWORK: &str = "web_search.allow_private_network";
pub const KEY_INLINE_MAX_CHARS: &str = "web_search.inline_max_chars";
pub const KEY_IDLE_SECONDS: &str = "web_search.idle_seconds";
pub const KEY_MAX_DOWNLOAD_MB: &str = "web_search.max_download_mb";
pub const KEY_DOWNLOAD_DIR: &str = "web_search.download_dir";
pub const KEY_CALL_WAIT_MS: &str = "web_search.call_wait_ms";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebSearchSettings {
    pub activation: String,
    pub search_mode: String,
    pub searxng_url: String,
    pub auto_escalate: bool,
    pub auto_handoff: bool,
    pub browser_enabled: bool,
    pub allow_private_network: bool,
    pub inline_max_chars: usize,
    pub idle_seconds: i64,
    pub max_download_mb: i64,
    pub download_dir: String,
    pub call_wait_ms: u64,
}

impl Default for WebSearchSettings {
    fn default() -> Self {
        Self {
            activation: String::from(DEFAULT_ACTIVATION),
            search_mode: String::from(DEFAULT_SEARCH_MODE),
            searxng_url: String::from(DEFAULT_SEARXNG_URL),
            auto_escalate: DEFAULT_AUTO_ESCALATE,
            auto_handoff: DEFAULT_AUTO_HANDOFF,
            browser_enabled: DEFAULT_BROWSER_ENABLED,
            allow_private_network: DEFAULT_ALLOW_PRIVATE_NETWORK,
            inline_max_chars: DEFAULT_INLINE_MAX_CHARS as usize,
            idle_seconds: DEFAULT_IDLE_SECONDS,
            max_download_mb: DEFAULT_MAX_DOWNLOAD_MB,
            download_dir: String::from(DEFAULT_DOWNLOAD_DIR),
            call_wait_ms: DEFAULT_CALL_WAIT_MS,
        }
    }
}

impl WebSearchSettings {
    /// Resolve all 12 settings via `l1.config.resolve` with safe validation & defaults.
    pub fn resolve() -> Self {
        let activation_raw = resolve_str(KEY_ACTIVATION, DEFAULT_ACTIVATION)
            .trim()
            .to_string();
        let activation = if ACTIVATION_CHOICES.contains(&activation_raw.as_str()) {
            activation_raw
        } else {
            String::from(DEFAULT_ACTIVATION)
        };

        let search_mode_raw = resolve_str(KEY_SEARCH_MODE, DEFAULT_SEARCH_MODE)
            .trim()
            .to_string();
        let search_mode = if SEARCH_MODE_CHOICES.contains(&search_mode_raw.as_str()) {
            search_mode_raw
        } else {
            String::from(DEFAULT_SEARCH_MODE)
        };

        let searxng_raw = resolve_str(KEY_SEARXNG_URL, DEFAULT_SEARXNG_URL);
        let searxng_url = normalize_searxng_url(&searxng_raw).unwrap_or_default();

        let auto_escalate = resolve_bool(KEY_AUTO_ESCALATE, DEFAULT_AUTO_ESCALATE);
        let auto_handoff = resolve_bool(KEY_AUTO_HANDOFF, DEFAULT_AUTO_HANDOFF);
        let browser_enabled = resolve_bool(KEY_BROWSER_ENABLED, DEFAULT_BROWSER_ENABLED);
        let allow_private_network =
            resolve_bool(KEY_ALLOW_PRIVATE_NETWORK, DEFAULT_ALLOW_PRIVATE_NETWORK);

        let inline_raw = resolve_int(KEY_INLINE_MAX_CHARS, DEFAULT_INLINE_MAX_CHARS);
        let inline_max_chars = if (MIN_INLINE_MAX_CHARS..=MAX_INLINE_MAX_CHARS).contains(&inline_raw)
        {
            inline_raw as usize
        } else {
            DEFAULT_INLINE_MAX_CHARS as usize
        };

        let idle_raw = resolve_int(KEY_IDLE_SECONDS, DEFAULT_IDLE_SECONDS);
        let idle_seconds = if (MIN_IDLE_SECONDS..=MAX_IDLE_SECONDS).contains(&idle_raw) {
            idle_raw
        } else {
            DEFAULT_IDLE_SECONDS
        };

        let dl_raw = resolve_int(KEY_MAX_DOWNLOAD_MB, DEFAULT_MAX_DOWNLOAD_MB);
        let max_download_mb = if (MIN_MAX_DOWNLOAD_MB..=MAX_MAX_DOWNLOAD_MB).contains(&dl_raw) {
            dl_raw
        } else {
            DEFAULT_MAX_DOWNLOAD_MB
        };

        let download_dir = resolve_str(KEY_DOWNLOAD_DIR, DEFAULT_DOWNLOAD_DIR)
            .trim()
            .to_string();

        let wait_raw = resolve_int(KEY_CALL_WAIT_MS, DEFAULT_CALL_WAIT_MS as i64);
        let call_wait_ms = if wait_raw >= 0 {
            wait_raw as u64
        } else {
            DEFAULT_CALL_WAIT_MS
        };

        Self {
            activation,
            search_mode,
            searxng_url,
            auto_escalate,
            auto_handoff,
            browser_enabled,
            allow_private_network,
            inline_max_chars,
            idle_seconds,
            max_download_mb,
            download_dir,
            call_wait_ms,
        }
    }

    /// Encode the config object passed to the Python IPC sidecar `config` parameter.
    pub fn to_sidecar_config_json(&self) -> JsonValue {
        json_obj([
            ("activation", json_str(&self.activation)),
            ("search_mode", json_str(&self.search_mode)),
            ("searxng_url", json_str(&self.searxng_url)),
            ("auto_escalate", JsonValue::Bool(self.auto_escalate)),
            ("auto_handoff", JsonValue::Bool(self.auto_handoff)),
            ("browser_enabled", JsonValue::Bool(self.browser_enabled)),
            (
                "allow_private_network",
                JsonValue::Bool(self.allow_private_network),
            ),
            ("inline_max_chars", json_u64(self.inline_max_chars as u64)),
            ("idle_seconds", json_i64(self.idle_seconds)),
            ("max_download_mb", json_i64(self.max_download_mb)),
            ("download_dir", json_str(&self.download_dir)),
        ])
    }
}

fn resolve_setting_raw(key: &str) -> Option<JsonValue> {
    match query_json("l1.config.resolve", &json_str(key)) {
        Ok(JsonValue::Object(m)) => Some(JsonValue::Object(m)),
        _ => None,
    }
}

fn resolve_str(key: &str, default: &str) -> String {
    if let Some(JsonValue::Object(m)) = resolve_setting_raw(key)
        && m.get("type").and_then(JsonValue::as_str) == Some("str")
        && let Some(s) = m.get("v").and_then(JsonValue::as_str)
    {
        return s.to_string();
    }
    String::from(default)
}

fn resolve_bool(key: &str, default: bool) -> bool {
    if let Some(JsonValue::Object(m)) = resolve_setting_raw(key)
        && m.get("type").and_then(JsonValue::as_str) == Some("bool")
        && let Some(b) = m.get("v").and_then(JsonValue::as_bool)
    {
        return b;
    }
    default
}

fn resolve_int(key: &str, default: i64) -> i64 {
    if let Some(JsonValue::Object(m)) = resolve_setting_raw(key)
        && m.get("type").and_then(JsonValue::as_str) == Some("int")
        && let Some(n) = m.get("v").and_then(JsonValue::as_i64)
    {
        return n;
    }
    default
}

pub fn normalize_searxng_url(raw: &str) -> Result<String, String> {
    let cleaned = raw.trim().trim_end_matches('/');
    if cleaned.is_empty() {
        return Ok(String::new());
    }
    let rest = if let Some(r) = cleaned.strip_prefix("http://") {
        r
    } else if let Some(r) = cleaned.strip_prefix("https://") {
        r
    } else {
        return Err(String::from(
            "SearXNG URL must be an http:// or https:// URL (or empty to disable).",
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.chars().any(char::is_whitespace) {
        return Err(String::from(
            "SearXNG URL must be an http:// or https:// URL (or empty to disable).",
        ));
    }
    Ok(cleaned.to_string())
}

fn setting_str(v: &str) -> JsonValue {
    json_obj([("type", json_str("str")), ("v", json_str(v))])
}

fn setting_bool(v: bool) -> JsonValue {
    json_obj([("type", json_str("bool")), ("v", JsonValue::Bool(v))])
}

fn setting_int(v: i64) -> JsonValue {
    json_obj([("type", json_str("int")), ("v", json_i64(v))])
}

fn spec_item(key: &str, description: &str, default: JsonValue, schema_json: &str) -> JsonValue {
    json_obj([
        ("key", json_str(key)),
        ("description", json_str(description)),
        ("default", default),
        ("allow_global", JsonValue::Bool(true)),
        ("schema_json", json_str(schema_json)),
    ])
}

/// Build `l1.config.specs` response array for all 12 settings.
pub fn build_config_specs() -> JsonValue {
    JsonValue::Array(vec![
        spec_item(
            KEY_ACTIVATION,
            "'always' (default) exposes tools for all models; 'local_only' restricts to local endpoints; 'off' hides tools.",
            setting_str(DEFAULT_ACTIVATION),
            r#"{"type":"string","enum":["always","local_only","off"]}"#,
        ),
        spec_item(
            KEY_SEARCH_MODE,
            "How to combine optional SearXNG with built-in ddgs: 'fallback', 'merge' (RRF), 'searxng', or 'ddgs'.",
            setting_str(DEFAULT_SEARCH_MODE),
            r#"{"type":"string","enum":["fallback","merge","searxng","ddgs"]}"#,
        ),
        spec_item(
            KEY_SEARXNG_URL,
            "Optional self-hosted SearXNG base URL (e.g. http://localhost:8888). Leave empty to use ddgs only.",
            setting_str(DEFAULT_SEARXNG_URL),
            r#"{"type":"string"}"#,
        ),
        spec_item(
            KEY_CALL_WAIT_MS,
            "Milliseconds to wait for a web search or browser tool call before detaching into background (0 waits indefinitely).",
            setting_int(DEFAULT_CALL_WAIT_MS as i64),
            r#"{"type":"integer","minimum":0}"#,
        ),
        spec_item(
            KEY_AUTO_ESCALATE,
            "Automatically retry web_fetch_local in headless Camoufox when fast curl_cffi hits a JS shell or block.",
            setting_bool(DEFAULT_AUTO_ESCALATE),
            r#"{"type":"boolean"}"#,
        ),
        spec_item(
            KEY_AUTO_HANDOFF,
            "When a page requires CAPTCHA or login, pop a visible Camoufox window on the same profile and resume headless once you close it.",
            setting_bool(DEFAULT_AUTO_HANDOFF),
            r#"{"type":"boolean"}"#,
        ),
        spec_item(
            KEY_BROWSER_ENABLED,
            "Expose browser_open, browser_snapshot, browser_act, and browser_close tools.",
            setting_bool(DEFAULT_BROWSER_ENABLED),
            r#"{"type":"boolean"}"#,
        ),
        spec_item(
            KEY_ALLOW_PRIVATE_NETWORK,
            "Permit fetching/browsing localhost and RFC1918 private IP addresses (blocked by default).",
            setting_bool(DEFAULT_ALLOW_PRIVATE_NETWORK),
            r#"{"type":"boolean"}"#,
        ),
        spec_item(
            KEY_INLINE_MAX_CHARS,
            "Pages longer than this are stored in a session buffer with a compact inline preview.",
            setting_int(DEFAULT_INLINE_MAX_CHARS),
            r#"{"type":"integer","minimum":1000,"maximum":50000}"#,
        ),
        spec_item(
            KEY_IDLE_SECONDS,
            "Seconds of inactivity before closing the background Camoufox browser.",
            setting_int(DEFAULT_IDLE_SECONDS),
            r#"{"type":"integer","minimum":30,"maximum":86400}"#,
        ),
        spec_item(
            KEY_MAX_DOWNLOAD_MB,
            "Maximum file size in MB for web_fetch_local(save_path=...) and browser downloads (0 = unlimited).",
            setting_int(DEFAULT_MAX_DOWNLOAD_MB),
            r#"{"type":"integer","minimum":0,"maximum":10240}"#,
        ),
        spec_item(
            KEY_DOWNLOAD_DIR,
            "Default folder for browser-triggered downloads when save_path is omitted (empty = plugin data downloads folder).",
            setting_str(DEFAULT_DOWNLOAD_DIR),
            r#"{"type":"string"}"#,
        ),
    ])
}

/// Validate a `SetSettingReq` payload for `l1.config.validate`. Returns list of error strings.
pub fn validate_setting_req(req: &JsonValue) -> Vec<String> {
    let key = req.get("key").and_then(JsonValue::as_str).unwrap_or("");
    let val = req.get("value");
    // Unsetting (None / Null) is always valid.
    if matches!(val, None | Some(JsonValue::Null)) {
        return Vec::new();
    }
    let Some(JsonValue::Object(m)) = val else {
        return if key.starts_with("web_search.") {
            vec![format!("Invalid setting value for '{key}'.")]
        } else {
            Vec::new()
        };
    };
    let vtype = m.get("type").and_then(JsonValue::as_str).unwrap_or("");
    let inner = m.get("v");

    match key {
        KEY_ACTIVATION => match (vtype, inner.and_then(JsonValue::as_str)) {
            ("str", Some(s)) if ACTIVATION_CHOICES.contains(&s.trim()) => Vec::new(),
            _ => vec![format!(
                "Activation mode must be one of: {}.",
                ACTIVATION_CHOICES.join(", ")
            )],
        },
        KEY_SEARCH_MODE => match (vtype, inner.and_then(JsonValue::as_str)) {
            ("str", Some(s)) if SEARCH_MODE_CHOICES.contains(&s.trim()) => Vec::new(),
            _ => vec![format!(
                "Search mode must be one of: {}.",
                SEARCH_MODE_CHOICES.join(", ")
            )],
        },
        KEY_SEARXNG_URL => match (vtype, inner.and_then(JsonValue::as_str)) {
            ("null", _) => Vec::new(),
            ("str", Some(s)) => match normalize_searxng_url(s) {
                Ok(_) => Vec::new(),
                Err(msg) => vec![msg],
            },
            _ => vec![String::from("SearXNG URL must be a string.")],
        },
        KEY_DOWNLOAD_DIR => match (vtype, inner.and_then(JsonValue::as_str)) {
            ("null", _) | ("str", Some(_)) => Vec::new(),
            _ => vec![String::from("Default browser download folder must be a string.")],
        },
        KEY_AUTO_ESCALATE
        | KEY_AUTO_HANDOFF
        | KEY_BROWSER_ENABLED
        | KEY_ALLOW_PRIVATE_NETWORK => match (vtype, inner.and_then(JsonValue::as_bool)) {
            ("bool", Some(_)) => Vec::new(),
            _ => vec![format!("{key} must be a boolean.")],
        },
        KEY_INLINE_MAX_CHARS => validate_int(
            vtype,
            inner,
            MIN_INLINE_MAX_CHARS,
            MAX_INLINE_MAX_CHARS,
            "Inline preview threshold",
        ),
        KEY_IDLE_SECONDS => validate_int(
            vtype,
            inner,
            MIN_IDLE_SECONDS,
            MAX_IDLE_SECONDS,
            "Idle shutdown",
        ),
        KEY_MAX_DOWNLOAD_MB => validate_int(
            vtype,
            inner,
            MIN_MAX_DOWNLOAD_MB,
            MAX_MAX_DOWNLOAD_MB,
            "Max download size",
        ),
        KEY_CALL_WAIT_MS => match (vtype, inner.and_then(JsonValue::as_i64)) {
            ("int", Some(n)) if n >= 0 => Vec::new(),
            _ => vec![String::from(
                "web_search.call_wait_ms must be a non-negative integer (0 = wait indefinitely).",
            )],
        },
        _ => Vec::new(),
    }
}

fn validate_int(
    vtype: &str,
    inner: Option<&JsonValue>,
    lo: i64,
    hi: i64,
    label: &str,
) -> Vec<String> {
    match (vtype, inner.and_then(JsonValue::as_i64)) {
        ("int", Some(n)) if (lo..=hi).contains(&n) => Vec::new(),
        _ => vec![format!("{label} must be an integer between {lo} and {hi}.")],
    }
}

#[allow(clippy::too_many_arguments)]
fn ui_row(
    key: &str,
    group: &str,
    label: &str,
    help: &str,
    kind: &str,
    choices: &[&str],
    min: Option<i64>,
    max: Option<i64>,
    zero_label: Option<&str>,
    order_hint: i64,
) -> JsonValue {
    let mut map = BTreeMap::new();
    map.insert("wire_key".into(), json_str(key));
    map.insert("setting_key".into(), json_str(key));
    map.insert("group".into(), json_str(group));
    map.insert("label".into(), json_str(label));
    map.insert("help".into(), json_str(help));
    map.insert("kind".into(), json_str(kind));
    map.insert("writable".into(), JsonValue::Bool(true));
    map.insert("apply".into(), json_str("live"));
    map.insert(
        "choices".into(),
        JsonValue::Array(choices.iter().map(|s| json_str(*s)).collect()),
    );
    if let Some(mn) = min {
        map.insert("min".into(), json_i64(mn));
    }
    if let Some(mx) = max {
        map.insert("max".into(), json_i64(mx));
    }
    map.insert("value_labels".into(), JsonValue::Object(BTreeMap::new()));
    if let Some(zl) = zero_label {
        map.insert("zero_label".into(), json_str(zl));
    }
    map.insert("persist_global".into(), JsonValue::Bool(true));
    map.insert("order_hint".into(), json_i64(order_hint));
    JsonValue::Object(map)
}

/// Build `l3.frontend.plugin_settings.ui_meta` rows matching all 12 settings.
pub fn build_setting_ui_meta() -> JsonValue {
    JsonValue::Array(vec![
        ui_row(
            KEY_ACTIVATION,
            "Web Search",
            "Activation mode",
            "'always' (default) exposes tools for all models; 'local_only' restricts to local endpoints; 'off' hides tools.",
            "choice",
            ACTIVATION_CHOICES,
            None,
            None,
            None,
            10,
        ),
        ui_row(
            KEY_SEARCH_MODE,
            "Web Search",
            "Search backend mode",
            "How to combine optional SearXNG with built-in ddgs: 'fallback', 'merge' (RRF), 'searxng', or 'ddgs'.",
            "choice",
            SEARCH_MODE_CHOICES,
            None,
            None,
            None,
            11,
        ),
        ui_row(
            KEY_SEARXNG_URL,
            "Web Search",
            "SearXNG server URL",
            "Optional self-hosted SearXNG base URL (e.g. http://localhost:8888). Leave empty to use ddgs only.",
            "text",
            &[],
            None,
            None,
            None,
            12,
        ),
        ui_row(
            KEY_CALL_WAIT_MS,
            "Web Search",
            "Tool call wait timeout (ms)",
            "Milliseconds to wait before detaching a web search or browser call into background (0 waits indefinitely).",
            "int",
            &[],
            Some(0),
            None,
            Some("Wait indefinitely"),
            13,
        ),
        ui_row(
            KEY_AUTO_ESCALATE,
            "Web Search / Browser",
            "Auto-escalate fetch to Camoufox",
            "Automatically retry web_fetch_local in headless Camoufox when fast curl_cffi hits a JS shell or block.",
            "bool",
            &[],
            None,
            None,
            None,
            20,
        ),
        ui_row(
            KEY_AUTO_HANDOFF,
            "Web Search / Browser",
            "Auto-open visible browser on gates",
            "When a page requires CAPTCHA or login, pop a visible Camoufox window on the same profile and resume headless once you close it.",
            "bool",
            &[],
            None,
            None,
            None,
            21,
        ),
        ui_row(
            KEY_BROWSER_ENABLED,
            "Web Search / Browser",
            "Enable interactive browser tools",
            "Expose browser_open, browser_snapshot, browser_act, and browser_close tools.",
            "bool",
            &[],
            None,
            None,
            None,
            22,
        ),
        ui_row(
            KEY_IDLE_SECONDS,
            "Web Search / Browser",
            "Browser idle shutdown (s)",
            "Seconds of inactivity before closing the background Camoufox browser.",
            "int",
            &[],
            Some(MIN_IDLE_SECONDS),
            Some(MAX_IDLE_SECONDS),
            None,
            23,
        ),
        ui_row(
            KEY_DOWNLOAD_DIR,
            "Web Search / Browser",
            "Default browser download folder",
            "Default folder for browser-triggered downloads when save_path is omitted (empty = plugin data downloads folder).",
            "text",
            &[],
            None,
            None,
            None,
            24,
        ),
        ui_row(
            KEY_ALLOW_PRIVATE_NETWORK,
            "Web Search / Safety",
            "Allow localhost / private network URLs",
            "Permit fetching/browsing localhost and RFC1918 private IP addresses (blocked by default).",
            "bool",
            &[],
            None,
            None,
            None,
            30,
        ),
        ui_row(
            KEY_MAX_DOWNLOAD_MB,
            "Web Search / Safety",
            "Max download size (MB)",
            "Maximum file size in MB for web_fetch_local(save_path=...) and browser downloads (0 = unlimited).",
            "int",
            &[],
            Some(MIN_MAX_DOWNLOAD_MB),
            Some(MAX_MAX_DOWNLOAD_MB),
            Some("Unlimited"),
            31,
        ),
        ui_row(
            KEY_INLINE_MAX_CHARS,
            "Web Search / Context",
            "Inline preview threshold (chars)",
            "Pages longer than this are stored in a session buffer with a compact inline preview.",
            "int",
            &[],
            Some(MIN_INLINE_MAX_CHARS),
            Some(MAX_INLINE_MAX_CHARS),
            None,
            40,
        ),
    ])
}
