#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use azo_plugin_sdk::{
    JsonValue, json_obj, json_str, json_u64, state_get_json, state_put_json,
};

pub const SLICE_DURABLE: &str = "web_search.durable";
pub const SLICE_RUNTIME: &str = "web_search.runtime";

pub const MAX_RECENT_PAGES: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecentPage {
    pub url: String,
    pub title: String,
    pub buffer_id: String,
}

impl RecentPage {
    pub fn to_json(&self) -> JsonValue {
        json_obj([
            ("url", json_str(&self.url)),
            ("title", json_str(&self.title)),
            ("buffer_id", json_str(&self.buffer_id)),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Option<Self> {
        let obj = v.as_object()?;
        Some(Self {
            url: obj
                .get("url")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            title: obj
                .get("title")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            buffer_id: obj.get("buffer_id")?.as_str()?.to_string(),
        })
    }
}

/// Durable history of spilled page buffers (`on_fork: "reset"`, capped at 32).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebSearchDurableState {
    pub v: u32,
    pub recent_pages: Vec<RecentPage>,
}

impl Default for WebSearchDurableState {
    fn default() -> Self {
        Self {
            v: 1,
            recent_pages: Vec::new(),
        }
    }
}

impl WebSearchDurableState {
    pub fn load() -> Self {
        state_get_json(SLICE_DURABLE)
            .map(|v| Self::from_json(&v))
            .unwrap_or_default()
    }

    pub fn save(&self) {
        let _ = state_put_json(SLICE_DURABLE, &self.to_json());
    }

    pub fn push_recent_page(&mut self, url: String, title: String, buffer_id: String) {
        self.recent_pages.push(RecentPage {
            url,
            title,
            buffer_id,
        });
        if self.recent_pages.len() > MAX_RECENT_PAGES {
            let excess = self.recent_pages.len() - MAX_RECENT_PAGES;
            self.recent_pages.drain(0..excess);
        }
    }

    pub fn to_json(&self) -> JsonValue {
        json_obj([
            ("v", json_u64(u64::from(self.v))),
            (
                "recent_pages",
                JsonValue::Array(self.recent_pages.iter().map(RecentPage::to_json).collect()),
            ),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Self {
        let mut st = Self::default();
        let Some(obj) = v.as_object() else {
            return st;
        };
        if let Some(ver) = obj.get("v").and_then(JsonValue::as_u64) {
            st.v = ver as u32;
        }
        if let Some(arr) = obj.get("recent_pages").and_then(JsonValue::as_array) {
            st.recent_pages = arr.iter().filter_map(RecentPage::from_json).collect();
            if st.recent_pages.len() > MAX_RECENT_PAGES {
                let excess = st.recent_pages.len() - MAX_RECENT_PAGES;
                st.recent_pages.drain(0..excess);
            }
        }
        st
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredAttachment {
    pub digest: String,
    pub mime_type: String,
    pub filename: Option<String>,
    pub size_bytes: u64,
    pub source_path: Option<String>,
}

impl StoredAttachment {
    pub fn from_json(v: &JsonValue) -> Option<Self> {
        let obj = v.as_object()?;
        Some(Self {
            digest: obj.get("digest")?.as_str()?.to_string(),
            mime_type: obj.get("mime_type")?.as_str()?.to_string(),
            filename: obj
                .get("filename")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from),
            size_bytes: obj.get("size_bytes").and_then(JsonValue::as_u64).unwrap_or(0),
            source_path: obj
                .get("source_path")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from),
        })
    }

    pub fn to_register_payload(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("digest".into(), json_str(&self.digest));
        map.insert("mime_type".into(), json_str(&self.mime_type));
        if let Some(ref f) = self.filename {
            map.insert("filename".into(), json_str(f));
        }
        map.insert("size_bytes".into(), json_u64(self.size_bytes));
        if let Some(ref sp) = self.source_path {
            map.insert("source_path".into(), json_str(sp));
        }
        JsonValue::Object(map)
    }

    pub fn to_media_part(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("kind".into(), json_str("media"));
        map.insert("mime_type".into(), json_str(&self.mime_type));
        map.insert(
            "source".into(),
            json_obj([
                ("kind", json_str("blob_ref")),
                ("digest", json_str(&self.digest)),
            ]),
        );
        if let Some(ref f) = self.filename {
            map.insert("filename".into(), json_str(f));
        }
        JsonValue::Object(map)
    }

    pub fn to_interrupt_meta_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("digest".into(), json_str(&self.digest));
        map.insert("mime_type".into(), json_str(&self.mime_type));
        if let Some(ref f) = self.filename {
            map.insert("filename".into(), json_str(f));
        }
        map.insert("size_bytes".into(), json_u64(self.size_bytes));
        if let Some(ref sp) = self.source_path {
            map.insert("source_path".into(), json_str(sp));
        }
        JsonValue::Object(map)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownloadProgress {
    pub status: String,
    pub url: String,
    pub path: String,
    pub filename: String,
    pub content_type: String,
    pub bytes_downloaded: u64,
    pub total_bytes: Option<u64>,
    pub speed_bps_x10: u64,
    pub eta_ms: Option<u64>,
    pub error: String,
}

impl Default for DownloadProgress {
    fn default() -> Self {
        Self {
            status: String::from("downloading"),
            url: String::new(),
            path: String::new(),
            filename: String::new(),
            content_type: String::new(),
            bytes_downloaded: 0,
            total_bytes: None,
            speed_bps_x10: 0,
            eta_ms: None,
            error: String::new(),
        }
    }
}

impl DownloadProgress {
    pub fn from_progress_item(v: &JsonValue) -> Self {
        let speed_bps = v.get("speed_bps").and_then(JsonValue::as_f64).unwrap_or(0.0);
        let speed_bps_x10 = if speed_bps > 0.0 && speed_bps.is_finite() {
            (speed_bps * 10.0 + 0.5) as u64
        } else {
            0
        };
        let eta_ms = v
            .get("eta_seconds")
            .and_then(JsonValue::as_f64)
            .filter(|s| *s > 0.0 && s.is_finite())
            .map(|s| (s * 1000.0 + 0.5) as u64);
        Self {
            status: String::from("downloading"),
            url: v
                .get("url")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            path: v
                .get("path")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            filename: v
                .get("filename")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            content_type: v
                .get("content_type")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            bytes_downloaded: v
                .get("bytes_downloaded")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0),
            total_bytes: v.get("total_bytes").and_then(JsonValue::as_u64),
            speed_bps_x10,
            eta_ms,
            error: String::new(),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("status".into(), json_str(&self.status));
        map.insert("url".into(), json_str(&self.url));
        map.insert("path".into(), json_str(&self.path));
        map.insert("filename".into(), json_str(&self.filename));
        map.insert("content_type".into(), json_str(&self.content_type));
        map.insert("bytes_downloaded".into(), json_u64(self.bytes_downloaded));
        if let Some(tb) = self.total_bytes {
            map.insert("total_bytes".into(), json_u64(tb));
        }
        map.insert("speed_bps_x10".into(), json_u64(self.speed_bps_x10));
        if let Some(em) = self.eta_ms {
            map.insert("eta_ms".into(), json_u64(em));
        }
        if !self.error.is_empty() {
            map.insert("error".into(), json_str(&self.error));
        }
        JsonValue::Object(map)
    }

    pub fn from_json(v: &JsonValue) -> Option<Self> {
        let obj = v.as_object()?;
        Some(Self {
            status: obj
                .get("status")
                .and_then(JsonValue::as_str)
                .unwrap_or("downloading")
                .to_string(),
            url: obj
                .get("url")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            path: obj
                .get("path")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            filename: obj
                .get("filename")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            content_type: obj
                .get("content_type")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            bytes_downloaded: obj
                .get("bytes_downloaded")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0),
            total_bytes: obj.get("total_bytes").and_then(JsonValue::as_u64),
            speed_bps_x10: obj
                .get("speed_bps_x10")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0),
            eta_ms: obj.get("eta_ms").and_then(JsonValue::as_u64),
            error: obj
                .get("error")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusEntry {
    pub label: String,
    pub style: String,
}

impl StatusEntry {
    pub fn to_json(&self) -> JsonValue {
        json_obj([
            ("label", json_str(&self.label)),
            ("style", json_str(&self.style)),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Option<Self> {
        let obj = v.as_object()?;
        Some(Self {
            label: obj.get("label")?.as_str()?.to_string(),
            style: obj
                .get("style")
                .and_then(JsonValue::as_str)
                .unwrap_or("cyan")
                .to_string(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveCall {
    pub op_id: String,
    pub timer_op_id: Option<String>,
    pub batch_id: String,
    pub call_id: String,
    pub call_index: usize,
    pub tool_name: String,
    pub args: JsonValue,
    pub inline_max_chars: usize,
}

impl ActiveCall {
    pub fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("op_id".into(), json_str(&self.op_id));
        if let Some(ref t) = self.timer_op_id {
            map.insert("timer_op_id".into(), json_str(t));
        }
        map.insert("batch_id".into(), json_str(&self.batch_id));
        map.insert("call_id".into(), json_str(&self.call_id));
        map.insert("call_index".into(), json_u64(self.call_index as u64));
        map.insert("tool_name".into(), json_str(&self.tool_name));
        map.insert("args".into(), self.args.clone());
        map.insert(
            "inline_max_chars".into(),
            json_u64(self.inline_max_chars as u64),
        );
        JsonValue::Object(map)
    }

    pub fn from_json(v: &JsonValue) -> Option<Self> {
        let obj = v.as_object()?;
        Some(Self {
            op_id: obj.get("op_id")?.as_str()?.to_string(),
            timer_op_id: obj
                .get("timer_op_id")
                .and_then(JsonValue::as_str)
                .map(String::from),
            batch_id: obj.get("batch_id")?.as_str()?.to_string(),
            call_id: obj.get("call_id")?.as_str()?.to_string(),
            call_index: obj.get("call_index")?.as_u64()? as usize,
            tool_name: obj.get("tool_name")?.as_str()?.to_string(),
            args: obj
                .get("args")
                .cloned()
                .unwrap_or_else(|| JsonValue::Object(BTreeMap::new())),
            inline_max_chars: obj
                .get("inline_max_chars")
                .and_then(JsonValue::as_u64)
                .unwrap_or(6000) as usize,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetachedOp {
    pub tool_name: String,
    pub args: JsonValue,
    pub invocation_id: String,
    pub buffer_id: String,
    pub inline_max_chars: usize,
}

impl DetachedOp {
    pub fn to_json(&self) -> JsonValue {
        json_obj([
            ("tool_name", json_str(&self.tool_name)),
            ("args", self.args.clone()),
            ("invocation_id", json_str(&self.invocation_id)),
            ("buffer_id", json_str(&self.buffer_id)),
            ("inline_max_chars", json_u64(self.inline_max_chars as u64)),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Option<Self> {
        let obj = v.as_object()?;
        Some(Self {
            tool_name: obj.get("tool_name")?.as_str()?.to_string(),
            args: obj
                .get("args")
                .cloned()
                .unwrap_or_else(|| JsonValue::Object(BTreeMap::new())),
            invocation_id: obj.get("invocation_id")?.as_str()?.to_string(),
            buffer_id: obj
                .get("buffer_id")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            inline_max_chars: obj
                .get("inline_max_chars")
                .and_then(JsonValue::as_u64)
                .unwrap_or(6000) as usize,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebSearchRuntimeState {
    pub stopping: bool,
    pub invocation_seq: u64,
    pub last_browser_url: String,
    pub active_calls: Vec<ActiveCall>,
    pub detached_ops: BTreeMap<String, DetachedOp>,
    pub inflight_download_progress: BTreeMap<String, DownloadProgress>,
    pub active_handoff_ops: BTreeMap<String, StatusEntry>,
    pub active_download_ops: BTreeMap<String, StatusEntry>,
}

impl Default for WebSearchRuntimeState {
    fn default() -> Self {
        Self {
            stopping: false,
            invocation_seq: 0,
            last_browser_url: String::new(),
            active_calls: Vec::new(),
            detached_ops: BTreeMap::new(),
            inflight_download_progress: BTreeMap::new(),
            active_handoff_ops: BTreeMap::new(),
            active_download_ops: BTreeMap::new(),
        }
    }
}

impl WebSearchRuntimeState {
    pub fn load() -> Self {
        state_get_json(SLICE_RUNTIME)
            .map(|v| Self::from_json(&v))
            .unwrap_or_default()
    }

    pub fn save(&self) {
        let _ = state_put_json(SLICE_RUNTIME, &self.to_json());
    }

    pub fn alloc_invocation_id(&mut self) -> String {
        self.invocation_seq = self.invocation_seq.saturating_add(1);
        format!("web_{}", self.invocation_seq)
    }

    /// Returns the highest-priority active status bar indicator:
    /// handoff ("yellow") takes priority over download ("cyan").
    pub fn active_status(&self) -> Option<&StatusEntry> {
        if let Some(entry) = self.active_handoff_ops.values().next_back() {
            return Some(entry);
        }
        self.active_download_ops.values().next_back()
    }

    pub fn to_json(&self) -> JsonValue {
        let mut det = BTreeMap::new();
        for (k, v) in &self.detached_ops {
            det.insert(k.clone(), v.to_json());
        }
        let mut dl_prog = BTreeMap::new();
        for (k, v) in &self.inflight_download_progress {
            dl_prog.insert(k.clone(), v.to_json());
        }
        let mut handoffs = BTreeMap::new();
        for (k, v) in &self.active_handoff_ops {
            handoffs.insert(k.clone(), v.to_json());
        }
        let mut downloads = BTreeMap::new();
        for (k, v) in &self.active_download_ops {
            downloads.insert(k.clone(), v.to_json());
        }
        json_obj([
            ("stopping", JsonValue::Bool(self.stopping)),
            ("invocation_seq", json_u64(self.invocation_seq)),
            ("last_browser_url", json_str(&self.last_browser_url)),
            (
                "active_calls",
                JsonValue::Array(self.active_calls.iter().map(ActiveCall::to_json).collect()),
            ),
            ("detached_ops", JsonValue::Object(det)),
            ("inflight_download_progress", JsonValue::Object(dl_prog)),
            ("active_handoff_ops", JsonValue::Object(handoffs)),
            ("active_download_ops", JsonValue::Object(downloads)),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Self {
        let mut rt = Self::default();
        let Some(obj) = v.as_object() else {
            return rt;
        };
        rt.stopping = obj
            .get("stopping")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        rt.invocation_seq = obj
            .get("invocation_seq")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);
        rt.last_browser_url = obj
            .get("last_browser_url")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        if let Some(arr) = obj.get("active_calls").and_then(JsonValue::as_array) {
            rt.active_calls = arr.iter().filter_map(ActiveCall::from_json).collect();
        }
        if let Some(det) = obj.get("detached_ops").and_then(JsonValue::as_object) {
            for (k, val) in det {
                if let Some(d) = DetachedOp::from_json(val) {
                    rt.detached_ops.insert(k.clone(), d);
                }
            }
        }
        if let Some(dl) = obj
            .get("inflight_download_progress")
            .and_then(JsonValue::as_object)
        {
            for (k, val) in dl {
                if let Some(p) = DownloadProgress::from_json(val) {
                    rt.inflight_download_progress.insert(k.clone(), p);
                }
            }
        }
        if let Some(hs) = obj.get("active_handoff_ops").and_then(JsonValue::as_object) {
            for (k, val) in hs {
                if let Some(e) = StatusEntry::from_json(val) {
                    rt.active_handoff_ops.insert(k.clone(), e);
                }
            }
        }
        if let Some(ds) = obj
            .get("active_download_ops")
            .and_then(JsonValue::as_object)
        {
            for (k, val) in ds {
                if let Some(e) = StatusEntry::from_json(val) {
                    rt.active_download_ops.insert(k.clone(), e);
                }
            }
        }
        rt
    }
}
