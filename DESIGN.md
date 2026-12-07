# `azo-plugin-web-search` — Architecture & Design

## Goals & Target Workload
This plugin provides web search, fast page reading, and interactive browser control for **local models** in `agent-zoo` that do not have provider-side web search. It is designed as a single-user personal browsing proxy—not a high-concurrency scraper:

- **Zero-config search out of the box** (`ddgs`), with seamless optional **SearXNG** integration behind the same `web_search` tool.
- **Two-tier fetching:** fast TLS-impersonating HTTP (`curl_cffi` + `trafilatura`/`markdownify`) by default, escalating to **Camoufox** (Playwright Firefox) only when a site requires JavaScript rendering, browser cookies, or interactive steps.
- **Headless by default, effortless headed handoff:** Camoufox runs headless against a persistent profile (`user_data_dir`) with a pinned fingerprint config. When a site presents a CAPTCHA or login gate, the sidecar closes headless, pops a visible Camoufox window directly to that URL, waits for the user to finish and close the window, and automatically relaunches headless on the same profile to return the unlocked page inside the same tool call.
- **Local-model-friendly ergonomics:** Enabled by default (`activation = "always"`, optionally switchable to `local_only` or `off`), namespaced as `web_search_local` / `web_fetch_local` so they never collide with provider server-side search tools, minimal flat tool schemas, ARIA snapshots instead of raw DOM, and full extracted page Markdown spilled into `agent-zoo` session buffers with compact inline previews.

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────────┐
│ Host Agent Zoo Runtime (Sans-I/O Pipeline + Host Python Stdlib Only)    │
│                                                                         │
│  plugin/web_search.py                                                   │
│  ├── Tools: web_search_local, web_fetch_local, browser_open,            │
│  │          browser_snapshot, browser_act, browser_close                │
│  ├── Settings (/config): activation, search_mode, searxng_url,          │
│  │          auto_escalate, auto_handoff, allow_private_network, ...     │
│  ├── WebSearchNoticeHandler: turns IoProgress into EmitNotice/SetStatus │
│  └── WebSearchDriver (ThreadPoolDriver, durability="process_bound")     │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │ NDJSON over stdin/stdout (lazy subprocess)
┌───────────────────────────────▼─────────────────────────────────────────┐
│ Private Pixi Workspace Sidecar (.pixi/envs/default/bin/python)          │
│                                                                         │
│  src/azo_web_search/                                                    │
│  ├── worker.py   NDJSON request/progress/response dispatcher + idle reap│
│  ├── search.py   ddgs + SearXNG router (fallback / RRF merge + breaker) │
│  ├── fetch.py    curl_cffi Tier 1 + SSRF guard + trafilatura/markdown   │
│  ├── browser.py  Camoufox persistent profile, fingerprint pinning,      │
│  │               headless <-> headed sequential handoff, ARIA snapshot  │
│  └── security.py URL validation, DNS/IP private-network guard           │
└─────────────────────────────────────────────────────────────────────────┘
```

## Key Design Decisions

### 1. Private Runtime Workspace (`[tool.agent-zoo.plugin.workspace]`)
`camoufox`, `playwright`, `curl_cffi`, `ddgs`, `trafilatura`, and `lxml` live strictly inside this plugin's private Pixi environment—never merged into the host `agent-zoo-plugins` solve. `setup-task = "install"` runs `python -m camoufox fetch` during `azo-plugin install` with atomic rollback on failure. The host plugin (`plugin/web_search.py`) imports only Python stdlib + `agent_utils`/`agent_zoo` and starts the worker subprocess lazily on the first tool call.

### 2. Search Mixing (`ddgs` + Optional SearXNG)
Behind one `web_search` tool:
- When `searxng_url` is unset: runs `ddgs` (`backend="auto"`).
- When `searxng_url` is set:
  - `fallback` (default): queries SearXNG first; on error, timeout, or under-filled results, falls back to or tops up from `ddgs` (deduplicated by canonical URL).
  - `merge`: queries SearXNG and `ddgs` concurrently and combines rankings via Reciprocal Rank Fusion (RRF) with URL canonicalization (`utm_*` stripping, host/slash normalization).
  - `searxng` / `ddgs`: explicit single-backend pins.
- A runtime exponential-backoff circuit breaker cools down unreachable SearXNG instances (e.g., off-VPN) or rate-limited `ddgs` backends so searches fail fast instead of burning timeouts.

### 3. Two-Tier Fetch & Gate Detection
1. **Tier 1 (`curl_cffi`):** Impersonates modern browser TLS/HTTP2 fingerprints at raw HTTP speed. Validates target and redirect URLs against the SSRF/private-network guard before requesting. Extracts clean Markdown via `trafilatura` (falling back to `markdownify` for documentation/table-heavy pages where article extractors over-strip, or raw text for plain-text/JSON).
2. **Tier 2 (`Camoufox`):** Used automatically for domains previously cleared via browser handoff (`preferred_domains`), when `render=True`, or when Tier 1 hits a JS-only SPA shell, empty extraction, or an anti-bot HTTP 403/503.

### 4. Headless <-> Headed Sequential Handoff
Firefox cannot toggle a live headless process into a visible window and locks `user_data_dir` exclusively. Instead:
1. Camoufox runs headless (`headless=True`, `persistent_context=True`) using a persistent `user_data_dir` and a **pinned Camoufox config/fingerprint JSON** saved beside the profile so `cf_clearance` and session cookies stay valid across restarts.
2. When a CAPTCHA, Cloudflare challenge, or login wall is detected and `auto_handoff` is enabled (with an available GUI), the worker emits a progress frame (surfaced in `agent-zoo` as an `EmitNotice` + status banner), closes headless cleanly, and launches Camoufox with `headless=False` on the same profile and URL.
3. The user completes verification or login and closes the browser window. The worker tracks the final navigated URL, waits for Firefox to flush cookies on close, relaunches headless on the same profile, records the domain in `preferred_domains`, and returns the unlocked page in the same tool call.

### 5. Delayed Delivery via Interrupts & Native MIME Attachments
Following the same pattern as `azo-plugin-mcp-client`:
- **Batch-deadline detaching (`on_deadline`):** Every tool overrides `on_deadline` so slow searches, page fetches, or human browser handoffs never get killed by `ToolRunner`'s synchronous batch deadline (`batch_deadline_s`). Instead, the tool call finishes cleanly with a background task notice while the sidecar IO op stays alive.
- **Interrupt delivery (`WebSearchCompletionHandler`):** When a detached op completes or fails, `WebSearchCompletionHandler` formats the result (including buffer spilling), queues `[Web background result: ...]` into `state.pending_interrupts`, and emits `InterruptQueued`.
- **Native MIME attachments (sync & delayed):** Binary responses from `web_fetch` (`image/png`, `image/jpeg`, `image/webp`, `image/gif`, `application/pdf`, `audio/*`) and PNG screenshots from `browser_snapshot(mode="screenshot")` are base64-decoded, magic-byte sniffed/validated against `agent_zoo.features.attachments.validation`, stored in `state.attachment_store`, and linked onto either the synchronous tool-result entry (`link_tool_result`) or the delivered background interrupt user entry (`append_user_entry_links`).

### 6. Local-Model Context Economy & Tool Surface
- **Activation (`web_search.activation`):** Defaults to `always`. Can be switched live in `/config` to `local_only` (detects local LLM endpoints via `resolve_profile`) or `off`.
- **Six focused tools:** `web_search_local`, `web_fetch_local`, `browser_open`, `browser_snapshot`, `browser_act`, `browser_close` (using `*_local` names so they never collide with provider server-side `web_search` / `web_fetch` tools).
- **Buffer spilling:** Pages larger than `inline_max_chars` (default 6,000 chars) are written to an `agent-zoo` scratch buffer (`BufferManager.create_scratch_buffer`), returning a bounded preview and `buffer_id` so the model can `view`/`grep` selectively without overflowing its context window.
- **No `/web` slash commands:** Managed entirely by the agent tools, automatic handoff notices, and `/config` settings.
