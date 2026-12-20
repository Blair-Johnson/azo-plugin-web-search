# azo-plugin-web-search

Web search, fast stealth HTTP fetching (`curl_cffi`), and Camoufox interactive browsing for `azo-rs` (Agent Zoo).

## Architecture
- **Rust/WASM Sans-I/O plugin (`wasm/`, compiled to `web_search.wasm`):** Implements the `azo_v1` guest ABI with zero external dependencies (`azo-plugin-sdk` only), registering all 6 tools, 12 `/config` settings, `local_only` model gating, detach timers, session buffer spilling, live download progress buffers, native binary media attachments, status bar indicators, notices, and interrupt formatting.
- **Python IPC Driver v1 sidecar (`src/azo_web_search/ipc_driver.py`, launched via `scripts/run-driver.sh`):** Speaks NDJSON JSON-RPC 2.0 over stdio and delegates to the battle-tested `SidecarService` (`ddgs`, optional `SearXNG`, `curl_cffi`, `trafilatura`, `markdownify`, `Camoufox` with headed/headless handoff, SSRF guard, and atomic `.part` downloads), ingesting binary attachments directly into the host blob store via `driver/blob_put`.

## Highlights
- **Zero-config search + optional SearXNG:** Ships `ddgs` out of the box and mixes an optional self-hosted SearXNG server behind `web_search_local` (`fallback` or RRF `merge` + circuit breaker).
- **Two-tier fetching:** `web_fetch_local` uses `curl_cffi` + `trafilatura`/`markdownify` by default and escalates to Camoufox for JS-heavy or interactive pages.
- **Headless by default with seamless headed handoff:** Persists a single browser profile with a pinned fingerprint config. When a page hits a CAPTCHA or login wall, pops a visible Camoufox window for you to complete and close, then automatically resumes headless and returns the page.
- **Isolated private Pixi workspace:** All scraping and browser dependencies stay isolated inside this plugin's private Pixi environment (`[setup].pixi_task = "install"`).
- **Delayed interrupt delivery & native media attachments:** Long-running searches, fetches, and browser handoffs detach cleanly past `web_search.call_wait_ms` and deliver results—including binary MIME attachments (`image/png`, `image/jpeg`, `image/webp`, `image/gif`, `application/pdf`, `audio/*`, and `browser_snapshot(mode="screenshot")`)—both synchronously (`ToolResultPart::Media`) and via detached interrupts (`l1.interrupts.format_channel` -> `Part::Media`), registered with `l1.attachments.register` and visible to `await_interrupts` via `l1.interrupts.active_sources`.
- **Direct disk saves & live per-download progress buffers:** Pass `save_path` (file or directory) to `web_fetch_local`—or click a download link in `browser_act`—to stream any fetched page or file (PDFs, archives, datasets, media, up to `web_search.max_download_mb`) directly to disk with atomic `.part` writes. Downloads that outlive `web_search.call_wait_ms` detach with a live scratch progress buffer (`buffer=buf_XXXXXX`) and live TUI status bar updates until the completion interrupt arrives.
- **No provider collisions & context-friendly:** Tools are named `web_search_local` and `web_fetch_local` (plus `browser_open`, `browser_snapshot`, `browser_act`, `browser_close`) so they never clash with provider server-side search tools, enabled by default (`activation = "always"`), and large fetched pages spill into `azo-rs` session buffers.

## Installation

```bash
azo plugin install ~/repos/azo-plugin-web-search
```

`azo plugin install` builds `web_search.wasm` (`[build]`) and runs `pixi run install` (`[setup].pixi_task = "install"`, which executes `python -m azo_web_search.setup` to install the pinned Camoufox binary and `fpgen` model without requiring an authenticated GitHub API token).

On minimal or headless Linux machines missing Firefox/GTK system libraries, `setup.py` checks `camoufox-bin` with `ldd` and prints the `playwright install-deps firefox` command if any shared libraries are missing.

## Configuration (`/config`)
All settings are adjustable in `azo`'s `/config` Plugins panel (`persist_global: true`):

| Setting | Default | Description |
|---|---|---|
| `web_search.activation` | `always` | `always`, `local_only`, or `off` |
| `web_search.search_mode` | `fallback` | `fallback`, `merge`, `searxng`, or `ddgs` |
| `web_search.searxng_url` | `""` | Optional SearXNG base URL (e.g. `http://localhost:8888`) |
| `web_search.call_wait_ms` | `15000` | Milliseconds to wait before detaching a call into background (`0` = wait indefinitely) |
| `web_search.auto_escalate` | `true` | Auto-escalate `web_fetch_local` from `curl_cffi` to Camoufox on JS shells / blocks |
| `web_search.auto_handoff` | `true` | Open visible Camoufox window when human verification/login is required |
| `web_search.browser_enabled` | `true` | Expose interactive `browser_*` tools |
| `web_search.allow_private_network` | `false` | Allow fetching localhost / RFC1918 URLs |
| `web_search.inline_max_chars` | `6000` | Pages longer than this spill into a session buffer with an inline preview |
| `web_search.idle_seconds` | `600` | Seconds before shutting down the idle Camoufox browser |
| `web_search.max_download_mb` | `500` | Max size in MB for `web_fetch_local(save_path=...)` and browser downloads (`0` = unlimited) |
| `web_search.download_dir` | `""` | Default folder for implicit browser downloads when `save_path` is omitted (empty = plugin data `downloads/` dir) |

## Development & Tests

```bash
# Build web_search.wasm (auto-discovers local azo-plugin-sdk)
./build.sh

# Rust WASM plugin unit tests
cargo test --config "$(azo-plugin sdk-path --cargo-config)"

# Python sidecar + IPC driver unit tests (offline, mocked network/browser)
pixi run test

# Lint Python sources
pixi run lint
```

See [DESIGN.md](DESIGN.md) for architecture details.
