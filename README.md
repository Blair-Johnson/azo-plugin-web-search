# azo-plugin-web-search

Web search, fast stealth HTTP fetching (`curl_cffi`), and Camoufox interactive browsing for local models in `agent-zoo`.

## Highlights
- **Zero-config search + optional SearXNG:** Ships `ddgs` out of the box and mixes an optional self-hosted SearXNG server behind `web_search_local` (`fallback` or RRF `merge` + circuit breaker).
- **Two-tier fetching:** `web_fetch_local` uses `curl_cffi` + `trafilatura`/`markdownify` by default and escalates to Camoufox for JS-heavy or interactive pages.
- **Headless by default with seamless headed handoff:** Persists a single browser profile with a pinned fingerprint config. When a page hits a CAPTCHA or login wall, pops a visible Camoufox window for you to complete and close, then automatically resumes headless and returns the page.
- **Isolated private Pixi workspace:** All scraping and browser dependencies stay out of the host `agent-zoo` Python environment.
- **Delayed interrupt delivery & MIME attachments:** Long-running searches, fetches, and browser handoffs detach cleanly past `ToolRunner`'s batch deadline and deliver results—including binary MIME attachments (`image/png`, `image/jpeg`, `image/webp`, `image/gif`, `application/pdf`, `audio/*`, and `browser_snapshot(mode="screenshot")`)—via `InterruptQueued` + `state.attachment_store`.
- **Direct disk saves & per-download progress buffers:** Pass `save_path` (file or directory) to `web_fetch_local`—or click a download link in `browser_act`—to stream any fetched page or file (PDFs, archives, datasets, media, up to `web_search.max_download_mb`) directly to disk with atomic `.part` writes. Downloads that outlive the batch deadline detach with a per-op progress buffer (`buffer=buf_N`, matching `terminal_run`) and live TUI status bar updates until the completion interrupt arrives.
- **No provider collisions & context-friendly:** Tools are named `web_search_local` and `web_fetch_local` (plus `browser_open`, `browser_snapshot`, `browser_act`, `browser_close`) so they never clash with provider server-side search tools, enabled by default (`activation = "always"`), and large fetched pages spill into `agent-zoo` session buffers.

## Installation

```bash
azo-plugin install ~/repos/azo-plugin-web-search
```

`azo-plugin install` creates the plugin's private Pixi environment and runs `pixi run install` (`python -m azo_web_search.setup`, which installs the pinned Camoufox binary and `fpgen` model directly without requiring an authenticated GitHub API token). Use the default linked install (not `--copy`).

On minimal or headless Linux machines missing Firefox/GTK system libraries, `setup.py` checks `camoufox-bin` with `ldd` and prints the `playwright install-deps firefox` command if any shared libraries are missing.

## Configuration (`/config`)
All settings are adjustable in `agent-zoo`'s `/config` Plugins panel (persisted in `plugin-configs/azo-plugin-web-search/settings.json`):

| Setting | Default | Description |
|---|---|---|
| `web_search.activation` | `always` | `always`, `local_only`, or `off` |
| `web_search.search_mode` | `fallback` | `fallback`, `merge`, `searxng`, or `ddgs` |
| `web_search.searxng_url` | `""` | Optional SearXNG base URL (e.g. `http://localhost:8888`) |
| `web_search.auto_escalate` | `true` | Auto-escalate `web_fetch_local` from `curl_cffi` to Camoufox on JS shells / blocks |
| `web_search.auto_handoff` | `true` | Open visible Camoufox window when human verification/login is required |
| `web_search.browser_enabled` | `true` | Expose interactive `browser_*` tools |
| `web_search.allow_private_network` | `false` | Allow fetching localhost / RFC1918 URLs |
| `web_search.inline_max_chars` | `6000` | Pages longer than this spill into a session buffer with an inline preview |
| `web_search.idle_seconds` | `600` | Seconds before shutting down the idle sidecar/browser |
| `web_search.max_download_mb` | `500` | Max size in MB for `web_fetch_local(save_path=...)` and browser downloads (`0` = unlimited) |
| `web_search.download_dir` | `""` | Default folder for implicit browser downloads when `save_path` is omitted (empty = plugin data `downloads/` dir) |

## Development & Tests

```bash
# Sidecar unit tests (offline, mocked network/browser)
pixi run test

# Host Sans-I/O plugin tests (runs inside Agent Zoo's Pixi env)
AZO_HOST_MANIFEST=/path/to/agent-zoo/pixi.toml pixi run test-host

# Lint
pixi run lint
```

See [DESIGN.md](DESIGN.md) for architecture details.
