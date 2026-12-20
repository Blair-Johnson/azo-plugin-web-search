"""Persistent Camoufox browser manager with pinned fingerprints and headless<->headed handoff."""

from __future__ import annotations

import base64
from collections.abc import Callable
from dataclasses import dataclass
import json
import os
from pathlib import Path
import queue
import re
import signal
import sys
import tempfile
import threading
import time
from typing import Any
from urllib.parse import urljoin

from azo_web_search.fetch import (
    DEFAULT_MAX_DOWNLOAD_BYTES,
    MAX_BINARY_ATTACHMENT_BYTES,
    MAX_REDIRECTS,
    CurlCffiFetcher,
    _filename_from_url,
    _is_binary_attachment_mime,
    commit_temp_file,
    create_temp_part_file,
    extract_markdown,
    inspect_page_gate,
    is_directory_save_target,
    preflight_download_path,
    resolve_download_path,
)
from azo_web_search.security import UnsafeURLError, canonicalize_url, extract_domain, validate_url

_BINARY_OR_STATIC_EXTENSIONS: frozenset[str] = frozenset({
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".gif",
    ".ico",
    ".bmp",
    ".tiff",
    ".svg",
    ".pdf",
    ".mp3",
    ".wav",
    ".ogg",
    ".mp4",
    ".webm",
    ".zip",
    ".gz",
    ".tar",
    ".json",
    ".xml",
    ".csv",
    ".txt",
    ".md",
    ".css",
    ".js",
})


def _looks_like_binary_or_static_asset(url: str) -> bool:
    from urllib.parse import urlparse

    path = urlparse(str(url or "")).path.lower()
    return any(path.endswith(ext) for ext in _BINARY_OR_STATIC_EXTENSIONS)

_INTERACTIVE_ROLES: frozenset[str] = frozenset({
    "link",
    "button",
    "textbox",
    "searchbox",
    "combobox",
    "checkbox",
    "radio",
    "switch",
    "tab",
    "menuitem",
    "option",
})
_ARIA_PREFIX_RE = re.compile(r"^(\s*-\s+)(.*)$")
_ARIA_NODE_RE = re.compile(r'^([a-zA-Z]+)(?:\s+"((?:\\.|[^"\\])*)")?(.*)$')
_CAMOU_CONFIG_KEY_RE = re.compile(r"^CAMOU_CONFIG_(\d+)$")

_NAV_SETTLE_TIMEOUT_MS = 3_000
_TITLE_PROBE_TIMEOUT_MS = 2_000
_HTML_TIMEOUT_MS = 15_000
_ARIA_TIMEOUT_MS = 20_000
_ARIA_RETRY_TIMEOUT_MS = 10_000
_SCREENSHOT_TIMEOUT_MS = 15_000
_SCREENSHOT_RETRY_TIMEOUT_MS = 15_000
_ACTOR_CANCEL_GRACE_S = 2.5
_HANDOFF_UNLOCK_SETTLE_S = 1.5
_BLANK_SCREENSHOT_MAX_BYTES = 8_192
_BLANK_SCREENSHOT_SETTLE_MS = 1_500


class HandoffUnavailableError(RuntimeError):
    """Raised when launching a visible headed browser fails (e.g. stale DISPLAY/Wayland socket)."""


def gui_display_available() -> bool:
    """Return True if opening a visible browser window is likely supported."""
    if sys.platform == "darwin":
        # Non-SSH macOS desktop sessions support Cocoa windows; SSH sessions usually don't.
        return not (os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_TTY"))
    if sys.platform.startswith("linux"):
        if os.environ.get("DISPLAY"):
            return True
        wayland = os.environ.get("WAYLAND_DISPLAY", "").strip()
        if wayland:
            sock = Path(wayland) if os.path.isabs(wayland) else (
                Path(os.environ["XDG_RUNTIME_DIR"]) / wayland if os.environ.get("XDG_RUNTIME_DIR") else None
            )
            return bool(sock is not None and sock.exists())
        return False
    return True


def _split_yaml_single_quoted(text: str) -> tuple[str, str] | None:
    """Parse a YAML single-quoted string at the start of ``text`` -> ``(unescaped, rest)``."""
    if not text.startswith("'"):
        return None
    out: list[str] = []
    i = 1
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "'":
            if i + 1 < n and text[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            return "".join(out), text[i + 1 :]
        out.append(ch)
        i += 1
    return None


def _unescape_double_quoted(raw: str) -> str:
    return raw.replace('\\"', '"').replace("\\\\", "\\")


def annotate_aria_snapshot(raw_snapshot: str) -> tuple[str, dict[str, dict[str, Any]]]:
    """Attach compact [ref=eN] tags to interactive elements in a Playwright ARIA snapshot.

    Handles both plain lines (``- link "Donate":``) and YAML single-quoted lines
    emitted when accessible names contain colons or quotes
    (``- 'link "Rust: A Systems Language"':``).
    """
    refs: dict[str, dict[str, Any]] = {}
    role_name_counts: dict[tuple[str, str], int] = {}
    out_lines: list[str] = []
    counter = 0

    for line in (raw_snapshot or "").splitlines():
        pm = _ARIA_PREFIX_RE.match(line)
        if pm:
            prefix, body = pm.group(1), pm.group(2)
            # Skip YAML metadata entries like `/url: ...`
            if not body.startswith("/"):
                quoted = _split_yaml_single_quoted(body)
                if quoted is not None:
                    inner, after_quote = quoted
                    nm = _ARIA_NODE_RE.match(inner)
                else:
                    inner, after_quote = body, ""
                    nm = _ARIA_NODE_RE.match(inner)

                if nm:
                    role = nm.group(1)
                    role_lower = role.lower()
                    if role_lower in _INTERACTIVE_ROLES:
                        raw_name = nm.group(2)
                        name = _unescape_double_quoted(raw_name) if raw_name is not None else ""
                        counter += 1
                        ref_id = f"e{counter}"
                        key = (role_lower, name)
                        nth = role_name_counts.get(key, 0)
                        role_name_counts[key] = nth + 1
                        refs[ref_id] = {"role": role_lower, "name": name, "nth": nth}

                        if quoted is not None:
                            # Preserve YAML quoting and place [ref=eN] cleanly before any trailing ':'.
                            stripped_after = after_quote.rstrip()
                            if stripped_after.endswith(":"):
                                before_colon = stripped_after[:-1]
                                key_part = body[: len(body) - len(after_quote)]
                                out_lines.append(f"{prefix}{key_part}{before_colon} [ref={ref_id}]:")
                            else:
                                out_lines.append(f"{prefix}{body} [ref={ref_id}]")
                        else:
                            rest = nm.group(3)
                            quoted_name = f' "{raw_name}"' if raw_name is not None else ""
                            if rest.endswith(":"):
                                out_lines.append(f"{prefix}{role}{quoted_name}{rest[:-1]} [ref={ref_id}]:")
                            else:
                                out_lines.append(f"{prefix}{role}{quoted_name}{rest} [ref={ref_id}]")
                        continue
        out_lines.append(line)

    return "\n".join(out_lines), refs


@dataclass
class HandoffCapture:
    """Latest page state captured from the visible headed window during handoff."""

    url: str
    title: str = ""
    html: str = ""
    markdown: str = ""
    unlocked: bool = False
    window_kept_open: bool = False


def _collect_frame_urls(page: Any) -> list[str]:
    """Return URLs of child iframes (excluding main_frame so the page's own URL never false-positives)."""
    try:
        frames = getattr(page, "frames", None) or ()
        main = getattr(page, "main_frame", None)
        out: list[str] = []
        for frame in frames:
            if main is not None and frame == main:
                continue
            f_url = getattr(frame, "url", None)
            if f_url:
                out.append(str(f_url))
        return out
    except Exception:
        return []


def _atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        os.replace(tmp, path)
    except BaseException:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
        raise


def _resolve_default_dl_dir(default_download_dir: str, fallback: Path, cwd: str) -> str:
    raw = str(default_download_dir or "").strip()
    if not raw:
        return str(fallback)
    p = Path(raw).expanduser()
    if p.is_absolute():
        return str(p)
    base = Path(cwd).expanduser() if cwd else Path.cwd()
    return str(base / p)


def _strip_window_position_from_env(env: dict[str, Any]) -> dict[str, Any]:
    """Return an env copy with window.screenX/screenY removed from chunked CAMOU_CONFIG_* vars.

    Camoufox/Camoucat moves headed windows to (window.screenX, window.screenY) and pins them
    there for 5s on startup; on multi-monitor Linux desktops where a secondary display is offset
    below y=0, generated coordinates near (0..640, 0..300) land in an off-screen dead zone and
    clip the title bar. Leaving those keys unset lets the window manager place the window cleanly
    on the active monitor while preserving every other fingerprint attribute.
    """
    chunks: list[tuple[int, str]] = []
    config_keys: list[str] = []
    for k, v in env.items():
        m = _CAMOU_CONFIG_KEY_RE.match(str(k))
        if m and isinstance(v, str):
            chunks.append((int(m.group(1)), v))
            config_keys.append(k)
    if not chunks:
        return dict(env)

    raw = "".join(val for _, val in sorted(chunks))
    try:
        cfg = json.loads(raw)
    except Exception:
        return dict(env)
    if not isinstance(cfg, dict):
        return dict(env)

    removed = False
    for key in ("window.screenX", "window.screenY"):
        if key in cfg:
            cfg.pop(key, None)
            removed = True
    if not removed:
        return dict(env)

    out = {k: v for k, v in env.items() if k not in config_keys}
    encoded = json.dumps(cfg, separators=(",", ":"))
    chunk_size = 2047 if sys.platform.startswith("win") else 32767
    for idx, start in enumerate(range(0, len(encoded), chunk_size), start=1):
        out[f"CAMOU_CONFIG_{idx}"] = encoded[start : start + chunk_size]
    return out


def _sanitize_xulstore_window_position(user_data_dir: Path) -> None:
    """Clear persisted main-window screenX/screenY in Firefox's xulstore.json before headed launch."""
    xulstore = user_data_dir / "xulstore.json"
    if not xulstore.is_file():
        return
    try:
        data = json.loads(xulstore.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return
        browser_doc = data.get("chrome://browser/content/browser.xhtml")
        if not isinstance(browser_doc, dict):
            return
        main_win = browser_doc.get("main-window")
        if not isinstance(main_win, dict):
            return
        changed = False
        for key in ("screenX", "screenY"):
            if key in main_win:
                main_win.pop(key, None)
                changed = True
        if changed:
            _atomic_write_json(xulstore, data)
    except Exception:
        pass


def _extract_driver_pid(context: Any) -> int | None:
    """Best-effort lookup of the Playwright Node driver PID backing ``context``."""
    try:
        impl = getattr(context, "_impl_obj", None)
        conn = getattr(impl, "_connection", None)
        tr = getattr(conn, "_transport", None)
        proc = getattr(tr, "_proc", None)
        pid = getattr(proc, "pid", None)
        return int(pid) if isinstance(pid, int) and pid > 0 else None
    except Exception:
        return None


@dataclass
class _ActorWorkItem:
    fn: Callable[[], Any] | None
    cancel_event: threading.Event | None
    started: threading.Event
    done: threading.Event
    ok: bool = False
    payload: Any = None


class CamoufoxManager:
    """Single-user persistent Camoufox controller with headless<->headed handoff."""

    def __init__(
        self,
        profile_dir: str | Path,
        *,
        downloads_dir: str | Path | None = None,
        launcher: Callable[..., Any] | None = None,
    ) -> None:
        self.profile_dir = Path(profile_dir)
        self.user_data_dir = self.profile_dir / "firefox-profile"
        self.downloads_dir = Path(downloads_dir) if downloads_dir is not None else (self.profile_dir.parent / "downloads")
        self.fingerprint_file = self.profile_dir / "fingerprint.json"
        self.preferred_urls_file = self.profile_dir / "preferred_urls.json"
        self._launcher = launcher

        self._lock = threading.RLock()
        self._cm: Any = None
        self._context: Any = None
        self._page: Any = None
        self._is_headless: bool = True
        self._allow_private_network: bool = False
        self._base_launch_options: dict[str, Any] | None = None
        self._refs: dict[str, dict[str, Any]] = {}
        self._last_used: float = time.monotonic()
        self._active_ops: int = 0
        self._preferred_urls: set[str] = self._load_preferred_urls()

        # Playwright's sync API is thread-affine: every browser lifecycle and
        # page call executes on this dedicated actor thread.
        self._work_q: queue.Queue[_ActorWorkItem] = queue.Queue()
        self._actor_thread: threading.Thread | None = None
        self._actor_lock = threading.Lock()
        self._proc_lock = threading.Lock()
        self._driver_pid: int | None = None
        self._wedged_aborted: bool = False
        self._cancel_grace_s: float = _ACTOR_CANCEL_GRACE_S
        self._handoff_active: bool = False
        self._handoff_domain: str = ""
        self._handoff_unlock_settle_s: float = _HANDOFF_UNLOCK_SETTLE_S
        self._last_headed_url: str = ""

    def _run_on_actor(
        self,
        fn: Callable[[], Any],
        *,
        cancel_event: threading.Event | None = None,
        allow_during_handoff: bool = False,
    ) -> Any:
        if self._actor_thread is not None and threading.current_thread() is self._actor_thread:
            return fn()
        if cancel_event is not None and cancel_event.is_set():
            raise RuntimeError("Browser operation cancelled.")
        if not allow_during_handoff:
            with self._proc_lock:
                in_handoff = self._handoff_active
                handoff_domain = self._handoff_domain
            if in_handoff:
                raise RuntimeError(
                    f"Browser is waiting for user handoff in the visible window ({handoff_domain}). "
                    "It will resume automatically once verification completes, or close the window to return to headless."
                )
        with self._actor_lock:
            if self._actor_thread is None or not self._actor_thread.is_alive():
                self._actor_thread = threading.Thread(
                    target=self._actor_loop,
                    name="azo-camoufox-actor",
                    daemon=True,
                )
                self._actor_thread.start()

        def _wrapped() -> Any:
            with self._lock:
                self._active_ops += 1
            try:
                return fn()
            finally:
                with self._lock:
                    self._active_ops = max(0, self._active_ops - 1)
                    self._last_used = time.monotonic()

        item = _ActorWorkItem(
            fn=_wrapped,
            cancel_event=cancel_event,
            started=threading.Event(),
            done=threading.Event(),
        )
        self._work_q.put(item)

        cancel_seen_at: float | None = None
        aborted_browser = False
        while not item.done.wait(timeout=0.1):
            if cancel_event is not None and cancel_event.is_set():
                if not item.started.is_set():
                    raise RuntimeError("Browser operation cancelled.")
                if cancel_seen_at is None:
                    cancel_seen_at = time.monotonic()
                elif not aborted_browser and (time.monotonic() - cancel_seen_at) >= self._cancel_grace_s:
                    aborted_browser = True
                    self._abort_wedged_browser_async()
                elif aborted_browser and (time.monotonic() - cancel_seen_at) >= (self._cancel_grace_s + 3.0):
                    raise RuntimeError("Browser operation cancelled after browser stall.")

        if not item.ok:
            raise item.payload
        return item.payload

    def _abort_wedged_browser_async(self) -> None:
        """Terminate a wedged Playwright driver process from outside the actor thread to unblock it."""
        with self._proc_lock:
            pid = self._driver_pid
            self._wedged_aborted = True
        if pid is None:
            return
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        except Exception:
            pass
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            except Exception:
                return
            time.sleep(0.05)
        if hasattr(signal, "SIGKILL"):
            try:
                os.kill(pid, signal.SIGKILL)
            except Exception:
                pass

    def _actor_loop(self) -> None:
        while True:
            item = self._work_q.get()
            if item.fn is None:
                item.ok = True
                item.payload = None
                item.done.set()
                return
            if item.cancel_event is not None and item.cancel_event.is_set():
                item.ok = False
                item.payload = RuntimeError("Browser operation cancelled.")
                item.done.set()
                continue
            item.started.set()
            try:
                res = item.fn()
                item.ok = True
                item.payload = res
            except BaseException as exc:
                item.ok = False
                item.payload = exc
            finally:
                with self._proc_lock:
                    was_aborted = self._wedged_aborted
                    self._wedged_aborted = False
                if was_aborted:
                    with self._lock:
                        self._close_locked()
                item.done.set()

    # ------------------------------------------------------------------
    # Persistent profile metadata (pinned fingerprint & preferred domains)
    # ------------------------------------------------------------------

    def _load_preferred_urls(self) -> set[str]:
        if not self.preferred_urls_file.is_file():
            return set()
        try:
            data = json.loads(self.preferred_urls_file.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return {str(u).strip() for u in data if str(u).strip().startswith(("http://", "https://"))}
        except Exception:
            pass
        return set()

    def prefers_browser(self, url: str) -> bool:
        if _looks_like_binary_or_static_asset(url):
            return False
        key = canonicalize_url(url)
        with self._lock:
            return bool(key and key in self._preferred_urls)

    def mark_url_preferred(self, url: str) -> None:
        if _looks_like_binary_or_static_asset(url):
            return
        key = canonicalize_url(url)
        if not key or not key.startswith(("http://", "https://")):
            return
        with self._lock:
            if key not in self._preferred_urls:
                self._preferred_urls.add(key)
                _atomic_write_json(self.preferred_urls_file, sorted(self._preferred_urls))

    def _load_or_create_fingerprint_options(self) -> dict[str, Any]:
        """Pin launch options/config per profile so headless and headed match."""
        # Match the host OS so fonts and platform signals stay natural for personal browsing.
        host_os = "macos" if sys.platform == "darwin" else ("windows" if sys.platform.startswith("win") else "linux")
        if self.fingerprint_file.is_file():
            try:
                data = json.loads(self.fingerprint_file.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    if data.get("os") != host_os:
                        data["os"] = host_os
                        _atomic_write_json(self.fingerprint_file, data)
                    return data
            except Exception:
                pass

        pinned: dict[str, Any] = {
            "os": host_os,
            "humanize": True,
            "window": [1280, 860],
        }
        _atomic_write_json(self.fingerprint_file, pinned)
        return pinned

    def _build_base_launch_options_locked(self, fp_opts: dict[str, Any]) -> dict[str, Any]:
        """Build Camoufox launch_options once using headless GPU probing so headed launches never flash a probe window."""
        if self._base_launch_options is not None:
            return self._base_launch_options

        from camoufox.utils import get_screen_cons, has_display, launch_options

        opts_kwargs = dict(fp_opts)
        screen_cons = get_screen_cons(False) if has_display(os.environ) else None
        if screen_cons is not None:
            opts_kwargs.setdefault("screen", screen_cons)
        if isinstance(opts_kwargs.get("window"), list) and len(opts_kwargs["window"]) == 2:
            w, h = int(opts_kwargs["window"][0]), int(opts_kwargs["window"][1])
            if screen_cons is not None:
                if getattr(screen_cons, "max_width", None):
                    w = min(w, int(screen_cons.max_width))
                if getattr(screen_cons, "max_height", None):
                    h = min(h, int(screen_cons.max_height))
            opts_kwargs["window"] = (w, h)

        # Always compute launch_options with headless=True so Camoufox's host_gpu WebGL probe
        # runs invisibly instead of popping open and closing a visible blank window on handoff.
        # Passing the resulting dict via Camoufox(from_options=...) also guarantees headless and
        # headed launches share the exact same fpgen/WebGL/font/UA fingerprint.
        self._base_launch_options = launch_options(headless=True, **opts_kwargs)
        return self._base_launch_options

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def _open_context_locked(self, *, headless: bool, initial_url: str | None = None) -> Any:
        if self._context is not None and self._is_headless == headless:
            self._last_used = time.monotonic()
            return self._context
        self._close_locked()
        self.user_data_dir.mkdir(parents=True, exist_ok=True)
        fp_opts = self._load_or_create_fingerprint_options()

        if not headless:
            _sanitize_xulstore_window_position(self.user_data_dir)

        if self._launcher is not None:
            launch_kwargs = dict(fp_opts)
            if isinstance(launch_kwargs.get("window"), list) and len(launch_kwargs["window"]) == 2:
                launch_kwargs["window"] = (int(launch_kwargs["window"][0]), int(launch_kwargs["window"][1]))
            launch_kwargs["persistent_context"] = True
            launch_kwargs["user_data_dir"] = str(self.user_data_dir)
            launch_kwargs["headless"] = bool(headless)
            if initial_url and not headless:
                launch_kwargs["args"] = [initial_url]
                launch_kwargs["ignore_default_args"] = ["about:blank"]
            cm = self._launcher(**launch_kwargs)
        else:
            from camoufox.sync_api import Camoufox

            # Prevent Playwright's screenshotter from blocking indefinitely on document.fonts.ready
            # on pages with slow, blocked, or dynamically reloading web fonts.
            os.environ.setdefault("PW_TEST_SCREENSHOT_NO_FONTS_READY", "1")
            base_opts = self._build_base_launch_options_locked(fp_opts)
            run_opts = dict(base_opts)
            run_opts["headless"] = bool(headless)
            run_opts["user_data_dir"] = str(self.user_data_dir)
            run_opts["accept_downloads"] = True
            if isinstance(base_opts.get("env"), dict):
                run_opts["env"] = (
                    dict(base_opts["env"])
                    if headless
                    else _strip_window_position_from_env(base_opts["env"])
                )
            base_args = list(base_opts.get("args") or [])
            if initial_url and not headless:
                # Open the target URL directly with zero probe browser and no about:blank flash.
                run_opts["args"] = [*base_args, initial_url]
                run_opts["ignore_default_args"] = ["about:blank"]
            else:
                run_opts["args"] = base_args
            cm = Camoufox(from_options=run_opts, persistent_context=True)

        context = cm.__enter__()
        with self._proc_lock:
            self._driver_pid = _extract_driver_pid(context)
        if callable(getattr(context, "route", None)):
            try:
                context.route("**/*", self._route_guard_locked)
            except Exception:
                pass
        self._cm = cm
        self._context = context
        self._is_headless = bool(headless)
        pages = getattr(context, "pages", None) or []
        self._page = pages[0] if pages else context.new_page()
        if not self._is_headless:
            if initial_url and initial_url.startswith(("http://", "https://")):
                self._last_headed_url = initial_url
            self._attach_headed_url_tracker_locked(self._page)
        else:
            self._last_headed_url = ""
        self._refs = {}
        self._last_used = time.monotonic()
        return context

    def _attach_headed_url_tracker_locked(self, page: Any) -> None:
        if not callable(getattr(page, "on", None)):
            return

        def _on_nav(frame: Any) -> None:
            try:
                if frame == getattr(page, "main_frame", None):
                    f_url = str(getattr(frame, "url", "") or "")
                    if f_url.startswith(("http://", "https://")):
                        self._last_headed_url = f_url
            except Exception:
                pass

        try:
            page.on("framenavigated", _on_nav)
        except Exception:
            pass

    def _is_page_live(self, page: Any) -> bool:
        if page is None:
            return False
        is_closed_fn = getattr(page, "is_closed", None)
        if callable(is_closed_fn):
            try:
                return not bool(is_closed_fn())
            except Exception:
                return False
        return True

    def _find_live_page_locked(self) -> Any | None:
        if self._context is None:
            return None
        if self._is_page_live(self._page):
            return self._page
        try:
            pages = list(getattr(self._context, "pages", None) or [])
        except Exception:
            pages = []
        for candidate in reversed(pages):
            if self._is_page_live(candidate):
                self._page = candidate
                if not self._is_headless:
                    self._attach_headed_url_tracker_locked(candidate)
                return candidate
        return None

    def _record_headed_url_locked(self, page: Any) -> None:
        if self._is_headless or page is None:
            return
        try:
            cur = str(getattr(page, "url", "") or "")
            if cur.startswith(("http://", "https://")):
                self._last_headed_url = cur
        except Exception:
            pass

    def _route_guard_locked(self, route: Any) -> None:
        """Abort Playwright requests (redirects, iframes, XHR/fetch) targeting blocked private hosts."""
        try:
            req_url = str(getattr(getattr(route, "request", None), "url", "") or "")
        except Exception:
            req_url = ""
        if req_url.startswith(("http://", "https://")):
            try:
                validate_url(req_url, allow_private_network=self._allow_private_network)
            except UnsafeURLError:
                try:
                    route.abort("blockedbyclient")
                except Exception:
                    pass
                return
        try:
            route.continue_()
        except Exception:
            pass

    def _ensure_page_locked(
        self,
        *,
        headless: bool | None = None,
        initial_url: str | None = None,
    ) -> Any:
        """Return an active page. When ``headless=None``, keep an open headed window alive or fall back to headless."""
        if headless is None:
            live = self._find_live_page_locked()
            if live is not None:
                self._record_headed_url_locked(live)
                self._last_used = time.monotonic()
                return live
            # No live page (never opened, or user closed the visible headed window) -> launch headless.
            headless = True
        self._open_context_locked(headless=headless, initial_url=initial_url)
        live = self._find_live_page_locked()
        if live is None:
            self._page = self._context.new_page()
            if not self._is_headless:
                self._attach_headed_url_tracker_locked(self._page)
        self._last_used = time.monotonic()
        return self._page

    def _ensure_session_page_locked(self, *, allow_private_network: bool = False) -> Any:
        """Return the active tab, seamlessly resuming headless on the last URL if the user closed a headed window."""
        live = self._find_live_page_locked()
        if live is not None:
            self._record_headed_url_locked(live)
            self._last_used = time.monotonic()
            return live

        restore_url = self._last_headed_url if not self._is_headless else ""
        if restore_url:
            validated = validate_url(restore_url, allow_private_network=allow_private_network)
            self._allow_private_network = allow_private_network
            self._close_locked()
            page = self._ensure_page_locked(headless=True)
            page.goto(validated, wait_until="domcontentloaded", timeout=45_000)
            if callable(getattr(page, "wait_for_timeout", None)):
                page.wait_for_timeout(400)
            self._last_used = time.monotonic()
            return page

        raise RuntimeError("No browser page is open; call browser_open(url) first.")

    def _close_locked(self) -> None:
        cm = self._cm
        self._cm = None
        self._context = None
        self._page = None
        self._refs = {}
        with self._proc_lock:
            self._driver_pid = None
        if cm is not None:
            try:
                cm.__exit__(None, None, None)
            except Exception:
                pass

    def close(self, *, shutdown_actor: bool = False) -> str:
        def _do() -> str:
            with self._lock:
                was_open = self._cm is not None
                self._close_locked()
                return "Camoufox browser closed and profile saved." if was_open else "No active Camoufox browser was open."

        with self._actor_lock:
            actor = self._actor_thread
            has_actor = actor is not None and actor.is_alive()
        if not has_actor:
            return _do()
        msg = str(self._run_on_actor(_do, allow_during_handoff=True))
        if shutdown_actor:
            stop_item = _ActorWorkItem(
                fn=None,
                cancel_event=None,
                started=threading.Event(),
                done=threading.Event(),
            )
            self._work_q.put(stop_item)
            stop_item.done.wait(timeout=2.0)
            with self._actor_lock:
                if self._actor_thread is actor:
                    self._actor_thread = None
        return msg

    def maybe_reap_idle(self, idle_seconds: float) -> bool:
        with self._lock:
            if self._cm is None or self._active_ops > 0 or (time.monotonic() - self._last_used) < idle_seconds:
                return False

        def _do() -> bool:
            with self._lock:
                if self._cm is None or self._active_ops > 1:
                    return False
                if (time.monotonic() - self._last_used) >= idle_seconds:
                    self._close_locked()
                    return True
                return False

        return bool(self._run_on_actor(_do))

    # ------------------------------------------------------------------
    # Headless <-> Headed Sequential Human Handoff
    # ------------------------------------------------------------------

    def _handoff_to_user_locked(
        self,
        url: str,
        *,
        reason: str = "verification",
        stay_open_on_unlock: bool = True,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        cancel_event: threading.Event | None = None,
        timeout: float = 300.0,
    ) -> HandoffCapture:
        """Open (or reuse) a visible Camoufox window on the same profile; auto-resumes when unlocked or on close."""
        domain = extract_domain(url) or url
        if on_progress is not None:
            on_progress({"kind": "handoff_started", "reason": reason, "domain": domain, "url": url})

        reusing_headed = (not self._is_headless) and (self._find_live_page_locked() is not None)
        if reusing_headed:
            page = self._page
        else:
            # Flush headless profile cleanly before launching headed directly to url (no about:blank flash).
            self._close_locked()
            try:
                page = self._ensure_page_locked(headless=False, initial_url=url)
            except Exception as exc:
                self._close_locked()
                if on_progress is not None:
                    on_progress({"kind": "handoff_failed", "reason": reason, "domain": domain, "url": url})
                raise HandoffUnavailableError(
                    f"Could not open visible browser window for {domain}: {exc}"
                ) from exc

        capture = HandoffCapture(url=url)
        closed_evt = threading.Event()
        last_snap_at = 0.0
        doc_loading = False

        def _check_not_loading() -> bool:
            eval_fn = getattr(page, "evaluate", None)
            if not callable(eval_fn):
                return True
            try:
                state = str(eval_fn("() => document.readyState") or "")
                return state != "loading"
            except Exception:
                return False

        def _snapshot_headed() -> None:
            nonlocal last_snap_at, doc_loading
            try:
                if closed_evt.is_set() or (callable(getattr(page, "is_closed", None)) and page.is_closed()):
                    return
                cur_url = str(getattr(page, "url", "") or "")
                if cur_url.startswith(("http://", "https://")):
                    capture.url = cur_url
                    self._last_headed_url = cur_url
                title = str(page.title() or "") if callable(getattr(page, "title", None)) else ""
                html = str(page.content() or "") if callable(getattr(page, "content", None)) else ""
                doc_loading = not _check_not_loading()
                if html:
                    md = extract_markdown(html, url=capture.url)
                    gate = inspect_page_gate(
                        status=200,
                        url=capture.url,
                        html=html,
                        extracted_text=md,
                        frame_urls=_collect_frame_urls(page),
                    )
                    capture.title = title
                    capture.html = html
                    capture.markdown = md
                    capture.unlocked = not gate.needs_human_handoff
                last_snap_at = time.monotonic()
            except Exception:
                pass

        def _track_url(frame: Any) -> None:
            try:
                if frame == page.main_frame and frame.url and frame.url.startswith(("http://", "https://")):
                    capture.url = frame.url
                    self._last_headed_url = frame.url
            except Exception:
                pass

        def _on_load(*_args: Any) -> None:
            _snapshot_headed()

        def _on_close(*_args: Any) -> None:
            closed_evt.set()

        can_listen_page = callable(getattr(page, "on", None))
        can_remove_page = callable(getattr(page, "remove_listener", None))
        can_listen_ctx = callable(getattr(self._context, "on", None))
        can_remove_ctx = callable(getattr(self._context, "remove_listener", None))

        if can_listen_page:
            page.on("framenavigated", _track_url)
            page.on("domcontentloaded", _on_load)
            page.on("load", _on_load)
            page.on("close", _on_close)
        if can_listen_ctx:
            self._context.on("close", _on_close)

        with self._proc_lock:
            self._handoff_active = True
            self._handoff_domain = domain

        try:
            try:
                # If the browser launched directly onto url (via args=[url]), avoid a duplicate goto.
                cur_initial = str(getattr(page, "url", "") or "")
                if not cur_initial.startswith(("http://", "https://")):
                    page.goto(url, wait_until="domcontentloaded", timeout=45_000)
                else:
                    self._wait_dom_ready_best_effort(page, timeout_ms=5_000)
                _snapshot_headed()
            except Exception:
                # Even if initial navigation times out on a slow gate, keep the window open for the user.
                pass

            # Auto-settle once the page is unlocked and settled so the visible window stays open
            # for live collaboration without forcing the user to close it first.
            # When an explicit handoff starts on an already-unlocked page, settle quickly (~0.4s)
            # so control returns promptly to the agent while the visible window stays open.
            auto_settle_enabled = stay_open_on_unlock
            settle_window_s = (
                min(0.4, self._handoff_unlock_settle_s)
                if (reason != "verification" and capture.unlocked)
                else self._handoff_unlock_settle_s
            )
            unlocked_since: float | None = None
            unlocked_url = ""

            deadline = time.monotonic() + timeout
            while not closed_evt.is_set():
                if cancel_event is not None and cancel_event.is_set():
                    self._close_locked()
                    raise RuntimeError("Browser handoff cancelled.")
                if time.monotonic() >= deadline:
                    self._close_locked()
                    raise TimeoutError(f"Timed out waiting for user {reason} on {domain}.")
                try:
                    if callable(getattr(page, "is_closed", None)) and page.is_closed():
                        break
                    cur = str(getattr(page, "url", "") or "")
                    if cur.startswith(("http://", "https://")):
                        capture.url = cur
                        self._last_headed_url = cur
                    if (time.monotonic() - last_snap_at) >= 0.15:
                        _snapshot_headed()
                    if (
                        auto_settle_enabled
                        and not closed_evt.is_set()
                        and capture.unlocked
                        and not doc_loading
                        and capture.url.startswith(("http://", "https://"))
                        and (capture.markdown.strip() or capture.title.strip())
                    ):
                        now = time.monotonic()
                        if unlocked_since is None or capture.url != unlocked_url:
                            unlocked_since = now
                            unlocked_url = capture.url
                        elif (now - unlocked_since) >= settle_window_s:
                            capture.window_kept_open = True
                            break
                    else:
                        unlocked_since = None
                        unlocked_url = ""
                    # Pump Playwright's sync event loop briefly so close/load/navigation callbacks fire.
                    if callable(getattr(page, "wait_for_timeout", None)):
                        page.wait_for_timeout(100)
                    else:
                        time.sleep(0.1)
                except Exception:
                    # Target/browser closed by user.
                    break
        finally:
            with self._proc_lock:
                self._handoff_active = False
                self._handoff_domain = ""
            if can_remove_page:
                for ev, cb in (
                    ("framenavigated", _track_url),
                    ("domcontentloaded", _on_load),
                    ("load", _on_load),
                    ("close", _on_close),
                ):
                    try:
                        page.remove_listener(ev, cb)
                    except Exception:
                        pass
            if can_remove_ctx and self._context is not None:
                try:
                    self._context.remove_listener("close", _on_close)
                except Exception:
                    pass

        if capture.window_kept_open:
            self._last_headed_url = capture.url
            self.mark_url_preferred(capture.url)
            if on_progress is not None:
                on_progress({
                    "kind": "handoff_resumed",
                    "reason": reason,
                    "domain": domain,
                    "url": capture.url,
                    "window_kept_open": True,
                })
            return capture

        # User closed the window: ensure headed process exits cleanly and flushes SQLite cookies/storage.
        self._close_locked()
        self._last_headed_url = ""
        self.mark_url_preferred(capture.url)
        if on_progress is not None:
            on_progress({
                "kind": "handoff_resumed",
                "reason": reason,
                "domain": domain,
                "url": capture.url,
                "window_kept_open": False,
            })
        return capture

    def _resume_browser_after_handoff_locked(
        self,
        capture: HandoffCapture,
        *,
        handoff_reason: str = "verification",
        wait_until: str = "domcontentloaded",
        allow_private_network: bool = False,
    ) -> dict[str, Any]:
        """Keep live headed tab for collaboration when auto-settled, or relaunch headless when closed."""
        self._allow_private_network = allow_private_network
        if capture.window_kept_open:
            live = self._find_live_page_locked()
            if live is not None:
                self._record_headed_url_locked(live)
                h_url, h_title = self._read_page_url_and_title_locked(live)
                if h_url.startswith(("http://", "https://")):
                    validate_url(h_url, allow_private_network=allow_private_network)
                snapshot = self._capture_aria_locked(live)
                return {
                    "url": h_url or capture.url,
                    "title": h_title or capture.title,
                    "snapshot": snapshot,
                    "blocked": False,
                    "handoff_used": True,
                    "handoff_reason": handoff_reason,
                    "window_kept_open": True,
                }

        page = self._ensure_page_locked(headless=True)
        resumed_url = validate_url(capture.url, allow_private_network=allow_private_network)
        resp = page.goto(resumed_url, wait_until=wait_until, timeout=45_000)
        status = int(resp.status) if resp is not None and getattr(resp, "status", None) else 200
        if callable(getattr(page, "wait_for_timeout", None)):
            page.wait_for_timeout(500)
        h_url, h_title, h_html, h_md = self._read_page_state_locked(page)
        if h_url.startswith(("http://", "https://")):
            validate_url(h_url, allow_private_network=allow_private_network)
        h_gate = inspect_page_gate(
            status=status,
            url=h_url,
            html=h_html,
            extracted_text=h_md,
            frame_urls=_collect_frame_urls(page),
        )
        # If the user ended on a POST/SPA result page that a fresh headless GET lost
        # (re-gated or reverted to different content at the same URL), preserve what
        # they actually saw instead of throwing it away.
        if capture.unlocked and capture.markdown.strip():
            lost_post_result = h_gate.needs_human_handoff or (
                capture.url == h_url and capture.markdown.strip() != h_md.strip()
            )
            if lost_post_result:
                # Clear refs so follow-up clicks can't accidentally target the reverted headless tab.
                self._refs = {}
                return {
                    "url": capture.url,
                    "title": capture.title or h_title,
                    "snapshot": capture.markdown,
                    "blocked": False,
                    "handoff_used": True,
                    "handoff_reason": handoff_reason,
                    "post_result_preserved": True,
                }

        snapshot = self._capture_aria_locked(page)
        return {
            "url": h_url,
            "title": h_title,
            "snapshot": snapshot,
            "blocked": False,
            "handoff_used": True,
            "handoff_reason": handoff_reason,
        }

    # ------------------------------------------------------------------
    # High-level Operations
    # ------------------------------------------------------------------

    def _wait_dom_ready_best_effort(self, page: Any, *, timeout_ms: int = _NAV_SETTLE_TIMEOUT_MS) -> None:
        """Wait briefly for any in-flight navigation to reach domcontentloaded (0ms if already loaded)."""
        if callable(getattr(page, "wait_for_load_state", None)):
            try:
                page.wait_for_load_state("domcontentloaded", timeout=timeout_ms)
            except Exception:
                pass

    def _probe_page_responsive_locked(self, page: Any, *, timeout_ms: int = _TITLE_PROBE_TIMEOUT_MS) -> bool:
        """Bounded liveness check before calling Playwright getters that use kNoTimeout."""
        wait_fn = getattr(page, "wait_for_function", None)
        if not callable(wait_fn):
            return True
        try:
            handle = wait_fn("() => true", timeout=timeout_ms)
            if handle is not None and callable(getattr(handle, "dispose", None)):
                try:
                    handle.dispose()
                except Exception:
                    pass
            return True
        except Exception:
            return False

    def _read_page_url_and_title_locked(self, page: Any) -> tuple[str, str]:
        """Read URL and title without fetching full HTML or risking an unbounded kNoTimeout hang."""
        final_url = str(getattr(page, "url", "") or "")
        title = ""
        if self._probe_page_responsive_locked(page, timeout_ms=_TITLE_PROBE_TIMEOUT_MS):
            try:
                title = str(page.title() or "")
            except Exception:
                title = ""
        return final_url, title

    def _read_page_html_locked(self, page: Any) -> str:
        """Read document HTML with a bounded timeout, retrying once if mid-navigation."""
        for attempt in range(2):
            loc_fn = getattr(page, "locator", None)
            if callable(loc_fn):
                try:
                    root_loc = loc_fn(":root")
                    inner_fn = getattr(root_loc, "inner_html", None)
                    if callable(inner_fn):
                        inner = str(inner_fn(timeout=_HTML_TIMEOUT_MS) or "")
                        return f"<html>{inner}</html>"
                except TypeError:
                    pass
                except Exception:
                    if attempt == 0:
                        self._wait_dom_ready_best_effort(page)
                        continue
            # Fallback for non-Playwright test fakes or documents without :root inner_html.
            if self._probe_page_responsive_locked(page, timeout_ms=_TITLE_PROBE_TIMEOUT_MS):
                try:
                    return str(page.content() or "")
                except Exception:
                    if attempt == 0:
                        self._wait_dom_ready_best_effort(page)
                        continue
                    raise
            if attempt == 0:
                self._wait_dom_ready_best_effort(page)
                continue
            raise TimeoutError("Timed out reading page HTML because the page remained unresponsive.")
        return ""

    def _capture_aria_locked(
        self,
        page: Any,
        *,
        cancel_event: threading.Event | None = None,
    ) -> str:
        def _call(timeout_ms: int) -> str:
            loc = page.locator("body")
            try:
                return str(loc.aria_snapshot(timeout=timeout_ms) or "")
            except TypeError:
                return str(loc.aria_snapshot() or "")

        try:
            raw = _call(_ARIA_TIMEOUT_MS)
        except Exception:
            if cancel_event is not None and cancel_event.is_set():
                raise RuntimeError("Browser operation cancelled.")
            self._wait_dom_ready_best_effort(page)
            raw = _call(_ARIA_RETRY_TIMEOUT_MS)
        annotated, refs = annotate_aria_snapshot(raw)
        self._refs = refs
        return annotated

    def _capture_screenshot_locked(
        self,
        page: Any,
        *,
        cancel_event: threading.Event | None = None,
    ) -> bytes:
        """Capture a viewport PNG with bounded timeouts, skipping caret DOM walks, and one retry."""
        self._wait_dom_ready_best_effort(page)

        def _call(*, timeout_ms: int, disable_animations: bool) -> bytes:
            kwargs: dict[str, Any] = {
                "type": "png",
                "timeout": timeout_ms,
                "caret": "initial",
            }
            if disable_animations:
                kwargs["animations"] = "disabled"
            try:
                return bytes(page.screenshot(**kwargs))
            except TypeError:
                return bytes(page.screenshot(type="png"))

        try:
            png_bytes = _call(timeout_ms=_SCREENSHOT_TIMEOUT_MS, disable_animations=False)
        except Exception:
            if cancel_event is not None and cancel_event.is_set():
                raise RuntimeError("Browser operation cancelled.")
            self._wait_dom_ready_best_effort(page)
            png_bytes = _call(timeout_ms=_SCREENSHOT_RETRY_TIMEOUT_MS, disable_animations=True)

        # On slow SPAs (e.g. React boot splash / pre-hydration background), an immediate capture
        # can grab a tiny solid-color PNG (<8 KiB). Wait briefly once and re-capture if needed.
        if (
            len(png_bytes) < _BLANK_SCREENSHOT_MAX_BYTES
            and callable(getattr(page, "wait_for_timeout", None))
            and not (cancel_event is not None and cancel_event.is_set())
        ):
            try:
                page.wait_for_timeout(_BLANK_SCREENSHOT_SETTLE_MS)
                retry_png = _call(timeout_ms=_SCREENSHOT_RETRY_TIMEOUT_MS, disable_animations=False)
                if len(retry_png) > len(png_bytes):
                    png_bytes = retry_png
            except Exception:
                pass
        return png_bytes

    def _read_page_state_locked(self, page: Any) -> tuple[str, str, str, str]:
        final_url, title = self._read_page_url_and_title_locked(page)
        html = self._read_page_html_locked(page)
        markdown = extract_markdown(html, url=final_url)
        return final_url, title, html, markdown

    def fetch_page(
        self,
        url: str,
        *,
        allow_private_network: bool = False,
        auto_handoff: bool = True,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        return self._run_on_actor(
            lambda: self._fetch_page_impl(
                url,
                allow_private_network=allow_private_network,
                auto_handoff=auto_handoff,
                on_progress=on_progress,
                cancel_event=cancel_event,
            ),
            cancel_event=cancel_event,
        )

    def _fetch_page_impl(
        self,
        url: str,
        *,
        allow_private_network: bool = False,
        auto_handoff: bool = True,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        target = validate_url(url, allow_private_network=allow_private_network)
        with self._lock:
            self._allow_private_network = allow_private_network
            page = self._ensure_page_locked(headless=None)
            resp = page.goto(target, wait_until="commit" if _looks_like_binary_or_static_asset(target) else "domcontentloaded", timeout=45_000)
            status = int(resp.status) if resp is not None and getattr(resp, "status", None) else 200
            resp_headers = getattr(resp, "headers", None) or {}
            resp_ct = str(resp_headers.get("content-type") or resp_headers.get("Content-Type") or "").lower()
            binary_mime = _is_binary_attachment_mime(resp_ct, target)
            if binary_mime is not None and resp is not None and callable(getattr(resp, "body", None)):
                final_bin_url = validate_url(
                    str(getattr(resp, "url", "") or target),
                    allow_private_network=allow_private_network,
                )
                filename = _filename_from_url(final_bin_url, binary_mime)
                declared_cl = CurlCffiFetcher._parse_content_length(resp_headers)
                limit_mib = MAX_BINARY_ATTACHMENT_BYTES // (1024 * 1024)
                if declared_cl is not None and declared_cl > MAX_BINARY_ATTACHMENT_BYTES:
                    size_mib = declared_cl / (1024 * 1024)
                    return {
                        "url": final_bin_url,
                        "title": filename,
                        "status": status,
                        "tier": "camoufox",
                        "content": (
                            f"File is {size_mib:.1f} MiB ({binary_mime}), which exceeds the {limit_mib} MiB "
                            "inline attachment limit. Pass save_path to save it to disk instead."
                        ),
                        "blocked": False,
                        "handoff_used": False,
                        "attachments": [],
                    }
                raw_bytes = bytes(resp.body())
                if len(raw_bytes) > MAX_BINARY_ATTACHMENT_BYTES:
                    size_mib = len(raw_bytes) / (1024 * 1024)
                    return {
                        "url": final_bin_url,
                        "title": filename,
                        "status": status,
                        "tier": "camoufox",
                        "content": (
                            f"File is {size_mib:.1f} MiB ({binary_mime}), which exceeds the {limit_mib} MiB "
                            "inline attachment limit. Pass save_path to save it to disk instead."
                        ),
                        "blocked": False,
                        "handoff_used": False,
                        "attachments": [],
                    }
                return {
                    "url": final_bin_url,
                    "title": filename,
                    "status": status,
                    "tier": "camoufox",
                    "content": "",
                    "blocked": False,
                    "handoff_used": False,
                    "attachments": [
                        {
                            "data": base64.b64encode(raw_bytes).decode("ascii"),
                            "mime_type": binary_mime,
                            "filename": filename,
                            "source_url": final_bin_url,
                        }
                    ],
                }
            # Brief settle for client-side hydration and embedded challenge iframes.
            if callable(getattr(page, "wait_for_timeout", None)):
                page.wait_for_timeout(700)

            final_url, title, html, markdown = self._read_page_state_locked(page)
            validate_url(final_url, allow_private_network=allow_private_network)
            gate = inspect_page_gate(
                status=status,
                url=final_url,
                html=html,
                extracted_text=markdown,
                frame_urls=_collect_frame_urls(page),
            )
            handoff_used = False

            if gate.needs_human_handoff:
                if not auto_handoff or not gui_display_available():
                    return {
                        "url": final_url,
                        "title": title,
                        "status": status,
                        "tier": "camoufox",
                        "content": "",
                        "blocked": True,
                        "block_reason": gate.reason,
                    }
                try:
                    capture = self._handoff_to_user_locked(
                        final_url,
                        on_progress=on_progress,
                        cancel_event=cancel_event,
                    )
                except HandoffUnavailableError as exc:
                    return {
                        "url": final_url,
                        "title": title,
                        "status": status,
                        "tier": "camoufox",
                        "content": "",
                        "blocked": True,
                        "block_reason": str(exc),
                    }
                handoff_used = True
                # If the headed session already reached an unlocked page (including POST results),
                # return that captured content directly instead of clobbering it with a fresh GET.
                resumed_target = validate_url(capture.url, allow_private_network=allow_private_network)
                if capture.unlocked and capture.markdown.strip():
                    self.mark_url_preferred(resumed_target)
                    return {
                        "url": resumed_target,
                        "title": capture.title,
                        "status": 200,
                        "tier": "camoufox",
                        "content": capture.markdown,
                        "blocked": False,
                        "handoff_used": True,
                        "handoff_reason": "verification",
                    }
                page = self._ensure_page_locked(headless=True)
                resp = page.goto(resumed_target, wait_until="domcontentloaded", timeout=45_000)
                status = int(resp.status) if resp is not None and getattr(resp, "status", None) else 200
                if callable(getattr(page, "wait_for_timeout", None)):
                    page.wait_for_timeout(500)
                final_url, title, html, markdown = self._read_page_state_locked(page)
                if final_url.startswith(("http://", "https://")):
                    validate_url(final_url, allow_private_network=allow_private_network)
                gate = inspect_page_gate(
                    status=status,
                    url=final_url,
                    html=html,
                    extracted_text=markdown,
                    frame_urls=_collect_frame_urls(page),
                )
                if gate.needs_human_handoff:
                    return {
                        "url": final_url,
                        "title": title,
                        "status": status,
                        "tier": "camoufox",
                        "content": "",
                        "blocked": True,
                        "block_reason": f"Still gated after handoff: {gate.reason}",
                    }

            return {
                "url": final_url,
                "title": title,
                "status": status,
                "tier": "camoufox",
                "content": markdown,
                "blocked": False,
                "handoff_used": handoff_used,
                **({"handoff_reason": "verification"} if handoff_used else {}),
            }

    def open_url(
        self,
        url: str,
        *,
        wait_until: str = "domcontentloaded",
        save_path: str = "",
        cwd: str = "",
        default_download_dir: str = "",
        overwrite: bool = False,
        max_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES,
        allow_private_network: bool = False,
        auto_handoff: bool = True,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        return self._run_on_actor(
            lambda: self._open_url_impl(
                url,
                wait_until=wait_until,
                save_path=save_path,
                cwd=cwd,
                default_download_dir=default_download_dir,
                overwrite=overwrite,
                max_bytes=max_bytes,
                allow_private_network=allow_private_network,
                auto_handoff=auto_handoff,
                on_progress=on_progress,
                cancel_event=cancel_event,
            ),
            cancel_event=cancel_event,
        )

    def _open_url_impl(
        self,
        url: str,
        *,
        wait_until: str = "domcontentloaded",
        save_path: str = "",
        cwd: str = "",
        default_download_dir: str = "",
        overwrite: bool = False,
        max_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES,
        allow_private_network: bool = False,
        auto_handoff: bool = True,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        if save_path:
            preflight_download_path(save_path, cwd=cwd, overwrite=overwrite)
        target = validate_url(url, allow_private_network=allow_private_network)
        with self._lock:
            self._allow_private_network = allow_private_network
            page = self._ensure_page_locked(headless=None)
            captured_dl: list[Any] = []
            can_listen = callable(getattr(page, "on", None)) and callable(getattr(page, "remove_listener", None))

            def _on_dl(dl: Any) -> None:
                captured_dl.append(dl)

            if can_listen:
                page.on("download", _on_dl)

            resp: Any = None
            try:
                try:
                    resp = page.goto(target, wait_until=wait_until, timeout=45_000)
                except Exception as exc:
                    if not captured_dl and "Download is starting" not in str(exc):
                        raise
                    if not captured_dl and callable(getattr(page, "wait_for_timeout", None)):
                        deadline = time.monotonic() + 3.0
                        while not captured_dl and time.monotonic() < deadline:
                            page.wait_for_timeout(100)
                if captured_dl:
                    dl_base = cwd if save_path else _resolve_default_dl_dir(default_download_dir, self.downloads_dir, cwd)
                    dl_info = self._save_playwright_download(
                        captured_dl[0],
                        path=save_path,
                        cwd=dl_base,
                        overwrite=overwrite,
                        max_bytes=max_bytes,
                        allow_private_network=allow_private_network,
                        on_progress=on_progress,
                    )
                    return {
                        "url": dl_info.get("url") or target,
                        "title": dl_info.get("filename") or "",
                        "snapshot": "",
                        "blocked": False,
                        "download": dl_info,
                    }
            finally:
                if can_listen:
                    try:
                        page.remove_listener("download", _on_dl)
                    except Exception:
                        pass

            status = int(resp.status) if resp is not None and getattr(resp, "status", None) else 200
            if callable(getattr(page, "wait_for_timeout", None)):
                page.wait_for_timeout(700)
            final_url, title, html, markdown = self._read_page_state_locked(page)
            validate_url(final_url, allow_private_network=allow_private_network)
            gate = inspect_page_gate(
                status=status,
                url=final_url,
                html=html,
                extracted_text=markdown,
                frame_urls=_collect_frame_urls(page),
            )

            if gate.needs_human_handoff:
                if not auto_handoff or not gui_display_available():
                    return {
                        "url": final_url,
                        "title": title,
                        "snapshot": "",
                        "blocked": True,
                        "block_reason": gate.reason,
                    }
                try:
                    capture = self._handoff_to_user_locked(
                        final_url,
                        on_progress=on_progress,
                        cancel_event=cancel_event,
                    )
                except HandoffUnavailableError as exc:
                    return {
                        "url": final_url,
                        "title": title,
                        "snapshot": "",
                        "blocked": True,
                        "block_reason": str(exc),
                    }
                return self._resume_browser_after_handoff_locked(
                    capture,
                    wait_until=wait_until,
                    allow_private_network=allow_private_network,
                )

            snapshot = self._capture_aria_locked(page)
            return {
                "url": final_url,
                "title": title,
                "snapshot": snapshot,
                "blocked": False,
            }

    def snapshot(
        self,
        *,
        mode: str = "aria",
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        return self._run_on_actor(
            lambda: self._snapshot_impl(mode=mode, cancel_event=cancel_event),
            cancel_event=cancel_event,
        )

    def _snapshot_impl(
        self,
        *,
        mode: str = "aria",
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            page = self._ensure_session_page_locked(allow_private_network=self._allow_private_network)
            self._last_used = time.monotonic()
            if mode == "screenshot":
                png_bytes = self._capture_screenshot_locked(page, cancel_event=cancel_event)
                final_url, title = self._read_page_url_and_title_locked(page)
                return {
                    "url": final_url,
                    "title": title,
                    "content": f"[Attached page screenshot image/png ({len(png_bytes):,} bytes)]",
                    "attachments": [
                        {
                            "data": base64.b64encode(png_bytes).decode("ascii"),
                            "mime_type": "image/png",
                            "filename": "screenshot.png",
                            "source_url": final_url,
                        }
                    ],
                }
            if mode == "markdown":
                self._wait_dom_ready_best_effort(page)
                final_url, title, _html, markdown = self._read_page_state_locked(page)
                return {"url": final_url, "title": title, "content": markdown, "attachments": []}
            self._wait_dom_ready_best_effort(page)
            content = self._capture_aria_locked(page, cancel_event=cancel_event)
            final_url, title = self._read_page_url_and_title_locked(page)
            return {"url": final_url, "title": title, "content": content, "attachments": []}

    def _resolve_locator_locked(self, page: Any, ref: str) -> Any:
        if not ref:
            raise ValueError("Element ref or CSS selector is required for this action.")
        meta = self._refs.get(ref)
        if meta is not None:
            role = meta["role"]
            name = meta["name"]
            nth = int(meta["nth"])
            if name:
                loc = page.get_by_role(role, name=name, exact=True)
            else:
                loc = page.get_by_role(role, name=re.compile(r"^$"))
            return loc.nth(nth)
        if re.fullmatch(r"e\d+", ref):
            raise ValueError(
                f"Element ref {ref!r} is not in the latest snapshot (refs change after every action); "
                "call browser_snapshot() to get fresh refs."
            )
        return page.locator(ref).first

    def act(
        self,
        *,
        action: str,
        ref: str = "",
        text: str = "",
        key: str = "",
        pixels: int = 600,
        url: str = "",
        wait_ms: int = 1000,
        save_path: str = "",
        cwd: str = "",
        default_download_dir: str = "",
        overwrite: bool = False,
        max_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES,
        allow_private_network: bool = False,
        auto_handoff: bool = True,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        return self._run_on_actor(
            lambda: self._act_impl(
                action=action,
                ref=ref,
                text=text,
                key=key,
                pixels=pixels,
                url=url,
                wait_ms=wait_ms,
                save_path=save_path,
                cwd=cwd,
                default_download_dir=default_download_dir,
                overwrite=overwrite,
                max_bytes=max_bytes,
                allow_private_network=allow_private_network,
                auto_handoff=auto_handoff,
                on_progress=on_progress,
                cancel_event=cancel_event,
            ),
            cancel_event=cancel_event,
        )

    def _act_impl(
        self,
        *,
        action: str,
        ref: str = "",
        text: str = "",
        key: str = "",
        pixels: int = 600,
        url: str = "",
        wait_ms: int = 1000,
        save_path: str = "",
        cwd: str = "",
        default_download_dir: str = "",
        overwrite: bool = False,
        max_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES,
        allow_private_network: bool = False,
        auto_handoff: bool = True,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            if action == "goto":
                return self.open_url(
                    url,
                    save_path=save_path,
                    cwd=cwd,
                    default_download_dir=default_download_dir,
                    overwrite=overwrite,
                    max_bytes=max_bytes,
                    allow_private_network=allow_private_network,
                    auto_handoff=auto_handoff,
                    on_progress=on_progress,
                    cancel_event=cancel_event,
                )
            if action == "handoff":
                target_url = url.strip() if url else ""
                if not target_url:
                    live = self._find_live_page_locked()
                    if live is not None:
                        target_url = str(getattr(live, "url", "") or "")
                    elif not self._is_headless and self._last_headed_url:
                        target_url = self._last_headed_url
                    else:
                        raise RuntimeError("No browser page is open; pass url or call browser_open(url) first.")
                validated_target = validate_url(target_url, allow_private_network=allow_private_network)
                if not gui_display_available():
                    return {
                        "url": validated_target,
                        "title": "",
                        "snapshot": "",
                        "blocked": True,
                        "block_reason": "Visible browser handoff is unavailable in a headless/SSH environment.",
                    }
                try:
                    capture = self._handoff_to_user_locked(
                        validated_target,
                        reason="interaction",
                        on_progress=on_progress,
                        cancel_event=cancel_event,
                    )
                except HandoffUnavailableError as exc:
                    return {
                        "url": validated_target,
                        "title": "",
                        "snapshot": "",
                        "blocked": True,
                        "block_reason": str(exc),
                    }
                return self._resume_browser_after_handoff_locked(
                    capture,
                    handoff_reason="interaction",
                    allow_private_network=allow_private_network,
                )
            self._allow_private_network = allow_private_network
            page = self._ensure_session_page_locked(allow_private_network=allow_private_network)
            self._last_used = time.monotonic()

            downloaded_info: dict[str, Any] | None = None
            if action in ("click", "press"):
                if save_path:
                    preflight_download_path(save_path, cwd=cwd, overwrite=overwrite)
                is_pdfjs_save = action == "click" and self._is_pdfjs_save_button_locked(page, ref)
                dl_base = cwd if save_path else _resolve_default_dl_dir(default_download_dir, self.downloads_dir, cwd)
                cur_pdf_url = str(getattr(page, "url", "") or "")
                if is_pdfjs_save and cur_pdf_url.startswith(("http://", "https://")):
                    downloaded_info = self._download_url_impl(
                        cur_pdf_url,
                        path=save_path,
                        cwd=dl_base,
                        overwrite=overwrite,
                        max_bytes=max_bytes,
                        allow_private_network=allow_private_network,
                        auto_handoff=auto_handoff,
                        prefer_non_navigating=True,
                        on_progress=on_progress,
                        cancel_event=cancel_event,
                    )
                    if downloaded_info.get("blocked"):
                        return {
                            "url": downloaded_info.get("url") or cur_pdf_url,
                            "title": "",
                            "snapshot": "",
                            "blocked": True,
                            "block_reason": str(downloaded_info.get("block_reason") or "Download blocked."),
                        }
                else:
                    dl_obj = self._run_navigable_action_locked(page, action=action, ref=ref, key=key)
                    if dl_obj is not None:
                        downloaded_info = self._save_playwright_download(
                            dl_obj,
                            path=save_path,
                            cwd=dl_base,
                            overwrite=overwrite,
                            max_bytes=max_bytes,
                            allow_private_network=allow_private_network,
                            on_progress=on_progress,
                        )
            elif action == "fill":
                self._resolve_locator_locked(page, ref).fill(text, timeout=15_000)
            elif action == "type":
                loc = self._resolve_locator_locked(page, ref)
                loc.click(timeout=15_000)
                page.keyboard.type(text)
            elif action == "scroll":
                self._scroll_page_locked(page, int(pixels))
            elif action == "back":
                page.go_back(wait_until="domcontentloaded", timeout=30_000)
            elif action == "forward":
                page.go_forward(wait_until="domcontentloaded", timeout=30_000)
            elif action == "wait":
                page.wait_for_timeout(max(100, min(15_000, int(wait_ms))))
            else:
                raise ValueError(f"Unsupported browser action: {action!r}")

            if callable(getattr(page, "wait_for_timeout", None)) and action not in ("wait", "click", "press"):
                page.wait_for_timeout(350)

            try:
                final_url, title, html, markdown = self._read_page_state_locked(page)
            except Exception:
                # A late navigation can destroy the execution context mid-read; wait once and retry.
                if callable(getattr(page, "wait_for_load_state", None)):
                    try:
                        page.wait_for_load_state("domcontentloaded", timeout=10_000)
                    except Exception:
                        pass
                final_url, title, html, markdown = self._read_page_state_locked(page)
            if final_url.startswith(("http://", "https://")):
                validate_url(final_url, allow_private_network=allow_private_network)
            gate = inspect_page_gate(
                status=200,
                url=final_url,
                html=html,
                extracted_text=markdown,
                frame_urls=_collect_frame_urls(page),
            )
            if downloaded_info is None and gate.needs_human_handoff and auto_handoff and gui_display_available():
                try:
                    capture = self._handoff_to_user_locked(
                        final_url,
                        on_progress=on_progress,
                        cancel_event=cancel_event,
                    )
                except HandoffUnavailableError as exc:
                    return {
                        "url": final_url,
                        "title": title,
                        "snapshot": "",
                        "blocked": True,
                        "block_reason": str(exc),
                    }
                return self._resume_browser_after_handoff_locked(
                    capture,
                    allow_private_network=allow_private_network,
                )

            try:
                snapshot = self._capture_aria_locked(page)
            except Exception:
                if callable(getattr(page, "wait_for_load_state", None)):
                    try:
                        page.wait_for_load_state("domcontentloaded", timeout=10_000)
                    except Exception:
                        pass
                final_url, title, _html, _markdown = self._read_page_state_locked(page)
                snapshot = self._capture_aria_locked(page)
            out: dict[str, Any] = {
                "url": final_url,
                "title": title,
                "snapshot": snapshot,
                "blocked": False,
            }
            if downloaded_info is not None:
                out["download"] = downloaded_info
            return out

    def _scroll_page_locked(self, page: Any, pixels: int) -> None:
        """Move pointer to the viewport center before wheeling so nested scroll containers (e.g. pdf.js) scroll."""
        cx, cy = 640.0, 430.0
        try:
            vp = getattr(page, "viewport_size", None)
            if isinstance(vp, dict) and vp.get("width") and vp.get("height"):
                cx, cy = float(vp["width"]) / 2.0, float(vp["height"]) / 2.0
            elif callable(getattr(page, "evaluate", None)):
                dims = page.evaluate("() => [window.innerWidth || 0, window.innerHeight || 0]")
                if isinstance(dims, (list, tuple)) and len(dims) == 2 and dims[0] and dims[1]:
                    cx, cy = float(dims[0]) / 2.0, float(dims[1]) / 2.0
        except Exception:
            pass
        mouse = getattr(page, "mouse", None)
        if mouse is not None and callable(getattr(mouse, "move", None)):
            try:
                mouse.move(cx, cy)
            except Exception:
                pass
        if mouse is not None:
            mouse.wheel(0, pixels)

    def _is_pdfjs_save_button_locked(self, page: Any, ref: str) -> bool:
        """Detect clicks on Firefox's built-in pdf.js Save button (which bypasses Playwright download events)."""
        if not ref:
            return False
        try:
            loc = self._resolve_locator_locked(page, ref)
            if not callable(getattr(loc, "evaluate", None)):
                return False
            return bool(
                loc.evaluate(
                    "el => Boolean(document.querySelector('#viewerContainer')) && "
                    "['downloadButton', 'secondaryDownload'].includes(el.id || '')"
                )
            )
        except Exception:
            return False

    def _save_playwright_download(
        self,
        download: Any,
        *,
        path: str = "",
        cwd: str = "",
        overwrite: bool = False,
        max_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES,
        allow_private_network: bool = False,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        """Persist a Playwright Download object safely to disk with SSRF, size, and atomic-commit checks."""
        started = time.monotonic()
        dl_url = str(getattr(download, "url", "") or "")
        if dl_url.startswith(("http://", "https://")):
            validate_url(dl_url, allow_private_network=allow_private_network)
        suggested = str(getattr(download, "suggested_filename", "") or "")
        auto_uniquify = is_directory_save_target(path, cwd=cwd)
        dest = resolve_download_path(
            path,
            cwd=cwd,
            url=dl_url,
            suggested_filename=suggested,
            overwrite=overwrite,
        )
        if on_progress is not None:
            on_progress({
                "kind": "download_progress",
                "url": dl_url,
                "path": str(dest),
                "filename": dest.name,
                "content_type": "application/octet-stream",
                "bytes_downloaded": 0,
                "total_bytes": None,
                "speed_bps": 0.0,
                "eta_seconds": None,
            })

        failure = download.failure() if callable(getattr(download, "failure", None)) else None
        if failure:
            raise RuntimeError(f"Browser download failed: {failure}")

        part_path = create_temp_part_file(dest.parent)
        try:
            download.save_as(str(part_path))
            size = part_path.stat().st_size if part_path.exists() else 0
            if max_bytes > 0 and size > max_bytes:
                limit_mb = max_bytes / (1024 * 1024)
                raise ValueError(
                    f"Downloaded file ({size / (1024 * 1024):.1f} MB) exceeds web_search.max_download_mb ({limit_mb:g} MB)."
                )
            dest = commit_temp_file(part_path, dest, overwrite=overwrite, auto_uniquify=auto_uniquify)
            part_path = None
        finally:
            if part_path is not None and part_path.exists():
                try:
                    part_path.unlink()
                except OSError:
                    pass

        elapsed = max(0.001, time.monotonic() - started)
        if on_progress is not None:
            on_progress({
                "kind": "download_progress",
                "url": dl_url,
                "path": str(dest),
                "filename": dest.name,
                "content_type": "application/octet-stream",
                "bytes_downloaded": size,
                "total_bytes": size,
                "speed_bps": size / elapsed,
                "eta_seconds": 0.0,
            })
        return {
            "url": dl_url,
            "path": str(dest),
            "filename": dest.name,
            "bytes_written": size,
            "total_bytes": size,
            "content_type": "application/octet-stream",
            "elapsed_seconds": elapsed,
            "tier": "camoufox",
        }

    def _extract_context_cookies_and_ua_locked(self, target_url: str) -> tuple[dict[str, str], str]:
        cookies_map: dict[str, str] = {}
        ua = ""
        if self._context is not None and callable(getattr(self._context, "cookies", None)):
            try:
                for ck in self._context.cookies([target_url]):
                    name = str(ck.get("name") or "")
                    if name:
                        cookies_map[name] = str(ck.get("value") or "")
            except Exception:
                pass
        if self._page is not None and callable(getattr(self._page, "evaluate", None)):
            try:
                ua = str(self._page.evaluate("() => navigator.userAgent") or "")
            except Exception:
                pass
        return cookies_map, ua

    def download_url(
        self,
        url: str,
        *,
        path: str = "",
        cwd: str = "",
        overwrite: bool = False,
        max_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES,
        allow_private_network: bool = False,
        auto_handoff: bool = True,
        http_fetcher: CurlCffiFetcher | None = None,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        return self._run_on_actor(
            lambda: self._download_url_impl(
                url,
                path=path,
                cwd=cwd,
                overwrite=overwrite,
                max_bytes=max_bytes,
                allow_private_network=allow_private_network,
                auto_handoff=auto_handoff,
                http_fetcher=http_fetcher,
                on_progress=on_progress,
                cancel_event=cancel_event,
            ),
            cancel_event=cancel_event,
        )

    def _download_url_impl(
        self,
        url: str,
        *,
        path: str = "",
        cwd: str = "",
        overwrite: bool = False,
        max_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES,
        allow_private_network: bool = False,
        auto_handoff: bool = True,
        prefer_non_navigating: bool = False,
        http_fetcher: CurlCffiFetcher | None = None,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        preflight_download_path(path, cwd=cwd, overwrite=overwrite)
        target = validate_url(url, allow_private_network=allow_private_network)
        fetcher = http_fetcher if http_fetcher is not None else CurlCffiFetcher()

        with self._lock:
            self._allow_private_network = allow_private_network
            page = self._ensure_page_locked(headless=None)
            cookies_map, ua = self._extract_context_cookies_and_ua_locked(target)
            headers = {"User-Agent": ua} if ua else None

            # 1. Fast cookie-backed streaming download using the persistent browser profile's cookies
            # (also used when prefer_non_navigating=True so saving from pdf.js doesn't reload the viewer tab).
            if cookies_map or prefer_non_navigating:
                dl_res = fetcher.download(
                    target,
                    path=path,
                    cwd=cwd,
                    overwrite=overwrite,
                    max_bytes=max_bytes,
                    allow_private_network=allow_private_network,
                    headers=headers,
                    cookies=cookies_map or None,
                    on_progress=on_progress,
                    cancel_event=cancel_event,
                )
                if dl_res.path:
                    return {
                        "url": dl_res.url,
                        "status": dl_res.status,
                        "path": dl_res.path,
                        "filename": dl_res.filename,
                        "content_type": dl_res.content_type,
                        "bytes_written": dl_res.bytes_written,
                        "total_bytes": dl_res.total_bytes,
                        "elapsed_seconds": dl_res.elapsed_seconds,
                        "tier": "camoufox",
                        "blocked": False,
                        "handoff_used": False,
                    }

            # 2. Navigate in headless Camoufox while listening for Playwright downloads.
            captured_dl: list[Any] = []
            can_listen = callable(getattr(page, "on", None)) and callable(getattr(page, "remove_listener", None))

            def _on_dl(dl: Any) -> None:
                captured_dl.append(dl)

            if can_listen:
                page.on("download", _on_dl)

            resp: Any = None
            handoff_used = False
            try:
                try:
                    resp = page.goto(target, wait_until="commit", timeout=45_000)
                except Exception as exc:
                    if not captured_dl and "Download is starting" not in str(exc):
                        raise
                    if not captured_dl and callable(getattr(page, "wait_for_timeout", None)):
                        deadline = time.monotonic() + 3.0
                        while not captured_dl and time.monotonic() < deadline:
                            page.wait_for_timeout(100)
                if captured_dl:
                    info = self._save_playwright_download(
                        captured_dl[0],
                        path=path,
                        cwd=cwd,
                        overwrite=overwrite,
                        max_bytes=max_bytes,
                        allow_private_network=allow_private_network,
                        on_progress=on_progress,
                    )
                    return {**info, "status": 200, "blocked": False, "handoff_used": False}

                status = int(resp.status) if resp is not None and getattr(resp, "status", None) else 200
                resp_headers = getattr(resp, "headers", None) or {}
                resp_ct = str(resp_headers.get("content-type") or resp_headers.get("Content-Type") or "").strip()
                mime = resp_ct.split(";", 1)[0].strip().lower() or "application/octet-stream"
                content_disp = str(
                    resp_headers.get("content-disposition") or resp_headers.get("Content-Disposition") or ""
                )

                # Direct binary/non-HTML response (e.g., inline PDF viewer): save body directly to disk.
                if status < 400 and mime != "text/html" and resp is not None and callable(getattr(resp, "body", None)):
                    direct_url = validate_url(
                        str(getattr(resp, "url", "") or target),
                        allow_private_network=allow_private_network,
                    )
                    return self._write_playwright_response_to_disk(
                        resp,
                        url=direct_url,
                        status=status,
                        mime=mime,
                        content_disp=content_disp,
                        headers=resp_headers,
                        path=path,
                        cwd=cwd,
                        overwrite=overwrite,
                        max_bytes=max_bytes,
                        handoff_used=False,
                        on_progress=on_progress,
                    )

                # Wait briefly for JS challenge/hydration, then inspect gate.
                if callable(getattr(page, "wait_for_timeout", None)):
                    page.wait_for_timeout(700)
                final_url, _title, html, md = self._read_page_state_locked(page)
                if final_url.startswith(("http://", "https://")):
                    validate_url(final_url, allow_private_network=allow_private_network)
                gate = inspect_page_gate(
                    status=status,
                    url=final_url,
                    html=html,
                    extracted_text=md,
                    frame_urls=_collect_frame_urls(page),
                )

                if gate.needs_human_handoff:
                    if not auto_handoff or not gui_display_available():
                        return {
                            "url": final_url,
                            "status": status,
                            "path": "",
                            "filename": "",
                            "content_type": mime,
                            "bytes_written": 0,
                            "tier": "camoufox",
                            "blocked": True,
                            "block_reason": gate.reason,
                            "handoff_used": False,
                        }
                    try:
                        capture = self._handoff_to_user_locked(
                            final_url,
                            reason="verification",
                            on_progress=on_progress,
                            cancel_event=cancel_event,
                        )
                    except HandoffUnavailableError as exc:
                        return {
                            "url": final_url,
                            "status": status,
                            "path": "",
                            "filename": "",
                            "content_type": mime,
                            "bytes_written": 0,
                            "tier": "camoufox",
                            "blocked": True,
                            "block_reason": str(exc),
                            "handoff_used": False,
                        }
                    handoff_used = True
                    target = validate_url(capture.url, allow_private_network=allow_private_network)
                    page = self._ensure_page_locked(headless=None if capture.window_kept_open else True)
                elif status < 400 and mime == "text/html" and html:
                    # Normal rendered HTML page (not gated): save the rendered DOM directly to disk.
                    encoded = html.encode("utf-8")

                    class _HtmlResp:
                        @staticmethod
                        def body() -> bytes:
                            return encoded

                    return self._write_playwright_response_to_disk(
                        _HtmlResp(),
                        url=final_url or target,
                        status=status,
                        mime="text/html",
                        content_disp=content_disp,
                        path=path,
                        cwd=cwd,
                        overwrite=overwrite,
                        max_bytes=max_bytes,
                        handoff_used=False,
                        on_progress=on_progress,
                    )

                # Retry cookie-backed streaming after browser clearance/handoff.
                cookies_map, ua = self._extract_context_cookies_and_ua_locked(target)
                headers = {"User-Agent": ua} if ua else None
                dl_res = fetcher.download(
                    target,
                    path=path,
                    cwd=cwd,
                    overwrite=overwrite,
                    max_bytes=max_bytes,
                    allow_private_network=allow_private_network,
                    headers=headers,
                    cookies=cookies_map or None,
                    on_progress=on_progress,
                    cancel_event=cancel_event,
                )
                if dl_res.path:
                    return {
                        "url": dl_res.url,
                        "status": dl_res.status,
                        "path": dl_res.path,
                        "filename": dl_res.filename,
                        "content_type": dl_res.content_type,
                        "bytes_written": dl_res.bytes_written,
                        "total_bytes": dl_res.total_bytes,
                        "elapsed_seconds": dl_res.elapsed_seconds,
                        "tier": "camoufox",
                        "blocked": False,
                        "handoff_used": handoff_used,
                        **({"handoff_reason": "verification"} if handoff_used else {}),
                    }

                # Final fallback: Playwright's own context.request.get with hop-by-hop redirect SSRF validation.
                api_req = getattr(self._context, "request", None)
                if api_req is not None and callable(getattr(api_req, "get", None)):
                    hop_url = target
                    api_resp = None
                    try:
                        for _ in range(MAX_REDIRECTS + 1):
                            api_resp = api_req.get(hop_url, timeout=60_000, max_redirects=0)
                            api_status = int(getattr(api_resp, "status", 200))
                            api_headers = getattr(api_resp, "headers", None) or {}
                            if api_status in (301, 302, 303, 307, 308):
                                loc = api_headers.get("location") or api_headers.get("Location")
                                if not loc:
                                    break
                                if callable(getattr(api_resp, "dispose", None)):
                                    try:
                                        api_resp.dispose()
                                    except Exception:
                                        pass
                                api_resp = None
                                hop_url = validate_url(
                                    urljoin(hop_url, str(loc)),
                                    allow_private_network=allow_private_network,
                                )
                                continue
                            break
                        else:
                            raise RuntimeError(f"Too many redirects (>{MAX_REDIRECTS}) downloading {target} via Camoufox.")
                        assert api_resp is not None
                        api_status = int(getattr(api_resp, "status", 200))
                        if api_status >= 400:
                            raise RuntimeError(f"HTTP {api_status} downloading {hop_url} via Camoufox.")
                        api_headers = getattr(api_resp, "headers", None) or {}
                        api_ct = str(api_headers.get("content-type") or api_headers.get("Content-Type") or "")
                        api_mime = api_ct.split(";", 1)[0].strip().lower() or "application/octet-stream"
                        api_cd = str(
                            api_headers.get("content-disposition") or api_headers.get("Content-Disposition") or ""
                        )
                        final_api_url = validate_url(
                            str(getattr(api_resp, "url", "") or hop_url),
                            allow_private_network=allow_private_network,
                        )
                        return self._write_playwright_response_to_disk(
                            api_resp,
                            url=final_api_url,
                            status=api_status,
                            mime=api_mime,
                            content_disp=api_cd,
                            headers=api_headers,
                            path=path,
                            cwd=cwd,
                            overwrite=overwrite,
                            max_bytes=max_bytes,
                            handoff_used=handoff_used,
                            on_progress=on_progress,
                        )
                    finally:
                        if api_resp is not None and callable(getattr(api_resp, "dispose", None)):
                            try:
                                api_resp.dispose()
                            except Exception:
                                pass

                reason = dl_res.gate.reason if dl_res.gate else f"HTTP {dl_res.status} downloading {target}."
                return {
                    "url": dl_res.url,
                    "status": dl_res.status,
                    "path": "",
                    "filename": "",
                    "content_type": dl_res.content_type,
                    "bytes_written": 0,
                    "tier": "camoufox",
                    "blocked": True,
                    "block_reason": reason,
                    "handoff_used": handoff_used,
                    **({"handoff_reason": "verification"} if handoff_used else {}),
                }
            finally:
                if can_listen:
                    try:
                        page.remove_listener("download", _on_dl)
                    except Exception:
                        pass

    @staticmethod
    def _write_playwright_response_to_disk(
        resp: Any,
        *,
        url: str,
        status: int,
        mime: str,
        content_disp: str,
        path: str,
        cwd: str,
        overwrite: bool,
        max_bytes: int,
        handoff_used: bool,
        on_progress: Callable[[dict[str, Any]], None] | None,
        headers: Any = None,
    ) -> dict[str, Any]:
        started = time.monotonic()
        declared_cl = CurlCffiFetcher._parse_content_length(headers)
        if max_bytes > 0 and declared_cl is not None and declared_cl > max_bytes:
            limit_mb = max_bytes / (1024 * 1024)
            raise ValueError(
                f"Remote file ({declared_cl / (1024 * 1024):.1f} MB) exceeds web_search.max_download_mb ({limit_mb:g} MB)."
            )
        raw_bytes = bytes(resp.body())
        if max_bytes > 0 and len(raw_bytes) > max_bytes:
            limit_mb = max_bytes / (1024 * 1024)
            raise ValueError(
                f"Downloaded file ({len(raw_bytes) / (1024 * 1024):.1f} MB) exceeds web_search.max_download_mb ({limit_mb:g} MB)."
            )
        auto_uniquify = is_directory_save_target(path, cwd=cwd)
        dest = resolve_download_path(
            path,
            cwd=cwd,
            url=url,
            content_disposition=content_disp,
            content_type=mime,
            overwrite=overwrite,
        )
        part_path = create_temp_part_file(dest.parent)
        try:
            part_path.write_bytes(raw_bytes)
            dest = commit_temp_file(part_path, dest, overwrite=overwrite, auto_uniquify=auto_uniquify)
            part_path = None
        finally:
            if part_path is not None and part_path.exists():
                try:
                    part_path.unlink()
                except OSError:
                    pass
        elapsed = max(0.001, time.monotonic() - started)
        if on_progress is not None:
            on_progress({
                "kind": "download_progress",
                "url": url,
                "path": str(dest),
                "filename": dest.name,
                "content_type": mime,
                "bytes_downloaded": len(raw_bytes),
                "total_bytes": len(raw_bytes),
                "speed_bps": len(raw_bytes) / elapsed,
                "eta_seconds": 0.0,
            })
        return {
            "url": url,
            "status": status,
            "path": str(dest),
            "filename": dest.name,
            "content_type": mime,
            "bytes_written": len(raw_bytes),
            "total_bytes": len(raw_bytes),
            "elapsed_seconds": elapsed,
            "tier": "camoufox",
            "blocked": False,
            "handoff_used": handoff_used,
            **({"handoff_reason": "verification"} if handoff_used else {}),
        }

    def _run_navigable_action_locked(self, page: Any, *, action: str, ref: str, key: str) -> Any:
        """Execute click/press, waiting through triggered navigations and returning any Download event."""
        prev_url = str(getattr(page, "url", "") or "")
        nav_requests = 0
        nav_settled = 0
        captured_download: list[Any] = []
        can_listen = callable(getattr(page, "on", None)) and callable(getattr(page, "remove_listener", None))

        def _on_request(req: Any) -> None:
            nonlocal nav_requests
            try:
                is_nav = getattr(req, "is_navigation_request", None)
                if (is_nav() if callable(is_nav) else bool(is_nav)) and getattr(req, "frame", None) == getattr(
                    page, "main_frame", None
                ):
                    nav_requests += 1
            except Exception:
                pass

        def _on_dcl(*_args: Any) -> None:
            nonlocal nav_settled
            nav_settled += 1

        def _on_download(dl: Any) -> None:
            nonlocal nav_settled
            captured_download.append(dl)
            nav_settled += 1

        def _on_failed(req: Any) -> None:
            nonlocal nav_settled
            try:
                is_nav = getattr(req, "is_navigation_request", None)
                if (is_nav() if callable(is_nav) else bool(is_nav)) and getattr(req, "frame", None) == getattr(
                    page, "main_frame", None
                ):
                    nav_settled += 1
            except Exception:
                pass

        if can_listen:
            page.on("request", _on_request)
            page.on("domcontentloaded", _on_dcl)
            page.on("requestfailed", _on_failed)
            page.on("download", _on_download)

        try:
            if action == "click":
                self._resolve_locator_locked(page, ref).click(timeout=15_000)
            elif action == "press":
                if not key:
                    raise ValueError("key is required for press action.")
                if ref:
                    self._resolve_locator_locked(page, ref).press(key, timeout=15_000)
                else:
                    page.keyboard.press(key)

            if callable(getattr(page, "wait_for_timeout", None)):
                page.wait_for_timeout(350)

            # If click/press started a main-frame navigation (e.g., form submit or redirect),
            # wait until its destination document commits and finishes DOMContentLoaded.
            if nav_requests > 0 and nav_settled == 0:
                deadline = time.monotonic() + 12.0
                while nav_settled == 0 and time.monotonic() < deadline:
                    if callable(getattr(page, "wait_for_timeout", None)):
                        page.wait_for_timeout(100)
                    else:
                        time.sleep(0.1)

            cur_url = str(getattr(page, "url", "") or "")
            if not captured_download and (nav_requests > 0 or (cur_url and cur_url != prev_url)):
                if callable(getattr(page, "wait_for_load_state", None)):
                    try:
                        page.wait_for_load_state("domcontentloaded", timeout=10_000)
                    except Exception:
                        pass
                if callable(getattr(page, "wait_for_timeout", None)):
                    page.wait_for_timeout(250)
            return captured_download[0] if captured_download else None
        finally:
            if can_listen:
                for ev, cb in (
                    ("request", _on_request),
                    ("domcontentloaded", _on_dcl),
                    ("requestfailed", _on_failed),
                    ("download", _on_download),
                ):
                    try:
                        page.remove_listener(ev, cb)
                    except Exception:
                        pass
