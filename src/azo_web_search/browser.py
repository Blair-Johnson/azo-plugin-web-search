"""Persistent Camoufox browser manager with pinned fingerprints and headless<->headed handoff."""

from __future__ import annotations

import base64
from collections.abc import Callable
import ctypes
from dataclasses import dataclass
import json
import os
from pathlib import Path
import queue
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
from urllib.parse import urljoin

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

from azo_web_search.fetch import (
    DEFAULT_MAX_DOWNLOAD_BYTES,
    MAX_BINARY_ATTACHMENT_BYTES,
    MAX_REDIRECTS,
    MAX_RESPONSE_BYTES,
    CurlCffiFetcher,
    _filename_from_url,
    _is_binary_attachment_mime,
    _is_raw_text_response,
    commit_temp_file,
    create_temp_part_file,
    extract_markdown,
    inspect_page_gate,
    is_directory_save_target,
    is_escalatable_http_error,
    preflight_download_path,
    resolve_download_path,
)
from azo_web_search.security import UnsafeURLError, canonicalize_url, extract_domain, validate_url

HEADED_LAUNCH_TIMEOUT_MS = 20_000
HEADLESS_LAUNCH_TIMEOUT_MS = 30_000
_JS_CHALLENGE_SETTLE_TIMEOUT_S = 5.0
_JS_CHALLENGE_POLL_MS = 250
_DISPLAY_ABSENT_ERR_RE = re.compile(
    r"(unable to open display|cannot open display|no display name|failed to connect to wayland|xserver)",
    re.IGNORECASE,
)
_PROFILE_LOCKED_ERR_RE = re.compile(
    r"(only one copy of camoufox|already open|already running|profile.*in use)",
    re.IGNORECASE,
)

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


class HandoffUnavailableError(RuntimeError):
    """Raised when launching a visible headed browser fails (e.g. stale DISPLAY/Wayland socket)."""


def _darwin_console_gui_available() -> bool:
    """Probe macOS CoreGraphics session dictionary to verify an active unlocked console GUI."""
    try:
        cg = ctypes.CDLL("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics")
        cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    except OSError:
        return True

    cg.CGSessionCopyCurrentDictionary.restype = ctypes.c_void_p
    cg.CGSessionCopyCurrentDictionary.argtypes = []
    cf.CFRelease.argtypes = [ctypes.c_void_p]
    cf.CFRelease.restype = None
    cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
    cf.CFStringCreateWithCString.restype = ctypes.c_void_p
    cf.CFDictionaryGetValue.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    cf.CFDictionaryGetValue.restype = ctypes.c_void_p
    cf.CFBooleanGetTypeID.argtypes = []
    cf.CFBooleanGetTypeID.restype = ctypes.c_ulong
    cf.CFGetTypeID.argtypes = [ctypes.c_void_p]
    cf.CFGetTypeID.restype = ctypes.c_ulong
    cf.CFBooleanGetValue.argtypes = [ctypes.c_void_p]
    cf.CFBooleanGetValue.restype = ctypes.c_bool

    session_dict = cg.CGSessionCopyCurrentDictionary()
    if not session_dict:
        return False

    k_cf_string_encoding_utf8 = 0x08000100
    bool_type_id = cf.CFBooleanGetTypeID()

    def _get_bool(key_name: bytes) -> bool | None:
        cf_key = cf.CFStringCreateWithCString(None, key_name, k_cf_string_encoding_utf8)
        if not cf_key:
            return None
        try:
            val = cf.CFDictionaryGetValue(session_dict, cf_key)
            if not val:
                return None
            if cf.CFGetTypeID(val) == bool_type_id:
                return bool(cf.CFBooleanGetValue(val))
            return None
        finally:
            cf.CFRelease(cf_key)

    try:
        on_console = _get_bool(b"kCGSSessionOnConsoleKey")
        if on_console is False:
            return False
        screen_locked = _get_bool(b"CGSSessionScreenIsLocked")
        if screen_locked is True:
            return False
        return True
    finally:
        cf.CFRelease(session_dict)


def gui_display_available() -> bool:
    """Return True if opening a visible browser window is likely supported."""
    if sys.platform == "darwin":
        if os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_TTY"):
            return False
        return _darwin_console_gui_available()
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


def _extract_driver_pid(cm: Any) -> int | None:
    """Return Playwright Node driver PID for an active or launching Camoufox context manager."""
    if cm is None:
        return None
    pw = getattr(cm, "_playwright", None)
    if pw is None:
        return None
    try:
        from camoufox.utils import driver_pid

        pid = driver_pid(pw)
        return int(pid) if pid else None
    except Exception:
        try:
            impl = getattr(pw, "_impl_obj", pw)
            return int(impl._connection._transport._proc.pid)
        except Exception:
            return None


def _list_posix_processes() -> list[tuple[int, int, int, str]]:
    """Return list of `(pid, ppid, pgid, args)` via `ps` on POSIX systems."""
    if os.name != "posix":
        return []
    try:
        proc = subprocess.run(
            ["ps", "-axo", "pid=,ppid=,pgid=,args="],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
    except Exception:
        return []
    out: list[tuple[int, int, int, str]] = []
    for line in (proc.stdout or "").splitlines():
        parts = line.strip().split(None, 3)
        if len(parts) < 4:
            continue
        try:
            out.append((int(parts[0]), int(parts[1]), int(parts[2]), parts[3]))
        except ValueError:
            continue
    return out


def _force_kill_browser_processes(
    *,
    driver_pid: int | None,
    profile_dir: Path | None,
    grace_seconds: float = 0.4,
) -> bool:
    """Safely terminate Playwright driver (PID only) and detached Camoufox children.

    Playwright spawns its Node `run-driver` in Python's own PGID, while Node spawns
    Camoufox with `detached: true` in its own PGID. We NEVER call `os.killpg` on
    `driver_pid` or on our own process group.
    """
    if os.name != "posix":
        return False

    my_pid = os.getpid()
    my_pgrp = os.getpgrp()
    procs = _list_posix_processes()

    child_pids: list[int] = []
    detached_pgids: set[int] = set()
    profile_str = str(profile_dir) if profile_dir is not None else ""

    for pid, ppid, pgid, args in procs:
        if pid == my_pid:
            continue
        is_driver_child = driver_pid is not None and ppid == driver_pid
        is_profile_match = False
        if profile_str and "-profile" in args:
            tokens = args.split()
            for idx, tok in enumerate(tokens):
                if tok == "-profile" and idx + 1 < len(tokens) and tokens[idx + 1] == profile_str:
                    is_profile_match = True
                    break
        if is_driver_child or is_profile_match:
            child_pids.append(pid)
            if pgid == pid and pgid != my_pgrp:
                detached_pgids.add(pgid)

    targets_pids: set[int] = set(child_pids)
    if driver_pid is not None and driver_pid != my_pid:
        targets_pids.add(driver_pid)

    if not targets_pids and not detached_pgids:
        return False

    def _signal_all(sig: int) -> None:
        for pgid in detached_pgids:
            try:
                os.killpg(pgid, sig)
            except OSError:
                pass
        for pid in targets_pids:
            try:
                os.kill(pid, sig)
            except OSError:
                pass

    _signal_all(signal.SIGTERM)
    deadline = time.monotonic() + max(0.05, grace_seconds)
    while time.monotonic() < deadline:
        alive = False
        for pid in targets_pids:
            try:
                os.kill(pid, 0)
                alive = True
                break
            except ProcessLookupError:
                continue
            except PermissionError:
                alive = True
                break
        if not alive:
            return True
        time.sleep(0.05)

    _signal_all(signal.SIGKILL)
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
    """Latest page state captured from the visible headed window before the user closed it."""

    url: str
    title: str = ""
    html: str = ""
    markdown: str = ""
    unlocked: bool = False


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

        # Lightweight locks NEVER held across Playwright I/O (actor thread serializes all browser ops).
        self._prefs_lock = threading.Lock()
        self._ctl_lock = threading.Lock()
        self._profile_lock = threading.Lock()
        self._actor_lock = threading.Lock()

        # Browser state (owned exclusively by the active actor thread generation).
        self._cm: Any = None
        self._launching_cm: Any = None
        self._context: Any = None
        self._page: Any = None
        self._is_headless: bool = True
        self._allow_private_network: bool = False
        self._base_launch_options: dict[str, Any] | None = None
        self._refs: dict[str, dict[str, Any]] = {}
        self._last_used: float = time.monotonic()
        self._active_ops: int = 0
        self._active_cancel_event: threading.Event | None = None
        self._aborted_actor_gen: int | None = None
        self._close_epoch: int = 0
        self._headed_unavailable_reason: str | None = None

        # Cross-process profile lock / ephemeral profile state (protected by _profile_lock).
        self._profile_gen: int = 0
        self._primary_lock_fd: int | None = None
        self._ephemeral_dir: Path | None = None
        self._ephemeral_lock_fd: int | None = None
        self._active_user_data_dir: Path | None = None

        self._preferred_urls: set[str] = self._load_preferred_urls()

        # Playwright's sync API is thread-affine: every browser lifecycle and
        # page call executes on a dedicated actor thread bound to (work_q, actor_gen).
        self._actor_gen: int = 0
        self._work_q: queue.Queue[
            tuple[Callable[[], Any] | None, list[Any], threading.Event, threading.Event | None, list[bool]]
        ] = queue.Queue()
        self._actor_thread: threading.Thread | None = None

    def _current_close_epoch(self) -> int:
        with self._ctl_lock:
            return self._close_epoch

    def _is_op_cancelled(self, cancel_event: threading.Event | None, start_epoch: int) -> bool:
        if cancel_event is not None and cancel_event.is_set():
            return True
        with self._ctl_lock:
            return self._close_epoch != start_epoch

    def _ensure_actor_started_locked(
        self,
    ) -> tuple[
        threading.Thread,
        queue.Queue[tuple[Callable[[], Any] | None, list[Any], threading.Event, threading.Event | None, list[bool]]],
        int,
    ]:
        if self._actor_thread is None or not self._actor_thread.is_alive():
            self._actor_gen += 1
            gen = self._actor_gen
            work_q: queue.Queue[
                tuple[Callable[[], Any] | None, list[Any], threading.Event, threading.Event | None, list[bool]]
            ] = queue.Queue()
            self._work_q = work_q
            actor = threading.Thread(
                target=self._actor_loop,
                args=(work_q, gen),
                name=f"azo-camoufox-actor-{gen}",
                daemon=True,
            )
            self._actor_thread = actor
            actor.start()
        return self._actor_thread, self._work_q, self._actor_gen

    def _run_on_actor(
        self,
        fn: Callable[[], Any],
        *,
        cancel_event: threading.Event | None = None,
        wait_timeout: float | None = None,
    ) -> Any:
        if cancel_event is not None and cancel_event.is_set():
            raise RuntimeError("Browser operation cancelled.")
        with self._actor_lock:
            is_on_actor = self._actor_thread is not None and threading.current_thread() is self._actor_thread
            if not is_on_actor:
                _actor, work_q, gen = self._ensure_actor_started_locked()
        if is_on_actor:
            return fn()

        def _wrapped() -> Any:
            with self._actor_lock:
                if self._actor_gen != gen:
                    raise RuntimeError("Browser actor was detached.")
            with self._ctl_lock:
                self._active_ops += 1
                self._active_cancel_event = cancel_event
            try:
                return fn()
            finally:
                with self._actor_lock:
                    is_current = self._actor_gen == gen
                if is_current:
                    with self._ctl_lock:
                        self._active_ops = max(0, self._active_ops - 1)
                        if self._active_cancel_event is cancel_event:
                            self._active_cancel_event = None
                        was_aborted = self._aborted_actor_gen == gen
                        if was_aborted:
                            self._aborted_actor_gen = None
                        self._last_used = time.monotonic()
                        has_cm = self._cm is not None
                    if was_aborted:
                        # Tear down the force-killed Playwright context cleanly on its owning actor
                        # thread (preventing sync-API event-loop leaks) and release profile.lock.
                        self._close_locked(keep_profile=False)
                    elif not has_cm:
                        # Invariant: if the current actor generation finished a top-level op with
                        # no open browser context, immediately release any held profile lock.
                        self._release_profile_locked()

        box: list[Any] = []
        done = threading.Event()
        skipped = [False]
        work_q.put((_wrapped, box, done, cancel_event, skipped))

        deadline = (time.monotonic() + wait_timeout) if wait_timeout is not None else None
        while not done.is_set():
            if cancel_event is not None and cancel_event.is_set():
                skipped[0] = True
                if not done.wait(timeout=0.05):
                    raise RuntimeError("Browser operation cancelled.")
                break
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    skipped[0] = True
                    raise TimeoutError("Timed out waiting for Camoufox actor operation.")
                done.wait(timeout=min(0.1, remaining))
            else:
                done.wait(timeout=0.1)

        ok, payload = box[0]
        if not ok:
            raise payload
        return payload

    def _actor_loop(
        self,
        work_q: queue.Queue[
            tuple[Callable[[], Any] | None, list[Any], threading.Event, threading.Event | None, list[bool]]
        ],
        gen: int,
    ) -> None:
        while True:
            fn, box, done, cancel_ev, skipped = work_q.get()
            with self._actor_lock:
                stale = self._actor_gen != gen
            if stale:
                box.append((False, RuntimeError("Browser actor was detached.")))
                done.set()
                return
            if fn is None:
                box.append((True, None))
                done.set()
                return
            if skipped[0] or (cancel_ev is not None and cancel_ev.is_set()):
                box.append((False, RuntimeError("Browser operation cancelled.")))
                done.set()
                continue
            try:
                res = fn()
                box.append((True, res))
            except BaseException as exc:
                box.append((False, exc))
            finally:
                done.set()

    # ------------------------------------------------------------------
    # Cross-process profile locking & ephemeral profile fallback
    # ------------------------------------------------------------------

    @staticmethod
    def _open_lock_fd(path: Path, *, create: bool = True) -> int | None:
        flags = os.O_RDWR
        if create:
            flags |= os.O_CREAT
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        try:
            fd = os.open(str(path), flags, 0o600)
        except OSError:
            return None
        try:
            os.set_inheritable(fd, False)
        except OSError:
            pass
        return fd

    @staticmethod
    def _close_fd_quietly(fd: int | None) -> None:
        if fd is None:
            return
        try:
            if fcntl is not None:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    @staticmethod
    def _seed_ephemeral_cookies(src_profile: Path, dst_profile: Path) -> None:
        """Safely snapshot cookies.sqlite into an ephemeral profile without blocking on live Firefox locks.

        Firefox opens cookies.sqlite in exclusive locking mode, which causes direct
        `sqlite3.Connection.backup()` against the live file to spin indefinitely on SQLITE_BUSY.
        Instead, copy the database (and optional WAL) to a private staging dir, verify integrity
        with `PRAGMA quick_check`, and flatten via `backup()` into the ephemeral profile.
        """
        src_db = src_profile / "cookies.sqlite"
        if not src_db.is_file():
            return
        dst_profile.mkdir(parents=True, exist_ok=True)
        dst_db = dst_profile / "cookies.sqlite"
        src_conn: sqlite3.Connection | None = None
        dst_conn: sqlite3.Connection | None = None
        stage_dir = Path(tempfile.mkdtemp(prefix=".cookie-stage-", dir=str(dst_profile)))
        try:
            staged_db = stage_dir / "cookies.sqlite"
            shutil.copy2(src_db, staged_db)
            src_wal = src_profile / "cookies.sqlite-wal"
            if src_wal.is_file():
                try:
                    shutil.copy2(src_wal, stage_dir / "cookies.sqlite-wal")
                except OSError:
                    pass
            src_conn = sqlite3.connect(str(staged_db), timeout=0.5)
            chk = src_conn.execute("PRAGMA quick_check").fetchone()
            if not chk or str(chk[0]).lower() != "ok":
                raise sqlite3.DatabaseError(f"staged cookies.sqlite failed quick_check: {chk!r}")
            dst_conn = sqlite3.connect(str(dst_db), timeout=0.5)
            src_conn.backup(dst_conn)
        except Exception:
            if dst_db.exists():
                try:
                    dst_db.unlink()
                except OSError:
                    pass
        finally:
            if dst_conn is not None:
                try:
                    dst_conn.close()
                except Exception:
                    pass
            if src_conn is not None:
                try:
                    src_conn.close()
                except Exception:
                    pass
            shutil.rmtree(stage_dir, ignore_errors=True)

    def _reap_stale_ephemeral_dirs_locked_reaper(self, ephemeral_root: Path) -> None:
        """Reap dead sessions' ephemeral profile dirs (caller holds ephemeral/.reap.lock)."""
        if not ephemeral_root.is_dir():
            return
        now = time.time()
        try:
            entries = list(ephemeral_root.iterdir())
        except OSError:
            return
        for child in entries:
            if not child.is_dir() or not child.name.startswith("session-"):
                continue
            lock_path = child / ".ephemeral.lock"
            if fcntl is not None:
                fd = self._open_lock_fd(lock_path, create=False)
                if fd is None:
                    # Missing lockfile: only reap if older than 60s (avoids racing half-created dirs).
                    try:
                        if (now - child.stat().st_mtime) > 60.0:
                            shutil.rmtree(child, ignore_errors=True)
                    except OSError:
                        pass
                    continue
                try:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        continue
                    except OSError:
                        continue
                    shutil.rmtree(child, ignore_errors=True)
                finally:
                    self._close_fd_quietly(fd)

    def _acquire_ephemeral_profile_locked(self) -> Path:
        """Create and lock an isolated per-session ephemeral profile seeded from primary cookies."""
        ephemeral_root = self.profile_dir / "ephemeral"
        ephemeral_root.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(ephemeral_root, 0o700)
        except OSError:
            pass

        reap_lock_fd: int | None = None
        if fcntl is not None:
            reap_lock_fd = self._open_lock_fd(ephemeral_root / ".reap.lock", create=True)
            if reap_lock_fd is not None:
                try:
                    fcntl.flock(reap_lock_fd, fcntl.LOCK_EX)
                except OSError:
                    self._close_fd_quietly(reap_lock_fd)
                    reap_lock_fd = None

        try:
            self._reap_stale_ephemeral_dirs_locked_reaper(ephemeral_root)
            ephemeral_dir = Path(tempfile.mkdtemp(prefix=f"session-{os.getpid()}-", dir=str(ephemeral_root)))
            eph_lock_fd: int | None = None
            if fcntl is not None:
                eph_lock_fd = self._open_lock_fd(ephemeral_dir / ".ephemeral.lock", create=True)
                if eph_lock_fd is not None:
                    try:
                        fcntl.flock(eph_lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except OSError:
                        self._close_fd_quietly(eph_lock_fd)
                        eph_lock_fd = None
        finally:
            self._close_fd_quietly(reap_lock_fd)

        target_profile = ephemeral_dir / "firefox-profile"
        target_profile.mkdir(parents=True, exist_ok=True)
        self._seed_ephemeral_cookies(self.user_data_dir, target_profile)

        with self._profile_lock:
            self._profile_gen += 1
            self._ephemeral_dir = ephemeral_dir
            self._ephemeral_lock_fd = eph_lock_fd
            self._active_user_data_dir = target_profile
        return target_profile

    def _acquire_profile_locked(self) -> Path:
        """Bind to the primary persistent profile if unlocked, otherwise fall back to an ephemeral profile."""
        with self._profile_lock:
            if self._active_user_data_dir is not None:
                return self._active_user_data_dir

        self.profile_dir.mkdir(parents=True, exist_ok=True)
        # Best-effort opportunistic reap of dead ephemeral dirs.
        ephemeral_root = self.profile_dir / "ephemeral"
        if ephemeral_root.is_dir() and fcntl is not None:
            reap_fd = self._open_lock_fd(ephemeral_root / ".reap.lock", create=True)
            if reap_fd is not None:
                try:
                    fcntl.flock(reap_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    self._reap_stale_ephemeral_dirs_locked_reaper(ephemeral_root)
                except OSError:
                    pass
                finally:
                    self._close_fd_quietly(reap_fd)

        if fcntl is not None:
            lock_fd = self._open_lock_fd(self.profile_dir / "profile.lock", create=True)
            if lock_fd is not None:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    self._close_fd_quietly(lock_fd)
                    return self._acquire_ephemeral_profile_locked()
                except OSError:
                    self._close_fd_quietly(lock_fd)
                    return self._acquire_ephemeral_profile_locked()
                self.user_data_dir.mkdir(parents=True, exist_ok=True)
                with self._profile_lock:
                    self._profile_gen += 1
                    self._primary_lock_fd = lock_fd
                    self._active_user_data_dir = self.user_data_dir
                return self.user_data_dir

        self.user_data_dir.mkdir(parents=True, exist_ok=True)
        with self._profile_lock:
            self._profile_gen += 1
            self._active_user_data_dir = self.user_data_dir
        return self.user_data_dir

    def _release_profile_locked(self, *, expected_gen: int | None = None) -> None:
        """Release any held primary/ephemeral profile lock and remove ephemeral profile dir."""
        with self._profile_lock:
            if expected_gen is not None and self._profile_gen != expected_gen:
                return
            primary_fd = self._primary_lock_fd
            eph_dir = self._ephemeral_dir
            eph_fd = self._ephemeral_lock_fd
            self._primary_lock_fd = None
            self._ephemeral_dir = None
            self._ephemeral_lock_fd = None
            self._active_user_data_dir = None

        if primary_fd is not None:
            self._close_fd_quietly(primary_fd)
        if eph_dir is not None:
            # Remove ephemeral dir BEFORE releasing .ephemeral.lock on POSIX so no reaper races us.
            shutil.rmtree(eph_dir, ignore_errors=True)
        if eph_fd is not None:
            self._close_fd_quietly(eph_fd)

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
        with self._prefs_lock:
            return bool(key and key in self._preferred_urls)

    def mark_url_preferred(self, url: str) -> None:
        if _looks_like_binary_or_static_asset(url):
            return
        key = canonicalize_url(url)
        if not key or not key.startswith(("http://", "https://")):
            return
        with self._prefs_lock:
            if key in self._preferred_urls:
                return
            self.profile_dir.mkdir(parents=True, exist_ok=True)
            lock_fd: int | None = None
            if fcntl is not None:
                lock_fd = self._open_lock_fd(self.profile_dir / "preferred_urls.lock", create=True)
                if lock_fd is not None:
                    try:
                        fcntl.flock(lock_fd, fcntl.LOCK_EX)
                    except OSError:
                        self._close_fd_quietly(lock_fd)
                        lock_fd = None
            try:
                merged = self._load_preferred_urls()
                merged.update(self._preferred_urls)
                merged.add(key)
                self._preferred_urls = merged
                _atomic_write_json(self.preferred_urls_file, sorted(merged))
            finally:
                self._close_fd_quietly(lock_fd)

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
            with self._ctl_lock:
                self._last_used = time.monotonic()
            return self._context
        # Preserve profile binding across headless <-> headed mode transitions.
        self._close_locked(keep_profile=True)
        fp_opts = self._load_or_create_fingerprint_options()
        launch_timeout_ms = HEADLESS_LAUNCH_TIMEOUT_MS if headless else HEADED_LAUNCH_TIMEOUT_MS

        def _build_cm(active_dir: Path) -> Any:
            active_dir.mkdir(parents=True, exist_ok=True)
            if self._launcher is not None:
                launch_kwargs = dict(fp_opts)
                if isinstance(launch_kwargs.get("window"), list) and len(launch_kwargs["window"]) == 2:
                    launch_kwargs["window"] = (int(launch_kwargs["window"][0]), int(launch_kwargs["window"][1]))
                launch_kwargs["persistent_context"] = True
                launch_kwargs["user_data_dir"] = str(active_dir)
                launch_kwargs["headless"] = bool(headless)
                launch_kwargs["timeout"] = launch_timeout_ms
                if initial_url and not headless:
                    launch_kwargs["args"] = [initial_url]
                    launch_kwargs["ignore_default_args"] = ["about:blank"]
                return self._launcher(**launch_kwargs)

            from camoufox.sync_api import Camoufox

            base_opts = self._build_base_launch_options_locked(fp_opts)
            run_opts = dict(base_opts)
            run_opts["headless"] = bool(headless)
            run_opts["user_data_dir"] = str(active_dir)
            run_opts["accept_downloads"] = True
            run_opts["timeout"] = launch_timeout_ms
            base_args = list(base_opts.get("args") or [])
            if initial_url and not headless:
                # Open the target URL directly with zero probe browser and no about:blank flash.
                run_opts["args"] = [*base_args, initial_url]
                run_opts["ignore_default_args"] = ["about:blank"]
            else:
                run_opts["args"] = base_args
            return Camoufox(from_options=run_opts, persistent_context=True)

        with self._actor_lock:
            actor_gen = self._actor_gen
        start_epoch = self._current_close_epoch()

        active_dir = self._acquire_profile_locked()
        with self._profile_lock:
            profile_gen = self._profile_gen
        retried_ephemeral = False
        while True:
            with self._actor_lock:
                if self._actor_gen != actor_gen:
                    raise RuntimeError("Browser actor was detached.")
            if self._current_close_epoch() != start_epoch:
                self._release_profile_locked(expected_gen=profile_gen)
                raise RuntimeError("Browser closed during launch.")
            cm = _build_cm(active_dir)
            with self._ctl_lock:
                self._launching_cm = cm
            try:
                context = cm.__enter__()
            except BaseException as exc:
                with self._ctl_lock:
                    if self._launching_cm is cm:
                        self._launching_cm = None
                with self._actor_lock:
                    detached = self._actor_gen != actor_gen
                if detached:
                    raise RuntimeError("Browser actor was detached.") from exc
                # If an unmanaged external Camoufox holds the primary profile without profile.lock,
                # switch to an isolated ephemeral profile and retry once.
                is_primary = active_dir == self.user_data_dir
                if (
                    isinstance(exc, Exception)
                    and is_primary
                    and not retried_ephemeral
                    and _PROFILE_LOCKED_ERR_RE.search(str(exc))
                ):
                    retried_ephemeral = True
                    self._release_profile_locked(expected_gen=profile_gen)
                    active_dir = self._acquire_ephemeral_profile_locked()
                    with self._profile_lock:
                        profile_gen = self._profile_gen
                    continue
                self._release_profile_locked(expected_gen=profile_gen)
                raise
            finally:
                with self._ctl_lock:
                    if self._launching_cm is cm:
                        self._launching_cm = None

            with self._actor_lock:
                detached = self._actor_gen != actor_gen
            if detached or self._current_close_epoch() != start_epoch:
                try:
                    cm.__exit__(None, None, None)
                except Exception:
                    pass
                if not detached:
                    self._release_profile_locked(expected_gen=profile_gen)
                raise RuntimeError("Browser closed during launch.")
            break

        try:
            if callable(getattr(context, "route", None)):
                try:
                    context.route("**/*", self._route_guard_locked)
                except Exception:
                    pass
            pages = getattr(context, "pages", None) or []
            page = pages[0] if pages else context.new_page()
        except BaseException:
            try:
                cm.__exit__(None, None, None)
            except Exception:
                pass
            self._release_profile_locked(expected_gen=profile_gen)
            raise

        with self._actor_lock:
            detached = self._actor_gen != actor_gen
        if detached:
            try:
                cm.__exit__(None, None, None)
            except Exception:
                pass
            raise RuntimeError("Browser actor was detached.")

        with self._ctl_lock:
            self._cm = cm
            self._context = context
            self._is_headless = bool(headless)
            self._page = page
            self._refs = {}
            self._last_used = time.monotonic()
        return context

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

    def _ensure_page_locked(self, *, headless: bool = True, initial_url: str | None = None) -> Any:
        self._open_context_locked(headless=headless, initial_url=initial_url)
        if self._page is None or (callable(getattr(self._page, "is_closed", None)) and self._page.is_closed()):
            self._page = self._context.new_page()
        self._last_used = time.monotonic()
        return self._page

    def _close_locked(self, *, keep_profile: bool = False) -> None:
        with self._ctl_lock:
            cm = self._cm
            self._cm = None
            self._context = None
            self._page = None
            self._refs = {}
        if cm is not None:
            try:
                cm.__exit__(None, None, None)
            except Exception:
                pass
        if not keep_profile:
            self._release_profile_locked()

    def _force_kill_active_browser(self) -> bool:
        with self._ctl_lock:
            cm = self._launching_cm or self._cm
        with self._profile_lock:
            active_dir = self._active_user_data_dir
        driver_pid = _extract_driver_pid(cm)
        return _force_kill_browser_processes(driver_pid=driver_pid, profile_dir=active_dir)

    def _detach_wedged_actor(self) -> None:
        """Abandon a wedged actor thread so future browser ops get a clean Playwright event loop."""
        with self._actor_lock:
            old_q = self._work_q
            self._actor_gen += 1
            self._actor_thread = None
            self._work_q = queue.Queue()
        with self._ctl_lock:
            self._cm = None
            self._launching_cm = None
            self._context = None
            self._page = None
            self._refs = {}
            self._active_ops = 0
            self._active_cancel_event = None
        with self._profile_lock:
            gen = self._profile_gen
        self._release_profile_locked(expected_gen=gen)
        while True:
            try:
                _fn, box, done, _cev, _sk = old_q.get_nowait()
            except queue.Empty:
                break
            box.append((False, RuntimeError("Browser was force-closed.")))
            done.set()

    def abort_if_active(self, cancel_event: threading.Event | None) -> bool:
        """Best-effort abort if *cancel_event* belongs to the currently executing wedged browser op."""
        if cancel_event is None:
            return False
        with self._actor_lock:
            cur_gen = self._actor_gen
        with self._ctl_lock:
            if self._active_ops <= 0 or self._active_cancel_event is not cancel_event:
                return False
            self._aborted_actor_gen = cur_gen
        return self._force_kill_active_browser()

    def close(self, *, shutdown_actor: bool = False) -> str:
        def _do() -> str:
            was_open = self._cm is not None or self._active_user_data_dir is not None
            self._close_locked(keep_profile=False)
            return "Camoufox browser closed and profile saved." if was_open else "No active Camoufox browser was open."

        with self._ctl_lock:
            self._close_epoch += 1
            active_ev = self._active_cancel_event
            busy = self._active_ops > 0
        if active_ev is not None:
            active_ev.set()

        with self._actor_lock:
            actor = self._actor_thread
            has_actor = actor is not None and actor.is_alive()
            is_on_actor = actor is not None and threading.current_thread() is actor

        if not has_actor:
            return _do()
        if is_on_actor:
            return _do()

        forced = False
        if busy:
            # Give cooperative cancellation (e.g. handoff loop or JS settle loop) a brief chance to unwind.
            coop_deadline = time.monotonic() + 1.5
            while time.monotonic() < coop_deadline:
                with self._ctl_lock:
                    if self._active_ops == 0:
                        break
                time.sleep(0.05)
            with self._ctl_lock:
                still_busy = self._active_ops > 0
            if still_busy:
                forced = True
                self._force_kill_active_browser()

        try:
            wait_s = 3.0 if forced else 5.0
            msg = str(self._run_on_actor(_do, wait_timeout=wait_s))
            if forced:
                msg = "Camoufox browser closed after interrupting an active operation."
        except TimeoutError:
            self._force_kill_active_browser()
            self._detach_wedged_actor()
            return "Camoufox browser force-closed after interrupting an active operation."

        if shutdown_actor:
            old_q = None
            with self._actor_lock:
                if self._actor_thread is actor and actor is not None and actor.is_alive():
                    old_q = self._work_q
                    self._actor_gen += 1
                    self._actor_thread = None
                    self._work_q = queue.Queue()
            if old_q is not None:
                box: list[Any] = []
                done = threading.Event()
                old_q.put((None, box, done, None, [False]))
                done.wait(timeout=2.0)
                while True:
                    try:
                        _fn, p_box, p_done, _cev, _sk = old_q.get_nowait()
                    except queue.Empty:
                        break
                    p_box.append((False, RuntimeError("Browser actor was shut down.")))
                    p_done.set()
        return msg

    def maybe_reap_idle(self, idle_seconds: float) -> bool:
        with self._ctl_lock:
            has_cm = self._cm is not None
            busy = self._active_ops > 0
            idle_for = time.monotonic() - self._last_used
        with self._profile_lock:
            has_profile = self._active_user_data_dir is not None
        if (not has_cm and not has_profile) or busy or idle_for < idle_seconds:
            return False

        def _do() -> bool:
            with self._ctl_lock:
                if self._active_ops > 1 or (time.monotonic() - self._last_used) < idle_seconds:
                    return False
                has_open = self._cm is not None
            with self._profile_lock:
                has_prof = self._active_user_data_dir is not None
            if not has_open and not has_prof:
                return False
            self._close_locked(keep_profile=False)
            return True

        try:
            return bool(self._run_on_actor(_do, wait_timeout=5.0))
        except Exception:
            return False

    # ------------------------------------------------------------------
    # Headless <-> Headed Sequential Human Handoff
    # ------------------------------------------------------------------

    def _can_attempt_auto_handoff(self, *, explicit: bool = False) -> tuple[bool, str]:
        if not gui_display_available():
            return False, "Visible browser handoff is unavailable in a headless/SSH environment."
        if not explicit:
            with self._ctl_lock:
                reason = self._headed_unavailable_reason
            if reason:
                return False, reason
        return True, ""

    def _handoff_to_user_locked(
        self,
        url: str,
        *,
        reason: str = "verification",
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        cancel_event: threading.Event | None = None,
        timeout: float = 300.0,
    ) -> HandoffCapture:
        """Close headless, launch visible Camoufox on same profile, capture state before close, return HandoffCapture."""
        domain = extract_domain(url) or url
        start_epoch = self._current_close_epoch()
        if on_progress is not None:
            on_progress({"kind": "handoff_started", "reason": reason, "domain": domain, "url": url})

        # Flush headless profile cleanly while keeping the profile lock/dir across mode transition.
        self._close_locked(keep_profile=True)
        try:
            page = self._ensure_page_locked(headless=False, initial_url=url)
        except Exception as exc:
            self._close_locked(keep_profile=False)
            if _DISPLAY_ABSENT_ERR_RE.search(str(exc)):
                with self._ctl_lock:
                    self._headed_unavailable_reason = f"Visible browser display unavailable: {exc}"
            if on_progress is not None:
                on_progress({"kind": "handoff_failed", "reason": reason, "domain": domain, "url": url})
            raise HandoffUnavailableError(
                f"Could not open visible browser window for {domain}: {exc}"
            ) from exc
        capture = HandoffCapture(url=url)
        closed_evt = threading.Event()
        last_snap_at = 0.0

        def _snapshot_headed() -> None:
            nonlocal last_snap_at
            try:
                if closed_evt.is_set() or (callable(getattr(page, "is_closed", None)) and page.is_closed()):
                    return
                cur_url = str(getattr(page, "url", "") or "")
                if cur_url.startswith(("http://", "https://")):
                    capture.url = cur_url
                title = str(page.title() or "") if callable(getattr(page, "title", None)) else ""
                html = str(page.content() or "") if callable(getattr(page, "content", None)) else ""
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
            except Exception:
                pass

        def _on_load(*_args: Any) -> None:
            _snapshot_headed()

        def _on_close(*_args: Any) -> None:
            closed_evt.set()

        if callable(getattr(page, "on", None)):
            page.on("framenavigated", _track_url)
            page.on("domcontentloaded", _on_load)
            page.on("load", _on_load)
            page.on("close", _on_close)
        if callable(getattr(self._context, "on", None)):
            self._context.on("close", _on_close)

        try:
            # If the browser launched directly onto url (via args=[url]), avoid a duplicate goto.
            cur_initial = str(getattr(page, "url", "") or "")
            if not cur_initial.startswith(("http://", "https://")):
                page.goto(url, wait_until="domcontentloaded", timeout=45_000)
            _snapshot_headed()
        except Exception:
            # Even if initial navigation times out on a slow gate, keep the window open for the user.
            pass

        deadline = time.monotonic() + timeout
        while not closed_evt.is_set():
            if self._is_op_cancelled(cancel_event, start_epoch):
                self._close_locked(keep_profile=False)
                raise RuntimeError("Browser handoff cancelled.")
            if time.monotonic() >= deadline:
                self._close_locked(keep_profile=False)
                raise TimeoutError(f"Timed out waiting for user {reason} on {domain}.")
            try:
                if callable(getattr(page, "is_closed", None)) and page.is_closed():
                    break
                cur = str(getattr(page, "url", "") or "")
                if cur.startswith(("http://", "https://")):
                    capture.url = cur
                if (time.monotonic() - last_snap_at) >= 0.15:
                    _snapshot_headed()
                # Pump Playwright's sync event loop briefly so close/load/navigation callbacks fire.
                if callable(getattr(page, "wait_for_timeout", None)):
                    page.wait_for_timeout(100)
                else:
                    time.sleep(0.1)
            except Exception:
                # Target/browser closed by user.
                break

        # Ensure headed process exits cleanly and flushes SQLite cookies/storage while keeping
        # profile binding for the immediate headless resume (released automatically if op returns without relaunch).
        self._close_locked(keep_profile=True)
        self.mark_url_preferred(capture.url)
        if on_progress is not None:
            on_progress({"kind": "handoff_resumed", "reason": reason, "domain": domain, "url": capture.url})
        return capture

    def _resume_browser_after_handoff_locked(
        self,
        capture: HandoffCapture,
        *,
        handoff_reason: str = "verification",
        wait_until: str = "domcontentloaded",
        allow_private_network: bool = False,
    ) -> dict[str, Any]:
        """Relaunch headless on the saved profile, preserving captured POST/SPA results if GET diverges."""
        self._allow_private_network = allow_private_network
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

    def _capture_aria_locked(self, page: Any) -> str:
        raw = page.locator("body").aria_snapshot()
        annotated, refs = annotate_aria_snapshot(raw)
        self._refs = refs
        return annotated

    def _read_page_state_locked(self, page: Any) -> tuple[str, str, str, str]:
        final_url = str(getattr(page, "url", "") or "")
        try:
            title = str(page.title() or "")
        except Exception:
            title = ""
        html = str(page.content() or "")
        markdown = extract_markdown(html, url=final_url)
        return final_url, title, html, markdown

    def _settle_js_challenge_locked(
        self,
        page: Any,
        *,
        status: int,
        allow_private_network: bool,
        cancel_event: threading.Event | None,
        start_epoch: int,
        initial_wait_ms: int = 700,
        mime: str = "text/html",
        content_disp: str = "",
        captured_dl: list[Any] | None = None,
        max_wait_s: float = _JS_CHALLENGE_SETTLE_TIMEOUT_S,
    ) -> tuple[int, str, str, str, str, str, str, Any]:
        """Wait for initial settle and poll briefly if headless Camoufox is solving an automated JS/PoW challenge."""
        cur_status = status
        cur_mime = mime
        cur_cd = content_disp
        main_frame = getattr(page, "main_frame", None)
        can_listen = callable(getattr(page, "on", None)) and callable(getattr(page, "remove_listener", None))

        def _on_response(r: Any) -> None:
            nonlocal cur_status, cur_mime, cur_cd
            try:
                req = getattr(r, "request", None)
                is_nav = callable(getattr(req, "is_navigation_request", None)) and req.is_navigation_request()
                frame = getattr(req, "frame", None)
                if is_nav and (main_frame is None or frame is None or frame == main_frame):
                    st = getattr(r, "status", None)
                    if st is not None:
                        cur_status = int(st)
                    hdrs = getattr(r, "headers", None) or {}
                    ct = str(hdrs.get("content-type") or hdrs.get("Content-Type") or "").strip()
                    if ct:
                        cur_mime = ct.split(";", 1)[0].strip().lower() or cur_mime
                    cd = str(hdrs.get("content-disposition") or hdrs.get("Content-Disposition") or "")
                    if cd:
                        cur_cd = cd
            except Exception:
                pass

        if can_listen:
            page.on("response", _on_response)

        def _safe_read() -> tuple[str, str, str, str]:
            try:
                return self._read_page_state_locked(page)
            except Exception:
                if callable(getattr(page, "wait_for_load_state", None)):
                    try:
                        page.wait_for_load_state("domcontentloaded", timeout=1_000)
                    except Exception:
                        pass
                return self._read_page_state_locked(page)

        try:
            if initial_wait_ms > 0 and callable(getattr(page, "wait_for_timeout", None)):
                page.wait_for_timeout(initial_wait_ms)

            if captured_dl:
                return cur_status, cur_mime, cur_cd, str(getattr(page, "url", "") or ""), "", "", "", inspect_page_gate(
                    status=cur_status, url="", html="", extracted_text=""
                )

            final_url, title, html, markdown = _safe_read()
            if final_url.startswith(("http://", "https://")):
                validate_url(final_url, allow_private_network=allow_private_network)
            gate = inspect_page_gate(
                status=cur_status,
                url=final_url,
                html=html,
                extracted_text=markdown,
                frame_urls=_collect_frame_urls(page),
            )
            if not (gate.needs_browser and not gate.needs_human_handoff):
                return cur_status, cur_mime, cur_cd, final_url, title, html, markdown, gate

            deadline = time.monotonic() + max(0.25, max_wait_s)
            while time.monotonic() < deadline:
                if captured_dl:
                    break
                if self._is_op_cancelled(cancel_event, start_epoch):
                    raise RuntimeError("Browser operation cancelled.")
                if callable(getattr(page, "wait_for_timeout", None)):
                    page.wait_for_timeout(_JS_CHALLENGE_POLL_MS)
                else:
                    time.sleep(_JS_CHALLENGE_POLL_MS / 1000.0)
                if captured_dl:
                    break
                try:
                    final_url, title, html, markdown = _safe_read()
                except Exception:
                    continue
                if final_url.startswith(("http://", "https://")):
                    validate_url(final_url, allow_private_network=allow_private_network)
                gate = inspect_page_gate(
                    status=cur_status,
                    url=final_url,
                    html=html,
                    extracted_text=markdown,
                    frame_urls=_collect_frame_urls(page),
                )
                if not gate.needs_browser or gate.needs_human_handoff:
                    break
        finally:
            if can_listen:
                try:
                    page.remove_listener("response", _on_response)
                except Exception:
                    pass

        return cur_status, cur_mime, cur_cd, final_url, title, html, markdown, gate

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
        start_epoch = self._current_close_epoch()
        self._allow_private_network = allow_private_network
        page = self._ensure_page_locked(headless=True)
        resp = page.goto(
            target,
            wait_until="commit" if _looks_like_binary_or_static_asset(target) else "domcontentloaded",
            timeout=45_000,
        )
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

        if (
            status < 400
            and resp is not None
            and callable(getattr(resp, "body", None))
            and _is_raw_text_response(resp_ct, str(getattr(resp, "url", "") or target))
        ):
            final_raw_url = validate_url(
                str(getattr(resp, "url", "") or target),
                allow_private_network=allow_private_network,
            )
            raw_bytes = bytes(resp.body())[:MAX_RESPONSE_BYTES]
            raw_mime = resp_ct.split(";", 1)[0].strip() or "text/plain"
            return {
                "url": final_raw_url,
                "title": _filename_from_url(final_raw_url, raw_mime),
                "status": status,
                "tier": "camoufox",
                "content": raw_bytes.decode("utf-8", errors="replace"),
                "blocked": False,
                "handoff_used": False,
            }

        # Brief settle for client-side hydration and automated JS/PoW challenges.
        status, _mime, _cd, final_url, title, html, markdown, gate = self._settle_js_challenge_locked(
            page,
            status=status,
            allow_private_network=allow_private_network,
            cancel_event=cancel_event,
            start_epoch=start_epoch,
            initial_wait_ms=700,
        )
        validate_url(final_url, allow_private_network=allow_private_network)
        handoff_used = False

        if gate.needs_human_handoff:
            can_handoff, handoff_err = self._can_attempt_auto_handoff()
            if not auto_handoff or not can_handoff:
                return {
                    "url": final_url,
                    "title": title,
                    "status": status,
                    "tier": "camoufox",
                    "content": "",
                    "blocked": True,
                    "block_reason": gate.reason if auto_handoff and not handoff_err else (handoff_err or gate.reason),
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
        start_epoch = self._current_close_epoch()
        self._allow_private_network = allow_private_network
        page = self._ensure_page_locked(headless=True)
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
        status, _mime, _cd, final_url, title, html, markdown, gate = self._settle_js_challenge_locked(
            page,
            status=status,
            allow_private_network=allow_private_network,
            cancel_event=cancel_event,
            start_epoch=start_epoch,
            initial_wait_ms=700,
        )
        validate_url(final_url, allow_private_network=allow_private_network)

        if gate.needs_human_handoff:
            can_handoff, handoff_err = self._can_attempt_auto_handoff()
            if not auto_handoff or not can_handoff:
                return {
                    "url": final_url,
                    "title": title,
                    "snapshot": "",
                    "blocked": True,
                    "block_reason": gate.reason if auto_handoff and not handoff_err else (handoff_err or gate.reason),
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
        return self._run_on_actor(lambda: self._snapshot_impl(mode=mode), cancel_event=cancel_event)

    def _snapshot_impl(self, *, mode: str = "aria") -> dict[str, Any]:
        if self._page is None or (callable(getattr(self._page, "is_closed", None)) and self._page.is_closed()):
            raise RuntimeError("No browser page is open; call browser_open(url) first.")
        page = self._page
        with self._ctl_lock:
            self._last_used = time.monotonic()
        final_url, title, _html, markdown = self._read_page_state_locked(page)
        if mode == "screenshot":
            png_bytes = bytes(page.screenshot(type="png"))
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
            content = markdown
        else:
            content = self._capture_aria_locked(page)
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
                if self._page is None or (
                    callable(getattr(self._page, "is_closed", None)) and self._page.is_closed()
                ):
                    raise RuntimeError("No browser page is open; pass url or call browser_open(url) first.")
                target_url = str(getattr(self._page, "url", "") or "")
            validated_target = validate_url(target_url, allow_private_network=allow_private_network)
            can_handoff, handoff_err = self._can_attempt_auto_handoff(explicit=True)
            if not can_handoff:
                return {
                    "url": validated_target,
                    "title": "",
                    "snapshot": "",
                    "blocked": True,
                    "block_reason": handoff_err,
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
        if self._page is None or (callable(getattr(self._page, "is_closed", None)) and self._page.is_closed()):
            raise RuntimeError("No browser page is open; call browser_open(url) first.")
        self._allow_private_network = allow_private_network
        page = self._page
        with self._ctl_lock:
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
        can_handoff, _handoff_err = self._can_attempt_auto_handoff()
        if downloaded_info is None and gate.needs_human_handoff and auto_handoff and can_handoff:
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
        start_epoch = self._current_close_epoch()

        self._allow_private_network = allow_private_network
        page = self._ensure_page_locked(headless=True)
        cookies_map, ua = self._extract_context_cookies_and_ua_locked(target)
        headers = {"User-Agent": ua} if ua else None

        # 1. Fast cookie-backed streaming download using the persistent browser profile's cookies
        # (also used when prefer_non_navigating=True so saving from pdf.js doesn't reload the viewer tab).
        if cookies_map or prefer_non_navigating:
            try:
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
            except Exception as exc:
                if not is_escalatable_http_error(exc) or self._is_op_cancelled(cancel_event, start_epoch):
                    raise
                dl_res = None
            if dl_res is not None and dl_res.path:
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

            # For HTML responses (which may run a JS/PoW challenge), wait for DOM parse and settle.
            if mime == "text/html" and callable(getattr(page, "wait_for_load_state", None)):
                try:
                    page.wait_for_load_state("domcontentloaded", timeout=10_000)
                except Exception:
                    pass

            status, mime, content_disp, final_url, _title, html, _md, gate = self._settle_js_challenge_locked(
                page,
                status=status,
                allow_private_network=allow_private_network,
                cancel_event=cancel_event,
                start_epoch=start_epoch,
                initial_wait_ms=700,
                mime=mime,
                content_disp=content_disp,
                captured_dl=captured_dl,
            )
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

            if gate.needs_human_handoff:
                can_handoff, handoff_err = self._can_attempt_auto_handoff()
                if not auto_handoff or not can_handoff:
                    return {
                        "url": final_url,
                        "status": status,
                        "path": "",
                        "filename": "",
                        "content_type": mime,
                        "bytes_written": 0,
                        "tier": "camoufox",
                        "blocked": True,
                        "block_reason": gate.reason if auto_handoff and not handoff_err else (handoff_err or gate.reason),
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
                page = self._ensure_page_locked(headless=True)
            elif gate.needs_browser and mime == "text/html":
                # Still stuck on an unsolved JS/PoW challenge after headless settle: never save the challenge HTML.
                return {
                    "url": final_url or target,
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
            elif (
                status < 400
                and mime == "text/html"
                and html
                and not gate.needs_browser
                and 'id="viewerContainer"' not in html
                and not _looks_like_binary_or_static_asset(final_url or target)
            ):
                # Normal rendered HTML page (not gated and not Firefox's built-in PDF viewer): save DOM directly.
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
            dl_retry_err: Exception | None = None
            try:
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
            except Exception as exc:
                if not is_escalatable_http_error(exc) or self._is_op_cancelled(cancel_event, start_epoch):
                    raise
                dl_retry_err = exc
                dl_res = None
            if dl_res is not None and dl_res.path:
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
                    if api_mime == "text/html" and callable(getattr(api_resp, "body", None)):
                        api_bytes = bytes(api_resp.body())
                        api_probe = api_bytes[:65536].decode("utf-8", errors="replace")
                        api_gate = inspect_page_gate(
                            status=api_status,
                            url=final_api_url,
                            html=api_probe,
                            extracted_text=extract_markdown(api_probe, url=final_api_url),
                        )
                        if api_gate.needs_browser or api_gate.needs_human_handoff:
                            return {
                                "url": final_api_url,
                                "status": api_status,
                                "path": "",
                                "filename": "",
                                "content_type": api_mime,
                                "bytes_written": 0,
                                "tier": "camoufox",
                                "blocked": True,
                                "block_reason": api_gate.reason,
                                "handoff_used": handoff_used,
                                **({"handoff_reason": "verification"} if handoff_used else {}),
                            }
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

            if dl_res is not None:
                reason = dl_res.gate.reason if dl_res.gate else f"HTTP {dl_res.status} downloading {target}."
                out_url, out_status, out_ct = dl_res.url, dl_res.status, dl_res.content_type
            else:
                reason = str(dl_retry_err or f"Download failed for {target}.")
                out_url, out_status, out_ct = target, status, mime
            return {
                "url": out_url,
                "status": out_status,
                "path": "",
                "filename": "",
                "content_type": out_ct,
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
