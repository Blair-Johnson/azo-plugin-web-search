"""NDJSON stdin/stdout sidecar worker for azo-plugin-web-search."""

from __future__ import annotations

from collections.abc import Callable
import json
import os
from pathlib import Path
import sys
import threading
import time
from typing import Any

from azo_web_search.browser import CamoufoxManager
from azo_web_search.fetch import CurlCffiFetcher, is_escalatable_http_error
from azo_web_search.search import SearchRouter


class SidecarService:
    """Dispatches sidecar RPC methods across SearchRouter, CurlCffiFetcher, and CamoufoxManager."""

    def __init__(
        self,
        *,
        profile_dir: str | Path,
        search_router: SearchRouter | None = None,
        http_fetcher: CurlCffiFetcher | None = None,
        browser_manager: CamoufoxManager | None = None,
    ) -> None:
        self.search_router = search_router if search_router is not None else SearchRouter()
        self.http_fetcher = http_fetcher if http_fetcher is not None else CurlCffiFetcher()
        self.browser = browser_manager if browser_manager is not None else CamoufoxManager(profile_dir)
        self._idle_seconds = 600.0
        self._cancel_events: dict[str, threading.Event] = {}
        self._cancel_lock = threading.Lock()

    def register_cancel(self, req_id: str) -> threading.Event:
        ev = threading.Event()
        with self._cancel_lock:
            self._cancel_events[req_id] = ev
        return ev

    def clear_cancel(self, req_id: str) -> None:
        with self._cancel_lock:
            self._cancel_events.pop(req_id, None)

    def cancel(self, target_id: str) -> None:
        with self._cancel_lock:
            ev = self._cancel_events.get(target_id)
            if ev is not None:
                ev.set()

    def cancel_all(self) -> None:
        with self._cancel_lock:
            for ev in self._cancel_events.values():
                ev.set()

    def handle(
        self,
        method: str,
        params: dict[str, Any],
        *,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        cfg = params.get("config") if isinstance(params.get("config"), dict) else {}
        if "idle_seconds" in cfg:
            try:
                self._idle_seconds = max(30.0, float(cfg["idle_seconds"]))
            except (TypeError, ValueError):
                pass
        allow_private = bool(cfg.get("allow_private_network", False))
        auto_escalate = bool(cfg.get("auto_escalate", True))
        auto_handoff = bool(cfg.get("auto_handoff", True))
        try:
            max_download_mb = int(cfg.get("max_download_mb", 500))
        except (TypeError, ValueError):
            max_download_mb = 500
        max_download_bytes = max(0, max_download_mb) * 1024 * 1024
        default_download_dir = str(cfg.get("download_dir") or "").strip()

        if method == "web_search":
            return self.search_router.search(
                str(params.get("query") or ""),
                max_results=int(params.get("max_results", 8)),
                topic=str(params.get("topic") or "general"),
                time_range=str(params.get("time_range") or ""),
                search_mode=str(cfg.get("search_mode") or "fallback"),
                searxng_url=str(cfg.get("searxng_url") or ""),
                cancel_event=cancel_event,
            )

        if method == "web_fetch":
            url = str(params.get("url") or "")
            force_render = bool(params.get("render", False))
            save_path = str(params.get("save_path") or "").strip()
            if save_path:
                cwd = str(params.get("cwd") or "")
                overwrite = bool(params.get("overwrite", False))
                if force_render or self.browser.prefers_browser(url):
                    res = self.browser.download_url(
                        url,
                        path=save_path,
                        cwd=cwd,
                        overwrite=overwrite,
                        max_bytes=max_download_bytes,
                        allow_private_network=allow_private,
                        auto_handoff=auto_handoff,
                        http_fetcher=self.http_fetcher,
                        on_progress=on_progress,
                        cancel_event=cancel_event,
                    )
                    return {**res, "saved_to_disk": True}

                try:
                    dl_res = self.http_fetcher.download(
                        url,
                        path=save_path,
                        cwd=cwd,
                        overwrite=overwrite,
                        max_bytes=max_download_bytes,
                        allow_private_network=allow_private,
                        on_progress=on_progress,
                        cancel_event=cancel_event,
                    )
                except Exception as exc:
                    if (
                        auto_escalate
                        and is_escalatable_http_error(exc)
                        and not (cancel_event is not None and cancel_event.is_set())
                    ):
                        res = self.browser.download_url(
                            url,
                            path=save_path,
                            cwd=cwd,
                            overwrite=overwrite,
                            max_bytes=max_download_bytes,
                            allow_private_network=allow_private,
                            auto_handoff=auto_handoff,
                            http_fetcher=self.http_fetcher,
                            on_progress=on_progress,
                            cancel_event=cancel_event,
                        )
                        return {**res, "saved_to_disk": True}
                    raise
                gate = dl_res.gate
                if not dl_res.path and gate is not None and (gate.needs_browser or gate.needs_human_handoff) and auto_escalate:
                    res = self.browser.download_url(
                        dl_res.url,
                        path=save_path,
                        cwd=cwd,
                        overwrite=overwrite,
                        max_bytes=max_download_bytes,
                        allow_private_network=allow_private,
                        auto_handoff=auto_handoff,
                        http_fetcher=self.http_fetcher,
                        on_progress=on_progress,
                        cancel_event=cancel_event,
                    )
                    return {**res, "saved_to_disk": True}
                if not dl_res.path:
                    return {
                        "url": dl_res.url,
                        "status": dl_res.status,
                        "path": "",
                        "filename": "",
                        "content_type": dl_res.content_type,
                        "bytes_written": 0,
                        "tier": "curl_cffi",
                        "blocked": True,
                        "block_reason": gate.reason if gate else f"HTTP {dl_res.status} downloading {dl_res.url}",
                        "handoff_used": False,
                        "saved_to_disk": True,
                    }
                return {
                    "url": dl_res.url,
                    "status": dl_res.status,
                    "path": dl_res.path,
                    "filename": dl_res.filename,
                    "content_type": dl_res.content_type,
                    "bytes_written": dl_res.bytes_written,
                    "total_bytes": dl_res.total_bytes,
                    "elapsed_seconds": dl_res.elapsed_seconds,
                    "tier": dl_res.tier,
                    "blocked": False,
                    "handoff_used": False,
                    "saved_to_disk": True,
                }

            if force_render or self.browser.prefers_browser(url):
                return self.browser.fetch_page(
                    url,
                    allow_private_network=allow_private,
                    auto_handoff=auto_handoff,
                    on_progress=on_progress,
                    cancel_event=cancel_event,
                )

            try:
                http_res = self.http_fetcher.fetch(url, allow_private_network=allow_private)
            except Exception as exc:
                if (
                    auto_escalate
                    and is_escalatable_http_error(exc)
                    and not (cancel_event is not None and cancel_event.is_set())
                ):
                    return self.browser.fetch_page(
                        url,
                        allow_private_network=allow_private,
                        auto_handoff=auto_handoff,
                        on_progress=on_progress,
                        cancel_event=cancel_event,
                    )
                raise
            gate = http_res.gate
            if gate is not None and gate.needs_browser and auto_escalate:
                return self.browser.fetch_page(
                    http_res.url,
                    allow_private_network=allow_private,
                    auto_handoff=auto_handoff,
                    on_progress=on_progress,
                    cancel_event=cancel_event,
                )
            if gate is not None and gate.needs_human_handoff:
                return {
                    "url": http_res.url,
                    "title": http_res.title,
                    "status": http_res.status,
                    "tier": "curl_cffi",
                    "content": "",
                    "blocked": True,
                    "block_reason": gate.reason,
                }
            return {
                "url": http_res.url,
                "title": http_res.title,
                "status": http_res.status,
                "tier": "curl_cffi",
                "content": http_res.content,
                "blocked": False,
                "handoff_used": False,
                "attachments": http_res.attachments,
            }

        if method == "browser_open":
            return self.browser.open_url(
                str(params.get("url") or ""),
                wait_until=str(params.get("wait_until") or "domcontentloaded"),
                save_path=str(params.get("save_path") or ""),
                cwd=str(params.get("cwd") or ""),
                default_download_dir=default_download_dir,
                overwrite=bool(params.get("overwrite", False)),
                max_bytes=max_download_bytes,
                allow_private_network=allow_private,
                auto_handoff=auto_handoff,
                on_progress=on_progress,
                cancel_event=cancel_event,
            )

        if method == "browser_snapshot":
            return self.browser.snapshot(mode=str(params.get("mode") or "aria"), cancel_event=cancel_event)

        if method == "browser_act":
            return self.browser.act(
                action=str(params.get("action") or ""),
                ref=str(params.get("ref") or ""),
                text=str(params.get("text") or ""),
                key=str(params.get("key") or ""),
                pixels=int(params.get("pixels", 600)),
                url=str(params.get("url") or ""),
                wait_ms=int(params.get("wait_ms", 1000)),
                save_path=str(params.get("save_path") or ""),
                cwd=str(params.get("cwd") or ""),
                default_download_dir=default_download_dir,
                overwrite=bool(params.get("overwrite", False)),
                max_bytes=max_download_bytes,
                allow_private_network=allow_private,
                auto_handoff=auto_handoff,
                on_progress=on_progress,
                cancel_event=cancel_event,
            )

        if method == "browser_close":
            return {"message": self.browser.close()}

        raise ValueError(f"Unknown sidecar method: {method!r}")

    def close(self) -> None:
        self.cancel_all()
        self.browser.close(shutdown_actor=True)


def _write_frame(write_lock: threading.Lock, payload: dict[str, Any]) -> None:
    line = json.dumps(payload, ensure_ascii=False) + "\n"
    with write_lock:
        try:
            sys.stdout.write(line)
            sys.stdout.flush()
        except (BrokenPipeError, OSError):
            pass


def _default_profile_dir() -> Path:
    env_dir = os.environ.get("AZO_WEB_SEARCH_PROFILE_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    xdg = os.environ.get("XDG_DATA_HOME", "").strip()
    data_root = Path(xdg).expanduser() if xdg else (Path.home() / ".local" / "share")
    return data_root / "agent-zoo" / "plugin-data" / "azo-plugin-web-search" / "camoufox-profile"


def main() -> int:
    profile_dir = _default_profile_dir()
    service = SidecarService(profile_dir=profile_dir)
    write_lock = threading.Lock()
    stop_event = threading.Event()

    def _idle_reaper() -> None:
        while not stop_event.wait(15.0):
            try:
                service.browser.maybe_reap_idle(service._idle_seconds)
            except Exception:
                pass

    reaper = threading.Thread(target=_idle_reaper, name="azo-web-reaper", daemon=True)
    reaper.start()

    _write_frame(write_lock, {"type": "ready", "version": 1, "pid": os.getpid()})

    def _dispatch(req_id: str, method: str, params: dict[str, Any]) -> None:
        cancel_ev = service.register_cancel(req_id)

        def _on_progress(payload: dict[str, Any]) -> None:
            _write_frame(write_lock, {"id": req_id, "type": "progress", "payload": payload})

        try:
            result = service.handle(method, params, on_progress=_on_progress, cancel_event=cancel_ev)
            _write_frame(write_lock, {"id": req_id, "type": "result", "ok": True, "result": result})
        except Exception as exc:
            _write_frame(write_lock, {"id": req_id, "type": "result", "ok": False, "error": str(exc)})
        finally:
            service.clear_cancel(req_id)

    try:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if not isinstance(msg, dict):
                continue
            method = str(msg.get("method") or "")
            req_id = str(msg.get("id") or "")
            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

            if method == "__shutdown__":
                break
            if method == "__cancel__":
                service.cancel(str(params.get("target_id") or req_id))
                continue

            # Run each request on its own thread so __cancel__ and search calls never block stdin.
            threading.Thread(
                target=_dispatch,
                args=(req_id, method, params),
                name=f"azo-web-{req_id}",
                daemon=True,
            ).start()
    finally:
        stop_event.set()
        service.close()
        time.sleep(0.05)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
