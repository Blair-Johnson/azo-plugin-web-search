"""Unified search router combining built-in ddgs and optional self-hosted SearXNG."""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import json
import logging
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from azo_web_search.security import canonicalize_url

_DDGS_TIME_RANGE: dict[str, str] = {
    "day": "d",
    "week": "w",
    "month": "m",
    "year": "y",
}

_SEARXNG_TIME_RANGE: dict[str, str] = {
    "day": "day",
    "week": "week",
    "month": "month",
    "year": "year",
}


@dataclass
class SearchHit:
    title: str
    url: str
    snippet: str = ""
    source: str = ""
    published: str = ""


@dataclass
class _BreakerEntry:
    failures: int = 0
    open_until: float = 0.0
    last_error: str = ""


class CircuitBreaker:
    """Exponential-backoff runtime circuit breaker per search backend."""

    def __init__(
        self,
        *,
        base_cooldown: float = 30.0,
        max_cooldown: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._base = base_cooldown
        self._max = max_cooldown
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: dict[str, _BreakerEntry] = {}

    def is_open(self, name: str) -> tuple[bool, float, str]:
        now = self._clock()
        with self._lock:
            entry = self._entries.get(name)
            if entry is None or now >= entry.open_until:
                return False, 0.0, ""
            return True, entry.open_until - now, entry.last_error

    def record_success(self, name: str) -> None:
        with self._lock:
            self._entries.pop(name, None)

    def record_failure(self, name: str, error: str) -> float:
        now = self._clock()
        with self._lock:
            entry = self._entries.setdefault(name, _BreakerEntry())
            entry.failures += 1
            cooldown = min(self._max, self._base * (2 ** (entry.failures - 1)))
            entry.open_until = now + cooldown
            entry.last_error = error
            return cooldown


_DDGS_LOG_LOCK = threading.Lock()
_DDGS_LOG_ACTIVE = 0
_DDGS_LOG_SAVED_LEVEL = logging.NOTSET


class _DDGSErrorCapture(logging.Handler):
    """Thread-scoped handler collecting sub-engine error lines emitted by ddgs.ddgs."""

    def __init__(self, thread_id: int) -> None:
        super().__init__(level=logging.INFO)
        self._thread_id = thread_id
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        if record.thread != self._thread_id:
            return
        msg = record.getMessage()
        if "error in engine" in msg.lower() or "ratelimit" in msg.lower() or "timed out" in msg.lower():
            if len(self.messages) < 6 and msg not in self.messages:
                self.messages.append(msg)


class DDGSBackend:
    """Zero-config multi-engine search via `ddgs`."""

    name = "ddgs"

    def search(
        self,
        query: str,
        *,
        max_results: int = 8,
        topic: str = "general",
        time_range: str = "",
        timeout: float = 15.0,
        warnings: list[str] | None = None,
    ) -> list[SearchHit]:
        from ddgs import DDGS

        global _DDGS_LOG_ACTIVE, _DDGS_LOG_SAVED_LEVEL

        timelimit = _DDGS_TIME_RANGE.get(time_range)
        ddgs_logger = logging.getLogger("ddgs")
        capture = _DDGSErrorCapture(threading.get_ident())
        with _DDGS_LOG_LOCK:
            if _DDGS_LOG_ACTIVE == 0:
                _DDGS_LOG_SAVED_LEVEL = ddgs_logger.level
                if _DDGS_LOG_SAVED_LEVEL == logging.NOTSET or _DDGS_LOG_SAVED_LEVEL > logging.INFO:
                    ddgs_logger.setLevel(logging.INFO)
            _DDGS_LOG_ACTIVE += 1
            ddgs_logger.addHandler(capture)

        def _query(backend: str) -> list[dict[str, Any]]:
            try:
                with DDGS(timeout=int(max(5, timeout))) as client:
                    if topic == "news":
                        return list(client.news(query, max_results=max_results, timelimit=timelimit, backend=backend) or [])
                    return list(client.text(query, max_results=max_results, timelimit=timelimit, backend=backend) or [])
            except Exception as exc:
                if "no results found" in str(exc).strip().lower():
                    return []
                raise

        try:
            raw = _query("auto")
            if not raw:
                # Retry once across a broader explicit backend mix when auto's initial subset returned empty.
                fallback_backends = "bing,duckduckgo,yahoo" if topic == "news" else "brave,yahoo,bing,duckduckgo,google"
                try:
                    raw = _query(fallback_backends)
                except Exception as exc:
                    if warnings is not None:
                        warnings.append(f"ddgs retry failed: {exc}")
        finally:
            with _DDGS_LOG_LOCK:
                ddgs_logger.removeHandler(capture)
                _DDGS_LOG_ACTIVE = max(0, _DDGS_LOG_ACTIVE - 1)
                if _DDGS_LOG_ACTIVE == 0:
                    ddgs_logger.setLevel(_DDGS_LOG_SAVED_LEVEL)

        if not raw and warnings is not None and capture.messages:
            warnings.append("Upstream search engines reported errors/throttling: " + "; ".join(capture.messages[:3]))

        hits: list[SearchHit] = []
        for item in raw or []:
            if not isinstance(item, dict):
                continue
            url = str(item.get("href") or item.get("url") or "").strip()
            if not url:
                continue
            hits.append(
                SearchHit(
                    title=str(item.get("title") or "").strip(),
                    url=url,
                    snippet=str(item.get("body") or item.get("snippet") or "").strip(),
                    source="ddgs",
                    published=str(item.get("date") or "").strip(),
                )
            )
        return hits


class SearXNGBackend:
    """Self-hosted SearXNG HTTP JSON API client."""

    name = "searxng"

    def search(
        self,
        base_url: str,
        query: str,
        *,
        max_results: int = 8,
        topic: str = "general",
        time_range: str = "",
        timeout: float = 12.0,
    ) -> list[SearchHit]:
        cleaned_base = base_url.strip().rstrip("/")
        if not cleaned_base:
            raise ValueError("SearXNG URL is not configured.")
        params: dict[str, str] = {
            "q": query,
            "format": "json",
            "categories": "news" if topic == "news" else "general",
        }
        tr = _SEARXNG_TIME_RANGE.get(time_range)
        if tr:
            params["time_range"] = tr
        endpoint = f"{cleaned_base}/search?{urlencode(params)}"
        req = Request(
            endpoint,
            headers={
                "Accept": "application/json",
                "User-Agent": "azo-plugin-web-search/0.1",
            },
        )
        try:
            with urlopen(req, timeout=timeout) as resp:
                raw_bytes = resp.read(2 * 1024 * 1024)
        except HTTPError as exc:
            raise RuntimeError(f"SearXNG HTTP {exc.code}: {exc.reason}") from exc
        except URLError as exc:
            raise RuntimeError(f"SearXNG connection failed: {exc.reason}") from exc

        try:
            data = json.loads(raw_bytes.decode("utf-8", errors="replace"))
        except ValueError as exc:
            raise RuntimeError("SearXNG returned invalid JSON (is 'json' enabled in settings.yml formats?)") from exc
        if not isinstance(data, dict):
            raise RuntimeError("SearXNG returned unexpected JSON payload (expected an object).")

        hits: list[SearchHit] = []
        raw_results = data.get("results")
        if not isinstance(raw_results, list):
            return hits
        for item in raw_results:
            if not isinstance(item, dict):
                continue
            url = str(item.get("url") or "").strip()
            if not url:
                continue
            engines = item.get("engines") or ([item["engine"]] if item.get("engine") else [])
            src_label = f"searxng:{','.join(str(e) for e in engines[:2])}" if engines else "searxng"
            hits.append(
                SearchHit(
                    title=str(item.get("title") or "").strip(),
                    url=url,
                    snippet=str(item.get("content") or item.get("snippet") or "").strip(),
                    source=src_label,
                    published=str(item.get("publishedDate") or "").strip(),
                )
            )
            if len(hits) >= max_results:
                break
        return hits


@dataclass
class _MergedHit:
    title: str
    url: str
    snippet: str
    published: str
    sources: list[str] = field(default_factory=list)
    rrf_score: float = 0.0


def merge_hits_rrf(
    ranked_lists: list[list[SearchHit]],
    *,
    max_results: int = 8,
    rrf_k: int = 60,
) -> list[dict[str, Any]]:
    """Deduplicate by canonical URL and rank with Reciprocal Rank Fusion."""
    merged: dict[str, _MergedHit] = {}
    for hits in ranked_lists:
        seen_in_list: set[str] = set()
        for rank, hit in enumerate(hits, start=1):
            key = canonicalize_url(hit.url) or hit.url
            if not key or key in seen_in_list:
                continue
            seen_in_list.add(key)
            score = 1.0 / (rrf_k + rank)
            existing = merged.get(key)
            if existing is None:
                merged[key] = _MergedHit(
                    title=hit.title,
                    url=hit.url,
                    snippet=hit.snippet,
                    published=hit.published,
                    sources=[hit.source] if hit.source else [],
                    rrf_score=score,
                )
            else:
                existing.rrf_score += score
                if len(hit.snippet) > len(existing.snippet):
                    existing.snippet = hit.snippet
                if not existing.title and hit.title:
                    existing.title = hit.title
                if not existing.published and hit.published:
                    existing.published = hit.published
                if hit.source and hit.source not in existing.sources:
                    existing.sources.append(hit.source)

    ordered = sorted(merged.values(), key=lambda h: (-h.rrf_score, h.title.lower()))
    return [
        {
            "title": h.title,
            "url": h.url,
            "snippet": h.snippet,
            "published": h.published,
            "sources": h.sources,
        }
        for h in ordered[:max_results]
    ]


def merge_hits_fallback(
    primary: list[SearchHit],
    secondary: list[SearchHit],
    *,
    max_results: int = 8,
) -> list[dict[str, Any]]:
    """Preserve primary ordering and top up with deduplicated secondary results."""
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for hit in (*primary, *secondary):
        key = canonicalize_url(hit.url) or hit.url
        if not key or key in seen:
            continue
        seen.add(key)
        out.append(
            {
                "title": hit.title,
                "url": hit.url,
                "snippet": hit.snippet,
                "published": hit.published,
                "sources": [hit.source] if hit.source else [],
            }
        )
        if len(out) >= max_results:
            break
    return out


class SearchRouter:
    """Coordinates SearXNG + ddgs behind a single unified search call."""

    def __init__(
        self,
        *,
        ddgs_backend: Any | None = None,
        searxng_backend: Any | None = None,
        breaker: CircuitBreaker | None = None,
    ) -> None:
        self.ddgs = ddgs_backend if ddgs_backend is not None else DDGSBackend()
        self.searxng = searxng_backend if searxng_backend is not None else SearXNGBackend()
        self.breaker = breaker if breaker is not None else CircuitBreaker()

    def _run_searxng(
        self,
        searxng_url: str,
        query: str,
        *,
        max_results: int,
        topic: str,
        time_range: str,
        warnings: list[str],
    ) -> list[SearchHit]:
        is_open, remaining, last_err = self.breaker.is_open("searxng")
        if is_open:
            warnings.append(f"SearXNG skipped (cooling down {int(remaining)}s after: {last_err})")
            return []
        try:
            hits = self.searxng.search(
                searxng_url,
                query,
                max_results=max_results,
                topic=topic,
                time_range=time_range,
            )
            self.breaker.record_success("searxng")
            return hits
        except Exception as exc:
            self.breaker.record_failure("searxng", str(exc))
            warnings.append(f"SearXNG failed: {exc}")
            return []

    def _run_ddgs(
        self,
        query: str,
        *,
        max_results: int,
        topic: str,
        time_range: str,
        warnings: list[str],
    ) -> list[SearchHit]:
        # Never put ddgs behind a global cooldown: ddgs rotates across multiple
        # upstream engines internally, and locking it out hurts single-user browsing.
        try:
            return self.ddgs.search(
                query,
                max_results=max_results,
                topic=topic,
                time_range=time_range,
                warnings=warnings,
            )
        except TypeError:
            # Support test fakes that don't accept `warnings`.
            try:
                return self.ddgs.search(
                    query,
                    max_results=max_results,
                    topic=topic,
                    time_range=time_range,
                )
            except Exception as exc:
                warnings.append(f"ddgs failed: {exc}")
                return []
        except Exception as exc:
            warnings.append(f"ddgs failed: {exc}")
            return []

    def search(
        self,
        query: str,
        *,
        max_results: int = 8,
        topic: str = "general",
        time_range: str = "",
        search_mode: str = "fallback",
        searxng_url: str = "",
    ) -> dict[str, Any]:
        mode = (search_mode or "fallback").strip().lower()
        sx_url = (searxng_url or "").strip().rstrip("/")
        warnings: list[str] = []
        backends_used: list[str] = []

        if mode == "searxng":
            if not sx_url:
                raise RuntimeError("search_mode is 'searxng' but web_search.searxng_url is not configured.")
            sx_hits = self._run_searxng(
                sx_url, query, max_results=max_results, topic=topic, time_range=time_range, warnings=warnings
            )
            if sx_hits:
                backends_used.append("searxng")
            results = merge_hits_fallback(sx_hits, [], max_results=max_results)
        elif mode == "ddgs" or not sx_url:
            ddgs_hits = self._run_ddgs(
                query, max_results=max_results, topic=topic, time_range=time_range, warnings=warnings
            )
            if ddgs_hits:
                backends_used.append("ddgs")
            results = merge_hits_fallback(ddgs_hits, [], max_results=max_results)
        elif mode == "merge":
            with ThreadPoolExecutor(max_workers=2) as pool:
                sx_fut = pool.submit(
                    self._run_searxng,
                    sx_url,
                    query,
                    max_results=max_results,
                    topic=topic,
                    time_range=time_range,
                    warnings=warnings,
                )
                ddgs_fut = pool.submit(
                    self._run_ddgs,
                    query,
                    max_results=max_results,
                    topic=topic,
                    time_range=time_range,
                    warnings=warnings,
                )
                sx_hits = sx_fut.result()
                ddgs_hits = ddgs_fut.result()
            if sx_hits:
                backends_used.append("searxng")
            if ddgs_hits:
                backends_used.append("ddgs")
            results = merge_hits_rrf([sx_hits, ddgs_hits], max_results=max_results)
        else:
            # Default "fallback": SearXNG primary, fallback/top-up via ddgs.
            sx_hits = self._run_searxng(
                sx_url, query, max_results=max_results, topic=topic, time_range=time_range, warnings=warnings
            )
            if sx_hits:
                backends_used.append("searxng")
            ddgs_hits: list[SearchHit] = []
            if len(sx_hits) < max_results:
                ddgs_hits = self._run_ddgs(
                    query, max_results=max_results, topic=topic, time_range=time_range, warnings=warnings
                )
                if ddgs_hits:
                    backends_used.append("ddgs")
            results = merge_hits_fallback(sx_hits, ddgs_hits, max_results=max_results)

        return {
            "query": query,
            "backends_used": backends_used,
            "warnings": warnings,
            "results": results,
        }
