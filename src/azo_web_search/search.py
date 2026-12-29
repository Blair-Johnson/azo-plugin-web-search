"""Unified search router combining built-in ddgs and optional self-hosted SearXNG."""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import inspect
import json
import logging
import random
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse
from urllib.request import Request, urlopen

from azo_web_search.security import canonicalize_url


def _is_valid_http_url(url: str) -> bool:
    """Return True iff *url* is an absolute http(s) URL with a valid host and port."""
    if not url or any(ch.isspace() for ch in url):
        return False
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return False
        if not parsed.hostname:
            return False
        _ = parsed.port
    except ValueError:
        return False
    return True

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
_DDGS_DEFAULT_MAX_CONCURRENCY = 3
_DDGS_SHARED_SEM = threading.BoundedSemaphore(_DDGS_DEFAULT_MAX_CONCURRENCY)
_DDGS_TWO_STEP_ENGINES = frozenset({"startpage"})


def _available_ddgs_engines(category: str) -> set[str] | None:
    """Inspect installed ddgs engine registry for *category*, or None if unavailable."""
    try:
        from ddgs.engines import ENGINES

        bucket = ENGINES.get(category)
        if isinstance(bucket, dict) and bucket:
            return {str(k).strip().lower() for k in bucket}
    except Exception:
        pass
    return None


def _build_ddgs_tiers(topic: str) -> list[tuple[str, ...]]:
    """Return disjoint <=2-engine backend tiers valid for the installed ddgs registry."""
    if topic == "news":
        category = "news"
        desired: list[tuple[str, ...]] = [("bing", "yahoo"), ("duckduckgo",)]
    else:
        category = "text"
        desired = [("brave", "yahoo"), ("startpage", "duckduckgo"), ("mojeek",)]

    available = _available_ddgs_engines(category)
    if available is None:
        return desired

    tiers: list[tuple[str, ...]] = []
    used: set[str] = set()
    for group in desired:
        picked = tuple(e for e in group if e in available and e not in used)
        if picked:
            tiers.append(picked)
            used.update(picked)

    if not tiers:
        return [("auto",)]
    return tiers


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

    def __init__(
        self,
        *,
        max_concurrency: int | None = None,
        semaphore: threading.BoundedSemaphore | None = None,
    ) -> None:
        if semaphore is not None:
            self._semaphore = semaphore
        elif max_concurrency is not None:
            self._semaphore = threading.BoundedSemaphore(max(1, int(max_concurrency)))
        else:
            self._semaphore = _DDGS_SHARED_SEM

    @staticmethod
    def _parse_hits(raw: list[dict[str, Any]] | None) -> tuple[list[SearchHit], int]:
        hits: list[SearchHit] = []
        dropped = 0
        for item in raw or []:
            if not isinstance(item, dict):
                continue
            url = str(item.get("href") or item.get("url") or "").strip()
            if not url:
                continue
            if not _is_valid_http_url(url):
                dropped += 1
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
        return hits, dropped

    def _acquire_permit(
        self,
        deadline: float,
        cancel_event: threading.Event | None,
    ) -> None:
        contended = False
        while True:
            if cancel_event is not None and cancel_event.is_set():
                raise RuntimeError("Search cancelled.")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("ddgs timed out waiting for concurrency permit.")
            if self._semaphore.acquire(timeout=min(0.1, remaining)):
                if contended:
                    # Brief jitter after contention so bursts don't hammer upstream in lockstep.
                    jitter = random.uniform(0.05, 0.15)
                    if cancel_event is not None:
                        if cancel_event.wait(jitter):
                            self._semaphore.release()
                            raise RuntimeError("Search cancelled.")
                    else:
                        time.sleep(jitter)
                return
            contended = True

    def search(
        self,
        query: str,
        *,
        max_results: int = 8,
        topic: str = "general",
        time_range: str = "",
        timeout: float = 15.0,
        warnings: list[str] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> list[SearchHit]:
        from ddgs import DDGS

        global _DDGS_LOG_ACTIVE, _DDGS_LOG_SAVED_LEVEL

        if cancel_event is not None and cancel_event.is_set():
            raise RuntimeError("Search cancelled.")

        total_budget_s = min(24.0, max(10.0, float(timeout) * 1.6))
        deadline = time.monotonic() + total_budget_s
        timelimit = _DDGS_TIME_RANGE.get(time_range)
        tiers = _build_ddgs_tiers(topic)

        ddgs_logger = logging.getLogger("ddgs")
        capture = _DDGSErrorCapture(threading.get_ident())

        self._acquire_permit(deadline, cancel_event)
        try:
            with _DDGS_LOG_LOCK:
                if _DDGS_LOG_ACTIVE == 0:
                    _DDGS_LOG_SAVED_LEVEL = ddgs_logger.level
                    if _DDGS_LOG_SAVED_LEVEL == logging.NOTSET or _DDGS_LOG_SAVED_LEVEL > logging.INFO:
                        ddgs_logger.setLevel(logging.INFO)
                _DDGS_LOG_ACTIVE += 1
                ddgs_logger.addHandler(capture)

            def _query(backend_str: str, per_call_timeout: int) -> list[dict[str, Any]]:
                try:
                    with DDGS(timeout=per_call_timeout) as client:
                        if topic == "news":
                            return list(
                                client.news(
                                    query,
                                    max_results=max_results,
                                    timelimit=timelimit,
                                    backend=backend_str,
                                )
                                or []
                            )
                        return list(
                            client.text(
                                query,
                                max_results=max_results,
                                timelimit=timelimit,
                                backend=backend_str,
                            )
                            or []
                        )
                except Exception as exc:
                    if "no results found" in str(exc).strip().lower():
                        return []
                    raise

            tier_errors: list[str] = []
            total_dropped = 0
            hits: list[SearchHit] = []

            try:
                for idx, tier in enumerate(tiers):
                    if cancel_event is not None and cancel_event.is_set():
                        raise RuntimeError("Search cancelled.")
                    remaining = deadline - time.monotonic()
                    if idx > 0 and remaining < 4.0:
                        break

                    # Two-step engines (startpage, duckduckgo news) make 2 sequential HTTP calls per query.
                    has_two_step = any(
                        (e in _DDGS_TWO_STEP_ENGINES) or (topic == "news" and e == "duckduckgo")
                        for e in tier
                    )
                    budget_cap = int(remaining // 2) if has_two_step else int(remaining)
                    per_call_timeout = max(4, min(6, budget_cap))
                    backend_str = ",".join(tier)
                    try:
                        raw = _query(backend_str, per_call_timeout)
                    except Exception as exc:
                        tier_errors.append(f"{backend_str}: {exc}")
                        continue

                    parsed_hits, dropped = self._parse_hits(raw)
                    total_dropped += dropped
                    if parsed_hits:
                        hits = parsed_hits
                        break
            finally:
                with _DDGS_LOG_LOCK:
                    ddgs_logger.removeHandler(capture)
                    _DDGS_LOG_ACTIVE = max(0, _DDGS_LOG_ACTIVE - 1)
                    if _DDGS_LOG_ACTIVE == 0:
                        ddgs_logger.setLevel(_DDGS_LOG_SAVED_LEVEL)
        finally:
            self._semaphore.release()

        if hits:
            return hits

        if tier_errors and total_dropped == 0:
            raise RuntimeError("; ".join(tier_errors))

        if warnings is not None:
            if total_dropped > 0:
                warnings.append(f"Dropped {total_dropped} invalid/relative URLs from ddgs results.")
            if tier_errors:
                warnings.append("ddgs backend errors: " + "; ".join(tier_errors))
            elif capture.messages:
                warnings.append(
                    "Upstream search engines reported errors/throttling: " + "; ".join(capture.messages[:3])
                )

        return []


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
            if not _is_valid_http_url(url):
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
        self._ddgs_accepts_warnings, self._ddgs_accepts_cancel = self._inspect_ddgs_kwargs(self.ddgs)

    @staticmethod
    def _inspect_ddgs_kwargs(backend: Any) -> tuple[bool, bool]:
        try:
            sig = inspect.signature(backend.search)
        except (TypeError, ValueError, AttributeError):
            return False, False
        params = sig.parameters
        has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        return (has_varkw or "warnings" in params), (has_varkw or "cancel_event" in params)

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
        cancel_event: threading.Event | None = None,
    ) -> list[SearchHit]:
        # Never put ddgs behind a global cooldown: ddgs rotates across multiple
        # upstream engines internally, and locking it out hurts single-user browsing.
        if cancel_event is not None and cancel_event.is_set():
            raise RuntimeError("Search cancelled.")
        kwargs: dict[str, Any] = {
            "max_results": max_results,
            "topic": topic,
            "time_range": time_range,
        }
        if self._ddgs_accepts_warnings:
            kwargs["warnings"] = warnings
        if self._ddgs_accepts_cancel:
            kwargs["cancel_event"] = cancel_event
        try:
            return self.ddgs.search(query, **kwargs)
        except Exception as exc:
            if cancel_event is not None and cancel_event.is_set():
                raise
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
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        if cancel_event is not None and cancel_event.is_set():
            raise RuntimeError("Search cancelled.")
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
                query,
                max_results=max_results,
                topic=topic,
                time_range=time_range,
                warnings=warnings,
                cancel_event=cancel_event,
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
                    cancel_event=cancel_event,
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
                    query,
                    max_results=max_results,
                    topic=topic,
                    time_range=time_range,
                    warnings=warnings,
                    cancel_event=cancel_event,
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
