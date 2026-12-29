"""Offline unit tests for URL security, ddgs+SearXNG routing, RRF merging, and circuit breaking."""

from __future__ import annotations

import pytest

from azo_web_search.search import (
    CircuitBreaker,
    SearchHit,
    SearchRouter,
    merge_hits_rrf,
)
from azo_web_search.security import UnsafeURLError, canonicalize_url, validate_url


class _FakeDDGS:
    def __init__(self, hits: list[SearchHit] | None = None, error: Exception | None = None) -> None:
        self.hits = hits or []
        self.error = error
        self.calls: list[dict[str, object]] = []

    def search(self, query: str, **kwargs: object) -> list[SearchHit]:
        self.calls.append({"query": query, **kwargs})
        if self.error is not None:
            raise self.error
        return list(self.hits)


class _FakeSearXNG:
    def __init__(self, hits: list[SearchHit] | None = None, error: Exception | None = None) -> None:
        self.hits = hits or []
        self.error = error
        self.calls: list[dict[str, object]] = []

    def search(self, base_url: str, query: str, **kwargs: object) -> list[SearchHit]:
        self.calls.append({"base_url": base_url, "query": query, **kwargs})
        if self.error is not None:
            raise self.error
        return list(self.hits)


def test_canonicalize_url_strips_tracking_and_trailing_slash() -> None:
    a = canonicalize_url("https://Example.COM/docs/page/?utm_source=x&b=2&a=1&fbclid=abc#section")
    b = canonicalize_url("https://example.com:443/docs/page?a=1&b=2")
    assert a == b == "https://example.com/docs/page?a=1&b=2"


def test_validate_url_blocks_private_and_non_http_by_default() -> None:
    with pytest.raises(UnsafeURLError):
        validate_url("file:///etc/passwd", resolve_dns=False)
    with pytest.raises(UnsafeURLError):
        validate_url("http://localhost:8080/secret", resolve_dns=False)
    with pytest.raises(UnsafeURLError):
        validate_url("http://127.0.0.1:8000/", resolve_dns=False)
    with pytest.raises(UnsafeURLError):
        validate_url("http://169.254.169.254/latest/meta-data/", resolve_dns=False)
    with pytest.raises(UnsafeURLError):
        validate_url("http://192.168.1.5/", resolve_dns=False)

    assert validate_url("http://localhost:8080/", allow_private_network=True, resolve_dns=False) == "http://localhost:8080/"
    assert validate_url("https://example.com/path", resolve_dns=False) == "https://example.com/path"


def test_search_router_zero_config_uses_ddgs() -> None:
    ddgs = _FakeDDGS([SearchHit(title="Python", url="https://python.org", snippet="Official", source="ddgs")])
    sx = _FakeSearXNG([SearchHit(title="Unused", url="https://unused.example", source="searxng")])
    router = SearchRouter(ddgs_backend=ddgs, searxng_backend=sx)

    res = router.search("python", max_results=5, search_mode="fallback", searxng_url="")
    assert res["backends_used"] == ["ddgs"]
    assert len(res["results"]) == 1
    assert sx.calls == []


def test_search_router_fallback_tops_up_and_deduplicates() -> None:
    sx = _FakeSearXNG([
        SearchHit(title="Doc A", url="https://example.com/a/", snippet="From SearXNG", source="searxng:google"),
    ])
    ddgs = _FakeDDGS([
        SearchHit(title="Doc A dup", url="https://example.com/a?utm_source=ddg", snippet="Dup", source="ddgs"),
        SearchHit(title="Doc B", url="https://example.com/b", snippet="From ddgs", source="ddgs"),
    ])
    router = SearchRouter(ddgs_backend=ddgs, searxng_backend=sx)

    res = router.search("docs", max_results=3, search_mode="fallback", searxng_url="http://localhost:8888")
    assert res["backends_used"] == ["searxng", "ddgs"]
    assert [r["url"] for r in res["results"]] == ["https://example.com/a/", "https://example.com/b"]


def test_search_router_merge_rrf_boosts_consensus_and_keeps_richest_snippet() -> None:
    sx = _FakeSearXNG([
        SearchHit(title="Only SX", url="https://example.com/sx", snippet="sx", source="searxng:google"),
        SearchHit(title="Shared", url="https://example.com/shared/", snippet="Short", source="searxng:bing"),
    ])
    ddgs = _FakeDDGS([
        SearchHit(title="Only DDG", url="https://example.com/ddg", snippet="ddg", source="ddgs"),
        SearchHit(
            title="Shared",
            url="https://example.com/shared?utm_medium=test",
            snippet="Much longer informative snippet from ddgs",
            source="ddgs",
        ),
    ])
    router = SearchRouter(ddgs_backend=ddgs, searxng_backend=sx)
    res = router.search("consensus", max_results=5, search_mode="merge", searxng_url="http://localhost:8888")

    # Shared result appears in both engines so RRF boosts it to #1.
    assert res["results"][0]["title"] == "Shared"
    assert res["results"][0]["snippet"] == "Much longer informative snippet from ddgs"
    assert set(res["results"][0]["sources"]) == {"searxng:bing", "ddgs"}


def test_circuit_breaker_cools_down_unreachable_searxng() -> None:
    now = [100.0]
    breaker = CircuitBreaker(base_cooldown=30.0, max_cooldown=300.0, clock=lambda: now[0])
    sx = _FakeSearXNG(error=RuntimeError("connection refused"))
    ddgs = _FakeDDGS([SearchHit(title="Backup", url="https://example.com/backup", source="ddgs")])
    router = SearchRouter(ddgs_backend=ddgs, searxng_backend=sx, breaker=breaker)

    first = router.search("q1", max_results=3, search_mode="fallback", searxng_url="http://localhost:8888")
    assert len(sx.calls) == 1
    assert first["backends_used"] == ["ddgs"]
    assert any("SearXNG failed" in w for w in first["warnings"])

    # Second call within cooldown should skip SearXNG immediately without dialing it.
    now[0] += 5.0
    second = router.search("q2", max_results=3, search_mode="fallback", searxng_url="http://localhost:8888")
    assert len(sx.calls) == 1
    assert any("cooling down" in w for w in second["warnings"])

    # After cooldown expires, SearXNG is retried.
    now[0] += 35.0
    router.search("q3", max_results=3, search_mode="fallback", searxng_url="http://localhost:8888")
    assert len(sx.calls) == 2


def test_merge_hits_rrf_respects_max_results() -> None:
    hits = [SearchHit(title=f"T{i}", url=f"https://example.com/{i}", source="ddgs") for i in range(10)]
    merged = merge_hits_rrf([hits], max_results=3)
    assert len(merged) == 3


def test_ddgs_errors_do_not_trigger_cooldown_lockout() -> None:
    calls = [0]

    class _FlakyDDGS:
        def search(self, query: str, **_kwargs: object) -> list[SearchHit]:
            calls[0] += 1
            if calls[0] == 1:
                raise RuntimeError("transient timeout")
            return [SearchHit(title="Recovered", url="https://example.com/ok", source="ddgs")]

    router = SearchRouter(ddgs_backend=_FlakyDDGS())
    first = router.search("q1", max_results=3, search_mode="ddgs")
    assert first["results"] == []
    assert any("ddgs failed" in w for w in first["warnings"])

    # Immediately retrying must NOT be blocked by a cooldown penalty box.
    second = router.search("q2", max_results=3, search_mode="ddgs")
    assert calls[0] == 2
    assert len(second["results"]) == 1
    assert second["results"][0]["title"] == "Recovered"


def test_is_valid_http_url_filters_relative_and_malformed_urls() -> None:
    from azo_web_search.search import _is_valid_http_url

    assert _is_valid_http_url("https://example.com/path?a=1") is True
    assert _is_valid_http_url("http://example.com:8080/") is True
    assert _is_valid_http_url("/go/v1/AXyKhAvcazZKazLQZAG9aaEP") is False
    assert _is_valid_http_url("javascript:alert(1)") is False
    assert _is_valid_http_url("https://:80/foo") is False
    assert _is_valid_http_url("https://user@/foo") is False
    assert _is_valid_http_url("https://example.com:99999/foo") is False
    assert _is_valid_http_url("https://example.com/has space") is False


def test_ddgs_backend_fails_over_on_timeout_and_filters_relative_urls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys
    import types

    from azo_web_search.search import DDGSBackend

    calls: list[dict[str, object]] = []

    class _FakeDDGSClient:
        def __init__(self, timeout: int = 10) -> None:
            self.timeout = timeout

        def __enter__(self) -> _FakeDDGSClient:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def text(self, query: str, **kwargs: object) -> list[dict[str, str]]:
            calls.append({"query": query, "timeout": self.timeout, **kwargs})
            if len(calls) == 1:
                raise RuntimeError("error sending request for url (https://html.duckduckgo.com/html/) > operation timed out")
            return [
                {"title": "Bad Relative", "href": "/go/v1/abc123", "body": "opaque"},
                {"title": "Good Result", "href": "https://rtings.com/tv/reviews/tcl/qm6k", "body": "Review"},
            ]

    fake_mod = types.ModuleType("ddgs")
    fake_mod.DDGS = _FakeDDGSClient  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "ddgs", fake_mod)
    monkeypatch.setattr("azo_web_search.search._build_ddgs_tiers", lambda _topic: [("brave", "yahoo"), ("duckduckgo", "mojeek")])

    backend = DDGSBackend(max_concurrency=2)
    warnings: list[str] = []
    hits = backend.search("tcl qm6k", max_results=5, warnings=warnings)
    assert len(calls) == 2
    assert calls[0]["backend"] == "brave,yahoo"
    assert calls[1]["backend"] == "duckduckgo,mojeek"
    assert [h.url for h in hits] == ["https://rtings.com/tv/reviews/tcl/qm6k"]


def test_ddgs_backend_retries_tier2_when_tier1_returns_only_relative_urls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys
    import types

    from azo_web_search.search import DDGSBackend

    calls: list[str] = []

    class _FakeDDGSClient:
        def __init__(self, timeout: int = 10) -> None:
            del timeout

        def __enter__(self) -> _FakeDDGSClient:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def text(self, query: str, **kwargs: object) -> list[dict[str, str]]:
            del query
            calls.append(str(kwargs.get("backend") or ""))
            if len(calls) == 1:
                return [{"title": "Opaque", "href": "/go/v1/opaque-token", "body": "redirect"}]
            return [{"title": "Real", "href": "https://avsforum.com/threads/123/", "body": "thread"}]

    fake_mod = types.ModuleType("ddgs")
    fake_mod.DDGS = _FakeDDGSClient  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "ddgs", fake_mod)
    monkeypatch.setattr("azo_web_search.search._build_ddgs_tiers", lambda _topic: [("brave", "yahoo"), ("duckduckgo", "mojeek")])

    backend = DDGSBackend(max_concurrency=2)
    hits = backend.search("avsforum tv", max_results=5)
    assert calls == ["brave,yahoo", "duckduckgo,mojeek"]
    assert [h.url for h in hits] == ["https://avsforum.com/threads/123/"]


def test_ddgs_backend_warns_when_all_hits_dropped_and_respects_cancel_and_concurrency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    import sys
    import threading
    import time
    import types

    from azo_web_search.search import DDGSBackend

    active = 0
    peak = 0
    lock = threading.Lock()

    class _FakeDDGSClient:
        def __init__(self, timeout: int = 10) -> None:
            del timeout

        def __enter__(self) -> _FakeDDGSClient:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def text(self, query: str, **_kwargs: object) -> list[dict[str, str]]:
            nonlocal active, peak
            if query == "all_bad":
                return [{"title": "Bad", "href": "/go/v1/only-relative", "body": "x"}]
            with lock:
                active += 1
                peak = max(peak, active)
            time.sleep(0.08)
            with lock:
                active -= 1
            return [{"title": query, "href": f"https://example.com/{query}", "body": "ok"}]

    fake_mod = types.ModuleType("ddgs")
    fake_mod.DDGS = _FakeDDGSClient  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "ddgs", fake_mod)
    monkeypatch.setattr("azo_web_search.search._build_ddgs_tiers", lambda _topic: [("brave", "yahoo"), ("duckduckgo",)])

    backend = DDGSBackend(max_concurrency=2)

    # 1. All-invalid URLs emit an explicit warning instead of silent empty.
    warnings: list[str] = []
    assert backend.search("all_bad", warnings=warnings) == []
    assert any("invalid/relative URLs" in w for w in warnings)

    # 2. Pre-cancelled event raises promptly.
    ev = threading.Event()
    ev.set()
    with pytest.raises(RuntimeError, match="cancelled"):
        backend.search("cancelled_q", cancel_event=ev)

    # 3. Concurrency cap holds peak <= 2 across 5 parallel calls.
    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(lambda i: backend.search(f"q{i}"), range(5)))
    assert all(len(r) == 1 for r in results)
    assert peak <= 2


def test_search_router_does_not_swallow_internal_type_error() -> None:
    calls = [0]

    class _BuggyDDGS:
        def search(self, query: str, *, max_results: int = 8, topic: str = "general", time_range: str = "", warnings: list[str] | None = None) -> list[SearchHit]:
            del query, max_results, topic, time_range, warnings
            calls[0] += 1
            raise TypeError("internal bug")

    router = SearchRouter(ddgs_backend=_BuggyDDGS())
    res = router.search("q", search_mode="ddgs")
    assert calls[0] == 1  # Not retried twice due to old except TypeError trap!
    assert any("internal bug" in w for w in res["warnings"])


def test_ddgs_news_uses_disjoint_bing_yahoo_then_duckduckgo_tiers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys
    import types

    from azo_web_search.search import DDGSBackend

    seen_backends: list[str] = []

    class _FakeNewsDDGS:
        def __init__(self, timeout: int = 10) -> None:
            del timeout

        def __enter__(self) -> _FakeNewsDDGS:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def news(self, query: str, **kwargs: object) -> list[dict[str, str]]:
            del query
            b = str(kwargs.get("backend") or "")
            seen_backends.append(b)
            if len(seen_backends) == 1:
                raise RuntimeError("bing/yahoo timeout")
            return [{"title": "Headline", "url": "https://news.example/story", "body": "summary", "date": "2026-12-28"}]

    fake_mod = types.ModuleType("ddgs")
    fake_mod.DDGS = _FakeNewsDDGS  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "ddgs", fake_mod)

    backend = DDGSBackend(max_concurrency=2)
    hits = backend.search("4k tv news", topic="news", max_results=3)
    assert seen_backends == ["bing,yahoo", "duckduckgo"]
    assert [h.url for h in hits] == ["https://news.example/story"]
