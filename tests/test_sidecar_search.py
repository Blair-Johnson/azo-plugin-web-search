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
