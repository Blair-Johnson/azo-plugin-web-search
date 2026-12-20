"""Offline unit tests for Tier 1 fetch, gate detection, Camoufox handoff, and ARIA refs."""

from __future__ import annotations

import json
from pathlib import Path
import threading
from typing import Any

import pytest

from azo_web_search.browser import CamoufoxManager, annotate_aria_snapshot
from azo_web_search.fetch import CurlCffiFetcher, extract_markdown, inspect_page_gate
from azo_web_search.security import UnsafeURLError
from azo_web_search.worker import SidecarService


class _FakeHttpResponse:
    def __init__(self, status_code: int, body: str, headers: dict[str, str] | None = None) -> None:
        self.status_code = status_code
        self.content = body.encode("utf-8")
        self.headers = headers or {"content-type": "text/html; charset=utf-8"}


class _FakeHttpSession:
    def __init__(self, responses: list[_FakeHttpResponse]) -> None:
        self._responses = list(responses)
        self.urls: list[str] = []

    def get(self, url: str, **_kwargs: Any) -> _FakeHttpResponse:
        self.urls.append(url)
        return self._responses.pop(0)


def test_curl_cffi_fetcher_blocks_redirect_to_localhost() -> None:
    session = _FakeHttpSession([
        _FakeHttpResponse(302, "", {"location": "http://127.0.0.1:8000/admin"}),
    ])
    fetcher = CurlCffiFetcher()
    with pytest.raises(UnsafeURLError):
        fetcher.fetch("https://93.184.216.34/start", allow_private_network=False, session=session)


def test_inspect_page_gate_distinguishes_captcha_vs_spa_vs_normal() -> None:
    captcha = inspect_page_gate(
        status=403,
        url="https://protected.example/",
        html="<html><head><title>Just a moment...</title></head><body><script src='https://challenges.cloudflare.com/turnstile/v0/api.js'></script></body></html>",
        extracted_text="Just a moment...",
    )
    assert captcha.needs_browser is True
    assert captcha.needs_human_handoff is True

    spa = inspect_page_gate(
        status=200,
        url="https://app.example/",
        html='<html><head><title>App</title></head><body><div id="root"></div><noscript>You need to enable JavaScript to run this app.</noscript></body></html>',
        extracted_text="",
    )
    assert spa.needs_browser is True
    assert spa.needs_human_handoff is False

    normal = inspect_page_gate(
        status=200,
        url="https://docs.example/",
        html="<html><head><title>Docs</title></head><body><main><h1>Guide</h1><p>" + ("word " * 100) + "</p></main></body></html>",
        extracted_text="# Guide\n\n" + ("word " * 100),
    )
    assert normal.needs_browser is False
    assert normal.needs_human_handoff is False


def test_annotate_aria_snapshot_assigns_unique_refs_and_nth_counts() -> None:
    raw = """- document:
  - heading "Welcome"
  - link "Docs"
  - link "Docs"
  - 'link "Rust: A Systems Language"':
    - /url: https://rust-lang.org
  - 'link "\\"PHP RFC: Pattern Matching\\""':
  - 'link "Mozilla''s blog: update"':
  - textbox "Search"
  - button "Submit"
"""
    annotated, refs = annotate_aria_snapshot(raw)
    assert '[ref=e1]' in annotated
    assert '[ref=e2]' in annotated
    assert '[ref=e3]' in annotated
    assert '[ref=e4]' in annotated
    assert '[ref=e5]' in annotated
    assert '[ref=e6]' in annotated
    assert '[ref=e7]' in annotated
    assert refs["e1"] == {"role": "link", "name": "Docs", "nth": 0}
    assert refs["e2"] == {"role": "link", "name": "Docs", "nth": 1}
    assert refs["e3"] == {"role": "link", "name": "Rust: A Systems Language", "nth": 0}
    assert refs["e4"] == {"role": "link", "name": '"PHP RFC: Pattern Matching"', "nth": 0}
    assert refs["e5"] == {"role": "link", "name": "Mozilla's blog: update", "nth": 0}
    assert refs["e6"] == {"role": "textbox", "name": "Search", "nth": 0}
    assert refs["e7"] == {"role": "button", "name": "Submit", "nth": 0}


class _FakeLocator:
    def __init__(self, aria_text: str) -> None:
        self._aria = aria_text
        self.actions: list[tuple[str, Any]] = []

    def aria_snapshot(self) -> str:
        return self._aria

    def nth(self, _idx: int) -> _FakeLocator:
        return self

    def click(self, **_kwargs: Any) -> None:
        self.actions.append(("click", None))

    def fill(self, text: str, **_kwargs: Any) -> None:
        self.actions.append(("fill", text))


class _FakePage:
    def __init__(self, *, headless: bool, unlocked_flag: list[bool]) -> None:
        self.headless = headless
        self.unlocked_flag = unlocked_flag
        self.url = ""
        self._closed = False
        self._callbacks: dict[str, list[Any]] = {}
        self.main_frame = self
        self._locator = _FakeLocator('- document:\n  - heading "Unlocked"\n  - link "Next"')

    def on(self, name: str, cb: Any) -> None:
        self._callbacks.setdefault(name, []).append(cb)

    def goto(self, url: str, **_kwargs: Any) -> Any:
        self.url = url
        if not self.headless:
            # Simulate user completing verification and closing the visible browser window.
            self.unlocked_flag[0] = True
            self.url = "https://93.184.216.34/article"
            self._closed = True
            for cb in self._callbacks.get("close", []):
                cb()

        is_unlocked = self.unlocked_flag[0]

        class _Resp:
            status = 200 if is_unlocked else 403

        return _Resp()

    def is_closed(self) -> bool:
        return self._closed

    def title(self) -> str:
        return "Unlocked Article" if self.unlocked_flag[0] else "Just a moment..."

    def content(self) -> str:
        if self.unlocked_flag[0]:
            return "<html><head><title>Unlocked Article</title></head><body><article><h1>Unlocked</h1><p>" + ("real content " * 40) + "</p></article></body></html>"
        return "<html><head><title>Just a moment...</title></head><body><div class='cf-challenge'>Verify you are human</div></body></html>"

    def wait_for_timeout(self, _ms: int) -> None:
        return None

    def locator(self, _sel: str) -> _FakeLocator:
        return self._locator

    def get_by_role(self, _role: str, **_kwargs: Any) -> _FakeLocator:
        return self._locator


def test_camoufox_headless_headed_headless_handoff_pins_fingerprint_and_remembers_domain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("azo_web_search.browser.gui_display_available", lambda: True)
    launches: list[dict[str, Any]] = []
    threads_seen: set[int] = set()
    unlocked = [False]

    class _FakeCM:
        def __init__(self, kwargs: dict[str, Any]) -> None:
            self.kwargs = kwargs
            self.page = _FakePage(headless=bool(kwargs["headless"]), unlocked_flag=unlocked)

        def __enter__(self) -> Any:
            threads_seen.add(threading.get_ident())
            launches.append(dict(self.kwargs))

            class _Ctx:
                pages = [self.page]

                def new_page(self_inner) -> Any:
                    return self.page

                def on(self_inner, name: str, cb: Any) -> None:
                    self.page.on(name, cb)

            return _Ctx()

        def __exit__(self, *_args: Any) -> None:
            threads_seen.add(threading.get_ident())

    mgr = CamoufoxManager(tmp_path / "profile", launcher=lambda **kw: _FakeCM(kw))
    progress_events: list[dict[str, Any]] = []

    res = mgr.fetch_page(
        "https://93.184.216.34/article",
        auto_handoff=True,
        on_progress=progress_events.append,
    )

    assert res["blocked"] is False
    assert res["handoff_used"] is True
    assert res["title"] == "Unlocked Article"
    assert "real content" in res["content"]

    # fetch_page uses the captured headed page directly (avoiding a redundant GET reload that
    # could wipe out POST results), so launches are headless -> headed (or headless -> headed -> headless
    # if headed didn't finish loading).
    assert [entry["headless"] for entry in launches] in ([True, False], [True, False, True])
    assert len({entry["user_data_dir"] for entry in launches}) == 1
    assert len({entry["os"] for entry in launches}) == 1
    assert len(threads_seen) == 1  # Playwright thread-affinity preserved!

    # Progress notices emitted for TUI handoff banner.
    assert [e["kind"] for e in progress_events] == ["handoff_started", "handoff_resumed"]

    # Fingerprint pinned on disk and ONLY the exact gated URL remembered (not other paths or PNGs).
    assert (tmp_path / "profile" / "fingerprint.json").is_file()
    preferred = json.loads((tmp_path / "profile" / "preferred_urls.json").read_text(encoding="utf-8"))
    assert "https://93.184.216.34/article" in preferred
    assert mgr.prefers_browser("https://93.184.216.34/article") is True
    assert mgr.prefers_browser("https://93.184.216.34/other") is False
    assert mgr.prefers_browser("https://93.184.216.34/logo.png") is False

    # Headed handoff launch passes target URL directly without about:blank flash.
    headed_launch = next(e for e in launches if e["headless"] is False)
    assert headed_launch.get("args") == ["https://93.184.216.34/article"]
    assert headed_launch.get("ignore_default_args") == ["about:blank"]

    mgr.close()


def test_sidecar_service_routes_preferred_url_to_browser_but_not_sibling_paths_or_images(tmp_path: Path) -> None:
    called = {"http": 0, "browser": 0}

    class _CountingHttp:
        def fetch(self, url: str, **_kwargs: Any) -> Any:
            called["http"] += 1
            from azo_web_search.fetch import GateInspection, HttpFetchResult

            return HttpFetchResult(url=url, status=200, content_type="image/png", title="img", content="", gate=GateInspection())

    class _CountingBrowser(CamoufoxManager):
        def fetch_page(self, url: str, **_kwargs: Any) -> dict[str, Any]:
            called["browser"] += 1
            return {"url": url, "title": "Direct", "status": 200, "tier": "camoufox", "content": "hi", "blocked": False}

    browser = _CountingBrowser(tmp_path / "profile")
    browser.mark_url_preferred("https://example.com/gated")
    service = SidecarService(profile_dir=tmp_path / "profile", http_fetcher=_CountingHttp(), browser_manager=browser)  # type: ignore[arg-type]

    # Exact gated URL goes straight to browser.
    out = service.handle("web_fetch", {"url": "https://example.com/gated", "config": {"auto_escalate": True}})
    assert out["tier"] == "camoufox"
    # Sibling image/path on the same host stays on fast HTTP!
    out_img = service.handle("web_fetch", {"url": "https://example.com/logo.png", "config": {"auto_escalate": True}})
    assert out_img["tier"] == "curl_cffi"
    assert called == {"http": 1, "browser": 1}


def test_curl_cffi_fetcher_returns_binary_mime_attachment_for_image_and_pdf() -> None:
    png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16

    class _BinResp:
        def __init__(self, data: bytes, ct: str) -> None:
            self.status_code = 200
            self.content = data
            self.headers = {"content-type": ct}

    class _BinSession:
        def __init__(self, resp: Any) -> None:
            self._resp = resp

        def get(self, _url: str, **_kwargs: Any) -> Any:
            return self._resp

    fetcher = CurlCffiFetcher()
    res = fetcher.fetch(
        "https://93.184.216.34/chart.png",
        session=_BinSession(_BinResp(png_bytes, "image/png")),
    )
    assert len(res.attachments) == 1
    assert res.attachments[0]["mime_type"] == "image/png"
    assert res.attachments[0]["filename"] == "chart.png"

    pdf_res = fetcher.fetch(
        "https://93.184.216.34/paper.pdf",
        session=_BinSession(_BinResp(b"%PDF-1.7\n...", "application/pdf")),
    )
    assert len(pdf_res.attachments) == 1
    assert pdf_res.attachments[0]["mime_type"] == "application/pdf"
    assert pdf_res.attachments[0]["filename"] == "paper.pdf"


def test_curl_cffi_fetcher_returns_raw_svg_xml_text() -> None:
    svg_xml = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><circle cx="50" cy="50" r="40"/></svg>'
    session = _FakeHttpSession([
        _FakeHttpResponse(200, svg_xml, {"content-type": "image/svg+xml; charset=utf-8"}),
    ])
    fetcher = CurlCffiFetcher()
    res = fetcher.fetch("https://93.184.216.34/logo.svg", session=session)
    assert res.status == 200
    assert res.attachments == []
    assert "<circle" in res.content
    assert res.title == "logo.svg"


def test_extract_markdown_preserves_list_and_div_valued_table_cells() -> None:
    html = """
    <html><head><title>Rust</title></head><body>
    <article>
      <h1>Rust</h1>
      <p>Rust is a general-purpose programming language emphasizing performance, type safety, and concurrency.
      It enforces memory safety without requiring a garbage collector or reference counting.</p>
      <table class="infobox">
        <tr><th>Paradigms</th><td><div class="hlist"><ul><li>concurrent</li><li>functional</li><li>imperative</li></ul></div></td></tr>
        <tr><th>Stable release</th><td><div>1.100.1 / November 27, 2026</div></td></tr>
        <tr><th colspan="2">Influenced by</th></tr>
        <tr><td colspan="2"><div class="hlist"><ul><li>C++</li><li>OCaml</li><li>Haskell</li></ul></div></td></tr>
      </table>
    </article></body></html>
    """
    md = extract_markdown(html, url="https://en.wikipedia.org/wiki/Rust")
    assert "concurrent; functional; imperative" in md
    assert "1.100.1" in md
    assert "C++; OCaml; Haskell" in md


def test_inspect_page_gate_detects_recaptcha_iframe_without_html_marker() -> None:
    gate = inspect_page_gate(
        status=200,
        url="https://93.184.216.34/demo",
        html="<html><head><title>Demo</title></head><body><form><button>Submit</button></form></body></html>",
        extracted_text="Submit",
        frame_urls=["https://93.184.216.34/demo", "https://www.google.com/recaptcha/api2/anchor?k=test"],
    )
    assert gate.needs_human_handoff is True

    # Long article with a footer comment reCAPTCHA should NOT trigger an intrusive auto-handoff.
    article = inspect_page_gate(
        status=200,
        url="https://93.184.216.34/blog",
        html="<html><head><title>Long Article</title></head><body><article>" + ("prose " * 400) + "</article></body></html>",
        extracted_text="prose " * 400,
        frame_urls=["https://93.184.216.34/blog", "https://www.google.com/recaptcha/api2/anchor?k=test"],
    )
    assert article.needs_human_handoff is False


def test_browser_handoff_preserves_form_post_result_when_headless_get_reverts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("azo_web_search.browser.gui_display_available", lambda: True)
    launches: list[bool] = []

    class _PostDemoPage:
        def __init__(self, *, headless: bool) -> None:
            self.headless = headless
            self.url = ""
            self._closed = False
            self._submitted = False
            self._callbacks: dict[str, list[Any]] = {}
            self.main_frame = self
            self._locator = _FakeLocator('- document:\n  - button "Submit"')

        @property
        def frames(self) -> list[Any]:
            if self._submitted:
                return [self]

            class _Frame:
                url = "https://www.google.com/recaptcha/api2/anchor?k=demo"

            return [self, _Frame()]

        def on(self, name: str, cb: Any) -> None:
            self._callbacks.setdefault(name, []).append(cb)

        def goto(self, url: str, **_kwargs: Any) -> Any:
            self.url = url
            if not self.headless:
                # User solves CAPTCHA + submits POST form -> lands on success page at SAME URL -> closes window.
                self._submitted = True
                for cb in self._callbacks.get("load", []):
                    cb()
                self._closed = True
                for cb in self._callbacks.get("close", []):
                    cb()

            class _Resp:
                status = 200

            return _Resp()

        def is_closed(self) -> bool:
            return self._closed

        def title(self) -> str:
            return "reCAPTCHA demo"

        def content(self) -> str:
            if self._submitted:
                return "<html><head><title>reCAPTCHA demo</title></head><body><main>Verification Success... Hooray!</main></body></html>"
            return "<html><head><title>reCAPTCHA demo</title></head><body><form><button>Submit</button></form></body></html>"

        def wait_for_timeout(self, _ms: int) -> None:
            return None

        def locator(self, _sel: str) -> _FakeLocator:
            return self._locator

    class _PostDemoCM:
        def __init__(self, kwargs: dict[str, Any]) -> None:
            self.headless = bool(kwargs["headless"])
            self.page = _PostDemoPage(headless=self.headless)

        def __enter__(self) -> Any:
            launches.append(self.headless)

            class _Ctx:
                pages = [self.page]

                def new_page(self_inner) -> Any:
                    return self.page

                def on(self_inner, name: str, cb: Any) -> None:
                    self.page.on(name, cb)

            return _Ctx()

        def __exit__(self, *_args: Any) -> None:
            return None

    mgr = CamoufoxManager(tmp_path / "profile", launcher=lambda **kw: _PostDemoCM(kw))
    # Opening detects the reCAPTCHA iframe immediately -> launches headed -> user submits POST ->
    # headless relaunch GET reverts to blank form -> manager preserves the captured POST success page!
    # Also verify main_frame URL containing "google.com/recaptcha" does NOT falsely keep capture gated!
    monkeypatch.setattr("azo_web_search.browser.validate_url", lambda u, **_kw: u)
    res = mgr.open_url("https://www.google.com/recaptcha/api2/demo", auto_handoff=True)
    assert res["blocked"] is False
    assert res["handoff_used"] is True
    assert res["handoff_reason"] == "verification"
    assert res["post_result_preserved"] is True
    assert "Verification Success... Hooray!" in res["snapshot"]
    assert mgr._refs == {}  # Never expose stale refs pointing at the reverted headless tab!
    assert launches == [True, False, True]

    # Explicit browser_act(action="handoff") also works on demand and uses general "interaction" reason.
    res2 = mgr.act(action="handoff")
    assert res2["blocked"] is False
    assert res2["handoff_used"] is True
    assert res2["handoff_reason"] == "interaction"
    assert res2["post_result_preserved"] is True
    assert "Verification Success... Hooray!" in res2["snapshot"]
    assert mgr._refs == {}
    mgr.close()


def test_real_camoufox_path_uses_headless_from_options_for_headed_handoff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ensure headed launches reuse headless launch_options via from_options so _host_gpu never opens a visible probe window."""
    launch_options_calls: list[dict[str, Any]] = []
    camoufox_calls: list[dict[str, Any]] = []

    def _fake_launch_options(**kwargs: Any) -> dict[str, Any]:
        launch_options_calls.append(dict(kwargs))
        return {
            "executable_path": "/fake/camoufox",
            "args": [],
            "env": {"CAMOU_CONFIG_1": "{}"},
            "firefox_user_prefs": {},
            "headless": kwargs.get("headless"),
        }

    class _DummyCM:
        def __init__(self, **kwargs: Any) -> None:
            camoufox_calls.append(dict(kwargs))
            self._page = _FakePage(headless=bool(kwargs["from_options"]["headless"]), unlocked_flag=[True])

        def __enter__(self) -> Any:
            page = self._page

            class _Ctx:
                pages = [page]

                def new_page(self_inner) -> Any:
                    return page

            return _Ctx()

        def __exit__(self, *_args: Any) -> None:
            return None

    import camoufox.sync_api as cf_sync
    import camoufox.utils as cf_utils

    monkeypatch.setattr(cf_utils, "launch_options", _fake_launch_options)
    monkeypatch.setattr(cf_utils, "has_display", lambda _env: False)
    monkeypatch.setattr(cf_sync, "Camoufox", _DummyCM)

    mgr = CamoufoxManager(tmp_path / "profile")
    mgr._run_on_actor(lambda: mgr._open_context_locked(headless=True))
    mgr._run_on_actor(lambda: mgr._open_context_locked(headless=False, initial_url="https://example.com/gate"))
    mgr.close()

    # launch_options was called ONCE with headless=True (invisible GPU probe), never headless=False!
    assert len(launch_options_calls) == 1
    assert launch_options_calls[0]["headless"] is True
    assert len(camoufox_calls) == 2
    assert camoufox_calls[0]["from_options"]["headless"] is True
    assert camoufox_calls[1]["from_options"]["headless"] is False
    assert camoufox_calls[1]["from_options"]["args"] == ["https://example.com/gate"]
    assert camoufox_calls[1]["from_options"]["ignore_default_args"] == ["about:blank"]
    # Exact same generated env/fingerprint shared across headless and headed!
    assert camoufox_calls[0]["from_options"]["env"] == camoufox_calls[1]["from_options"]["env"]


def test_browser_act_press_waits_for_inflight_navigation_to_settle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pressing Enter that triggers a redirect/navigation must wait for domcontentloaded before snapshotting."""
    monkeypatch.setattr("azo_web_search.browser.validate_url", lambda u, **_kw: u)

    class _NavRequest:
        def __init__(self, frame: Any) -> None:
            self.frame = frame

        def is_navigation_request(self) -> bool:
            return True

    class _NavLocator:
        def __init__(self, page: Any) -> None:
            self._page = page

        @property
        def first(self) -> _NavLocator:
            return self

        def nth(self, _idx: int) -> _NavLocator:
            return self

        def aria_snapshot(self) -> str:
            if self._page._loaded_dest:
                return '- document:\n  - heading "Ratatui"\n  - link "Docs"'
            return '- document:\n  - status "Loading https://en.wikipedia.org/wiki/Ratatui"'

        def press(self, _key: str, **_kwargs: Any) -> None:
            # Start navigation request immediately; destination settles two ticks later.
            for cb in list(self._page._callbacks.get("request", [])):
                cb(_NavRequest(self._page.main_frame))
            self._page._nav_ticks = 2

    class _NavPage:
        def __init__(self) -> None:
            self.url = "https://en.wikipedia.org/wiki/Main_Page"
            self.main_frame = self
            self._callbacks: dict[str, list[Any]] = {}
            self._nav_ticks = 0
            self._loaded_dest = False
            self._loc = _NavLocator(self)

        def on(self, name: str, cb: Any) -> None:
            self._callbacks.setdefault(name, []).append(cb)

        def remove_listener(self, name: str, cb: Any) -> None:
            lst = self._callbacks.get(name, [])
            if cb in lst:
                lst.remove(cb)

        def goto(self, url: str, **_kwargs: Any) -> Any:
            self.url = url

            class _Resp:
                status = 200

            return _Resp()

        def is_closed(self) -> bool:
            return False

        def title(self) -> str:
            return "Ratatui - Wikipedia" if self._loaded_dest else "Wikipedia"

        def content(self) -> str:
            if self._loaded_dest:
                return "<html><head><title>Ratatui - Wikipedia</title></head><body><main><h1>Ratatui</h1><p>" + ("rust tui " * 50) + "</p></main></body></html>"
            return "<html><head><title>Wikipedia</title></head><body><p>Loading https://en.wikipedia.org/wiki/Ratatui</p></body></html>"

        def wait_for_timeout(self, _ms: int) -> None:
            if self._nav_ticks > 0:
                self._nav_ticks -= 1
                if self._nav_ticks == 0:
                    self._loaded_dest = True
                    self.url = "https://en.wikipedia.org/wiki/Ratatui"
                    for cb in list(self._callbacks.get("domcontentloaded", [])):
                        cb()

        def wait_for_load_state(self, _state: str, **_kwargs: Any) -> None:
            return None

        def locator(self, _sel: str) -> _NavLocator:
            return self._loc

        def get_by_role(self, _role: str, **_kwargs: Any) -> _NavLocator:
            return self._loc

    nav_page = _NavPage()

    class _NavCM:
        def __enter__(self) -> Any:
            class _Ctx:
                pages = [nav_page]

                def new_page(self_inner) -> Any:
                    return nav_page

            return _Ctx()

        def __exit__(self, *_args: Any) -> None:
            return None

    mgr = CamoufoxManager(tmp_path / "profile", launcher=lambda **_kw: _NavCM())
    mgr.open_url("https://en.wikipedia.org/wiki/Main_Page")
    res = mgr.act(action="press", ref="input[name=search]", key="Enter")
    assert res["url"] == "https://en.wikipedia.org/wiki/Ratatui"
    assert res["title"] == "Ratatui - Wikipedia"
    assert 'heading "Ratatui"' in res["snapshot"]
    assert "Loading https://en.wikipedia.org/wiki/Ratatui" not in res["snapshot"]
    mgr.close()


def test_curl_cffi_download_streams_to_disk_with_progress_and_path_rules(tmp_path: Path) -> None:
    """Streaming downloads write atomically, honor Content-Disposition/cwd/overwrite, enforce max_bytes, and emit progress."""
    payload_chunks = [b"%PDF-1.7\n", b"A" * 1024, b"B" * 2048]
    total_len = sum(len(c) for c in payload_chunks)

    class _StreamResp:
        def __init__(
            self,
            chunks: list[bytes],
            *,
            status_code: int = 200,
            headers: dict[str, str] | None = None,
        ) -> None:
            self.status_code = status_code
            self._chunks = chunks
            self.headers = headers or {}
            self.closed = False

        def iter_content(self, chunk_size: int = 65536):
            del chunk_size
            yield from self._chunks

        def close(self) -> None:
            self.closed = True

    class _StreamSession:
        def __init__(self, resp: _StreamResp) -> None:
            self._resp = resp

        def get(self, _url: str, **_kwargs: Any) -> _StreamResp:
            return self._resp

    fetcher = CurlCffiFetcher()
    progress: list[dict[str, Any]] = []

    # 1. Directory/cwd default with RFC 5987 Content-Disposition (plus traversal sanitization).
    resp1 = _StreamResp(
        payload_chunks,
        headers={
            "content-type": "application/pdf",
            "content-length": str(total_len),
            "content-disposition": "attachment; filename*=UTF-8''..%2F..%2Fmy%20paper.pdf",
        },
    )
    dl1 = fetcher.download(
        "https://93.184.216.34/download?id=42",
        path="",
        cwd=str(tmp_path),
        on_progress=progress.append,
        session=_StreamSession(resp1),
    )
    saved1 = Path(dl1.path)
    assert saved1 == tmp_path / "my paper.pdf"
    assert saved1.read_bytes() == b"".join(payload_chunks)
    assert dl1.bytes_written == total_len
    assert resp1.closed is True
    assert any(p["kind"] == "download_progress" and p["bytes_downloaded"] == total_len for p in progress)

    # 2. Second download into same directory auto-uniquifies instead of clobbering.
    dl2 = fetcher.download(
        "https://93.184.216.34/download?id=42",
        path=str(tmp_path) + "/",
        session=_StreamSession(
            _StreamResp(
                payload_chunks,
                headers={"content-type": "application/pdf", "content-disposition": 'attachment; filename="my paper.pdf"'},
            )
        ),
    )
    assert Path(dl2.path) == tmp_path / "my paper_1.pdf"

    # 3. Explicit existing file path fails fast unless overwrite=True.
    with pytest.raises(FileExistsError):
        fetcher.download(
            "https://93.184.216.34/paper.pdf",
            path="my paper.pdf",
            cwd=str(tmp_path),
            overwrite=False,
            session=_StreamSession(_StreamResp(payload_chunks)),
        )
    dl_overwrite = fetcher.download(
        "https://93.184.216.34/paper.pdf",
        path="my paper.pdf",
        cwd=str(tmp_path),
        overwrite=True,
        session=_StreamSession(_StreamResp([b"%PDF-new"], headers={"content-type": "application/pdf"})),
    )
    assert Path(dl_overwrite.path).read_bytes() == b"%PDF-new"

    # 4. Size limit enforced (Content-Length fail-fast AND streaming cap) with zero leftover .part files.
    with pytest.raises(ValueError, match="max_download_mb"):
        fetcher.download(
            "https://93.184.216.34/huge.bin",
            path="huge.bin",
            cwd=str(tmp_path),
            max_bytes=1024,
            session=_StreamSession(_StreamResp(payload_chunks, headers={"content-length": str(total_len)})),
        )
    with pytest.raises(ValueError, match="max_download_mb"):
        fetcher.download(
            "https://93.184.216.34/huge2.bin",
            path="huge2.bin",
            cwd=str(tmp_path),
            max_bytes=1024,
            session=_StreamSession(_StreamResp(payload_chunks)),
        )
    assert not any(p.name.endswith(".part") for p in tmp_path.iterdir())

    # 5. Cancellation mid-stream aborts cleanly and removes .part file.
    cancel_ev = threading.Event()
    cancel_ev.set()
    with pytest.raises(RuntimeError, match="cancelled"):
        fetcher.download(
            "https://93.184.216.34/cancel.bin",
            path="cancel.bin",
            cwd=str(tmp_path),
            cancel_event=cancel_ev,
            session=_StreamSession(_StreamResp(payload_chunks)),
        )
    assert not (tmp_path / "cancel.bin").exists()
    assert not any(p.name.endswith(".part") for p in tmp_path.iterdir())

    # 6. HTML challenge gate is detected rather than saved as a bogus PDF.
    gated = fetcher.download(
        "https://93.184.216.34/gated.pdf",
        path="gated.pdf",
        cwd=str(tmp_path),
        session=_StreamSession(
            _StreamResp(
                [b"<html><head><title>Just a moment...</title></head><body>cf-challenge</body></html>"],
                status_code=200,
                headers={"content-type": "text/html; charset=utf-8"},
            )
        ),
    )
    assert gated.path == ""
    assert gated.gate is not None and gated.gate.needs_human_handoff is True
    assert not (tmp_path / "gated.pdf").exists()


def test_browser_act_captures_triggered_download_to_save_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Clicking a download button in Camoufox saves the Playwright Download to save_path and returns metadata."""
    monkeypatch.setattr("azo_web_search.browser.validate_url", lambda u, **_kw: u)

    class _FakeDownload:
        url = "https://example.com/files/report.pdf"
        suggested_filename = "report.pdf"

        def failure(self) -> None:
            return None

        def save_as(self, dest: str) -> None:
            Path(dest).write_bytes(b"%PDF-1.7 browser download")

    class _DlLocator:
        def __init__(self, page: Any) -> None:
            self._page = page

        @property
        def first(self) -> _DlLocator:
            return self

        def nth(self, _idx: int) -> _DlLocator:
            return self

        def aria_snapshot(self) -> str:
            return '- document:\n  - button "Download PDF"'

        def click(self, **_kwargs: Any) -> None:
            for cb in list(self._page._callbacks.get("download", [])):
                cb(_FakeDownload())

    class _DlPage:
        def __init__(self) -> None:
            self.url = "https://example.com/reports"
            self.main_frame = self
            self._callbacks: dict[str, list[Any]] = {}
            self._loc = _DlLocator(self)

        def on(self, name: str, cb: Any) -> None:
            self._callbacks.setdefault(name, []).append(cb)

        def remove_listener(self, name: str, cb: Any) -> None:
            lst = self._callbacks.get(name, [])
            if cb in lst:
                lst.remove(cb)

        def goto(self, url: str, **_kwargs: Any) -> Any:
            self.url = url

            class _Resp:
                status = 200

            return _Resp()

        def is_closed(self) -> bool:
            return False

        def title(self) -> str:
            return "Reports"

        def content(self) -> str:
            return "<html><head><title>Reports</title></head><body><button>Download PDF</button></body></html>"

        def wait_for_timeout(self, _ms: int) -> None:
            return None

        def locator(self, _sel: str) -> _DlLocator:
            return self._loc

        def get_by_role(self, _role: str, **_kwargs: Any) -> _DlLocator:
            return self._loc

    dl_page = _DlPage()

    class _DlCM:
        def __enter__(self) -> Any:
            class _Ctx:
                pages = [dl_page]

                def new_page(self_inner) -> Any:
                    return dl_page

            return _Ctx()

        def __exit__(self, *_args: Any) -> None:
            return None

    mgr = CamoufoxManager(tmp_path / "profile", launcher=lambda **_kw: _DlCM())
    mgr.open_url("https://example.com/reports")
    out = mgr.act(action="click", ref="e1", save_path="papers/q4.pdf", cwd=str(tmp_path))
    assert "download" in out
    saved = Path(out["download"]["path"])
    assert saved == tmp_path / "papers" / "q4.pdf"
    assert saved.read_bytes() == b"%PDF-1.7 browser download"
    assert out["download"]["bytes_written"] == len(b"%PDF-1.7 browser download")
    mgr.close()


def test_sidecar_service_web_fetch_save_path_escalates_on_403_to_browser(tmp_path: Path) -> None:
    from azo_web_search.fetch import DownloadResult, GateInspection

    called = {"http": 0, "browser": 0}

    class _GatedHttp:
        def download(self, url: str, **_kwargs: Any) -> DownloadResult:
            called["http"] += 1
            return DownloadResult(
                url=url,
                status=403,
                content_type="text/html",
                gate=GateInspection(needs_browser=True, reason="HTTP 403"),
            )

    class _BrowserDl(CamoufoxManager):
        def download_url(self, url: str, *, path: str = "", cwd: str = "", **_kwargs: Any) -> dict[str, Any]:
            called["browser"] += 1
            dest = Path(cwd) / (path or "paper.pdf")
            dest.write_bytes(b"%PDF-escalated")
            return {
                "url": url,
                "status": 200,
                "path": str(dest),
                "filename": dest.name,
                "content_type": "application/pdf",
                "bytes_written": 14,
                "tier": "camoufox",
                "blocked": False,
                "handoff_used": False,
            }

    browser = _BrowserDl(tmp_path / "profile")
    service = SidecarService(profile_dir=tmp_path / "profile", http_fetcher=_GatedHttp(), browser_manager=browser)  # type: ignore[arg-type]
    out = service.handle(
        "web_fetch",
        {
            "url": "https://example.com/paper.pdf",
            "save_path": "paper.pdf",
            "cwd": str(tmp_path),
            "config": {"auto_escalate": True},
        },
    )
    assert out["blocked"] is False
    assert out["saved_to_disk"] is True
    assert out["tier"] == "camoufox"
    assert Path(out["path"]).read_bytes() == b"%PDF-escalated"
    assert called == {"http": 1, "browser": 1}


def test_inline_pdf_allows_up_to_20mib_and_never_truncates_oversized_pdf() -> None:
    import base64

    class _Resp:
        def __init__(self, data: bytes) -> None:
            self.status_code = 200
            self.content = data
            self.headers = {"content-type": "application/pdf"}

    class _Sess:
        def __init__(self, data: bytes) -> None:
            self._resp = _Resp(data)

        def get(self, _url: str, **_kwargs: Any) -> _Resp:
            return self._resp

    fetcher = CurlCffiFetcher()
    # 6 MiB PDF (above the 5 MiB text cap, below the 20 MiB attachment limit) attaches intact with %%EOF.
    six_mib_pdf = b"%PDF-1.7\n" + (b"x" * (6 * 1024 * 1024)) + b"\n%%EOF\n"
    ok_res = fetcher.fetch("https://93.184.216.34/gpt3.pdf", session=_Sess(six_mib_pdf))
    assert len(ok_res.attachments) == 1
    decoded = base64.b64decode(ok_res.attachments[0]["data"])
    assert len(decoded) == len(six_mib_pdf)
    assert decoded.endswith(b"%%EOF\n")

    # 21 MiB PDF is NOT silently truncated; returns clean save_path hint with no corrupt attachment.
    big_pdf = b"%PDF-1.7\n" + (b"y" * (21 * 1024 * 1024)) + b"\n%%EOF\n"
    over_res = fetcher.fetch("https://93.184.216.34/gemini.pdf", session=_Sess(big_pdf))
    assert over_res.attachments == []
    assert "exceeds the 20 MiB inline attachment limit" in over_res.content
    assert "save_path" in over_res.content


def test_saved_html_auto_filename_uses_domain_or_path_stem(tmp_path: Path) -> None:
    from azo_web_search.fetch import _filename_from_url, _uniquify_path

    assert _filename_from_url("https://example.com/", "text/html") == "example.com.html"
    assert _filename_from_url("https://www.example.org/", "text/html") == "example.org.html"
    assert _filename_from_url("https://en.wikipedia.org/wiki/Rust", "text/html") == "Rust.html"
    assert _filename_from_url("https://arxiv.org/pdf/1706.03762", "application/pdf") == "1706.03762.pdf"

    # Compound archive extensions keep the counter before .tar.gz rather than splitting it.
    archive = tmp_path / "six-1.17.0.tar.gz"
    archive.write_bytes(b"first")
    assert _uniquify_path(archive) == tmp_path / "six-1.17.0_1.tar.gz"
    archive_xz = tmp_path / "data.tar.xz"
    archive_xz.write_bytes(b"first")
    assert _uniquify_path(archive_xz) == tmp_path / "data_1.tar.xz"


def test_goto_direct_download_url_default_downloads_dir_and_centered_scroll(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """goto on a direct file URL saves instead of failing with 'Download is starting',
    omitted save_path lands in downloads_dir (not cwd), and scroll centers the mouse first."""
    monkeypatch.setattr("azo_web_search.browser.validate_url", lambda u, **_kw: u)

    class _FakeDl:
        url = "https://files.example/pkg-1.0.tar.gz"
        suggested_filename = "pkg-1.0.tar.gz"

        def failure(self) -> None:
            return None

        def save_as(self, dest: str) -> None:
            Path(dest).write_bytes(b"tarball-bytes")

    class _FakeMouse:
        def __init__(self) -> None:
            self.events: list[tuple[str, Any]] = []

        def move(self, x: float, y: float) -> None:
            self.events.append(("move", (x, y)))

        def wheel(self, dx: int, dy: int) -> None:
            self.events.append(("wheel", (dx, dy)))

    class _DirectDlPage:
        def __init__(self) -> None:
            self.url = "https://example.com/start"
            self.main_frame = self
            self.viewport_size = {"width": 1280, "height": 860}
            self.mouse = _FakeMouse()
            self._callbacks: dict[str, list[Any]] = {}
            self._loc = _FakeLocator('- document:\n  - heading "Start"')

        def on(self, name: str, cb: Any) -> None:
            self._callbacks.setdefault(name, []).append(cb)

        def remove_listener(self, name: str, cb: Any) -> None:
            lst = self._callbacks.get(name, [])
            if cb in lst:
                lst.remove(cb)

        def goto(self, url: str, **_kwargs: Any) -> Any:
            if url.endswith(".tar.gz"):
                for cb in list(self._callbacks.get("download", [])):
                    cb(_FakeDl())
                raise RuntimeError("Page.goto: Download is starting")
            self.url = url

            class _Resp:
                status = 200

            return _Resp()

        def is_closed(self) -> bool:
            return False

        def title(self) -> str:
            return "Start"

        def content(self) -> str:
            return "<html><head><title>Start</title></head><body><main>Start</main></body></html>"

        def wait_for_timeout(self, _ms: int) -> None:
            return None

        def locator(self, _sel: str) -> _FakeLocator:
            return self._loc

    page = _DirectDlPage()

    class _CM:
        def __enter__(self) -> Any:
            class _Ctx:
                pages = [page]

                def new_page(self_inner) -> Any:
                    return page

            return _Ctx()

        def __exit__(self, *_args: Any) -> None:
            return None

    fake_cwd = tmp_path / "repo_cwd"
    fake_cwd.mkdir()
    dl_dir = tmp_path / "safe_downloads"
    mgr = CamoufoxManager(tmp_path / "profile", downloads_dir=dl_dir, launcher=lambda **_kw: _CM())

    # 1. goto on a direct download URL without save_path saves into dedicated downloads_dir (NOT repo_cwd).
    res = mgr.act(action="goto", url="https://files.example/pkg-1.0.tar.gz", cwd=str(fake_cwd))
    assert res["blocked"] is False
    assert "download" in res
    saved = Path(res["download"]["path"])
    assert saved == dl_dir / "pkg-1.0.tar.gz"
    assert saved.read_bytes() == b"tarball-bytes"
    assert list(fake_cwd.iterdir()) == []

    # 2. Explicit save_path still resolves relative to cwd.
    res2 = mgr.act(action="goto", url="https://files.example/pkg-1.0.tar.gz", save_path="out/pkg.tgz", cwd=str(fake_cwd))
    assert Path(res2["download"]["path"]) == fake_cwd / "out" / "pkg.tgz"

    # 3. Scroll moves mouse to viewport center before wheeling so nested viewers (pdf.js) scroll.
    mgr.open_url("https://example.com/start")
    mgr.act(action="scroll", pixels=900)
    assert page.mouse.events == [("move", (640.0, 430.0)), ("wheel", (0, 900))]
    mgr.close()


def test_linux_display_probe_and_headed_launch_failure_degrade_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Validate Wayland socket checking, cross-OS fingerprint alignment, and graceful stale-DISPLAY fallback."""
    from azo_web_search.browser import gui_display_available

    # 1. Wayland-only Linux env checks socket existence under XDG_RUNTIME_DIR.
    monkeypatch.setattr("azo_web_search.browser.sys.platform", "linux")
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    assert gui_display_available() is False
    (tmp_path / "wayland-0").write_text("", encoding="utf-8")
    assert gui_display_available() is True

    # 2. Cross-OS fingerprint.json aligns to current host OS on load.
    profile = tmp_path / "profile"
    profile.mkdir()
    (profile / "fingerprint.json").write_text(json.dumps({"os": "macos", "window": [1280, 860]}), encoding="utf-8")
    mgr = CamoufoxManager(profile)
    fp = mgr._load_or_create_fingerprint_options()
    assert fp["os"] == "linux"
    assert json.loads((profile / "fingerprint.json").read_text(encoding="utf-8"))["os"] == "linux"

    # 3. If headed launch fails (e.g. stale DISPLAY in tmux/SSH), handoff degrades to blocked=True cleanly.
    monkeypatch.setenv("DISPLAY", ":99")
    monkeypatch.setattr("azo_web_search.browser.validate_url", lambda u, **_kw: u)

    class _FailHeadedCM:
        def __init__(self, kwargs: dict[str, Any]) -> None:
            self.headless = bool(kwargs["headless"])
            self.page = _FakePage(headless=self.headless, unlocked_flag=[False])

        def __enter__(self) -> Any:
            if not self.headless:
                raise RuntimeError("Error: cannot open display: :99")

            class _Ctx:
                pages = [self.page]

                def new_page(self_inner) -> Any:
                    return self.page

            return _Ctx()

        def __exit__(self, *_args: Any) -> None:
            return None

    progress: list[dict[str, Any]] = []
    mgr2 = CamoufoxManager(tmp_path / "p2", launcher=lambda **kw: _FailHeadedCM(kw))
    out = mgr2.fetch_page("https://93.184.216.34/gated", auto_handoff=True, on_progress=progress.append)
    assert out["blocked"] is True
    assert "Could not open visible browser window" in out["block_reason"]
    assert [e["kind"] for e in progress] == ["handoff_started", "handoff_failed"]
    mgr2.close()


def test_security_blocks_cgnat_embedded_ipv6_and_invalid_ports() -> None:
    from azo_web_search.security import canonicalize_url, validate_url

    # RFC 6598 CGNAT / Tailscale / Alibaba Cloud metadata must be blocked.
    for blocked in (
        "http://100.64.0.1/",
        "http://100.100.100.200/latest/meta-data/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:100.64.0.1]/",
        "http://[64:ff9b::127.0.0.1]/",
        "http://example.com:99999/",
    ):
        with pytest.raises(UnsafeURLError):
            validate_url(blocked, allow_private_network=False, resolve_dns=True)

    # Malformed port in canonicalize_url must not crash with ValueError.
    assert canonicalize_url("http://example.com:99999/foo") == "http://example.com:99999/foo"


def test_download_strips_cookies_across_origins_sanitizes_dotfiles_and_rejects_redirect_loops(
    tmp_path: Path,
) -> None:
    from azo_web_search.fetch import _sanitize_filename

    assert _sanitize_filename(".bashrc") == "bashrc"
    assert _sanitize_filename("..env") == "env"
    assert _sanitize_filename("...") == ""

    seen_calls: list[tuple[str, Any]] = []

    class _RedirResp:
        def __init__(self, status: int, headers: dict[str, str], body: bytes = b"") -> None:
            self.status_code = status
            self.headers = headers
            self._body = body

        def iter_content(self, chunk_size: int = 65536):
            del chunk_size
            if self._body:
                yield self._body

        def close(self) -> None:
            return None

    class _CrossOriginSession:
        def __init__(self, responses: list[_RedirResp]) -> None:
            self._responses = list(responses)

        def get(self, url: str, **kwargs: Any) -> _RedirResp:
            seen_calls.append((url, kwargs.get("cookies")))
            return self._responses.pop(0)

    fetcher = CurlCffiFetcher()
    sess = _CrossOriginSession([
        _RedirResp(302, {"location": "https://1.1.1.1/file.bin"}),
        _RedirResp(200, {"content-type": "application/octet-stream"}, b"payload"),
    ])
    dl = fetcher.download(
        "https://93.184.216.34/auth-dl",
        path="out.bin",
        cwd=str(tmp_path),
        cookies={"session": "secret-token"},
        session=sess,
    )
    assert Path(dl.path).read_bytes() == b"payload"
    assert seen_calls[0][1] == {"session": "secret-token"}
    assert seen_calls[1][1] is None  # Stripped on cross-origin redirect!

    # Excessive redirects must raise rather than writing a 0-byte file from a closed 302 response.
    loop_sess = _CrossOriginSession([_RedirResp(302, {"location": "https://93.184.216.34/loop"}) for _ in range(12)])
    with pytest.raises(RuntimeError, match="Too many redirects"):
        fetcher.download("https://93.184.216.34/loop", path="loop.bin", cwd=str(tmp_path), session=loop_sess)
    assert not (tmp_path / "loop.bin").exists()


def test_stale_aria_ref_fails_fast(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("azo_web_search.browser.validate_url", lambda u, **_kw: u)
    page = _FakePage(headless=True, unlocked_flag=[True])

    class _CM:
        def __enter__(self) -> Any:
            class _Ctx:
                pages = [page]

                def new_page(self_inner) -> Any:
                    return page

            return _Ctx()

        def __exit__(self, *_args: Any) -> None:
            return None

    mgr = CamoufoxManager(tmp_path / "profile", launcher=lambda **_kw: _CM())
    mgr.open_url("https://example.com/")
    with pytest.raises(ValueError, match="not in the latest snapshot"):
        mgr.act(action="click", ref="e99")
    mgr.close(shutdown_actor=True)


def test_snapshot_screenshot_and_aria_skip_content_use_bounded_options_and_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Screenshot & ARIA snapshots avoid kNoTimeout page.content(), pass caret='initial'+timeout, and retry once."""
    monkeypatch.setattr("azo_web_search.browser.validate_url", lambda u, **_kw: u)
    png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
    content_calls = 0
    screenshot_calls: list[dict[str, Any]] = []
    aria_calls: list[dict[str, Any]] = []
    wait_calls: list[tuple[str, int]] = []

    class _SnapLocator:
        def aria_snapshot(self, **kwargs: Any) -> str:
            aria_calls.append(dict(kwargs))
            if len(aria_calls) == 1:
                raise TimeoutError("transient aria timeout")
            return '- document:\n  - button "Seat A1"'

        def inner_html(self, **kwargs: Any) -> str:
            return "<head><title>Seats</title></head><body><main>Seat A1 available</main></body>"

    class _SnapPage:
        url = "https://tickets.fandango.com/mobileexpress/seatselection"

        def goto(self, url: str, **_kwargs: Any) -> Any:
            self.url = url

            class _Resp:
                status = 200

            return _Resp()

        def is_closed(self) -> bool:
            return False

        def wait_for_load_state(self, state: str, *, timeout: int = 0) -> None:
            wait_calls.append((state, timeout))

        def wait_for_function(self, _expr: str, *, timeout: int = 0) -> Any:
            del timeout
            return None

        def title(self) -> str:
            return "Choose Seats | Fandango"

        def content(self) -> str:
            nonlocal content_calls
            content_calls += 1
            raise AssertionError("page.content() should not be called by screenshot/aria snapshots")

        def screenshot(self, **kwargs: Any) -> bytes:
            screenshot_calls.append(dict(kwargs))
            if len(screenshot_calls) == 1:
                raise TimeoutError("first screenshot timed out during animation/navigation")
            return png_bytes

        def locator(self, _sel: str) -> _SnapLocator:
            return _SnapLocator()

    page = _SnapPage()

    class _CM:
        def __enter__(self) -> Any:
            class _Ctx:
                pages = [page]

                def new_page(self_inner) -> Any:
                    return page

            return _Ctx()

        def __exit__(self, *_args: Any) -> None:
            return None

    mgr = CamoufoxManager(tmp_path / "profile", launcher=lambda **_kw: _CM())
    mgr._run_on_actor(lambda: mgr._open_context_locked(headless=True))

    # Screenshot mode: does NOT touch page.content(), uses caret='initial' + bounded timeout, retries with animations='disabled'.
    shot_res = mgr.snapshot(mode="screenshot")
    assert content_calls == 0
    assert shot_res["title"] == "Choose Seats | Fandango"
    assert len(shot_res["attachments"]) == 1
    assert len(screenshot_calls) == 2
    assert screenshot_calls[0]["caret"] == "initial"
    assert 0 < screenshot_calls[0]["timeout"] <= 20_000
    assert "animations" not in screenshot_calls[0]
    assert screenshot_calls[1]["caret"] == "initial"
    assert screenshot_calls[1]["animations"] == "disabled"
    assert wait_calls  # domcontentloaded settle ran before screenshot/retry

    # ARIA mode: does NOT touch page.content(), uses bounded timeout, retries once on transient error.
    aria_res = mgr.snapshot(mode="aria")
    assert content_calls == 0
    assert len(aria_calls) == 2
    assert 0 < aria_calls[0]["timeout"] <= 25_000
    assert '[ref=e1]' in aria_res["content"]

    # Markdown mode: uses bounded :root inner_html without falling back to kNoTimeout page.content().
    md_res = mgr.snapshot(mode="markdown")
    assert content_calls == 0
    assert "Seat A1 available" in md_res["content"]

    mgr.close(shutdown_actor=True)


def test_actor_skips_cancelled_queued_ops_and_recovers_from_wedged_op(tmp_path: Path) -> None:
    """Cancelled queued ops must not poison the actor queue; a stuck op triggers async abort + cleanup."""
    mgr = CamoufoxManager(tmp_path / "profile")
    mgr._cancel_grace_s = 0.05

    gate = threading.Event()
    op1_started = threading.Event()
    op2_ran = threading.Event()
    abort_called = threading.Event()

    def _fake_abort() -> None:
        abort_called.set()
        with mgr._proc_lock:
            mgr._wedged_aborted = True
        gate.set()

    mgr._abort_wedged_browser_async = _fake_abort  # type: ignore[method-assign]

    # 1. Start a wedged op on the actor thread.
    cancel1 = threading.Event()
    err1: list[BaseException] = []

    def _run1() -> None:
        try:
            def _hang() -> str:
                op1_started.set()
                gate.wait(timeout=5.0)
                raise RuntimeError("driver terminated")

            mgr._run_on_actor(_hang, cancel_event=cancel1)
        except BaseException as exc:
            err1.append(exc)

    t1 = threading.Thread(target=_run1)
    t1.start()
    assert op1_started.wait(timeout=2.0)

    # 2. Enqueue op2 behind op1, then cancel op2 while still queued -> caller returns fast & actor skips it!
    cancel2 = threading.Event()
    err2: list[BaseException] = []

    def _run2() -> None:
        try:
            mgr._run_on_actor(lambda: (op2_ran.set(), "bad")[1], cancel_event=cancel2)
        except BaseException as exc:
            err2.append(exc)

    t2 = threading.Thread(target=_run2)
    t2.start()
    # Wait briefly for op2 to enqueue, then cancel it.
    cancel2.set()
    t2.join(timeout=2.0)
    assert not t2.is_alive()
    assert err2 and "cancelled" in str(err2[0]).lower()

    # 3. Now cancel the wedged op1 -> grace timer triggers _abort_wedged_browser_async(), unblocking actor!
    cancel1.set()
    t1.join(timeout=3.0)
    assert not t1.is_alive()
    assert abort_called.is_set()
    assert not op2_ran.is_set()  # Queued cancelled op2 was skipped cleanly!

    # 4. Subsequent op runs normally on the recovered actor thread!
    assert mgr._run_on_actor(lambda: "recovered") == "recovered"
    mgr.close(shutdown_actor=True)


def test_headed_launch_strips_window_screen_xy_and_sanitizes_xulstore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Headed handoff strips Camoufox window.screenX/screenY (preserving all other fingerprint keys) and xulstore pos."""
    from azo_web_search.browser import _sanitize_xulstore_window_position, _strip_window_position_from_env

    # Multi-chunk CAMOU_CONFIG_* roundtrip.
    cfg = {
        "screen.width": 1920,
        "screen.height": 1080,
        "window.outerWidth": 1280,
        "window.outerHeight": 860,
        "window.screenX": 320,
        "window.screenY": 110,
        "navigator.userAgent": "Mozilla/5.0",
    }
    raw = json.dumps(cfg)
    mid = len(raw) // 2
    env = {"CAMOU_CONFIG_1": raw[:mid], "CAMOU_CONFIG_2": raw[mid:], "OTHER_VAR": "keep"}
    stripped = _strip_window_position_from_env(env)
    assert stripped["OTHER_VAR"] == "keep"
    rebuilt = json.loads(
        "".join(v for _, v in sorted((int(k.rsplit("_", 1)[1]), v) for k, v in stripped.items() if k.startswith("CAMOU_CONFIG_")))
    )
    assert "window.screenX" not in rebuilt
    assert "window.screenY" not in rebuilt
    assert rebuilt["window.outerWidth"] == 1280
    assert rebuilt["window.outerHeight"] == 860
    assert rebuilt["navigator.userAgent"] == "Mozilla/5.0"

    # xulstore.json sanitization removes only screenX/screenY while keeping size and other keys.
    prof = tmp_path / "firefox-profile"
    prof.mkdir(parents=True)
    xul = prof / "xulstore.json"
    xul.write_text(
        json.dumps({
            "chrome://browser/content/browser.xhtml": {
                "main-window": {"width": "1280", "height": "860", "screenX": "320", "screenY": "110", "sizemode": "normal"},
                "sidebar-title": {"value": ""},
            }
        }),
        encoding="utf-8",
    )
    _sanitize_xulstore_window_position(prof)
    updated = json.loads(xul.read_text(encoding="utf-8"))
    mw = updated["chrome://browser/content/browser.xhtml"]["main-window"]
    assert "screenX" not in mw and "screenY" not in mw
    assert mw["width"] == "1280" and mw["height"] == "860" and mw["sizemode"] == "normal"

    # Integration with CamoufoxManager: headless keeps screenX/screenY, headed strips them.
    camoufox_calls: list[dict[str, Any]] = []

    def _fake_launch_options(**kwargs: Any) -> dict[str, Any]:
        return {
            "executable_path": "/fake/camoufox",
            "args": [],
            "env": {"CAMOU_CONFIG_1": json.dumps(cfg)},
            "firefox_user_prefs": {},
            "headless": kwargs.get("headless"),
        }

    class _DummyCM:
        def __init__(self, **kwargs: Any) -> None:
            camoufox_calls.append(dict(kwargs))
            self._page = _FakePage(headless=bool(kwargs["from_options"]["headless"]), unlocked_flag=[True])

        def __enter__(self) -> Any:
            page = self._page

            class _Ctx:
                pages = [page]

                def new_page(self_inner) -> Any:
                    return page

            return _Ctx()

        def __exit__(self, *_args: Any) -> None:
            return None

    import camoufox.sync_api as cf_sync
    import camoufox.utils as cf_utils

    monkeypatch.setattr(cf_utils, "launch_options", _fake_launch_options)
    monkeypatch.setattr(cf_utils, "has_display", lambda _env: False)
    monkeypatch.setattr(cf_sync, "Camoufox", _DummyCM)

    mgr = CamoufoxManager(tmp_path / "profile2")
    mgr._run_on_actor(lambda: mgr._open_context_locked(headless=True))
    mgr._run_on_actor(lambda: mgr._open_context_locked(headless=False, initial_url="https://example.com/gate"))
    mgr.close(shutdown_actor=True)

    headless_cfg = json.loads(camoufox_calls[0]["from_options"]["env"]["CAMOU_CONFIG_1"])
    headed_cfg = json.loads(camoufox_calls[1]["from_options"]["env"]["CAMOU_CONFIG_1"])
    assert headless_cfg["window.screenX"] == 320 and headless_cfg["window.screenY"] == 110
    assert "window.screenX" not in headed_cfg and "window.screenY" not in headed_cfg
    assert headed_cfg["navigator.userAgent"] == headless_cfg["navigator.userAgent"]
    assert headed_cfg["window.outerWidth"] == headless_cfg["window.outerWidth"]


def test_inspect_page_gate_ignores_passive_invisible_recaptcha_but_catches_visible_widgets() -> None:
    """Fandango-style passive reCAPTCHA Enterprise (size=invisible + g-recaptcha-response) must not trigger handoff."""
    fandango_html = (
        '<html><head><title>Choose Seats | Fandango</title>'
        '<script src="https://www.google.com/recaptcha/enterprise.js?render=6LdKey"></script></head>'
        '<body><div class="seat-map">Dune: Part Three</div>'
        '<div class="grecaptcha-badge"><iframe src="https://www.google.com/recaptcha/enterprise/anchor?k=6LdKey&size=invisible"></iframe></div>'
        '<textarea name="g-recaptcha-response" class="g-recaptcha-response"></textarea>'
        '</body></html>'
    )
    passive = inspect_page_gate(
        status=200,
        url="https://tickets.fandango.com/mobileexpress/seatselection",
        html=fandango_html,
        extracted_text="Choose Seats Dune: Part Three",
        frame_urls=[
            "https://www.google.com/recaptcha/enterprise/anchor?ar=1&k=6LdKey&size=invisible&cb=123",
        ],
    )
    assert passive.needs_human_handoff is False

    # Passive v3 api.js?render=<sitekey> with no visible widget also does not trigger handoff.
    v3_html = (
        '<html><head><title>Shop</title>'
        '<script src="https://www.google.com/recaptcha/api.js?render=6LcSiteKey"></script></head>'
        '<body><main>Product details</main>'
        '<div class="g-recaptcha" data-size="invisible"></div></body></html>'
    )
    v3_gate = inspect_page_gate(
        status=200,
        url="https://shop.example/item",
        html=v3_html,
        extracted_text="Product details",
        frame_urls=[],
    )
    assert v3_gate.needs_human_handoff is False

    # Real visible reCAPTCHA v2 widget (HTML or non-invisible anchor/bframe) STILL triggers handoff.
    visible_widget = inspect_page_gate(
        status=200,
        url="https://protected.example/form",
        html='<html><head><title>Verify</title></head><body><form><div class="g-recaptcha" data-sitekey="abc"></div></form></body></html>',
        extracted_text="Submit",
        frame_urls=[],
    )
    assert visible_widget.needs_human_handoff is True

    bframe_challenge = inspect_page_gate(
        status=200,
        url="https://protected.example/form",
        html="<html><head><title>Checkout</title></head><body><main>Short</main></body></html>",
        extracted_text="Short",
        frame_urls=["https://www.google.com/recaptcha/enterprise/bframe?hl=en&k=6LdKey"],
    )
    assert bframe_challenge.needs_human_handoff is True


def test_collaborative_headed_handoff_auto_settles_stays_open_and_resumes_headless_on_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Gate clearance auto-settles without closing the window, allows live headed collaboration, then resumes headless on close."""
    monkeypatch.setattr("azo_web_search.browser.gui_display_available", lambda: True)
    monkeypatch.setattr("azo_web_search.browser.validate_url", lambda u, **_kw: u)

    launches: list[bool] = []
    pages_created: list[Any] = []
    unlocked = [False]
    ticks = [0]

    class _CollabPage:
        def __init__(self, *, headless: bool) -> None:
            self.headless = headless
            self.url = ""
            self._closed = False
            self._callbacks: dict[str, list[Any]] = {}
            self.main_frame = self
            self._locator = _FakeLocator('- document:\n  - heading "Dashboard"\n  - button "Continue"')

        def on(self, name: str, cb: Any) -> None:
            self._callbacks.setdefault(name, []).append(cb)

        def remove_listener(self, name: str, cb: Any) -> None:
            lst = self._callbacks.get(name, [])
            if cb in lst:
                lst.remove(cb)

        def goto(self, url: str, **_kwargs: Any) -> Any:
            self.url = url

            class _Resp:
                status = 200 if unlocked[0] else 403

            return _Resp()

        def is_closed(self) -> bool:
            return self._closed

        def title(self) -> str:
            return "Dashboard" if unlocked[0] else "Just a moment..."

        def content(self) -> str:
            if unlocked[0]:
                return "<html><head><title>Dashboard</title></head><body><main><h1>Dashboard</h1><p>Welcome back</p></main></body></html>"
            return "<html><head><title>Just a moment...</title></head><body><div class='cf-challenge'>Verify you are human</div></body></html>"

        def evaluate(self, _expr: str) -> str:
            return "complete"

        def wait_for_timeout(self, _ms: int) -> None:
            if not self.headless:
                ticks[0] += 1
                if ticks[0] == 2:
                    # Simulate user solving CAPTCHA and landing on unlocked page WITHOUT closing the window!
                    unlocked[0] = True
                    self.url = "https://app.example/dashboard"

        def locator(self, _sel: str) -> _FakeLocator:
            return self._locator

        def get_by_role(self, _role: str, **_kwargs: Any) -> _FakeLocator:
            return self._locator

        def screenshot(self, **_kwargs: Any) -> bytes:
            return b"\x89PNG\r\n\x1a\n" + (b"\x01" * 10_000)

    class _CollabCM:
        def __init__(self, kwargs: dict[str, Any]) -> None:
            self.headless = bool(kwargs["headless"])
            self.page = _CollabPage(headless=self.headless)

        def __enter__(self) -> Any:
            launches.append(self.headless)
            pages_created.append(self.page)

            class _Ctx:
                pages = [self.page]

                def new_page(self_inner) -> Any:
                    return self.page

                def on(self_inner, name: str, cb: Any) -> None:
                    self.page.on(name, cb)

                def remove_listener(self_inner, name: str, cb: Any) -> None:
                    self.page.remove_listener(name, cb)

            return _Ctx()

        def __exit__(self, *_args: Any) -> None:
            return None

    mgr = CamoufoxManager(tmp_path / "profile", launcher=lambda **kw: _CollabCM(kw))
    mgr._handoff_unlock_settle_s = 0.05
    progress: list[dict[str, Any]] = []

    # 1. Headless hits CF gate -> opens visible headed window -> user solves gate -> auto-settles while keeping window OPEN!
    res = mgr.open_url("https://app.example/dashboard", auto_handoff=True, on_progress=progress.append)
    assert res["blocked"] is False
    assert res["handoff_used"] is True
    assert res["window_kept_open"] is True
    assert mgr._is_headless is False
    assert launches == [True, False]  # Did NOT close headed or relaunch headless!
    assert progress[-1]["kind"] == "handoff_resumed"
    assert progress[-1]["window_kept_open"] is True
    assert '[ref=e1]' in res["snapshot"]

    # 2. Agent can collaborate directly on the open visible window (snapshot + act stay headed!).
    snap = mgr.snapshot(mode="screenshot")
    assert len(snap["attachments"]) == 1
    assert launches == [True, False]  # Still the same open headed window!

    # 3. User later closes the visible window -> next snapshot seamlessly relaunches headless at the last headed URL!
    headed_page = pages_created[-1]
    headed_page._closed = True
    snap2 = mgr.snapshot(mode="aria")
    assert mgr._is_headless is True
    assert launches == [True, False, True]
    assert snap2["url"] == "https://app.example/dashboard"
    assert '[ref=e1]' in snap2["content"]

    mgr.close(shutdown_actor=True)


def test_snapshot_fails_fast_during_active_handoff(tmp_path: Path) -> None:
    """Calling snapshot while a visible handoff is actively waiting fails fast instead of blocking for 45s."""
    mgr = CamoufoxManager(tmp_path / "profile")
    with mgr._proc_lock:
        mgr._handoff_active = True
        mgr._handoff_domain = "tickets.example.com"
    try:
        with pytest.raises(RuntimeError, match="waiting for user handoff"):
            mgr.snapshot(mode="screenshot")
    finally:
        with mgr._proc_lock:
            mgr._handoff_active = False
            mgr._handoff_domain = ""


def test_explicit_handoff_on_unlocked_page_completes_promptly_and_stays_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Explicit browser_act(action='handoff') on an unlocked page notifies completion promptly while keeping window open."""
    monkeypatch.setattr("azo_web_search.browser.gui_display_available", lambda: True)
    monkeypatch.setattr("azo_web_search.browser.validate_url", lambda u, **_kw: u)

    launches: list[bool] = []

    class _UnlockedPage:
        def __init__(self, *, headless: bool) -> None:
            self.headless = headless
            self.url = "https://tickets.fandango.com/mobileexpress/seatselection"
            self._closed = False
            self.main_frame = self
            self._locator = _FakeLocator('- document:\n  - heading "Choose Seats"\n  - button "Seat D5"')

        def goto(self, url: str, **_kwargs: Any) -> Any:
            self.url = url

            class _Resp:
                status = 200

            return _Resp()

        def is_closed(self) -> bool:
            return self._closed

        def title(self) -> str:
            return "Choose Seats | Fandango"

        def content(self) -> str:
            return "<html><head><title>Choose Seats | Fandango</title></head><body><main>Choose Seats</main></body></html>"

        def evaluate(self, _expr: str) -> str:
            return "complete"

        def wait_for_timeout(self, _ms: int) -> None:
            import time as _t

            _t.sleep(0.02)

        def locator(self, _sel: str) -> _FakeLocator:
            return self._locator

    class _UnlockedCM:
        def __init__(self, kwargs: dict[str, Any]) -> None:
            self.headless = bool(kwargs["headless"])
            self.page = _UnlockedPage(headless=self.headless)

        def __enter__(self) -> Any:
            launches.append(self.headless)

            class _Ctx:
                pages = [self.page]

                def new_page(self_inner) -> Any:
                    return self.page

            return _Ctx()

        def __exit__(self, *_args: Any) -> None:
            return None

    mgr = CamoufoxManager(tmp_path / "profile", launcher=lambda **kw: _UnlockedCM(kw))
    mgr._handoff_unlock_settle_s = 0.05
    progress: list[dict[str, Any]] = []

    mgr.open_url("https://tickets.fandango.com/mobileexpress/seatselection")
    res = mgr.act(action="handoff", on_progress=progress.append)
    assert res["blocked"] is False
    assert res["handoff_used"] is True
    assert res["handoff_reason"] == "interaction"
    assert res["window_kept_open"] is True
    assert mgr._is_headless is False
    assert launches == [True, False]
    assert [p["kind"] for p in progress] == ["handoff_started", "handoff_resumed"]
    assert progress[-1]["window_kept_open"] is True
    mgr.close(shutdown_actor=True)
