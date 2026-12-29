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


def test_concurrent_camoufox_managers_use_ephemeral_profile_with_seeded_cookies_and_reap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sqlite3

    monkeypatch.setattr("azo_web_search.browser.validate_url", lambda u, **_kw: u)
    profile_dir = tmp_path / "shared_profile"
    primary_ff = profile_dir / "firefox-profile"
    primary_ff.mkdir(parents=True)

    # Create a real SQLite cookies.sqlite in the primary profile and hold an EXCLUSIVE lock
    # (matching live Firefox/Camoufox) to verify seeding never hangs on SQLITE_BUSY!
    conn = sqlite3.connect(str(primary_ff / "cookies.sqlite"))
    conn.execute("PRAGMA locking_mode = EXCLUSIVE")
    conn.execute("CREATE TABLE moz_cookies (name TEXT, value TEXT)")
    conn.execute("INSERT INTO moz_cookies VALUES ('cf_clearance', 'seeded-token')")
    conn.commit()
    conn.execute("BEGIN EXCLUSIVE")

    # Pre-seed a stale unlocked ephemeral directory to verify reaping.
    stale_dir = profile_dir / "ephemeral" / "session-999999-stale"
    stale_dir.mkdir(parents=True)
    (stale_dir / ".ephemeral.lock").write_text("", encoding="utf-8")

    launches: list[dict[str, Any]] = []

    class _SimplePage:
        url = "https://example.com/"
        main_frame = None

        def goto(self, url: str, **_kw: Any) -> Any:
            self.url = url
            return type("_R", (), {"status": 200, "headers": {"content-type": "text/html"}})()

        def is_closed(self) -> bool:
            return False

        def title(self) -> str:
            return "Example"

        def content(self) -> str:
            return "<html><head><title>Example</title></head><body><main><p>" + ("word " * 30) + "</p></main></body></html>"

        def wait_for_timeout(self, _ms: int) -> None:
            return None

        def locator(self, _sel: str) -> _FakeLocator:
            return _FakeLocator('- document:\n  - heading "Example"')

    class _SimpleCM:
        def __init__(self, kw: dict[str, Any]) -> None:
            self.kw = kw
            self.page = _SimplePage()

        def __enter__(self) -> Any:
            launches.append(dict(self.kw))
            page = self.page
            return type("_Ctx", (), {"pages": [page], "new_page": lambda _self: page})()

        def __exit__(self, *_args: Any) -> None:
            return None

    mgr_a = CamoufoxManager(profile_dir, launcher=lambda **kw: _SimpleCM(kw))
    mgr_b = CamoufoxManager(profile_dir, launcher=lambda **kw: _SimpleCM(kw))
    mgr_c = CamoufoxManager(profile_dir, launcher=lambda **kw: _SimpleCM(kw))
    try:
        mgr_a.open_url("https://example.com/a")
        assert Path(launches[-1]["user_data_dir"]) == primary_ff
        assert not stale_dir.exists()  # Stale unlocked ephemeral dir reaped!

        # Concurrent sibling session gets an isolated ephemeral profile seeded with cookies.sqlite.
        mgr_b.open_url("https://example.com/b")
        eph_profile = Path(launches[-1]["user_data_dir"])
        assert eph_profile != primary_ff
        assert eph_profile.parent.parent == profile_dir / "ephemeral"
        seeded_conn = sqlite3.connect(str(eph_profile / "cookies.sqlite"))
        try:
            rows = seeded_conn.execute("SELECT name, value FROM moz_cookies").fetchall()
        finally:
            seeded_conn.close()
        assert rows == [("cf_clearance", "seeded-token")]

        # Closing A frees the primary lock for C without touching live B's ephemeral dir.
        mgr_a.close()
        mgr_c.open_url("https://example.com/c")
        assert Path(launches[-1]["user_data_dir"]) == primary_ff
        assert eph_profile.exists()  # Live B was NOT reaped!

        # Closing B deletes B's ephemeral dir cleanly.
        mgr_b.close()
        assert not eph_profile.parent.exists()
    finally:
        conn.close()
        mgr_a.close()
        mgr_b.close()
        mgr_c.close()


def test_external_camoufox_lock_error_falls_back_to_ephemeral_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("azo_web_search.browser.validate_url", lambda u, **_kw: u)
    seen_dirs: list[Path] = []

    class _Page:
        url = "https://example.com/"
        main_frame = None

        def goto(self, url: str, **_kw: Any) -> Any:
            self.url = url
            return type("_R", (), {"status": 200, "headers": {"content-type": "text/html"}})()

        def is_closed(self) -> bool:
            return False

        def title(self) -> str:
            return "OK"

        def content(self) -> str:
            return "<html><body><main><p>" + ("content " * 25) + "</p></main></body></html>"

        def wait_for_timeout(self, _ms: int) -> None:
            return None

        def locator(self, _sel: str) -> _FakeLocator:
            return _FakeLocator('- document:\n  - heading "OK"')

    class _CM:
        def __init__(self, kw: dict[str, Any]) -> None:
            self.kw = kw

        def __enter__(self) -> Any:
            seen_dirs.append(Path(self.kw["user_data_dir"]))
            if len(seen_dirs) == 1:
                raise RuntimeError("A copy of Camoufox is already open. Only one copy of Camoufox can be open at a time.")
            page = _Page()
            return type("_Ctx", (), {"pages": [page], "new_page": lambda _self: page})()

        def __exit__(self, *_args: Any) -> None:
            return None

    mgr = CamoufoxManager(tmp_path / "profile", launcher=lambda **kw: _CM(kw))
    try:
        res = mgr.open_url("https://example.com/")
        assert res["blocked"] is False
        assert len(seen_dirs) == 2
        assert seen_dirs[0] == tmp_path / "profile" / "firefox-profile"
        assert seen_dirs[1] != seen_dirs[0]
        assert "ephemeral" in seen_dirs[1].parts
    finally:
        mgr.close()


def test_browser_close_preempts_wedged_actor_and_prefers_browser_never_blocks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import time

    monkeypatch.setattr("azo_web_search.browser.validate_url", lambda u, **_kw: u)
    entered = threading.Event()
    unblock = threading.Event()
    launch_count = [0]

    class _OkPage:
        url = "https://example.com/fresh"
        main_frame = None

        def goto(self, url: str, **_kw: Any) -> Any:
            self.url = url
            return type("_R", (), {"status": 200, "headers": {"content-type": "text/html"}})()

        def is_closed(self) -> bool:
            return False

        def title(self) -> str:
            return "Fresh"

        def content(self) -> str:
            return "<html><body><main><p>" + ("ok " * 30) + "</p></main></body></html>"

        def wait_for_timeout(self, _ms: int) -> None:
            return None

        def locator(self, _sel: str) -> _FakeLocator:
            return _FakeLocator('- document:\n  - heading "Fresh"')

    class _HangingThenOkCM:
        def __init__(self, idx: int) -> None:
            self.idx = idx

        def __enter__(self) -> Any:
            if self.idx == 1:
                entered.set()
                unblock.wait(timeout=15.0)
                raise RuntimeError("unblocked late")
            page = _OkPage()
            return type("_Ctx", (), {"pages": [page], "new_page": lambda _self: page})()

        def __exit__(self, *_args: Any) -> None:
            return None

    def _launcher(**_kw: Any) -> Any:
        launch_count[0] += 1
        return _HangingThenOkCM(launch_count[0])

    mgr = CamoufoxManager(tmp_path / "profile", launcher=_launcher)
    mgr.mark_url_preferred("https://example.com/gated")

    # Speed up close wait slightly by checking real timing (< 8s, well below 20s timeout).
    t = threading.Thread(target=lambda: _swallow(lambda: mgr.open_url("https://example.com/hang")), daemon=True)
    t.start()
    assert entered.wait(timeout=2.0)

    # 1. prefers_browser() must NOT block while _actor_thread is wedged!
    t0 = time.monotonic()
    assert mgr.prefers_browser("https://example.com/gated") is True
    assert (time.monotonic() - t0) < 0.2

    # 2. Queued op cancelled via cancel_event unblocks promptly without waiting on the wedged op.
    cancel_ev = threading.Event()
    queued_err: list[BaseException] = []

    def _run_queued() -> None:
        try:
            mgr.snapshot(cancel_event=cancel_ev)
        except BaseException as exc:
            queued_err.append(exc)

    qt = threading.Thread(target=_run_queued, daemon=True)
    qt.start()
    time.sleep(0.1)
    cancel_ev.set()
    qt.join(timeout=1.0)
    assert not qt.is_alive()
    assert queued_err and "cancelled" in str(queued_err[0]).lower()

    # 3. browser_close() preempts and detaches the wedged actor cleanly in < 6s (never 20s).
    t_close = time.monotonic()
    msg = mgr.close()
    assert (time.monotonic() - t_close) < 6.5
    assert "force-closed" in msg.lower() or "closed" in msg.lower()

    # 4. Manager remains usable on a clean fresh actor thread.
    res = mgr.open_url("https://example.com/fresh")
    assert res["blocked"] is False
    assert res["title"] == "Fresh"
    unblock.set()
    t.join(timeout=2.0)
    mgr.close()


def _swallow(fn: Any) -> None:
    try:
        fn()
    except BaseException:
        pass


def test_darwin_gui_display_available_uses_console_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    from azo_web_search.browser import gui_display_available

    monkeypatch.setattr("azo_web_search.browser.sys.platform", "darwin")
    monkeypatch.delenv("SSH_CONNECTION", raising=False)
    monkeypatch.delenv("SSH_TTY", raising=False)
    monkeypatch.setattr("azo_web_search.browser._darwin_console_gui_available", lambda: False)
    assert gui_display_available() is False
    monkeypatch.setattr("azo_web_search.browser._darwin_console_gui_available", lambda: True)
    assert gui_display_available() is True


def test_fetch_json_403_html_escalates_and_pow_and_thin_script_gates(tmp_path: Path) -> None:
    # 1. HTTP 403 text/html on a .json URL must NOT bypass gate detection as raw JSON.
    fetcher = CurlCffiFetcher()
    session_403 = _FakeHttpSession([
        _FakeHttpResponse(403, "<html><body><p>Blocked</p></body></html>", {"content-type": "text/html; charset=utf-8"})
    ])
    res_403 = fetcher.fetch("https://93.184.216.34/r/test/comments/abc/.json", session=session_403)
    assert res_403.gate is not None
    assert res_403.gate.needs_browser is True
    assert res_403.gate.needs_human_handoff is False

    # 2. HTTP 200 application/json (or empty Content-Type) on .json still returns raw JSON.
    session_ok = _FakeHttpSession([
        _FakeHttpResponse(200, '{"ok": true}', {"content-type": "application/json"})
    ])
    res_ok = fetcher.fetch("https://93.184.216.34/data.json", session=session_ok)
    assert res_ok.content == '{"ok": true}'
    assert res_ok.gate is not None and res_ok.gate.needs_browser is False

    # 3. Ultra-thin scripted HTML (Reddit "Reddit" shell) escalates headlessly; static tiny HTML & 404 do not.
    reddit_gate = inspect_page_gate(
        status=200,
        url="https://www.reddit.com/r/4kTV/comments/abc/",
        html="<html><head><title>Reddit</title></head><body><script src='/shreddit.js'></script>Reddit</body></html>",
        extracted_text="Reddit",
    )
    assert reddit_gate.needs_browser is True
    assert reddit_gate.needs_human_handoff is False

    static_tiny = inspect_page_gate(
        status=200,
        url="https://example.com/health",
        html="<html><body><p>OK</p></body></html>",
        extracted_text="OK",
    )
    assert static_tiny.needs_browser is False

    tiny_404 = inspect_page_gate(
        status=404,
        url="https://example.com/missing",
        html="<html><body><script>track()</script>Not found</body></html>",
        extracted_text="Not found",
    )
    assert tiny_404.needs_browser is False

    # 4. AVSForum POW_CHALLENGE_DATA HTML triggers headless escalation (not human handoff) and download() refuses to save.
    pow_html = "<html><head><title>Checking</title></head><body><script>const POW_CHALLENGE_DATA = 'abc';</script></body></html>"
    pow_gate = inspect_page_gate(status=200, url="https://www.avsforum.com/threads/1/", html=pow_html, extracted_text="")
    assert pow_gate.needs_browser is True
    assert pow_gate.needs_human_handoff is False

    class _ChunkedResp:
        status_code = 200
        headers = {"content-type": "text/html; charset=utf-8"}

        def iter_content(self, chunk_size: int = 65536) -> Any:
            del chunk_size
            # Split across 2 chunks to verify multi-chunk HTML probing!
            yield b"<html><head><title>Thread</title><script>var x=1;</script></head>"
            yield b"<body><script>const POW_CHALLENGE_DATA = 'xyz';</script></body></html>"

    class _ChunkedSession:
        def get(self, _url: str, **_kw: Any) -> Any:
            return _ChunkedResp()

    out_file = tmp_path / "thread.html"
    dl_res = fetcher.download("https://93.184.216.34/threads/1/", path=str(out_file), session=_ChunkedSession())
    assert dl_res.path == ""
    assert not out_file.exists()
    assert dl_res.gate is not None and dl_res.gate.needs_browser is True


def test_worker_escalates_curl_92_but_never_unsafe_url_or_when_disabled(tmp_path: Path) -> None:
    calls: list[str] = []

    class _ResetFetcher(CurlCffiFetcher):
        def fetch(self, url: str, **_kw: Any) -> Any:
            if "127.0.0.1" in url:
                raise UnsafeURLError("blocked")
            raise RuntimeError("Failed to perform, curl: (92) HTTP/2 stream 1 reset by server (error 0x2 INTERNAL_ERROR)")

        def download(self, url: str, **_kw: Any) -> Any:
            raise RuntimeError("Failed to perform, curl: (92) HTTP/2 stream 1 reset by server")

    class _StubBrowser(CamoufoxManager):
        def fetch_page(self, url: str, **_kw: Any) -> dict[str, Any]:
            calls.append(f"fetch:{url}")
            return {"url": url, "title": "Escalated", "status": 200, "tier": "camoufox", "content": "ok", "blocked": False}

        def download_url(self, url: str, **kw: Any) -> dict[str, Any]:
            calls.append(f"dl:{url}")
            return {"url": url, "status": 200, "path": kw.get("path", ""), "filename": "f.html", "content_type": "text/html", "bytes_written": 2, "tier": "camoufox", "blocked": False, "handoff_used": False}

    svc = SidecarService(
        profile_dir=tmp_path / "profile",
        http_fetcher=_ResetFetcher(),
        browser_manager=_StubBrowser(tmp_path / "profile"),
    )

    # 1. auto_escalate=True escalates curl: (92) to Camoufox for fetch and save_path.
    res = svc.handle("web_fetch", {"url": "https://www.bestbuy.com/product/abc", "config": {"auto_escalate": True}})
    assert res["tier"] == "camoufox"
    res_dl = svc.handle(
        "web_fetch",
        {"url": "https://www.bestbuy.com/product/abc", "save_path": str(tmp_path / "bb.html"), "config": {"auto_escalate": True}},
    )
    assert res_dl["saved_to_disk"] is True
    assert calls == ["fetch:https://www.bestbuy.com/product/abc", "dl:https://www.bestbuy.com/product/abc"]

    # 2. auto_escalate=False re-raises curl: (92).
    with pytest.raises(RuntimeError, match="curl: \\(92\\)"):
        svc.handle("web_fetch", {"url": "https://www.bestbuy.com/product/abc", "config": {"auto_escalate": False}})

    # 3. UnsafeURLError is NEVER escalated.
    with pytest.raises(UnsafeURLError):
        svc.handle("web_fetch", {"url": "http://127.0.0.1/secret", "config": {"auto_escalate": True}})


def test_browser_download_blocks_unsolved_pow_and_handles_raw_json_fetch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("azo_web_search.browser.validate_url", lambda u, **_kw: u)
    monkeypatch.setattr("azo_web_search.browser._JS_CHALLENGE_SETTLE_TIMEOUT_S", 0.3)

    mode = ["pow"]

    class _Page:
        url = "https://www.avsforum.com/threads/1/"
        main_frame = None

        def goto(self, url: str, **_kw: Any) -> Any:
            self.url = url
            if mode[0] == "json":
                return type(
                    "_Resp",
                    (),
                    {
                        "status": 200,
                        "url": url,
                        "headers": {"content-type": "application/json"},
                        "body": lambda _s: b'[{"data": {"title": "TCL QM6K"}}]',
                    },
                )()
            return type("_Resp", (), {"status": 200, "url": url, "headers": {"content-type": "text/html"}})()

        def is_closed(self) -> bool:
            return False

        def title(self) -> str:
            return "PoW"

        def content(self) -> str:
            return "<html><body><script>const POW_CHALLENGE_DATA='stuck';</script></body></html>"

        def wait_for_timeout(self, _ms: int) -> None:
            return None

    class _CM:
        def __enter__(self) -> Any:
            page = _Page()
            return type("_Ctx", (), {"pages": [page], "new_page": lambda _self: page, "cookies": lambda _s, _u=None: [{"name": "a", "value": "b"}]})()

        def __exit__(self, *_args: Any) -> None:
            return None

    class _ResetDownloadFetcher(CurlCffiFetcher):
        def download(self, _url: str, **_kw: Any) -> Any:
            raise RuntimeError("curl: (92) HTTP/2 stream 1 reset by server")

    mgr = CamoufoxManager(tmp_path / "profile", launcher=lambda **_kw: _CM())
    try:
        # 1. Cookie-backed curl: (92) falls through to Playwright, and unsolved PoW HTML is NOT written to disk!
        dest = tmp_path / "avs.html"
        dl = mgr.download_url(
            "https://www.avsforum.com/threads/1/",
            path=str(dest),
            http_fetcher=_ResetDownloadFetcher(),
            auto_handoff=False,
        )
        assert dl["blocked"] is True
        assert dl["path"] == ""
        assert not dest.exists()

        # 2. Escalated .json URL returns raw JSON bytes rather than Firefox JSON Viewer HTML.
        mode[0] = "json"
        res = mgr.fetch_page("https://www.reddit.com/r/4kTV/comments/1/.json")
        assert res["blocked"] is False
        assert res["content"] == '[{"data": {"title": "TCL QM6K"}}]'
    finally:
        mgr.close()


def test_abort_if_active_tears_down_context_and_releases_primary_profile_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("azo_web_search.browser.validate_url", lambda u, **_kw: u)
    in_goto = threading.Event()
    killed = threading.Event()
    exited = [0]

    class _AbortablePage:
        url = "https://example.com/"
        main_frame = None

        def goto(self, url: str, **_kw: Any) -> Any:
            self.url = url
            if "hang" in url:
                in_goto.set()
                killed.wait(timeout=5.0)
                raise RuntimeError("Target closed")
            return type("_R", (), {"status": 200, "headers": {"content-type": "text/html"}})()

        def is_closed(self) -> bool:
            return False

        def title(self) -> str:
            return "OK"

        def content(self) -> str:
            return "<html><body><main>" + ("ok " * 30) + "</main></body></html>"

        def wait_for_timeout(self, _ms: int) -> None:
            return None

        def locator(self, _sel: str) -> _FakeLocator:
            return _FakeLocator('- document:\n  - heading "OK"')

    class _AbortCM:
        def __enter__(self) -> Any:
            page = _AbortablePage()
            return type("_Ctx", (), {"pages": [page], "new_page": lambda _self: page})()

        def __exit__(self, *_args: Any) -> None:
            exited[0] += 1

    mgr = CamoufoxManager(tmp_path / "profile", launcher=lambda **_kw: _AbortCM())
    monkeypatch.setattr(mgr, "_force_kill_active_browser", lambda: killed.set() or True)
    try:
        cancel_ev = threading.Event()
        err: list[BaseException] = []

        def _run() -> None:
            try:
                mgr.open_url("https://example.com/hang", cancel_event=cancel_ev)
            except BaseException as exc:
                err.append(exc)

        t = threading.Thread(target=_run, daemon=True)
        t.start()
        assert in_goto.wait(timeout=2.0)
        cancel_ev.set()
        assert mgr.abort_if_active(cancel_ev) is True
        t.join(timeout=2.0)
        assert not t.is_alive()
        assert err

        # Context was cleanly exited on the actor thread AND primary profile lock was released!
        assert exited[0] == 1
        assert mgr._cm is None
        assert mgr._primary_lock_fd is None
        assert mgr._active_user_data_dir is None
    finally:
        mgr.close(shutdown_actor=True)


def test_settle_js_challenge_tracks_503_to_200_and_recovers_from_context_destroyed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("azo_web_search.browser.validate_url", lambda u, **_kw: u)

    class _TransitionPage:
        def __init__(self) -> None:
            self.url = "https://www.avsforum.com/threads/1/"
            self.main_frame = self
            self._cbs: dict[str, list[Any]] = {}
            self._reads = 0
            self._solved = False

        def on(self, name: str, cb: Any) -> None:
            self._cbs.setdefault(name, []).append(cb)

        def remove_listener(self, name: str, cb: Any) -> None:
            lst = self._cbs.get(name, [])
            if cb in lst:
                lst.remove(cb)

        def goto(self, url: str, **_kw: Any) -> Any:
            self.url = url
            return type("_R", (), {"status": 503, "headers": {"content-type": "text/html"}})()

        def wait_for_timeout(self, _ms: int) -> None:
            # During initial 700ms settle, PoW finishes and triggers a 200 OK navigation response.
            if not self._solved:
                self._solved = True
                req = type("_Req", (), {"frame": self, "is_navigation_request": lambda _s: True})()
                resp = type("_Resp", (), {"status": 200, "headers": {"content-type": "text/html"}, "request": req})()
                for cb in list(self._cbs.get("response", [])):
                    cb(resp)

        def wait_for_load_state(self, _state: str, **_kw: Any) -> None:
            return None

        def is_closed(self) -> bool:
            return False

        def title(self) -> str:
            return "Unlocked Thread"

        def content(self) -> str:
            self._reads += 1
            if self._reads == 1:
                raise RuntimeError("Execution context was destroyed, most likely because of a navigation.")
            return "<html><head><title>Unlocked Thread</title></head><body><main><p>" + ("real post " * 30) + "</p></main></body></html>"

    class _CM:
        def __enter__(self) -> Any:
            p = _TransitionPage()
            return type("_Ctx", (), {"pages": [p], "new_page": lambda _self: p})()

        def __exit__(self, *_args: Any) -> None:
            return None

    mgr = CamoufoxManager(tmp_path / "profile", launcher=lambda **_kw: _CM())
    try:
        res = mgr.fetch_page("https://www.avsforum.com/threads/1/", auto_handoff=False)
        assert res["blocked"] is False
        assert res["status"] == 200
        assert "real post" in res["content"]
    finally:
        mgr.close(shutdown_actor=True)


def test_download_url_skips_pdfjs_viewer_html_and_blocks_gated_api_request_html(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("azo_web_search.browser.validate_url", lambda u, **_kw: u)

    class _PdfViewerPage:
        url = "https://example.com/report.pdf"
        main_frame = None

        def goto(self, url: str, **_kw: Any) -> Any:
            self.url = url
            return type("_R", (), {"status": 200, "headers": {"content-type": "text/html"}})()

        def is_closed(self) -> bool:
            return False

        def title(self) -> str:
            return "report.pdf"

        def content(self) -> str:
            return '<html><body><div id="viewerContainer">PDF.js viewer chrome ' + ("x" * 200) + "</div></body></html>"

        def wait_for_timeout(self, _ms: int) -> None:
            return None

    class _GatedApiReq:
        def get(self, url: str, **_kw: Any) -> Any:
            return type(
                "_ApiResp",
                (),
                {
                    "status": 200,
                    "url": url,
                    "headers": {"content-type": "text/html"},
                    "body": lambda _s: b"<html><body><script>const POW_CHALLENGE_DATA='gate';</script></body></html>",
                    "dispose": lambda _s: None,
                },
            )()

    class _CM:
        def __enter__(self) -> Any:
            p = _PdfViewerPage()
            return type(
                "_Ctx",
                (),
                {
                    "pages": [p],
                    "new_page": lambda _self: p,
                    "cookies": lambda _s, _u=None: [],
                    "request": _GatedApiReq(),
                },
            )()

        def __exit__(self, *_args: Any) -> None:
            return None

    class _EmptyFetcher(CurlCffiFetcher):
        def download(self, url: str, **_kw: Any) -> Any:
            from azo_web_search.fetch import DownloadResult, GateInspection

            return DownloadResult(url=url, status=403, content_type="text/html", gate=GateInspection(needs_browser=True))

    mgr = CamoufoxManager(tmp_path / "profile", launcher=lambda **_kw: _CM())
    try:
        dest = tmp_path / "report.pdf"
        res = mgr.download_url(
            "https://example.com/report.pdf",
            path=str(dest),
            http_fetcher=_EmptyFetcher(),
            auto_handoff=False,
        )
        # Must NOT write Firefox's #viewerContainer HTML AND must block gated context.request.get HTML!
        assert res["blocked"] is True
        assert res["path"] == ""
        assert not dest.exists()
    finally:
        mgr.close(shutdown_actor=True)
