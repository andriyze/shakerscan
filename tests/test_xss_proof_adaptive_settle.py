"""The browser XSS proof waits for the page it loads, not a fixed settle.

A client-rendered page keeps loading after DOMContentLoaded (chunks, configuration, then the route
that renders the payload). A paced Hunt browser (one request rate per target origin) loads it more
slowly, so a fixed 1.5-second settle judged pages whose payload had not run yet as not proven. The
proof now waits while the page has a same-origin request open, until it is quiet, within its page
timeout; a long poll does not hold it.
"""
from __future__ import annotations

import asyncio
import time
import types

from api.capabilities.browser import XSSBrowserProofAdapter, _ProofPageActivity
from tests.test_xss_proof_fidelity import _install_fake_browser, _noop, _proof, _query_proof


def _late_application(page, *, delay: float, marker: str | None, resource: str = "script",
                      finish: bool = True):
    """After navigation the page requests one more resource; ``delay`` seconds later it finishes
    (``finish``) and the payload runs (``marker``), as a paced single-page application does."""
    handlers: dict[str, object] = {}
    original_on, original_goto = page.on, page.goto

    def on(event, handler):
        handlers[event] = handler
        original_on(event, handler)

    async def goto(url, **kwargs):
        page.marker = None
        answer = await original_goto(url, **kwargs)
        request = types.SimpleNamespace(url="https://app.example.test/chunk.js", resource_type=resource)
        handlers["request"](request)

        async def later():
            await asyncio.sleep(delay)
            if finish:
                handlers["requestfinished"](request)
            if marker is not None:
                page.marker = marker
                handlers["console"](types.SimpleNamespace(type="log", text=marker))

        page.later = asyncio.ensure_future(later())
        return answer

    page.on, page.goto = on, goto


def _run(prepared):
    return asyncio.run(XSSBrowserProofAdapter(prepared).execute(heartbeat=_noop, cancelled=lambda: False))


def test_a_payload_that_runs_after_the_fixed_settle_is_proven(monkeypatch):
    prepared = _query_proof()
    page, _ = _install_fake_browser(monkeypatch, requires_auth=False)
    _late_application(page, delay=2.2, marker=prepared.marker)

    result = _run(prepared)

    assert result.status == "success"
    assert _proof(result)["proof_state"] == "verified"


def test_a_quiet_page_ends_the_wait_soon_after_the_settle(monkeypatch):
    monkeypatch.setattr("api.capabilities.browser.XSS_PROOF_SETTLE_SECONDS", 0.2)
    prepared = _query_proof()
    page, _ = _install_fake_browser(monkeypatch, requires_auth=False)
    _late_application(page, delay=0.3, marker=None)

    started = time.monotonic()
    result = _run(prepared)

    assert _proof(result)["proof_state"] == "not_proven"
    assert time.monotonic() - started < 2.0


def test_a_long_poll_does_not_hold_the_proof_to_its_timeout(monkeypatch):
    monkeypatch.setattr("api.capabilities.browser.XSS_PROOF_SETTLE_SECONDS", 0.2)
    monkeypatch.setattr("api.capabilities.browser.XSS_PROOF_LONG_REQUEST_SECONDS", 0.5)
    prepared = _query_proof()
    page, _ = _install_fake_browser(monkeypatch, requires_auth=False)
    _late_application(page, delay=30, marker=None, resource="xhr", finish=False)

    started = time.monotonic()
    result = _run(prepared)

    assert _proof(result)["proof_state"] == "not_proven"
    assert time.monotonic() - started < 3.0


def test_an_open_script_holds_the_wait_up_to_the_page_timeout(monkeypatch):
    monkeypatch.setattr("api.capabilities.browser.XSS_PROOF_SETTLE_SECONDS", 0.2)
    monkeypatch.setattr("api.capabilities.browser.XSS_PROOF_TIMEOUT_MS", 1_500)
    prepared = _query_proof()
    page, _ = _install_fake_browser(monkeypatch, requires_auth=False)
    _late_application(page, delay=30, marker=None, resource="script", finish=False)

    started = time.monotonic()
    result = _run(prepared)

    assert _proof(result)["proof_state"] == "not_proven"
    assert 1.2 <= time.monotonic() - started < 3.0


def test_activity_counts_same_origin_requests_and_lets_streams_go():
    activity = _ProofPageActivity("https://app.example.test")
    script = types.SimpleNamespace(url="https://app.example.test/main.js", resource_type="script")
    elsewhere = types.SimpleNamespace(url="https://cdn.example.net/lib.js", resource_type="script")
    stream = types.SimpleNamespace(url="https://app.example.test/events", resource_type="eventsource")
    activity.started(elsewhere)
    assert not activity.waiting(time.monotonic())
    activity.started(script)
    assert activity.waiting(time.monotonic())
    activity.done(script)
    activity.started(stream)
    assert activity.waiting(time.monotonic())
    activity.answered(types.SimpleNamespace(request=stream))
    assert not activity.waiting(time.monotonic())
