"""``shakerscan record``: browse a target in a recorded browser; the server keeps what you did.

The client opens Chromium with a fresh in-memory profile (nothing of the session is written to
disk: no profile directory, no disk cache), records the page's traffic through the Chrome
DevTools Protocol (no proxy, no certificate), keeps the requests of the capture's allowed origins
and uploads them in batches to a browser capture on the connected instance. The capture is a
request collection: Scans and Hunts use it like an imported HAR, and an agent can read it while
it grows (``shakerscan_captures``). Closing the browser or Ctrl-C uploads what is left and closes
the capture; if the client dies, the server closes it after 30 idle minutes.

Playwright is an optional dependency (``shakerscan[record]``); the pure event handling lives in
``_capture`` and is tested without a browser.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import runpy
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from ._capture import (
    Batcher,
    CaptureStopped,
    CaptureUploader,
    CdpFlowRecorder,
    UploadError,
    classify,
    effective_limits,
    encode_json,
    endpoint_key,
)
from ._vendored import helper

TEST_HOOKS_ENV = "SHAKERSCAN_RECORD_TEST_HOOKS"
KEEPALIVE_SECONDS = 300.0
TICK_MS = 250
FINAL_ATTEMPTS = 8
# Earlier clients kept the browser profile in a temporary directory with this prefix; one left by
# a crash (cookies, cache) is removed on the next start once it is this old.
STALE_PROFILE_PREFIX = "shakerscan-record-"
STALE_PROFILE_SECONDS = 3600.0
BROWSER_ARGS = ["--disable-quic", "--no-first-run", "--no-default-browser-check", "--disk-cache-size=0"]


class RecordError(Exception):
    """A refusal ``record`` explains and exits on."""


def playwright_missing_message() -> str:
    python = shlex.quote(sys.executable)
    return (
        "shakerscan record needs Playwright, an optional part of the client. Install it with one of:\n"
        "  pipx install --force 'shakerscan[record]'      (or: pipx inject shakerscan playwright)\n"
        f"  {python} -m pip install playwright\n"
        "then download its browser once:\n"
        f"  {python} -m playwright install chromium"
    )


def ensure_homebrew_chromium() -> None:
    """Use the formula's own driver and per-user browser cache, even after upgrades."""
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        executable = Path(playwright.chromium.executable_path)
    if executable.is_file():
        return
    print("Downloading Chromium for shakerscan record…", file=sys.stderr)
    # Keep installer progress off stdout (including --json). Use the same isolated
    # interpreter as the formula, never an unrelated playwright command on PATH.
    result = subprocess.run([sys.executable, "-I", "-m", "playwright", "install", "chromium"],
                            stdout=sys.stderr)
    if result.returncode or not executable.is_file():
        raise RecordError("could not install Chromium; check network access and retry shakerscan record")


def add_parser(commands: Any, connection: Any) -> None:
    record = commands.add_parser(
        "record",
        help="open a recorded browser on a target and keep its in-scope traffic as a browser capture "
             "(Homebrew includes Playwright; pip installs need shakerscan[record])",
    )
    connection(record)
    record.add_argument("target", help="target id, or a URL whose origin names exactly one target")
    record.add_argument("--name", help="capture name (default: 'Browser capture <time>')")
    record.add_argument("--start-url", help="first page to open (default: the target's URL)")
    record.add_argument("--include-assets", action="store_true",
                        help="also keep images, fonts, media and stylesheets (dropped by default)")
    record.add_argument("--ignore-https-errors", action="store_true",
                        help="allow untrusted/self-signed HTTPS certificates on the recorded target")
    record.add_argument("--tenant",
                        help="Enterprise customer workspace/tenant ID or slug (default: $SHAKERSCAN_TENANT)")
    record.add_argument("--json", action="store_true", help="print the summary as JSON")
    # For tests and acceptance only: no window, and a script that drives the page.
    record.add_argument("--headless", action="store_true", help=argparse.SUPPRESS)
    record.add_argument("--script", help=argparse.SUPPRESS)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: urllib's default handler re-sends the Authorization header to
    whatever Location names, another host or plain http. The caller reports the 3xx instead."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


class ApiClient:
    """JSON over the client's connection; a token goes only to https or a loopback address, and
    never follows a redirect."""

    MAX_RESPONSE_BYTES = 16 * 1024 * 1024

    def __init__(self, base_url: str, token: str | None, *, timeout: float = 60.0,
                 opener: Any = None, tenant: str | None = None) -> None:
        parts = urllib.parse.urlsplit(base_url)
        host = (parts.hostname or "").lower().rstrip(".")
        loopback = host in {"localhost", "127.0.0.1", "::1"}
        if token and parts.scheme != "https" and not loopback:
            raise RecordError("refusing to send the API token over plain http; connect over https")
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.tenant = (tenant or "").strip() or None
        self.timeout = timeout
        self.opener = opener or urllib.request.build_opener(_NoRedirect())

    def request(self, method: str, path: str, payload: Mapping[str, Any] | None = None, *,
                headers: Mapping[str, str] | None = None, body: bytes | None = None) -> dict[str, Any]:
        """``body``, when given, is sent as it is (the bytes ``encode_json(payload)`` measured)."""
        data = body if body is not None else (None if payload is None else encode_json(payload))
        request = urllib.request.Request(self.base_url + path, data=data, method=method, headers={
            "Accept": "application/json",
            **({"Content-Type": "application/json"} if data is not None else {}),
            **({"Authorization": "Bearer " + self.token} if self.token else {}),
            **({"X-ShakerScan-Tenant": self.tenant} if self.tenant else {}),
            **dict(headers or {}),
        })
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                body = response.read(self.MAX_RESPONSE_BYTES + 1)
                if len(body) > self.MAX_RESPONSE_BYTES:
                    raise UploadError(f"{method} {path}: response exceeded {self.MAX_RESPONSE_BYTES} bytes")
        except urllib.error.HTTPError as exc:
            raw = exc.read(64 * 1024)
            retry_after = _retry_after(exc.headers.get("Retry-After") if exc.headers else None)
            location = exc.headers.get("Location") if exc.headers else None
            exc.close()
            if 300 <= exc.code < 400:
                # Not followed (_NoRedirect): name where it points and how to connect there.
                explanation = helper("_redirect_hint").redirect_explanation(
                    exc.code, location, request.full_url, option="--url")
                raise UploadError(f"{method} {path}: {explanation}", status=exc.code) from None
            try:
                detail = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                detail = None
            raise UploadError(f"{method} {path} answered {exc.code}", status=exc.code, detail=detail,
                              retry_after=retry_after) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            msg = helper("_redirect_hint").with_certificate_hint(f"{method} {path} got no answer: {reason}", reason)
            raise UploadError(msg) from None
        try:
            answer = json.loads(body.decode("utf-8")) if body else {}
        except (UnicodeDecodeError, ValueError):
            raise UploadError(f"{method} {path} answered with something that is not JSON", status=502) from None
        return answer if isinstance(answer, dict) else {}

    def post(self, path: str, payload: Mapping[str, Any], *, body: bytes | None = None) -> dict[str, Any]:
        return self.request("POST", path, payload, body=body)


def _retry_after(value: Any) -> float | None:
    """A Retry-After in seconds (the delta form), or None."""
    try:
        seconds = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    return seconds if seconds >= 0 else None


CLOSE_ATTEMPTS = 6
CLOSE_MAX_WAIT_SECONDS = 30.0


def close_capture(api: Any, capture_id: str, dropped: Mapping[str, int], *, sleep: Any = time.sleep) -> dict[str, Any]:
    """Close the capture, waiting out a server that is busy assembling another one (503 with
    Retry-After) or not answering; any other refusal is raised at once."""
    path = f"/request-collections/{urllib.parse.quote(capture_id, safe='')}/capture-close"
    for attempt in range(CLOSE_ATTEMPTS):
        try:
            reply = api.post(path, {"client_dropped": dict(dropped)})
            if reply.get("state", reply.get("status")) not in ("closed", "already_closed"):
                raise UploadError("server did not confirm capture closure", status=200)
            return reply
        except UploadError as exc:
            if attempt + 1 >= CLOSE_ATTEMPTS or not exc.retryable:
                raise
            sleep(min(CLOSE_MAX_WAIT_SECONDS, exc.retry_after if exc.retry_after is not None else 2.0 * (attempt + 1)))
    raise AssertionError("unreachable")


def _message(exc: UploadError) -> str:
    detail = exc.detail.get("detail") if isinstance(exc.detail, Mapping) else None
    if isinstance(detail, Mapping):
        detail = detail.get("message") or detail.get("error")
    return f"{exc}: {detail}" if detail else str(exc)


def create_capture(api: ApiClient, target: str, name: str | None) -> dict[str, Any]:
    body: dict[str, Any] = {"name": name} if name else {}
    try:
        body["target_id"] = str(uuid.UUID(target))
    except ValueError:
        if not target.startswith(("http://", "https://")):
            raise RecordError("the target is a target id or an http(s) URL") from None
        body["target_url"] = target
    try:
        # A retried create (lost answer) replays the first one instead of opening a second capture.
        return api.request("POST", "/request-collections/captures", body,
                           headers={"Idempotency-Key": f"record-{uuid.uuid4().hex}"})
    except UploadError as exc:
        # An engine without the route: no match (404), or the collection read route's path (405).
        if exc.status == 405 or (exc.status == 404 and isinstance(exc.detail, Mapping)
                                 and exc.detail.get("detail") == "Not Found"):
            raise RecordError("this instance has no browser capture (it is older than 2.11)") from None
        raise RecordError(f"could not open a capture: {_message(exc)}") from None


class Recording:
    """Recorder state between the browser and the uploader (the I/O-free part of the loop)."""

    def __init__(self, capture: Mapping[str, Any], api: ApiClient, *, include_assets: bool,
                 sleep: Any = time.sleep, progress: Any = None) -> None:
        self.capture_id = str(capture["id"])
        self.allowed_origins = [str(item) for item in capture.get("allowed_origins") or []]
        self.limits = effective_limits(capture.get("limits"))
        self.include_assets = include_assets
        self.batcher = Batcher(max_flows=min(50, self.limits["max_flows_per_batch"]),
                               max_bytes=self.limits["max_batch_bytes"])
        self.uploader = CaptureUploader(api.post, self.capture_id, sleep=sleep, attempts=1,
                                        max_bytes=self.limits["max_batch_bytes"])
        self.dropped = {"out_of_scope": 0, "assets": 0}
        self.endpoints: set[str] = set()
        self.unfinished = 0
        self.last_upload = time.monotonic()
        self.retry_at = 0.0
        self.failures = 0
        self.stopped: str | None = None
        self._progress = progress
        self._reported_uploaded = 0

    def offer(self, flow: Mapping[str, Any] | None, now: float) -> None:
        if flow is None:
            return
        verdict = classify(flow, self.allowed_origins, include_assets=self.include_assets)
        if verdict == "out_of_scope":
            self.dropped["out_of_scope"] += 1
        elif verdict == "asset":
            self.dropped["assets"] += 1
        else:
            self.endpoints.add(endpoint_key(flow))
            self.batcher.add(dict(flow), now)

    def pump(self, now: float, *, force: bool = False) -> None:
        """Queue due batches and send them; a failed send is retried on a later tick with backoff."""
        if self.stopped:
            return
        for flows in self.batcher.take(now, force=force):
            self.uploader.enqueue(flows)
        if not self.uploader.queue and now - self.last_upload >= KEEPALIVE_SECONDS:
            self.uploader.enqueue([])  # keeps an open capture from the idle close
        if not self.uploader.queue or now < self.retry_at:
            return
        try:
            sent = self.uploader.send(self.dropped)
        except CaptureStopped as exc:
            self.stopped = str(exc)
            return
        if sent:
            self.last_upload, self.failures = now, 0
            uploaded = self.uploader.totals.accepted
            if self._progress is not None and uploaded > self._reported_uploaded:
                self._reported_uploaded = uploaded
                self._progress(
                    f"  captured {uploaded} request{'s' if uploaded != 1 else ''} "
                    f"({len(self.endpoints)} endpoint{'s' if len(self.endpoints) != 1 else ''})\n"
                )
        else:
            self.failures += 1
            self.retry_at = now + min(30.0, 0.5 * 2 ** min(self.failures, 6))
            if self._progress is not None and self.failures in (1, 3):
                self._progress("  upload retrying (temporary API error; keep browsing)\n")

    def finish(self) -> bool:
        """Upload everything left, retrying harder than a tick does. True when nothing is lost."""
        if self.stopped:
            return False
        for flows in self.batcher.take(time.monotonic(), force=True):
            self.uploader.enqueue(flows)
        try:
            return self.uploader.send(self.dropped, attempts=FINAL_ATTEMPTS)
        except CaptureStopped as exc:
            self.stopped = str(exc)
            return False


def _attach(context: Any, page: Any, sessions: list[tuple[Any, CdpFlowRecorder, list]], limits: Mapping[str, int]) -> None:
    session = context.new_cdp_session(page)
    recorder = CdpFlowRecorder(limits)
    events: list[tuple[str, dict]] = []
    for name in (
        "requestWillBeSent", "requestWillBeSentExtraInfo", "responseReceived", "responseReceivedExtraInfo",
        "loadingFinished", "loadingFailed", "webSocketCreated", "webSocketWillSendHandshakeRequest",
        "webSocketHandshakeResponseReceived", "webSocketFrameSent", "webSocketFrameReceived", "webSocketClosed",
    ):
        method = f"Network.{name}"
        # Handlers only queue: bodies are fetched from the main loop, outside event dispatch.
        session.on(method, lambda params, method=method: events.append((method, params)))
    session.send("Network.enable", {"maxTotalBufferSize": 64 * 1024 * 1024, "maxResourceBufferSize": 8 * 1024 * 1024})
    sessions.append((session, recorder, events))


def _process(sessions: list[tuple[Any, CdpFlowRecorder, list]], recording: Recording) -> None:
    for session, recorder, events in sessions:
        while events:
            method, params = events.pop(0)
            for action in recorder.handle(method, params):
                if action[0] == "flow":
                    recording.offer(action[1], time.monotonic())
                    continue
                request_id, wants_post = action[1], action[2]
                body = post_data = None
                encoded = False
                try:
                    fetched = session.send("Network.getResponseBody", {"requestId": request_id})
                    body, encoded = fetched.get("body"), bool(fetched.get("base64Encoded"))
                except Exception:  # evicted, a redirect or no body: the flow keeps its metadata
                    pass
                if wants_post:
                    try:
                        post_data = session.send("Network.getRequestPostData", {"requestId": request_id}).get("postData")
                    except Exception:
                        pass
                recording.offer(recorder.complete(request_id, body=body, base64_encoded=encoded,
                                                  post_data=post_data), time.monotonic())


def remove_stale_profiles(directory: str | None = None, *, now: float | None = None) -> int:
    """Remove profile directories an earlier ``record`` left behind (a crash or a kill), once they
    are an hour old and belong to this user. The number removed."""
    root = directory or tempfile.gettempdir()
    now = time.time() if now is None else now
    removed = 0
    try:
        names = os.listdir(root)
    except OSError:
        return 0
    for name in names:
        if not name.startswith(STALE_PROFILE_PREFIX):
            continue
        path = os.path.join(root, name)
        try:
            info = os.lstat(path)
            if (not os.path.isdir(path) or os.path.islink(path)
                    or (hasattr(os, "getuid") and info.st_uid != os.getuid())
                    or now - info.st_mtime < STALE_PROFILE_SECONDS):
                continue
            shutil.rmtree(path)
            removed += 1
        except OSError:
            continue
    return removed


def run_browser(recording: Recording, start_url: str, *, headless: bool, script: str | None,
                ignore_https_errors: bool = False) -> str:
    """Record until the browser closes, Ctrl-C, or the test script returns; the reason it ended.

    The context is an in-memory (incognito) one with the disk cache off: the session's cookies
    and cached responses are never written to a profile on disk."""
    from playwright.sync_api import Error as PlaywrightError
    from playwright.sync_api import sync_playwright

    sessions: list[tuple[Any, CdpFlowRecorder, list]] = []
    reason = "browser closed"
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=headless, args=BROWSER_ARGS)
        context = browser.new_context(ignore_https_errors=True) if ignore_https_errors else browser.new_context()
        try:
            page = context.new_page()
            _attach(context, page, sessions, recording.limits)
            context.on("page", lambda new_page: _attach(context, new_page, sessions, recording.limits))
            page.goto(start_url, wait_until="commit")
            if script:
                runpy.run_path(script)["run"](page)
                page.wait_for_timeout(1_000)
                reason = "script finished"
            while not script:
                if recording.stopped:
                    reason = recording.stopped
                    break
                live = [item for item in context.pages if not item.is_closed()]
                if not live:
                    break
                try:
                    live[0].wait_for_timeout(TICK_MS)
                except PlaywrightError:
                    # Closing the window ends the recording: the wait on the page that closed
                    # fails (TargetClosedError), and the next pass sees which pages are left.
                    # A browser that is gone has no pages left, whether or not each was marked.
                    if not browser.is_connected():
                        break
                    if not live[0].is_closed():
                        raise
                _process(sessions, recording)
                recording.pump(time.monotonic())
        except KeyboardInterrupt:
            reason = "interrupted"
        finally:
            _process(sessions, recording)
            for _session, recorder, _events in sessions:
                for flow in recorder.drain():
                    recording.offer(flow, time.monotonic())
                recording.unfinished += recorder.dropped_unfinished
            for closable in (context, browser):
                try:
                    closable.close()
                except Exception:
                    pass
    return reason


def summary(capture: Mapping[str, Any], recording: Recording, closed: Mapping[str, Any] | None,
            *, complete: bool, reason: str) -> dict[str, Any]:
    state = (closed or {}).get("capture") or recording.uploader.last_capture or {}
    quoted_id = urllib.parse.quote(recording.capture_id, safe="")
    target_id = str(capture.get("target_id") or "")
    target_url = str(capture.get("target_url") or "")
    totals = recording.uploader.totals
    return {
        "capture_id": recording.capture_id,
        "name": capture.get("name"),
        "target_id": target_id,
        "allowed_origins": recording.allowed_origins,
        "state": "closed" if closed else "open",
        "ended": reason,
        "complete": complete and bool(closed),
        "flows": {
            # The server's count: an acknowledged retry reports no new flows of its own.
            "uploaded": int(state.get("flow_count") if state.get("flow_count") is not None else totals.accepted),
            "refused_by_server": totals.refused_out_of_scope + totals.refused_over_limit,
            "dropped_out_of_scope": recording.dropped["out_of_scope"],
            "dropped_assets": recording.dropped["assets"],
            "bodies_dropped": int(state.get("bodies_dropped") or totals.bodies_dropped),
            "unfinished": recording.unfinished,
            "not_uploaded": sum(len(flows) for _seq, flows in recording.uploader.queue),
            "bodies_withheld_too_large": totals.bodies_withheld,
            "too_large": totals.too_large,
        },
        "endpoints": int(state.get("endpoint_count") or len(recording.endpoints)),
        "stopped": recording.stopped,
        # A Scan or Hunt uses a capture once it is closed (the server refuses an open one).
        "next": ({
            "scan": f"shakerscan scan {shlex.quote(target_url)} --collection-selection {recording.capture_id}",
            "hunt": f"shakerscan hunt start --target-id {target_id} --target-kind web --collection-id {recording.capture_id}",
            "read": f"shakerscan api GET '/request-collections/{quoted_id}/requests?since_seq=0'",
        } if closed else {
            "close": f"shakerscan api POST '/request-collections/{quoted_id}/capture-close'",
            "read": f"shakerscan api GET '/request-collections/{quoted_id}/requests?since_seq=0'",
        }),
    }


def render(result: Mapping[str, Any]) -> str:
    flows = result["flows"]
    lines = [
        f"Browser capture {result['name']} ({result['capture_id']}): {result['state']}, ended: {result['ended']}",
        f"  in scope ({', '.join(result['allowed_origins'])}): {flows['uploaded']} requests uploaded, "
        f"{result['endpoints']} endpoints",
        f"  dropped before upload: {flows['dropped_out_of_scope']} out of scope, {flows['dropped_assets']} assets "
        "(--include-assets keeps them)",
    ]
    if flows["refused_by_server"]:
        lines.append(f"  refused by the server: {flows['refused_by_server']} (scope or the capture's limits)")
    if flows["bodies_dropped"]:
        lines.append(f"  {flows['bodies_dropped']} requests kept without bodies: the capture document reached its size limit")
    if flows["unfinished"]:
        lines.append(f"  {flows['unfinished']} requests never finished and were not kept")
    if flows.get("bodies_withheld_too_large"):
        lines.append(f"  {flows['bodies_withheld_too_large']} requests uploaded without bodies: too large for one batch")
    if flows.get("too_large"):
        lines.append(f"  {flows['too_large']} requests NOT uploaded: too large for one batch even without bodies")
    if flows["not_uploaded"] or result["stopped"]:
        lines.append(f"  NOT uploaded: {flows['not_uploaded']} requests (the server did not answer)"
                     + (f"; {result['stopped']}" if result.get("stopped") else ""))
    lines += [
        "  Cookie, authorization and password values stay in the encrypted capture; every view is masked,",
        "  and they never become a credential: Scans and Hunts sign in with the target's credential profiles.",
    ]
    if "scan" in result["next"]:
        lines += [
            "Next:",
            f"  scan:  {result['next']['scan']}",
            f"  hunt:  {result['next']['hunt']}",
            f"  read:  {result['next']['read']}",
        ]
    else:
        lines += [
            "The capture is still open: close it before a Scan or Hunt uses it (the server closes it after",
            "30 idle minutes):",
            f"  close: {result['next']['close']}",
            f"  read:  {result['next']['read']}",
        ]
    return "\n".join(lines)


def _browser_error_message(exc: Exception) -> str:
    text = str(exc).strip()
    lower = text.lower()
    if "err_cert_" in lower or "ssl_protocol_error" in lower:
        return (
            f"browser refused the target's TLS certificate ({text}). "
            "Re-run with --ignore-https-errors to record targets with self-signed or staging certificates."
        )
    if "executable doesn't exist" in lower or "playwright install" in lower:
        python = shlex.quote(sys.executable)
        return f"Chromium is not installed for Playwright ({text}). Run:\n  {python} -m playwright install chromium"
    return f"browser recording failed: {text}"


def cmd_record(args: argparse.Namespace, *, base_url: str, token: str | None) -> int:
    script = args.script
    if script and os.environ.get(TEST_HOOKS_ENV) != "1":
        raise RecordError("--script is a test hook; it needs SHAKERSCAN_RECORD_TEST_HOOKS=1")
    if importlib.util.find_spec("playwright") is None:
        raise RecordError(playwright_missing_message())
    if os.environ.get("SHAKERSCAN_HOMEBREW") == "1":
        ensure_homebrew_chromium()
    remove_stale_profiles()
    tenant = getattr(args, "tenant", None) or os.environ.get("SHAKERSCAN_TENANT") or None
    api = ApiClient(base_url, token, timeout=float(args.timeout or 60.0), tenant=tenant)
    capture = create_capture(api, args.target, args.name)
    progress = None if args.json else sys.stderr.write
    recording = Recording(capture, api, include_assets=args.include_assets, progress=progress)
    start_url = args.start_url or str(capture.get("target_url") or "")
    if not args.json:
        sys.stderr.write(
            f"Recording {', '.join(recording.allowed_origins)} into {capture.get('name')} ({recording.capture_id}).\n"
            "Browse and sign in as you need; close the browser or press Ctrl-C to finish.\n")
    browser_error: Exception | None = None
    ignore_https = bool(getattr(args, "ignore_https_errors", False))
    try:
        kwargs: dict[str, Any] = {"headless": bool(args.headless or script), "script": script}
        if ignore_https:
            kwargs["ignore_https_errors"] = True
        reason = run_browser(recording, start_url, **kwargs)
    except KeyboardInterrupt:
        reason = "interrupted"
    except Exception as exc:
        browser_error = exc
        reason = f"browser error: {exc}"
    complete = recording.finish()
    closed = None
    if complete:
        try:
            closed = close_capture(api, recording.capture_id, recording.dropped)
        except UploadError as exc:
            sys.stderr.write(f"shakerscan: could not close the capture ({_message(exc)}); "
                             "the server closes it after 30 idle minutes\n")
    if browser_error is not None:
        raise RecordError(_browser_error_message(browser_error)) from None
    result = summary(capture, recording, closed, complete=complete, reason=reason)
    sys.stdout.write((json.dumps(result, indent=2, sort_keys=True) if args.json else render(result)) + "\n")
    return 0 if result["complete"] else 1


__all__ = ["ApiClient", "RecordError", "Recording", "add_parser", "cmd_record", "render", "summary"]
