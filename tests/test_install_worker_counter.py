"""The install.shakerscan.com worker counts fetches without changing what it serves.

`install/cloudflare-worker.js` writes one Analytics Engine data point per request (country, client
kind, resolved version, internal/external, outcome). The tests run the worker under Node with a
stubbed upstream `fetch` and stubbed bindings (unit fixtures, not the live endpoint) and check that
the response is byte-for-byte the same with the binding present, absent or failing, that every
return path is counted once, and that no IP address, user agent, cookie or query value is recorded.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORKER = ROOT / "install" / "cloudflare-worker.js"
NODE = shutil.which("node")

# Unit fixture: the upstream bootstrap body the stubbed raw.githubusercontent.com returns.
FIXTURE_BOOTSTRAP = "#!/bin/sh\n# FIXTURE bootstrap\necho install\n"
FIXTURE_VERSION = "2.15.0"
FULL_USER_AGENT = "curl/8.5.0 (x86_64-pc-linux-gnu) libcurl/8.5.0 OpenSSL/3.0.13"
CLIENT_IP = "203.0.113.77"
COOKIE_VALUE = "session-cookie-fixture-value"
QUERY_VALUE = "query-fixture-value"

HARNESS = r"""
import worker, { clientKind } from './worker.mjs'

const BOOTSTRAP = process.env.FIXTURE_BOOTSTRAP
const VERSION = process.env.FIXTURE_VERSION

function upstream(mode) {
  return async (url) => {
    url = String(url)
    if (url.endsWith('/main/install/STABLE_VERSION')) {
      if (mode === 'no-channel') return new Response('gone', { status: 500 })
      return new Response(`${VERSION}\n`, { status: 200 })
    }
    if (url.endsWith(`/v${VERSION}/install/bootstrap.sh`)) {
      if (mode === 'tag-missing' || mode === 'no-bootstrap') return new Response('404', { status: 404 })
      return new Response(BOOTSTRAP, { status: 200 })
    }
    if (url.endsWith('/main/install/bootstrap.sh')) {
      if (mode === 'no-bootstrap') return new Response('down', { status: 503 })
      return new Response(BOOTSTRAP, { status: 200 })
    }
    throw new Error(`unexpected upstream ${url}`)
  }
}

function request(spec) {
  const req = new Request(`https://install.shakerscan.com/${spec.query ? '?token=' + spec.query : ''}`, {
    headers: spec.headers || {},
  })
  if (spec.cf) Object.defineProperty(req, 'cf', { value: spec.cf })
  return req
}

function env(binding) {
  const points = []
  if (binding === 'absent') return { env: {}, points }
  if (binding === 'undefined') return { env: undefined, points }
  if (binding === 'throws') {
    return { env: { INSTALL_EVENTS: { writeDataPoint() { points.push('attempt'); throw new Error('AE down') } } }, points }
  }
  return { env: { INSTALL_EVENTS: { writeDataPoint(point) { points.push(point) } } }, points }
}

const results = []
for (const scenario of JSON.parse(process.env.SCENARIOS)) {
  globalThis.fetch = upstream(scenario.mode)
  const bound = env(scenario.binding)
  let outcome
  try {
    const response = await worker.fetch(request(scenario.request || {}), bound.env)
    outcome = {
      status: response.status,
      headers: Object.fromEntries([...response.headers.entries()].sort()),
      body: await response.text(),
    }
  } catch (error) {
    outcome = { threw: String(error) }
  }
  results.push({ name: scenario.name, response: outcome, points: bound.points })
}
const kinds = Object.fromEntries(
  JSON.parse(process.env.USER_AGENTS).map((ua) => [ua, clientKind(ua === null ? undefined : ua)]),
)
process.stdout.write(JSON.stringify({ results, kinds }))
"""

SCENARIOS = [
    {"name": "ok-recorded", "mode": "ok", "binding": "present",
     "request": {"headers": {"User-Agent": FULL_USER_AGENT, "CF-Connecting-IP": CLIENT_IP,
                             "X-Forwarded-For": CLIENT_IP, "Cookie": f"sid={COOKIE_VALUE}"},
                 "cf": {"country": "DE"}, "query": QUERY_VALUE}},
    {"name": "ok-absent", "mode": "ok", "binding": "absent",
     "request": {"headers": {"User-Agent": FULL_USER_AGENT}}},
    {"name": "ok-no-env", "mode": "ok", "binding": "undefined", "request": {}},
    {"name": "ok-throws", "mode": "ok", "binding": "throws",
     "request": {"headers": {"User-Agent": FULL_USER_AGENT}}},
    {"name": "internal", "mode": "ok", "binding": "present",
     "request": {"headers": {"User-Agent": "Wget/1.21.4", "X-ShakerScan-Internal": "1"}}},
    {"name": "internal-other-value", "mode": "ok", "binding": "present",
     "request": {"headers": {"X-ShakerScan-Internal": "yes"}}},
    {"name": "tag-fallback", "mode": "tag-missing", "binding": "present", "request": {}},
    {"name": "no-channel", "mode": "no-channel", "binding": "present", "request": {}},
    {"name": "no-channel-throws", "mode": "no-channel", "binding": "throws", "request": {}},
    {"name": "no-bootstrap", "mode": "no-bootstrap", "binding": "present", "request": {}},
    {"name": "no-bootstrap-absent", "mode": "no-bootstrap", "binding": "absent", "request": {}},
]

USER_AGENTS = [
    "curl/8.5.0", "Wget/1.21.4", "wget/1.20",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36", "python-requests/2.32", "", None,
]

EXPECTED_OK_HEADERS = {
    "cache-control": "public, max-age=300",
    "content-type": "text/x-shellscript; charset=utf-8",
    "x-content-type-options": "nosniff",
    "x-shakerscan-stable-version": FIXTURE_VERSION,
}


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    if NODE is None:
        if os.environ.get("CI"):
            pytest.fail("node is required in CI to exercise install/cloudflare-worker.js")
        pytest.skip("node is not installed")
    work = tmp_path_factory.mktemp("install-worker")
    shutil.copyfile(WORKER, work / "worker.mjs")
    (work / "harness.mjs").write_text(HARNESS, encoding="utf-8")
    completed = subprocess.run(
        [NODE, str(work / "harness.mjs")],
        cwd=work,
        env={**os.environ, "FIXTURE_BOOTSTRAP": FIXTURE_BOOTSTRAP, "FIXTURE_VERSION": FIXTURE_VERSION,
             "SCENARIOS": json.dumps(SCENARIOS), "USER_AGENTS": json.dumps(USER_AGENTS)},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    data = json.loads(completed.stdout)
    return {item["name"]: item for item in data["results"]}, data["kinds"]


def test_served_bytes_and_headers_do_not_depend_on_the_counter(run):
    results, _ = run
    baseline = results["ok-recorded"]["response"]
    assert baseline == {"status": 200, "headers": EXPECTED_OK_HEADERS, "body": FIXTURE_BOOTSTRAP}
    for name in ("ok-absent", "ok-no-env", "ok-throws", "internal", "tag-fallback"):
        assert results[name]["response"] == baseline, name


def test_failure_responses_do_not_depend_on_the_counter(run):
    results, _ = run
    failure_headers = {
        "cache-control": "no-store",
        "content-type": "text/plain; charset=utf-8",
        "x-content-type-options": "nosniff",
    }
    channel = results["no-channel"]["response"]
    assert channel == {"status": 502, "headers": failure_headers,
                       "body": "Unable to resolve the stable ShakerScan release channel.\n"}
    assert results["no-channel-throws"]["response"] == channel
    bootstrap = results["no-bootstrap"]["response"]
    assert bootstrap == {"status": 502, "headers": failure_headers, "body": "Unable to load ShakerScan installer.\n"}
    assert results["no-bootstrap-absent"]["response"] == bootstrap


def test_a_missing_binding_does_not_throw_or_record(run):
    results, _ = run
    for name in ("ok-absent", "ok-no-env", "no-bootstrap-absent"):
        assert "threw" not in results[name]["response"], name
        assert results[name]["points"] == [], name


def test_a_failing_write_is_attempted_once_and_ignored(run):
    results, _ = run
    assert results["ok-throws"]["points"] == ["attempt"]
    assert results["no-channel-throws"]["points"] == ["attempt"]


def test_each_return_path_records_exactly_one_point_with_the_expected_blobs(run):
    results, _ = run
    expected = {
        "ok-recorded": ["DE", "curl", FIXTURE_VERSION, "external", "ok"],
        "internal": ["XX", "wget", FIXTURE_VERSION, "internal", "ok"],
        "internal-other-value": ["XX", "other", FIXTURE_VERSION, "external", "ok"],
        "tag-fallback": ["XX", "other", FIXTURE_VERSION, "external", "ok"],
        "no-channel": ["XX", "other", "unknown", "external", "error"],
        "no-bootstrap": ["XX", "other", FIXTURE_VERSION, "external", "error"],
    }
    for name, blobs in expected.items():
        points = results[name]["points"]
        assert points == [{"blobs": blobs, "doubles": [1], "indexes": [blobs[2]]}], name


def test_client_kind_mapping(run):
    _, kinds = run
    assert kinds == {
        "curl/8.5.0": "curl",
        "Wget/1.21.4": "wget",
        "wget/1.20": "wget",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36": "browser",
        "python-requests/2.32": "other",
        "": "other",
        "null": "other",
    }


def test_no_ip_user_agent_cookie_or_query_is_recorded(run):
    results, _ = run
    recorded = json.dumps([item["points"] for item in results.values()])
    for value in (CLIENT_IP, FULL_USER_AGENT, "libcurl", "Wget/1.21.4", "Mozilla", COOKIE_VALUE, QUERY_VALUE,
                  "install.shakerscan.com"):
        assert value not in recorded, value
