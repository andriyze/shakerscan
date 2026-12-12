"""Regression tests for Nuclei double-slash URL normalization, replay backoff/WAF probing, and JWT budget floor."""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
API_DIR = REPO_ROOT / "api"
if str(API_DIR) not in sys.path:
    sys.path.insert(0, str(API_DIR))


def test_tmpl_nuclei_strips_trailing_slash_on_root_and_dir_urls():
    import agent_tools

    args_root = agent_tools._tmpl_nuclei("http://10.10.10.100:8000/", {"severity": "high"})
    assert args_root[0] == "-target"
    assert args_root[1] == "http://10.10.10.100:8000"

    args_dir = agent_tools._tmpl_nuclei("https://example.test/app/", {"severity": "high"})
    assert args_dir[1] == "https://example.test/app"

    # Query URLs remain untouched.
    args_query = agent_tools._tmpl_nuclei("https://example.test/search/?q=1", {"severity": "high"})
    assert args_query[1] == "https://example.test/search/?q=1"


def test_scanner_nuclei_normalize_targets_strips_root_trailing_slash():
    from scanner.scanner_tools.nuclei import _normalize_targets

    out = _normalize_targets("http://10.10.10.100:8000/", ["http://10.10.10.100:8000/", "/api/"])
    assert out == ["http://10.10.10.100:8000", "http://10.10.10.100:8000/api"]


def test_first_ban_confirmation_probe_detects_waf_ban_without_false_positive():
    from runtime.target_backoff import FIRST_BAN_PROBE_STREAK, TargetBackoff

    async def scenario(probe_status: int):
        clock = [100.0]
        backoff = TargetBackoff(clock=lambda: clock[0], live=False)
        origin = "http://waf.example.test"
        # First observe a served anonymous GET /
        backoff.observe(origin, 200, {}, {"method": "GET", "target": "/"})
        probes = []

        async def prober(target: str):
            probes.append(target)
            return (probe_status, {})

        backoff.register_prober(origin, prober)
        for i in range(FIRST_BAN_PROBE_STREAK):
            backoff.observe(origin, 403, {}, {"method": "GET", "target": f"/probe-{i}"})
        await asyncio.sleep(0.05)
        return probes, backoff.remaining(origin)

    # Probe returns 403 -> ban confirmed and held immediately.
    probes_ban, rem_ban = asyncio.run(scenario(403))
    assert probes_ban == ["/"]
    assert rem_ban > 0

    # Probe returns 200 -> normal protected paths, ZERO pause!
    probes_ok, rem_ok = asyncio.run(scenario(200))
    assert probes_ok == ["/"]
    assert rem_ok == 0.0


def test_pinned_replay_transport_respects_active_target_backoff():
    from runtime import pinned_http_replay
    from runtime.models import TargetBinding
    from runtime.target_backoff import BACKOFF as TARGET_BACKOFF
    from scanner.scanner_tools.request_replay import ReplayRequest

    origin = "http://held-replay.example.test:8080"
    TARGET_BACKOFF.reset()
    try:
        TARGET_BACKOFF.observe(origin, 429, {b"retry-after": b"60"}, {"method": "GET", "target": "/a"})
        transport = pinned_http_replay.PinnedAiohttpReplayTransport()
        req = ReplayRequest(
            request_id="req-1",
            ordinal=1,
            name="held-check",
            folder="",
            method="GET",
            url=f"{origin}/b",
            headers=(),
            body=b"",
            body_mode="none",
            auth_type="none",
            has_sensitive_material=False,
        )
        binding = TargetBinding(
            target_id="00000000-0000-0000-0000-000000000001",
            target_kind="web",
            canonical_host="held-replay.example.test",
            allowed_origins=(origin,),
            allowed_addresses=("192.0.2.10",),
        )
        res = asyncio.run(transport.send(req, target=binding, timeout_seconds=5.0, follow_redirects=False))
        assert res.status_code is None
        assert res.error_code == "origin_held"
    finally:
        TARGET_BACKOFF.reset()
