"""shakerscan_asm reads one CVE, its evaluation across targets and one target's whole exposure.
Unit fixtures: the engine's answers are scripted per route, and every request is recorded."""

from __future__ import annotations

import importlib.util
import sys
import urllib.parse
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("shakerscan_mcp_exposure_advisories", ROOT / "scripts" / "shakerscan_mcp.py")
mcp = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = mcp
SPEC.loader.exec_module(mcp)

TARGET = "11111111-1111-4111-8111-111111111111"
SCAN = "33333333-3333-4333-8333-333333333333"
LISTENER = {"service_id": "s1", "transport": "tcp", "port": 22, "address": "192.0.2.1", "status": "affected",
            "unresolved_reason": None, "matching_range": {"version_end_including": "9.8"},
            "component": {"product": "OpenSSH", "version": "8.9"}, "observation": {"kind": "scan", "scan_id": SCAN},
            "identity_stale": False, "noise": "x" * 100}


def advisory(n, status):
    return {"id": f"CVE-2026-{n:04d}", "status": status, "severity": "high", "matching_range": {"version_end_excluding": "9"},
            "component": {"product": "OpenSSH", "version": "8.9"}, "title": "long text " * 30}


class Engine(mcp.ArsenalClient):
    def __init__(self):
        super().__init__("http://127.0.0.1:8080")
        self.calls = []

    def request_json(self, method, path, payload=None):
        parts = urllib.parse.urlsplit(path)
        self.calls.append((method, parts.path, dict(urllib.parse.parse_qsl(parts.query))))
        if parts.path == "/exposure/services":
            return {"advisory": {"id": "CVE-2024-6387", "in_snapshot": True, "evaluated": True},
                    "targets": [{"id": TARGET, "kind": "device", "label": "edge", "locator": "192.0.2.1", "observed": True,
                                 "services": [{"evidence": ["large"] * 100}],
                                 "advisory_evaluation": {"status_counts": {"affected": 1}, "listeners": [LISTENER]}},
                                {"id": "t2", "kind": "web", "observed": False,
                                 "advisory_evaluation": {"status_counts": {"affected": 0}, "listeners": []}}],
                    "total_targets": 2, "limit": 10, "offset": 0, "has_more": False}
        if parts.path == f"/exposure/targets/{TARGET}":
            rows = [advisory(n, "affected") for n in range(30)] + [advisory(n, "not_affected") for n in range(100, 200)]
            return {"targets": [{"id": TARGET, "kind": "device", "observed": True, "services": [
                {"id": "s1", "transport": "tcp", "port": 22, "product": "OpenSSH", "version": "8.9",
                 "components": [{"id": "c1", "product": "OpenSSH", "version": "8.9", "version_status": "reported",
                                 "claims": {"big": "x"}}],
                 "advisories": {"status_counts": {"affected": 30, "not_affected": 100, "unresolved": 0},
                                "withheld": {"vendor_declared_ranges": 0}, "advisories": rows}}]}]}
        return {"id": "CVE-2024-6387", "in_snapshot": True, "records": []}


def call(engine, **arguments):
    return engine.call_tool("shakerscan_asm", arguments)["structuredContent"]


def test_cve_lookup_and_per_cve_evaluation_are_reads_of_the_new_routes():
    engine = Engine()
    lookup = call(engine, action="advisory", advisory_id="CVE-2024-6387")
    assert engine.calls[-1][:2] == ("GET", "/exposure/advisories/CVE-2024-6387")
    assert lookup["untrusted_data"]["advisory"]["in_snapshot"] is True
    page = call(engine, action="exposure_services", advisory_id="CVE-2024-6387", scan_id=SCAN, target_id=TARGET)
    assert engine.calls[-1][1] == "/exposure/services"
    assert engine.calls[-1][2] == {"advisory_id": "CVE-2024-6387", "scan_id": SCAN, "target_id": TARGET, "limit": "20"}
    view = page["untrusted_data"]["exposure_services"]
    assert view["advisory"]["evaluated"] is True and view["total_targets"] == 2
    first, second = view["targets"]
    assert first["listeners"][0]["status"] == "affected" and "noise" not in first["listeners"][0]
    assert "services" not in first and second["observed"] is False and second["listeners"] == []
    assert all(method == "GET" for method, _, _ in engine.calls)


def test_target_exposure_pages_every_advisory_row():
    engine = Engine()
    first = call(engine, action="exposure_target", target_id=TARGET, limit=100)["untrusted_data"]["exposure_target"]
    assert engine.calls[-1][:2] == ("GET", f"/exposure/targets/{TARGET}")
    assert first["advisories_total"] == 130 and len(first["advisories"]) == 100 and first["next_offset"] == 100
    assert first["listeners"][0]["components"] == [{"id": "c1", "role": None, "base_path": None, "product": "OpenSSH",
                                                    "product_status": None, "version": "8.9",
                                                    "version_status": "reported", "distribution": None}]
    assert first["advisories"][0]["product"] == "OpenSSH" and "title" not in first["advisories"][0]
    rest = call(engine, action="exposure_target", target_id=TARGET, limit=100, offset=100)["untrusted_data"]["exposure_target"]
    assert len(rest["advisories"]) == 30 and rest["next_offset"] is None
    assert [row["status"] for row in first["advisories"][:31]] == ["affected"] * 30 + ["not_affected"]


def test_target_exposure_puts_affected_rows_from_every_listener_on_the_first_page():
    engine = Engine()
    body = {"targets": [{"id": TARGET, "kind": "device", "observed": True, "services": [
        {"id": "s1", "port": 22, "advisories": {"advisories": [advisory(n, "not_affected") for n in range(25)]}},
        {"id": "s2", "port": 80, "advisories": {"advisories": [
            advisory(900, "unresolved"), {**advisory(901, "affected"), "cvss_score": 5.0},
            {**advisory(902, "affected"), "cvss_score": 9.8}, {**advisory(903, "affected"), "known_exploited": True}]}}]}]}
    engine.request_json = lambda method, path, payload=None: body
    first = call(engine, action="exposure_target", target_id=TARGET, limit=5)["untrusted_data"]["exposure_target"]
    assert [row["id"] for row in first["advisories"][:4]] == [
        "CVE-2026-0903", "CVE-2026-0902", "CVE-2026-0901", "CVE-2026-0900"]
    assert first["advisories"][3]["status"] == "unresolved" and first["advisories"][4]["status"] == "not_affected"
    assert all(row["service_id"] == "s2" for row in first["advisories"][:4])
    assert first["advisories_total"] == 29 and first["next_offset"] == 5


@pytest.mark.parametrize("arguments", [
    {"action": "advisory"},
    {"action": "advisory", "advisory_id": "cve-2024-6387"},
    {"action": "advisory", "advisory_id": "CVE-2024-6387/../x"},
    {"action": "exposure_target"},
    {"action": "exposure_target", "target_id": TARGET, "advisory_id": "CVE-2024-6387"},
    {"action": "exposure_services", "advisory_id": "CVE-2024-6387", "scan_id": "not-a-uuid"},
    {"action": "exposure_target", "target_id": TARGET, "scan_id": SCAN},
])
def test_arguments_are_validated_before_any_request(arguments):
    engine = Engine()
    with pytest.raises(mcp.MCPError):
        engine.call_tool("shakerscan_asm", arguments)
    assert engine.calls == []


def test_the_new_reads_are_not_person_decisions():
    sys.path.insert(0, str(ROOT / "scripts"))
    import person_decision_routes as person
    for path in ("/exposure/advisories/CVE-2024-6387", f"/exposure/targets/{TARGET}",
                 f"/exposure/services?advisory_id=CVE-2024-6387&scan_id={SCAN}"):
        assert person.refusal("GET", path, None) is None


def _warming(engine, ranking):
    page = engine.request_json

    def answer(method, path, payload=None):
        body = page(method, path, payload)
        if urllib.parse.urlsplit(path).path == "/exposure/services":
            body = {**body, "ranking": ranking, "total_kind": "at_least"}
        return body
    engine.request_json = answer


@pytest.mark.parametrize("arguments", [
    {"action": "exposure_services", "advisory_id": "CVE-2024-6387", "advisory_status": ["affected"]},
    {"action": "exposure_services", "sort": "risk"},
    {"action": "exposure_services", "intel": ["kev"], "offset": 25},
])
def test_exposure_services_passes_a_warming_ranking_through_with_a_retry_hint(arguments):
    """A ranked read the engine has not finished ranking is partial: the MCP answer says so outside
    the quoted data and keeps ``ranking``/``total_kind`` in it, the per-CVE view included."""
    engine = Engine()
    _warming(engine, {"state": "warming", "ranked": 40, "total": 6000})
    page = call(engine, **arguments)
    assert page["ranking"] == {"state": "warming", "ranked": 40, "total": 6000}
    assert "partial" in page["hint"].lower() and "repeat" in page["hint"].lower()
    view = page["untrusted_data"]["exposure_services"]
    assert view["ranking"] == {"state": "warming", "ranked": 40, "total": 6000}
    assert view["total_kind"] == "at_least"


def test_exposure_services_complete_ranking_has_no_hint_and_odd_values_stay_quoted():
    engine = Engine()
    _warming(engine, {"state": "complete", "ranked": 2, "total": 2})
    page = call(engine, action="exposure_services", sort="risk")
    assert page["ranking"] == {"state": "complete", "ranked": 2, "total": 2} and "hint" not in page
    engine = Engine()
    _warming(engine, {"state": "warming", "ranked": "many", "total": True, "note": "x" * 50})
    page = call(engine, action="exposure_services", sort="risk")
    assert page["ranking"] == {"state": "warming"} and "hint" in page
    engine = Engine()  # an engine without ``ranking`` (before 2.19.1): nothing added
    page = call(engine, action="exposure_services", advisory_id="CVE-2024-6387")
    assert "ranking" not in page and "hint" not in page and "ranking" not in page["untrusted_data"]["exposure_services"]
