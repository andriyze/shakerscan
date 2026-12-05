"""Tests for PR #662 Enterprise Hunt & Findings integration improvements:
- POST /hunts seed_advisory_ids (start contract, briefing, lead-board proposals, MCP, CLI)
- Inline known_exploited and briefing_id annotation on /findings rows
- Consistent updated_after delta filtering on /findings and /scans
"""
from __future__ import annotations

from datetime import datetime, timezone
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "api") not in sys.path:
    sys.path.insert(0, str(ROOT / "api"))

from api.exposure.service_intel import BRIEFING_SOURCES
from api.finding_routes.intel import annotate_finding_rows, extract_cve_ids
from api.finding_routes.list_query import FindingFilters
from api.hunt import briefing as hunt_briefing
from api.hunt import seed_advisories
from api.hunt.run_router import HuntStartV2Request
from api.hunt.start_contract import (
    HuntStartContractError,
    hunt_start_public_contract,
    normalize_hunt_start_payload,
)
from api.list_contract import SqlParams
from api.scan_list_filters import scan_list_filters
from scripts import shakerscan_mcp as mcp
from scripts import v2_cli


def _snapshot() -> dict:
    briefing_source = next(iter(BRIEFING_SOURCES))
    records = [
        {
            "advisory_id": "CVE-2025-11111",
            "product": "nginx",
            "severity": "critical",
            "title": "Remote code execution in nginx",
            "known_exploited": {"date_added": "2025-05-01", "ransomware": False},
            "cvss_score": 9.8,
            "checks": [{"kind": "nuclei_template", "id": "CVE-2025-11111"}],
            "briefing": {
                "source": briefing_source,
                "id": "zw-2025-01",
                "published": "2025-05-01",
                "action": "Patch immediately",
            },
        },
        {
            "advisory_id": "CVE-2025-22222222",
            "product": "openssl",
            "severity": "high",
            "title": "Briefed TLS bug",
            "known_exploited": None,
            "cvss_score": 7.5,
            "checks": [],
            "briefing": {
                "source": briefing_source,
                "id": "zw-2025-02",
                "published": "2025-05-02",
                "action": "Review exposure",
            },
        },
    ]
    by_id = {}
    for rec in records:
        by_id.setdefault(rec["advisory_id"], []).append(rec)
    return {
        "status": "available",
        "generated_at": "2025-05-03T00:00:00+00:00",
        "source": "test",
        "advisories": records,
        "_advisories_by_id": by_id,
    }


def _start_payload(**extra):
    return {
        "schema_version": "hunt-start/v2",
        "target_id": "11111111-1111-4111-8111-111111111111",
        "target_kind": "web",
        "budget_profile": "fast",
        "policy": {"active_testing": False},
        **extra,
    }


def test_seed_advisory_ids_start_contract_validation_and_briefing():
    contract = normalize_hunt_start_payload(_start_payload(seed_advisory_ids=["cve-2025-11111"]))
    assert contract.seed_advisory_ids == ("CVE-2025-11111",)
    assert contract.goal == seed_advisories.SEEDED_ADVISORY_DEFAULT_GOAL
    assert contract.public_dict()["seed_advisory_ids"] == ["CVE-2025-11111"]

    # Explicit goal wins over seeded default goal.
    custom = normalize_hunt_start_payload(
        _start_payload(seed_advisory_ids=["CVE-2025-11111"], goal="Custom CVE check"),
    )
    assert custom.goal == "Custom CVE check"

    # Invalid, duplicate, or oversized lists are rejected.
    for bad in (["not-a-cve"], ["CVE-2025-11111", "cve-2025-11111"], [f"CVE-2025-{1000+i}" for i in range(11)]):
        with pytest.raises(HuntStartContractError):
            normalize_hunt_start_payload(_start_payload(seed_advisory_ids=bad))

    # Pydantic model & published contract advertise seed_advisory_ids.
    HuntStartV2Request.model_validate(_start_payload(seed_advisory_ids=["CVE-2025-11111"]))
    published = hunt_start_public_contract()
    assert published["limits"]["seed_advisory_ids"] == seed_advisories.MAX_SEED_ADVISORIES
    assert published["seed_advisories"]["field"] == "seed_advisory_ids"

    # Briefing section & lead proposals include KEV, briefing, checks, and zero authority.
    section = seed_advisories.seed_advisories_section(
        ["CVE-2025-11111", "CVE-2025-99999"],
        snapshot=_snapshot(),
        sources={"curated_briefings": True, "vendor_declared_ranges": False},
    )
    assert section is not None
    assert section["authority_granted"] is False
    assert section["is_proof"] is False
    assert section["count"] == 2
    assert section["items"][0]["in_snapshot"] is True
    assert section["items"][0]["known_exploited"] is True
    assert section["items"][0]["briefed"] is True
    assert section["items"][0]["briefing"]["id"] == "zw-2025-01"
    assert section["items"][0]["checks"] == ["CVE-2025-11111"]
    assert section["items"][1]["in_snapshot"] is False

    proposals = seed_advisories.advisory_seed_proposals(section)
    assert len(proposals) == 2
    assert proposals[0]["confidence"] == 0.55
    assert proposals[0]["endorsement"]["briefed"] is True
    assert proposals[0]["endorsement"]["briefing_id"] == "zw-2025-01"

    briefing = hunt_briefing.static_briefing(
        {"objective": contract.goal, "budget_profile": "fast", "target_kind": "web"},
        {"active_testing": False},
        {"seed_advisories": section},
    )
    assert briefing["seed_advisories"]["count"] == 2


def test_seed_advisory_ids_exposed_in_mcp_and_cli():
    tool = mcp._hunt_start_tool(hunt_start_public_contract())
    assert "seed_advisory_ids" in tool.properties
    assert tool.properties["seed_advisory_ids"]["maxItems"] == 10

    parsed = v2_cli.build_parser().parse_args([
        "--api-url", "http://127.0.0.1:8080", "hunt", "start",
        "--target-id", "11111111-1111-4111-8111-111111111111",
        "--target-kind", "web",
        "--seed-advisory", "CVE-2025-11111",
        "--seed-advisory", "CVE-2025-11111",
    ])
    payload = v2_cli._hunt_start_payload(
        parsed,
        {"schema_version": "hunt-start/v2", "target_kinds": ["web"],
         "budget_profiles": {"balanced": {}}, "budget_dimensions": []},
    )
    assert payload["seed_advisory_ids"] == ["CVE-2025-11111"]


def test_inline_finding_intel_annotation_and_opt_in():
    rows = [
        {"id": "f1", "title": "Exploitable nginx CVE-2025-11111 detected", "fingerprint": "fp1"},
        {"id": "f2", "title": "OpenSSL TLS bug", "fingerprint": "nuclei:CVE-2025-22222222"},
        {"id": "f3", "title": "Reflected XSS in search", "fingerprint": "xss:1"},
    ]
    assert extract_cve_ids(rows[0]) == ["CVE-2025-11111"]
    assert extract_cve_ids(rows[1]) == ["CVE-2025-22222222"]
    assert extract_cve_ids(rows[2]) == []

    # With curated_briefings enabled: both KEV and briefing_id appear.
    enabled_rows = [dict(r) for r in rows]
    annotate_finding_rows(
        enabled_rows,
        sources={"curated_briefings": True},
        snapshot=_snapshot(),
    )
    assert enabled_rows[0]["known_exploited"] is True
    assert enabled_rows[0]["briefing_id"] == "zw-2025-01"
    assert enabled_rows[1]["known_exploited"] is False
    assert enabled_rows[1]["briefing_id"] == "zw-2025-02"
    assert enabled_rows[2]["known_exploited"] is False
    assert enabled_rows[2]["briefing_id"] is None

    # With curated_briefings disabled: KEV stays visible, briefing_id is withheld.
    disabled_rows = [dict(r) for r in rows]
    annotate_finding_rows(
        disabled_rows,
        sources={"curated_briefings": False},
        snapshot=_snapshot(),
    )
    assert disabled_rows[0]["known_exploited"] is True
    assert disabled_rows[0]["briefing_id"] is None

    # list/v1 fields= projection: only populates selected fields.
    projected = [{"id": "f1", "title": "CVE-2025-11111"}]
    annotate_finding_rows(
        projected,
        sources={"curated_briefings": True},
        snapshot=_snapshot(),
        only_present_fields=True,
    )
    assert "known_exploited" not in projected[0]
    assert "briefing_id" not in projected[0]


def test_updated_after_filter_on_findings_and_scans():
    ts = datetime(2025, 5, 1, 12, 0, 0)
    params = SqlParams()
    clauses = FindingFilters(updated_after=ts).clauses(params)
    assert any("COALESCE(f.updated_at, f.last_seen_at, f.created_at) >=" in c for c in clauses)
    assert params.values[-1].tzinfo == timezone.utc

    sql, values = scan_list_filters(updated_after=ts)
    assert "COALESCE(s.updated_at, s.created_at) >= $1" in sql
    assert values == [datetime(2025, 5, 1, 12, 0, 0, tzinfo=timezone.utc)]


def test_default_snapshot_loader_unpacks_service_intelligence_tuple():
    # Regression: load_service_intelligence() returns (snapshot, matcher); callers with
    # snapshot=None must unpack the tuple rather than passing it to lookup_advisory.
    section = seed_advisories.seed_advisories_section(
        ["CVE-2025-55182"], sources={"curated_briefings": True},
    )
    assert section is not None
    assert section["present"] is True
    assert section["items"][0]["cve_id"] == "CVE-2025-55182"

    rows = [{"id": "f1", "title": "React2Shell CVE-2025-55182"}]
    annotate_finding_rows(rows, sources={"curated_briefings": True})
    assert "known_exploited" in rows[0]
    assert "briefing_id" in rows[0]
