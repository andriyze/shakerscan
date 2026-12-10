"""Regression tests for large-estate scale optimizations and filter fixes (PR 1)."""
from __future__ import annotations

import importlib
import sys
from pathlib import Path

_API_DIR = str(Path(__file__).resolve().parents[1] / "api")
if _API_DIR not in sys.path:
    sys.path.insert(0, _API_DIR)


def _load(module: str):
    try:
        return importlib.import_module(module)
    except ModuleNotFoundError:
        return importlib.import_module(f"api.{module}")


def test_finding_filters_emit_severity_rank_when_ranked():
    FindingFilters = _load("finding_routes.list_query").FindingFilters
    SqlParams = _load("list_contract").SqlParams

    params_single = SqlParams()
    clauses_single = FindingFilters(severities=["high"]).clauses(params_single, ranked=True)
    assert any("f.severity_rank =" in c for c in clauses_single)
    assert 4 in params_single.values

    params_multi = SqlParams()
    clauses_multi = FindingFilters(severities=["critical", "low"]).clauses(params_multi, ranked=True)
    assert any("f.severity_rank = ANY(" in c for c in clauses_multi)
    assert [2, 5] in params_multi.values

    params_unranked = SqlParams()
    clauses_unranked = FindingFilters(severities=["high"]).clauses(params_unranked, ranked=False)
    assert not any("severity_rank" in c for c in clauses_unranked)


def test_candidate_filters_supports_server_side_search():
    candidate_filters = _load("investigation_routes.list_query").candidate_filters
    SqlParams = _load("list_contract").SqlParams

    params = SqlParams()
    clauses = candidate_filters(
        plane="web", target_id=None, device_target_id=None, status=None,
        params=params, search="  sqli  ",
    )
    joined = " AND ".join(clauses)
    assert "c.title ILIKE" in joined
    assert "c.canonical_locus::text ILIKE" in joined
    assert "FROM targets WHERE url ILIKE" in joined
    assert "%sqli%" in params.values

    # Wildcard characters % and _ must be escaped so literal matches don't turn into full scans.
    p_wild = SqlParams()
    c_wild = candidate_filters(
        plane="web", target_id=None, device_target_id=None, status=None,
        params=p_wild, search="100%_test",
    )
    assert "%100\\%\\_test%" in p_wild.values
    assert "ESCAPE '\\'" in " AND ".join(c_wild)


def test_target_asset_locator_guards_inet_cast_for_hostnames():
    TARGET_ASSET_LOCATOR_SQL = _load("targets.asset_schema").TARGET_ASSET_LOCATOR_SQL

    assert "IF position(':' in locator) > 0 OR locator ~ '^[0-9][0-9a-fx.]+$' THEN" in TARGET_ASSET_LOCATOR_SQL
    assert "RETURN host(locator::inet);" in TARGET_ASSET_LOCATOR_SQL


def test_loop_scale_indexes_include_estate_indexes_without_duplicates():
    LOOP_SCALE_INDEXES = _load("runtime.loop_scale_indexes").LOOP_SCALE_INDEXES

    names = [name for name, _table, _definition in LOOP_SCALE_INDEXES]
    assert len(names) == len(set(names)), "duplicate index names in LOOP_SCALE_INDEXES"
    expected = {
        "idx_findings_status_severity_keyset",
        "idx_findings_target_status_severity_keyset",
        "idx_findings_cvss_keyset",
        "idx_findings_status_severity_first_seen",
        "idx_findings_status_severity_last_seen",
        "idx_findings_research_driven_by",
        "idx_targets_active_last_scanned",
        "idx_target_inventory_groups_domain",
        "idx_approval_receipts_standing_auth",
        "idx_hunt_runs_created_id",
        "idx_hunt_runs_handoff_id",
        "idx_refuter_reviews_created_at",
        "idx_investigation_candidates_open_plane_target",
        "idx_target_endpoints_auth_blocked",
        "idx_device_services_open_first_seen",
        "idx_scans_verify_templates",
        "idx_scans_model_intake_completed",
        "idx_exposure_target_facts_stale",
    }
    assert expected <= set(names)


def test_refuter_query_avoids_full_row_bloat():
    _REFUTER_FINDING_COLUMNS = _load("arsenal_routes.router")._REFUTER_FINDING_COLUMNS

    assert "cwe" in _REFUTER_FINDING_COLUMNS
    assert "LEFT(request, 256) AS request" in _REFUTER_FINDING_COLUMNS
    for heavy in ("response", "description", "remediation"):
        assert heavy not in _REFUTER_FINDING_COLUMNS
