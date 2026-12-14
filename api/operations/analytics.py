"""Estate-wide priority analytics summary (cohort-scoped, archived-target-excluded, bounded)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

try:
    from api_utils import _iso_or_none
    from finding_routes.intel import annotate_finding_rows_async
    from finding_routes.list_query import PROOF_STATE_FILTER_SQL, VERIFIED_FILTER_SQL, without_jit
    from hunt.coverage_evidence import executed_action_sql
    from list_contract import SqlParams
    from scan.assessment_columns import assessment_sql
    from scan.scoring import ASSURANCE_BANDS
    from target_cohort_sql import (
        CLASSIFIER_VERSION, cohort_filter_sql, cohort_sql, fill_url_classes, url_hash_sql, view_cohorts,
    )
except ModuleNotFoundError:
    from ..api_utils import _iso_or_none
    from ..finding_routes.intel import annotate_finding_rows_async
    from ..finding_routes.list_query import PROOF_STATE_FILTER_SQL, VERIFIED_FILTER_SQL, without_jit
    from ..hunt.coverage_evidence import executed_action_sql
    from ..list_contract import SqlParams
    from ..scan.assessment_columns import assessment_sql
    from ..scan.scoring import ASSURANCE_BANDS
    from ..target_cohort_sql import (
        CLASSIFIER_VERSION, cohort_filter_sql, cohort_sql, fill_url_classes, url_hash_sql, view_cohorts,
    )


def _build_assurance_band_sql() -> str:
    clauses = "\n".join(
        f"    WHEN s.assurance_score >= {threshold} THEN '{band}'"
        for threshold, band in ASSURANCE_BANDS
        if threshold > 0
    )
    return f"CASE\n    WHEN s.assurance_score IS NULL THEN 'none'\n{clauses}\n    ELSE 'none'\nEND"


_ASSURANCE_BAND_SQL = _build_assurance_band_sql()

_PROOF_SQL = PROOF_STATE_FILTER_SQL


def _scoped_targets_cte(cohort: str, params: SqlParams) -> str:
    """Lightweight CTE yielding active non-model-intake targets in ``cohort`` without exposure joins."""
    cohorts = view_cohorts(cohort)
    cohort_clause = f" AND ({cohort_filter_sql('t', cohorts, params)})" if cohorts else ""
    return f"""
        scoped_targets AS MATERIALIZED (
            SELECT
                t.id,
                t.asset_owner_id,
                t.url,
                t.name,
                t.root_domain,
                t.last_scanned_at,
                t.total_scans
            FROM targets t
            WHERE t.is_active = true
              AND COALESCE(t.discovery_source, 'manual') <> 'model-intake'
              {cohort_clause}
        )
    """


def _active_target_cte(cohort: str, params: SqlParams) -> str:
    """CTE yielding active non-model-intake targets in ``cohort`` with resolved exposure/cohort."""
    cohorts = view_cohorts(cohort)
    cohort_clause = f" AND ({cohort_filter_sql('t', cohorts, params)})" if cohorts else ""
    version_ref = params.add(CLASSIFIER_VERSION)
    resolved_cohort_expr = cohort_sql(
        "t.metadata_json",
        "COALESCE(tuc.exposure_class = 'internal', false)",
    )
    # LATERAL primary-key lookup into target_url_classes prevents PostgreSQL from ever
    # planning a Cartesian Nested Loop over stale row estimates on target_url_classes.
    return f"""
        scoped_targets AS MATERIALIZED (
            SELECT
                t.id,
                t.asset_owner_id,
                t.url,
                t.name,
                t.root_domain,
                t.last_scanned_at,
                t.total_scans,
                COALESCE(etf.cohort, {resolved_cohort_expr}) AS cohort,
                COALESCE(etf.exposure_class, tuc.exposure_class, 'unknown') AS exposure_class
            FROM targets t
            LEFT JOIN exposure_target_facts etf ON etf.target_id = t.id
            LEFT JOIN LATERAL (
                SELECT tuc_inner.exposure_class
                FROM target_url_classes tuc_inner
                WHERE tuc_inner.url_hash = {url_hash_sql('t.url')}
                  AND tuc_inner.classifier_version = {version_ref}
                LIMIT 1
            ) tuc ON true
            WHERE t.is_active = true
              AND COALESCE(t.discovery_source, 'manual') <> 'model-intake'
              {cohort_clause}
        )
    """


TOP_PRIORITY_LIMIT = 12
SYSTEMIC_LIMIT = 10
# A systemic issue's key: the trimmed lower-cased title, compared byte-wise (grouping by it under a
# linguistic collation sorted every active finding's title).
_TITLE_KEY_SQL = 'lower(btrim(f.title)) COLLATE "C"'

# The priority order after "verified first" (the proof key is applied by reading verified rows first).
_TOP_ORDER_SQL = """
            f.severity_rank DESC,
            (COALESCE(f.resurfaced_count, 0) > 0) DESC,
            (st.exposure_class = 'public') DESC,
            (st.cohort = 'production') DESC,
            COALESCE(f.last_seen_at, f.first_seen_at, f.created_at) DESC NULLS LAST,
            f.id DESC"""


async def _fetch_top_rows(conn: Any, cohort: str) -> list[Any]:
    """The top ``TOP_PRIORITY_LIMIT`` active findings in ``cohort``: verified first, then priority.

    Verified rows are read from the proof candidates alone (idx_findings_proof_candidates). When
    fewer than the limit are verified, every verified row is known, so the first ``limit`` rows of
    the priority order (no proof key) hold at least the missing number of unverified rows once the
    verified ones are dropped; the proof projection then runs on those rows only.
    """
    base_columns = """
            f.id, f.title, f.severity, f.severity_rank, f.cwe, f.owasp,
            f.url, f.source, f.tool, f.hunt_run_id,
            COALESCE(f.resurfaced_count, 0) AS resurfaced_count,
            f.first_seen_at, f.last_seen_at, f.last_verification_verdict,
            st.id AS target_id, st.url AS target_url, st.name AS target_name,
            st.root_domain, st.cohort, st.exposure_class"""
    cve_hint_expr = """LEFT(CONCAT_WS(' ',
                NULLIF(f.evidence->>'cve', ''), NULLIF(f.evidence->>'cve_id', ''),
                NULLIF(f.evidence->>'advisory_id', ''), NULLIF(f.evidence->>'template_id', ''),
                NULLIF(f.title, ''), NULLIF(f.fingerprint, '')
            ), 512) AS _intel_cve_hint"""
    params = SqlParams()
    cte = _active_target_cte(cohort, params)
    verified = await conn.fetch(
        f"""
        WITH {cte},
        vpage AS MATERIALIZED (
            SELECT {base_columns}, f.fingerprint, f.evidence, f.created_at
            FROM findings f
            JOIN scoped_targets st ON st.id = f.target_id
            WHERE f.status = 'active' AND {VERIFIED_FILTER_SQL}
            ORDER BY {_TOP_ORDER_SQL}
            LIMIT {TOP_PRIORITY_LIMIT}
        )
        SELECT f.*, {cve_hint_expr}, {_PROOF_SQL} AS proof_state
        FROM vpage f
        ORDER BY {_TOP_ORDER_SQL.replace("st.", "f.")}
        """,
        *params.values,
    )
    if len(verified) >= TOP_PRIORITY_LIMIT:
        return list(verified)
    params = SqlParams()
    cte = _active_target_cte(cohort, params)
    page = await conn.fetch(
        f"""
        WITH {cte},
        page AS MATERIALIZED (
            SELECT {base_columns}, f.fingerprint, f.evidence, f.created_at
            FROM findings f
            JOIN scoped_targets st ON st.id = f.target_id
            WHERE f.status = 'active'
            ORDER BY {_TOP_ORDER_SQL}
            LIMIT {TOP_PRIORITY_LIMIT}
        )
        SELECT f.*, {cve_hint_expr}, {_PROOF_SQL} AS proof_state, ({VERIFIED_FILTER_SQL}) AS _verified
        FROM page f
        ORDER BY {_TOP_ORDER_SQL.replace("st.", "f.")}
        """,
        *params.values,
    )
    verified_ids = {row["id"] for row in verified}
    rest = [row for row in page if not row["_verified"] and row["id"] not in verified_ids]
    return [*verified, *rest][:TOP_PRIORITY_LIMIT]


async def build_estate_analytics(
    conn: Any,
    *,
    cohort: str = "operational",
    window_days: int = 30,
) -> dict[str, Any]:
    """Compute a bounded estate analytics snapshot for ``cohort`` over ``window_days``.

    Not sub-200ms at scale. Measured on PostgreSQL 18 limited to 2 CPUs with a synthetic estate of
    6,000 active targets and 210,000 active findings (median of 7 runs): the whole snapshot takes
    about 0.47 s for cohort ``all`` and 0.72 s for ``operational`` (2.5 s and 0.92 s before the
    top-priority and systemic reads were bounded); of that, the top-priority read is about 70 ms
    and the systemic grouping 0.3-0.36 s. The API caches the snapshot per cohort and window
    (operations/router.py ``_ANALYTICS_CACHE``).
    """
    bounded_days = max(7, min(int(window_days or 30), 90))
    now = datetime.now(timezone.utc)
    # Use the same UTC calendar days for the Hunt total and the daily series.
    today_utc = now.replace(hour=0, minute=0, second=0, microsecond=0)
    trend_since = today_utc - timedelta(days=bounded_days - 1)

    await fill_url_classes(conn)

    # 1. Top priority active broken findings (verified first, then severity, resurfaced, public, prod, recency),
    # in two bounded reads rather than one sort keyed on the proof projection of every active row.
    async with without_jit(conn):
        top_rows = await _fetch_top_rows(conn, cohort)
    top_items = [
        {
            "id": str(row["id"]),
            "title": row["title"],
            "severity": row["severity"],
            "proof_state": row["proof_state"],
            "cwe": row["cwe"],
            "owasp": row["owasp"],
            "url": row["url"],
            "source": row["source"],
            "tool": row["tool"],
            "hunt_run_id": str(row["hunt_run_id"]) if row["hunt_run_id"] else None,
            "resurfaced_count": int(row["resurfaced_count"] or 0),
            "first_seen_at": _iso_or_none(row["first_seen_at"]),
            "last_seen_at": _iso_or_none(row["last_seen_at"]),
            "last_verification_verdict": row["last_verification_verdict"],
            "target_id": str(row["target_id"]),
            "target_url": row["target_url"],
            "target_name": row["target_name"],
            "root_domain": row["root_domain"],
            "cohort": row["cohort"],
            "exposure_class": row["exposure_class"],
            "_intel_cve_hint": row["_intel_cve_hint"],
        }
        for row in top_rows
    ]
    if top_items:
        hints = [item.get("_intel_cve_hint") for item in top_items]
        await annotate_finding_rows_async(top_items, hints=hints)
    for item in top_items:
        item.pop("_intel_cve_hint", None)
        item["known_exploited"] = bool(item.get("known_exploited"))

    # 2. Systemic cross-target issues (grouped by normalized title). Ranked from narrow
    # (title, target) counts grouped in byte order; the proof projection runs on the proof
    # candidates only; titles, classification and sample targets are read for the ten groups
    # returned.
    p_sys = SqlParams()
    cte_sys = _scoped_targets_cte(cohort, p_sys)
    async with without_jit(conn):
        sys_rows = await conn.fetch(
        f"""
        WITH {cte_sys},
        pairs AS (
            SELECT {_TITLE_KEY_SQL} AS title_key, f.target_id,
                   count(*) AS finding_count, max(f.severity_rank) AS max_severity_rank
            FROM findings f
            WHERE f.status = 'active' AND f.target_id IN (SELECT id FROM scoped_targets)
            GROUP BY 1, 2
        ),
        verified AS (
            SELECT {_TITLE_KEY_SQL} AS title_key, count(*) AS verified_count
            FROM findings f
            WHERE f.status = 'active' AND f.target_id IN (SELECT id FROM scoped_targets)
              AND {VERIFIED_FILTER_SQL}
            GROUP BY 1
        ),
        ranked AS (
            SELECT g.*, COALESCE(v.verified_count, 0)::int AS verified_count
            FROM (
                SELECT title_key, max(max_severity_rank) AS max_severity_rank,
                       sum(finding_count)::int AS finding_count, count(*)::int AS affected_targets
                FROM pairs
                GROUP BY title_key
            ) g
            LEFT JOIN verified v ON v.title_key = g.title_key
            ORDER BY verified_count DESC, g.max_severity_rank DESC, g.affected_targets DESC,
                     g.finding_count DESC, g.title_key
            LIMIT {SYSTEMIC_LIMIT}
        ),
        details AS (
            SELECT {_TITLE_KEY_SQL} AS title_key,
                   min(f.title) AS title,
                   max(NULLIF(f.cwe, '')) AS cwe,
                   max(NULLIF(f.owasp, '')) AS owasp,
                   (array_agg(DISTINCT st.url ORDER BY st.url))[1:3] AS sample_targets
            FROM findings f
            JOIN scoped_targets st ON st.id = f.target_id
            WHERE f.status = 'active' AND {_TITLE_KEY_SQL} IN (SELECT title_key FROM ranked)
            GROUP BY 1
        )
        SELECT r.*, d.title, d.cwe, d.owasp, d.sample_targets
        FROM ranked r
        JOIN details d ON d.title_key = r.title_key
        ORDER BY r.verified_count DESC, r.max_severity_rank DESC, r.affected_targets DESC,
                 r.finding_count DESC, r.title_key
        """,
        *p_sys.values,
        )
    rank_to_sev = {5: "critical", 4: "high", 3: "medium", 2: "low", 1: "info"}
    systemic_issues = [
        {
            "title": row["title"],
            "title_key": row["title_key"],
            "cwe": row["cwe"],
            "owasp": row["owasp"],
            "severity": rank_to_sev.get(int(row["max_severity_rank"] or 1), "info"),
            "finding_count": int(row["finding_count"] or 0),
            "verified_count": int(row["verified_count"] or 0),
            "affected_targets": int(row["affected_targets"] or 0),
            "sample_targets": list(row["sample_targets"] or []),
        }
        for row in sys_rows
    ]

    # 3 & 5. Posture distribution (observed grades vs assurance bands) + coverage matrix.
    p_pos = SqlParams()
    cte_pos = _scoped_targets_cte(cohort, p_pos)
    stale_cutoff_param = p_pos.add(now - timedelta(days=30))
    risk_state_expr = assessment_sql("risk_assessment_state", "s")
    app_obs_expr = assessment_sql("application_observed", "s")
    # Avoid paying LLVM compilation costs for the lateral latest-scan and coverage query.
    async with without_jit(conn):
        posture_row = await conn.fetchrow(
            f"""
        WITH {cte_pos},
        scoped_assets AS (
            SELECT
                COALESCE(st.asset_owner_id, st.id) AS asset_id,
                max(st.last_scanned_at) AS last_scanned_at,
                max(COALESCE(st.total_scans, 0)) AS total_scans,
                -- Stale when any scanned member app is stale: one fresh app must not hide another.
                bool_or(COALESCE(st.total_scans, 0) > 0 AND st.last_scanned_at IS NOT NULL
                        AND st.last_scanned_at <= {stale_cutoff_param}) AS any_stale
            FROM scoped_targets st
            GROUP BY COALESCE(st.asset_owner_id, st.id)
        ),
        latest_per_target AS (
            SELECT
                COALESCE(st.asset_owner_id, st.id) AS asset_id,
                s.completed_at,
                s.created_at,
                s.grade,
                s.score,
                s.assurance_score,
                {_ASSURANCE_BAND_SQL} AS assurance_band,
                {risk_state_expr} AS risk_assessment_state,
                {app_obs_expr} AS application_observed
            FROM scoped_targets st
            CROSS JOIN LATERAL (
                SELECT s.*
                FROM scans s
                WHERE s.target_id = st.id
                  AND s.status = 'completed'
                  AND COALESCE(s.scan_role, 'standalone') NOT IN ('shard', 'asm_recon', 'parallel_discovery')
                  AND COALESCE(s.run_kind, 'web_dast') NOT IN ('device_posture', 'device_probe', 'device_web_dast', 'model_intake')
                ORDER BY s.completed_at DESC NULLS LAST, s.created_at DESC
                LIMIT 1
            ) s
        ),
        latest_scan AS (
            -- Each member app's newest Scan, then the asset's worst observed grade among them: an F
            -- on one app is not hidden by a newer A on another app of the same asset.
            SELECT DISTINCT ON (lpt.asset_id) lpt.*
            FROM latest_per_target lpt
            ORDER BY lpt.asset_id,
                     (lpt.risk_assessment_state IS DISTINCT FROM 'not_examined'
                      AND lpt.application_observed IS NOT FALSE) DESC,
                     CASE left(COALESCE(lpt.grade, ''), 1)
                         WHEN 'F' THEN 5 WHEN 'D' THEN 4 WHEN 'C' THEN 3 WHEN 'B' THEN 2 WHEN 'A' THEN 1
                         ELSE 0 END DESC,
                     lpt.completed_at DESC NULLS LAST, lpt.created_at DESC
        ),
        hunted AS (
            SELECT COALESCE(st.asset_owner_id, st.id) AS asset_id,
                bool_or(EXISTS (
                    SELECT 1 FROM hunt_actions ha
                    WHERE ha.hunt_run_id = h.id AND {executed_action_sql('ha')}
                )) AS examined
            FROM hunt_runs h
            JOIN scoped_targets st ON st.id = h.target_id
            WHERE h.target_id IS NOT NULL
              AND h.status IN ('completed', 'budget_exhausted', 'active', 'awaiting_planner')
            GROUP BY COALESCE(st.asset_owner_id, st.id)
        ),
        per_asset AS (
            SELECT
                sa.asset_id,
                sa.last_scanned_at,
                sa.total_scans,
                sa.any_stale,
                ls.grade,
                ls.assurance_band,
                ls.risk_assessment_state,
                ls.application_observed,
                (ls.asset_id IS NOT NULL) AS has_scan,
                (
                    ls.asset_id IS NOT NULL
                    AND ls.risk_assessment_state IS DISTINCT FROM 'not_examined'
                    AND ls.application_observed IS NOT FALSE
                ) AS has_observed_scan,
                (hu.asset_id IS NOT NULL) AS has_hunt,
                COALESCE(hu.examined, false) AS has_examined_hunt,
                lv.status AS liveness_status
            FROM scoped_assets sa
            LEFT JOIN latest_scan ls ON ls.asset_id = sa.asset_id
            LEFT JOIN hunted hu ON hu.asset_id = sa.asset_id
            LEFT JOIN target_liveness lv ON lv.target_id = sa.asset_id
        )
        SELECT
            count(*)::int AS total_active_targets,
            count(*)::int AS total_active_assets,
            count(*) FILTER (WHERE has_observed_scan OR has_examined_hunt)::int AS assessed_targets,
            count(*) FILTER (WHERE grade = 'A' AND has_observed_scan)::int AS grade_a,
            count(*) FILTER (WHERE grade = 'B' AND has_observed_scan)::int AS grade_b,
            count(*) FILTER (WHERE grade = 'C' AND has_observed_scan)::int AS grade_c,
            count(*) FILTER (WHERE grade = 'D' AND has_observed_scan)::int AS grade_d,
            count(*) FILTER (WHERE grade = 'F' AND has_observed_scan)::int AS grade_f,
            count(*) FILTER (WHERE has_scan AND NOT has_observed_scan)::int AS not_examined_count,
            count(*) FILTER (WHERE has_scan AND assurance_band = 'strong')::int AS band_strong,
            count(*) FILTER (WHERE has_scan AND assurance_band = 'adequate')::int AS band_adequate,
            count(*) FILTER (WHERE has_scan AND assurance_band = 'limited')::int AS band_limited,
            count(*) FILTER (WHERE has_scan AND assurance_band = 'weak')::int AS band_weak,
            count(*) FILTER (WHERE has_scan AND assurance_band = 'none')::int AS band_none,
            count(*) FILTER (WHERE liveness_status IN ('unreachable', 'no_dns'))::int AS unreachable_count,
            count(*) FILTER (WHERE has_scan AND has_hunt)::int AS scan_and_hunt,
            count(*) FILTER (WHERE has_scan AND NOT has_hunt)::int AS scan_only,
            count(*) FILTER (WHERE NOT has_scan AND has_hunt)::int AS hunt_only,
            count(*) FILTER (WHERE COALESCE(any_stale, false))::int AS stale_count,
            count(*) FILTER (WHERE NOT has_scan AND NOT has_hunt AND COALESCE(total_scans, 0) = 0)::int AS never_scanned_count
        FROM per_asset
            """,
            *p_pos.values,
        )
    p_arch = SqlParams()
    arch_cohorts = view_cohorts(cohort)
    arch_cohort_clause = f" AND ({cohort_filter_sql('t', arch_cohorts, p_arch)})" if arch_cohorts else ""
    archived_count = int(await conn.fetchval(
        f"SELECT count(*) FROM targets t WHERE t.is_active = false AND t.asset_owner_id IS NULL "
        f"AND COALESCE(t.discovery_source, 'manual') <> 'model-intake'{arch_cohort_clause}",
        *p_arch.values,
    ) or 0)

    # 4. Hunts summary (cohort-scoped where target_id matches scoped_targets, sharing one CTE).
    p_h = SqlParams()
    cte_h = _scoped_targets_cte(cohort, p_h)
    since_h = p_h.add(trend_since)
    async with without_jit(conn):
        hunt_counts = await conn.fetchrow(
        f"""
        WITH {cte_h},
        scoped_hunts AS (
            SELECT h.id, h.status, h.completed_at
            FROM hunt_runs h
            JOIN scoped_targets st ON st.id = h.target_id
        )
        SELECT
            count(*) FILTER (WHERE status IN ('active', 'awaiting_planner'))::int AS active_count,
            (
                SELECT count(DISTINCT pr.hunt_run_id)::int
                FROM hunt_permission_requests pr
                JOIN scoped_hunts sh ON sh.id = pr.hunt_run_id
                WHERE pr.status = 'pending' AND pr.expires_at > NOW()
            ) AS awaiting_permission_count,
            count(*) FILTER (WHERE status = 'completed' AND completed_at >= {since_h})::int AS completed_window_count,
            count(*)::int AS total_hunts,
            (
                SELECT count(*)::int
                FROM investigation_candidates c
                JOIN scoped_targets st ON st.id = COALESCE(c.target_id, c.device_target_id)
                WHERE c.status NOT IN ('verified', 'refuted', 'expired')
            ) AS open_candidates_count,
            (
                SELECT count(*)::int
                FROM findings f
                JOIN scoped_targets st ON st.id = f.target_id
                WHERE f.status = 'active'
                  AND f.hunt_run_id IS NOT NULL
                  AND {VERIFIED_FILTER_SQL}
            ) AS verified_by_hunt_count
        FROM scoped_hunts
        """,
        *p_h.values,
        )
    open_candidates_count = int((hunt_counts or {}).get("open_candidates_count") or 0)
    verified_by_hunt_count = int((hunt_counts or {}).get("verified_by_hunt_count") or 0)
    p_hr = SqlParams()
    cte_hr = _scoped_targets_cte(cohort, p_hr)
    recent_hunt_rows = await conn.fetch(
        f"""
        WITH {cte_hr}
        SELECT
            h.id, h.target_id, h.status, h.objective, h.budget_profile,
            h.created_at, h.completed_at, h.stop_reason,
            st.url AS target_url, st.name AS target_name,
            (SELECT count(*)::int FROM findings f
             WHERE f.hunt_run_id = h.id AND {VERIFIED_FILTER_SQL}) AS verified_findings_count
        FROM hunt_runs h
        JOIN scoped_targets st ON st.id = h.target_id
        ORDER BY COALESCE(h.completed_at, h.updated_at, h.created_at) DESC NULLS LAST, h.id DESC
        LIMIT 5
        """,
        *p_hr.values,
    )
    recent_hunts = [
        {
            "id": str(r["id"]),
            "target_id": str(r["target_id"]) if r["target_id"] else None,
            "target_url": r["target_url"],
            "target_name": r["target_name"],
            "status": r["status"],
            "objective": r["objective"],
            "budget_profile": r["budget_profile"],
            "created_at": _iso_or_none(r["created_at"]),
            "completed_at": _iso_or_none(r["completed_at"]),
            "stop_reason": r["stop_reason"],
            "verified_findings_count": int(r["verified_findings_count"] or 0),
        }
        for r in recent_hunt_rows
    ]

    # 6. Window trend (UTC daily buckets over window_days, aligned to UTC midnight so day 0 is
    # complete and session TimeZone never shifts date labels).
    p_tr = SqlParams()
    cte_tr = _scoped_targets_cte(cohort, p_tr)
    since_tr = p_tr.add(trend_since)
    today_tr = p_tr.add(today_utc)
    trend_rows = await conn.fetch(
        f"""
        WITH {cte_tr},
        days AS (
            SELECT generate_series(
                ({since_tr}::timestamptz AT TIME ZONE 'UTC')::date,
                ({today_tr}::timestamptz AT TIME ZONE 'UTC')::date,
                interval '1 day'
            )::date AS day
        ),
        f_opened AS (
            SELECT (f.first_seen_at AT TIME ZONE 'UTC')::date AS day,
                   count(*)::int AS opened
            FROM findings f
            JOIN scoped_targets st ON st.id = f.target_id
            WHERE COALESCE(f.first_seen_at, '1970-01-01 00:00:00+00'::timestamptz) >= {since_tr}
            GROUP BY 1
        ),
        f_regressed AS (
            -- Dated by the resurfacing itself: a finding re-observed daily after one old
            -- regression is not a new regression every day.
            SELECT (f.last_resurfaced_at AT TIME ZONE 'UTC')::date AS day,
                   count(*)::int AS regressed
            FROM findings f
            JOIN scoped_targets st ON st.id = f.target_id
            WHERE f.last_resurfaced_at >= {since_tr}
            GROUP BY 1
        ),
        f_resolved AS (
            SELECT (f.resolved_at AT TIME ZONE 'UTC')::date AS day, count(*)::int AS resolved
            FROM findings f
            JOIN scoped_targets st ON st.id = f.target_id
            WHERE f.status = 'resolved' AND f.resolved_at >= {since_tr}
            GROUP BY 1
        ),
        s_done AS (
            SELECT (s.completed_at AT TIME ZONE 'UTC')::date AS day, count(*)::int AS scans_completed
            FROM scans s
            JOIN scoped_targets st ON st.id = s.target_id
            WHERE s.status = 'completed' AND s.completed_at >= {since_tr}
              AND COALESCE(s.scan_role, 'standalone') NOT IN ('shard', 'asm_recon', 'parallel_discovery')
            GROUP BY 1
        ),
        h_done AS (
            SELECT (h.completed_at AT TIME ZONE 'UTC')::date AS day, count(*)::int AS hunts_completed
            FROM hunt_runs h
            JOIN scoped_targets st ON st.id = h.target_id
            WHERE h.status = 'completed' AND h.completed_at >= {since_tr}
            GROUP BY 1
        )
        SELECT
            to_char(d.day, 'YYYY-MM-DD') AS date,
            COALESCE(fo.opened, 0)::int AS opened,
            COALESCE(fr.resolved, 0)::int AS resolved,
            COALESCE(fg.regressed, 0)::int AS regressed,
            COALESCE(sd.scans_completed, 0)::int AS scans_completed,
            COALESCE(hd.hunts_completed, 0)::int AS hunts_completed
        FROM days d
        LEFT JOIN f_opened fo ON fo.day = d.day
        LEFT JOIN f_resolved fr ON fr.day = d.day
        LEFT JOIN f_regressed fg ON fg.day = d.day
        LEFT JOIN s_done sd ON sd.day = d.day
        LEFT JOIN h_done hd ON hd.day = d.day
        ORDER BY d.day ASC
        """,
        *p_tr.values,
    )

    pr = dict(posture_row or {})
    hc = dict(hunt_counts or {})
    total_active_targets = int(pr.get("total_active_targets") or 0)
    total_active_assets = int(pr.get("total_active_assets") or 0)
    scan_and_hunt = int(pr.get("scan_and_hunt") or 0)
    scan_only = int(pr.get("scan_only") or 0)
    hunt_only = int(pr.get("hunt_only") or 0)
    assessed_targets = int(pr.get("assessed_targets") or 0)
    coverage_pct = round((100.0 * assessed_targets) / total_active_assets, 1) if total_active_assets else 0.0
    return {
        "cohort": cohort,
        "window_days": bounded_days,
        "generated_at": now.isoformat(),
        "top_priority_findings": top_items,
        "systemic_issues": systemic_issues,
        "posture_distribution": {
            "risk_grades": {
                "A": int(pr.get("grade_a") or 0),
                "B": int(pr.get("grade_b") or 0),
                "C": int(pr.get("grade_c") or 0),
                "D": int(pr.get("grade_d") or 0),
                "F": int(pr.get("grade_f") or 0),
            },
            "assurance_bands": {
                "strong": int(pr.get("band_strong") or 0),
                "adequate": int(pr.get("band_adequate") or 0),
                "limited": int(pr.get("band_limited") or 0),
                "weak": int(pr.get("band_weak") or 0),
                "none": int(pr.get("band_none") or 0),
            },
            "not_examined_count": int(pr.get("not_examined_count") or 0),
            "unreachable_count": int(pr.get("unreachable_count") or 0),
        },
        "hunts_summary": {
            "active_count": int(hc.get("active_count") or 0),
            "awaiting_permission_count": int(hc.get("awaiting_permission_count") or 0),
            "completed_window_count": int(hc.get("completed_window_count") or 0),
            "total_hunts": int(hc.get("total_hunts") or 0),
            "open_candidates_count": open_candidates_count,
            "verified_by_hunt_count": verified_by_hunt_count,
            "recent_hunts": recent_hunts,
        },
        "coverage_matrix": {
            "total_targets": total_active_assets + archived_count,
            "total_active_targets": total_active_targets,
            "total_active_assets": total_active_assets,
            "assessed_targets": assessed_targets,
            "coverage_pct": coverage_pct,
            "scan_and_hunt": scan_and_hunt,
            "scan_only": scan_only,
            "hunt_only": hunt_only,
            "stale": int(pr.get("stale_count") or 0),
            "unreachable": int(pr.get("unreachable_count") or 0),
            "never_scanned": int(pr.get("never_scanned_count") or 0),
            "archived_count": archived_count,
        },
        "trend": [
            {
                "date": r["date"],
                "opened": int(r["opened"] or 0),
                "resolved": int(r["resolved"] or 0),
                "regressed": int(r["regressed"] or 0),
                "scans_completed": int(r["scans_completed"] or 0),
                "hunts_completed": int(r["hunts_completed"] or 0),
            }
            for r in trend_rows
        ],
    }
