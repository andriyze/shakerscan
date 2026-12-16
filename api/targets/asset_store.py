"""Read models over one target inventory, with service-level attribution preserved."""
from __future__ import annotations

import asyncio
from typing import Any
import uuid

from fastapi import HTTPException

try:
    from runtime.credential_store import PostgresCredentialProfileStore
except ModuleNotFoundError:
    from ..runtime.credential_store import PostgresCredentialProfileStore


# The inventory listing lives in asset_inventory; this module keeps detail and history.
from .asset_inventory import (  # noqa: F401  (re-exported for existing callers)
    ROOT_COLUMNS, ROOT_FROM, ROOT_WHERE, authorized_sql, list_assets, public_asset,
)


async def resolve_asset_id(conn: Any, target_id: Any) -> uuid.UUID:
    try:
        target_uuid = uuid.UUID(str(target_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise HTTPException(400, 'Invalid target id') from exc
    asset = await conn.fetchval('SELECT COALESCE(asset_owner_id,id) FROM targets WHERE id=$1', target_uuid)
    if asset is None:
        raise HTTPException(404, 'Target not found')
    return asset


try:
    from finding_routes.list_query import without_jit
    from finding_routes.proof_sql import latest_retest_mode_sql, proof_state_sql
    from scan.assessment_columns import assessment_sql
except ModuleNotFoundError:
    from ..finding_routes.list_query import without_jit
    from ..finding_routes.proof_sql import latest_retest_mode_sql, proof_state_sql
    from ..scan.assessment_columns import assessment_sql


_SCAN_RISK_STATE_SQL = assessment_sql('risk_assessment_state', 'r')
_SCAN_APP_OBS_SQL = assessment_sql('application_observed', 'r')
_FINDING_PROOF_SQL = proof_state_sql(
    evidence='r.evidence',
    severity='r.severity',
    verdict='r.last_verification_verdict',
    retest_mode=latest_retest_mode_sql(finding_id='r.id', verdict='r.last_verification_verdict'),
)

HISTORY = {
    'scans': (
        'scans',
        f"r.id, r.target_id, r.target_url, r.status, r.run_kind, r.scan_type, r.score, r.grade, "
        f"r.assurance_score, {_SCAN_RISK_STATE_SQL} AS risk_assessment_state, "
        f"{_SCAN_APP_OBS_SQL} AS application_observed, r.findings_count, r.created_at, r.completed_at",
        "AND (r.scan_role IS NULL OR r.scan_role <> 'shard')",
    ),
    'findings': (
        'findings',
        f"r.id, r.target_id, r.title, r.severity, r.status, r.tool, r.source, "
        f"r.first_seen_at, r.last_seen_at, r.resolved_at, COALESCE(r.resurfaced_count, 0) AS resurfaced_count, "
        f"r.last_verification_verdict, r.hunt_run_id, {_FINDING_PROOF_SQL} AS proof_state, "
        f"r.created_at, r.updated_at",
        '',
    ),
    'hunts': (
        'hunt_runs',
        "r.id, r.target_id, r.target_kind, r.status, r.objective AS title, r.objective, "
        "r.budget_profile, r.stop_reason, r.created_at, r.completed_at, "
        "(SELECT count(*)::int FROM findings f WHERE f.hunt_run_id = r.id) AS findings_count",
        '',
    ),
}


async def asset_history(conn: Any, target_id: Any, *, kind: str = 'scans', limit: int = 50, offset: int = 0) -> dict[str, Any]:
    if kind != 'all' and kind not in HISTORY:
        raise HTTPException(400, 'Unknown history kind')
    owner = await resolve_asset_id(conn, target_id)
    if kind == 'all':
        scope_cte = "WITH scope AS (SELECT id FROM targets WHERE id=$1 OR asset_owner_id=$1)"
        count_sql = f"""
            {scope_cte}
            SELECT (
                (SELECT count(*) FROM scans r WHERE r.target_id IN (SELECT id FROM scope)
                    AND (r.scan_role IS NULL OR r.scan_role <> 'shard'))
                + (SELECT count(*) FROM hunt_runs r WHERE r.target_id IN (SELECT id FROM scope))
                + (SELECT count(*) FROM findings r WHERE r.target_id IN (SELECT id FROM scope))
            )::bigint
        """
        # Pick the top (limit + offset) keys from each table first, merge and slice to the
        # requested page, then evaluate heavy proof/count projections only on the <=limit rows.
        union_sql = f"""
            WITH scope AS MATERIALIZED (SELECT id FROM targets WHERE id=$1 OR asset_owner_id=$1),
            picked AS (
                SELECT record_kind, id, sort_ts
                FROM (
                    (SELECT 'scans'::text AS record_kind, r.id, r.created_at AS sort_ts
                     FROM scans r
                     WHERE r.target_id IN (SELECT id FROM scope)
                       AND (r.scan_role IS NULL OR r.scan_role <> 'shard')
                     ORDER BY r.created_at DESC NULLS LAST, r.id DESC
                     LIMIT ($2::bigint + $3::bigint))
                    UNION ALL
                    (SELECT 'hunts'::text AS record_kind, r.id, r.created_at AS sort_ts
                     FROM hunt_runs r
                     WHERE r.target_id IN (SELECT id FROM scope)
                     ORDER BY r.created_at DESC NULLS LAST, r.id DESC
                     LIMIT ($2::bigint + $3::bigint))
                    UNION ALL
                    (SELECT 'findings'::text AS record_kind, r.id,
                            COALESCE(r.last_seen_at, r.first_seen_at, r.created_at) AS sort_ts
                     FROM findings r
                     WHERE r.target_id IN (SELECT id FROM scope)
                     ORDER BY COALESCE(r.last_seen_at, r.first_seen_at, r.created_at) DESC NULLS LAST, r.id DESC
                     LIMIT ($2::bigint + $3::bigint))
                ) u
                ORDER BY sort_ts DESC NULLS LAST, id DESC
                LIMIT $2 OFFSET $3
            )
            SELECT
                p.record_kind, r.id, r.target_id, r.target_url, NULL::text AS title, r.status,
                NULL::text AS severity, r.run_kind, r.scan_type, r.score, r.grade,
                r.assurance_score, {_SCAN_RISK_STATE_SQL} AS risk_assessment_state,
                {_SCAN_APP_OBS_SQL} AS application_observed,
                NULL::text AS stop_reason, NULL::text AS last_verification_verdict,
                r.findings_count, NULL::text AS proof_state, NULL::int AS resurfaced_count,
                r.created_at, r.completed_at
            FROM picked p JOIN scans r ON p.record_kind = 'scans' AND r.id = p.id
            UNION ALL
            SELECT
                p.record_kind, r.id, r.target_id, NULL::text AS target_url, r.objective AS title, r.status,
                NULL::text AS severity, r.target_kind AS run_kind, r.budget_profile AS scan_type,
                NULL::int AS score, NULL::text AS grade,
                NULL::int AS assurance_score, NULL::text AS risk_assessment_state,
                NULL::boolean AS application_observed,
                r.stop_reason, NULL::text AS last_verification_verdict,
                (SELECT count(*)::int FROM findings f WHERE f.hunt_run_id = r.id) AS findings_count,
                NULL::text AS proof_state, NULL::int AS resurfaced_count,
                r.created_at, r.completed_at
            FROM picked p JOIN hunt_runs r ON p.record_kind = 'hunts' AND r.id = p.id
            UNION ALL
            SELECT
                p.record_kind, r.id, r.target_id, r.url AS target_url, r.title, r.status,
                r.severity, r.source AS run_kind, r.tool AS scan_type,
                NULL::int AS score, NULL::text AS grade,
                NULL::int AS assurance_score, NULL::text AS risk_assessment_state,
                NULL::boolean AS application_observed,
                NULL::text AS stop_reason, r.last_verification_verdict,
                NULL::int AS findings_count, {_FINDING_PROOF_SQL} AS proof_state,
                COALESCE(r.resurfaced_count, 0)::int AS resurfaced_count,
                COALESCE(r.last_seen_at, r.first_seen_at, r.created_at) AS created_at,
                r.resolved_at AS completed_at
            FROM picked p JOIN findings r ON p.record_kind = 'findings' AND r.id = p.id
            ORDER BY created_at DESC NULLS LAST, id DESC
        """
        total = await conn.fetchval(count_sql, owner)
        async with without_jit(conn):
            records = await conn.fetch(union_sql, owner, limit, offset)
        return {'asset_id': owner, 'kind': 'all', 'items': [dict(row) for row in records],
                'total': int(total or 0), 'limit': limit, 'offset': offset}
    table, columns, extra = HISTORY[kind]
    where = f"r.target_id IN (SELECT id FROM targets WHERE id=$1 OR asset_owner_id=$1) {extra}"
    total = await conn.fetchval(f'SELECT count(*) FROM {table} r WHERE {where}', owner)
    if kind == 'scans':
        # Read at most one window of IDs per origin before loading assessment fields.
        records = await conn.fetch(f"""
            WITH picked AS MATERIALIZED (
                SELECT recent.id, recent.created_at
                FROM targets member CROSS JOIN LATERAL (
                    SELECT r.id, r.created_at FROM scans r
                    WHERE r.target_id = member.id {extra}
                    ORDER BY r.created_at DESC, r.id DESC LIMIT ($2::bigint + $3::bigint)
                ) recent
                WHERE member.id=$1 OR member.asset_owner_id=$1
                ORDER BY recent.created_at DESC, recent.id DESC LIMIT $2 OFFSET $3
            )
            SELECT {columns} FROM picked JOIN scans r ON r.id = picked.id
            ORDER BY picked.created_at DESC, picked.id DESC
        """, owner, limit, offset)
    elif kind == 'findings':
        # Slice newest IDs per origin via LATERAL before projecting proof state so high-history
        # multi-origin assets never project proof over thousands of older findings.
        async with without_jit(conn):
            records = await conn.fetch(f"""
                WITH picked AS MATERIALIZED (
                    SELECT recent.id, recent.created_at
                    FROM targets member CROSS JOIN LATERAL (
                        SELECT r.id, r.created_at FROM findings r
                        WHERE r.target_id = member.id {extra}
                        ORDER BY r.created_at DESC, r.id DESC LIMIT ($2::bigint + $3::bigint)
                    ) recent
                    WHERE member.id=$1 OR member.asset_owner_id=$1
                    ORDER BY recent.created_at DESC, recent.id DESC LIMIT $2 OFFSET $3
                )
                SELECT {columns} FROM picked JOIN findings r ON r.id = picked.id
                ORDER BY picked.created_at DESC, picked.id DESC
            """, owner, limit, offset)
    else:
        records = await conn.fetch(
            f'SELECT {columns} FROM {table} r WHERE {where} ORDER BY r.created_at DESC,r.id DESC LIMIT $2 OFFSET $3',
            owner, limit, offset,
        )
    return {'asset_id': owner, 'kind': kind, 'items': [dict(row) for row in records],
            'total': int(total), 'limit': limit, 'offset': offset}


async def _service_preview(conn: Any, owner: uuid.UUID, *, seconds: float = 1.5) -> dict[str, Any]:
    """Keep the asset and history usable if optional service enrichment is slow."""
    from .asset_services import asset_service_knowledge
    try:
        # Roll back the cancelled query to a savepoint before reading history.
        async with conn.transaction(), asyncio.timeout(seconds):
            return await asset_service_knowledge(conn, owner)
    except TimeoutError:
        return {
            "services": [], "sources_truncated": True,
            "warnings": ["Service history took too long to load. Open the exposure view for details."],
        }


async def asset_detail(conn: Any, target_id: Any) -> dict[str, Any]:
    owner = await resolve_asset_id(conn, target_id)
    row = await conn.fetchrow(f'SELECT {ROOT_COLUMNS} FROM {ROOT_FROM} WHERE t.id=$1', owner)
    origins = await conn.fetch(f"""SELECT member.id,member.url,member.name,member.is_active,
        member.last_scanned_at,member.last_score,member.last_grade,member.active_findings_count,
        (target_asset_access_owner(member.id)=$1) AS current_membership,
        {authorized_sql('member')} AS authorized
        FROM targets member WHERE member.asset_owner_id=$1 ORDER BY member.url,member.id""", owner)
    services = await conn.fetch("""SELECT id,transport,port,state,service_name,product,version,cpe,
        encrypted,web_origin,policy_disposition,first_seen_at,last_seen_at,scan_id
        FROM device_services WHERE target_id=$1 ORDER BY transport,port LIMIT 1000""", owner)
    profiles = await PostgresCredentialProfileStore().list_profiles(
        conn, target_kind='network', target_id=owner, include_inactive=True,
    )
    collections = await conn.fetch("""
        WITH candidate_collections AS (
            SELECT rc.id FROM request_collections rc
            WHERE rc.target_id IN (SELECT id FROM targets WHERE id=$1 OR asset_owner_id=$1)
            UNION
            SELECT b.collection_id FROM request_collection_bindings b
            WHERE b.target_id=$1 AND b.is_active = true
        )
        SELECT rc.id, rc.name, rc.format, rc.target_id AS home_target_id,
            rc.request_count, rc.safe_request_count, rc.potentially_mutating_request_count,
            rc.is_active, rc.updated_at
        FROM request_collections rc
        JOIN candidate_collections cc ON cc.id = rc.id
        WHERE target_collection_visible(rc.id,$1)
          OR target_asset_access_owner(rc.target_id)=$1
        ORDER BY lower(rc.name), rc.id""", owner)
    # Use the same transactional counters as inventory, including pending deltas.
    finding_counts = await conn.fetch("""
        WITH members AS MATERIALIZED (
            SELECT id FROM targets WHERE (id=$1 OR asset_owner_id=$1)
              AND (is_active OR NOT $2::bool)
        )
        SELECT severity, sum(n) AS count FROM (
            SELECT severity, n FROM finding_summary_counts
            WHERE status='active' AND target_id IN (SELECT id FROM members)
            UNION ALL
            SELECT severity, n FROM finding_summary_deltas
            WHERE status='active' AND target_id IN (SELECT id FROM members)
        ) counts GROUP BY severity HAVING sum(n) > 0""", owner, bool(row['is_active']))
    try:
        from target_authorization import current_target_authorization
    except ModuleNotFoundError:
        from ..target_authorization import current_target_authorization
    return {
        'authorization': await current_target_authorization(conn,owner),
        'target': public_asset(row), 'requested_target_id': str(target_id),
        'origins': [dict(item) for item in origins], 'services': [dict(item) for item in services],
        'service_intelligence': await _service_preview(conn, owner),
        'services_limit': 1000,
        'credentials': [profile.public_dict() for profile in profiles],
        'request_collections': [dict(item) for item in collections],
        'active_findings': {item['severity']: int(item['count']) for item in finding_counts},
        'history': await asset_history(conn, owner),
    }
