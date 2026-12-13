"""Archive inventory without erasing history or cancelling admitted execution."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import re
from typing import Any, Sequence
from uuid import UUID

import asyncpg
from fastapi import HTTPException

# Members archived together with their host carry the host's id, so restoring the host brings
# back exactly what its archive covered and never a service that was archived on its own.
ARCHIVED_WITH_KEY = 'archived_with'
ARCHIVE_META_KEY = 'archive'

ARCHIVE_REASONS: tuple[str, ...] = (
    'unreachable',
    'no_dns',
    'decommissioned',
    'out_of_scope',
    'duplicate',
    'manual',
)

# An archived host's stored URL carries ``#retired=<its id>`` (targets_set_canonical_key): the URL
# and the canonical key are unique, and the suffix frees both so the same host can be added again.
# Readers are shown the host's own URL; ``is_active`` already says it is archived.
_RETIRED_SUFFIX = re.compile(r'#retired=[0-9a-fA-F-]{36}$')


def public_target_url(url):
    """The URL a person registered, without the archive bookkeeping suffix."""
    return _RETIRED_SUFFIX.sub('', url) if isinstance(url, str) else url


def normalize_archive_reason(reason: str | None) -> str | None:
    if reason is None:
        return None
    cleaned = str(reason).strip().lower()
    if not cleaned:
        return None
    if cleaned not in ARCHIVE_REASONS:
        raise HTTPException(
            422,
            f"archive reason must be one of: {', '.join(ARCHIVE_REASONS)}",
        )
    return cleaned


def _archive_meta_payload(
    *,
    reason: str | None,
    note: str | None,
    archived_by: str | None,
    previous_liveness: str | None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        'at': datetime.now(timezone.utc).isoformat(),
        'reason': reason or 'manual',
    }
    cleaned_note = str(note or '').strip()[:500]
    if cleaned_note:
        payload['note'] = cleaned_note
    cleaned_by = str(archived_by or '').strip()[:120]
    if cleaned_by:
        payload['by'] = cleaned_by
    if previous_liveness:
        payload['previous_liveness'] = str(previous_liveness)
    return payload


# The host a web app belongs to is archived with it when that app was the host's last active
# service and the host is one the inventory created for it: archiving the last web app on a host
# left an active host with no origins, counted in the inventory total. A host a person added
# (``declared``) or one with other active services stays.
_AUTO_HOST = """host.is_active AND (host.discovery_source='host'
      OR (host.discovery_source IS NULL AND host.url LIKE 'host://%'))
      AND host.metadata_json->>'declared' IS DISTINCT FROM 'true'"""
_ARCHIVE_MEMBER = "asset_owner_id=$1 AND target_asset_access_owner(id)=$1"
_ARCHIVE_EMPTIED_HOST_SQL = f"""UPDATE targets host
    SET is_active=false, asm_enabled=false, updated_at=NOW(),
        metadata_json=COALESCE(host.metadata_json,'{{}}'::jsonb) || $2::jsonb
    FROM targets app
    WHERE app.id=$1 AND host.id=app.asset_owner_id AND {_AUTO_HOST}
      AND NOT EXISTS (SELECT 1 FROM targets other WHERE other.asset_owner_id=host.id
                      AND other.is_active AND other.id<>$1)
    RETURNING host.id"""


async def _archive_one_in_conn(
    conn: Any,
    target_id: UUID,
    *,
    reason: str | None = None,
    note: str | None = None,
    archived_by: str | None = None,
) -> dict[str, Any]:
    # Target first, then schedules: shared with schedule admission. Concurrent
    # creates referencing this target wait for the FK/row lock to settle.
    if not await conn.fetchval('SELECT id FROM targets WHERE id=$1 FOR UPDATE', target_id):
        raise HTTPException(404, 'Target not found')
    previous_liveness = None
    try:
        raw_liveness = await conn.fetchval(
            'SELECT status FROM target_liveness WHERE target_id=$1', target_id,
        )
        if isinstance(raw_liveness, str):
            previous_liveness = raw_liveness
    except Exception:
        previous_liveness = None
    archive_meta = _archive_meta_payload(
        reason=reason,
        note=note,
        archived_by=archived_by,
        previous_liveness=previous_liveness,
    )
    members = await conn.fetch(f"""SELECT id, is_active, metadata_json FROM targets
        WHERE id=$1 OR ({_ARCHIVE_MEMBER})
        ORDER BY id FOR UPDATE""", target_id)
    target_row = next((row for row in members if row['id'] == target_id), None)
    was_archived = bool(target_row is not None and target_row.get('is_active') is False)
    if was_archived and target_row is not None:
        raw_meta = target_row.get('metadata_json')
        if isinstance(raw_meta, str):
            try:
                raw_meta = json.loads(raw_meta)
            except Exception:
                raw_meta = None
        existing_archive = raw_meta.get(ARCHIVE_META_KEY) if isinstance(raw_meta, dict) else None
        if isinstance(existing_archive, dict):
            # Re-archiving an already-archived target preserves its original timestamp/reason/actor
            # unless the operator explicitly supplies a new reason or note.
            merged = dict(existing_archive)
            if reason is not None:
                merged['reason'] = normalize_archive_reason(reason) or merged.get('reason') or 'manual'
            if note is not None and str(note).strip():
                merged['note'] = str(note).strip()[:500]
            archive_meta = merged
    ids = [row['id'] for row in members]
    # Only services active now are archived *with* the host; one archived on its own keeps
    # its own state and is not brought back when the host is restored.
    together = [row['id'] for row in members if row['is_active'] and row['id'] != target_id]
    paused = await conn.fetch("""UPDATE schedules SET is_active=false, next_run_at=NULL, updated_at=NOW()
        WHERE target_id=ANY($1::uuid[]) AND (is_active=true OR next_run_at IS NOT NULL) RETURNING id""", ids)
    await conn.execute("""UPDATE targets SET asm_enabled=false
        WHERE id=ANY($1::uuid[]) AND is_active=false AND id<>$2""", ids, target_id)
    target_patch = json.dumps({ARCHIVE_META_KEY: archive_meta})
    member_patch = json.dumps({ARCHIVED_WITH_KEY: str(target_id), ARCHIVE_META_KEY: archive_meta})
    await conn.execute("""UPDATE targets SET is_active=false, asm_enabled=false, updated_at=NOW(),
            metadata_json=CASE WHEN id=ANY($2::uuid[])
                THEN COALESCE(metadata_json,'{}'::jsonb) || $3::jsonb
                ELSE COALESCE(metadata_json,'{}'::jsonb) || $4::jsonb END
        WHERE id=$1 OR id=ANY($2::uuid[])""",
        target_id, together, member_patch, target_patch)
    host = await conn.fetchval(_ARCHIVE_EMPTIED_HOST_SQL, target_id, member_patch)
    if host is not None:
        paused += await conn.fetch("""UPDATE schedules SET is_active=false, next_run_at=NULL, updated_at=NOW()
            WHERE target_id=$1 AND (is_active=true OR next_run_at IS NOT NULL) RETURNING id""", host)
    result: dict[str, Any] = {
        'id': str(target_id),
        'status': 'archived',
        'archive': archive_meta,
        'already_archived': was_archived,
        'records_deleted': False,
        'schedules_paused': len(paused),
        'targets_archived': len(together) + (not was_archived) + (host is not None),
        'running_work_cancelled': False,
    }
    if host is not None:
        result['host_archived'] = str(host)
    return result


async def archive(
    pool,
    target_id: UUID,
    *,
    reason: str | None = None,
    note: str | None = None,
    archived_by: str | None = None,
):
    normalized_reason = normalize_archive_reason(reason)
    async with pool.acquire() as conn, conn.transaction():
        return await _archive_one_in_conn(
            conn, target_id, reason=normalized_reason, note=note, archived_by=archived_by,
        )


def _archive_domain(value: str | None) -> str | None:
    if value is None:
        return None
    domain = value.strip().lower().rstrip('.')
    if not domain or any(char.isspace() for char in domain):
        raise HTTPException(422, 'root_domain must contain a domain name')
    return domain


async def _matching_archive_ids(conn, statuses, domain, limit, min_failures, explicit):
    rows = await conn.fetch("""
        SELECT t.id
        FROM targets t
        LEFT JOIN target_liveness lv ON lv.target_id = t.id
        WHERE t.is_active = true
          AND t.asset_owner_id IS NULL
          AND COALESCE(t.discovery_source, 'manual') <> 'model-intake'
          AND ($1::text[] IS NULL OR COALESCE(lv.status, 'unchecked') = ANY($1::text[]))
          AND ($1::text[] IS NULL OR COALESCE(lv.status, 'unchecked') NOT IN ('unreachable', 'no_dns')
               OR COALESCE(lv.consecutive_failures, 0) >= $4)
          AND ($2::text IS NULL OR lower(COALESCE(t.root_domain, '')) = $2
               OR target_asset_locator(t.url) = $2
               OR right(COALESCE(target_asset_locator(t.url), ''), char_length($2) + 1) = '.' || $2)
          AND ($5::uuid[] IS NULL OR t.id = ANY($5::uuid[]))
        ORDER BY t.id
        LIMIT $3
    """, statuses, domain, limit, min_failures, explicit)
    return [row['id'] for row in rows]


async def _bulk_archive_selection(
    pool,
    *,
    target_ids: Sequence[UUID] | None,
    liveness: Sequence[str] | None,
    root_domain: str | None,
    min_consecutive_failures: int,
    reason: str | None,
    limit: int,
) -> tuple[list[UUID], str | None]:
    """The targets a bulk archive covers, and its reason: one selection for archive and preview."""
    normalized_reason = normalize_archive_reason(reason)
    bounded_limit = max(1, min(int(limit or 500), 500))
    min_failures = max(1, min(int(min_consecutive_failures or 3), 100))
    # Only omission permits an inventory-wide filter. An empty selection must
    # never expand to every matching target when a filtered view changes.
    if target_ids is not None and not target_ids:
        raise HTTPException(422, 'target_ids must not be empty')
    explicit = list(dict.fromkeys(target_ids)) if target_ids is not None else None
    clean_domain = _archive_domain(root_domain)
    if explicit and liveness is None:
        if not clean_domain:
            return explicit[:bounded_limit], normalized_reason
        async with pool.acquire() as conn:
            ids = await _matching_archive_ids(conn, None, clean_domain, bounded_limit, min_failures, explicit)
        return ids, normalized_reason
    # target_ids with a liveness filter (the inventory's filtered "archive unreachable") narrow the
    # filter to those targets: a listed target that fails the filter, such as one failure below
    # min_consecutive_failures, is not archived.
    if not liveness:
        raise HTTPException(422, 'Provide target_ids or liveness filter to bulk archive targets')
    from .liveness import STATUSES as LIVENESS_STATUSES
    clean_liveness = sorted({str(s).strip().lower() for s in liveness if str(s).strip()})
    if not clean_liveness or any(s not in LIVENESS_STATUSES for s in clean_liveness):
        raise HTTPException(422, f"liveness must be a subset of: {', '.join(LIVENESS_STATUSES)}")
    if normalized_reason is None:
        if clean_liveness == ['no_dns']:
            normalized_reason = 'no_dns'
        elif set(clean_liveness) <= {'unreachable', 'no_dns', 'dns_error'}:
            normalized_reason = 'unreachable'
    async with pool.acquire() as conn:
        ids = await _matching_archive_ids(conn, clean_liveness, clean_domain, bounded_limit, min_failures, explicit)
    return ids, normalized_reason


async def _preview_rows(conn, ids: Sequence[UUID]) -> list[dict[str, Any]]:
    if not ids:
        return []
    rows = await conn.fetch("""
        SELECT t.id, t.url, t.name, t.is_active, COALESCE(lv.status, 'unchecked') AS liveness
        FROM targets t LEFT JOIN target_liveness lv ON lv.target_id = t.id
        WHERE t.id = ANY($1::uuid[])
    """, list(ids))
    by_id = {row['id']: row for row in rows}
    return [{'id': str(tid), 'url': public_target_url(by_id[tid]['url']), 'name': by_id[tid]['name'],
             'is_active': bool(by_id[tid]['is_active']), 'liveness': by_id[tid]['liveness']}
            for tid in ids if tid in by_id]


async def preview_archive_bulk(
    pool,
    *,
    target_ids: Sequence[UUID] | None = None,
    liveness: Sequence[str] | None = None,
    root_domain: str | None = None,
    min_consecutive_failures: int = 3,
    reason: str | None = None,
    limit: int = 500,
) -> dict[str, Any]:
    """The targets ``archive_bulk`` with the same arguments would archive now. Changes nothing."""
    chosen_ids, normalized_reason = await _bulk_archive_selection(
        pool, target_ids=target_ids, liveness=liveness, root_domain=root_domain,
        min_consecutive_failures=min_consecutive_failures, reason=reason, limit=limit,
    )
    async with pool.acquire() as conn, conn.transaction(isolation='repeatable_read', readonly=True):
        found = await _preview_rows(conn, chosen_ids)
        impact = await conn.fetchrow(f"""
            WITH affected AS (
                SELECT t.id, t.asset_owner_id, t.is_active FROM targets t
                WHERE t.id=ANY($1::uuid[]) OR (
                    t.asset_owner_id=ANY($1::uuid[]) AND target_asset_access_owner(t.id)=t.asset_owner_id)
            ), auto_hosts AS (
                SELECT DISTINCT host.id FROM targets host
                JOIN affected a ON a.asset_owner_id=host.id
                WHERE {_AUTO_HOST} AND NOT EXISTS (
                    SELECT 1 FROM targets other
                    WHERE other.asset_owner_id=host.id AND other.is_active
                      AND NOT EXISTS (SELECT 1 FROM affected x WHERE x.id=other.id))
            ), changing AS (
                SELECT id FROM affected WHERE is_active UNION SELECT id FROM auto_hosts
            )
            SELECT (SELECT count(*) FROM changing) AS target_count,
                   ARRAY(SELECT id FROM changing ORDER BY id LIMIT 500) AS target_ids,
                   (SELECT count(*) FROM schedules WHERE (is_active OR next_run_at IS NOT NULL)
                    AND target_id IN (SELECT id FROM affected UNION SELECT id FROM auto_hosts)) AS schedule_count
        """, list(chosen_ids))
    targets = [row for row in found if row['is_active']]
    found_ids = {row['id'] for row in found}
    return {
        'status': 'preview',
        'nothing_changed': True,
        'reason': normalized_reason or 'manual',
        'would_archive_count': impact['target_count'],
        'selected_active_count': len(targets),
        'affected_target_ids': [str(tid) for tid in impact['target_ids']],
        'would_pause_schedule_count': impact['schedule_count'],
        'already_archived_count': len(found) - len(targets),
        'not_found': [str(tid) for tid in chosen_ids if str(tid) not in found_ids],
        'targets': targets,
    }


async def archive_bulk(
    pool,
    *,
    target_ids: Sequence[UUID] | None = None,
    liveness: Sequence[str] | None = None,
    root_domain: str | None = None,
    min_consecutive_failures: int = 3,
    reason: str | None = None,
    note: str | None = None,
    archived_by: str | None = None,
    limit: int = 500,
) -> dict[str, Any]:
    """Archive up to ``limit`` targets by explicit IDs or liveness/domain filter."""
    min_consecutive_failures = max(1, min(int(min_consecutive_failures or 3), 100))
    chosen_ids, normalized_reason = await _bulk_archive_selection(
        pool, target_ids=target_ids, liveness=liveness, root_domain=root_domain,
        min_consecutive_failures=min_consecutive_failures, reason=reason, limit=limit,
    )

    statuses = sorted({s.strip().lower() for s in liveness if s.strip()}) if liveness else None
    domain = _archive_domain(root_domain)
    archived_ids: list[str] = []
    already_archived = 0
    not_found: list[str] = []
    failed: list[dict[str, str]] = []
    targets_archived = 0
    schedules_paused = 0
    for tid in chosen_ids:
        try:
            async with pool.acquire() as conn, conn.transaction():
                if statuses or domain:
                    # Preserve the target-before-schedule lock order. Hold the liveness
                    # row through the write so a recovery cannot race the final check.
                    active = await conn.fetchval("SELECT is_active FROM targets WHERE id=$1 FOR UPDATE", tid)
                    if active is False:
                        already_archived += 1
                        continue
                    await conn.fetchval("SELECT target_id FROM target_liveness WHERE target_id=$1 FOR UPDATE", tid)
                    if not await _matching_archive_ids(conn, statuses, domain, 1, min_consecutive_failures, [tid]):
                        continue
                outcome = await _archive_one_in_conn(
                    conn, tid, reason=normalized_reason, note=note, archived_by=archived_by,
                )
            if outcome.get('already_archived'):
                already_archived += 1
            else:
                archived_ids.append(str(tid))
            targets_archived += int(outcome.get('targets_archived') or 0)
            schedules_paused += int(outcome.get('schedules_paused') or 0)
        except HTTPException as exc:
            if exc.status_code == 404:
                not_found.append(str(tid))
            else:
                failed.append({'target_id': str(tid), 'error': str(exc.detail)})
        except asyncpg.PostgresError as exc:
            failed.append({'target_id': str(tid), 'error': type(exc).__name__})
    status = 'partial' if failed and (archived_ids or already_archived) else ('failed' if failed else 'archived')
    return {
        'status': status,
        'reason': normalized_reason or 'manual',
        'archived_count': len(archived_ids),
        'already_archived_count': already_archived,
        'not_found_count': len(not_found),
        'failed_count': len(failed),
        'targets_archived': targets_archived,
        'schedules_paused': schedules_paused,
        'target_ids': archived_ids,
        'not_found': not_found,
        'failed': failed,
        'records_deleted': False,
        'running_work_cancelled': False,
    }


# Run before the host itself is reactivated: members archived before the stamp existed are
# recognised by sharing the archived host's transaction timestamp.
_CO_ARCHIVED_MEMBER = """member.asset_owner_id=host.id AND member.is_active=false
      AND target_asset_locator(member.url)=target_asset_locator(host.url)
      AND (member.metadata_json->>$2 = host.id::text
           OR host.metadata_json->>$2 = member.id::text
           OR (member.metadata_json->>$2 IS NULL AND host.is_active=false
               AND member.updated_at=host.updated_at))"""
_ACTIVE_HOST_CONFLICT = """EXISTS (
    SELECT 1 FROM targets active WHERE active.is_active AND NOT host.is_active
      AND host.discovery_source='host'
      AND active.canonical_key=split_part(host.canonical_key, ':retired:', 1)
)"""
RESTORE_ARCHIVED_MEMBERS_SQL = f"""UPDATE targets member
    SET is_active=true, updated_at=NOW(),
        metadata_json=(COALESCE(member.metadata_json,'{{}}'::jsonb) - $2::text) - $3::text
    FROM targets host
    WHERE host.id=$1 AND {_CO_ARCHIVED_MEMBER}
    RETURNING member.id"""


async def restore_archived_members(conn, target_id: UUID) -> int:
    """Reactivate the linked services archived together with ``target_id``.

    Archiving a host covers the host and its web apps, but Restore reactivated only the host and
    left its web app archived, so the restored host showed 0 origins. Schedules stay paused, as
    for the host: an operator resumes automatic work explicitly.
    """
    restored = await conn.fetch(RESTORE_ARCHIVED_MEMBERS_SQL, target_id, ARCHIVED_WITH_KEY, ARCHIVE_META_KEY)
    # The host archived with this web app (its last service) comes back with it. A host with the
    # same locator added since keeps the identity; this one then stays archived.
    host = await conn.fetchrow("""SELECT host.id FROM targets app JOIN targets host ON host.id=app.asset_owner_id
        WHERE app.id=$1 AND NOT host.is_active AND host.metadata_json->>$2 = $1::text""",
        target_id, ARCHIVED_WITH_KEY)
    if host is not None:
        try:
            async with conn.transaction():
                await conn.execute("""UPDATE targets SET is_active=true, updated_at=NOW(),
                    metadata_json=(COALESCE(metadata_json,'{}'::jsonb) - $2::text) - $3::text WHERE id=$1""",
                    host['id'], ARCHIVED_WITH_KEY, ARCHIVE_META_KEY)
        except asyncpg.UniqueViolationError:
            pass
    # If restoring a child web origin whose owning host stayed archived (for example because a
    # replacement active host with the same locator already exists), re-attach it to that active
    # host so the restored origin does not vanish from the active inventory or double-count.
    await conn.execute("""UPDATE targets app
        SET asset_owner_id = active_host.id
        FROM targets old_host, targets active_host
        WHERE app.id = $1
          AND app.asset_owner_id = old_host.id
          AND NOT old_host.is_active
          AND app.url ~* '^https?://'
          AND active_host.is_active
          AND active_host.discovery_source = 'host'
          AND active_host.canonical_key = 'host:' || target_asset_canonical_host(app.url)
          AND active_host.id <> old_host.id""", target_id)
    return len(restored)


async def preview_restore_bulk(pool, *, target_ids: Sequence[UUID], limit: int = 500) -> dict[str, Any]:
    """The targets ``restore_bulk`` with the same arguments would restore now. Changes nothing."""
    chosen = list(dict.fromkeys(target_ids))[: max(1, min(int(limit or 500), 500))]
    async with pool.acquire() as conn, conn.transaction(isolation='repeatable_read', readonly=True):
        found = await _preview_rows(conn, chosen)
        impact = await conn.fetchrow(f"""
            WITH direct_hosts AS (
                SELECT host.id AS host_id,
                       split_part(host.canonical_key, ':retired:', 1) AS base_key,
                       array_position($1::uuid[], host.id) AS claim_pos,
                       {_ACTIVE_HOST_CONFLICT} AS active_conflict
                FROM targets host
                WHERE host.id = ANY($1::uuid[]) AND NOT host.is_active
                  AND host.discovery_source IS NOT DISTINCT FROM 'host'
            ), auto_hosts AS (
                SELECT host.id AS host_id,
                       split_part(host.canonical_key, ':retired:', 1) AS base_key,
                       array_position($1::uuid[], app.id) AS claim_pos,
                       {_ACTIVE_HOST_CONFLICT} AS active_conflict
                FROM targets app
                JOIN targets host ON host.id = app.asset_owner_id
                WHERE app.id = ANY($1::uuid[]) AND NOT app.is_active
                  AND NOT host.is_active AND host.metadata_json->>$2 = app.id::text
            ), valid_claims AS (
                SELECT host_id, base_key, MIN(claim_pos) AS first_pos
                FROM (
                    SELECT host_id, base_key, claim_pos FROM direct_hosts WHERE NOT active_conflict
                    UNION ALL
                    SELECT host_id, base_key, claim_pos FROM auto_hosts WHERE NOT active_conflict
                ) combined
                GROUP BY host_id, base_key
            ), winners AS (
                SELECT DISTINCT ON (base_key) base_key, host_id
                FROM valid_claims
                ORDER BY base_key, first_pos, host_id
            ), selected AS (
                SELECT host.*,
                       (host.discovery_source IS NOT DISTINCT FROM 'host' AND (
                           {_ACTIVE_HOST_CONFLICT}
                           OR NOT EXISTS (
                               SELECT 1 FROM winners w
                               WHERE w.base_key = split_part(host.canonical_key, ':retired:', 1)
                                 AND w.host_id = host.id
                           )
                       )) AS conflicts
                FROM targets host
                WHERE host.id = ANY($1::uuid[]) AND NOT host.is_active
            ), restorable AS (
                SELECT * FROM selected WHERE NOT conflicts
            ), changing AS (
                SELECT id FROM restorable
                UNION SELECT member.id FROM targets member JOIN restorable host ON {_CO_ARCHIVED_MEMBER}
                UNION SELECT ah.host_id FROM auto_hosts ah
                      JOIN winners w ON w.base_key = ah.base_key AND w.host_id = ah.host_id
                      WHERE NOT ah.active_conflict
            )
            SELECT ARRAY(SELECT id FROM selected WHERE conflicts) AS conflict_ids,
                   (SELECT count(*) FROM changing) AS target_count,
                   ARRAY(SELECT id FROM changing ORDER BY id LIMIT 500) AS target_ids
        """, chosen, ARCHIVED_WITH_KEY)
    conflicts = {str(tid) for tid in impact['conflict_ids']}
    targets = [row for row in found if not row['is_active'] and row['id'] not in conflicts]
    found_ids = {row['id'] for row in found}
    return {
        'status': 'preview',
        'nothing_changed': True,
        'would_restore_count': impact['target_count'],
        'selected_restorable_count': len(targets),
        'affected_target_ids': [str(tid) for tid in impact['target_ids']],
        'conflicting_target_ids': [row['id'] for row in found if row['id'] in conflicts],
        'already_active_count': sum(row['is_active'] for row in found),
        'not_found': [str(tid) for tid in chosen if str(tid) not in found_ids],
        'targets': targets,
    }


async def restore_bulk(pool, *, target_ids: Sequence[UUID], limit: int = 500) -> dict[str, Any]:
    """Restore up to ``limit`` archived targets and their co-archived members."""
    chosen = list(dict.fromkeys(target_ids))[: max(1, min(int(limit or 500), 500))]
    restored_ids: list[str] = []
    already_active = 0
    not_found: list[str] = []
    failed: list[dict[str, str]] = []
    services_restored = 0
    for tid in chosen:
        try:
            async with pool.acquire() as conn, conn.transaction():
                row = await conn.fetchrow('SELECT id, is_active FROM targets WHERE id=$1 FOR UPDATE', tid)
                if row is None:
                    not_found.append(str(tid))
                    continue
                if row['is_active']:
                    already_active += 1
                    continue
                restored_members = await restore_archived_members(conn, tid)
                await conn.execute(
                    """UPDATE targets SET is_active=true, updated_at=NOW(),
                           metadata_json=(COALESCE(metadata_json,'{}'::jsonb) - $2::text) - $3::text
                       WHERE id=$1""",
                    tid, ARCHIVED_WITH_KEY, ARCHIVE_META_KEY,
                )
            services_restored += restored_members
            restored_ids.append(str(tid))
        except HTTPException as exc:
            if exc.status_code == 404:
                not_found.append(str(tid))
            else:
                failed.append({'target_id': str(tid), 'error': str(exc.detail)})
        except asyncpg.PostgresError as exc:
            failed.append({'target_id': str(tid), 'error': type(exc).__name__})
    status = 'partial' if failed and (restored_ids or already_active) else ('failed' if failed else 'restored')
    return {
        'status': status,
        'restored_count': len(restored_ids),
        'already_active_count': already_active,
        'not_found_count': len(not_found),
        'failed_count': len(failed),
        'services_restored': services_restored,
        'target_ids': restored_ids,
        'not_found': not_found,
        'failed': failed,
    }


async def assert_target_not_archived(conn: Any, target_id: Any) -> None:
    """Reject new scans against an archived target without altering mock-backed tests."""
    if not target_id or not hasattr(conn, 'fetchval'):
        return
    is_active = await conn.fetchval(
        'SELECT is_active FROM targets WHERE id = $1', target_id,
    )
    if is_active is False:
        raise HTTPException(
            status_code=409,
            detail={
                'error': 'target_archived',
                'target_id': str(target_id),
                'message': 'Target is archived; restore it before scanning.',
            },
        )
