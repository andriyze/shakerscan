"""``GET /investigation/candidates``: bounded candidate lists (2.11).

The list counted every match with ``COUNT(*) OVER()`` (materialising all of them) and computed a
per-row observation count for every row an offset skipped. Now the page's rows are chosen first
and only they are enriched; the total is its own filter-only count.

* Legacy limit/offset response: unchanged rows (``Deprecation: true``).
* list/v1 (``cursor``/``count``/``fields``/``since``; ``api/list_compat.py``): keyset pages by last
  seen, newest first, of summary rows: the record without its evidence references and verifier
  context (the detail endpoint serves both), with ``evidence_ref_count`` instead.
"""
from __future__ import annotations

from typing import Any, Mapping

try:
    from list_contract import ListSpec, Page, SortKey, SqlParams, count_total, snapshot_time
except ModuleNotFoundError:  # package import layout
    from ..list_contract import ListSpec, Page, SortKey, SqlParams, count_total, snapshot_time

#: Summary columns of a list/v1 row (the heavy JSON stays on the detail endpoint).
SUMMARY_FIELDS = {
    name: f"c.{name}" for name in (
        "id", "plane", "target_id", "device_target_id", "research_episode_id", "agent_hunt_run_id",
        "device_agent_run_id", "hunt_run_id", "family", "canonical_locus", "title", "claim",
        "claimed_severity", "verifier_contract_id", "source_kind", "fingerprint", "status",
        "latest_verification_id", "created_by", "first_seen_at", "last_seen_at", "created_at",
        "updated_at",
    )
}
SUMMARY_FIELDS["evidence_ref_count"] = (
    "(CASE WHEN jsonb_typeof(c.evidence_refs) = 'array' THEN jsonb_array_length(c.evidence_refs) ELSE 0 END)"
)
SUMMARY_FIELDS["target_name"] = (
    "(SELECT t.name FROM targets t WHERE t.id = COALESCE(c.target_id, c.device_target_id))"
)
SUMMARY_FIELDS["target_url"] = (
    "(SELECT t.url FROM targets t WHERE t.id = COALESCE(c.target_id, c.device_target_id))"
)
SUMMARY_FIELDS["observation_count"] = (
    "(SELECT COUNT(*) FROM investigation_candidate_observations o WHERE o.candidate_id = c.id)"
)

CANDIDATES_V1 = ListSpec(
    scope="investigation_candidates",
    sorts={"last_seen_at": SortKey("c.last_seen_at", "datetime")},
    default_sort="-last_seen_at",
    fields=SUMMARY_FIELDS,
    id_expr="c.id",
    since_expr="c.updated_at",
    table="investigation_candidates",
)


#: An automatic advisory match made without a known product version: a lead at most, and usually
#: the bulk of a host's candidates. ``canonical_locus`` drops empty values, so no ``version`` key.
UNVERSIONED_ADVISORY_SQL = "(c.family = 'device_firmware_advisory' AND NOT (c.canonical_locus ? 'version'))"
UNVERSIONED_ADVISORY_MODES = ("include", "exclude", "only")


def candidate_filters(*, plane: str | None, target_id: Any, device_target_id: Any, status: Any,
                      params: SqlParams, unversioned_advisories: str = "include",
                      search: str | None = None) -> list[str]:
    """Filters of the candidate list. ``status`` is one status or a list of statuses."""
    where = []
    if plane:
        where.append(f"c.plane = {params.add(plane)}")
    if target_id:
        where.append(f"c.target_id = {params.add(target_id)}")
    if device_target_id:
        where.append(f"c.device_target_id = {params.add(device_target_id)}")
    if not target_id and not device_target_id:
        where.append(
            "(COALESCE(c.target_id, c.device_target_id) IS NULL "
            "OR EXISTS (SELECT 1 FROM targets t WHERE t.id = COALESCE(c.target_id, c.device_target_id) AND t.is_active = true))"
        )
    if isinstance(status, (list, tuple)):
        where.append(f"c.status = ANY({params.add(list(status))}::text[])")
    elif status:
        where.append(f"c.status = {params.add(status)}")
    if unversioned_advisories == "exclude":
        where.append(f"NOT {UNVERSIONED_ADVISORY_SQL}")
    elif unversioned_advisories == "only":
        where.append(UNVERSIONED_ADVISORY_SQL)
    cleaned_search = str(search or "").strip()
    if cleaned_search:
        escaped = (
            cleaned_search
            .replace("\\", "\\\\")
            .replace("%", "\\%")
            .replace("_", "\\_")
        )
        pattern = params.add(f"%{escaped}%")
        where.append(
            f"(c.title ILIKE {pattern} ESCAPE '\\' OR c.claim ILIKE {pattern} ESCAPE '\\'"
            f" OR c.family ILIKE {pattern} ESCAPE '\\'"
            f" OR c.canonical_locus::text ILIKE {pattern} ESCAPE '\\'"
            f" OR COALESCE(c.target_id, c.device_target_id) = ANY("
            f"ARRAY(SELECT id FROM targets WHERE url ILIKE {pattern} ESCAPE '\\'"
            f" OR name ILIKE {pattern} ESCAPE '\\')))"
        )
    return where or ["true"]


async def legacy_candidates(conn: Any, *, where: list[str], params: SqlParams, limit: int,
                            offset: int) -> tuple[list[Any], int]:
    """The deprecated page: ``c.*`` plus the observation count, for the page's rows only."""
    values = params.snapshot()
    where_sql = " AND ".join(where)
    rows = await conn.fetch(
        f"""SELECT c.*,
                   (SELECT COUNT(*) FROM investigation_candidate_observations o
                    WHERE o.candidate_id = c.id) AS observation_count,
                   t.name AS target_name, t.url AS target_url
            FROM (SELECT c.id, c.last_seen_at FROM investigation_candidates c WHERE {where_sql}
                  ORDER BY c.last_seen_at DESC, c.id DESC LIMIT {int(limit)} OFFSET {int(offset)}) page
            JOIN investigation_candidates c ON c.id = page.id
            LEFT JOIN targets t ON t.id = COALESCE(c.target_id, c.device_target_id)
            ORDER BY page.last_seen_at DESC, page.id DESC""",
        *values,
    )
    total = await conn.fetchval(f"SELECT COUNT(*) FROM investigation_candidates c WHERE {where_sql}", *values)
    return list(rows), int(total or 0)


async def candidates_page(conn: Any, page: Page, *, where: list[str], params: SqlParams,
                          filters: Mapping[str, Any], transform: Any) -> dict[str, Any]:
    plan = CANDIDATES_V1.plan(page, filters=filters)
    where = where + plan.filter_clauses(params)
    count_values = params.snapshot()
    page_where = where + plan.keyset_clauses(params)
    generated_at = await snapshot_time(conn)
    rows = await conn.fetch(
        f"SELECT {plan.select_list} FROM investigation_candidates c WHERE {' AND '.join(page_where)} "
        f"ORDER BY {plan.order_by} LIMIT {plan.fetch_limit}",
        *params.values,
    )
    filtered = [clause for clause in where if clause != "true"]
    total, total_kind = await count_total(conn, page.count, from_sql="investigation_candidates c",
                                          where=filtered, values=count_values,
                                          table=CANDIDATES_V1.table)
    return plan.envelope(rows, total=total, total_kind=total_kind, generated_at=generated_at,
                         transform=transform)


__all__ = ["CANDIDATES_V1", "UNVERSIONED_ADVISORY_MODES", "candidate_filters", "candidates_page", "legacy_candidates"]
