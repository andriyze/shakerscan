"""Estate-wide rank summaries for the Service Intelligence list (``sort=risk``, ``intel=``,
``advisory_status=``).

Ranking or filtering on advisory intelligence has to look at every target in scope before the
first page is cut, or a page holds whatever happened to sort first by id. ``target_inventory``
reads one target with about a dozen statements, which is right for a page of rows and far too slow
for an owner estate of thousands of targets. This module reads the same evidence for a whole chunk
of targets in a handful of statements (each per-target statement run as a ``LATERAL`` over the
chunk, so its own ``ORDER BY``/``LIMIT`` window still applies per target), validates it with the
same validators and derives the same services with the same pure functions. It keeps only the
few numbers a rank or filter reads, never the inventories, so memory stays bounded by one chunk.
"""
from __future__ import annotations

import json
import re
from typing import Any, Iterable, Mapping
import uuid

from .advisory_lookup import advisory_evaluation
from .hunt_service_sources import (
    HUNT_SOURCES_SQL, MAX_HUNT_SOURCES, MAX_RECEIPT_BYTES, SERVICE_OBSERVATION_KINDS, validated_hunt_source,
)
from .service_intel import enrich_service
from .service_inventory import attach_findings, build_inventory
from .service_rows import (
    MAX_VERIFY_FINDINGS, MAX_VERIFY_SCANS, VERIFY_ACTIONS_SQL, VERIFY_FINDINGS_SQL, VERIFY_SCANS_SQL,
    attach_verification, candidate_check_ids, listener_groups, severity_counts,
)

#: Targets whose evidence is read together. Bounds the memory of one step, not the scope.
RANK_CHUNK = 250

_UUID_TEXT = "'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'"


def lateral(sql: str, mapping: Mapping[int, str]) -> str:
    """``sql`` with its positional parameters renamed: a per-target statement becomes the body of a
    ``LATERAL`` over the chunk, and stays the very statement the single-target read runs."""
    return re.sub(r"\$(\d+)", lambda match: mapping.get(int(match.group(1)), match.group(0)), sql)


def scan_sources_batch_sql(scan_sources_sql: str) -> str:
    body = lateral(scan_sources_sql, {1: "t.id", 2: "$2"})
    # The manifest the result names, joined here instead of read one statement per action; the
    # store's validator still checks the stored manifest against that reference.
    return f"""SELECT t.id AS __owner_id, src.*, m.id AS __manifest_id,
       m.manifest_json AS __manifest_json, m.observations_json AS __observations_json
FROM unnest($1::uuid[]) AS t(id)
CROSS JOIN LATERAL ({body}) src
LEFT JOIN scan_observation_manifests m
  ON m.id = CASE WHEN lower(src.result_json->'observation_manifest_ref'->>'manifest_id') ~ {_UUID_TEXT}
                 THEN (src.result_json->'observation_manifest_ref'->>'manifest_id')::uuid END
 AND m.scan_id = src.scan_id AND m.action_id = src.action_id
ORDER BY t.id, src.finished_at DESC NULLS LAST, src.scan_id, src.action_id"""


def device_sources_batch_sql(device_sources_sql: str) -> str:
    body = lateral(device_sources_sql, {1: "t.id", 2: "t.changed_at", 3: "$3"})
    return f"""SELECT t.id AS __owner_id, src.*
FROM unnest($1::uuid[], $2::timestamptz[]) AS t(id, changed_at)
CROSS JOIN LATERAL ({body}) src
ORDER BY t.id, src.transport, src.port, src.id"""


HUNT_SOURCES_BATCH_SQL = f"""SELECT t.kind AS __owner_kind, t.id AS __owner_id, src.*
FROM unnest($1::text[], $2::uuid[]) AS t(kind, id)
CROSS JOIN LATERAL ({lateral(HUNT_SOURCES_SQL, {1: "t.kind", 2: "t.id"})}) src
ORDER BY t.kind, t.id, src.finished_at DESC, src.id"""

VERIFY_SCANS_BATCH_SQL = f"""SELECT t.id AS __owner_id, src.*
FROM unnest($1::uuid[]) AS t(id)
CROSS JOIN LATERAL ({lateral(VERIFY_SCANS_SQL, {1: "t.id"})}) src
ORDER BY t.id, src.created_at DESC, src.id"""

VERIFY_FINDINGS_BATCH_SQL = f"""SELECT t.id AS __owner_id, src.*
FROM jsonb_to_recordset($1::jsonb) AS t(id uuid, wanted text[])
CROSS JOIN LATERAL ({lateral(VERIFY_FINDINGS_SQL, {1: "t.id", 2: "t.wanted", 3: "$2"})}) src"""


def findings_batch_sql(findings_sql: str) -> str:
    return f"""SELECT t.id AS __owner_id, src.*
FROM unnest($1::uuid[]) AS t(id)
CROSS JOIN LATERAL ({lateral(findings_sql, {1: "t.id"})}) src"""


class _JoinedManifest:
    """The manifest row the batch read joined, answered where the store would read it."""

    def __init__(self, row: Mapping[str, Any]):
        self.row = row

    async def fetchrow(self, _sql: str, manifest_id: Any, scan_id: Any, action_id: Any) -> dict[str, Any] | None:
        row = self.row
        if (row.get("__manifest_id") is None or str(row["__manifest_id"]) != str(manifest_id)
                or str(row["scan_id"]) != str(scan_id) or row["action_id"] != action_id):
            return None
        return {"manifest_json": row["__manifest_json"], "observations_json": row["__observations_json"]}


def _owner_rows(rows: Iterable[Any], key: Any = lambda row: row["__owner_id"]) -> dict[Any, list[dict[str, Any]]]:
    grouped: dict[Any, list[dict[str, Any]]] = {}
    for raw in rows:
        row = dict(raw)
        grouped.setdefault(key(row), []).append(row)
    return grouped


def _strip(row: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in row.items() if not key.startswith("__")}


def intel_counts(services: Iterable[Mapping[str, Any]]) -> tuple[int, int]:
    """KEV and curated-briefing candidates over a target's listeners."""
    kev = briefed = 0
    for service in services:
        if not isinstance(service, Mapping):
            continue
        for candidate in service.get("cve_candidates") or ():
            if not isinstance(candidate, Mapping):
                continue
            kev += bool(candidate.get("known_exploited"))
            briefed += bool(candidate.get("briefing"))
    return kev, briefed


def advisory_status(observed: bool, evaluation: Any) -> str:
    if not observed:
        return "not_observed"
    if not isinstance(evaluation, Mapping):
        return "unresolved"
    counts = evaluation.get("status_counts") or {}
    if int(counts.get("affected") or 0) > 0:
        return "affected"
    if int(counts.get("unresolved") or 0) > 0:
        return "unresolved"
    return "not_affected"


def summary_of(item: Mapping[str, Any]) -> dict[str, Any]:
    """The rank summary of a full ``target_inventory`` result (the reference the batch matches)."""
    services = [service for service in item.get("services") or () if isinstance(service, Mapping)]
    kev, briefed = intel_counts(services)
    return {
        "kind": item.get("kind"), "id": str(item.get("id")), "kev": kev, "briefed": briefed,
        "severity_counts": dict(item.get("severity_counts") or {}), "services": len(services),
        "advisory_status": advisory_status(bool(item.get("observed", bool(services))),
                                           item.get("advisory_evaluation")),
    }


async def rank_summaries(conn: Any, targets: list[dict[str, Any]], snapshot: Mapping[str, Any], matcher: Any,
                         intel_sources: Mapping[str, bool], *, advisory_id: str | None = None,
                         scan_id: str | None = None) -> list[dict[str, Any]]:
    """One rank summary per target, in ``targets`` order (rows of ``page_targets_sql``)."""
    from . import service_store as store

    statements = {
        "scan": scan_sources_batch_sql(store.SCAN_SOURCES_SQL),
        "device": device_sources_batch_sql(store.DEVICE_SOURCES_SQL),
        # A rank reads finding severity and service links only, never their proof state.
        "findings": {owner: findings_batch_sql(store.findings_sql(owner))
                     for owner in ("target_id", "device_target_id")},
    }
    out: list[dict[str, Any]] = []
    for start in range(0, len(targets), RANK_CHUNK):
        out.extend(await _chunk(conn, targets[start:start + RANK_CHUNK], snapshot, matcher, intel_sources,
                                statements, advisory_id=advisory_id, scan_id=scan_id))
    return out


async def _chunk(conn: Any, targets: list[dict[str, Any]], snapshot: Mapping[str, Any], matcher: Any,
                 intel_sources: Mapping[str, bool], statements: Mapping[str, Any], *,
                 advisory_id: str | None, scan_id: str | None) -> list[dict[str, Any]]:
    from . import service_store as store

    web = [uuid.UUID(str(t["id"])) for t in targets if t["kind"] == "web"]
    devices = [t for t in targets if t["kind"] == "device"]
    device_ids = [uuid.UUID(str(t["id"])) for t in devices]
    scan_rows = _owner_rows(await conn.fetch(statements["scan"], web, store.MAX_SOURCES + 1)) if web else {}
    device_rows = _owner_rows(await conn.fetch(
        statements["device"], device_ids, [t.get("locator_changed_at") for t in devices], store.MAX_SERVICES + 1,
    )) if devices else {}
    hunt_rows = _owner_rows(await conn.fetch(
        HUNT_SOURCES_BATCH_SQL, [t["kind"] for t in targets], [uuid.UUID(str(t["id"])) for t in targets],
        MAX_RECEIPT_BYTES, list(SERVICE_OBSERVATION_KINDS), MAX_HUNT_SOURCES + 1,
    ), key=lambda row: (row["__owner_kind"], row["__owner_id"])) if targets else {}
    finding_rows: dict[str, dict[Any, list[dict[str, Any]]]] = {"web": {}, "device": {}}
    if web:
        finding_rows["web"] = _owner_rows(await conn.fetch(
            statements["findings"]["target_id"], web, store.MAX_FINDINGS + 1))
    if devices:
        finding_rows["device"] = _owner_rows(await conn.fetch(
            statements["findings"]["device_target_id"], device_ids, store.MAX_FINDINGS + 1))

    assessed: list[tuple[dict[str, Any], list[dict[str, Any]]]] = []
    wanted: dict[uuid.UUID, list[str]] = {}
    for target in targets:
        target_id = uuid.UUID(str(target["id"]))
        sources: list[dict[str, Any]] = []
        if target["kind"] == "web":
            for row in scan_rows.get(target_id, [])[:store.MAX_SOURCES]:
                try:
                    source = await store.validated_scan_source(_JoinedManifest(row), _strip(row))
                except ValueError:
                    continue
                if source:
                    sources.append(source)
        else:
            sources.extend(store.device_source(_strip(row)) for row in device_rows.get(target_id, [])[:store.MAX_SERVICES])
        for row in hunt_rows.get((target["kind"], target_id), [])[:MAX_HUNT_SOURCES]:
            try:
                sources.append(validated_hunt_source(_strip(row), target))
            except ValueError:
                continue
        services, _rejected = build_inventory(target, sources)
        services = services[:store.MAX_SERVICES]
        if scan_id is not None:
            services = [service for service in services
                        if any(item.get("scan_id") == scan_id for item in service.get("evidence") or ())]
        findings = [_strip(row) for row in finding_rows[target["kind"]].get(target_id, [])[:store.MAX_FINDINGS]]
        attach_findings(target, services, findings)
        for service in services:
            enrich_service(service, snapshot, matcher, intel_sources)
        checks = sorted({check for service in services for candidate in service.get("cve_candidates") or ()
                         for check in candidate_check_ids(candidate)})
        if target["kind"] == "web" and checks:
            wanted[target_id] = checks
        assessed.append((target, services))

    records = await _verification(conn, wanted)
    empty = {"scans": [], "actions": {}, "findings": []}
    out = []
    for target, services in assessed:
        target_id = uuid.UUID(str(target["id"]))
        attach_verification(target, services, records.get(target_id, empty) if target_id in wanted else empty)
        groups = listener_groups(services)
        kev, briefed = intel_counts(services)
        evaluation = advisory_evaluation(services, snapshot, advisory_id, intel_sources) if advisory_id else None
        out.append({
            "kind": target["kind"], "id": str(target_id), "kev": kev, "briefed": briefed,
            "severity_counts": severity_counts(groups), "services": len(services),
            "advisory_status": advisory_status(bool(services), evaluation),
        })
    return out


async def _verification(conn: Any, wanted: Mapping[uuid.UUID, list[str]]) -> dict[uuid.UUID, dict[str, Any]]:
    """``verification_records`` for every web target that has a check to look up, in three reads."""
    if not wanted:
        return {}
    ids = list(wanted)
    scans = _owner_rows(await conn.fetch(VERIFY_SCANS_BATCH_SQL, ids, MAX_VERIFY_SCANS))
    scan_ids = [row["id"] for rows in scans.values() for row in rows]
    actions: dict[str, list[dict[str, Any]]] = {}
    if scan_ids:
        for row in await conn.fetch(VERIFY_ACTIONS_SQL, scan_ids):
            actions.setdefault(str(row["scan_id"]), []).append(dict(row))
    findings = _owner_rows(await conn.fetch(
        VERIFY_FINDINGS_BATCH_SQL,
        json.dumps([{"id": str(target_id), "wanted": checks} for target_id, checks in wanted.items()]),
        MAX_VERIFY_FINDINGS,
    ))
    out = {}
    for target_id in ids:
        own = [_strip(row) for row in scans.get(target_id, [])]
        out[target_id] = {
            "scans": own,
            "actions": {str(row["id"]): actions[str(row["id"])] for row in own if str(row["id"]) in actions},
            "findings": [_strip(row) for row in findings.get(target_id, [])],
        }
    return out
