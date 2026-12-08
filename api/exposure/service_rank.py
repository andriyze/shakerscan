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

from collections import OrderedDict
from datetime import datetime, timezone
import hashlib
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
from . import service_sources as store
from .service_rows import (
    MAX_VERIFY_FINDINGS, MAX_VERIFY_SCANS, VERIFY_ACTIONS_SQL, VERIFY_FINDINGS_SQL, VERIFY_SCANS_SQL,
    attach_verification, candidate_check_ids, listener_groups, severity_counts,
)

#: Targets whose change tokens are read together. Bounds one step, not the scope.
RANK_CHUNK = 250
#: Stored evidence (manifests and Hunt receipts) fetched in one statement; a target over it alone
#: is still read, by itself. Bounds the memory of a first (uncached) rank.
CONTENT_BATCH_BYTES = 32 * 1024 * 1024
#: Rank summaries kept per process. An entry is a few hundred bytes of fixed shape (a key, two
#: digests, a few check ids and integers), so this also bounds the cache's memory (~10-20 MB).
RANK_CACHE_ENTRIES = 20_000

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
       m.manifest_json AS __manifest_json,
       -- Over the read budget: never fetched; the validator then rejects the source, as the
       -- single-target read does after reading it.
       CASE WHEN m.size_bytes <= $3 AND m.observation_count <= $4 THEN m.observations_json END
         AS __observations_json
FROM unnest($1::uuid[]) AS t(id)
CROSS JOIN LATERAL ({body}) src
LEFT JOIN scan_observation_manifests m
  ON m.id = CASE WHEN lower(src.result_json->'observation_manifest_ref'->>'manifest_id') ~ {_UUID_TEXT}
                 THEN (src.result_json->'observation_manifest_ref'->>'manifest_id')::uuid END
 AND m.scan_id = src.scan_id AND m.action_id = src.action_id
ORDER BY t.id, src.finished_at DESC NULLS LAST, src.scan_id, src.action_id"""


def scan_meta_batch_sql(scan_sources_sql: str) -> str:
    """What the rank's change token reads of the Scan sources: a digest of each action row and the
    joined manifest's identity and size, never the observations."""
    body = lateral(scan_sources_sql, {1: "t.id", 2: "$2"})
    return f"""SELECT t.id AS __owner_id, md5(to_jsonb(src)::text) AS row_md5, m.id AS manifest_id,
       m.manifest_digest, m.size_bytes, m.observation_count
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

# The change token's view of Hunt evidence: a digest of each settlement row (receipt included,
# hashed in the database) and its size, never the receipt itself.
HUNT_META_BATCH_SQL = f"""SELECT t.kind AS __owner_kind, t.id AS __owner_id, md5(to_jsonb(src)::text) AS row_md5,
       COALESCE(octet_length(src.receipt_json::text), 0) AS receipt_bytes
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


class RankCache:
    """Process-local LRU of rank summaries.

    The key names the target and the query parts that change a summary (``advisory_id``,
    ``scan_id``); the entry keeps the change token it was computed under. A summary is reused only
    when the token read now is identical: every evidence row the rank reads (Scan action rows and
    their manifests' identity, device service rows, Hunt settlement rows, active findings), the
    target's locator fields, the advisory snapshot, the operator's intelligence sources and the
    UTC day (service freshness ages). Verification records are compared separately, against the
    checks the cached summary looked up. Every input is compared, so a stale entry is never served;
    an evicted or mismatched one is recomputed."""

    def __init__(self, max_entries: int):
        self.max_entries = max_entries
        self._entries: OrderedDict[tuple, tuple] = OrderedDict()

    def get(self, key: tuple) -> tuple | None:
        entry = self._entries.get(key)
        if entry is not None:
            self._entries.move_to_end(key)
        return entry

    def put(self, key: tuple, entry: tuple) -> None:
        self._entries[key] = entry
        self._entries.move_to_end(key)
        while len(self._entries) > self.max_entries:
            self._entries.popitem(last=False)

    def clear(self) -> None:
        self._entries.clear()

    def __len__(self) -> int:
        return len(self._entries)


CACHE = RankCache(RANK_CACHE_ENTRIES)


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, default=str, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _unordered(rows: Iterable[Mapping[str, Any]]) -> list[str]:
    """Rows as an order-free token part (a statement without an outer ORDER BY)."""
    return sorted(json.dumps({k: v for k, v in row.items() if not k.startswith("__")}, default=str, sort_keys=True)
                  for row in rows)


def _records_digest(records: Mapping[str, Any]) -> str:
    return _digest({
        "scans": _unordered(records.get("scans") or ()),
        "actions": {scan: _unordered(rows) for scan, rows in (records.get("actions") or {}).items()},
        "findings": _unordered(records.get("findings") or ()),
    })


def _memoized(matcher: Any) -> Any:
    """The advisory matcher, answering a repeated query from memory for one rank. It is a pure
    function of the snapshot's records and the query; an estate repeats a few product/version
    identities across thousands of listeners. Bounded by the distinct queries of one rank."""
    if matcher is None:
        return None
    memo: dict[tuple, tuple] = {}

    def match(records: Any, **query: Any) -> tuple:
        key = (id(records), tuple(sorted(query.items())))
        found = memo.get(key)
        if found is None:
            found = memo[key] = tuple(matcher(records, **query))
        return found
    return match


def _snapshot_key(snapshot: Mapping[str, Any]) -> list[Any]:
    return [snapshot.get("status"), snapshot.get("snapshot_sha256"), snapshot.get("generated_at"),
            snapshot.get("source"), len(snapshot.get("advisories") or ())]


def _summary(target: Mapping[str, Any], services: list[dict[str, Any]], snapshot: Mapping[str, Any],
             intel_sources: Mapping[str, bool], advisory_id: str | None) -> dict[str, Any]:
    groups = listener_groups(services)
    kev, briefed = intel_counts(services)
    evaluation = advisory_evaluation(services, snapshot, advisory_id, intel_sources) if advisory_id else None
    return {
        "kind": target["kind"], "id": str(target["id"]), "kev": kev, "briefed": briefed,
        "severity_counts": severity_counts(groups), "services": len(services),
        "advisory_status": advisory_status(bool(services), evaluation),
    }


async def rank_summaries(conn: Any, targets: list[dict[str, Any]], snapshot: Mapping[str, Any], matcher: Any,
                         intel_sources: Mapping[str, bool], *, advisory_id: str | None = None,
                         scan_id: str | None = None, cache: RankCache | None = None) -> list[dict[str, Any]]:
    """One rank summary per target, in ``targets`` order (rows of ``page_targets_sql``)."""
    statements = {
        "scan_meta": scan_meta_batch_sql(store.SCAN_SOURCES_SQL),
        "scan": scan_sources_batch_sql(store.SCAN_SOURCES_SQL),
        "device": device_sources_batch_sql(store.DEVICE_SOURCES_SQL),
        # A rank reads finding severity and service links only, never their proof state.
        "findings": {owner: findings_batch_sql(store.findings_sql(owner))
                     for owner in ("target_id", "device_target_id")},
    }
    matcher = _memoized(matcher)
    context = [_snapshot_key(snapshot), sorted((intel_sources or {}).items()), advisory_id, scan_id,
               datetime.now(timezone.utc).date().isoformat()]
    out: list[dict[str, Any]] = []
    for start in range(0, len(targets), RANK_CHUNK):
        out.extend(await _chunk(conn, targets[start:start + RANK_CHUNK], snapshot, matcher, intel_sources,
                                statements, context, CACHE if cache is None else cache,
                                advisory_id=advisory_id, scan_id=scan_id))
    return out


async def _chunk(conn: Any, targets: list[dict[str, Any]], snapshot: Mapping[str, Any], matcher: Any,
                 intel_sources: Mapping[str, bool], statements: Mapping[str, Any], context: list[Any],
                 cache: RankCache, *, advisory_id: str | None, scan_id: str | None) -> list[dict[str, Any]]:
    ids = {id(target): uuid.UUID(str(target["id"])) for target in targets}
    web = [ids[id(t)] for t in targets if t["kind"] == "web"]
    devices = [t for t in targets if t["kind"] == "device"]
    device_ids = [ids[id(t)] for t in devices]
    # The change token: every evidence row the rank reads, without the stored evidence itself.
    scan_meta = _owner_rows(await conn.fetch(statements["scan_meta"], web, store.MAX_SOURCES + 1)) if web else {}
    device_rows = _owner_rows(await conn.fetch(
        statements["device"], device_ids, [t.get("locator_changed_at") for t in devices], store.MAX_SERVICES + 1,
    )) if devices else {}
    hunt_meta = _owner_rows(await conn.fetch(
        HUNT_META_BATCH_SQL, [t["kind"] for t in targets], [ids[id(t)] for t in targets],
        MAX_RECEIPT_BYTES, list(SERVICE_OBSERVATION_KINDS), MAX_HUNT_SOURCES + 1,
    ), key=lambda row: (row["__owner_kind"], row["__owner_id"])) if targets else {}
    finding_rows: dict[str, dict[Any, list[dict[str, Any]]]] = {"web": {}, "device": {}}
    if web:
        finding_rows["web"] = _owner_rows(await conn.fetch(
            statements["findings"]["target_id"], web, store.MAX_FINDINGS + 1))
    if devices:
        finding_rows["device"] = _owner_rows(await conn.fetch(
            statements["findings"]["device_target_id"], device_ids, store.MAX_FINDINGS + 1))

    def own(rows: Mapping[Any, list[dict[str, Any]]], key: Any) -> list[dict[str, Any]]:
        return rows.get(key, [])

    tokens: dict[int, str] = {}
    hits: dict[int, tuple] = {}
    for target in targets:
        target_id, kind = ids[id(target)], target["kind"]
        tokens[id(target)] = _digest([
            context, kind, target_id, target.get("locator"), target.get("root_domain"),
            target.get("locator_generation"), target.get("locator_changed_at"),
            [_strip(row) for row in own(scan_meta, target_id)] if kind == "web" else None,
            [_strip(row) for row in own(device_rows, target_id)] if kind == "device" else None,
            [_strip(row) for row in own(hunt_meta, (kind, target_id))],
            _unordered(own(finding_rows[kind], target_id)),
        ])
        entry = cache.get((kind, target_id, advisory_id, scan_id))
        if entry is not None and entry[0] == tokens[id(target)]:
            hits[id(target)] = entry

    async def assess(group: list[dict[str, Any]]) -> dict[int, list[dict[str, Any]]]:
        """Services of ``group`` from its stored evidence, read in byte-bounded batches."""
        services: dict[int, list[dict[str, Any]]] = {}
        batch: list[dict[str, Any]] = []
        size = 0

        def weight(target: Mapping[str, Any]) -> int:
            target_id, kind = ids[id(target)], target["kind"]
            scans = sum(int(row["size_bytes"] or 0) for row in own(scan_meta, target_id)
                        if (row["size_bytes"] or 0) <= store.MAX_SOURCE_BYTES) if kind == "web" else 0
            return scans + sum(int(row["receipt_bytes"]) for row in own(hunt_meta, (kind, target_id)))

        async def flush() -> None:
            if not batch:
                return
            batch_web = [ids[id(t)] for t in batch if t["kind"] == "web"]
            scan_rows = _owner_rows(await conn.fetch(
                statements["scan"], batch_web, store.MAX_SOURCES + 1, store.MAX_SOURCE_BYTES,
                store.MAX_SERVICES * 4)) if batch_web else {}
            hunt_rows = _owner_rows(await conn.fetch(
                HUNT_SOURCES_BATCH_SQL, [t["kind"] for t in batch], [ids[id(t)] for t in batch],
                MAX_RECEIPT_BYTES, list(SERVICE_OBSERVATION_KINDS), MAX_HUNT_SOURCES + 1,
            ), key=lambda row: (row["__owner_kind"], row["__owner_id"]))
            for target in batch:
                services[id(target)] = await _services(
                    store, target, ids[id(target)], own(scan_rows, ids[id(target)]),
                    own(device_rows, ids[id(target)]), own(hunt_rows, (target["kind"], ids[id(target)])),
                    own(finding_rows[target["kind"]], ids[id(target)]), snapshot, matcher, intel_sources,
                    scan_id=scan_id)
            batch.clear()

        for target in group:
            cost = weight(target)
            if batch and size + cost > CONTENT_BATCH_BYTES:
                await flush()
                size = 0
            batch.append(target)
            size += cost
        await flush()
        return services

    misses = [target for target in targets if id(target) not in hits]
    assessed = await assess(misses)
    wanted: dict[uuid.UUID, list[str]] = {}
    for target in targets:
        checks = list(hits[id(target)][1]) if id(target) in hits else _checks(assessed[id(target)])
        if target["kind"] == "web" and checks:
            wanted[ids[id(target)]] = checks
    records = await _verification(conn, wanted)
    empty = {"scans": [], "actions": {}, "findings": []}

    def verify_token(target: Mapping[str, Any]) -> str | None:
        target_id = ids[id(target)]
        return _records_digest(records[target_id]) if target_id in wanted else None

    stale = [target for target in targets if id(target) in hits and hits[id(target)][2] != verify_token(target)]
    assessed.update(await assess(stale))
    out = []
    for target in targets:
        key = id(target)
        target_id = ids[key]
        if key in hits and key not in assessed:
            out.append(dict(hits[key][3], severity_counts=dict(hits[key][3]["severity_counts"])))
            continue
        services = assessed[key]
        checks = _checks(services)
        if target["kind"] == "web" and checks and checks != wanted.get(target_id):
            # Same inputs give the same checks; read their records if that ever does not hold.
            wanted[target_id] = checks
            records.update(await _verification(conn, {target_id: checks}))
        own_records = records.get(target_id, empty) if target["kind"] == "web" and checks else empty
        attach_verification(target, services, own_records)
        summary = _summary(target, services, snapshot, intel_sources, advisory_id)
        cache.put((target["kind"], target_id, advisory_id, scan_id), (
            tokens[key], tuple(checks if target["kind"] == "web" else ()),
            _records_digest(own_records) if target["kind"] == "web" and checks else None, summary))
        out.append(dict(summary, severity_counts=dict(summary["severity_counts"])))
    return out


def _checks(services: list[dict[str, Any]]) -> list[str]:
    return sorted({check for service in services for candidate in service.get("cve_candidates") or ()
                   for check in candidate_check_ids(candidate)})


async def _services(store: Any, target: Mapping[str, Any], target_id: uuid.UUID, scan_rows: list[dict[str, Any]],
                    device_rows: list[dict[str, Any]], hunt_rows: list[dict[str, Any]],
                    finding_rows: list[dict[str, Any]], snapshot: Mapping[str, Any], matcher: Any,
                    intel_sources: Mapping[str, bool], *, scan_id: str | None) -> list[dict[str, Any]]:
    """One target's enriched services, exactly as ``target_inventory`` derives them."""
    sources: list[dict[str, Any]] = []
    if target["kind"] == "web":
        for row in scan_rows[:store.MAX_SOURCES]:
            try:
                source = await store.validated_scan_source(_JoinedManifest(row), _strip(row))
            except ValueError:
                continue
            if source:
                sources.append(source)
    else:
        sources.extend(store.device_source(_strip(row)) for row in device_rows[:store.MAX_SERVICES])
    for row in hunt_rows[:MAX_HUNT_SOURCES]:
        try:
            sources.append(validated_hunt_source(_strip(row), target))
        except ValueError:
            continue
    services, _rejected = build_inventory(target, sources)
    services = services[:store.MAX_SERVICES]
    if scan_id is not None:
        services = [service for service in services
                    if any(item.get("scan_id") == scan_id for item in service.get("evidence") or ())]
    attach_findings(target, services, [_strip(row) for row in finding_rows[:store.MAX_FINDINGS]])
    for service in services:
        enrich_service(service, snapshot, matcher, intel_sources)
    return services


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
