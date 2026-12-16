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

import asyncio
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import functools
import hashlib
import json
import logging
import re
import time
from typing import Any, Iterable, Mapping
import uuid

from .advisory_lookup import advisory_evaluation
from .hunt_service_sources import (
    HUNT_SOURCES_SQL, MAX_HUNT_SOURCES, MAX_RECEIPT_BYTES, SERVICE_OBSERVATION_KINDS, validated_hunt_source,
)
from .intel_sources import load_intel_sources
from .service_intel import enrich_service
from .service_inventory import attach_findings, build_inventory
from . import service_sources as store
from .service_rows import (
    MAX_VERIFY_FINDINGS, MAX_VERIFY_SCANS, VERIFY_ACTIONS_SQL, VERIFY_FINDINGS_SQL, VERIFY_SCANS_SQL,
    attach_verification, candidate_check_ids, listener_groups, severity_counts,
)

logger = logging.getLogger(__name__)

#: Targets whose change tokens are read together. Bounds one step, not the scope.
RANK_CHUNK = 250
#: Stored evidence (manifests and Hunt receipts) fetched in one statement; a target over it alone
#: is still read, by itself. Bounds the memory of a first (uncached) rank.
CONTENT_BATCH_BYTES = 32 * 1024 * 1024
#: Rank summaries kept per process. An entry is a few hundred bytes of fixed shape (a key, two
#: digests, a few check ids and integers), so this also bounds the cache's memory (~10-20 MB).
RANK_CACHE_ENTRIES = 20_000
#: A ranked request computes this many missing summaries itself, on its own connection, so a
#: routine miss (a Scan finished on one target, a finding changed) is
#: answered complete. More misses than this, a cold estate, are ranked by the background job.
INLINE_RANK_TARGETS = RANK_CHUNK
#: The request's own ranking stops after this long; what is left goes to the background job.
INLINE_RANK_SECONDS = 1.0
#: A ranked request reads the cached summaries of its whole scope (one chunk at a time) for at most
#: this long; a chunk not read by then is served as not ranked yet and left to the background job.
#: Separate from ``INLINE_RANK_SECONDS``: computing misses must never cut the reads of cached ones.
RANK_READ_SECONDS = 1.5
#: Misses computed per step of a request's own ranking (the budget is checked between steps).
INLINE_RANK_STEP = 25
#: Oversized contexts (more targets than the shared cache holds) kept resident, least recently used
#: first out. Each holds one summary per target of its scope.
LARGE_CONTEXTS = 2
#: Distinct scopes waiting for a free job slot; a scope dropped here is queued again by its next request.
MAX_PENDING = 16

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
    target's locator fields, the advisory snapshot and the operator's intelligence sources.
    Verification records are compared separately, against the checks the cached summary looked up.
    An entry also keeps the UTC day it was computed on (service freshness ages with the clock, not
    with any input): the API's list route serves an entry whose inputs are unchanged but whose day
    is past (stale-while-revalidate) and has the background job recompute it; every other reader
    recomputes it. Every input is compared, so an entry whose evidence changed is never served; an
    evicted or mismatched one is recomputed."""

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


def _statements() -> dict[str, Any]:
    return {
        "scan_meta": scan_meta_batch_sql(store.SCAN_SOURCES_SQL),
        "scan": scan_sources_batch_sql(store.SCAN_SOURCES_SQL),
        "device": device_sources_batch_sql(store.DEVICE_SOURCES_SQL),
        # A rank reads finding severity and service links only, never their proof state.
        "findings": {owner: findings_batch_sql(store.findings_sql(owner))
                     for owner in ("target_id", "device_target_id")},
    }


_MATCHING_INTEL_KEYS = ("curated_briefings", "vendor_declared_ranges")


def _matching_intel_sources(intel_sources: Mapping[str, bool] | None) -> tuple[tuple[str, bool], ...]:
    if not intel_sources:
        return ()
    return tuple((k, bool(intel_sources.get(k))) for k in _MATCHING_INTEL_KEYS if k in intel_sources)


def _context(snapshot: Mapping[str, Any], intel_sources: Mapping[str, bool], advisory_id: str | None,
             scan_id: str | None) -> list[Any]:
    return [_snapshot_key(snapshot), list(_matching_intel_sources(intel_sources)), advisory_id, scan_id]


def utc_day() -> str:
    """The UTC day a summary is computed on (service freshness ages with it)."""
    return datetime.now(timezone.utc).date().isoformat()


#: The rank's CPU work (validating stored evidence, rebuilding inventories, advisory matching)
#: runs here, never on the API event loop; one thread, so a rank never takes more than one core.
_EXECUTOR = ThreadPoolExecutor(max_workers=1, thread_name_prefix="exposure-rank")


async def _off_loop(function: Any, *args: Any) -> Any:
    return await asyncio.get_running_loop().run_in_executor(_EXECUTOR, functools.partial(function, *args))


@dataclass
class _Chunk:
    """One chunk's change tokens and cheap evidence rows, and which summaries are fresh."""
    targets: list[dict[str, Any]]
    ids: dict[int, uuid.UUID]
    scan_meta: dict[Any, list[dict[str, Any]]]
    device_rows: dict[Any, list[dict[str, Any]]]
    hunt_meta: dict[Any, list[dict[str, Any]]]
    finding_rows: dict[str, dict[Any, list[dict[str, Any]]]]
    tokens: dict[int, str]
    fresh: dict[int, dict[str, Any]] = field(default_factory=dict)
    misses: list[dict[str, Any]] = field(default_factory=list)
    #: The UTC day the chunk was read on; computed summaries are stored under it.
    day: str = ""
    #: Summaries served although computed on an earlier day (``serve_past_day`` only).
    past_day: int = 0

    def own(self, rows: Mapping[Any, list[dict[str, Any]]], key: Any) -> list[dict[str, Any]]:
        return rows.get(key, [])


async def _read_chunk(conn: Any, targets: list[dict[str, Any]], statements: Mapping[str, Any], context: list[Any],
                      cache: RankCache, *, advisory_id: str | None, scan_id: str | None,
                      serve_past_day: bool = False) -> _Chunk:
    """The chunk's tokens and fresh summaries. An entry from an earlier UTC day whose inputs are
    unchanged is served (and counted in ``past_day``) with ``serve_past_day``, else recomputed."""
    day = utc_day()
    ids = {id(target): uuid.UUID(str(target["id"])) for target in targets}
    web = [ids[id(t)] for t in targets if t["kind"] == "web"]
    devices = [t for t in targets if t["kind"] == "device"]
    device_ids = [ids[id(t)] for t in devices]
    chunk = _Chunk(
        targets=targets, ids=ids,
        scan_meta=_owner_rows(await conn.fetch(statements["scan_meta"], web, store.MAX_SOURCES + 1)) if web else {},
        device_rows=_owner_rows(await conn.fetch(
            statements["device"], device_ids, [t.get("locator_changed_at") for t in devices],
            store.MAX_SERVICES + 1)) if devices else {},
        hunt_meta=_owner_rows(await conn.fetch(
            HUNT_META_BATCH_SQL, [t["kind"] for t in targets], [ids[id(t)] for t in targets],
            MAX_RECEIPT_BYTES, list(SERVICE_OBSERVATION_KINDS), MAX_HUNT_SOURCES + 1,
        ), key=lambda row: (row["__owner_kind"], row["__owner_id"])) if targets else {},
        finding_rows={
            "web": _owner_rows(await conn.fetch(
                statements["findings"]["target_id"], web, store.MAX_FINDINGS + 1)) if web else {},
            "device": _owner_rows(await conn.fetch(
                statements["findings"]["device_target_id"], device_ids, store.MAX_FINDINGS + 1)) if devices else {},
        },
        tokens={}, day=day,
    )
    hits: dict[int, tuple] = {}
    for target in targets:
        target_id, kind = ids[id(target)], target["kind"]
        chunk.tokens[id(target)] = _digest([
            context, kind, target_id, target.get("locator"), target.get("root_domain"),
            target.get("locator_generation"), target.get("locator_changed_at"),
            [_strip(row) for row in chunk.own(chunk.scan_meta, target_id)] if kind == "web" else None,
            [_strip(row) for row in chunk.own(chunk.device_rows, target_id)] if kind == "device" else None,
            [_strip(row) for row in chunk.own(chunk.hunt_meta, (kind, target_id))],
            _unordered(chunk.own(chunk.finding_rows[kind], target_id)),
        ])
        entry = cache.get((kind, target_id, advisory_id, scan_id))
        if entry is not None and entry[0] == chunk.tokens[id(target)]:
            hits[id(target)] = entry
    # A cached summary that looked up checks is fresh only while their verification records are.
    wanted = {ids[key]: list(entry[1]) for key, entry in hits.items() if entry[1]}
    records = await _verification(conn, wanted)
    for target in targets:
        entry = hits.get(id(target))
        if entry is not None and entry[2] == (_records_digest(records[ids[id(target)]]) if entry[1] else None) \
                and (entry[4] == day or serve_past_day):
            chunk.fresh[id(target)] = entry[3]
            chunk.past_day += entry[4] != day
        else:
            chunk.misses.append(target)
    return chunk


def _assess_batch(batch: list[tuple[dict[str, Any], uuid.UUID, list, list, list, list]], snapshot: Mapping[str, Any],
                  matcher: Any, intel_sources: Mapping[str, bool], scan_id: str | None) -> list[list[dict[str, Any]]]:
    """In the rank thread: each target's services from its prefetched rows (no database)."""
    async def run() -> list[list[dict[str, Any]]]:
        return [await _services(store, target, target_id, scans, devices, hunts, findings, snapshot, matcher,
                                intel_sources, scan_id=scan_id)
                for target, target_id, scans, devices, hunts, findings in batch]
    return asyncio.run(run())


def _finish_batch(items: list[tuple[dict[str, Any], list[dict[str, Any]], Mapping[str, Any]]],
                  snapshot: Mapping[str, Any], intel_sources: Mapping[str, bool],
                  advisory_id: str | None) -> list[dict[str, Any]]:
    """In the rank thread: verification attached, then each target's summary."""
    out = []
    for target, services, records in items:
        attach_verification(target, services, records)
        out.append(_summary(target, services, snapshot, intel_sources, advisory_id))
    return out


async def _compute_chunk(conn: Any, chunk: _Chunk, statements: Mapping[str, Any], snapshot: Mapping[str, Any],
                         matcher: Any, intel_sources: Mapping[str, bool], cache: RankCache, *,
                         advisory_id: str | None, scan_id: str | None) -> None:
    """Summaries of the chunk's misses into ``chunk.fresh`` and the cache. Stored evidence is read
    in byte-bounded batches; the CPU work runs in the rank thread."""
    ids = chunk.ids
    services: dict[int, list[dict[str, Any]]] = {}

    def weight(target: Mapping[str, Any]) -> int:
        target_id, kind = ids[id(target)], target["kind"]
        scans = sum(int(row["size_bytes"] or 0) for row in chunk.own(chunk.scan_meta, target_id)
                    if (row["size_bytes"] or 0) <= store.MAX_SOURCE_BYTES) if kind == "web" else 0
        return scans + sum(int(row["receipt_bytes"]) for row in chunk.own(chunk.hunt_meta, (kind, target_id)))

    async def assess(batch: list[dict[str, Any]]) -> None:
        batch_web = [ids[id(t)] for t in batch if t["kind"] == "web"]
        scan_rows = _owner_rows(await conn.fetch(
            statements["scan"], batch_web, store.MAX_SOURCES + 1, store.MAX_SOURCE_BYTES,
            store.MAX_SERVICES * 4)) if batch_web else {}
        hunt_rows = _owner_rows(await conn.fetch(
            HUNT_SOURCES_BATCH_SQL, [t["kind"] for t in batch], [ids[id(t)] for t in batch],
            MAX_RECEIPT_BYTES, list(SERVICE_OBSERVATION_KINDS), MAX_HUNT_SOURCES + 1,
        ), key=lambda row: (row["__owner_kind"], row["__owner_id"]))
        work = [(target, ids[id(target)], chunk.own(scan_rows, ids[id(target)]),
                 chunk.own(chunk.device_rows, ids[id(target)]),
                 chunk.own(hunt_rows, (target["kind"], ids[id(target)])),
                 chunk.own(chunk.finding_rows[target["kind"]], ids[id(target)])) for target in batch]
        for target, result in zip(batch, await _off_loop(_assess_batch, work, snapshot, matcher, intel_sources,
                                                          scan_id)):
            services[id(target)] = result

    batch: list[dict[str, Any]] = []
    size = 0
    for target in chunk.misses:
        cost = weight(target)
        if batch and size + cost > CONTENT_BATCH_BYTES:
            await assess(batch)
            batch, size = [], 0
        batch.append(target)
        size += cost
    if batch:
        await assess(batch)

    checks = {id(t): _checks(services[id(t)]) if t["kind"] == "web" else [] for t in chunk.misses}
    records = await _verification(conn, {ids[key]: value for key, value in checks.items() if value})
    empty = {"scans": [], "actions": {}, "findings": []}
    items = [(t, services[id(t)], records.get(ids[id(t)], empty) if checks[id(t)] else empty) for t in chunk.misses]
    summaries = await _off_loop(_finish_batch, items, snapshot, intel_sources, advisory_id)
    for (target, _services_, own_records), summary in zip(items, summaries):
        key = id(target)
        cache.put((target["kind"], ids[key], advisory_id, scan_id), (
            chunk.tokens[key], tuple(checks[key]),
            _records_digest(own_records) if checks[key] else None, summary, chunk.day))
        chunk.fresh[key] = summary


def _copy(summary: Mapping[str, Any]) -> dict[str, Any]:
    return dict(summary, severity_counts=dict(summary["severity_counts"]))


async def rank_summaries(conn: Any, targets: list[dict[str, Any]], snapshot: Mapping[str, Any], matcher: Any,
                         intel_sources: Mapping[str, bool], *, advisory_id: str | None = None,
                         scan_id: str | None = None, cache: RankCache | None = None) -> list[dict[str, Any]]:
    """One rank summary per target, in ``targets`` order (rows of ``page_targets_sql``), every
    miss computed now. The API's list route uses ``rank_or_schedule`` instead."""
    cache = CACHE if cache is None else cache
    statements, matcher = _statements(), _memoized(matcher)
    context = _context(snapshot, intel_sources, advisory_id, scan_id)
    out: list[dict[str, Any]] = []
    for start in range(0, len(targets), RANK_CHUNK):
        chunk = await _read_chunk(conn, targets[start:start + RANK_CHUNK], statements, context, cache,
                                  advisory_id=advisory_id, scan_id=scan_id)
        if chunk.misses:
            await _compute_chunk(conn, chunk, statements, snapshot, matcher, intel_sources, cache,
                                 advisory_id=advisory_id, scan_id=scan_id)
        out.extend(_copy(chunk.fresh[id(target)]) for target in chunk.targets)
    return out


class RankWarmer:
    """One running job per process, a bounded set of started jobs and a bounded queue of scopes
    waiting for a slot (started as soon as one frees)."""

    def __init__(self, cache: RankCache, *, max_jobs: int = 4, inline_targets: int = INLINE_RANK_TARGETS,
                 inline_seconds: float = INLINE_RANK_SECONDS, read_seconds: float = RANK_READ_SECONDS):
        self.cache = cache
        self.read_seconds = read_seconds
        self._scope_rank_cache: OrderedDict = OrderedDict()
        # Stale-while-revalidate fallback keyed by (scope, context, target membership) without
        # the estate watermark so active scans churning scans/findings cannot trap sort=risk in
        # "warming" forever while background refreshes run.
        self._stale_scope_cache: OrderedDict = OrderedDict()
        self._max_jobs = max_jobs
        self.inline_targets = inline_targets
        self.inline_seconds = inline_seconds
        # Oversized advisory contexts, each with a cache sized to its scope. All searches and target
        # filters within a context reuse its entries. A context is registered when its first pass
        # starts, so requests see that pass's progress and a failed pass keeps what it computed.
        self._large: OrderedDict[tuple[str | None, str | None], RankCache] = OrderedDict()
        self.jobs_started = 0
        self._jobs: dict[tuple, asyncio.Task] = {}
        self._job_snapshots: dict[tuple, tuple[Any, ...]] = {}
        self._pending: OrderedDict[tuple, tuple] = OrderedDict()
        self._lock: asyncio.Lock | None = None
        self._loop: Any = None

    def _bind(self) -> None:
        loop = asyncio.get_running_loop()
        if self._loop is not loop:  # a new event loop (tests, a restarted app): no stale tasks
            self._loop, self._lock, self._jobs, self._job_snapshots, self._pending = (
                loop, asyncio.Lock(), {}, {}, OrderedDict(),
            )

    def running(self, key: tuple) -> asyncio.Task | None:
        self._bind()
        task = self._jobs.get(key)
        return task if task is not None and not task.done() else None

    def pending(self, key: tuple) -> bool:
        return key in self._pending

    def cache_for(self, advisory_id: str | None, scan_id: str | None) -> RankCache:
        cache = self._large.get((advisory_id, scan_id))
        if cache is None:
            return self.cache
        self._large.move_to_end((advisory_id, scan_id))
        return cache

    def _large_cache(self, advisory_id: str | None, scan_id: str | None, size: int) -> RankCache:
        """The cache a pass over ``size`` targets fills: the shared one while the scope fits it."""
        cache = self.cache_for(advisory_id, scan_id)
        if size <= cache.max_entries:
            return cache
        if cache is self.cache:
            cache = RankCache(size)
            self._large[(advisory_id, scan_id)] = cache
            while len(self._large) > LARGE_CONTEXTS:
                self._large.popitem(last=False)
        else:
            cache.max_entries = size
        return cache

    def ensure(self, pool: Any, key: tuple, rows_reader: Any, snapshot: Mapping[str, Any], matcher: Any, *,
               advisory_id: str | None = None, scan_id: str | None = None,
               intel_sources: Mapping[str, bool] | None = None) -> asyncio.Task | None:
        """The scope's running job, a newly started one, or None when queued behind an active
        slot or an older snapshot pass: waiting scopes start as soon as their slot frees."""
        task = self.running(key)
        job = (pool, rows_reader, snapshot, matcher, advisory_id, scan_id)
        if task is not None:
            if self._serves(key, snapshot, intel_sources):
                return task
            self._queue_pending(key, job)
            return None
        if len(self._jobs) >= self._max_jobs:
            self._queue_pending(key, job)
            return None
        self._pending.pop(key, None)
        return self._start(key, job)

    def _serves(self, key: tuple, snapshot: Mapping[str, Any], intel_sources: Mapping[str, bool] | None) -> bool:
        """Whether the running job of ``key`` ranks what this caller asks for. The job reads the
        operator's sources itself when it starts; until then (``None``) it will rank with the
        current ones, and a caller that does not know them (the startup and daily warm-up) joins
        any job on the same snapshot."""
        job_snapshot, job_sources = self._job_snapshots.get(key, (None, None))
        if job_snapshot != tuple(_snapshot_key(snapshot)):
            return False
        return job_sources is None or intel_sources is None or job_sources == _matching_intel_sources(intel_sources)

    def _record_sources(self, snapshot: Mapping[str, Any], intel_sources: Mapping[str, bool]) -> None:
        """Record the sources the current job read, so a request with other sources queues a pass."""
        current = asyncio.current_task()
        for key, task in self._jobs.items():
            if task is current:
                self._job_snapshots[key] = (tuple(_snapshot_key(snapshot)), _matching_intel_sources(intel_sources))
                return

    def _queue_pending(self, key: tuple, job: tuple) -> None:
        self._pending[key] = job
        self._pending.move_to_end(key)
        while len(self._pending) > MAX_PENDING:
            self._pending.popitem(last=False)

    def _start(self, key: tuple, job: tuple) -> asyncio.Task:
        pool, rows_reader, snapshot, matcher, advisory_id, scan_id = job
        task = asyncio.create_task(self._run(
            pool, rows_reader, snapshot, matcher, scope_key=key[0], advisory_id=advisory_id, scan_id=scan_id))
        self._jobs[key] = task
        # The sources are recorded once the job has read them (``_warm``): the caller's copy may
        # be older than what the job will rank with.
        self._job_snapshots[key] = (tuple(_snapshot_key(snapshot)), None)
        task.add_done_callback(lambda done: self._forget(key, done))
        return task

    def _forget(self, key: tuple, task: asyncio.Task) -> None:
        if self._jobs.get(key) is task:
            del self._jobs[key]
            self._job_snapshots.pop(key, None)
        while len(self._jobs) < self._max_jobs and not self._loop.is_closed():
            waiting = next((pending_key for pending_key in self._pending if pending_key not in self._jobs), None)
            if waiting is None:
                break
            job = self._pending.pop(waiting)
            self._start(waiting, job)

    async def _run(self, pool: Any, rows_reader: Any, snapshot: Mapping[str, Any], matcher: Any, *, scope_key: tuple,
                   advisory_id: str | None, scan_id: str | None) -> int:
        assert self._lock is not None
        async with self._lock:
            self.jobs_started += 1
            started = time.monotonic()
            try:
                return await self._warm(pool, rows_reader, snapshot, matcher, started, scope_key=scope_key,
                                        advisory_id=advisory_id, scan_id=scan_id)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # never into a request or the API's startup
                logger.warning("exposure rank warm-up stopped: %s", type(exc).__name__)
                return 0

    async def _warm(self, pool: Any, rows_reader: Any, snapshot: Mapping[str, Any], matcher: Any, started: float,
                    *, scope_key: tuple, advisory_id: str | None, scan_id: str | None) -> int:
        statements, matcher = _statements(), _memoized(matcher)
        computed = 0
        async with pool.acquire() as conn:
            async with conn.transaction(isolation="repeatable_read", readonly=True):
                targets = await rows_reader(conn)
                intel_sources = await load_intel_sources(conn)
                watermark = await _scope_watermark(conn) if len(targets) > RANK_CHUNK else None
            self._record_sources(snapshot, intel_sources)
            completed = []
            cache = self._large_cache(advisory_id, scan_id, len(targets))
            context = _context(snapshot, intel_sources, advisory_id, scan_id)
            for start in range(0, len(targets), RANK_CHUNK):
                async with conn.transaction(isolation="repeatable_read", readonly=True):
                    await conn.execute("SET LOCAL jit = off")
                    chunk = await _read_chunk(conn, targets[start:start + RANK_CHUNK], statements, context,
                                              cache, advisory_id=advisory_id, scan_id=scan_id)
                    if chunk.misses:
                        await _compute_chunk(conn, chunk, statements, snapshot, matcher, intel_sources,
                                             cache, advisory_id=advisory_id, scan_id=scan_id)
                if watermark is not None:
                    completed.extend(chunk.fresh[id(t)] for t in chunk.targets)
                computed += len(chunk.misses)
                if chunk.misses:
                    logger.info("exposure rank warm-up: %d/%d targets checked, %d computed, %.1fs",
                                min(start + RANK_CHUNK, len(targets)), len(targets), computed,
                                time.monotonic() - started)
            # Chunks use separate transactions. Exact-watermark hits publish to _scope_rank_cache;
            # when an active scan changed scans/findings mid-pass, still publish to the short-TTL
            # stale-while-revalidate cache (bound to exact target membership & context) so
            # sort=risk serves ranked results immediately while refreshing in the background.
            if watermark is not None:
                base_sig = _scope_base_signature(scope_key, context, targets)
                if watermark == await _scope_watermark(conn):
                    self._publish(_scope_signature(scope_key, context, targets, watermark), completed, base_sig=base_sig)
                else:
                    self._publish_stale(base_sig, completed)
        logger.info("exposure rank warm-up done: %d targets, %d computed, %.1fs",
                    len(targets), computed, time.monotonic() - started)
        return computed

    def _publish(self, signature: tuple, summaries: list, *, base_sig: tuple | None = None) -> None:
        cache = self._scope_rank_cache
        copied = [_copy(item) for item in summaries]
        now = time.monotonic()
        cache[signature] = (now, copied)
        cache.move_to_end(signature)
        while len(cache) > _SCOPE_CACHE_MAX:
            cache.popitem(last=False)
        if base_sig is not None:
            self._publish_stale(base_sig, copied, now=now)

    def _publish_stale(self, base_signature: tuple, summaries: list, *, now: float | None = None) -> None:
        cache = self._stale_scope_cache
        cache[base_signature] = (time.monotonic() if now is None else now, [_copy(item) for item in summaries])
        cache.move_to_end(base_signature)
        while len(cache) > _SCOPE_CACHE_MAX:
            cache.popitem(last=False)


WARMER = RankWarmer(CACHE)


_SCOPE_WATERMARK_SQL = """
SELECT
    (SELECT max(COALESCE(updated_at, created_at)) FROM targets) AS t_max,
    (SELECT max(COALESCE(updated_at, created_at)) FROM scans) AS s_max,
    (SELECT max(COALESCE(updated_at, last_seen_at, created_at)) FROM findings) AS f_max,
    (SELECT max(COALESCE(updated_at, created_at)) FROM hunt_runs) AS h_max,
    (SELECT max(last_seen_at) FROM device_services) AS ds_max,
    (SELECT count(*) FROM device_services) AS ds_cnt
"""
_SCOPE_CACHE_MAX = 16
_SCOPE_CACHE_TTL = 30.0
_STALE_SCOPE_CACHE_TTL = 20.0


def _scope_membership(targets: list[dict[str, Any]]) -> bytes:
    """Cached ranks are positional. Bind every position to its target and locator revision."""
    digest = hashlib.sha256()
    for row in targets:
        digest.update(json.dumps(
            (row["kind"], str(row["id"]), row.get("locator_generation"), row.get("locator_changed_at")),
            default=str, separators=(",", ":"),
        ).encode())
    return digest.digest()


def _scope_base_signature(scope_key: tuple, context: list, targets: list) -> tuple:
    return (
        json.dumps(scope_key, sort_keys=True, default=str),
        json.dumps(context, sort_keys=True, default=str),
        len(targets), _scope_membership(targets),
    )


def _scope_signature(scope_key: tuple, context: list, targets: list, watermark: tuple) -> tuple:
    return (*_scope_base_signature(scope_key, context, targets), watermark)


async def _scope_watermark(conn: Any) -> tuple[Any, ...] | None:
    """Cheap index-backed estate change watermark (~1-2 ms). Returns None on stub connections."""
    try:
        if getattr(conn, "is_in_transaction", lambda: False)():
            async with conn.transaction():
                row = await conn.fetchrow(_SCOPE_WATERMARK_SQL)
        else:
            row = await conn.fetchrow(_SCOPE_WATERMARK_SQL)
        if not row or not hasattr(row, "get"):
            return None
        return (
            row.get("t_max"),
            row.get("s_max"),
            row.get("f_max"),
            row.get("h_max"),
            row.get("ds_max"),
            row.get("ds_cnt"),
        )
    except Exception:
        return None


async def rank_or_schedule(conn: Any, pool: Any, targets: list[dict[str, Any]], rows_reader: Any, scope_key: tuple,
                           snapshot: Mapping[str, Any], matcher: Any, intel_sources: Mapping[str, bool], *,
                           advisory_id: str | None = None, scan_id: str | None = None,
                           warmer: RankWarmer | None = None) -> list[dict[str, Any] | None]:
    """One summary per target, or None where it is not ranked yet.

    Fresh summaries come from the cache. A few misses (at most ``warmer.inline_targets``) are
    computed now on ``conn``, the request's own connection (never a second pooled one), with the
    CPU work in the rank thread, within ``warmer.inline_seconds``. Whatever is still missing is
    left to the scope's background job, which this schedules; the request does not wait for it.
    Cached summaries are read for at most ``warmer.read_seconds``; a chunk not read by then is
    served as not ranked yet.
    A summary from an earlier UTC day whose inputs are unchanged is served as it is, and the
    background job recomputes it for the new day (stale-while-revalidate)."""
    warmer = WARMER if warmer is None else warmer
    cache = warmer.cache_for(advisory_id, scan_id)
    statements = _statements()
    context = _context(snapshot, intel_sources, advisory_id, scan_id)

    # Fast path for large estates: when all targets in this scope were already ranked under the
    # same estate watermark and context, skip re-running ~180 chunk-validation queries.
    scope_cache = warmer._scope_rank_cache
    stale_cache = warmer._stale_scope_cache
    read_deadline = time.monotonic() + warmer.read_seconds
    scope_sig = None
    base_sig = None
    watermark = None
    if len(targets) > RANK_CHUNK:
        base_sig = _scope_base_signature(scope_key, context, targets)
        try:
            async with asyncio.timeout(warmer.read_seconds):
                watermark = await _scope_watermark(conn)
        except TimeoutError:
            pass
    if watermark is not None and base_sig is not None:
        scope_sig = (*base_sig, watermark)
        cached_entry = scope_cache.get(scope_sig)
        if cached_entry is not None:
            cached_at, cached_summaries = cached_entry
            if (time.monotonic() - cached_at) < _SCOPE_CACHE_TTL:
                scope_cache.move_to_end(scope_sig)
                return [_copy(item) for item in cached_summaries]
            scope_cache.pop(scope_sig, None)
    # Serving stale data requires a way to revalidate it. Connection-only callers
    # must fall through to the bounded chunk reads on their own connection.
    can_refresh = pool is not None and rows_reader is not None
    if base_sig is not None and can_refresh:
        stale_entry = stale_cache.get(base_sig)
        if stale_entry is not None:
            stale_at, stale_summaries = stale_entry
            if (time.monotonic() - stale_at) < _STALE_SCOPE_CACHE_TTL:
                stale_cache.move_to_end(base_sig)
                warmer.ensure(pool, (scope_key, advisory_id, scan_id), rows_reader, snapshot, matcher,
                              advisory_id=advisory_id, scan_id=scan_id, intel_sources=intel_sources)
                return [_copy(item) for item in stale_summaries]
            stale_cache.pop(base_sig, None)

    inline_remaining = max(0, int(warmer.inline_targets))
    deadline = min(read_deadline, time.monotonic() + warmer.inline_seconds)
    memo: Any = None
    summaries: list[dict[str, Any] | None] = []
    any_missing = False
    any_past_day = False
    # Stream one chunk at a time so peak request memory stays O(RANK_CHUNK) instead of
    # retaining raw scan/device/Hunt/finding metadata for the entire estate at once.
    for start in range(0, len(targets), RANK_CHUNK):
        if time.monotonic() >= read_deadline:
            summaries.extend([None] * (len(targets) - start))
            any_missing = True
            break
        # A read still running at the read deadline is rolled back to a savepoint, so the
        # route can still read the preview in its outer transaction.
        try:
            async with conn.transaction(), asyncio.timeout(max(0, read_deadline - time.monotonic())):
                chunk = await _read_chunk(
                    conn, targets[start:start + RANK_CHUNK], statements, context, cache,
                    advisory_id=advisory_id, scan_id=scan_id, serve_past_day=True,
                )
        except TimeoutError:
            summaries.extend([None] * (len(targets) - start))
            any_missing = True
            break
        if chunk.past_day:
            any_past_day = True
        if chunk.misses:
            if len(chunk.misses) <= inline_remaining and time.monotonic() < deadline:
                if memo is None:
                    memo = _memoized(matcher)
                while chunk.misses and time.monotonic() < deadline:
                    step, chunk.misses = chunk.misses[:INLINE_RANK_STEP], chunk.misses[INLINE_RANK_STEP:]
                    # The step shares ``chunk.fresh``: what it computes is the request's answer too.
                    try:
                        async with conn.transaction(), asyncio.timeout(max(0, deadline - time.monotonic())):
                            await _compute_chunk(
                                conn, replace(chunk, misses=step), statements, snapshot, memo,
                                intel_sources, cache, advisory_id=advisory_id, scan_id=scan_id,
                            )
                    except TimeoutError:
                        inline_remaining = 0
                        break
                    inline_remaining = max(0, inline_remaining - len(step))
            else:
                inline_remaining = 0
        for target in chunk.targets:
            summary = chunk.fresh.get(id(target))
            if summary is None:
                any_missing = True
                summaries.append(None)
            else:
                summaries.append(_copy(summary))
    if (any_missing or any_past_day) and can_refresh:
        warmer.ensure(pool, (scope_key, advisory_id, scan_id), rows_reader, snapshot, matcher,
                      advisory_id=advisory_id, scan_id=scan_id, intel_sources=intel_sources)
    elif scope_sig is not None and not any_missing and not any_past_day:
        warmer._publish(scope_sig, summaries, base_sig=base_sig)
    return summaries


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
