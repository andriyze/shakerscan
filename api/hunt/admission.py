"""Provenance of the initial context, independent of later briefing refreshes."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import hashlib
import json
import logging
from typing import Any, Mapping

from fastapi import HTTPException
from .kit_identity import current_kit, reject_replay


async def guard_handoff(conn: Any, handoff_id: str | None) -> None:
    """Serialize retries of the same sender-supplied start id inside the insert transaction."""
    await reject_replay(conn, current_kit.get())
    if not handoff_id:
        return
    await conn.execute("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))",
                       "hunt.start:" + handoff_id)
    exists = await conn.fetchval("""SELECT EXISTS (
        SELECT 1 FROM hunt_runs WHERE context_pack->'hunt_start_contract'->>'handoff_id'=$1
    )""", handoff_id)
    if exists:
        raise HTTPException(409, detail={"error": "handoff_already_started",
                                         "message": "This start already committed. Look up the Hunt by handoff_id.",
                                         "handoff_id": handoff_id})


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str,
                                     separators=(",", ":")).encode()).hexdigest()


def _snapshot_identity() -> dict:
    try:
        from exposure.service_intel import load_service_intelligence, snapshot_summary
    except ModuleNotFoundError:
        from ..exposure.service_intel import load_service_intelligence, snapshot_summary
    summary = snapshot_summary(load_service_intelligence()[0])
    return {key: summary[key] for key in ("status", "generated_at", "snapshot_sha256",
                                         "source", "bundle", "record_count")}


async def start_manifest(conn: Any, context: Mapping, policy: Mapping, version: str) -> dict:
    """Retain identifiers only. Never duplicate withdrawn text, credentials or policy bodies."""
    intelligence = (context.get("seed_advisories") or {}).get("intelligence")
    if not intelligence:
        try:
            from exposure.intel_sources import read_source_status
        except ModuleNotFoundError:
            from ..exposure.intel_sources import read_source_status
        sources, status = await read_source_status(conn)
        try:
            snapshot = await asyncio.to_thread(_snapshot_identity)
        except Exception as exc:
            logging.getLogger(__name__).warning("Snapshot metadata unavailable: %s", type(exc).__name__)
            snapshot = {"status": "unavailable"}
        intelligence = {"snapshot": snapshot, "sources": sources, "settings_status": status}
    target = context.get("target_skill") or {}
    skills = context.get("skills") or {}
    return {
        "schema_version": "hunt-start-manifest/v1",
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "engine_version": version,
        "client_kit_version": (current_kit.get() or {}).get("version"),
        "client_kit": current_kit.get(),
        "policy_sha256": _digest(policy),
        "catalog_revision": (skills.get("catalog") or {}).get("revision"),
        "initial_bindings": [{key: spec.get(key) for key in ("skill_id", "version", "body_sha256")}
                             for spec in skills.get("bound") or []],
        "target_revision": target.get("revision"),
        "documents": {slot: {"revision": doc.get("version", doc.get("revision")),
                             "body_sha256": doc.get("body_sha256")}
                      for slot in ("skill", "advisory", "unconfirmed") if (doc := target.get(slot))},
        "handoff_source": (context.get("continuation") or {}).get("source_hunt_id"),
        "intelligence": intelligence,
        "intelligence_scope": "seed_lookup" if context.get("seed_advisories") else "available_at_start",
    }
