"""Inline threat-intelligence context (``known_exploited``, ``briefing_id``) for ``/findings`` rows.

Looks up CVE identifiers carried by a finding (title, fingerprint, or short evidence hints) in the
already-loaded offline service-intelligence snapshot (O(1) dict lookup per CVE; zero network or
per-row DB queries). Obeys the operator's ``curated_briefings`` opt-in for ``briefing_id``.
"""
from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
import re
from typing import Any

CVE_RE = re.compile(r"\bCVE-[0-9]{4}-[0-9]{4,19}\b", re.IGNORECASE)


def extract_cve_ids(row: Mapping[str, Any], hint: str | None = None) -> list[str]:
    """Return unique uppercase CVE identifiers referenced by a finding row."""
    seen: list[str] = []
    sources: list[str] = []
    if hint:
        sources.append(str(hint))
    for key in ("title", "fingerprint"):
        value = row.get(key)
        if value:
            sources.append(str(value))
    evidence = row.get("evidence")
    if isinstance(evidence, Mapping):
        for key in ("cve", "cve_id", "advisory_id", "template_id"):
            value = evidence.get(key)
            if isinstance(value, str) and value:
                sources.append(value)
    for text in sources:
        for match in CVE_RE.findall(text):
            cve = match.upper()
            if cve not in seen:
                seen.append(cve)
    return seen


def lookup_finding_intel(
    cve_ids: Sequence[str],
    *,
    snapshot: Mapping[str, Any],
    sources: Mapping[str, bool] | None,
) -> tuple[bool, str | None]:
    """Return ``(known_exploited, briefing_id)`` for ``cve_ids`` from ``snapshot``."""
    if not cve_ids or snapshot.get("status") != "available":
        return False, None
    try:
        from exposure.advisory_lookup import advisory_records
    except ModuleNotFoundError:  # pragma: no cover - package import layout
        from ..exposure.advisory_lookup import advisory_records

    allow_briefings = bool(sources and sources.get("curated_briefings"))
    known_exploited = False
    briefing_id: str | None = None
    for cve_id in cve_ids:
        records = advisory_records(snapshot, cve_id)
        for record in records:
            if record.get("known_exploited"):
                known_exploited = True
            if allow_briefings and briefing_id is None:
                briefing = record.get("briefing")
                if isinstance(briefing, Mapping) and briefing.get("id"):
                    briefing_id = str(briefing["id"])
            if known_exploited and (not allow_briefings or briefing_id is not None):
                return known_exploited, briefing_id
    return known_exploited, briefing_id


def annotate_finding_rows(
    items: Sequence[dict[str, Any]],
    *,
    hints: Sequence[str | None] | None = None,
    sources: Mapping[str, bool] | None = None,
    snapshot: Mapping[str, Any] | None = None,
    only_present_fields: bool = False,
) -> None:
    """Attach ``known_exploited`` and ``briefing_id`` to each finding row in-place.

    When ``only_present_fields`` is True (``list/v1`` with ``fields=``), keys not already
    selected into a row are left omitted.
    """
    if not items:
        return
    if snapshot is None:
        try:
            from exposure.service_intel import load_service_intelligence
        except ModuleNotFoundError:  # pragma: no cover - package import layout
            from ..exposure.service_intel import load_service_intelligence
        snapshot, _ = load_service_intelligence()
    for index, item in enumerate(items):
        want_kev = (not only_present_fields) or ("known_exploited" in item)
        want_briefing = (not only_present_fields) or ("briefing_id" in item)
        if not want_kev and not want_briefing:
            continue
        hint = hints[index] if hints is not None and index < len(hints) else None
        cves = extract_cve_ids(item, hint=hint)
        kev, briefing_id = lookup_finding_intel(cves, snapshot=snapshot, sources=sources)
        if want_kev:
            item["known_exploited"] = kev
        if want_briefing:
            item["briefing_id"] = briefing_id


async def annotate_finding_rows_async(
    items: Sequence[dict[str, Any]],
    *,
    hints: Sequence[str | None] | None = None,
    sources: Mapping[str, bool] | None = None,
    snapshot: Mapping[str, Any] | None = None,
    only_present_fields: bool = False,
) -> None:
    """Async wrapper that loads the offline snapshot off the event loop before annotating rows."""
    if not items:
        return
    if snapshot is None:
        try:
            from exposure.service_intel import load_service_intelligence
        except ModuleNotFoundError:  # pragma: no cover - package import layout
            from ..exposure.service_intel import load_service_intelligence
        snapshot, _ = await asyncio.to_thread(load_service_intelligence)
    annotate_finding_rows(
        items, hints=hints, sources=sources, snapshot=snapshot, only_present_fields=only_present_fields,
    )


async def read_intel_sources_safe(conn: Any) -> dict[str, bool]:
    """Read operator intel source toggles without failing a findings read if settings are unavailable."""
    try:
        from exposure.intel_sources import load_intel_sources
        from request_guards import reraise_statement_timeout
    except ModuleNotFoundError:  # pragma: no cover - package import layout
        from ..exposure.intel_sources import load_intel_sources
        from ..request_guards import reraise_statement_timeout
    try:
        return await load_intel_sources(conn)
    except Exception as exc:
        reraise_statement_timeout(exc)
        return {"curated_briefings": False, "vendor_declared_ranges": False}


__all__ = [
    "CVE_RE",
    "annotate_finding_rows",
    "annotate_finding_rows_async",
    "extract_cve_ids",
    "lookup_finding_intel",
    "read_intel_sources_safe",
]
