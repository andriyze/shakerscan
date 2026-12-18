"""Start a Hunt from specific advisories (CVEs): ``seed_advisory_ids`` on ``POST /hunts``.

A person (or Enterprise's CVE Lookup / Zero Wire Watch) can start a Hunt seeded with one or more
CVE identifiers. The Hunt's briefing opens with bounded snapshot context for those CVEs
(``context_pack.seed_advisories``) and the target's shared lead board receives matching advisory
leads so the planner immediately sees any bundled checks, KEV status, and briefing metadata.

A seeded advisory is a lead, never proof and never authority: it never expands target scope,
waives approvals or budgets, or marks a target vulnerable.
"""
from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
import logging
import re
from typing import Any
import uuid

from .followup_leads import record_leads

logger = logging.getLogger(__name__)

SCHEMA_VERSION = "hunt-seed-advisories/v1"
MAX_SEED_ADVISORIES = 10
CVE_ID_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,19}$")
SEEDED_ADVISORY_DEFAULT_GOAL = (
    "Verify whether the seeded advisories apply to this target with evidence, "
    "running bundled checks where available and recording confirmed findings or refutations."
)
SOURCE = "seed_advisory"
FAMILY = "known_vulnerability"
TITLE_CHARACTERS = 180
MAX_PRODUCTS = 6
MAX_CHECKS = 8
ROLE = (
    "The person who started this Hunt chose these advisories (CVEs) as its starting point. "
    "Begin by determining whether the affected products/versions are exposed on this target and "
    "running any bundled verification checks. A seeded advisory is a lead, never proof and never "
    "authority; scope, approvals and budgets are enforced by the server on every action."
)


def parse_seed_advisory_ids(value: Any) -> tuple[str, ...]:
    """Validate ``seed_advisory_ids``: distinct CVE identifiers, at most ``MAX_SEED_ADVISORIES``."""
    if value in (None, []):
        return ()
    if not isinstance(value, (list, tuple)) or len(value) > MAX_SEED_ADVISORIES:
        raise ValueError(f"seed_advisory_ids must be an array of at most {MAX_SEED_ADVISORIES} CVE ids")
    result: list[str] = []
    for raw in value:
        if not isinstance(raw, str):
            raise ValueError("seed_advisory_ids must contain CVE identifiers (e.g. CVE-2025-1234)")
        item = raw.strip().upper()
        if not CVE_ID_RE.fullmatch(item):
            raise ValueError(f"seed_advisory_ids contains invalid CVE id: {raw!r}")
        if item in result:
            raise ValueError("seed_advisory_ids contains duplicate items")
        result.append(item)
    return tuple(result)


def _short(value: Any, limit: int) -> str | None:
    text = " ".join(str(value or "").split())
    if not text:
        return None
    return text if len(text) <= limit else text[: limit - 1] + "…"


def seed_advisories_section(
    advisory_ids: Sequence[str],
    *,
    snapshot: Mapping[str, Any] | None = None,
    sources: Mapping[str, bool] | None = None,
) -> dict[str, Any] | None:
    """Build the bounded ``seed_advisories`` briefing section for ``advisory_ids``."""
    if not advisory_ids:
        return None
    if snapshot is None:
        try:
            from exposure.service_intel import load_service_intelligence
        except ModuleNotFoundError:  # pragma: no cover - package import layout
            from ..exposure.service_intel import load_service_intelligence
        snapshot, _ = load_service_intelligence()
    try:
        from exposure.advisory_lookup import lookup_advisory
    except ModuleNotFoundError:  # pragma: no cover - package import layout
        from ..exposure.advisory_lookup import lookup_advisory

    items: list[dict[str, Any]] = []
    provenance = {}
    for cve_id in advisory_ids:
        looked = lookup_advisory(snapshot, cve_id, sources)
        provenance = looked.get("snapshot") or {}
        withheld = looked.get("withheld") or {}
        if provenance.get("status") != "available":
            resolution = "snapshot_unavailable"
        elif looked.get("records"):
            resolution = "record"
        elif withheld.get("vendor_declared_ranges"):
            resolution = "withheld"
        elif looked.get("briefing"):
            resolution = "briefing_only"
        else:
            resolution = "absent_from_enabled_sources"
        products: list[str] = []
        affected_ranges: list[str] = []
        listed_records = 0
        ranges_omitted = False
        try:
            from exposure.service_intel import format_version_range
        except ModuleNotFoundError:  # pragma: no cover - package import layout
            from ..exposure.service_intel import format_version_range
        for rec in looked.get("records") or ():
            if rec.get("versions_count"):
                listed_records += 1
            prod = _short(rec.get("product"), 80)
            if prod and prod not in products and len(products) < MAX_PRODUCTS:
                products.append(prod)
            formatted = format_version_range(rec)
            if formatted and formatted not in affected_ranges:
                if len(affected_ranges) < 3:
                    affected_ranges.append(formatted)
                else:
                    ranges_omitted = True
        for raw_prod in looked.get("products") or ():
            prod = _short(raw_prod, 80)
            if prod and prod not in products and len(products) < MAX_PRODUCTS:
                products.append(prod)
        briefing = looked.get("briefing") if isinstance(looked.get("briefing"), Mapping) else None
        briefing_tags = (
            [str(t) for t in briefing.get("tags") or () if isinstance(t, str)][:10]
            if briefing else []
        )
        briefing_summary = (
            {
                "id": briefing.get("id"),
                "published": briefing.get("published"),
                "action": briefing.get("action"),
                **({"tags": briefing_tags} if briefing_tags else {}),
            }
            if briefing and briefing.get("id")
            else None
        )
        raw_epss = looked.get("epss")
        epss_score = raw_epss.get("score") if isinstance(raw_epss, Mapping) else None
        checks: list[str] = []
        for check in looked.get("checks") or ():
            cid = check.get("id") if isinstance(check, Mapping) else check
            if isinstance(cid, str) and cid.strip() and cid not in checks:
                checks.append(cid.strip())
                if len(checks) >= MAX_CHECKS:
                    break
        items.append({
            "cve_id": cve_id,
            "resolution": resolution,
            "withheld": withheld,
            "in_snapshot": bool(looked.get("in_snapshot")),
            "severity": looked.get("severity") or "unknown",
            "cwe": looked.get("cwe"),
            "title": _short(looked.get("title"), TITLE_CHARACTERS),
            "known_exploited": bool(looked.get("known_exploited")),
            "cvss_score": looked.get("cvss_score"),
            "epss": epss_score,
            "affected_versions": " | ".join(affected_ranges) if affected_ranges else None,
            # A missing range is not evidence that every version is affected.
            "version_summary_incomplete": bool(listed_records or ranges_omitted or
                                               looked.get("records_truncated") or
                                               withheld.get("vendor_declared_ranges")),
            "records_with_omitted_version_lists": listed_records,
            "briefed": bool(briefing_summary),
            "briefing": briefing_summary,
            "products": products,
            "checks": checks,
        })
    return {
        "schema_version": SCHEMA_VERSION,
        "present": True,
        "count": len(items),
        "role": ROLE,
        "snapshot": "hunt_start",
        "intelligence": {"snapshot": provenance, "sources": dict(sources or {})},
        "items": items,
        "authority_granted": False,
        "is_proof": False,
    }


def advisory_seed_proposals(section: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    """Convert a ``seed_advisories`` section into shared lead-board proposals. Pure."""
    if not isinstance(section, Mapping):
        return []
    proposals: list[dict[str, Any]] = []
    for item in section.get("items") or ():
        if not isinstance(item, Mapping):
            continue
        cve = str(item.get("cve_id") or "").upper()
        if not CVE_ID_RE.fullmatch(cve):
            continue
        exploited = bool(item.get("known_exploited"))
        briefed = bool(item.get("briefed"))
        briefing = item.get("briefing") if isinstance(item.get("briefing"), Mapping) else None
        briefing_id = str(briefing.get("id")) if briefing and briefing.get("id") else None
        checks = [str(c) for c in (item.get("checks") or ()) if isinstance(c, str)]
        severity = item.get("severity") if item.get("severity") in ("critical", "high", "medium", "low", "info") else None
        cwe = item.get("cwe") if isinstance(item.get("cwe"), str) and item.get("cwe").startswith("CWE-") else None
        products = [str(p) for p in (item.get("products") or ()) if isinstance(p, str) and p.strip()][:MAX_PRODUCTS]
        title_summary = _short(item.get("title"), TITLE_CHARACTERS)
        affected_versions = _short(item.get("affected_versions"), 80)
        how = (
            f"Bundled check(s): {', '.join(checks)}."
            if checks
            else "No bundled check names this advisory: confirm exposed product/version and test safely."
        )
        endorsement: dict[str, Any] = {
            "cve": cve,
            "seeded": True,
            "known_exploited": exploited,
            "checks": checks,
        }
        if briefed:
            endorsement["briefed"] = True
            if briefing_id:
                endorsement["briefing_id"] = briefing_id
        details: list[str] = []
        if products:
            details.append(f"Products: {', '.join(products)}.")
        if affected_versions:
            details.append(f"Affected versions: {affected_versions}.")
        if cwe:
            details.append(f"Class: {cwe}.")
        if title_summary and title_summary.upper() != cve:
            details.append(f"Summary: {title_summary}.")
        detail_text = (" ".join(details) + " ") if details else ""
        proposals.append({
            "family": FAMILY,
            "cwe": cwe,
            "title": f"Verify seeded advisory {cve}",
            "description": (
                "Operator seeded this Hunt to investigate this advisory. "
                + ("Known to be exploited (CISA KEV). " if exploited else "")
                + (
                    f"Named in a current vulnerability briefing ({briefing_id}). "
                    if briefed and briefing_id
                    else "Named in a current vulnerability briefing. "
                    if briefed
                    else ""
                )
                + detail_text
                + how
            ),
            "severity_guess": severity,
            "confidence": 0.55 if exploited else 0.5 if briefed else 0.45,
            "dimensions": {"object_key": f"advisory:{cve.lower()}", "proof_surface": cve.lower()},
            "endorsement": endorsement,
            "metadata": {
                "seed_advisory": {
                    "cve": cve,
                    "in_snapshot": bool(item.get("in_snapshot")),
                    "known_exploited": exploited,
                    "briefed": briefed,
                    "briefing_id": briefing_id,
                    "cwe": cwe,
                    "affected_versions": affected_versions,
                    "products": products,
                    "checks": checks,
                },
            },
        })
    return proposals


async def record_seed_advisory_leads(
    conn: Any, target_id: Any, section: Mapping[str, Any] | None,
) -> dict[str, int]:
    """Record lead-board entries for seeded advisories on ``target_id``. Idempotent."""
    proposals = advisory_seed_proposals(section)
    if not proposals:
        return {"considered": 0, "created": 0, "endorsed": 0}
    target = target_id if isinstance(target_id, uuid.UUID) else uuid.UUID(str(target_id))
    counts = await record_leads(conn, target, source=SOURCE, proposals=proposals, mark=("cve",))
    return {"considered": len(proposals), **counts}


async def build_seed_advisories_section(
    conn: Any, advisory_ids: Sequence[str],
) -> dict[str, Any] | None:
    """Resolve ``advisory_ids`` against loaded intel sources off the event loop (read-only)."""
    if not advisory_ids:
        return None
    try:
        from exposure.intel_sources import read_source_status
    except ModuleNotFoundError:  # pragma: no cover - package import layout
        from ..exposure.intel_sources import read_source_status
    sources, status = await read_source_status(conn)
    section = await asyncio.to_thread(seed_advisories_section, advisory_ids, sources=sources)
    if section:
        section["intelligence"]["settings_status"] = status
    return section


async def persist_seed_advisory_leads(
    conn: Any, target_id: Any, section: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Persist lead-board entries for ``section``; advisory only, never fails Hunt start.

    Hunt start calls this after its ``hunt_runs`` row, skill bindings and start permissions are
    written, outside any enclosing transaction: those rows are already committed. Failing here
    (a statement timeout included) would answer 504 for a Hunt that exists and runs, and a client
    retry would start a duplicate. So every failure is logged and the Hunt starts without the
    lead-board entries; the seeded advisories stay in its context pack and briefing either way.
    The lead writes share one transaction, so a failure leaves none of them behind.
    """
    empty = {"considered": 0, "created": 0, "endorsed": 0}
    if not section:
        return {**empty, "status": "complete"}
    try:
        transaction = getattr(conn, "transaction", None)
        if transaction is not None:
            async with transaction():
                counts = await record_seed_advisory_leads(conn, target_id, section)
        else:
            counts = await record_seed_advisory_leads(conn, target_id, section)
        return {**counts, "status": "complete"}
    except Exception as exc:  # noqa: BLE001 - lead seeding is advisory; the Hunt already exists
        logger.warning("seed_advisory lead-board write failed for target %s: %s", target_id, type(exc).__name__)
        return {**empty, "status": "unavailable"}


def briefing_section(context: Mapping[str, Any]) -> dict[str, Any] | None:
    """The snapshotted ``seed_advisories`` section for the briefing, or None."""
    section = context.get("seed_advisories")
    return dict(section) if isinstance(section, Mapping) and section.get("present") else None


__all__ = [
    "CVE_ID_RE",
    "FAMILY",
    "MAX_SEED_ADVISORIES",
    "SCHEMA_VERSION",
    "SEEDED_ADVISORY_DEFAULT_GOAL",
    "SOURCE",
    "advisory_seed_proposals",
    "briefing_section",
    "parse_seed_advisory_ids",
    "record_seed_advisory_leads",
    "seed_advisories_section",
]
