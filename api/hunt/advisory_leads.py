"""Leads from advisories that match a target's observed services.

Service intelligence already matches advisories (known-exploited first) to the services a target
exposes and says which bundled check exists for each. Those matches were visible to a planner
that asked (query ``kind=service_intelligence``, ``view=candidates``). This puts the ones worth
acting on onto the shared lead board when a Hunt starts, so they are ranked with the rest of its
frontier.

A match is a candidate, never a finding: a version banner can be wrong, backported or stale. The
lead says which check to run; only that check's deterministic result verifies anything. Nothing
here runs traffic or grants authority.
"""
from __future__ import annotations

import re
from typing import Any, Mapping, Sequence
import uuid

from .followup_leads import record_leads

SOURCE = "advisory_intel"
FAMILY = "known_vulnerability"
#: Leads recorded per pass. Candidates arrive known-exploited first, then briefed, then by EPSS and CVSS.
MAX_LEADS = 25
MAX_CANDIDATES = 500
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,19}")
CHECK_PATTERN = re.compile(r"[a-z0-9][a-z0-9._-]{0,119}")
LISTENER_PATTERN = re.compile(r"(tcp|udp)/\d{1,5}")
BRIEFING_ID_PATTERN = re.compile(r"[a-z0-9][a-z0-9-]{0,119}")
BRIEFING_DATE_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}")
CWE_PATTERN = re.compile(r"CWE-\d{1,6}")
RANGE_PATTERN = re.compile(r"[<>=0-9A-Za-z._+~,\s|-]{1,80}")
SEVERITIES = ("critical", "high", "medium", "low", "info")
#: A verify Scan already answered (or is answering) these.
SETTLED = frozenset({"check_matched", "check_not_matched", "pending"})


def _short_summary(value: Any, limit: int = 180) -> str | None:
    cleaned = " ".join(str(value or "").split())
    if not cleaned:
        return None
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 1] + "…"


def advisory_proposals(rows: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The candidate rows worth a lead, as lead-board fields. Pure.

    Worth a lead: known exploited, named in a curated vulnerability briefing, or critical/high
    with a bundled check. Left out: a stale service identity, and a candidate a verify Scan
    already settled or is running. Only server-derived and trusted-snapshot values reach the
    lead's text; banner labels stay in service intelligence.

    Distinct CVEs are prioritized ahead of repeated ports for the same CVE so multi-port hosts
    surface every distinct briefing/KEV vulnerability instead of filling the board with duplicates.
    """
    primary: list[dict[str, Any]] = []
    overflow: list[dict[str, Any]] = []
    seen_cves: set[str] = set()
    for row in rows:
        cve = str(row.get("cve") or "").upper()
        listener = str(row.get("listener") or "")
        try:
            service = str(uuid.UUID(str(row.get("service_id"))))
        except (ValueError, TypeError):
            continue
        if not CVE_PATTERN.fullmatch(cve) or not LISTENER_PATTERN.fullmatch(listener):
            continue
        if row.get("identity_stale") or row.get("verification") in SETTLED:
            continue
        severity = row.get("severity") if row.get("severity") in SEVERITIES else None
        checks = [check for check in row.get("checks") or () if isinstance(check, str) and CHECK_PATTERN.fullmatch(check)]
        exploited = bool(row.get("known_exploited"))
        briefed = row.get("briefed") is True
        # The briefing's bounded id and date (never its prose), only on a briefed row.
        briefing_id = row.get("briefing_id") if briefed and isinstance(row.get("briefing_id"), str) \
            and BRIEFING_ID_PATTERN.fullmatch(row["briefing_id"]) else None
        briefing_date = row.get("briefing_date") if briefed and isinstance(row.get("briefing_date"), str) \
            and BRIEFING_DATE_PATTERN.fullmatch(row["briefing_date"]) else None
        if not exploited and not briefed and not (checks and severity in {"critical", "high"}):
            continue
        raw_cwe = str(row.get("cwe") or "").strip().upper()
        cwe = raw_cwe if CWE_PATTERN.fullmatch(raw_cwe) else None
        raw_range = str(row.get("affected_versions") or "").strip()
        affected_versions = raw_range if raw_range and RANGE_PATTERN.fullmatch(raw_range) else None
        summary = _short_summary(row.get("title"), 180)
        if summary and summary.upper() == cve:
            summary = None
        match_type = row.get("match_type") if isinstance(row.get("match_type"), str) else None
        version_confirmed = (
            row.get("applicability_status") == "affected"
            or (row.get("applicability_status") is None and match_type == "exact_cpe_version_range")
        )
        how = (f"A bundled check exists ({', '.join(checks)}): run it against this listener."
               if checks else "No bundled check names this advisory: confirm the version another way first.")
        endorsement: dict[str, Any] = {
            "cve": cve, "service_id": service, "known_exploited": exploited, "checks": checks,
        }
        if briefed:
            endorsement["briefed"] = True
            if briefing_id:
                endorsement["briefing_id"] = briefing_id
        briefing_note = (
            f"Named in a current vulnerability briefing ({briefing_id}, {briefing_date}). "
            if briefed and briefing_id and briefing_date
            else f"Named in a current vulnerability briefing ({briefing_id}). "
            if briefed and briefing_id
            else "Named in a current vulnerability briefing. "
            if briefed
            else ""
        )
        range_note = (
            "The observed product and version fall in this advisory's affected range. "
            if version_confirmed
            else "The observed service matches this advisory's product (version unconfirmed). "
        )
        details: list[str] = []
        if summary:
            details.append(f"Summary: {summary}.")
        if cwe:
            details.append(f"Class: {cwe}.")
        if affected_versions:
            details.append(f"Affected versions: {affected_versions}.")
        detail_text = (" ".join(details) + " ") if details else ""
        proposal = {
            "family": FAMILY, "cwe": cwe,
            "title": f"{cve} advisory matches the service on {listener}",
            "description": (("Known to be exploited. " if exploited else "")
                            + briefing_note
                            + range_note
                            + detail_text
                            + "A banner match is a candidate, not a finding. " + how),
            "severity_guess": severity or "high", "confidence": 0.5 if exploited else 0.45 if briefed else 0.4,
            "dimensions": {"object_key": f"service:{service}", "proof_surface": cve.lower()},
            "endorsement": endorsement,
            "metadata": {"advisory": {
                "cve": cve, "service_id": service, "listener": listener,
                "known_exploited": exploited, "briefed": briefed,
                "briefing_id": briefing_id, "briefing_date": briefing_date, "checks": checks,
                "cwe": cwe, "affected_versions": affected_versions, "summary": summary,
                "match_type": match_type,
            }},
        }
        if cve not in seen_cves:
            seen_cves.add(cve)
            primary.append(proposal)
        else:
            overflow.append(proposal)
        if len(primary) >= MAX_LEADS:
            break
    return (primary + overflow)[:MAX_LEADS]


async def _candidates(conn: Any, target: uuid.UUID, device: bool) -> list[Mapping[str, Any]]:
    try:
        from exposure.service_knowledge import query_service_knowledge
    except ModuleNotFoundError:  # package import layout
        from ..exposure.service_knowledge import query_service_knowledge
    page = await query_service_knowledge(
        conn, target_id=target, device=device, filters={"view": "candidates"}, limit=MAX_CANDIDATES)
    return list(page.get("rows") or [])


async def produce(conn: Any, target_id: Any, *, device: bool) -> dict[str, int]:
    """Record the advisory leads this target's services open and have not opened yet. Idempotent."""
    target = target_id if isinstance(target_id, uuid.UUID) else uuid.UUID(str(target_id))
    rows = await _candidates(conn, target, device)
    proposals = advisory_proposals(rows)
    if not proposals:
        return {"considered": len(rows), "created": 0, "endorsed": 0}
    async with conn.transaction():
        counts = await record_leads(conn, target, source=SOURCE, proposals=proposals, mark=("cve", "service_id"))
    return {"considered": len(rows), **counts}


__all__ = ["FAMILY", "MAX_LEADS", "SOURCE", "advisory_proposals", "produce"]
