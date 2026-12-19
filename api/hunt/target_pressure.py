"""How hard the target is pushing back on this Hunt right now, for every planner slot at once.

Every planner slot and the engine's own work send traffic to one target. The pacing itself is
already shared: a ``429``/``Retry-After`` or a recognised WAF ban sets a hold on the origin that
every worker observes (``runtime/target_backoff``, Redis ``scan:origin_hold:<origin>``), whichever
slot's request triggered it. What a planner could not see is that the target is pushing back, so
four sub-planners kept queueing work that could only wait out the hold, or tripped a WAF further.

``target_pressure`` reads the Hunt's own recent archived exchanges (``http_transactions``, newest
``SAMPLE`` within ``WINDOW_SECONDS``) and counts throttled (429), unavailable (502/503/504),
unanswered, and refused (403) answers. It is advice for pacing, Hunt-wide by design: it is shown
to every slot through ``activity`` and ``query kind=slots``. It grants nothing, changes no budget,
and is not proof of a WAF. Refusals alone are only ``elevated``: authorization tests expect them.
Traffic an external scanner sends over HTTPS is archived after the tool ends, so the read lags it.
"""
from __future__ import annotations

from datetime import timedelta
from typing import Any
import uuid

WINDOW_SECONDS = 120
SAMPLE = 200
#: ``high``: the target asked to slow down (any 429), or most recent requests failed to get an answer.
UNAVAILABLE_STATUSES = frozenset({502, 503, 504})
HIGH_FAILURE_SHARE = 0.5
HIGH_FAILURE_MIN = 5
#: ``elevated``: most answers are refusals; a WAF may be blocking, or the tests are authorization tests.
REFUSED_SHARE = 0.8
REFUSED_MIN = 20


def classify(rows: list[tuple[int | None, bool]]) -> dict[str, Any]:
    """Count (status, unanswered) pairs and name a level. Pure: no I/O."""
    counts = {"exchanges": len(rows), "throttled": 0, "unavailable": 0, "unanswered": 0, "refused": 0}
    for status, unanswered in rows:
        if status is None:
            counts["unanswered"] += 1 if unanswered else 0
        elif status == 429:
            counts["throttled"] += 1
        elif status in UNAVAILABLE_STATUSES:
            counts["unavailable"] += 1
        elif status == 403:
            counts["refused"] += 1
    failing = counts["unavailable"] + counts["unanswered"]
    total = max(1, counts["exchanges"])
    if counts["throttled"] or (failing >= HIGH_FAILURE_MIN and failing / total >= HIGH_FAILURE_SHARE):
        level = "high"
    elif counts["refused"] >= REFUSED_MIN and counts["refused"] / total >= REFUSED_SHARE:
        level = "elevated"
    else:
        level = "none"
    return {**counts, "level": level}


async def target_pressure(conn: Any, hunt_id: Any) -> dict[str, Any]:
    """The Hunt's target pressure over its newest archived exchanges in the window."""
    now = await conn.fetchval("SELECT clock_timestamp()")
    rows = await conn.fetch(
        """SELECT status_code, error, created_at FROM http_transactions
           WHERE hunt_run_id=$1 ORDER BY sequence DESC LIMIT $2""", uuid.UUID(str(hunt_id)), SAMPLE)
    since = now - timedelta(seconds=WINDOW_SECONDS)
    recent = [(row["status_code"], bool(row["error"])) for row in rows if row["created_at"] >= since]
    report = classify(recent)
    advice = {
        "high": ("The target is throttling or failing. Its holds already pause every slot's requests: "
                 "queue less, prefer reading evidence already collected, and leave heavy scanners until it "
                 "recovers."),
        "elevated": ("Most recent answers are refusals. If they are not your authorization tests, a WAF "
                     "may be blocking: slow down, and do not repeat blocked payloads from several slots."),
        "none": "No pushback in the window.",
    }[report["level"]]
    return {**report, "window_seconds": WINDOW_SECONDS, "shared_by_all_slots": True, "advice": advice,
            "is_proof": False}


__all__ = ["WINDOW_SECONDS", "classify", "target_pressure"]
