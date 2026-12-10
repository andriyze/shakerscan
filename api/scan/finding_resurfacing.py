"""When a finding last came back after it was resolved (``findings.last_resurfaced_at``).

``resurfaced_count`` says how often a resolved finding was seen again, not when. The estate
trend counts a regression on the day it happened; dating it by ``last_seen_at`` counted one
old regression again on every day a later Scan re-observed the finding.

A trigger stamps the column whenever ``resurfaced_count`` rises, so none of the writers that
reopen a finding has to remember it. Rows that resurfaced before this column existed keep NULL:
the day they came back was not recorded and is not guessed. db/init.sql carries the same
definition for a fresh install.
"""
from __future__ import annotations

from typing import Any

RESURFACED_AT_COLUMN_SQL = "ALTER TABLE findings ADD COLUMN last_resurfaced_at TIMESTAMPTZ"
RESURFACED_AT_FUNCTION = "stamp_finding_resurfaced_at"
RESURFACED_AT_FUNCTION_SQL = f"""
CREATE OR REPLACE FUNCTION {RESURFACED_AT_FUNCTION}() RETURNS TRIGGER AS $$
BEGIN
    IF COALESCE(NEW.resurfaced_count, 0) > COALESCE(OLD.resurfaced_count, 0) THEN
        NEW.last_resurfaced_at = NOW();
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql
"""
RESURFACED_AT_TRIGGER = "trg_stamp_finding_resurfaced_at"
RESURFACED_AT_TRIGGER_SQL = f"""
CREATE TRIGGER {RESURFACED_AT_TRIGGER}
BEFORE UPDATE OF resurfaced_count ON findings
FOR EACH ROW EXECUTE FUNCTION {RESURFACED_AT_FUNCTION}()
"""


async def install_finding_resurfaced_at(conn: Any) -> None:
    """Add the column, its function and trigger once; a restart reads the catalog and changes nothing."""
    has_column = await conn.fetchval(
        "SELECT 1 FROM pg_attribute WHERE attrelid = 'findings'::regclass "
        "AND attname = 'last_resurfaced_at' AND NOT attisdropped")
    if not has_column:
        await conn.execute(RESURFACED_AT_COLUMN_SQL)
    has_function = await conn.fetchval(
        "SELECT 1 FROM pg_proc WHERE proname = $1 AND pronamespace = 'public'::regnamespace",
        RESURFACED_AT_FUNCTION)
    if not has_function:
        await conn.execute(RESURFACED_AT_FUNCTION_SQL)
    has_trigger = await conn.fetchval(
        "SELECT 1 FROM pg_trigger WHERE tgrelid = 'findings'::regclass AND tgname = $1 "
        "AND NOT tgisinternal", RESURFACED_AT_TRIGGER)
    if not has_trigger:
        await conn.execute(RESURFACED_AT_TRIGGER_SQL)


__all__ = [
    "RESURFACED_AT_COLUMN_SQL",
    "RESURFACED_AT_FUNCTION",
    "RESURFACED_AT_FUNCTION_SQL",
    "RESURFACED_AT_TRIGGER",
    "RESURFACED_AT_TRIGGER_SQL",
    "install_finding_resurfaced_at",
]
