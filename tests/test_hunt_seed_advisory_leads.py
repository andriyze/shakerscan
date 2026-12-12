"""Advisory-seeded Hunt start: the lead-board write is best-effort and both import layouts resolve it.

Unit fixtures (fake connections, no PostgreSQL); the source-checked parts read ``api/api.py``.
"""
from __future__ import annotations

import ast
import asyncio
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
for path in (ROOT, ROOT / "api"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from api.hunt import seed_advisories  # noqa: E402

API_SOURCE = ROOT / "api" / "api.py"
TARGET = "11111111-1111-4111-8111-111111111111"
SECTION = {"present": True, "items": [{"cve_id": "CVE-2025-11111"}]}


def _imported_names(statements) -> set[str]:
    names: set[str] = set()
    for statement in statements:
        for node in ast.walk(statement):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names.update(alias.asname or alias.name for alias in node.names)
    return names


def test_both_import_layouts_of_api_py_import_the_same_names():
    """api.py imports its modules once for the container layout (``api/`` on the path) and once for
    the package layout (``api.<module>``). A name only one branch imports is a NameError on the
    other layout, raised only when the line using it runs (a seeded-advisory Hunt start, here)."""
    tree = ast.parse(API_SOURCE.read_text(encoding="utf-8"))
    checked = 0
    for node in tree.body:
        if not isinstance(node, ast.Try) or len(node.handlers) != 1:
            continue
        handler = node.handlers[0]
        if not (isinstance(handler.type, ast.Name) and handler.type.id == "ModuleNotFoundError"):
            continue
        container, package = _imported_names(node.body), _imported_names(handler.body)
        assert container == package, (
            f"api.py:{node.lineno}: container-only {sorted(container - package)}, "
            f"package-only {sorted(package - container)}")
        checked += 1
    assert checked > 0


def test_the_package_layout_resolves_the_seed_advisory_helpers():
    from api.hunt.seed_advisories import build_seed_advisories_section, persist_seed_advisory_leads

    assert callable(build_seed_advisories_section) and callable(persist_seed_advisory_leads)


def test_hunt_start_writes_its_leads_after_the_hunt_is_complete():
    """The lead-board write comes after the Hunt row, its skill bindings and start permissions."""
    tree = ast.parse(API_SOURCE.read_text(encoding="utf-8"))
    start = next(node for node in tree.body
                 if isinstance(node, ast.AsyncFunctionDef) and node.name == "_start_hunt_v2")
    lines: dict[str, int] = {}
    for node in ast.walk(start):
        if isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
            if name in {"persist_seed_advisory_leads", "record_initial_skill_bindings", "record_start_permissions"}:
                lines.setdefault(name, node.lineno)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and "INSERT INTO hunt_runs" in node.value:
            lines.setdefault("insert", node.lineno)
    assert lines["insert"] < lines["record_initial_skill_bindings"] < lines["record_start_permissions"] \
        < lines["persist_seed_advisory_leads"]


class _Conn:
    def __init__(self):
        self.transactions: list[str] = []

    def transaction(self):
        log = self.transactions

        class _Tx:
            async def __aenter__(self):
                log.append("begin")

            async def __aexit__(self, exc_type, *exc):
                log.append("rollback" if exc_type else "commit")
                return False

        return _Tx()


def _statement_timeout() -> Exception:
    asyncpg = pytest.importorskip("asyncpg")
    return asyncpg.exceptions.QueryCanceledError("canceling statement due to statement timeout")


@pytest.mark.parametrize("error", [_statement_timeout, lambda: RuntimeError("lead table unavailable")])
def test_a_failed_lead_write_never_fails_the_started_hunt(monkeypatch, caplog, error):
    """Hunt start has committed its Hunt when the leads are written: a failure here, a statement
    timeout included, rolls the lead writes back and is logged; it never becomes a 504 for a Hunt
    that exists (a client retry would start a duplicate)."""
    async def failing_record_leads(conn, target, **kwargs):
        raise error()

    monkeypatch.setattr(seed_advisories, "record_leads", failing_record_leads)
    monkeypatch.setattr(seed_advisories, "advisory_seed_proposals", lambda section: [{"cve": "CVE-2025-11111"}])
    conn = _Conn()
    with caplog.at_level("WARNING", logger=seed_advisories.logger.name):
        counts = asyncio.run(seed_advisories.persist_seed_advisory_leads(conn, TARGET, SECTION))
    assert counts == {"considered": 0, "created": 0, "endorsed": 0, "status": "unavailable"}
    assert conn.transactions == ["begin", "rollback"]
    assert "seed_advisory lead-board write failed" in caplog.text


def test_lead_writes_share_one_transaction(monkeypatch):
    async def record_leads(conn, target, **kwargs):
        assert conn.transactions == ["begin"]
        return {"created": 1, "endorsed": 0}

    monkeypatch.setattr(seed_advisories, "record_leads", record_leads)
    monkeypatch.setattr(seed_advisories, "advisory_seed_proposals", lambda section: [{"cve": "CVE-2025-11111"}])
    conn = _Conn()
    counts = asyncio.run(seed_advisories.persist_seed_advisory_leads(conn, TARGET, SECTION))
    assert counts == {"considered": 1, "created": 1, "endorsed": 0, "status": "complete"}
    assert conn.transactions == ["begin", "commit"]
    assert asyncio.run(seed_advisories.persist_seed_advisory_leads(conn, TARGET, None))["considered"] == 0


def test_zero_proposals_is_a_successful_noop():
    empty = asyncio.run(seed_advisories.persist_seed_advisory_leads(_Conn(), TARGET, {"items": []}))
    assert empty["status"] == "complete" and empty["considered"] == 0
