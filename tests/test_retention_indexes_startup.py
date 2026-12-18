"""The http_transactions retention indexes never block startup or the table's writers.

Unit tests with an in-memory connection fixture that records SQL (no database). The
PostgreSQL behaviour is covered by tests/test_retention_indexes_postgres.py.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT / "scanner", ROOT / "api"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import retest_contract


class _Conn:
    def __init__(self, *, try_lock: bool = True, index_state: dict[str, bool | None] | None = None,
                 fk: dict | None = None, in_transaction: bool = False) -> None:
        self.sql: list[str] = []
        self.try_lock = try_lock
        self.index_state = dict(index_state or {})
        self.fk = fk
        self.in_transaction = in_transaction

    def is_in_transaction(self) -> bool:
        return self.in_transaction

    @contextlib.asynccontextmanager
    async def transaction(self):
        yield

    async def fetch(self, sql: str, *args):
        self.sql.append(" ".join(sql.split()))
        return []

    async def execute(self, sql: str, *args):
        self.sql.append(" ".join(sql.split()))
        return "OK"

    async def fetchval(self, sql: str, *args):
        text = " ".join(sql.split())
        self.sql.append(text)
        if "pg_try_advisory_lock" in text:
            return self.try_lock
        if "SHOW statement_timeout" in text:
            return "30s"
        if "to_regclass" in text:
            return "http_transactions"
        if "indisvalid" in text:
            return self.index_state.get(args[0])
        return None

    async def fetchrow(self, sql: str, *args):
        self.sql.append(" ".join(sql.split()))
        return self.fk


class _Pool:
    def __init__(self, conn: _Conn) -> None:
        self.conn = conn

    @contextlib.asynccontextmanager
    async def acquire(self):
        yield self.conn


NAMES = [name for name, _table, _definition in retest_contract.RETENTION_SCALE_INDEXES]


def test_startup_migrations_build_no_http_transactions_index(monkeypatch) -> None:
    async def no_unified_startup(pool, baseline, *, redis_provider=None):
        return None

    from targets import asset_migration
    monkeypatch.setattr(asset_migration, "run_unified_startup", no_unified_startup)
    conn = _Conn(fk=None)
    asyncio.run(retest_contract._run_unified_schema_migrations_once(_Pool(conn)))
    assert not [sql for sql in conn.sql if "CREATE INDEX" in sql.upper()]


def test_retention_indexes_are_built_concurrently_under_a_try_lock() -> None:
    conn = _Conn(index_state={NAMES[0]: True, NAMES[1]: False})
    built = asyncio.run(retest_contract.ensure_retention_indexes(_Pool(conn), retry_delays=()))
    assert built == NAMES[1:]
    ddl = [sql for sql in conn.sql if re.match(r"(CREATE|DROP) INDEX", sql)]
    # Every build is CONCURRENTLY; the interrupted (invalid) one is dropped and rebuilt.
    assert ddl == [
        f"DROP INDEX CONCURRENTLY IF EXISTS {NAMES[1]}",
        *(f"CREATE INDEX CONCURRENTLY IF NOT EXISTS {name} ON {definition}"
          for name, _table, definition in retest_contract.RETENTION_SCALE_INDEXES[1:]),
    ]
    lock = next(i for i, sql in enumerate(conn.sql) if "pg_try_advisory_lock" in sql)
    first_ddl = next(i for i, sql in enumerate(conn.sql) if "INDEX CONCURRENTLY" in sql)
    assert lock < first_ddl
    assert any("pg_advisory_unlock" in sql for sql in conn.sql[first_ddl:])
    assert conn.sql[-2:][0].startswith("SET statement_timeout = '30s'")


def test_retention_index_build_yields_to_another_builder_and_to_a_transaction() -> None:
    busy = _Conn(try_lock=False)
    assert asyncio.run(retest_contract.ensure_retention_indexes(_Pool(busy))) == []
    assert not [sql for sql in busy.sql if "INDEX" in sql]
    bound = _Conn(in_transaction=True)
    assert asyncio.run(retest_contract.ensure_retention_indexes(_Pool(bound))) == []
    assert bound.sql == []


def test_retention_index_build_failure_never_raises(monkeypatch) -> None:
    class Failing(_Conn):
        async def execute(self, sql: str, *args):
            if "CREATE INDEX" in sql:
                raise RuntimeError("lock timeout")
            return await super().execute(sql, *args)

    conn = Failing()
    assert asyncio.run(
        retest_contract.ensure_retention_indexes(_Pool(conn), retry_delays=(0,)),
    ) == []
    assert any("pg_advisory_unlock" in sql for sql in conn.sql)


def test_baseline_fk_swap_runs_under_the_migration_lock_as_not_valid_then_validate() -> None:
    conn = _Conn(fk={"definition": "FOREIGN KEY (baseline_scan_id) REFERENCES scans(id)",
                     "convalidated": True})
    asyncio.run(retest_contract._ensure_baseline_scan_fk_set_null(_Pool(conn)))
    statements = conn.sql
    lock = statements.index("SELECT pg_advisory_lock(8675309)")
    alter = next(i for i, sql in enumerate(statements) if "ADD CONSTRAINT" in sql)
    validate = next(i for i, sql in enumerate(statements) if "VALIDATE CONSTRAINT" in sql)
    unlock = statements.index("SELECT pg_advisory_unlock(8675309)")
    assert lock < alter < validate < unlock
    assert "ON DELETE SET NULL NOT VALID" in statements[alter]


def test_baseline_fk_is_left_alone_when_current_and_validated_when_left_unvalidated() -> None:
    current = _Conn(fk={"definition": "FOREIGN KEY (baseline_scan_id) REFERENCES scans(id) "
                                      "ON DELETE SET NULL", "convalidated": True})
    asyncio.run(retest_contract._ensure_baseline_scan_fk_set_null(_Pool(current)))
    assert not [sql for sql in current.sql if sql.startswith("ALTER")]
    interrupted = _Conn(fk={"definition": "FOREIGN KEY (baseline_scan_id) REFERENCES scans(id) "
                                          "ON DELETE SET NULL NOT VALID", "convalidated": False})
    asyncio.run(retest_contract._ensure_baseline_scan_fk_set_null(_Pool(interrupted)))
    assert [sql for sql in interrupted.sql if sql.startswith("ALTER")] == [
        "ALTER TABLE scans VALIDATE CONSTRAINT scans_baseline_scan_id_fkey",
    ]


def test_fresh_installs_leave_the_retention_indexes_to_the_same_builder() -> None:
    init_sql = (ROOT / "db" / "init.sql").read_text()
    for name in NAMES:
        assert f"CREATE INDEX IF NOT EXISTS {name}" not in init_sql, name
    api_source = (ROOT / "api" / "api.py").read_text()
    maintenance = api_source[api_source.index("background_maintenance=("):]
    maintenance = maintenance[:maintenance.index("\n    ),\n")]
    assert '("retention_indexes", lambda pool: build_retention_indexes_in_background(pool))' in maintenance
