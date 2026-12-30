"""An upgrade must adopt old ASM rows even when ownership columns and triggers exist."""

import asyncio
from contextlib import closing
import sqlite3

from api import tenant_schema


def test_existing_asm_rows_repaired_once_per_table(monkeypatch):
    # Stub only the PostgreSQL catalog/DDL. Execute the migration's INSERT and UPDATEs
    # against in-memory fixtures so missing joins or an unconditional rewrite fail.
    monkeypatch.delenv("SHAKERSCAN_TRUST_TENANT_HEADER", raising=False)
    updates = []

    class Conn:
        async def fetchrow(self, sql, *args):
            return {"col_default": "current_tenant_id()"}

        async def fetchval(self, sql, *args):
            if "INSERT INTO app_schema_migrations" in sql:
                row = db.execute(sql, {"1": args[0]}).fetchone()
                return row[0] if row else None
            if "pg_get_triggerdef" in sql:
                col, parent = dict(tenant_schema.CHILD_TENANT_TABLES)[args[0]][0]
                return f"shakerscan_sync_child_tenant_id('{col}', '{parent}')"
            if "FROM pg_class" in sql:
                return db.execute("SELECT 1 FROM sqlite_master WHERE name=?", args).fetchone()
            return None

        async def fetch(self, sql, *args):
            if "information_schema.columns" in sql:
                return [{"column_name": name} for name, in db.execute("SELECT name FROM pragma_table_info(?)", args)]
            return []

        async def execute(self, sql, *args):
            if sql.startswith("UPDATE"):
                updates.append(db.execute(sql).rowcount)

    with closing(sqlite3.connect(":memory:")) as db:
        db.executescript("""
            CREATE TABLE app_schema_migrations (name TEXT PRIMARY KEY);
            CREATE TABLE targets (id TEXT, tenant_id TEXT);
            CREATE TABLE target_endpoints (id TEXT, tenant_id TEXT);
            CREATE TABLE scan_campaigns (target_id TEXT, tenant_id TEXT);
            CREATE TABLE asm_endpoint_attempts (endpoint_id TEXT, tenant_id TEXT);
            INSERT INTO targets VALUES ('t1', 'acme'), ('t2', 'beta');
            INSERT INTO target_endpoints VALUES ('e1', 'beta'), ('e2', 'acme');
            INSERT INTO scan_campaigns VALUES ('t1', 'default'), ('t2', 'beta'), (NULL, 'default');
            INSERT INTO asm_endpoint_attempts VALUES ('e1', 'default'), ('e2', 'acme');
        """)
        conn = Conn()
        asyncio.run(tenant_schema._ensure_on_conn(conn))
        assert db.execute("SELECT * FROM scan_campaigns ORDER BY target_id").fetchall() == [
            (None, "default"), ("t1", "acme"), ("t2", "beta"),
        ]
        assert db.execute("SELECT * FROM asm_endpoint_attempts ORDER BY endpoint_id").fetchall() == [
            ("e1", "beta"), ("e2", "acme"),
        ]
        asyncio.run(tenant_schema._ensure_on_conn(conn))
        assert updates == [1, 1]
