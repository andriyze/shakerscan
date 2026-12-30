"""Exercise the owner-mode CT worker without starting Gungnir or contacting a service."""

import asyncio
from contextlib import asynccontextmanager
import importlib.util
from pathlib import Path
import sys
import types
from unittest.mock import Mock


def test_shared_ct_stream_binds_each_match_budget_and_policy_to_its_owner(monkeypatch):
    api = Path(__file__).resolve().parents[1] / "api"
    monkeypatch.syspath_prepend(str(api))
    monkeypatch.setitem(sys.modules, "redis", types.SimpleNamespace(Redis=object))
    monkeypatch.setitem(sys.modules, "asyncpg", types.SimpleNamespace())
    spec = importlib.util.spec_from_file_location("gungnir_owners", api / "gungnir_worker.py")
    worker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(worker)
    monkeypatch.setenv("SHAKERSCAN_CT_MONITOR_DAILY_CAP", "1")
    redis = Mock()
    monkeypatch.setattr(worker, "get_redis", lambda: redis)

    seeded, inserted, inherited = [], [], []

    class Pool:
        @asynccontextmanager
        async def acquire(self):
            yield self

        async def fetch(self, sql, *args):
            assert "tenant_id" in sql
            if args:
                assert args == (["co.uk"],)
                return [{"tenant_id": "beta", "root_domain": "co.uk", "url": "https://shop.example.co.uk"}]
            return [
                {"tenant_id": "acme", "root_domain": "example.com"},
                {"tenant_id": "beta", "root_domain": "example.com"},
                {"tenant_id": "beta", "root_domain": "eu.example.com"},
                {"tenant_id": "beta", "root_domain": "co.uk"},
                {"tenant_id": "full", "root_domain": "example.com"},
            ]

        async def fetchval(self, sql, apex, start, tenant_id):
            assert "tenant_id = $3" in sql
            seeded.append((tenant_id, apex))
            return int(tenant_id == "full")

        async def fetchrow(self, sql, url, root, tenant_id):
            assert "tenant_id" in sql.partition("VALUES")[0] and "$3" in sql
            inserted.append((tenant_id, root, url))
            return {"id": len(inserted), "tenant_id": tenant_id}

        async def execute(self, sql, row_id, root, tenant_id):
            assert "AND tenant_id = $3" in sql and "t.tenant_id = $3" in sql
            assert "- 'approval_receipt_id'" in sql
            inherited.append((row_id, root, tenant_id))
            return "UPDATE 1"

    watched = []

    async def spawn(_binary, _flag, roots_file, **kwargs):
        watched.extend(Path(roots_file).read_text().splitlines())
        lines = iter((b"api.eu.example.com", b"*.API.EU.EXAMPLE.COM.", b"next.example.com", b"api.example.co.uk"))
        process = types.SimpleNamespace(returncode=None)

        async def readline():
            line = next(lines, b"")
            if not line:
                process.returncode = 0
                worker.shutdown_event.set()
            return line

        process.stdout = types.SimpleNamespace(readline=readline)
        process.stderr = asyncio.StreamReader()
        process.stderr.feed_eof()
        return process

    worker.db_pool = Pool()
    monkeypatch.setattr(worker.asyncio, "create_subprocess_exec", spawn)
    asyncio.run(asyncio.wait_for(worker.monitor_loop(), timeout=5))
    assert sorted(watched) == ["eu.example.com", "example.co.uk", "example.com"]
    assert seeded == [("acme", "example.com"), ("beta", "example.com"),
                      ("full", "example.com"), ("beta", "example.co.uk")]
    assert inserted == [
        ("acme", "example.com", "https://api.eu.example.com"),
        ("beta", "eu.example.com", "https://api.eu.example.com"),
        ("beta", "example.co.uk", "https://api.example.co.uk"),
    ]
    assert inherited == [(1, "example.com", "acme"), (2, "eu.example.com", "beta"),
                         (3, "example.co.uk", "beta")]
    assert worker.stats["domains_count"] == 3
    assert worker.stats["suppressed_count"] == redis.hincrby.call_count == 4
