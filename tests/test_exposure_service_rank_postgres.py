"""Service Intelligence ranks and filters the whole scope, at estate scale (PostgreSQL).

``sort=risk``, ``intel=`` and ``advisory_status=`` order or filter every target in scope before a
page is cut. The scope is not capped (an owner estate holds thousands of targets): the evidence is
read in batches (``api/exposure/service_rank.py``) and must give each target the same rank summary
its own full inventory (``target_inventory``) gives.

The schema is db/init.sql plus every startup migration. Synthetic ``.example.test`` targets and
documentation-range addresses; nothing is contacted. Requires ``TARGET_ASSET_TEST_DATABASE_URL``.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "api"))
sys.path.insert(0, str(ROOT / "scanner"))

from tests.test_scan_local_revocation_postgres import scan_database  # noqa: E402

pytest_plugins = ["tests.test_scan_local_revocation_postgres"]

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
CVE = "CVE-2026-1000"
CPE = "cpe:2.3:a:acme:server:*:*:*:*:*:*:*:*"
# One known-exploited advisory for Acme Server 2.0 <= v < 2.5, with a bundled check.
KEV_RECORD = {"cve": CVE, "product": "acme server", "cpe": CPE, "severity": "high", "cvss_score": 7.5,
              "published": "2026-01-02", "title": f"{CVE} in Acme Server",
              "version_start_including": "2.0", "version_end_excluding": "2.5",
              "known_exploited": {"date_added": "2026-02-01"},
              "checks": [{"kind": "nuclei_template", "id": CVE.lower(), "safety": "safe"}]}
SNAPSHOT = {"status": "available", "generated_at": "2026-11-27T00:00:00Z", "snapshot_sha256": "a" * 64,
            "source": "builtin", "advisories": [KEV_RECORD]}


def _hex(seed: str) -> str:
    import hashlib
    return hashlib.sha256(seed.encode()).hexdigest()


async def _seed(conn, *, webs: int, devices: int, kev_every: int, critical_every: int,
                products=None) -> dict[str, set]:
    """``webs`` web targets, each with one Scan service fingerprint (a real stored manifest), and
    ``devices`` device targets, each with device services. Every ``kev_every``-th target runs the
    vulnerable Acme Server 2.4.0; every ``critical_every``-th web target has an active critical
    finding on its origin. Returns the expected KEV and critical target ids."""
    from api.runtime.observation_store import PostgresObservationManifestStore
    from api.scan.capability_result import CapabilityReceiptReference, CapabilityResultReference

    store = PostgresObservationManifestStore()
    kev: set = set()
    critical: set = set()
    web_rows, scan_rows, action_rows, finding_rows = [], [], [], []
    for n in range(webs):
        target, scan = uuid.uuid4(), uuid.uuid4()
        url = f"https://w{n:05d}.example.test"
        vulnerable = n % kev_every == 0
        product, version, cpe = (products[n % len(products)] if products and not vulnerable else
                                 ("Acme Server", "2.4.0" if vulnerable else "3.0.0", None))
        cpe = cpe or f"cpe:2.3:a:acme:server:{version}:*:*:*:*:*:*:*"
        if vulnerable:
            kev.add(("web", target))
        web_rows.append((target, url, f"web {n}", "example.test"))
        scan_rows.append((scan, target, url, NOW - timedelta(minutes=n % 600)))
        observations = [{"kind": "service", "address": f"192.0.2.{1 + n % 250}", "transport": "tcp",
                         "port": 443, "state": "open", "service": "https", "product": product,
                         "version": version, "cpe": cpe, "web_origin": url}]
        action_rows.append((scan, observations))
        if n % critical_every == 3:
            critical.add(("web", target))
            finding_rows.append((target, f"{url}/admin", _hex(f"finding:{n}")))
    await conn.executemany(
        "INSERT INTO targets (id, url, name, root_domain, is_active) VALUES ($1,$2,$3,$4,true)", web_rows)
    await conn.executemany(
        "INSERT INTO scans (id, target_id, target_url, status, created_at) VALUES ($1,$2,$3,'completed',$4)",
        scan_rows)
    inserts = []
    for scan, observations in action_rows:
        reference = await store.persist(conn, scan_id=str(scan), action_id="discover.services",
                                        capability_name="service.fingerprint", output_schema="nmap-xml/v1",
                                        observations=observations)
        result = CapabilityResultReference(
            action_id="discover.services", action_digest=_hex(f"action:{scan}"),
            capability_name="service.fingerprint", adapter_name="nmap", adapter_version="1",
            output_schema="nmap-xml/v1", status="success", partial=False, timed_out=False, reason_code=None,
            receipt_ref=CapabilityReceiptReference(receipt_id=str(uuid.uuid4()), receipt_hash="b" * 64),
            observation_manifest_ref=reference, budget_reserved={}, budget_consumed={})
        inserts.append((scan, result.action_digest, result.result_digest, json.dumps(result.canonical_dict()),
                        uuid.UUID(reference.manifest_id)))
    await conn.executemany(
        """INSERT INTO scan_capability_actions (scan_id, action_id, stage, ordinal, capability_name,
               adapter_name, adapter_version, output_schema, action_digest, execution_plan_digest,
               target_binding_digest, input_binding_digest, requested_budget, placement_json, required,
               supporting, status, receipt_id, receipt_hash, observation_manifest_id, result_digest,
               result_json, worker_id, finished_at)
           VALUES ($1,'discover.services','deterministic_baseline',0,'service.fingerprint','nmap','1',
               'nmap-xml/v1',$2,$2,$2,$2,'{}'::jsonb,'{}'::jsonb,true,false,'success',$6,
               'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',$5,$3,$4::jsonb,'worker-1',$7)""",
        [(scan, digest, result_digest, payload, manifest, str(uuid.uuid4()), NOW)
         for scan, digest, result_digest, payload, manifest in inserts])
    await conn.executemany(
        """INSERT INTO findings (target_id, url, title, severity, status, fingerprint, evidence, last_seen_at)
           VALUES ($1,$2,'Exposed admin','critical','active',$3,'{}'::jsonb,$4)""",
        [(target, url, fingerprint, NOW) for target, url, fingerprint in finding_rows])
    device_rows, service_rows = [], []
    for n in range(devices):
        device = uuid.uuid4()
        vulnerable = n % kev_every == 1
        if vulnerable:
            kev.add(("device", device))
        locator = f"198.51.100.{1 + n % 250}"
        device_rows.append((device, f"device {n}", f"dev{n:05d}.example.test", NOW - timedelta(days=30)))
        for port, version in ((22, "9.0"), (8443, "2.4.0" if vulnerable else "3.1.0")):
            product = "Acme Server" if port == 8443 else "Acme SSH"
            service_rows.append((device, port, product, version,
                                 f"cpe:2.3:a:acme:{'server' if port == 8443 else 'ssh'}:{version}:*:*:*:*:*:*:*", NOW,
                                 json.dumps({"address": locator})))
    await conn.executemany(
        """INSERT INTO device_targets (id, name, primary_locator, created_at) VALUES ($1,$2,$3,$4)""", device_rows)
    await conn.executemany(
        """INSERT INTO device_services (device_target_id, transport, port, state, service_name, product, version,
               cpe, first_seen_at, last_seen_at, metadata_json)
           VALUES ($1,'tcp',$2,'open','https',$3,$4,$5,$6,$6,$7::jsonb)""", service_rows)
    # One verify Scan for the first vulnerable web target, so the batched verification read runs.
    first = next(target for kind, target in sorted(kev, key=str) if kind == "web")
    await conn.execute(
        """INSERT INTO scans (id, target_id, target_url, status, created_at, options)
           VALUES ($1,$2,'https://verify.example.test','completed',$3,$4::jsonb)""",
        uuid.uuid4(), first, NOW, json.dumps({"verify_templates": [CVE.lower()]}))
    return {"kev": kev, "critical": critical}


async def _scope(conn) -> int:
    from api.exposure import service_store
    return await conn.fetchval(f"SELECT count(*) FROM ({service_store.FILTERED_TARGETS_SQL}) f", "all", None, None, "")


def _kwargs(snapshot, matcher):
    from api.exposure.service_actions import canonical_registry
    return dict(target_kind="all", target_id=None, root_domain=None, search="", snapshot=snapshot,
                matcher=matcher, registry=canonical_registry())


async def _walk(conn, *, limit: int, sort_page=None, count="exact", **query):
    """Every list/v1 page of one query: the rows in order and each page's (size, has_more)."""
    from api.exposure import service_store
    rows, pages, cursor = [], [], None
    while True:
        body = await service_store.service_page_v1(
            conn, service_store.Page(limit=limit, cursor=cursor, count=count, sort=sort_page), **query)
        pages.append((len(body["items"]), body["has_more"], body["total"]))
        rows += [(item["kind"], uuid.UUID(item["id"])) for item in body["items"]]
        if not body["has_more"]:
            return rows, pages, body
        cursor = body["next_cursor"]


def test_risk_rank_and_intel_filters_cover_a_scope_beyond_two_hundred_targets(template_database):
    from api.exposure import service_store
    from api.exposure.intel_sources import load_intel_sources
    from scanner.scanner_tools import device_advisories

    async def run():
        async with scan_database(template_database) as pool:
            async with pool.acquire() as conn:
                expected = await _seed(conn, webs=260, devices=120, kev_every=9, critical_every=13)
                kwargs = _kwargs(SNAPSHOT, device_advisories.match_advisories)
                async with conn.transaction(isolation="repeatable_read", readonly=True):
                    # Each web target and each device also has its host asset row (``host://``).
                    scope = await _scope(conn)
                    assert scope >= 380
                    ranked, pages, _ = await _walk(conn, limit=50, **kwargs, sort="risk")
                    assert len(ranked) == len(set(ranked)) == scope  # no 422, every target exactly once
                    assert all(total == scope for _size, _more, total in pages)
                    kev = expected["kev"]
                    critical = expected["critical"] - kev
                    # Known exploited first, then the critical findings, then everything else.
                    assert set(ranked[:len(kev)]) == kev
                    assert set(ranked[len(kev):len(kev) + len(critical)]) == critical

                    # Descending walks the same order backwards, through its own cursors.
                    backwards, _, _ = await _walk(conn, limit=37, sort_page="-risk", **kwargs, sort="risk")
                    assert backwards == ranked[::-1]

                    # An intel filter over the whole scope: no empty page that claims more.
                    only_kev, pages, _ = await _walk(conn, limit=10, **kwargs, intel=["kev"])
                    assert set(only_kev) == kev and len(only_kev) == len(kev)
                    assert all(size > 0 for size, _more, _total in pages)
                    assert all(total == len(kev) for _size, _more, total in pages)
                    assert only_kev == sorted(only_kev, key=lambda row: (row[0], row[1]))  # kind, id

                    # The same CVE as a rollup filter, with counts over the whole scope.
                    affected, _, last = await _walk(conn, limit=25, **kwargs, advisory_id=CVE,
                                                    advisory_status=["affected"])
                    assert set(affected) == kev
                    counts = last["advisory_status_counts"]
                    assert counts["affected"] == len(kev) and sum(counts.values()) == scope

                    # The legacy offset page agrees with list/v1.
                    legacy, offset = [], 0
                    while True:
                        body = await service_store.service_page(conn, limit=200, offset=offset, **kwargs, sort="risk")
                        assert body["total_targets"] == scope and body["targets"]
                        legacy += [(t["kind"], uuid.UUID(t["id"])) for t in body["targets"]]
                        offset += 200
                        assert body["has_more"] == (offset < scope)
                        if not body["has_more"]:
                            break
                    assert legacy == ranked

                    # The batched read gives each target the summary its own full inventory gives.
                    rows = [dict(row) for row in await conn.fetch(
                        service_store.page_targets_sql(service_store.FILTERED_TARGETS_SQL)
                        + " ORDER BY page.kind, page.id", "all", None, None, "")]
                    sources = await load_intel_sources(conn)
                    batched = await service_store.rank_summaries(
                        conn, rows, SNAPSHOT, device_advisories.match_advisories, sources, advisory_id=CVE)
                    sample = [i for i, row in enumerate(rows) if (row["kind"], row["id"]) in kev | critical]
                    sample += list(range(0, len(rows), 17))
                    for i in sorted(set(sample)):
                        full = await service_store.target_inventory(
                            conn, rows[i], SNAPSHOT, device_advisories.match_advisories, kwargs["registry"],
                            intel_sources=sources, advisory_id=CVE)
                        assert batched[i] == service_store.summary_of(full), rows[i]["id"]
    asyncio.run(run())


def test_risk_rank_of_a_three_thousand_target_estate_is_interactive(template_database):
    """A rough latency check at the size of a real owner estate: 2,000 web targets with stored Scan
    manifests, 1,000 devices, ~4,000 service rows, ranked against the release's own advisory
    snapshot. The bound is a regression guard far above the measured time, which is printed."""
    from api.exposure import service_store
    from api.exposure.service_intel import load_service_intelligence

    async def run():
        snapshot, matcher = load_service_intelligence()
        products = [("nginx", "1.18.0", "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"),
                    ("Apache httpd", "2.4.49", "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"),
                    ("OpenSSH", "8.2p1", "cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*")]
        async with scan_database(template_database) as pool:
            async with pool.acquire() as conn:
                await _seed(conn, webs=2000, devices=1000, kev_every=50, critical_every=7, products=products)
                await conn.execute("ANALYZE")
                kwargs = _kwargs(snapshot, matcher)
                scope = await _scope(conn)
                timings = {}
                for name, query in (("risk", {"sort": "risk"}), ("kev", {"intel": ["kev"]}),
                                    ("kev+briefed", {"intel": ["kev", "briefed"], "sort": "risk"})):
                    async with conn.transaction(isolation="repeatable_read", readonly=True):
                        started = time.perf_counter()
                        body = await service_store.service_page_v1(
                            conn, service_store.Page(limit=50, count="exact"), **kwargs, **query)
                        timings[name] = time.perf_counter() - started
                    if name == "risk":
                        assert body["total"] == scope and len(body["items"]) == 50 and body["has_more"]
                print(f"exposure rank at 3000 targets ({scope} rows in scope): " + ", ".join(f"{k}={v:.2f}s" for k, v in timings.items()))
                assert max(timings.values()) < 15, timings
    asyncio.run(run())


async def _add_fingerprint(conn, target, url, *, product, version, finished_at):
    """A later Scan of ``target`` that fingerprints ``product version`` on its origin."""
    from api.runtime.observation_store import PostgresObservationManifestStore
    from api.scan.capability_result import CapabilityReceiptReference, CapabilityResultReference

    scan = uuid.uuid4()
    await conn.execute("INSERT INTO scans (id, target_id, target_url, status, created_at) VALUES ($1,$2,$3,'completed',$4)",
                       scan, target, url, finished_at)
    reference = await PostgresObservationManifestStore().persist(
        conn, scan_id=str(scan), action_id="discover.services", capability_name="service.fingerprint",
        output_schema="nmap-xml/v1", observations=[{
            "kind": "service", "address": "192.0.2.77", "transport": "tcp", "port": 443, "state": "open",
            "service": "https", "product": product, "version": version,
            "cpe": f"cpe:2.3:a:acme:server:{version}:*:*:*:*:*:*:*", "web_origin": url}])
    result = CapabilityResultReference(
        action_id="discover.services", action_digest=_hex(f"action:{scan}"), capability_name="service.fingerprint",
        adapter_name="nmap", adapter_version="1", output_schema="nmap-xml/v1", status="success", partial=False,
        timed_out=False, reason_code=None,
        receipt_ref=CapabilityReceiptReference(receipt_id=str(uuid.uuid4()), receipt_hash="b" * 64),
        observation_manifest_ref=reference, budget_reserved={}, budget_consumed={})
    await conn.execute(
        """INSERT INTO scan_capability_actions (scan_id, action_id, stage, ordinal, capability_name,
               adapter_name, adapter_version, output_schema, action_digest, execution_plan_digest,
               target_binding_digest, input_binding_digest, requested_budget, placement_json, required,
               supporting, status, receipt_id, receipt_hash, observation_manifest_id, result_digest,
               result_json, worker_id, finished_at)
           VALUES ($1,'discover.services','deterministic_baseline',0,'service.fingerprint','nmap','1',
               'nmap-xml/v1',$2,$2,$2,$2,'{}'::jsonb,'{}'::jsonb,true,false,'success',$3,
               'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',$4,$5,$6::jsonb,'worker-1',$7)""",
        scan, result.action_digest, str(uuid.uuid4()), uuid.UUID(reference.manifest_id), result.result_digest,
        json.dumps(result.canonical_dict()), finished_at)


class _Counting:
    """The connection, counting the statements that read stored evidence (manifests, receipts)."""

    def __init__(self, conn):
        self.conn, self.content_reads = conn, 0

    def __getattr__(self, name):
        return getattr(self.conn, name)

    async def fetch(self, sql, *args):
        if "__manifest_json" in sql or "src.*\nFROM unnest($1::text[]" in sql:
            self.content_reads += 1
        return await self.conn.fetch(sql, *args)


def test_rank_cache_reuses_unchanged_targets_and_recomputes_changed_ones(template_database):
    """Paging and repeat views reuse each target's summary; a new finding or a new Scan manifest on
    one target changes that target's token, so it alone is read again and its summary changes."""
    from api.exposure import service_store
    from api.exposure.intel_sources import load_intel_sources
    from api.exposure.service_actions import canonical_registry
    from api.exposure.service_rank import RankCache
    from scanner.scanner_tools import device_advisories

    async def run():
        async with scan_database(template_database) as pool:
            async with pool.acquire() as conn:
                expected = await _seed(conn, webs=40, devices=10, kev_every=9, critical_every=13)
                rows = [dict(row) for row in await conn.fetch(
                    service_store.page_targets_sql(service_store.FILTERED_TARGETS_SQL)
                    + " ORDER BY page.kind, page.id", "all", None, None, "")]
                sources = await load_intel_sources(conn)
                cache = RankCache(10_000)
                counting = _Counting(conn)

                async def rank():
                    counting.content_reads = 0
                    out = await service_store.rank_summaries(
                        counting, rows, SNAPSHOT, device_advisories.match_advisories, sources, cache=cache)
                    return {(s["kind"], uuid.UUID(s["id"])): s for s in out}

                first = await rank()
                assert counting.content_reads > 0 and len(cache) == len(rows)
                again = await rank()
                assert again == first and counting.content_reads == 0  # nothing re-read

                quiet = sorted(t for k, t in (key for key in first if key[0] == "web")
                               if ("web", t) not in expected["kev"] | expected["critical"]
                               and first[("web", t)]["services"] == 1)
                finding_target, scan_target = quiet[0], quiet[1]
                url = next(row["locator"] for row in rows if row["kind"] == "web" and row["id"] == finding_target)
                await conn.execute(
                    """INSERT INTO findings (target_id, url, title, severity, status, fingerprint, evidence, last_seen_at)
                       VALUES ($1,$2,'New','critical','active',$3,'{}'::jsonb,$4)""",
                    finding_target, url + "/new", _hex("new finding"), NOW)
                scan_url = next(row["locator"] for row in rows if row["kind"] == "web" and row["id"] == scan_target)
                await _add_fingerprint(conn, scan_target, scan_url, product="Acme Server", version="2.4.0",
                                       finished_at=NOW + timedelta(hours=1))
                changed = await rank()
                # Only the two changed targets' evidence: one read of Scan manifests, one of Hunt receipts.
                assert counting.content_reads == 2
                assert changed[("web", finding_target)]["severity_counts"]["critical"] == 1
                assert first[("web", finding_target)]["severity_counts"]["critical"] == 0
                assert changed[("web", scan_target)]["kev"] == 1 and first[("web", scan_target)]["kev"] == 0
                assert {k: v for k, v in changed.items() if k[1] not in (finding_target, scan_target)} == \
                    {k: v for k, v in first.items() if k[1] not in (finding_target, scan_target)}
                # What the cache serves is what a full inventory says now.
                for row in rows:
                    if row["id"] in (finding_target, scan_target) and row["kind"] == "web":
                        full = await service_store.target_inventory(
                            conn, row, SNAPSHOT, device_advisories.match_advisories, canonical_registry(),
                            intel_sources=sources)
                        assert changed[("web", row["id"])] == service_store.summary_of(full)
                # A different advisory snapshot is a different token for every target.
                other = dict(SNAPSHOT, snapshot_sha256="c" * 64)
                counting.content_reads = 0
                await service_store.rank_summaries(counting, rows, other, device_advisories.match_advisories,
                                                   sources, cache=cache)
                assert counting.content_reads > 0
                small = RankCache(5)
                await service_store.rank_summaries(conn, rows, SNAPSHOT, device_advisories.match_advisories,
                                                   sources, cache=small)
                assert len(small) == 5
    asyncio.run(run())


def test_requests_preview_while_one_background_job_ranks_an_oversized_scope(template_database, monkeypatch):
    from api.exposure import service_rank, service_store
    from scanner.scanner_tools import device_advisories

    async def run():
        async with scan_database(template_database) as pool:
            # No request ranks inline here: this is the large cold scope the background job serves.
            warmer = service_rank.RankWarmer(service_rank.RankCache(4), inline_targets=0)
            monkeypatch.setattr(service_rank, "WARMER", warmer)
            monkeypatch.setattr(service_store, "WARMER", warmer)
            matcher = device_advisories.match_advisories
            kwargs = dict(_kwargs(SNAPSHOT, matcher), pool=pool)
            scope_params = ("all", None, None, "")
            async with pool.acquire() as conn:
                expected = await _seed(conn, webs=60, devices=20, kev_every=9, critical_every=13)
                targets = await service_store._scope_rows(conn, scope_params)
                known_kev = [row for row in targets if (row["kind"], row["id"]) in expected["kev"]][-2:]
                sources = await service_store.load_intel_sources(conn)
                await service_rank.rank_summaries(conn, known_kev, SNAPSHOT, matcher, sources, cache=warmer.cache)
            scope = len(targets)

            async def legacy(**query):
                async with pool.acquire() as conn:
                    async with conn.transaction(isolation="repeatable_read", readonly=True):
                        return await service_store.service_page(conn, limit=200, offset=0, **kwargs, **query)

            async def v1(limit=10, **query):
                async with pool.acquire() as conn:
                    async with conn.transaction(isolation="repeatable_read", readonly=True):
                        return await service_store.service_page_v1(
                            conn, service_store.Page(limit=limit, count="exact"), **kwargs, **query)

            # The startup warm-up and two concurrent requests: one job between them. Held behind the
            # warmer's lock (as behind another scope's job) so the requests see nothing ranked yet.
            warmer.running(("bind",))
            before = warmer.jobs_started
            await warmer._lock.acquire()
            startup = service_store.warm_rank(pool, SNAPSHOT, matcher)
            try:
                first, filtered = await asyncio.wait_for(
                    asyncio.gather(legacy(sort="risk"), legacy(intel=["kev"])), timeout=5)
                assert first["ranking"] == {"state": "warming", "ranked": 2, "total": scope}
                inventory = [(t["kind"], t["id"]) for t in first["targets"]]
                assert inventory == sorted(inventory)
                assert first["total_targets"] == scope
                assert filtered["total_targets"] == 2 and not filtered["has_more"]
                preview = await v1(limit=1, intel=["kev"])
                assert preview["ranking"]["state"] == "warming"
                assert preview["total"] == 2 and preview["total_kind"] == "at_least"
                assert len(preview["items"]) == 1
                assert preview["has_more"] is False and preview["next_cursor"] is None
                assert warmer.running((service_store._scope_key(scope_params), None, None)) is startup
            finally:
                warmer._lock.release()
                await startup
            assert warmer.jobs_started == before + 1

            ranked = await legacy(sort="risk")
            assert ranked["ranking"] == {"state": "complete", "ranked": scope, "total": scope}
            assert {(t["kind"], uuid.UUID(t["id"])) for t in ranked["targets"][:len(expected["kev"])]} == expected["kev"]
            only_kev = await legacy(intel=["kev"])
            assert only_kev["ranking"]["state"] == "complete"
            assert {(t["kind"], uuid.UUID(t["id"])) for t in only_kev["targets"]} == expected["kev"]
            async with pool.acquire() as conn:
                rows, _, _ = await _walk(conn, limit=2, intel=["kev"], **kwargs)
                assert rows == sorted(expected["kev"])
            assert warmer.jobs_started == before + 1  # served from the cache, no second job
    asyncio.run(run())


def test_rank_warmer_limits_distinct_jobs_and_retires_completed_tasks(monkeypatch):
    from api.exposure.service_rank import RankCache, RankWarmer

    async def run():
        warmer = RankWarmer(RankCache(4), max_jobs=2)
        releases = {key: asyncio.Event() for key in ("first", "second", "third")}

        async def warm(release, *args, **kwargs):
            await release.wait()
            return 1

        monkeypatch.setattr(warmer, "_warm", warm)

        def submit(key):
            return warmer.ensure(releases[key], (key,), None, {}, None)

        first = submit("first")
        assert submit("first") is first
        second = submit("second")
        # Every slot taken: not started yet, but queued (never dropped silently) ...
        assert submit("third") is None and warmer.pending(("third",))
        assert warmer.running(("third",)) is None
        releases["first"].set()
        releases["second"].set()
        await asyncio.gather(first, second)
        # ... and started as soon as a slot frees, without another request.
        third = warmer.running(("third",))
        assert third is not None and not warmer.pending(("third",))
        assert submit("third") is third
        releases["third"].set()
        assert await third == 1
        await asyncio.sleep(0)
        assert not warmer._jobs and not warmer._pending

    asyncio.run(run())


def test_rank_warmer_queues_newer_snapshot_while_stale_pass_runs(monkeypatch):
    from api.exposure.service_rank import RankCache, RankWarmer

    async def run():
        warmer = RankWarmer(RankCache(4), max_jobs=2)
        started_other = asyncio.Event()
        release_other = asyncio.Event()
        release_v1 = asyncio.Event()
        release_v2 = asyncio.Event()
        seen_snapshots: list[str] = []

        async def warm(pool, rows_reader, snapshot, matcher, started, **kwargs):
            sha = snapshot.get("snapshot_sha256", "")
            seen_snapshots.append(sha)
            if sha == "other":
                started_other.set()
                await release_other.wait()
            elif sha == "v1":
                await release_v1.wait()
            elif sha == "v2":
                await release_v2.wait()
            return 1

        monkeypatch.setattr(warmer, "_warm", warm)
        key = ("all", None, None)
        snap_v1 = {"snapshot_sha256": "v1"}
        snap_v2 = {"snapshot_sha256": "v2"}

        # Start `other` first so it holds `_lock` while `first` (v1) is registered in `_jobs`.
        other = warmer.ensure(None, ("other", None, None), None, {"snapshot_sha256": "other"}, None)
        await started_other.wait()
        first = warmer.ensure(None, key, None, snap_v1, None)
        # Same snapshot joins the running pass; a newly installed snapshot queues a follow-up pass.
        assert warmer.ensure(None, key, None, snap_v1, None) is first
        assert warmer.ensure(None, key, None, snap_v2, None) is None
        assert warmer.pending(key)
        # Another scope finishing first must NOT discard the queued v2 pass for the still-running key.
        release_other.set()
        await other
        await asyncio.sleep(0)
        assert warmer.pending(key)
        # Once v1 finishes, v2 starts immediately without waiting for another request.
        release_v1.set()
        await first
        await asyncio.sleep(0)
        second = warmer.running(key)
        assert second is not None and not warmer.pending(key)
        release_v2.set()
        await second
        await asyncio.sleep(0)
        assert seen_snapshots == ["other", "v1", "v2"]
        assert not warmer._jobs and not warmer._pending and not warmer._job_snapshots

    asyncio.run(asyncio.wait_for(run(), timeout=5))


def test_rank_warmer_joins_a_warm_up_and_queues_a_pass_for_changed_sources(monkeypatch):
    from api.exposure.service_rank import RankCache, RankWarmer

    async def run():
        warmer = RankWarmer(RankCache(4))
        read = {"curated_briefings": False, "vendor_declared_ranges": False}
        loaded, release = asyncio.Event(), asyncio.Event()

        async def warm(pool, rows_reader, snapshot, matcher, started, **kwargs):
            warmer._record_sources(snapshot, read)  # as _warm records what it read
            loaded.set()
            await release.wait()
            return 1

        monkeypatch.setattr(warmer, "_warm", warm)
        key, snapshot = ("all", None, None), {"snapshot_sha256": "v1"}
        enabled = {**read, "curated_briefings": True}
        # The startup warm-up does not know the sources: requests with any sources join it until
        # it has read them ...
        startup = warmer.ensure(None, key, None, snapshot, None)
        assert warmer.ensure(None, key, None, snapshot, None, intel_sources=enabled) is startup
        await loaded.wait()
        # ... then only a request with the sources it ranks with joins; others queue a pass.
        assert warmer.ensure(None, key, None, snapshot, None, intel_sources=read) is startup
        assert warmer.ensure(None, key, None, snapshot, None) is startup
        assert warmer.ensure(None, key, None, snapshot, None, intel_sources=enabled) is None
        assert warmer.pending(key)
        release.set()
        await startup
        # The queued pass starts without another request.
        while warmer.jobs_started < 2 or warmer._jobs:
            await asyncio.sleep(0)
        assert not warmer.pending(key) and warmer.jobs_started == 2

    asyncio.run(asyncio.wait_for(run(), timeout=5))


def _patched_warmer(monkeypatch, **options):
    from api.exposure import service_rank, service_store
    warmer = service_rank.RankWarmer(service_rank.RankCache(10_000), **options)
    monkeypatch.setattr(service_rank, "WARMER", warmer)
    monkeypatch.setattr(service_store, "WARMER", warmer)
    return warmer


def _pages(pool, kwargs):
    from api.exposure import service_store

    async def legacy(offset=0, limit=200, **query):
        async with pool.acquire() as conn:
            async with conn.transaction(isolation="repeatable_read", readonly=True):
                return await service_store.service_page(conn, limit=limit, offset=offset, **{**kwargs, **query})

    async def v1(limit=10, cursor=None, **query):
        async with pool.acquire() as conn:
            async with conn.transaction(isolation="repeatable_read", readonly=True):
                return await service_store.service_page_v1(
                    conn, service_store.Page(limit=limit, cursor=cursor, count="exact"), **{**kwargs, **query})
    return legacy, v1


def test_a_continuation_while_warming_is_never_the_end_of_the_list(template_database, monkeypatch):
    """A cursor or a later offset asked while the scope is warming gets no rows, but ``has_more``
    stays true (list/v1: the same cursor back), so a client never mistakes it for the end; once
    ranked, the same cursor continues the ranked list."""
    from api.exposure import service_store
    from scanner.scanner_tools import device_advisories

    async def run():
        async with scan_database(template_database) as pool:
            warmer = _patched_warmer(monkeypatch, inline_targets=0)
            matcher = device_advisories.match_advisories
            async with pool.acquire() as conn:
                await _seed(conn, webs=30, devices=10, kev_every=9, critical_every=13)
                scope = await _scope(conn)
            await service_store.warm_rank(pool, SNAPSHOT, matcher)
            kwargs = dict(_kwargs(SNAPSHOT, matcher), pool=pool)
            legacy, v1 = _pages(pool, kwargs)
            first = await v1(limit=5, sort="risk")
            assert first["ranking"]["state"] == "complete" and first["has_more"] and first["next_cursor"]
            cursor = first["next_cursor"]
            # A new advisory snapshot: every summary is stale at once, the job held behind its lock.
            other = dict(_kwargs(dict(SNAPSHOT, snapshot_sha256="c" * 64), matcher), pool=pool)
            await warmer._lock.acquire()
            try:
                waiting = await v1(limit=5, cursor=cursor, **{**other, "sort": "risk"})
                assert waiting["ranking"] == {"state": "warming", "ranked": 0, "total": scope}
                assert waiting["items"] == [] and waiting["has_more"] is True
                assert waiting["next_cursor"] == cursor
                later = await legacy(offset=5, limit=5, **{**other, "sort": "risk"})
                assert later["ranking"]["state"] == "warming"
                assert later["targets"] == [] and later["has_more"] is True and later["total_targets"] == scope
                filtered = await legacy(offset=5, limit=5, **{**other, "intel": ["kev"]})
                assert filtered["targets"] == [] and filtered["has_more"] is True
                preview = await legacy(offset=0, limit=5, **{**other, "sort": "risk"})
                assert len(preview["targets"]) == 5 and preview["has_more"] is False
                job = warmer.running((service_store._scope_key(("all", None, None, "")), None, None))
                assert job is not None
            finally:
                warmer._lock.release()
            await job
            resumed = await v1(limit=5, cursor=cursor, **{**other, "sort": "risk"})
            assert resumed["ranking"]["state"] == "complete" and len(resumed["items"]) == 5
            assert not {item["id"] for item in resumed["items"]} & {item["id"] for item in first["items"]}
    asyncio.run(run())


def test_one_changed_target_in_a_warmed_scope_is_ranked_inline_and_complete(template_database, monkeypatch):
    """A Scan finishing or a finding changing on one target makes only that summary stale. The
    request ranks it on its own connection and answers complete: no preview, no background job."""
    from api.exposure import service_store
    from scanner.scanner_tools import device_advisories

    async def run():
        async with scan_database(template_database) as pool:
            # The scope (~160 rows) is larger than what a request ranks itself: only a few misses are.
            warmer = _patched_warmer(monkeypatch, inline_targets=20)
            matcher = device_advisories.match_advisories
            async with pool.acquire() as conn:
                expected = await _seed(conn, webs=60, devices=20, kev_every=9, critical_every=13)
                scope = await _scope(conn)
            await service_store.warm_rank(pool, SNAPSHOT, matcher)
            started = warmer.jobs_started
            kwargs = dict(_kwargs(SNAPSHOT, matcher), pool=pool)
            legacy, v1 = _pages(pool, kwargs)
            before = await legacy(sort="risk")
            assert before["ranking"]["state"] == "complete"
            order = [(t["kind"], uuid.UUID(t["id"])) for t in before["targets"]]
            async with pool.acquire() as conn:
                urls = {row["id"]: row["url"] for row in await conn.fetch("SELECT id, url FROM targets")}
                # The lowest-ranked web target with no KEV and no critical finding.
                quiet = [key for key in order if key[0] == "web" and str(urls.get(key[1], "")).startswith("https://w")
                         and key not in expected["kev"] | expected["critical"]][-1]
                assert order.index(quiet) >= len(expected["kev"]) + len(expected["critical"])
                url = urls[quiet[1]]
                await conn.execute(
                    """INSERT INTO findings (target_id, url, title, severity, status, fingerprint, evidence, last_seen_at)
                       VALUES ($1,$2,'New','critical','active',$3,'{}'::jsonb,$4)""",
                    quiet[1], url + "/new", _hex("inline finding"), NOW)
            # A background job could not help: its lock is held for the whole request.
            await warmer._lock.acquire()
            try:
                after = await legacy(sort="risk")
                assert after["ranking"] == {"state": "complete", "ranked": scope, "total": scope}
                moved = [(t["kind"], uuid.UUID(t["id"])) for t in after["targets"]]
                assert moved.index(quiet) < len(expected["kev"]) + len(expected["critical"]) + 1
                assert set(moved[:len(expected["kev"])]) == expected["kev"]
                assert after["has_more"] is False and after["total_targets"] == scope
                rows, _pages_seen, last = await _walk_pool(v1, limit=40, sort="risk")
                assert rows == moved and last["ranking"]["state"] == "complete"
                assert warmer.running((service_store._scope_key(("all", None, None, "")), None, None)) is None
            finally:
                warmer._lock.release()
            assert warmer.jobs_started == started
    asyncio.run(run())


def test_day_rollover_serves_the_previous_day_and_refreshes_in_the_background(template_database, monkeypatch):
    """Service freshness ages with the UTC day, so every summary's day passes at midnight. A
    request then gets the previous day's summaries, complete (never a preview), and one background
    refresh recomputes them for the new day. A real evidence change is still recomputed now."""
    from api.exposure import service_inventory, service_rank, service_store
    from api.exposure.intel_sources import load_intel_sources
    from scanner.scanner_tools import device_advisories

    class Tomorrow(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) + timedelta(days=1)

    async def run():
        async with scan_database(template_database) as pool:
            # The scope (~160 rows) is far over what a request ranks itself (as an estate is over 250).
            warmer = _patched_warmer(monkeypatch, inline_targets=20)
            matcher = device_advisories.match_advisories
            async with pool.acquire() as conn:
                expected = await _seed(conn, webs=60, devices=20, kev_every=9, critical_every=13)
                scope = await _scope(conn)
                urls = {row["id"]: row["url"] for row in await conn.fetch("SELECT id, url FROM targets")}
            await service_store.warm_rank(pool, SNAPSHOT, matcher)
            started = warmer.jobs_started
            kwargs = dict(_kwargs(SNAPSHOT, matcher), pool=pool)
            legacy, v1 = _pages(pool, kwargs)
            today = await legacy(sort="risk")
            order = [(t["kind"], uuid.UUID(t["id"])) for t in today["targets"]]
            quiet = [key for key in order if key[0] == "web" and str(urls.get(key[1], "")).startswith("https://w")
                     and key not in expected["kev"] | expected["critical"]][-1]

            monkeypatch.setattr(service_rank, "datetime", Tomorrow)
            monkeypatch.setattr(service_inventory, "datetime", Tomorrow)
            new_day = Tomorrow.now(timezone.utc).date().isoformat()
            computed = []
            original = service_rank._compute_chunk

            async def compute(conn, chunk, *args, **options):
                computed.append(len(chunk.misses))
                return await original(conn, chunk, *args, **options)
            monkeypatch.setattr(service_rank, "_compute_chunk", compute)
            key = (service_store._scope_key(("all", None, None, "")), None, None)
            await warmer._lock.acquire()  # the refresh is scheduled, held until checked
            try:
                rolled = await legacy(sort="risk")
                assert rolled["ranking"] == {"state": "complete", "ranked": scope, "total": scope}
                assert [t["id"] for t in rolled["targets"]] == [t["id"] for t in today["targets"]]
                assert computed == []  # nothing recomputed by the request
                refresh = warmer.running(key)
                assert refresh is not None
                kev = await v1(limit=50, intel=["kev"])
                assert kev["ranking"]["state"] == "complete" and kev["total_kind"] == "exact"
                assert {(i["kind"], uuid.UUID(i["id"])) for i in kev["items"]} == expected["kev"]
                # A real change on the same day boundary: that target alone is recomputed now.
                async with pool.acquire() as conn:
                    await conn.execute(
                        """INSERT INTO findings (target_id, url, title, severity, status, fingerprint, evidence,
                               last_seen_at) VALUES ($1,$2,'New','critical','active',$3,'{}'::jsonb,$4)""",
                        quiet[1], urls[quiet[1]] + "/new", _hex("rollover finding"), NOW)
                changed = await legacy(sort="risk")
                assert changed["ranking"]["state"] == "complete" and sum(computed) == 1
                moved = [(t["kind"], uuid.UUID(t["id"])) for t in changed["targets"]]
                assert moved.index(quiet) < len(expected["kev"]) + len(expected["critical"]) + 1
                assert warmer.running(key) is refresh
            finally:
                warmer._lock.release()
            await refresh
            assert warmer.jobs_started == started + 1
            # The refresh recomputed every past-day summary under the new day, as a full inventory
            # read on that day gives it.
            entries = {(k[0], k[1]): entry for k, entry in warmer.cache._entries.items()}
            assert len(entries) == scope and all(entry[4] == new_day for entry in entries.values())
            async with pool.acquire() as conn:
                rows = await service_store._scope_rows(conn, ("all", None, None, ""))
                sources = await load_intel_sources(conn)
                for row in rows[::9] + [row for row in rows if row["id"] == quiet[1]]:
                    full = await service_store.target_inventory(
                        conn, row, SNAPSHOT, matcher, kwargs["registry"], intel_sources=sources)
                    assert entries[(row["kind"], uuid.UUID(str(row["id"])))][3] == service_store.summary_of(full)
            computed.clear()
            settled = await legacy(sort="risk")
            assert settled["ranking"]["state"] == "complete" and computed == []
            assert warmer.running(key) is None and warmer.jobs_started == started + 1
    asyncio.run(run())


def test_the_daily_warm_up_runs_again_just_after_each_utc_midnight(monkeypatch):
    from api.exposure import service_store

    assert service_store.seconds_to_next_utc_day(datetime(2026, 12, 8, 23, 59, tzinfo=timezone.utc)) == 120
    assert service_store.seconds_to_next_utc_day(datetime(2026, 12, 8, 0, 0, tzinfo=timezone.utc)) == 86_460

    async def run():
        warms, sleeps = [], []

        async def ranked():
            return 0

        def warm(pool, snapshot, matcher):
            warms.append(pool)
            return asyncio.ensure_future(ranked())

        async def sleep(seconds):
            sleeps.append(seconds)
            if len(sleeps) == 3:
                raise asyncio.CancelledError

        monkeypatch.setattr(service_store, "warm_rank", warm)
        monkeypatch.setattr(service_store, "load_service_intelligence", lambda: (SNAPSHOT, None))
        monkeypatch.setattr(service_store.asyncio, "sleep", sleep)
        try:
            await service_store.warm_rank_in_background("pool", delay=5.0)
        except asyncio.CancelledError:
            pass
        assert warms == ["pool", "pool"] and sleeps[0] == 5.0
        assert 60 < sleeps[1] <= 86_460

    asyncio.run(run())


def test_an_oversized_context_shows_progress_and_keeps_it_after_a_failed_pass(template_database, monkeypatch):
    """A scope larger than the shared cache is ranked into its own cache, registered when the pass
    starts: requests see the pass's progress and a pass that fails keeps what it computed."""
    from api.exposure import service_rank, service_store
    from scanner.scanner_tools import device_advisories

    async def run():
        async with scan_database(template_database) as pool:
            monkeypatch.setattr(service_rank, "RANK_CHUNK", 40)
            warmer = service_rank.RankWarmer(service_rank.RankCache(10), inline_targets=0)
            monkeypatch.setattr(service_rank, "WARMER", warmer)
            monkeypatch.setattr(service_store, "WARMER", warmer)
            matcher = device_advisories.match_advisories
            async with pool.acquire() as conn:
                await _seed(conn, webs=60, devices=20, kev_every=9, critical_every=13)
                scope = await _scope(conn)
            original = service_rank._compute_chunk
            calls = []

            async def compute(conn, chunk, *args, **options):
                calls.append(len(chunk.misses))
                if len(calls) == 2:
                    raise RuntimeError("interrupted pass")
                return await original(conn, chunk, *args, **options)
            monkeypatch.setattr(service_rank, "_compute_chunk", compute)
            assert await service_store.warm_rank(pool, SNAPSHOT, matcher) == 0  # the pass stopped
            monkeypatch.setattr(service_rank, "_compute_chunk", original)
            legacy, _v1 = _pages(pool, dict(_kwargs(SNAPSHOT, matcher), pool=pool))
            await warmer._lock.acquire()
            try:
                partial = await legacy(sort="risk")
                assert partial["ranking"] == {"state": "warming", "ranked": calls[0], "total": scope}
                assert calls[0] == 40
            finally:
                warmer._lock.release()
            await warmer.running((service_store._scope_key(("all", None, None, "")), None, None))
            done = await legacy(sort="risk")
            assert done["ranking"] == {"state": "complete", "ranked": scope, "total": scope}
            assert len(warmer.cache) <= 10  # the shared cache was never flooded by the large scope
    asyncio.run(run())


async def _walk_pool(v1, *, limit, **query):
    rows, pages, cursor = [], [], None
    while True:
        body = await v1(limit=limit, cursor=cursor, **query)
        pages.append((len(body["items"]), body["has_more"]))
        rows += [(item["kind"], uuid.UUID(item["id"])) for item in body["items"]]
        if not body["has_more"]:
            return rows, pages, body
        cursor = body["next_cursor"]
