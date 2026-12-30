#!/usr/bin/env python3
"""
Gungnir CT Monitor Worker
Monitors Certificate Transparency logs for all root domains in the targets table.
Discovered subdomains are automatically added as targets, bounded:

- a root that is a public suffix (``co.uk`` stored by an older engine) is never monitored;
- a CT name is used only when it is a valid host name on a label boundary under a monitored
  root and has that root's registrable domain; a leading ``*.`` names its parent, any other
  wildcard is dropped;
- roots come from the targets a person or a Scan added, never from this monitor's own targets,
  so a name it added cannot widen what it watches;
- each tenant's apex (eTLD+1) gains at most ``SHAKERSCAN_CT_MONITOR_DAILY_CAP`` new targets per UTC day
  (default 100, as the scan-path discovery cap); the names over the cap are counted per apex and
  day in Redis ``gungnir:suppressed`` and in the status, not inserted.

Usage:
    python3 gungnir_worker.py

Control via API:
    POST /gungnir/start - Start monitoring
    POST /gungnir/stop  - Stop monitoring
    GET  /gungnir/status - Get status
"""

import asyncio
import ipaddress
import os
import signal
import tempfile
from datetime import datetime, timezone
from functools import partial

import asyncpg
import redis

try:
    from scanner_tools.discovered_names import canonical_name, subdomain_of
except ModuleNotFoundError:  # source checkout / package import
    from scanner.scanner_tools.discovered_names import canonical_name, subdomain_of
try:
    from scope.psl import registrable_domain, spans_public_suffix
    from scope.roots import ROOT_SOURCE_SQL, monitored_root
except ModuleNotFoundError:  # package import (api.gungnir_worker)
    from .scope.psl import registrable_domain, spans_public_suffix
    from .scope.roots import ROOT_SOURCE_SQL, monitored_root

# Configuration
REDIS_URL = os.environ.get('REDIS_URL', 'redis://localhost:6379')
DATABASE_URL = os.environ.get('DATABASE_URL', 'postgresql://scanner:scanner@localhost:5432/scanner')
GUNGNIR_BIN = '/opt/tools/gungnir'
DOMAIN_RELOAD_INTERVAL = 60   # Reload domains every 60 seconds so archived roots drop promptly
STATUS_UPDATE_INTERVAL = 10   # Update Redis status every 10 seconds
DEFAULT_DAILY_CAP = 100       # new targets per apex per UTC day, as DISCOVERY_TARGET_LIMIT
SUPPRESSED_KEY = "gungnir:suppressed"  # field "<YYYY-MM-DD>:<apex>" -> names over the cap

# Global state
db_pool = None
shutdown_event = asyncio.Event()
stats = {
    'running': False,
    'domains_count': 0,
    'found_count': 0,
    'session_found': 0,
    'last_discovery': None,
    'started_at': None,
    'suppressed_count': 0,
}


def daily_cap() -> int:
    """New CT-monitor targets allowed per apex per UTC day (SHAKERSCAN_CT_MONITOR_DAILY_CAP)."""
    try:
        value = int(os.environ.get("SHAKERSCAN_CT_MONITOR_DAILY_CAP", "") or DEFAULT_DAILY_CAP)
    except ValueError:
        value = DEFAULT_DAILY_CAP
    return max(0, min(value, 10_000))


def ct_name(raw: str) -> str | None:
    """The host a CT log line names, or None. ``*.a.example.com`` names ``a.example.com``; a
    wildcard anywhere else, an address or an invalid name drops the line. A non-ASCII name is
    spelled as its IDNA 2008/UTS #46 ASCII form (``discovered_names.canonical_name``)."""
    name = str(raw or "").strip()
    if name.startswith("*."):
        name = name[2:]
    if not name or "*" in name:
        return None
    return canonical_name(name)


def monitored_roots(roots: list[str]) -> list[str]:
    """Distinct roots to watch: a public suffix (co.uk, github.io) would add every site under it."""
    kept: list[str] = []
    for root in roots:
        name = str(root or "").strip().lower().rstrip(".")
        if not name or name in kept:
            continue
        if _is_address(name):
            # An IP target's root is its address: no certificate-transparency name is under it.
            continue
        if spans_public_suffix(name):
            print(f"[gungnir] Not monitoring {name}: it is or covers a public suffix", flush=True)
            continue
        kept.append(name)
    return kept


def _is_address(name: str) -> bool:
    try:
        ipaddress.ip_address(name.strip("[]"))
    except ValueError:
        return False
    return True


class ApexDailyCap:
    """At most ``cap`` new targets per apex per UTC day, seeded from the database so a restart
    does not reset it; names over the cap are counted, not inserted."""

    def __init__(self, cap: int, *, today=None):
        self.cap = cap
        self._today = today or (lambda: datetime.now(timezone.utc).date())
        self.day = None
        self.added: dict[str, int] = {}
        self.suppressed: dict[str, int] = {}

    def _roll(self) -> None:
        day = self._today()
        if day != self.day:
            self.day, self.added, self.suppressed = day, {}, {}

    async def allows(self, apex: str, count_today) -> bool:
        self._roll()
        if apex not in self.added:
            self.added[apex] = int(await count_today(apex, self.day))
        return self.added[apex] < self.cap

    def record_added(self, apex: str) -> None:
        self.added[apex] = self.added.get(apex, 0) + 1

    def record_suppressed(self, apex: str) -> str:
        self.suppressed[apex] = self.suppressed.get(apex, 0) + 1
        return f"{self.day.isoformat()}:{apex}"


def get_redis():
    try:
        from runtime.redis_pool import get_pooled_redis
    except ModuleNotFoundError:
        from api.runtime.redis_pool import get_pooled_redis
    return get_pooled_redis(
        REDIS_URL,
        decode_responses=True,
        socket_connect_timeout=10,
        socket_timeout=35,
        redis_module=redis,
    )


async def init_db():
    """Initialize database connection pool."""
    global db_pool
    db_pool = await asyncpg.create_pool(DATABASE_URL, min_size=1, max_size=3)


async def get_monitored_domains() -> dict[str, list[str]]:
    """Unique roots per owner. A legacy spanning root (co.uk, stored before 2.8.2 and not yet
    recomputed by the startup migration) is replaced by the root each of its targets has now
    (example.co.uk), so monitoring continues for the customer and never covers the suffix."""
    async with db_pool.acquire() as conn:
        # Never this monitor's own targets: under a root a later list marks as shared hosting
        # (azurecontainerapps.io), every stranger's name it took would become a root of its own.
        rows = await conn.fetch(f"""
            SELECT DISTINCT root_domain, tenant_id FROM targets
            WHERE root_domain IS NOT NULL AND is_active = true
              AND {ROOT_SOURCE_SQL}
        """)
        roots: dict[str, list[str]] = {}
        legacy: set[str] = set()
        for row in rows:
            root = row['root_domain']
            if not root or not row['tenant_id']:
                continue
            if spans_public_suffix(root):
                legacy.add(root)
            else:
                roots.setdefault(row['tenant_id'], []).append(root)
        if legacy:
            for row in await conn.fetch(f"""
                SELECT root_domain, url, tenant_id FROM targets
                WHERE root_domain = ANY($1::text[]) AND is_active = true
                  AND {ROOT_SOURCE_SQL}
            """, sorted(legacy)):
                root = monitored_root(row['root_domain'], row['url'])
                if root and row['tenant_id']:
                    roots.setdefault(row['tenant_id'], []).append(root)
        return {owner: monitored_roots(names) for owner, names in roots.items()}


async def count_added_today(apex: str, day, *, tenant_id: str = "default") -> int:
    """New CT-monitor targets already recorded under ``apex`` since the start of ``day`` (UTC)."""
    start = datetime(day.year, day.month, day.day, tzinfo=timezone.utc)
    async with db_pool.acquire() as conn:
        return int(await conn.fetchval("""
            SELECT COUNT(*) FROM targets
            WHERE discovery_source = 'gungnir-monitor' AND created_at >= $2
              AND tenant_id = $3
              AND (root_domain = $1 OR root_domain LIKE '%.' || $1)
        """, apex, start, tenant_id) or 0)


def match_root_domain(subdomain: str, domains: list[str]) -> str | None:
    """Return the most specific monitored root that ``subdomain`` sits under, if any.

    Matching is on label boundaries: ``a.example.com`` belongs to ``example.com`` and never
    to a shorter string suffix such as ``le.com``, whose ASM policy it would otherwise inherit.
    """
    matches = [domain for domain in domains if subdomain_of(subdomain, domain)]
    return max(matches, key=lambda domain: len(canonical_name(domain) or "")) if matches else None


async def store_subdomain(subdomain: str, root_domain: str, *, tenant_id: str = "default") -> bool:
    """Insert discovered subdomain as target. Returns True if new.

    Continuous ASM (docs §16 Phase 4): if the root domain already has ASM
    enabled on any target, inherit that policy onto the newly discovered
    surface. The background dispatcher then auto-recons it (last_recon_at is
    NULL -> recon fires) and subsequently tests it — new attack surface flows
    straight into continuous testing, mirroring how Gungnir alerts on new certs.
    """
    async with db_pool.acquire() as conn:
        try:
            row = await conn.fetchrow("""
                INSERT INTO targets (url, root_domain, is_root, discovery_source, tenant_id)
                VALUES ($1, $2, false, 'gungnir-monitor', $3)
                ON CONFLICT (tenant_id, canonical_key) DO NOTHING
                RETURNING id, tenant_id
            """, f"https://{subdomain}", root_domain, tenant_id)
            if not row:
                return False  # already existed

            # Inherit ASM policy from an active root target in the same tenant only, stripping
            # any target-bound approval_receipt_id so the new subdomain does not carry an invalid receipt.
            tag = await conn.execute("""
                UPDATE targets t
                SET asm_enabled = true,
                    asm_config = COALESCE(src.asm_config, '{}'::jsonb) - 'approval_receipt_id',
                    updated_at = NOW()
                FROM (
                    SELECT asm_config FROM targets
                    WHERE root_domain = $2
                      AND tenant_id = $3
                      AND asm_enabled = true
                      AND is_active = true
                    ORDER BY is_root DESC, created_at ASC
                    LIMIT 1
                ) src
                WHERE t.id = $1 AND t.tenant_id = $3
            """, row['id'], root_domain, row['tenant_id'])
            if tag.endswith('1'):
                print(f"[gungnir] ASM auto-enabled on new surface {subdomain} "
                      f"(inherited policy from {root_domain})", flush=True)
            return True
        except Exception as e:
            print(f"[gungnir] Error storing subdomain {subdomain}: {e}", flush=True)
            return False


def update_redis_status(r: redis.Redis):
    """Update status in Redis for UI/API."""
    now = datetime.now(timezone.utc)
    uptime = 0
    if stats['started_at']:
        uptime = int((now - stats['started_at']).total_seconds())

    r.hset("gungnir:status", mapping={
        "running": "true" if stats['running'] else "false",
        "domains_monitored": str(stats['domains_count']),
        "subdomains_found": str(stats['found_count']),
        "session_found": str(stats['session_found']),
        "last_discovery": stats['last_discovery'] or "",
        "started_at": stats['started_at'].isoformat() if stats['started_at'] else "",
        "suppressed_over_daily_cap": str(stats['suppressed_count']),
        "uptime_seconds": str(uptime),
        "updated_at": now.isoformat(),
    })


async def status_updater():
    """Periodically update Redis status."""
    r = get_redis()
    while not shutdown_event.is_set():
        try:
            update_redis_status(r)
        except Exception as e:
            print(f"[gungnir] Status update error: {e}", flush=True)
        await asyncio.sleep(STATUS_UPDATE_INTERVAL)


async def handle_ct_name(raw: str, domains: list[str], seen: set[str], cap: ApexDailyCap,
                         *, store=None, count_today=None, redis_client=None) -> str:
    """Store one CT name as a target when it is new, valid, in scope and under its apex's cap.

    Returns what happened: ``invalid``, ``duplicate``, ``out_of_scope``, ``suppressed``,
    ``existing`` or ``added``.
    """
    subdomain = ct_name(raw)
    if subdomain is None:
        return "invalid"
    if subdomain in seen:
        return "duplicate"
    # Find the monitored root this name belongs to (dot boundary, most specific root)
    domain = match_root_domain(subdomain, domains)
    if not domain:
        return "out_of_scope"
    # The name must belong to the root's registrant: same registrable domain, and a root that
    # spans none (the root list is filtered once per reload; this holds for every name).
    apex = registrable_domain(domain)
    if not apex or spans_public_suffix(domain) or registrable_domain(subdomain) != apex:
        return "out_of_scope"
    # The stream is shared. Never retain another tenant's unrelated names in this cache.
    seen.add(subdomain)
    if not await cap.allows(apex, count_today or count_added_today):
        field = cap.record_suppressed(apex)
        stats['suppressed_count'] += 1
        try:
            client = redis_client or get_redis()
            client.hincrby(SUPPRESSED_KEY, field, 1)
        except Exception as exc:  # the count is diagnostic; the cap itself already held
            print(f"[gungnir] Could not record a suppressed name: {type(exc).__name__}", flush=True)
        if cap.suppressed[apex] == 1:
            print(f"[gungnir] Daily cap of {cap.cap} new targets reached for {apex}; "
                  "further names are counted, not added", flush=True)
        return "suppressed"
    if not await (store or store_subdomain)(subdomain, domain):
        return "existing"
    cap.record_added(apex)
    stats['found_count'] += 1
    stats['session_found'] += 1
    stats['last_discovery'] = subdomain
    print(f"[gungnir] NEW: {subdomain} (root: {domain})", flush=True)
    return "added"


class TenantMonitor:
    """One owner's matching, deduplication and accounting on the shared CT stream."""

    def __init__(self, tenant_id: str, roots: list[str], cap: ApexDailyCap):
        self.roots = roots
        self.cap = cap
        self.seen: set[str] = set()
        self.store = partial(store_subdomain, tenant_id=tenant_id)
        self.count_today = partial(count_added_today, tenant_id=tenant_id)

    async def accept(self, line: str) -> str:
        return await handle_ct_name(
            line, self.roots, self.seen, self.cap, store=self.store, count_today=self.count_today,
        )


async def run_gungnir(domains: list[str], cap: "ApexDailyCap | None" = None,
                      *, monitors: list[TenantMonitor] | None = None):
    """Run gungnir with given domains and process output."""
    if not domains:
        print("[gungnir] No domains to monitor", flush=True)
        return
    if monitors is None:
        monitors = [TenantMonitor("default", domains, cap or ApexDailyCap(daily_cap()))]

    # Create temp file with domains
    with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as f:
        for domain in domains:
            f.write(domain + '\n')
        roots_file = f.name

    proc = None
    readers: list[asyncio.Task] = []
    try:
        print(f"[gungnir] Starting monitor for {len(domains)} domains: {', '.join(domains[:5])}{'...' if len(domains) > 5 else ''}", flush=True)

        proc = await asyncio.create_subprocess_exec(
            GUNGNIR_BIN, '-r', roots_file,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            # Its own process group, so a stop reaches anything it starts as well.
            start_new_session=True,
        )

        async def read_stdout():
            while True:
                line = await proc.stdout.readline()
                if not line:
                    break
                raw = line.decode(errors="replace")
                for monitor in monitors:
                    await monitor.accept(raw)

        async def read_stderr():
            while True:
                line = await proc.stderr.readline()
                if not line:
                    break
                # Log errors but don't crash
                err = line.decode(errors="replace").strip()
                if err and 'error' in err.lower():
                    print(f"[gungnir] stderr: {err}", flush=True)

        # Run readers until shutdown or process ends
        readers = [asyncio.create_task(read_stdout()), asyncio.create_task(read_stderr())]

        # Wait for shutdown signal or process to end
        while not shutdown_event.is_set():
            if proc.returncode is not None:
                print(f"[gungnir] Process exited with code {proc.returncode}", flush=True)
                break
            await asyncio.sleep(1)

    finally:
        # Stop the process on every way out, the reload timeout included: monitor_loop's
        # wait_for cancels this coroutine every DOMAIN_RELOAD_INTERVAL, and a cleanup outside
        # `finally` was skipped then, so each reload left one more gungnir running until the
        # container's memory limit killed them.
        await _stop(proc, readers)
        try:
            os.unlink(roots_file)
        except Exception:
            pass


async def _stop(proc, readers) -> None:
    """Terminate the gungnir process group (kill it after 5 s), reap the process and cancel its
    output readers. Shielded, so a cancellation of the caller still waits for the process to go."""
    def signal_all(signum):
        # The leader through asyncio, then its group (gungnir runs in its own session).
        try:
            proc.kill() if signum == signal.SIGKILL else proc.terminate()
        except ProcessLookupError:
            pass
        signal_group(signum)

    def signal_group(signum):
        pid = getattr(proc, "pid", None)
        if not pid:
            return
        try:
            os.killpg(pid, signum)
        except (ProcessLookupError, PermissionError):
            pass

    async def stop():
        if proc is not None:
            if proc.returncode is None:
                signal_all(signal.SIGTERM)
                try:
                    await asyncio.wait_for(proc.wait(), timeout=5)
                except asyncio.TimeoutError:
                    signal_all(signal.SIGKILL)
                    await proc.wait()
            # The leader may be gone while a child it started still runs in its group.
            signal_group(signal.SIGKILL)
        for task in readers:
            task.cancel()
    task = asyncio.ensure_future(stop())
    try:
        await asyncio.shield(task)
    except asyncio.CancelledError:
        await task
        raise


async def idle(seconds: float) -> None:
    """Wait between rounds, ending at once when a stop is requested: a monitor with no domain
    to watch slept through the stop signal and was killed ten seconds later, before it could
    record that it had stopped."""
    try:
        await asyncio.wait_for(shutdown_event.wait(), timeout=seconds)
    except asyncio.TimeoutError:
        pass


async def monitor_loop():
    """Main monitoring loop with periodic domain reload."""
    stats['running'] = True
    stats['started_at'] = datetime.now(timezone.utc)
    stats['session_found'] = 0

    print("[gungnir] Monitor started", flush=True)
    limit = daily_cap()
    caps: dict[str, ApexDailyCap] = {}

    while not shutdown_event.is_set():
        # Load current domains
        try:
            tenant_roots = await get_monitored_domains()
            domains = list(dict.fromkeys(root for owner in tenant_roots for root in tenant_roots[owner]))
        except Exception as e:
            print(f"[gungnir] Error loading monitored domains: {e}", flush=True)
            await idle(10)
            continue
        stats['domains_count'] = len(domains)

        if not domains:
            print("[gungnir] No domains to monitor, waiting...", flush=True)
            await idle(60)
            continue

        # Keep daily caps across reloads but discard caches for owners no longer monitored.
        caps = {owner: caps.get(owner) or ApexDailyCap(limit) for owner in tenant_roots}
        monitors = [TenantMonitor(owner, tenant_roots[owner], caps[owner]) for owner in tenant_roots]
        # Run gungnir with timeout for domain reload
        try:
            await asyncio.wait_for(
                run_gungnir(domains, monitors=monitors),
                timeout=DOMAIN_RELOAD_INTERVAL
            )
        except asyncio.TimeoutError:
            # Normal - restart to reload domains
            print("[gungnir] Reloading domains...", flush=True)
        except Exception as e:
            print(f"[gungnir] Error: {e}", flush=True)
            await idle(10)

    stats['running'] = False
    print("[gungnir] Monitor stopped", flush=True)


def handle_shutdown(signum, frame):
    """Handle shutdown signals."""
    print(f"[gungnir] Received signal {signum}, shutting down...", flush=True)
    shutdown_event.set()


async def async_main():
    """Async entry point."""
    # Initialize database
    await init_db()

    # Get initial subdomain count from DB
    async with db_pool.acquire() as conn:
        row = await conn.fetchrow("""
            SELECT COUNT(*) as count FROM targets
            WHERE discovery_source = 'gungnir-monitor'
        """)
        stats['found_count'] = row['count'] if row else 0

    print(f"[gungnir] Initialized. Previously found: {stats['found_count']} subdomains", flush=True)

    # Start status updater
    status_task = asyncio.create_task(status_updater())

    # Run monitor
    try:
        await monitor_loop()
    finally:
        status_task.cancel()
        # Final status update
        r = get_redis()
        stats['running'] = False
        update_redis_status(r)
        await db_pool.close()


def main():
    """Entry point."""
    try:
        import deployment_policy
    except ModuleNotFoundError:  # package import (api.gungnir_worker)
        from . import deployment_policy
    # A malformed destination setting stops this worker as it stops the API and scan workers.
    deployment_policy.require_valid_destination_settings()
    # Check gungnir binary
    if not os.path.isfile(GUNGNIR_BIN):
        print(f"[gungnir] ERROR: Gungnir binary not found at {GUNGNIR_BIN}", flush=True)
        return 1

    # Setup signal handlers
    signal.signal(signal.SIGTERM, handle_shutdown)
    signal.signal(signal.SIGINT, handle_shutdown)

    print("[gungnir] Gungnir CT Monitor Worker starting...", flush=True)

    # Run async main
    asyncio.run(async_main())

    print("[gungnir] Worker exited", flush=True)
    return 0


if __name__ == '__main__':
    exit(main())
