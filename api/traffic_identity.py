"""The install's traffic identity: attributed (the default) or stealth.

Attributed traffic names its run in an ``X-ShakerScan-Run`` header and carries a ``ShakerScan``
User-Agent token, so a target's security team can tell authorized testing from an attack.
Stealth sends no ``X-ShakerScan-*`` header and a browser's User-Agent instead of any that names
a bot, a scanner or a tool (``scanner_tools.traffic_attribution`` does the sending).

The operator's choice is durable in Postgres (``app_settings``) and cached in Redis, which the
workers read when an action starts; the API re-writes the cache whenever it reads the durable
value, so a flushed Redis comes back to the operator's choice. A Scan freezes the mode at
submission (``options.traffic_attribution``) so a worker without Redis (a Fleet broker node)
sends what was chosen. ``SHAKERSCAN_TRAFFIC_ATTRIBUTION=off`` in the environment makes the whole
install stealth whatever the setting says.

Changing it is an ordinary operator setting that agents may change too (the UI, the API,
``shakerscan traffic`` and the MCP ``shakerscan_system`` tool's ``traffic`` action all write it): it changes how
ShakerScan identifies itself, never what it is authorized to test.
"""
from __future__ import annotations

from typing import Any

try:
    from scanner_tools import traffic_attribution as attribution
except ModuleNotFoundError:  # package import in host-side tests
    from scanner.scanner_tools import traffic_attribution as attribution

MODES = attribution.MODES
DEFAULT_MODE = attribution.MODE_ATTRIBUTED


async def read_mode(conn: Any) -> str | None:
    """The saved mode, or None when nothing is saved or Postgres cannot be read."""
    try:
        value = await conn.fetchval("SELECT value FROM app_settings WHERE key = $1", attribution.SETTING_KEY)
    except Exception:
        return None
    return attribution.normalize_mode(value)


def sync_cache(redis_client: Any, mode: str) -> bool:
    """Write the workers' copy; False when Redis cannot be written."""
    try:
        redis_client.set(attribution.REDIS_KEY, mode)
    except Exception:
        return False
    attribution.remember_install_mode(mode)
    return True


async def effective_mode(conn: Any, redis_client: Any | None = None) -> tuple[str, str]:
    """(mode, source): the environment's switch, the saved choice, or the default."""
    saved = await read_mode(conn)
    if redis_client is not None:
        sync_cache(redis_client, saved or DEFAULT_MODE)
    if not attribution.install_enabled():
        return attribution.MODE_STEALTH, "environment"
    if saved:
        return saved, "setting"
    return DEFAULT_MODE, "default"


async def write_mode(conn: Any, redis_client: Any | None, mode: str) -> None:
    normalized = attribution.normalize_mode(mode)
    if normalized is None:
        raise ValueError(f"mode must be one of: {', '.join(MODES)}")
    await conn.execute(
        """
        INSERT INTO app_settings (key, value, updated_at)
        VALUES ($1, $2, NOW())
        ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
        """,
        attribution.SETTING_KEY,
        normalized,
    )
    if redis_client is not None:
        sync_cache(redis_client, normalized)
    else:
        attribution.remember_install_mode(normalized)


async def publish(pool: Any, redis_provider: Any) -> None:
    """Copy the durable choice to the workers' cache (API startup); best effort."""
    try:
        async with pool.acquire() as conn:
            saved = await read_mode(conn)
        sync_cache(redis_provider(), saved or DEFAULT_MODE)
    except Exception:
        pass


async def scan_attribution(pool: Any) -> bool:
    """What a new Scan that leaves ``options.traffic_attribution`` out records: True attributed,
    False stealth. Unreadable settings keep the default (attributed)."""
    if not attribution.install_enabled():
        return False
    try:
        async with pool.acquire() as conn:
            saved = await read_mode(conn)
    except Exception:
        saved = None
    return (saved or DEFAULT_MODE) != attribution.MODE_STEALTH


def status(mode: str, source: str, *, cache_synced: bool | None = None) -> dict[str, Any]:
    """The public, secret-free description of what the install sends."""
    stealth = mode == attribution.MODE_STEALTH
    token = attribution.user_agent_token()
    return {
        "mode": mode,
        "stealth": stealth,
        "enabled": not stealth,  # the run header (kept for older clients)
        "source": source,
        "locked_by_environment": source == "environment",
        "modes": list(MODES),
        "header": attribution.HEADER,
        # Never the operator's environment values themselves.
        "user_agent": "browser" if stealth else (
            "default" if token == attribution.DEFAULT_USER_AGENT_TOKEN else "custom" if token else "none"),
        "stealth_user_agent": attribution.browser_user_agent(),
        # sqlmap merges the header separately in agent_tools._with_attribution.
        "external_tools": sorted({*attribution.TOOL_HEADER_FLAGS, "sqlmap"}),
        **({"cache_synced": cache_synced} if cache_synced is not None else {}),
    }
