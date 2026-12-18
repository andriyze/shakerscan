"""Unify www.<domain> and <domain> into one canonical target identity.

Runs once per database inside ``run_unified_startup`` under the startup advisory lock:
1. Installs ``target_asset_canonical_host`` so host-asset ownership helpers match ``www.`` twins.
2. Merges any preexisting ``www.`` / non-``www.`` duplicate web and host target pairs
   (preserving all V2 credential profiles, grants, hunts, scope receipts, findings, scans,
   endpoints, collections, and schedules on the richest/authorized survivor).
3. Installs the updated ``targets_set_canonical_key`` trigger and host-asset ownership helpers.
4. Rekeys remaining standalone ``web:www.*`` and ``host:www.*`` rows while preserving their
   stored working ``url`` (e.g. a site that only resolves on ``www.example.com`` keeps
   ``url='https://www.example.com'`` under ``canonical_key='web:example.com'``).
"""
from __future__ import annotations

from typing import Any

from .asset_invariants import _install_host_key
from .asset_schema import TARGET_ASSET_LOCATOR_SQL

MIGRATION = "unify_www_apex_targets_v1"

_REINSTALL_CANONICAL_HOST_FUNCTIONS_SQL = r"""
CREATE OR REPLACE FUNCTION target_asset_access_owner(value uuid) RETURNS uuid
LANGUAGE sql STABLE STRICT AS $$
    SELECT CASE WHEN owner.id IS NOT NULL AND owner.is_active AND member.is_active
                      AND target_asset_canonical_host(owner.url)=target_asset_canonical_host(member.url)
                THEN owner.id ELSE member.id END
    FROM targets member LEFT JOIN targets owner ON owner.id=member.asset_owner_id
    WHERE member.id=value
$$;

CREATE OR REPLACE FUNCTION retire_asset_members() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.is_active AND NOT NEW.is_active AND NEW.asset_owner_id IS NULL THEN
        UPDATE targets SET is_active=false,asm_enabled=false,updated_at=NOW()
          WHERE asset_owner_id=NEW.id AND is_active
            AND target_asset_canonical_host(url)=target_asset_canonical_host(NEW.url);
        UPDATE schedules SET is_active=false,next_run_at=NULL,updated_at=NOW()
          WHERE (is_active OR next_run_at IS NOT NULL) AND (target_id=NEW.id OR target_id IN (
            SELECT id FROM targets WHERE asset_owner_id=NEW.id
              AND target_asset_canonical_host(url)=target_asset_canonical_host(NEW.url)
          ));
    END IF;
    RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION link_device_service_origin() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE canon text;
BEGIN
    IF NEW.web_origin IS NULL OR NEW.web_origin !~* '^https?://' THEN RETURN NEW; END IF;
    SELECT target_asset_canonical_host(url) INTO canon FROM targets WHERE id=NEW.device_target_id;
    IF canon IS NULL OR target_asset_canonical_host(NEW.web_origin) IS DISTINCT FROM canon THEN RETURN NEW; END IF;
    INSERT INTO targets(tenant_id,url,name,discovery_source,asset_owner_id)
    VALUES(COALESCE(NEW.tenant_id,current_tenant_id()),NEW.web_origin,NEW.web_origin,'device-service',NEW.device_target_id)
    ON CONFLICT(tenant_id,canonical_key) DO NOTHING;
    RETURN NEW;
END $$;
"""


async def unify_www_apex_targets(conn: Any) -> dict[str, Any]:
    """Apply once inside the caller's startup transaction."""
    if await conn.fetchval("SELECT 1 FROM app_schema_migrations WHERE name=$1", MIGRATION):
        return {"applied": False, "merged": 0, "rekeyed": 0}
    try:
        from target_dedupe import merge_all_canonical_duplicates
    except ModuleNotFoundError:
        from api.target_dedupe import merge_all_canonical_duplicates

    await conn.execute(TARGET_ASSET_LOCATOR_SQL)
    merged = await merge_all_canonical_duplicates(conn)
    await _install_host_key(conn)
    await conn.execute(_REINSTALL_CANONICAL_HOST_FUNCTIONS_SQL)
    rekeyed_tag = await conn.execute(
        """UPDATE targets
              SET url = url
            WHERE canonical_key ~ '^(web|host):www\\.[^.]+\\..+'"""
    )
    rekeyed = 0
    if isinstance(rekeyed_tag, str) and rekeyed_tag.startswith("UPDATE "):
        try:
            rekeyed = int(rekeyed_tag.split(" ", 1)[1])
        except ValueError:
            rekeyed = 0
    await conn.execute(
        "INSERT INTO app_schema_migrations(name) VALUES($1) ON CONFLICT (name) DO NOTHING",
        MIGRATION,
    )
    return {"applied": True, "merged": merged, "rekeyed": rekeyed}


__all__ = ["MIGRATION", "unify_www_apex_targets"]
