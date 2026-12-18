"""End-to-end PostgreSQL tests verifying www.<domain> and <domain> unify as one target."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "api") not in sys.path:
    sys.path.insert(0, str(ROOT / "api"))

import target_authorization  # noqa: E402
import target_resolution  # noqa: E402
from runtime.credential_store import PostgresCredentialProfileStore  # noqa: E402
from runtime.credentials import (  # noqa: E402
    build_credential_secret,
    parse_credential_secret,
    public_credential_configuration,
)
from targets.asset_inputs_migration import migrate_asset_inputs  # noqa: E402
from targets.asset_migration import migrate_target_assets  # noqa: E402
from targets.www_unification import MIGRATION, unify_www_apex_targets  # noqa: E402
from tests.test_target_asset_inputs_postgres import prepare  # noqa: E402
from tests.test_target_asset_migration_postgres import database  # noqa: E402


async def _run_www_unification_scenario():
    async with database() as conn:
        await prepare(conn)
        async with conn.transaction():
            await migrate_target_assets(conn)
            await migrate_asset_inputs(conn)

        # Simulate a preexisting database created BEFORE unify_www_apex_targets_v1:
        # install the legacy canonical_key trigger (which kept www. separate), seed
        # duplicate apex + www targets with standing authorization and a V2 credential
        # attached to the www twin, then run the unification migration.
        await conn.execute("DELETE FROM app_schema_migrations WHERE name = $1", MIGRATION)
        await conn.execute(r"""
            CREATE OR REPLACE FUNCTION targets_set_canonical_key() RETURNS trigger AS $$
            DECLARE raw TEXT; authority TEXT; host_part TEXT; port_part TEXT; scheme_part TEXT;
            BEGIN
                raw := lower(btrim(COALESCE(NEW.url, '')));
                IF lower(COALESCE(NEW.discovery_source, '')) = 'host' THEN
                    host_part := regexp_replace(raw, '^host://', '');
                    host_part := regexp_replace(host_part, '[/?#].*$', '');
                    host_part := btrim(host_part, '[]');
                    NEW.url := 'host://' || host_part;
                    NEW.canonical_key := 'host:' || host_part;
                    IF NOT NEW.is_active THEN
                        NEW.url := NEW.url || '#retired=' || NEW.id::text;
                        NEW.canonical_key := NEW.canonical_key || ':retired:' || NEW.id::text;
                    END IF;
                    RETURN NEW;
                END IF;
                scheme_part := substring(raw FROM '^(https?)://');
                raw := regexp_replace(raw, '^https?://', '');
                authority := regexp_replace(raw, '[/?#].*$', '');
                host_part := regexp_replace(authority, ':[0-9]+$', '');
                port_part := substring(authority FROM ':([0-9]+)$');
                IF port_part IS NULL OR (scheme_part='https' AND port_part='443') OR (scheme_part='http' AND port_part='80') THEN
                    port_part := NULL;
                END IF;
                NEW.canonical_key := 'web:' || rtrim(host_part, '.') || COALESCE(':' || port_part, '');
                RETURN NEW;
            END; $$ LANGUAGE plpgsql;
        """)

        apex_id = await conn.fetchval(
            """INSERT INTO targets(url, name, root_domain, is_root, discovery_source, total_scans)
               VALUES ('https://mriyaamrclub.com', 'mriyaamrclub.com', 'mriyaamrclub.com', true, 'manual', 4)
               RETURNING id""",
        )
        www_id = await conn.fetchval(
            """INSERT INTO targets(url, name, root_domain, is_root, discovery_source, total_scans)
               VALUES ('https://www.mriyaamrclub.com', 'www.mriyaamrclub.com', 'mriyaamrclub.com', false, 'subfinder', 0)
               RETURNING id""",
        )
        only_www_id = await conn.fetchval(
            """INSERT INTO targets(url, name, root_domain, is_root, discovery_source)
               VALUES ('https://www.only-www.example', 'www.only-www.example', 'only-www.example', true, 'manual')
               RETURNING id""",
        )

        # Record standing authorization directly on the apex target.
        auth = await target_authorization.authorize_target(
            conn, apex_id, approved_by="operator", environment="production",
        )
        assert auth["approval_receipt_id"]

        # Store an encrypted V2 credential profile on the www target (the exact real-world split).
        store = PostgresCredentialProfileStore()
        envelope = build_credential_secret("form_login", username="admin", secret="fixture-pass", endpoint_url="/login")
        config = public_credential_configuration(parse_credential_secret("form_login", envelope))
        profile = await store.create_profile(
            conn,
            target_kind="web",
            target_id=www_id,
            name="admin-login",
            auth_kind="form_login",
            principal_slot="primary",
            principal_label="admin",
            configuration=config,
            encrypted_secret="enc:fernet:dummy-secret",
            encrypted_metadata="enc:fernet:dummy-meta",
            allowed_capabilities=["web.probe", "http.request"],
            expires_at=None,
            created_by="operator",
            now=datetime.now(timezone.utc),
        )

        # Sanity: before migration both web rows AND both host rows exist separately.
        assert await conn.fetchval(
            "SELECT count(*) FROM targets WHERE url IN ('https://mriyaamrclub.com', 'https://www.mriyaamrclub.com')"
        ) == 2
        assert await conn.fetchval(
            "SELECT count(*) FROM targets WHERE url IN ('host://mriyaamrclub.com', 'host://www.mriyaamrclub.com')"
        ) == 2

        # Run the unification migration!
        async with conn.transaction():
            result = await unify_www_apex_targets(conn)
        assert result["applied"] is True
        assert result["merged"] >= 2  # both web duplicate + host duplicate merged
        assert result["rekeyed"] >= 1  # standalone www.only-www.example rekeyed

        # Second call is a strict no-op.
        second = await unify_www_apex_targets(conn)
        assert second == {"applied": False, "merged": 0, "rekeyed": 0}

        # 1. Only ONE web target and ONE host target remain for mriyaamrclub.com.
        web_rows = await conn.fetch(
            "SELECT id, url, canonical_key, asset_owner_id FROM targets WHERE canonical_key = 'web:mriyaamrclub.com'"
        )
        assert len(web_rows) == 1
        assert web_rows[0]["id"] == apex_id
        assert web_rows[0]["url"] == "https://mriyaamrclub.com"

        host_rows = await conn.fetch(
            "SELECT id, url, canonical_key FROM targets WHERE canonical_key = 'host:mriyaamrclub.com'"
        )
        assert len(host_rows) == 1
        assert web_rows[0]["asset_owner_id"] == host_rows[0]["id"]

        # 2. The V2 credential profile + its target binding moved automatically onto the apex target!
        profiles_on_apex = await store.list_profiles(conn, target_kind="web", target_id=apex_id)
        assert [p.profile_id for p in profiles_on_apex] == [profile.profile_id]
        assert profiles_on_apex[0].target_id == str(apex_id)
        assert profiles_on_apex[0].configuration["endpoint_scope"] == "relative_path"

        # 3. Standing authorization on apex survived intact.
        standing = await target_authorization.current_target_authorization(conn, apex_id)
        assert standing is not None
        assert str(standing["approval_receipt_id"]) == str(auth["approval_receipt_id"])

        # 4. Standalone www-only target kept its working URL while taking the unified canonical_key.
        only_www = await conn.fetchrow("SELECT id, url, canonical_key FROM targets WHERE id = $1", only_www_id)
        assert only_www["url"] == "https://www.only-www.example"
        assert only_www["canonical_key"] == "web:only-www.example"

        # 5. Upserting https://www.mriyaamrclub.com reuses the existing apex target ID (zero dupes).
        upserted_id = await conn.fetchval(
            """INSERT INTO targets(url, name, root_domain, discovery_source)
               VALUES ('https://www.mriyaamrclub.com', 'www.mriyaamrclub.com', 'mriyaamrclub.com', 'manual')
               ON CONFLICT (tenant_id, canonical_key) DO UPDATE SET url = targets.url
               RETURNING id""",
        )
        assert upserted_id == apex_id

        # 6. Subdomain discovery finding www.mriyaamrclub.com counts it as already_known (added == 0).
        discovery = await target_resolution.store_discovered_targets(
            conn,
            {"scannable": ["www.mriyaamrclub.com"], "unresolved": [], "wildcard_suppressed": []},
            "mriyaamrclub.com",
        )
        assert discovery["added"] == 0

        # 7. Non-default port www.mriyaamrclub.com:8443 links to the SAME host://mriyaamrclub.com asset owner.
        alt_id = await conn.fetchval(
            """INSERT INTO targets(url, name, root_domain, discovery_source)
               VALUES ('https://www.mriyaamrclub.com:8443', 'https://www.mriyaamrclub.com:8443', 'mriyaamrclub.com', 'manual')
               RETURNING id""",
        )
        alt_row = await conn.fetchrow(
            "SELECT canonical_key, asset_owner_id, target_asset_access_owner(id) AS access_owner FROM targets WHERE id = $1",
            alt_id,
        )
        assert alt_row["canonical_key"] == "web:mriyaamrclub.com:8443"
        assert alt_row["asset_owner_id"] == host_rows[0]["id"]
        assert alt_row["access_owner"] == host_rows[0]["id"]
        assert json.loads(json.dumps(result))["applied"] is True


def test_www_and_non_www_unify_into_one_target_and_preserve_credentials():
    asyncio.run(_run_www_unification_scenario())
