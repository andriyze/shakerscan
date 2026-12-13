"""Target picker alternate-port filtering, bulk target authorization, and ASM standing auth reuse."""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

import pytest
from fastapi import HTTPException

from list_contract import Page
from scan.assessment_columns import install_scan_assessment_columns
from targets import router as targets_router
from targets.asset_inputs_migration import migrate_asset_inputs
from targets.asset_inventory import list_assets, list_assets_v1
from targets.asset_migration import host_url, migrate_target_assets
from targets.liveness import install_target_liveness
from targets.scale_summary import install_summary_counts
from tests.test_target_asset_inputs_postgres import encryption, prepare
from tests.test_target_asset_migration_postgres import database


class _SingleConnPool:
    def __init__(self, conn):
        self._conn = conn

    @asynccontextmanager
    async def acquire(self):
        yield self._conn


def test_exclude_alt_ports_hides_discovered_port_clutter_but_keeps_standard_and_manual_origins(monkeypatch):
    encryption(monkeypatch)

    async def run():
        async with database() as conn:
            await prepare(conn)
            async with conn.transaction():
                await migrate_target_assets(conn)
                await migrate_asset_inputs(conn)
                await install_summary_counts(conn)
                await install_target_liveness(conn)
                await install_scan_assessment_columns(conn)

            # Cloudflare-style host with standard HTTPS/HTTP plus discovered alternate ports.
            host_id = await conn.fetchval(
                "INSERT INTO targets(url, name, discovery_source) VALUES($1, 'mriyaamrclub.com', 'host') RETURNING id",
                host_url("mriyaamrclub.com"),
            )
            for origin in (
                "https://mriyaamrclub.com",
                "http://mriyaamrclub.com:2052",
                "http://mriyaamrclub.com:2082",
                "http://mriyaamrclub.com:2086",
                "http://mriyaamrclub.com:2095",
                "http://mriyaamrclub.com:8080",
                "https://mriyaamrclub.com:8443",
            ):
                await conn.execute(
                    "INSERT INTO targets(url, name, discovery_source, asset_owner_id) VALUES($1, $1, 'device-service', $2)",
                    origin,
                    host_id,
                )

            # Manually added custom-port origin under another host must remain visible.
            router_host_id = await conn.fetchval(
                "INSERT INTO targets(url, name, discovery_source) VALUES($1, 'mriya-router.test', 'host') RETURNING id",
                host_url("mriya-router.test"),
            )
            await conn.execute(
                "INSERT INTO targets(url, name, discovery_source, asset_owner_id) VALUES($1, $1, 'manual', $2)",
                "https://mriya-router.test:8443",
                router_host_id,
            )

            # Default picker call (exclude_alt_ports=True): hides discovered alternate ports, keeps standard https/http & manual :8443.
            filtered_v1 = await list_assets_v1(
                conn,
                Page(limit=25, sort="name", count="none"),
                search="mriya",
                include_services=True,
                web_only=True,
                exclude_alt_ports=True,
            )
            urls_v1 = {row["url"] for row in filtered_v1["items"]}
            assert urls_v1 == {
                "https://mriyaamrclub.com",
                "https://mriya-router.test:8443",
            }

            filtered_legacy = await list_assets(
                conn,
                search="mriya",
                include_services=True,
                web_only=True,
                exclude_alt_ports=True,
            )
            assert {row["url"] for row in filtered_legacy["targets"]} == urls_v1

            # Explicit ":port" search (exclude_alt_ports=False): alternate ports remain reachable.
            port_v1 = await list_assets_v1(
                conn,
                Page(limit=25, sort="name", count="none"),
                search=":8443",
                include_services=True,
                web_only=True,
                exclude_alt_ports=False,
            )
            assert {row["url"] for row in port_v1["items"]} == {
                "https://mriyaamrclub.com:8443",
                "https://mriya-router.test:8443",
            }

    asyncio.run(run())


def test_bulk_target_authorization_and_asm_standing_receipt_resolution(monkeypatch):
    encryption(monkeypatch)

    async def run():
        async with database() as conn:
            await prepare(conn)
            async with conn.transaction():
                await migrate_target_assets(conn)
                await migrate_asset_inputs(conn)
                await install_summary_counts(conn)
                await install_target_liveness(conn)
                await install_scan_assessment_columns(conn)

            # Seed scope_receipts and approval_receipts columns if minimal test DB lacks defaults.
            t1 = await conn.fetchval(
                "INSERT INTO targets(url, name, root_domain, discovery_source, metadata_json) "
                "VALUES('https://app.bulkauth.example', 'app.bulkauth.example', 'bulkauth.example', 'manual', '{\"environment\":\"production\"}'::jsonb) RETURNING id"
            )
            t2 = await conn.fetchval(
                "INSERT INTO targets(url, name, root_domain, discovery_source, metadata_json) "
                "VALUES('https://api.bulkauth.example', 'api.bulkauth.example', 'bulkauth.example', 'manual', '{\"environment\":\"production\"}'::jsonb) RETURNING id"
            )
            other = await conn.fetchval(
                "INSERT INTO targets(url, name, root_domain, discovery_source, metadata_json) "
                "VALUES('https://app.other.example', 'app.other.example', 'other.example', 'manual', '{\"environment\":\"production\"}'::jsonb) RETURNING id"
            )

            monkeypatch.setattr(targets_router, "_pool", lambda: _SingleConnPool(conn))

            # Before authorization, ASM standing receipt resolver returns None.
            assert await targets_router._resolve_asm_approval_receipt_id(conn, t1, None) is None

            # A rejected first page stays unauthorized. Continuation must visit the next
            # host without retrying the first or including the unrelated domain.
            async def refuse(*args, **kwargs):
                raise targets_router.target_authorization.TargetAuthorizationError("blocked")

            with monkeypatch.context() as patch:
                patch.setattr(targets_router.target_authorization, "authorize_target", refuse)
                page = targets_router.BulkTargetAuthorizationRequest(
                    root_domain="bulkauth.example", approved_by="operator", limit=1,
                )
                first = await targets_router.authorize_targets_bulk(page)
                assert first["failed_count"] == first["remaining_unauthorized"] == 1
                assert first["next_after_target_id"] == first["failed"][0]["target_id"]
                second = await targets_router.authorize_targets_bulk(
                    targets_router.BulkTargetAuthorizationRequest(
                        **page.model_dump(exclude_none=True), after_target_id=first["next_after_target_id"],
                    )
                )
                assert second["failed_count"] == 1
                assert second["remaining_unauthorized"] == 0
                assert second["next_after_target_id"] is None
                assert first["failed"][0]["target_id"] != second["failed"][0]["target_id"]

            # Bulk authorize the whole bulkauth.example domain in one request.
            res = await targets_router.authorize_targets_bulk(
                targets_router.BulkTargetAuthorizationRequest(
                    root_domain="bulkauth.example",
                    approved_by="operator",
                    risk_tier="active",
                )
            )
            assert res["status"] == "ok"
            assert res["authorized_count"] == 2
            assert res["already_authorized_count"] == 0
            assert res["failed_count"] == 0
            assert res["remaining_unauthorized"] == 0
            # Authorizing the domain authorizes the root host assets, which cover both web apps.
            owner_ids = await conn.fetch(
                "SELECT COALESCE(asset_owner_id, id) AS owner_id FROM targets WHERE id = ANY($1::uuid[])",
                [t1, t2],
            )
            assert set(res["target_ids"]) == {str(row["owner_id"]) for row in owner_ids}

            # Re-running the same domain bulk authorization is idempotent (0 newly authorized).
            res_repeat = await targets_router.authorize_targets_bulk(
                targets_router.BulkTargetAuthorizationRequest(
                    root_domain="bulkauth.example",
                    approved_by="operator",
                    risk_tier="active",
                )
            )
            assert res_repeat["authorized_count"] == 0
            assert res_repeat["failed_count"] == 0

            # ASM standing receipt resolver now automatically resolves the standing receipt for t1 & t2,
            # while leaving other.example unauthorized.
            receipt_t1 = await targets_router._resolve_asm_approval_receipt_id(conn, t1, None)
            receipt_t2 = await targets_router._resolve_asm_approval_receipt_id(conn, t2, None)
            assert receipt_t1 is not None
            assert receipt_t2 is not None
            assert await targets_router._resolve_asm_approval_receipt_id(conn, other, None) is None

            covered = await targets_router.authorize_targets_bulk(
                targets_router.BulkTargetAuthorizationRequest(
                    target_ids=[str(t1), str(t2)], approved_by="operator", limit=1,
                )
            )
            assert covered["status"] == "ok"
            assert covered["remaining_unauthorized"] == 0

            limited = await targets_router.authorize_targets_bulk(
                targets_router.BulkTargetAuthorizationRequest(
                    target_ids=[str(t1), str(other)], approved_by="operator", limit=1,
                )
            )
            assert limited["status"] == "partial"
            assert limited["remaining_unauthorized"] == 1
            assert await targets_router._resolve_asm_approval_receipt_id(conn, other, None) is None

            mixed = await targets_router.authorize_targets_bulk(
                targets_router.BulkTargetAuthorizationRequest(
                    target_ids=[str(t1), "00000000-0000-4000-8000-000000000000"],
                    approved_by="operator",
                )
            )
            assert mixed["status"] == "partial"
            assert mixed["already_authorized_count"] == mixed["failed_count"] == 1

            # Explicit target_ids bulk authorization handles mix of already-authorized + new target cleanly.
            res_ids = await targets_router.authorize_targets_bulk(
                targets_router.BulkTargetAuthorizationRequest(
                    target_ids=[str(t1), str(other)],
                    approved_by="operator",
                )
            )
            assert res_ids["authorized_count"] == 1
            assert res_ids["already_authorized_count"] == 1
            assert res_ids["target_ids"] == [str(other)]
            assert await targets_router._resolve_asm_approval_receipt_id(conn, other, None) is not None

    asyncio.run(run())


@pytest.mark.parametrize("domain", [" ", ".", "...", "a..b", "https://invalid.example", "*.example"])
@pytest.mark.parametrize("ids", [None, ["00000000-0000-4000-8000-000000000001"]])
def test_invalid_bulk_selector_fails_before_inventory_access(monkeypatch, domain, ids):
    monkeypatch.setattr(targets_router, "_pool", lambda: pytest.fail("unexpected DB access"))
    request = targets_router.BulkTargetAuthorizationRequest(
        target_ids=ids, root_domain=domain, approved_by="operator",
    )
    with pytest.raises(HTTPException) as exc:
        asyncio.run(targets_router.authorize_targets_bulk(request))
    assert exc.value.status_code == 422


@pytest.mark.parametrize("value", ["ab", "enc:fernet:literal-user-input"])
def test_web_credential_never_persists_a_preview(monkeypatch, value):
    encryption(monkeypatch)
    fields = targets_router._target_credential_profile_values(
        name="example", auth_kind="cookie", secret=value, expires_at=None, metadata_json={},
    )
    assert targets_router._mask_ai_target_secret(value) == "****"
    assert fields["secret_preview"] is None
    assert fields["secret_value"] != value
    assert targets_router.decrypt_secret(fields["secret_value"]) == value
