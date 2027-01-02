"""Actual operator routes and migrations. No external network, model or target access."""
import asyncio
import json
from uuid import uuid4

from httpx import ASGITransport, AsyncClient

from tests.test_instruction_proposals_postgres import _prepared
from tests.test_interpretations_postgres import _fixture_finding, _web_target
from tests.test_target_asset_startup_postgres import startup_database


def test_assessment_immutability_ownership_and_advisory_only(monkeypatch, tmp_path):
    import secret_store
    import targets.assessment_routes as routes
    monkeypatch.setenv("AI_CREDENTIAL_ENC_KEY_FILE", str(tmp_path / "review.key"))
    monkeypatch.setattr(secret_store, "_loaded", False)
    monkeypatch.setattr(secret_store, "_fernet", None)
    monkeypatch.setenv("AI_URL", "https://model.example/v1")
    monkeypatch.setenv("AI_MODEL", "review-1")
    observed = []

    async def model(provider, row):
        observed.append(routes.review_input(row))
        return dict(verdict="contradicted", severity="info", explanation="example", limitations="fixture")

    monkeypatch.setattr(routes, "independent_review", model)

    async def run():
        async with startup_database() as conn:
            app = await _prepared(conn, monkeypatch)
            first = await _web_target(conn, "https://one.example")
            other = await _web_target(conn, "https://two.example")
            item = await _fixture_finding(conn, first, "Private finding")
            await _fixture_finding(conn, other, "Another customer")
            await conn.execute("""UPDATE findings SET evidence='{"status_code":403,"private":"ignored"}',
                                 last_verification_status='completed',last_verification_verdict='likely_fixed'
                                 WHERE id=$1""", item)
            root = f"/targets/{first}/assessments"
            outside = f"/targets/{other}/assessments"
            async with AsyncClient(transport=ASGITransport(app.app), base_url="http://operator") as client:
                info = (await client.get(root)).json()
                assert info["revision"] == 0 and not info["snapshots"]
                note = {"notes": "Private notes", "revision": 0}
                assert (await client.put(root + "/notes", json=note)).json()["revision"] == 1
                assert (await client.put(root + "/notes", json=note)).status_code == 409
                assert "Private" not in await conn.fetchval("SELECT sealed FROM assessment_notes")
                assert not (await client.get(outside)).json()["notes"]
                created = await client.post(root + "/snapshots", json={})
                assert created.status_code == 200, created.text
                version = created.json()
                path = "/snapshots/" + version["id"]
                assert "Private" not in await conn.fetchval("SELECT sealed FROM assessment_snapshots")
                assert (await client.get(outside + path)).status_code == 404
                assert (await client.delete(outside + path)).status_code == 404
                await conn.execute("UPDATE findings SET title='Latest' WHERE id=$1", item)
                snapshot = (await client.get(root + path)).json()
                assert snapshot["finding_count"] == version["finding_count"] == 1
                assert snapshot["findings"][0]["title"] == "Private finding"
                assert snapshot["findings"][0]["retest_verdict"] == "likely_fixed"
                assert len(snapshot["findings"]) == 1 and "ignored" not in str(snapshot)
                async with conn.transaction():
                    await conn.execute("UPDATE assessment_snapshots SET finding_count=0 WHERE target_id=$1", first)
                    assert (await client.get(root + path)).status_code == 409
                    await conn.execute("UPDATE assessment_snapshots SET finding_count=1 WHERE target_id=$1", first)
                payload = dict(snapshot_id=version["id"], digest=version["digest"],
                               provider="primary", route=info["providers"][0]["route"], finding_id=str(item))
                for override in (dict(digest="0"*64), dict(route="1"*64), dict(finding_id=str(uuid4()))):
                    res = await client.post(root + "/reviews", json={**payload, **override})
                    assert res.status_code in (404, 409)
                assert (await client.post(outside + "/reviews", json=payload)).status_code == 404
                assert (await client.get(root, headers={"X-ShakerScan-Model-Egress": "deny"})).json()["providers"] == []
                assert (await client.post(
                    root + "/reviews", json=payload, headers={"X-ShakerScan-Model-Egress": "deny"},
                )).status_code == 403
                assert not observed
                saved = await client.post(root + "/reviews", json=payload)
                assert saved.status_code == 200, saved.text
                assert (await client.post(root + "/reviews", json=payload)).status_code == 409
                assert observed == [snapshot["findings"][0]["review_input"]]
                assert (await client.get(root + path)).json()["reviews"][0]["verdict"] == "contradicted"
                assert await conn.fetchval("SELECT status FROM findings WHERE id=$1", item) == "active"
                assert (await client.delete(root + path)).status_code == 200
                assert await conn.fetchval("SELECT count(*) FROM assessment_reviews") == 0
                assert await conn.fetchval("SELECT count(*) FROM findings") == 2
    asyncio.run(run())


def test_paired_proof_has_target_and_run_boundaries(monkeypatch, tmp_path):
    import secret_store
    monkeypatch.setenv("AI_CREDENTIAL_ENC_KEY_FILE", str(tmp_path / "review.key"))
    monkeypatch.setattr(secret_store, "_loaded", False)
    monkeypatch.setattr(secret_store, "_fernet", None)

    async def run():
        async with startup_database() as conn:
            app = await _prepared(conn, monkeypatch)
            target = await _web_target(conn, "https://one.example")
            other = await _web_target(conn, "https://two.example")
            finding = await _fixture_finding(conn, target)
            unverified = await _fixture_finding(conn, target, "Unverified Hunt observation")
            scan = await conn.fetchval("""INSERT INTO scans(target_id,target_url,status,result)
                VALUES($1,'https://one.example','completed',$2::jsonb) RETURNING id""",
                target, json.dumps({"findings": []}))
            hunt = await conn.fetchval("""INSERT INTO hunt_runs(target_id,target_kind,status,completed_at)
                VALUES($1,'web','completed',now()) RETURNING id""", target)
            await conn.execute("UPDATE findings SET hunt_run_id=$1 WHERE id=$2", hunt, unverified)
            action = await conn.fetchval("""INSERT INTO hunt_actions(hunt_run_id,capability_name,status)
                VALUES($1,'fixture','completed') RETURNING id""", hunt)
            await conn.execute("""INSERT INTO finding_hunt_verifications(finding_id,hunt_run_id,action_id,role)
                VALUES($1,$2,$3,'owner')""", finding, hunt, action)
            root = f"/targets/{target}/assessments"
            data = {"scan_id": str(scan), "hunt_id": str(hunt), "comparable": True}
            async with AsyncClient(transport=ASGITransport(app.app), base_url="http://operator") as client:
                outside = f"/targets/{other}/assessments/snapshots"
                assert (await client.post(outside, json=data)).status_code == 409
                saved = await client.post(root + "/snapshots", json=data)
                assert saved.status_code == 200, saved.text
                snap = (await client.get(root + "/snapshots/" + saved.json()["id"])).json()
                assert snap["comparison"]["hunt_only"] == 1 and snap["comparison"]["scan"] == 0
                by_id = {f["id"]: f for f in snap["findings"]}
                assert by_id[str(finding)]["sources"] == ["hunt"] and by_id[str(unverified)]["sources"] == []
                hidden = {"X-ShakerScan-Hide-Hunts": "1"}
                restricted = (await client.get(root, headers=hidden)).json()
                assert not restricted["hunts"] and not restricted["snapshots"]
                assert (await client.post(root + "/snapshots", json=data, headers=hidden)).status_code == 403
                path = root + "/snapshots/" + saved.json()["id"]
                assert (await client.get(path, headers=hidden)).status_code == 403
                assert (await client.delete(path, headers=hidden)).status_code == 403
                unpaired = await client.post(root + "/snapshots", json={}, headers=hidden)
                assert unpaired.status_code == 200
                visible = (await client.get(root, headers=hidden)).json()["snapshots"]
                assert visible == [unpaired.json()]
                # A pre-upgrade version has no visibility flag. Its encrypted record
                # must remain unchanged, and only unpaired metadata may be returned.
                await conn.execute("UPDATE assessment_snapshots SET paired=NULL WHERE target_id=$1", target)
                assert (await client.get(root, headers=hidden)).json()["snapshots"] == visible
                assert len((await client.get(root)).json()["snapshots"]) == 2
                assert (await client.get(path, headers=hidden)).status_code == 403
                proof = dict(id=await conn.fetchval("SELECT fingerprint FROM findings WHERE id=$1", finding),
                             url="https://app.interp.test/search", verification_verdict="exploited")
                await conn.execute("UPDATE scans SET result=$2 WHERE id=$1", scan, json.dumps({"findings": [proof]}))
                assert (await client.post(root + "/snapshots", json=data)).status_code == 409
                await conn.execute("INSERT INTO finding_scan_observations(scan_id,finding_id) VALUES($1,$2)",
                                   scan, finding)
                for extra in ({}, {"scan_metadata": {"grade_reliable": False}}, {"coverage": {"status": "partial"}},
                              {"technical_outcome": "timeout"}, {"degraded": True}):
                    await conn.execute("UPDATE scans SET result=$2 WHERE id=$1", scan,
                                       json.dumps({"findings": [proof], **extra}))
                    saved = await client.post(root + "/snapshots", json=data)
                    assert saved.status_code == 200, saved.text
                    info = (await client.get(root + "/snapshots/" + saved.json()["id"])).json()["comparison"]
                    if extra:
                        assert info["degraded"] and "hunt_only" not in info
                    else:
                        assert info["shared"] == 1 and info["hunt_only"] == 0
                await conn.execute("UPDATE scans SET scan_role='shard' WHERE id=$1", scan)
                assert not (await client.get(root)).json()["scans"]
                assert (await client.post(root + "/snapshots", json=data)).status_code == 409
                await conn.execute("UPDATE scans SET scan_role='standalone' WHERE id=$1", scan)
                await conn.execute("UPDATE scans SET status='failed' WHERE id=$1", scan)
                assert (await client.post(root + "/snapshots", json=data)).status_code == 409

                # Return to the original empty Scan so only lost Hunt proof can
                # invalidate this comparison. Unverified findings do not count.
                await conn.execute("UPDATE scans SET status='completed', result=$2 WHERE id=$1", scan,
                                   json.dumps({"findings": []}))
                await conn.execute("DELETE FROM finding_scan_observations WHERE scan_id=$1", scan)
                await conn.execute("DELETE FROM findings WHERE id=$1", unverified)
                assert (await client.post(root + "/snapshots", json=data)).status_code == 200
                await conn.execute("DELETE FROM findings WHERE id=$1", finding)
                assert not await conn.fetchval(
                    "SELECT EXISTS(SELECT 1 FROM finding_hunt_verifications WHERE hunt_run_id=$1)", hunt)
                missing = await client.post(root + "/snapshots", json=data)
                assert missing.status_code == 409 and "verification history" in missing.json()["detail"]
                assert (await client.get(path)).json() == snap
                assert (await client.post(root + "/snapshots", json={})).status_code == 200
                # A distinct Hunt with genuinely empty proof is still comparable.
                untouched = await conn.fetchval("""INSERT INTO hunt_runs(target_id,target_kind,status,completed_at)
                    VALUES($1,'web','completed',now()) RETURNING id""", target)
                fresh = await client.post(root + "/snapshots", json={**data, "hunt_id": str(untouched)})
                assert fresh.status_code == 200, fresh.text
                current = (await client.get(root + "/snapshots/" + fresh.json()["id"])).json()
                assert current["comparison"]["hunt_only"] == 0
    asyncio.run(run())
