"""Offline regression fixtures for context storage and presentation."""
import asyncio
from contextlib import nullcontext
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import uuid

import pytest
from fastapi import HTTPException

from exposure.intel_sources import read_source_status
from hunt import admission, briefing, seed_advisories
from targets import skill
from targets.hunt_restrictions import check_start, restrictions
from hunt.kit_identity import verify_kit, reject_replay


def test_signed_kit_claim_is_bound_to_server_and_exact_body(tmp_path, monkeypatch):
    path = Path(__file__).resolve().parents[1] / "client/src/shakerscan/_kit_identity.py"
    spec = importlib.util.spec_from_file_location("kit_fixture", path)
    client = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(client)
    key = tmp_path / "key"
    key.write_text("ab" * 32)
    release = tmp_path / "VERSION"
    release.write_text("2.0.0")
    monkeypatch.setenv("SHAKERSCAN_KIT_KEY_FILE", str(key))
    monkeypatch.setenv("SHAKERSCAN_KIT_SERVER", "https://unit.invalid")
    args = (b"{}", {"VERSION": release}, "1.0.0")
    assert client.start_headers("https://elsewhere.invalid", *args) == {}
    claim = client.start_headers("https://unit.invalid", *args)["X-ShakerScan-Kit"]
    identity = verify_kit(claim, b"{}")
    assert identity["version"] == "2.0.0" and identity["client_version"] == "1.0.0"
    assert verify_kit(None, b"{}") is None
    for header, data in ((claim, b"{ }"), (claim.replace("2.0.0", "2.1.0"), b"{}")):
        with pytest.raises(HTTPException):
            verify_kit(header, data)

    class Replay:
        async def execute(self, query, key):
            assert key.endswith(identity["nonce"])

        async def fetchval(self, query, nonce):
            return nonce == identity["nonce"]

    with pytest.raises(HTTPException) as replay:
        asyncio.run(reject_replay(Replay(), identity))
    assert replay.value.status_code == 409


def test_restrictions_only_narrow_authority():
    rules = restrictions("Guidance\nHunt-Restrictions: no-mutations, no-credentials")
    contract = SimpleNamespace(allow=[], proposed_allow=[], credential_refs={}, saved_logins=[],
                               policy=SimpleNamespace(is_privileged=lambda **kw: True))
    check_start(rules, contract, {}, [])
    with pytest.raises(HTTPException):
        restrictions("Hunt-Restrictions: misspelled")
    for active, policy in [(["hold"], {}), (rules, {"mutation_allowed": True}),
                           (rules, {"credential_access": True}), (["passive-only"], {})]:
        with pytest.raises(HTTPException) as denied:
            check_start(active, contract, policy, [])
        assert denied.value.status_code == 403


def test_delegation_cannot_erase_operator_hold():
    class Conn:
        target = uuid.uuid4()
        metadata = {}

        def transaction(self):
            return nullcontext()

        async def fetchrow(self, sql, *args):
            if "UPDATE targets" in sql:
                self.metadata["target_skill"] = json.loads(args[1])
            return {"id": self.target, "metadata_json": self.metadata}

    conn = Conn()
    body = skill.TargetSkillWrite(expected_revision=0, methodology="Hunt-Restrictions: hold")
    asyncio.run(skill.write_target_skill(conn, conn.target, "create", expected_revision=0, request=body))
    with pytest.raises(HTTPException) as denied:
        asyncio.run(skill.write_target_skill(conn, conn.target, "delete", expected_revision=1,
                                            source="hunt:fixture", delegation={"instruction_changes": True}))
    assert denied.value.status_code == 403


@pytest.mark.parametrize("text", ["x" * 11999, "ї" * 2000, "🌍" * 2000])
def test_first_line_retains_a_bounded_preview(text):
    doc = {"written_by": "operator:fixture", "methodology": text}
    result = briefing.instruction_section({"target_skill": {"skill": doc}})
    assert result["more_available"] and result["leading_text"]
    assert text.startswith(result["leading_text"])
    assert len(json.dumps(result["leading_text"])) <= briefing.OUTLINE_LEADING_BYTES


def test_extreme_briefing_is_bounded_without_mutating_input():
    compact = briefing.bound_briefing({"at_start": {"extra": "x" * 30000},
                                       "authority": {"approval": False}, "objective": {"text": "review"}})
    assert compact["authority"] == {"approval": False} and compact["objective"]["text"] == "review"
    assert "at_start" not in compact and compact["trimmed"]
    source = {"seed_advisories": {"items": [
        {"cve_id": f"CVE-2026-{1000+i}", "products": ["ї" * 80] * 6}
        for i in range(10)]}}
    result = briefing.bound_briefing(source)
    assert len(json.dumps(result)) <= briefing.MAX_BRIEFING_BYTES
    assert result["trimmed"] and len(result["seed_advisories"]["items"]) == 10
    assert source["seed_advisories"]["items"][0]["products"]
    fallback = briefing.bound_briefing({"future_section": "x" * 30000})
    assert fallback["incomplete"] and len(json.dumps(fallback)) <= briefing.MAX_BRIEFING_BYTES


def test_unknown_severity_and_snapshot_provenance():
    section = seed_advisories.seed_advisories_section(
        ["CVE-2026-1001"], snapshot={"status": "unavailable", "source": "builtin"},
        sources={"curated_briefings": False})
    assert section["items"][0]["resolution"] == "snapshot_unavailable"
    assert section["intelligence"]["snapshot"]["source"] == "builtin"
    assert seed_advisories.advisory_seed_proposals(section)[0]["severity_guess"] is None


def test_settings_failure_is_distinct_from_disabled():
    class Settings:
        async def fetchval(self, *args):
            if self.failed:
                raise RuntimeError("offline")
            return "false"

    conn = Settings()
    conn.failed = False
    disabled, ok = asyncio.run(read_source_status(conn))
    conn.failed = True
    unavailable, failed = asyncio.run(read_source_status(conn))
    assert unavailable == disabled and not any(disabled.values())
    assert (ok, failed) == ("available", "unavailable")


def test_repeated_handoff_is_rejected_under_lock():
    class Connection:
        locked = False

        async def execute(self, sql, key):
            self.locked = True

        async def fetchval(self, sql, key):
            assert self.locked
            return True

    conn = Connection()
    asyncio.run(admission.guard_handoff(conn, None))
    assert not conn.locked
    with pytest.raises(HTTPException) as duplicate:
        asyncio.run(admission.guard_handoff(conn, str(uuid.uuid4())))
    assert duplicate.value.status_code == 409


def test_manifest_records_only_document_references():
    context = {"target_skill": {"skill": {"body_sha256": "hash", "methodology": "private"}},
               "seed_advisories": {"intelligence": {"settings_status": "available"}},
               "skills": {"catalog": {"revision": "v1"}, "bound": [{"skill_id": "example"}]}}
    record = asyncio.run(admission.start_manifest(None, context, {"key": "private"}, "dev"))
    context["skills"]["bound"].clear()
    assert record["initial_bindings"][0]["skill_id"] == "example"
    assert record["documents"]["skill"]["body_sha256"] == "hash"
    assert "private" not in json.dumps(record)


def test_independent_slots_and_operator_restore():
    class Conn:
        target = uuid.uuid4()
        metadata = {}
        latest = None

        def transaction(self):
            return nullcontext()

        async def fetchrow(self, sql, *args):
            if "FROM target_interpretations" in sql:
                return self.latest
            if "UPDATE targets" in sql:
                self.metadata["target_skill"] = json.loads(args[1])
            return {"id": self.target, "metadata_json": self.metadata}

        async def execute(self, sql, *args):
            assert "INSERT INTO target_interpretations" in sql
            self.latest = {"id": uuid.uuid4(), "status": "active", "subject": json.loads(args[5])}

    conn = Conn()

    def save(purpose, revision, operation):
        body = skill.TargetSkillWrite(purpose=purpose, expected_revision=revision, methodology="same")
        return asyncio.run(skill.write_target_skill(conn, conn.target, operation,
                                                    expected_revision=revision, request=body))

    save("instructions", 0, "create")
    save("knowledge", 1, "create")
    save("instructions", 1, "update")
    with pytest.raises(HTTPException) as stale:
        save("instructions", 1, "update")
    assert stale.value.status_code == 409
    old = conn.latest
    old["status"] = "retracted"
    digest = old["subject"]["body_sha256"]
    conn.metadata["target_skill"]["knowledge_withheld"] = {"body_sha256": digest}
    saved = save("knowledge", 2, "update")
    assert saved["knowledge_withheld"] is None
    assert conn.latest["id"] != old["id"] and conn.latest["status"] == "active"
    assert old["status"] == "retracted"


def test_workspace_preserves_user_files_and_detects_edits(tmp_path):
    path = Path(__file__).resolve().parents[1] / "client/src/shakerscan/_workspace.py"
    spec = importlib.util.spec_from_file_location("workspace_fixture", path)
    ws = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ws)
    source = tmp_path / "packaged"
    source.mkdir()
    (source / "example.md").write_text("original")
    directory = tmp_path / "custom"
    skills = directory / "skills"
    skills.mkdir(parents=True)
    (skills / "mine.md").write_text("private")
    guide = directory / "AGENTS.md"
    guide.write_text("private")
    root = ws.Root(directory)
    with pytest.raises(ws.WorkspaceError):
        ws.refresh_guides(root, source, b"kit", {})
    assert guide.read_text() == "private"
    guide.unlink()
    state = {"managed_guides": ws.refresh_guides(root, source, b"kit", {})}
    (skills / "example.md").write_text("edited")
    with pytest.raises(ws.WorkspaceError):
        ws.refresh_guides(root, source, b"next", state)
    assert (skills / "mine.md").read_text() == "private"
    assert (skills / "example.md").read_text() == "edited"
    assert guide.read_text() == "kit"
    (skills / "example.md").write_text("original")
    (source / "example.md").unlink()
    ws.refresh_guides(root, source, b"next", state)
    assert guide.read_text() == "next"
    assert not (skills / "example.md").exists()
    assert (skills / "mine.md").read_text() == "private"
