"""A review in another process takes effect while both Hunt caches are hot."""

import asyncio
import uuid

import pytest

from api.hunt import knowledge_changes as changes


def test_hot_caches_do_not_replay_withdrawn_knowledge(monkeypatch):
    target, hunt = uuid.uuid4(), uuid.uuid4()
    since = {"resolved": True, "at": "2026-01-01T00:00:00+00:00"}
    old = {"active_by_applicability": {"applicable": 1}, "affected": []}
    reads = []

    async def build(*args, **kwargs):
        reads.append(1)
        return {"since": since, "knowledge": old}

    async def current(conn, asset, at, *, device):
        assert asset == target and not device and at.year == 2026
        return {"active_by_applicability": {}, "affected": []}

    monkeypatch.setattr(changes, "_target_changes", build)
    monkeypatch.setattr(changes, "_knowledge", current)

    async def run():
        async def briefing():
            return await changes.briefing_changes(
                None, target, device=False, hunt_id=hunt
            )

        assert (await briefing())["knowledge"]["active_by_applicability"] == {
            "applicable": 1
        }
        assert (await briefing())["knowledge"]["active_by_applicability"] == {}
        report = await changes.target_changes(
            None, target, device=False, current_hunt_id=hunt, limit=5
        )
        assert report["cache"]["cached"]
        assert report["knowledge"]["active_by_applicability"] == {}
        assert len(reads) == 1

        async def unavailable(*args, **kwargs):
            raise RuntimeError("review unavailable")

        monkeypatch.setattr(changes, "_knowledge", unavailable)
        with pytest.raises(RuntimeError, match="review unavailable"):
            await briefing()

    asyncio.run(run())


def test_continuation_headline_is_rebuilt_after_review(monkeypatch):
    from api.hunt import knowledge_continue as continuation

    run = {"id": uuid.uuid4(), "target_id": uuid.uuid4()}
    reads = []

    class Connection:
        revision = "original"

        async def fetchval(self, sql, target):
            assert target == run["target_id"]
            return self.revision

    async def build(conn, target, **kwargs):
        reads.append(conn.revision)
        return {
            "knowledge": {
                "counts": {"still_applicable": int(conn.revision == "original")}
            },
            "next_experiments": {"required_retests": 0, "items": []},
            "freshness": {"refresh": {"offered": False}},
        }

    async def check():
        conn = Connection()
        for revision, count in (
            ("original", 1),
            ("original", 1),
            ("withdrawn", 0),
            (None, 0),
            (None, 0),
        ):
            conn.revision = revision
            headline = await continuation.briefing_continuation(conn, run)
            assert headline["counts"]["still_applicable"] == count
        assert reads == ["original", "withdrawn", None, None]

    monkeypatch.setattr(continuation, "continue_report", build)
    asyncio.run(check())
