"""traffic_body shows one of the asking Hunt's archived calls exactly as its masked export would.

Unit tests against an in-memory stand-in for the database (``FakeConn``): the row it returns
carries the columns ``target_traffic_body`` selects. External payloads are real files under a
temporary results directory, read through the evidence store.
"""
from __future__ import annotations

import asyncio
import importlib
import json
import sys
import uuid

import pytest

from api.hunt.knowledge import KnowledgeQueryError, query_knowledge_page
from api.hunt.traffic_search import (
    TrafficBodyUnavailable,
    TrafficQueryError,
    target_traffic_body,
)

HUNT = uuid.UUID("44444444-4444-4444-8444-444444444444")
OTHER_HUNT = uuid.UUID("55555555-5555-4555-8555-555555555555")
TARGET = "66666666-6666-4666-8666-666666666666"
TX = "77777777-7777-4777-8777-777777777777"


def _row(**overrides):
    row = {
        "id": uuid.UUID(TX), "plane": "hunt", "hunt_run_id": HUNT, "capability_name": "http.request",
        "method": "GET", "search_url": "https://app.example.test/api/profile", "status_code": 200,
        "metadata_json": None, "response_body_sha256": None, "response_body_bytes": 64, "truncated": False,
        "response_headers": json.dumps({"Content-Type": "application/json"}),
        "response_headers_storage_uri": "inline:evidence_objects",
        "response_headers_content_sha256": None, "response_headers_size_bytes": 40,
        "response_body": json.dumps('{"user":"alice"}'),
        "response_body_storage_uri": "inline:evidence_objects",
        "response_body_content_sha256": None, "response_body_size_bytes": 64,
    }
    row.update(overrides)
    return row


class FakeConn:
    def __init__(self, row):
        self.row = row
        self.calls = []

    async def fetchrow(self, sql, *args):
        self.calls.append((sql, args))
        return self.row

    async def fetch(self, sql, *args):
        return []  # no saved logins or credential profiles

    async def fetchval(self, sql, *args):
        return None


def _read(row, **kwargs):
    kwargs.setdefault("current_hunt_id", str(HUNT))
    return asyncio.run(target_traffic_body(FakeConn(row), TARGET, filters={"transaction_id": TX}, **kwargs))["rows"][0]


def test_headers_use_the_shared_sensitive_key_rule_and_scrub_url_values():
    headers = {
        "Content-Type": "application/json",
        "X-Session-Token": "sess-6f1c2d9e8a7b",
        "X-Refresh-Token": "refresh-0a9b8c7d6e5f",
        "Location": "https://app.example.test/next?access_token=loc-secret-4f3e2d1c&page=2",
        "Set-Cookie": "sid=cookie-secret-9a8b7c; HttpOnly",
    }
    item = _read(_row(response_headers=json.dumps(headers)))
    shown = json.dumps(item["response_headers"])
    for secret in ("sess-6f1c2d9e8a7b", "refresh-0a9b8c7d6e5f", "loc-secret-4f3e2d1c", "cookie-secret-9a8b7c"):
        assert secret not in shown
    assert item["response_headers"]["Content-Type"] == "application/json"
    assert "page=2" in item["response_headers"]["Location"]


def test_json_body_is_redacted_by_key_name():
    # Secret-named keys the free-text patterns alone do not recognise.
    body = json.dumps({"user": "alice", "sessionid": "sid-1b2c3d4e5f6a", "user2_cookies": "uc-9f8e7d6c5b4a"})
    item = _read(_row(response_body=json.dumps(body)))
    assert "alice" in item["response_body_excerpt"]
    assert "sid-1b2c3d4e5f6a" not in item["response_body_excerpt"]
    assert "uc-9f8e7d6c5b4a" not in item["response_body_excerpt"]


@pytest.mark.parametrize("overrides", [
    {"metadata_json": json.dumps({"workflow_values_private": True})},
    {"metadata_json": json.dumps({"workflow_values_private": True}), "plane": "scan", "hunt_run_id": HUNT},
    {"capability_name": "collections.replay_safe"},
    {"capability_name": "collections.replay_active"},
])
def test_private_workflow_and_replay_rows_withhold_body_and_header_values(overrides):
    row = _row(
        response_headers=json.dumps({"X-Pin": "482913", "Content-Type": "text/plain"}),
        response_body=json.dumps("your pairing PIN is 482913"),
        **overrides,
    )
    item = _read(row)
    assert item["response_body_excerpt"] == ""
    assert item["payload_omitted_reasons"]["response_body"] == "private_workflow"
    assert "482913" not in json.dumps(item)
    assert set(item["response_headers"].values()) == {"[REDACTED]"}


def test_only_the_asking_hunts_calls_are_read():
    conn = FakeConn(_row())
    asyncio.run(target_traffic_body(conn, TARGET, filters={"transaction_id": TX}, current_hunt_id=str(HUNT)))
    sql, args = conn.calls[0]
    assert "t.hunt_run_id = $3" in sql and args[2] == HUNT
    # A row of another run is never shown, even if the store returned one.
    with pytest.raises(TrafficQueryError, match="this Hunt"):
        _read(_row(hunt_run_id=OTHER_HUNT))
    with pytest.raises(TrafficQueryError, match="this Hunt"):
        _read(_row(hunt_run_id=None, plane="scan"))
    # No asking Hunt: nothing to bind the read to.
    with pytest.raises(TrafficQueryError):
        _read(_row(), current_hunt_id=None)


def test_knowledge_query_binds_traffic_body_to_the_asking_hunt():
    conn = FakeConn(_row())
    asyncio.run(query_knowledge_page(conn, target_id=TARGET, kind="traffic_body",
                                     filters={"transaction_id": TX}, current_hunt_id=str(HUNT)))
    assert conn.calls[0][1][2] == HUNT
    with pytest.raises(KnowledgeQueryError, match="this Hunt"):
        asyncio.run(query_knowledge_page(FakeConn(_row(hunt_run_id=OTHER_HUNT)), target_id=TARGET,
                                         kind="traffic_body", filters={"transaction_id": TX},
                                         current_hunt_id=str(HUNT)))


_REDACTION_MODULES = (
    "runtime.archive_export_worker", "api.runtime.archive_export_worker",
    "scanner.redaction", "redaction",
)


def test_redaction_import_failure_refuses_instead_of_showing_raw(monkeypatch):
    for name in _REDACTION_MODULES:
        monkeypatch.setitem(sys.modules, name, None)  # import raises ModuleNotFoundError
    row = _row(response_body=json.dumps("Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789"))
    with pytest.raises(TrafficBodyUnavailable):
        _read(row)
    # The knowledge query maps the refusal like any other traffic error (a 422, not a 500).
    with pytest.raises(KnowledgeQueryError, match="unavailable"):
        asyncio.run(query_knowledge_page(FakeConn(row), target_id=TARGET, kind="traffic_body",
                                         filters={"transaction_id": TX}, current_hunt_id=str(HUNT)))


def _external(tmp_path, monkeypatch, name, text):
    monkeypatch.setenv("RESULTS_DIR", str(tmp_path))
    folder = tmp_path / "evidence-objects"
    folder.mkdir(exist_ok=True)
    (folder / name).write_text(text, encoding="utf-8")
    return f"local:evidence_objects/{name}"


def test_file_stored_payloads_are_read_within_a_bounded_budget(tmp_path, monkeypatch):
    body = json.dumps({"user": "alice", "notes": ["x" * 40] * 1200})
    item = _read(_row(
        response_headers=None,
        response_headers_storage_uri=_external(
            tmp_path, monkeypatch, "h.json", json.dumps({"Content-Type": "application/json", "X-Api-Key": "k-1a2b3c4d"})),
        response_body=None,
        response_body_storage_uri=_external(tmp_path, monkeypatch, "b.json", json.dumps(body)),
    ))
    assert item["response_headers"]["Content-Type"] == "application/json"
    assert "k-1a2b3c4d" not in json.dumps(item)
    assert item["response_body_excerpt"].startswith('{"user": "alice"')
    assert item["truncated"] is True
    assert item["payload_unavailable"] == [] and item["payload_omitted"] == []


def test_unreadable_body_is_reported_not_shown_as_empty(tmp_path, monkeypatch):
    monkeypatch.setenv("RESULTS_DIR", str(tmp_path))
    item = _read(_row(response_body=None, response_body_storage_uri="local:evidence_objects/gone.json"))
    assert item["response_body_excerpt"] == ""
    assert item["payload_unavailable"] == ["response_body"]


def test_the_hunts_known_secrets_are_withheld_wherever_echoed(monkeypatch):
    async def secrets(_conn, _hunt):
        return ["Correct-Horse-Battery-77"]

    for layout in ("runtime.scan_archive_secrets", "api.runtime.scan_archive_secrets"):
        try:
            module = importlib.import_module(layout)
        except ImportError:
            continue
        monkeypatch.setattr(module, "hunt_credential_secrets", secrets)
    item = _read(_row(response_body=json.dumps("welcome back, Correct-Horse-Battery-77 works")))
    assert "Correct-Horse-Battery-77" not in json.dumps(item)
    assert "welcome back" in item["response_body_excerpt"]


def test_known_credentials_are_masked_before_body_paging(monkeypatch):
    from api.hunt import traffic_search

    credential = "fixtureCredentialABCDEF"
    raw = json.dumps(f"before {credential} after")
    row = _row(request_body=raw, response_body=raw)
    actual_redaction = traffic_search._archive_redaction()

    async def known_credentials(*args):
        return [credential]

    actual_redaction.hunt_credential_secrets = known_credentials
    monkeypatch.setattr(traffic_search, "_archive_redaction", lambda: actual_redaction)

    async def read():
        filters = {"transaction_id": TX, "limit_chars": 12}
        first = (await target_traffic_body(FakeConn(row), TARGET, filters=filters,
                                          current_hunt_id=HUNT))["rows"][0]
        filters["offset"] = first["next_offset"]
        second = (await target_traffic_body(FakeConn(row), TARGET, filters=filters,
                                           current_hunt_id=HUNT))["rows"][0]
        assert first["response_body_excerpt"] == first["request_body_excerpt"]
        assert first["response_body_excerpt"] + second["response_body_excerpt"] == "before *** after"

    asyncio.run(read())
