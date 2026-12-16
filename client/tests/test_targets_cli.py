"""Unit tests for `shakerscan targets add|list|authorize|unauthorize` CLI commands."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

CLIENT_SRC = Path(__file__).resolve().parents[1] / "src"
if str(CLIENT_SRC) not in sys.path:
    sys.path.insert(0, str(CLIENT_SRC))

from shakerscan import cli, decisions  # noqa: E402


class _FakeClient:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls: list[tuple[str, str, dict | None]] = []

    def request(self, method: str, path: str, payload: dict | None = None):
        self.calls.append((method, path, payload))
        return self.responses.pop(0)

    def get(self, path: str):
        self.calls.append(("GET", path, None))
        return None


def test_targets_add_web_and_host_without_authorize(monkeypatch, capsys):
    fake = _FakeClient(
        [
            {
                "id": "11111111-2222-3333-4444-555555555555",
                "url": "https://app.example.com",
                "name": "My App",
                "status": "created",
            }
        ]
    )
    monkeypatch.setattr(cli, "apply_connection", lambda args: "https://enterprise.test")
    monkeypatch.setattr(decisions, "_client", lambda url, timeout: (SimpleNamespace(CliError=RuntimeError), fake))
    monkeypatch.setattr(decisions, "_me", lambda client: None)

    parser = cli.build_parser()
    args = parser.parse_args(
        ["targets", "add", "https://app.example.com", "--name", "My App", "--cohort", "staging"]
    )
    rc = decisions.cmd_targets(args)
    assert rc == 0
    out = capsys.readouterr().out
    assert "11111111-2222-3333-4444-555555555555" in out
    assert fake.calls == [
        ("POST", "/targets", {"url": "https://app.example.com", "name": "My App", "cohort": "staging"})
    ]


def test_targets_add_host_locator_and_json(monkeypatch, capsys):
    fake = _FakeClient(
        [
            {
                "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "url": "host://ipinfo.io",
                "name": "ipinfo",
                "status": "created",
            }
        ]
    )
    monkeypatch.setattr(cli, "apply_connection", lambda args: "https://enterprise.test")
    monkeypatch.setattr(decisions, "_client", lambda url, timeout: (SimpleNamespace(CliError=RuntimeError), fake))
    monkeypatch.setattr(decisions, "_me", lambda client: None)

    parser = cli.build_parser()
    args = parser.parse_args(
        ["targets", "add", "host://ipinfo.io", "--name", "ipinfo", "--environment", "external", "--json"]
    )
    rc = decisions.cmd_targets(args)
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["id"] == "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    assert fake.calls == [
        ("POST", "/targets/hosts", {"locator": "ipinfo.io", "name": "ipinfo", "environment": "external"})
    ]


def test_targets_list_prints_registered_targets(monkeypatch, capsys):
    fake = _FakeClient(
        [
            {
                "targets": [
                    {
                        "id": "11111111-2222-3333-4444-555555555555",
                        "url": "https://app.example.com",
                        "name": "App",
                        "target_kind": "web",
                    }
                ]
            }
        ]
    )
    monkeypatch.setattr(cli, "apply_connection", lambda args: "https://enterprise.test")
    monkeypatch.setattr(decisions, "_client", lambda url, timeout: (SimpleNamespace(CliError=RuntimeError), fake))

    parser = cli.build_parser()
    args = parser.parse_args(["targets", "list"])
    rc = decisions.cmd_targets(args)
    assert rc == 0
    out = capsys.readouterr().out
    assert "11111111-2222-3333-4444-555555555555" in out
    assert "https://app.example.com" in out


def test_targets_add_requires_target_argument(monkeypatch, capsys):
    fake = _FakeClient([])
    monkeypatch.setattr(cli, "apply_connection", lambda args: "https://enterprise.test")
    monkeypatch.setattr(decisions, "_client", lambda url, timeout: (SimpleNamespace(CliError=RuntimeError), fake))

    parser = cli.build_parser()
    args = parser.parse_args(["targets", "add"])
    rc = decisions.cmd_targets(args)
    assert rc == 2
    assert "needs a target URL" in capsys.readouterr().err


def test_targets_list_includes_hosts_and_follows_pages(monkeypatch, capsys):
    host = {"id": "1", "url": "host://example.test"}
    web = {"id": "2", "url": "https://example.test"}
    fake = _FakeClient([{"targets": [host], "total": 2}, {"targets": [web], "total": 2}])
    monkeypatch.setattr(cli, "apply_connection", lambda args: "https://enterprise.test")
    monkeypatch.setattr(decisions, "_client", lambda url, timeout: (SimpleNamespace(CliError=RuntimeError), fake))
    monkeypatch.setattr(decisions, "TARGET_PAGE", 1)
    args = cli.build_parser().parse_args(["targets", "list", "--json"])
    assert decisions.cmd_targets(args) == 0
    assert json.loads(capsys.readouterr().out) == [host, web]
    assert fake.calls == [
        ("GET", f"/targets?limit=1&offset={offset}&include_hosts=true", None)
        for offset in (0, 1)
    ]


@pytest.mark.parametrize("second", [[], [{"id": "1"}]])
def test_targets_list_rejects_stalled_pages(monkeypatch, capsys, second):
    fake = _FakeClient([{"targets": [{"id": "1"}], "total": 2}, {"targets": second, "total": 2}])
    monkeypatch.setattr(cli, "apply_connection", lambda args: "https://enterprise.test")
    monkeypatch.setattr(decisions, "_client", lambda url, timeout: (SimpleNamespace(CliError=ValueError), fake))
    args = cli.build_parser().parse_args(["targets", "list", "--json"])
    assert decisions.cmd_targets(args) == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert "retry" in captured.err


@pytest.mark.parametrize("response", [[], {"targets": []}, {"targets": [], "total": 0}])
def test_targets_list_accepts_empty_legacy_and_counted_pages(monkeypatch, capsys, response):
    fake = _FakeClient([response])
    monkeypatch.setattr(cli, "apply_connection", lambda args: "https://example.test")
    monkeypatch.setattr(decisions, "_client", lambda url, timeout: (SimpleNamespace(CliError=RuntimeError), fake))
    args = cli.build_parser().parse_args(["targets", "list", "--json"])
    assert decisions.cmd_targets(args) == 0
    assert json.loads(capsys.readouterr().out) == []


@pytest.mark.parametrize("response", [
    None, "unexpected", {}, {"targets": None}, {"targets": {}},
    {"targets": [{"id": ["bad"]}]}, {"targets": [{"id": "  "}]},
    {"targets": [], "total": -1}, {"targets": [], "total": False},
    {"targets": [{"id": "1"}], "total": 0},
])
def test_targets_list_rejects_invalid_responses(monkeypatch, capsys, response):
    fake = _FakeClient([response])
    monkeypatch.setattr(cli, "apply_connection", lambda args: "https://example.test")
    monkeypatch.setattr(decisions, "_client", lambda url, timeout: (SimpleNamespace(CliError=RuntimeError), fake))
    args = cli.build_parser().parse_args(["targets", "list", "--json"])
    assert decisions.cmd_targets(args) == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert captured.err


@pytest.mark.parametrize("second_total", [1, 2, 4, None])
def test_targets_list_rejects_changing_totals(monkeypatch, capsys, second_total):
    fake = _FakeClient([
        {"targets": [{"id": "1"}], "total": 3},
        {"targets": [{"id": "2"}], "total": second_total},
    ])
    monkeypatch.setattr(cli, "apply_connection", lambda args: "https://example.test")
    monkeypatch.setattr(decisions, "_client", lambda url, timeout: (SimpleNamespace(CliError=RuntimeError), fake))
    args = cli.build_parser().parse_args(["targets", "list", "--json"])
    assert decisions.cmd_targets(args) == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert "retry" in captured.err
