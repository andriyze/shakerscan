from __future__ import annotations

import json
import sys

import types

import pytest


sys.path.insert(0, "scripts")
import v2_cli  # noqa: E402


HUNT_CONTRACT = {
    "schema_version": "hunt-start/v2",
    "target_kinds": ["web", "api", "network", "device"],
    "budget_profiles": {
        "balanced": {
            "max_active_actions": 20,
            "max_state_changing_requests": 20,
            "max_hosts": 500,
        },
    },
    "budget_dimensions": [
        {"name": "max_active_actions", "minimum": 0, "zeroable": True},
        {"name": "max_state_changing_requests", "minimum": 0, "zeroable": True},
        {"name": "max_hosts", "minimum": 0, "zeroable": True},
    ],
    "limits": {"skill_ids": 4},
}


def _parse(*values: str):
    return v2_cli.build_parser().parse_args(["--api-url", "http://localhost:8080", *values])


def test_hunt_start_cli_uses_server_contract_and_preserves_explicit_zero():
    args = _parse(
        "hunt", "start", "--target-id", "target-1", "--target-kind", "web",
        "--budget", "max_active_actions=0",
        "--budget", "max_state_changing_requests=0",
        "--credential-ref", "primary_credential_profile_id=profile-1",
        "--collection-id", "collection-1",
        "--skill-id", "skill.web.http-baselining-replay-and-differential-analysis",
    )
    payload = v2_cli._hunt_start_payload(args, HUNT_CONTRACT)
    assert payload["schema_version"] == "hunt-start/v2"
    assert payload["target_kind"] == "web"
    assert payload["budgets"]["max_active_actions"] == 0
    assert payload["budgets"]["max_state_changing_requests"] == 0
    assert payload["credential_refs"] == {
        "primary_credential_profile_id": "profile-1",
    }
    assert payload["request_collection_ids"] == ["collection-1"]
    assert payload["skill_ids"] == [
        "skill.web.http-baselining-replay-and-differential-analysis"
    ]
    assert "scan_type" not in payload


def test_hunt_start_cli_rejects_client_only_budget_or_target_kind():
    with pytest.raises(v2_cli.CliError, match="budget dimension"):
        v2_cli._hunt_start_payload(
            _parse(
                "hunt", "start", "--target-id", "target-1", "--target-kind", "web",
                "--budget", "invented_budget=1",
            ),
            HUNT_CONTRACT,
        )
    with pytest.raises(v2_cli.CliError, match="target kind"):
        v2_cli._hunt_start_payload(
            _parse(
                "hunt", "start", "--target-id", "target-1", "--target-kind", "firmware",
            ),
            HUNT_CONTRACT,
        )


def test_hunt_cli_help_is_first_class_and_non_mutating(capsys):
    with pytest.raises(SystemExit) as exc:
        v2_cli.build_parser().parse_args(["hunt", "--help"])
    assert exc.value.code == 0
    output = capsys.readouterr().out
    assert "start" in output
    assert "skills" in output
    assert "call" in output
    assert "deep-hunt" not in output


def test_hunt_skills_cli_queries_server_suggestions():
    args = _parse(
        "hunt", "skills", "--target-kind", "web", "--support", "supported",
        "--goal", "Cloudflare origin exposure",
    )

    class FakeClient:
        def get(self, path):
            return {"path": path}

    result = v2_cli._run_hunt(args, FakeClient())
    assert result["path"].startswith("/hunt/skills?")
    assert "target_kind=web" in result["path"]
    assert "goal=Cloudflare+origin+exposure" in result["path"]


def test_hunt_cli_progressively_suggests_reads_binds_and_tracks_methodology():
    calls = []

    class FakeClient:
        def post(self, path, payload, **_kwargs):
            calls.append(("POST", path, payload))
            return {"path": path, "payload": payload}

        def delete(self, path):
            calls.append(("DELETE", path, None))
            return {"path": path}

    client = FakeClient()
    v2_cli._run_hunt(_parse(
        "hunt", "skill-suggest", "hunt-1", "--signal", "graphql",
    ), client)
    v2_cli._run_hunt(_parse(
        "hunt", "skill-read", "hunt-1", "skill.web.graphql-testing",
    ), client)
    v2_cli._run_hunt(_parse(
        "hunt", "skill-bind", "hunt-1", "skill.web.graphql-testing",
        "--reason", "GraphQL endpoint observed", "--evidence-ref", "evidence-1",
    ), client)
    v2_cli._run_hunt(_parse(
        "hunt", "skill-usage", "hunt-1", "skill.web.graphql-testing", "used",
        "--action-id", "11111111-1111-1111-1111-111111111111",
    ), client)
    v2_cli._run_hunt(_parse(
        "hunt", "skill-unbind", "hunt-1", "skill.web.graphql-testing",
    ), client)

    assert calls[0] == (
        "POST", "/hunts/hunt-1/skills/suggestions", {"signals": ["graphql"]},
    )
    assert calls[1][1].endswith("/skill.web.graphql-testing/read")
    assert calls[2][2]["reason"] == "GraphQL endpoint observed"
    assert calls[3][2]["state"] == "used"
    assert calls[4] == (
        "DELETE", "/hunts/hunt-1/skills/skill.web.graphql-testing", None,
    )


def test_hunt_skill_unbind_uses_real_api_client_delete(monkeypatch):
    captured = {}

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        @staticmethod
        def read(_limit):
            return b'{"removed":true}'

    def urlopen(request, *, timeout):
        captured.update(request=request, timeout=timeout)
        return Response()

    monkeypatch.setattr(v2_cli, "_opener", lambda: types.SimpleNamespace(open=urlopen))
    result = v2_cli._run_hunt(
        _parse(
            "hunt", "skill-unbind", "hunt/1", "skill.web/graphql-testing",
            "--reason", "no longer applicable",
        ),
        v2_cli.ApiClient("http://localhost:8080", timeout=12.0),
    )

    request = captured["request"]
    assert result == {"removed": True}
    assert request.get_method() == "DELETE"
    assert request.data is None
    assert request.full_url == (
        "http://localhost:8080/hunts/hunt%2F1/skills/"
        "skill.web%2Fgraphql-testing?reason=no+longer+applicable"
    )
    assert captured["timeout"] == 12.0


def test_credential_requests_are_checked_against_server_published_schema():
    schema = {
        "properties": {"target_id": {}, "secret": {}},
        "required": ["target_id", "secret"],
        "additionalProperties": False,
    }
    assert v2_cli._validate_schema_object(
        {"target_id": "target-1", "secret": "worker-only"}, schema,
        label="credential",
    )["secret"] == "worker-only"
    with pytest.raises(v2_cli.CliError, match="unsupported fields"):
        v2_cli._validate_schema_object(
            {"target_id": "target-1", "secret": "worker-only", "argv": []},
            schema,
            label="credential",
        )


def test_credential_metadata_test_treats_empty_allowlist_as_no_authority():
    class FakeClient:
        def get(self, path):
            assert path == "/credential-profiles/profile-1"
            return {"profile": {
                "profile_id": "profile-1",
                "status": "active",
                "execution_compatible": True,
                "storage_encrypted": True,
                "encryption_available": True,
                "target_id": "target-1",
                "target_kind": "web",
                "allowed_capabilities": [],
            }}

    result = v2_cli._run_credentials(_parse(
        "credentials", "test", "profile-1", "--capability", "http.request",
    ), FakeClient())

    assert result["checks"]["capability_allowed"] is False
    assert result["passed"] is False


def test_credentials_and_collections_are_first_class_commands():
    parser = v2_cli.build_parser()
    create = parser.parse_args([
        "--api-url", "http://localhost:8080", "credentials", "create",
        "--request", "-",
    ])
    assert create.credentials_command == "create"
    rotate = parser.parse_args([
        "--api-url", "http://localhost:8080", "credentials", "rotate",
        "profile-1", "--request", "-",
    ])
    assert rotate.profile_id == "profile-1"
    select = parser.parse_args([
        "--api-url", "http://localhost:8080", "collections", "select",
        "collection-1", "--binding-id", "binding-1", "--name", "baseline",
        "--method", "get", "--limit", "12",
    ])
    assert select.collections_command == "select"
    assert select.method == ["get"]
    assert select.limit == 12


def test_collection_select_saves_durable_selection_and_preview_is_explicit():
    calls = []

    class FakeClient:
        def get(self, path):
            assert path == "/openapi.json"
            return {
                "components": {"schemas": {
                    "RequestCollectionSelectionUpsert": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["name", "binding_id"],
                        "properties": {
                            name: {} for name in (
                                "name", "binding_id", "replay_policy", "request_ids",
                                "folders", "methods", "path_regex", "tags",
                                "safe_methods_only", "max_requests",
                                "disposable_credentials",
                            )
                        },
                    },
                    "RequestCollectionSelect": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            name: {} for name in (
                                "request_ids", "folders", "methods", "path_regex",
                                "tags", "safe_methods_only", "limit",
                            )
                        },
                    },
                }},
            }

        def post(self, path, payload, **kwargs):
            calls.append((path, payload, kwargs))
            return {"path": path, "payload": payload}

    client = FakeClient()
    saved = v2_cli._run_collections(_parse(
        "collections", "select", "collection/1", "--binding-id", "binding-1",
        "--name", "baseline", "--method", "get", "--limit", "12",
    ), client)
    preview = v2_cli._run_collections(_parse(
        "collections", "select", "collection/1", "--preview", "--method", "get",
    ), client)

    assert saved["path"] == "/request-collections/collection%2F1/selections"
    assert saved["payload"] == {
        "name": "baseline",
        "binding_id": "binding-1",
        "replay_policy": "safe_reads",
        "request_ids": [],
        "folders": [],
        "methods": ["GET"],
        "tags": [],
        "safe_methods_only": True,
        "max_requests": 12,
        "disposable_credentials": False,
    }
    assert preview["path"] == "/request-collections/collection%2F1/select"
    assert preview["payload"]["limit"] == 500
    assert "name" not in preview["payload"]


def test_collection_select_rejects_ambiguous_or_unsafe_shortcuts():
    class FakeClient:
        def get(self, _path):
            return {"components": {"schemas": {
                "RequestCollectionSelectionUpsert": {
                    "properties": {}, "additionalProperties": False,
                },
            }}}

    with pytest.raises(v2_cli.CliError, match="requires --name and --binding-id"):
        v2_cli._run_collections(
            _parse("collections", "select", "collection-1"), FakeClient(),
        )
    with pytest.raises(v2_cli.CliError, match="confirmed_active"):
        v2_cli._run_collections(_parse(
            "collections", "select", "collection-1", "--binding-id", "binding-1",
            "--name", "active", "--include-mutating",
        ), FakeClient())


def test_collection_upload_document_accepts_json_or_openapi_yaml(tmp_path):
    json_path = tmp_path / "postman.json"
    json_path.write_text('{"info":{"name":"fixture"}}')
    yaml_path = tmp_path / "openapi.yaml"
    yaml_path.write_text("openapi: 3.0.0\npaths: {}\n")
    assert v2_cli._read_document(str(json_path)) == {"info": {"name": "fixture"}}
    assert v2_cli._read_document(str(yaml_path)).startswith("openapi:")


def test_evidence_export_is_first_class_and_requires_output_for_zip():
    args = v2_cli.build_parser().parse_args([
        "--api-url", "http://localhost:8080", "evidence", "export",
        "--scan-id", "scan-1", "--format", "zip",
    ])

    class FakeClient:
        def download(self, path):
            assert "scan_id=scan-1" in path
            assert "format=zip" in path
            return b"PKfixture", "application/zip"

    with pytest.raises(v2_cli.CliError, match="requires --output"):
        v2_cli._run_evidence(args, FakeClient())


def test_evidence_export_writes_atomically_without_implicit_overwrite(tmp_path):
    output = tmp_path / "manifest.json"
    assert v2_cli._write_export(str(output), b"{}", force=False) == output.resolve()
    assert output.read_bytes() == b"{}"
    with pytest.raises(v2_cli.CliError, match="already exists"):
        v2_cli._write_export(str(output), b"changed", force=False)
    v2_cli._write_export(str(output), b"changed", force=True)
    assert output.read_bytes() == b"changed"


def test_hunt_call_retry_without_explicit_key_is_content_stable():
    args = _parse(
        "hunt", "call", "hunt-1", "collections.inspect", "--input", "-",
    )

    class FakeClient:
        def get(self, path):
            # The manifest check reads the Hunt without its action history.
            assert path == "/hunts/hunt-1?include_actions=false"
            return {"capabilities": [{"name": "collections.inspect"}]}

        def post(self, path, payload, **_kwargs):
            return {"path": path, "payload": payload}

    original_stdin = sys.stdin
    try:
        class Input:
            class Buffer:
                @staticmethod
                def read(_limit):
                    return b'{"limit":0}'

            buffer = Buffer()

        sys.stdin = Input()
        first = v2_cli._run_hunt(args, FakeClient())
        second = v2_cli._run_hunt(args, FakeClient())
    finally:
        sys.stdin = original_stdin

    assert first["idempotency_key"] == second["idempotency_key"]
    assert first["response"]["payload"]["input"]["limit"] == 0


def test_hunt_call_sends_the_engine_request_body_with_a_content_retry_key():
    """D43: the body is exactly the engine's HuntCapabilityRequest; --experiment-key, which the
    engine refused with 422, is gone."""
    from api.hunt.interaction_router import HuntCapabilityRequest

    class Client:
        def get(self, path):
            return {"capabilities": [{"name": "collections.inspect"}]}

        def post(self, path, payload):
            return payload

    def call(*extra):
        return v2_cli._run_hunt(_parse("hunt", "call", "hunt-1", "collections.inspect", *extra), Client())

    first = call()
    assert set(first["response"]) == {"idempotency_key", "input"} and first["response"]["input"] == {}
    HuntCapabilityRequest.model_validate(first["response"])
    assert first["idempotency_key"] == call()["idempotency_key"]
    with pytest.raises(SystemExit):
        call("--experiment-key", "a" * 32)


def test_hunt_cli_exposes_complete_lifecycle_and_uses_canonical_routes(tmp_path):
    candidate_request = tmp_path / "candidate.json"
    candidate_request.write_text(json.dumps({
        "family": "authorization",
        "locus": {"path": "/account"},
        "title": "Candidate",
        "claim": "The control may be inconsistent.",
        "severity": "medium",
        "evidence_refs": ["receipt-1"],
    }))

    class FakeClient:
        def __init__(self):
            self.calls = []

        def get(self, path):
            self.calls.append(("GET", path, None))
            return {"path": path}

        def post(self, path, payload=None, **_kwargs):
            self.calls.append(("POST", path, payload))
            return {"path": path, "payload": payload}

        def request(self, method, path, *, payload=None, **_kwargs):
            self.calls.append((method, path, payload))
            return {"path": path, "payload": payload}

    cases = (
        (("hunt", "get", "hunt-1"), "GET", "/hunts/hunt-1"),
        (("hunt", "list", "--status", "active", "--limit", "10"), "GET", "/hunts?limit=10&status=active"),
        (("hunt", "query", "hunt-1", "candidates", "--limit", "8"), "POST", "/hunts/hunt-1/query"),
        (("hunt", "candidate", "hunt-1", "--request", str(candidate_request)), "POST", "/hunts/hunt-1/candidates"),
        (("hunt", "candidate-update", "hunt-1", "candidate-1", "--title", "Corrected"), "PATCH", "/hunts/hunt-1/candidates/candidate-1"),
        (("hunt", "candidate-delete", "hunt-1", "candidate-1"), "DELETE", "/hunts/hunt-1/candidates/candidate-1"),
        (("hunt", "verify", "hunt-1", "candidate-1"), "POST", "/hunts/hunt-1/candidates/candidate-1/verify"),
        (("hunt", "finish", "hunt-1", "--summary", "done"), "POST", "/hunts/hunt-1/finish"),
        (("hunt", "cancel", "hunt-1"), "POST", "/hunts/hunt-1/cancel"),
        (("hunt", "resume", "hunt-1"), "POST", "/hunts/hunt-1/resume"),
    )
    for argv, expected_method, expected_path in cases:
        client = FakeClient()
        v2_cli._run_hunt(_parse(*argv), client)
        assert client.calls[0][:2] == (expected_method, expected_path)


def test_cli_errors_are_stable_json_and_preserve_api_shape(monkeypatch, capsys):
    args = [
        "--api-url", "http://localhost:8080",
        "credentials", "test", "profile-1",
    ]

    def fail(_path):
        raise v2_cli.CliError(
            "profile unavailable",
            error_type="api_error",
            http_status=409,
            api_detail={"error": "profile_conflict"},
        )

    monkeypatch.setattr(v2_cli.ApiClient, "get", lambda self, path: fail(path))
    assert v2_cli.main(args) == 2
    assert json.loads(capsys.readouterr().err) == {
        "api_detail": {"error": "profile_conflict"},
        "error": "api_error",
        "http_status": 409,
        "message": "profile unavailable",
        "schema_version": "shakerscan-cli-error/v1",
    }


def test_mutating_commands_accept_only_secret_safe_retry_key_flags():
    help_text = v2_cli.build_parser().format_help()
    assert "--password" not in help_text
    assert "--secret" not in help_text
    assert "--token" not in help_text

    for values in (
        ("hunt", "start", "--idempotency-key", "retry-key-01"),
        ("credentials", "create", "--request", "-", "--idempotency-key", "retry-key-02"),
        ("credentials", "rotate", "profile-1", "--request", "-", "--idempotency-key", "retry-key-03"),
        ("collections", "upload", "fixture.json", "--idempotency-key", "retry-key-04"),
        ("collections", "bind", "collection-1", "--idempotency-key", "retry-key-05"),
        ("collections", "select", "collection-1", "--idempotency-key", "retry-key-06"),
    ):
        parsed = _parse(*values)
        assert parsed.idempotency_key.startswith("retry-key-")


def test_cli_sends_a_service_token_over_https_only(monkeypatch, capsys):
    """Through an Enterprise gateway the CLI authenticates with a bearer service token from
    SHAKERSCAN_API_TOKEN; it refuses to send one over plain http and never prints it."""
    captured = {}

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        @staticmethod
        def read(_limit):
            return b'{"hunts":[]}'

    def urlopen(request, *, timeout):
        captured["authorization"] = request.get_header("Authorization")
        captured["url"] = request.full_url
        return Response()

    monkeypatch.setattr(v2_cli, "_opener", lambda: types.SimpleNamespace(open=urlopen))
    client = v2_cli.ApiClient("https://gateway.example", api_token="st_secret_token")
    assert client.request("GET", "/hunts") == {"hunts": []}
    assert captured["authorization"] == "Bearer st_secret_token"
    assert captured["url"] == "https://gateway.example/hunts"
    with pytest.raises(v2_cli.CliError, match="https://"):
        v2_cli.ApiClient("http://localhost:8080", api_token="st_secret_token")
    # main() reads the variable and applies the same rule before any request.
    monkeypatch.setenv("SHAKERSCAN_API_TOKEN", "st_secret_token")
    assert v2_cli.main(["--api-url", "http://localhost:8080", "hunt", "list"]) == 2
    err = capsys.readouterr().err
    assert "https://" in err and "st_secret_token" not in err
    assert v2_cli.main(["--api-url", "https://gateway.example", "hunt", "list"]) == 0
    assert captured["authorization"] == "Bearer st_secret_token"
    assert v2_cli.ApiClient("http://localhost:8080").api_token is None


def test_hunt_query_accepts_every_kind_the_mcp_tool_accepts():
    # Soak 2026-10-07 (defect 19): MCP queried hypotheses and graph kinds; the CLI refused them.
    import importlib.util
    from pathlib import Path

    spec = importlib.util.spec_from_file_location("shakerscan_mcp_kinds", Path("scripts") / "shakerscan_mcp.py")
    mcp = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mcp  # dataclasses resolve their module while the file executes
    spec.loader.exec_module(mcp)
    mcp_kinds = mcp.HUNT_TOOL_BY_NAME["shakerscan_hunt_query"].properties["kind"]["enum"]
    for kind in mcp_kinds:
        assert _parse("hunt", "query", "hunt-1", kind).kind == kind

    class FakeClient:
        def post(self, path, payload=None, **_kwargs):
            self.sent = (path, payload)
            return {}

    client = FakeClient()
    v2_cli._run_hunt(_parse("hunt", "query", "hunt-1", "graph_edges", "--cursor", "c-2", "--limit", "5"), client)
    assert client.sent == ("/hunts/hunt-1/query", {"kind": "graph_edges", "filter": {}, "limit": 5, "cursor": "c-2"})


def test_the_request_timeout_is_an_option_and_reaches_every_request(monkeypatch):
    seen = {}

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        @staticmethod
        def read(_limit):
            return b'{"hunts":[]}'

    def urlopen(request, *, timeout):
        seen["timeout"] = timeout
        return Response()

    monkeypatch.setattr(v2_cli, "_opener", lambda: types.SimpleNamespace(open=urlopen))
    monkeypatch.delenv("SHAKERSCAN_API_TOKEN", raising=False)
    assert v2_cli.main(["--api-url", "http://localhost:8080", "--timeout", "150", "hunt", "list"]) == 0
    assert seen["timeout"] == 150.0
    assert v2_cli.main(["--api-url", "http://localhost:8080", "hunt", "list"]) == 0
    assert seen["timeout"] == 60.0


def test_a_validation_refusal_names_each_field_and_never_the_rejected_value():
    """D48: `shakerscan hunt …` printed "Field required; Extra inputs are not permitted"."""
    body = json.dumps({"detail": [
        {"type": "missing", "loc": ["body", "status"], "msg": "Field required", "input": {"x": "secret-ish"}},
        {"type": "extra_forbidden", "loc": ["body", "state"], "msg": "Extra inputs are not permitted",
         "input": "candidate"},
    ]}).encode()
    message, _detail = v2_cli._safe_api_error(body, fallback="HTTP 422")
    assert message == "status: Field required; state: Extra inputs are not permitted"


def _hunt_call_exit_code(monkeypatch, capsys, action_result):
    class Client:
        def __init__(self, *_args, **_kwargs):
            pass

        def get(self, path):
            return {"capabilities": [{"name": "http.request"}]}

        def post(self, path, payload):
            return {"idempotent_replay": True, "action_result": action_result}

    monkeypatch.setattr(v2_cli, "ApiClient", Client)
    code = v2_cli.main([
        "--api-url", "http://localhost:8080", "hunt", "call", "hunt-1", "http.request",
        "--idempotency-key", "retry-key-0001",
    ])
    return code, capsys.readouterr()


def test_hunt_call_exits_non_zero_when_a_denied_action_is_replayed_as_blocked(monkeypatch, capsys):
    code, captured = _hunt_call_exit_code(monkeypatch, capsys, {
        "status": "blocked", "errors": ["permission_denied"], "execution_started": False,
        "result": {"http_status": 409, "error": "permission_denied"},
    })

    assert code == 2
    printed = json.loads(captured.out)
    assert printed["response"]["action_result"]["status"] == "blocked"
    assert "did not run" in captured.err


def test_hunt_call_still_exits_zero_for_an_action_that_ran(monkeypatch, capsys):
    code, captured = _hunt_call_exit_code(monkeypatch, capsys, {"status": "completed"})

    assert code == 0
    assert json.loads(captured.out)["response"]["action_result"]["status"] == "completed"


@pytest.mark.parametrize(("slot", "field"), [
    ("primary", "primary_credential_profile_id"),
    ("secondary", "secondary_credential_profile_id"),
    ("service", "service_credential_profile_id"),
    ("web", "web_credential_profile_id"),
    ("ssh", "ssh_credential_profile_id"),
    ("oauth", "oauth_credential_profile_id"),
])
def test_hunt_start_credential_ref_accepts_the_short_slot_name(slot, field):
    """E1-N5: the help says SLOT=ID; primary=<id> must mean primary_credential_profile_id."""
    args = _parse(
        "hunt", "start", "--target-id", "target-1", "--target-kind", "web",
        "--credential-ref", f"{slot}=profile-1",
    )
    assert v2_cli._hunt_start_payload(args, HUNT_CONTRACT)["credential_refs"] == {field: "profile-1"}


def test_hunt_start_credential_ref_refuses_a_slot_given_twice_under_both_names():
    args = _parse(
        "hunt", "start", "--target-id", "target-1", "--target-kind", "web",
        "--credential-ref", "primary=profile-1",
        "--credential-ref", "primary_credential_profile_id=profile-2",
    )
    with pytest.raises(v2_cli.CliError, match="duplicate credential reference"):
        v2_cli._hunt_start_payload(args, HUNT_CONTRACT)


def test_hunt_start_help_lists_the_credential_slots(capsys):
    with pytest.raises(SystemExit):
        _parse("hunt", "start", "--help")
    out = capsys.readouterr().out
    assert "primary" in out and "secondary" in out


@pytest.mark.parametrize(("words", "expected"), [
    ([], ("GET", "/settings/traffic-identity", None)),
    (["status"], ("GET", "/settings/traffic-identity", None)),
    (["stealth"], ("PUT", "/settings/traffic-identity", {"mode": "stealth"})),
    (["off"], ("PUT", "/settings/traffic-identity", {"mode": "stealth"})),
    (["attributed"], ("PUT", "/settings/traffic-identity", {"mode": "attributed"})),
    (["on"], ("PUT", "/settings/traffic-identity", {"mode": "attributed"})),
])
def test_traffic_reads_or_switches_the_traffic_identity(monkeypatch, capsys, words, expected):
    sent = []

    def request(self, method, path, *, payload=None, **_kwargs):
        sent.append((method, path, payload))
        return {"mode": (payload or {}).get("mode", "attributed")}

    monkeypatch.setattr(v2_cli.ApiClient, "request", request)
    assert v2_cli.main(["--api-url", "http://localhost:8080", "traffic", *words]) == 0
    assert sent == [expected]
    assert json.loads(capsys.readouterr().out)["mode"] in {"attributed", "stealth"}
