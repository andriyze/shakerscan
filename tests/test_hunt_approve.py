"""The terminal approval protocol (scripts/hunt_approve.py) and the product CLI that carries it.

Unit fixtures throughout: ``send`` is a scripted instance and the terminal is a labelled double
(the pseudo-terminal process tests are in test_hunt_terminal_approval.py). Covered here: the set
digest and the security-key challenge binding, the opt-in approver session (in memory only,
revoked at the end), the security-key path through a CTAP2 test double, ``--all-pending`` with one
step-up, ``hunt permissions list|show|wait`` (L1: the wait's pacing, also counted against the HTTP
stub of tests/hunt_permission_stub.py, a unit fixture), ``hunt start --allow``, the ``hunt call``
text for a parked action, and the redirect explanation (D17).
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import sys
import threading
import time
import types
import urllib.error
import urllib.parse
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import hunt_approve as approval  # noqa: E402
import v2_cli  # noqa: E402

from tests.hunt_permission_stub import DIGEST, HUNT, REQUEST, TITLE, TOTP, approval_set_digest  # noqa: E402

ORIGIN = "https://scanner.example.com"


def _request(**extra):
    return {"id": REQUEST, "hunt_id": HUNT, "kind": "budget.raise", "reason_code": "budget_exhausted",
            "status": "pending", "subject_digest": DIGEST, "title": TITLE, "explanation": "why",
            "effect": "what", "scopes": ["hunt"], "remember_supported": False, **extra}


class Terminal(approval.Terminal):
    """A labelled double for the person's terminal: scripted answers and keys."""

    def __init__(self, *answers, keys=()):
        super().__init__(io.StringIO(), io.StringIO())
        self.answers = list(answers)
        self.keys = list(keys)

    def require(self, what="it", *, person_runs=None, **_):
        return None

    def line(self, prompt):
        self.stdout.write(prompt)
        return self.answers.pop(0)

    def secret(self, prompt):
        self.stdout.write(prompt)
        return self.answers.pop(0)

    def key(self, prompt, choices, **_waiting):
        self.stdout.write(prompt)
        if not self.keys:
            raise KeyboardInterrupt
        return self.keys.pop(0)

    @property
    def text(self):
        return self.stdout.getvalue()


class Gateway:
    """A scripted G1 gateway plus the engine reads (unit fixture)."""

    def __init__(self, *requests, methods=("totp",)):
        self.requests = {item["id"]: dict(item) for item in requests}
        self.methods = list(methods)
        self.sent = []
        self.begun = {}
        self.sessions = {}
        self.timeouts = {}

    def __call__(self, method, path, payload=None, headers=None, *, timeout=None):
        self.sent.append((method, path, payload))
        self.timeouts[path] = timeout
        if path.startswith(approval.FEED_PATH + "?"):
            # A gateway that does not pass the cross-Hunt feed refuses it as an unknown route.
            return 403, {"detail": "route not allowed"}
        if path == approval.ME_PATH:
            # A gateway before the person-decision feed describes itself without
            # person_decision_proof (as an older Enterprise gateway does).
            return 200, {"user": {"auth": "token"}}
        if path.startswith(approval.PERSON_FEED_PATH):
            # Never asked: the proxy of such a gateway refuses the unknown route and audits it.
            raise AssertionError("an older gateway's person-decision feed is never read")
        if path.startswith(f"/hunts/{HUNT}/permission-requests?status=pending"):
            return 200, {"requests": [item for item in self.requests.values() if item["status"] == "pending"]}
        if path.startswith("/hunts?status="):
            return 200, {"hunts": [{"hunt_id": HUNT}] if "active" in path else []}
        if path == approval.BEGIN_PATH:
            approval_id = f"apv_{len(self.begun)}"
            self.begun[approval_id] = payload
            return 200, {"schema_version": "shakerscan-approval-challenge/v1", "approval_id": approval_id,
                         "set_digest": approval_set_digest(payload, ORIGIN), "methods": self.methods}
        if path == approval.FINISH_PATH:
            begun = self.begun.pop(payload["approval_id"])
            proof = payload["proof"]
            via = "approver_session" if proof["method"] == "approver_session" else "terminal_stepup"
            if proof["method"] == "approver_session" and self.sessions.get(proof["session_id"]) != proof["session_secret"]:
                return 403, {"schema_version": "shakerscan-approval-error/v1", "error": "session_invalid"}
            if begun["purpose"] == "approver_session":
                self.sessions["ses_1"] = "the-session-secret"
                return 200, {"schema_version": "shakerscan-approval-result/v1", "decided_by": "alice",
                             "session": {"session_id": "ses_1", "session_secret": "the-session-secret",
                                         "expires_at": "soon"}}
            results = []
            for item in begun["decisions"]:
                self.requests[item["request_id"]]["status"] = "granted" if item["decision"] == "allow" else "denied"
                results.append({"hunt_id": HUNT, "request_id": item["request_id"], "http_status": 200,
                                "request": self.requests[item["request_id"]]})
            return 200, {"schema_version": "shakerscan-approval-result/v1", "decided_by": "alice",
                         "decision_via": via, "results": results}
        if path == approval.SESSION_REVOKE_PATH:
            return 200, {"schema_version": "shakerscan-approval-session/v1", "revoked": True}
        raise AssertionError(f"unexpected {method} {path}")


def test_the_set_digest_is_canonical_and_binds_the_instance_and_the_person():
    entry = approval.decision_entry(_request(), "allow")
    other = approval.decision_entry(_request(id="eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"), "deny")
    one = approval.set_document("permission_decision", "alice", ORIGIN, {"decisions": [entry, other]})
    two = approval.set_document("permission_decision", "alice", ORIGIN + "/", {"decisions": [other, entry]})
    assert approval.set_digest(one) == approval.set_digest(two), "order and a trailing slash do not matter"
    assert approval.set_digest(one) == approval_set_digest(
        {"purpose": "permission_decision", "account": "alice", "decisions": [entry, other]}, ORIGIN,
    ), "the client and the gateway compute the same digest from the protocol text"
    for changed in (
        approval.set_document("permission_decision", "mallory", ORIGIN, {"decisions": [entry, other]}),
        approval.set_document("permission_decision", "alice", "https://other.example.com", {"decisions": [entry, other]}),
        approval.set_document("permission_decision", "alice", ORIGIN, {"decisions": [entry]}),
    ):
        assert approval.set_digest(changed) != approval.set_digest(one)
    nonce = base64.urlsafe_b64encode(b"n" * 32).rstrip(b"=").decode()
    expected = hashlib.sha256(b"n" * 32 + bytes.fromhex(approval.set_digest(one))).digest()
    assert approval.expected_challenge(nonce, approval.set_digest(one)) == base64.urlsafe_b64encode(expected).rstrip(b"=").decode()


def test_all_pending_is_one_step_up_for_every_request():
    second = _request(id="eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", title="Authorize api.example.com:8443 for this Hunt")
    gateway = Gateway(_request(), second)
    terminal = Terminal(TOTP)
    args = types.SimpleNamespace(watch=False, all_pending=True, request_id=None, hunt=None, account="alice",
                                 method=None, remember=False, total=None, minutes=30)
    assert approval.run("approve", args, gateway, enterprise=True, origin=ORIGIN, terminal=terminal) == 0
    assert [path for _, path, _ in gateway.sent].count(approval.FINISH_PATH) == 1
    assert {item["status"] for item in gateway.requests.values()} == {"granted"}
    assert TITLE in terminal.text and "Authorize api.example.com:8443" in terminal.text


def test_a_challenge_that_does_not_match_the_set_approves_nothing():
    gateway = Gateway(_request())
    original = gateway.__call__

    def tampered(method, path, payload=None, headers=None):
        status, body = original(method, path, payload, headers)
        if path == approval.BEGIN_PATH:
            body = {**body, "set_digest": "0" * 64}
        return status, body

    with pytest.raises(approval.ApprovalError, match="does not match what you are approving"):
        approval.decide(tampered, Terminal(TOTP), [_request()], "allow", enterprise=True, origin=ORIGIN, account="alice")
    assert approval.FINISH_PATH not in [path for _, path, _ in gateway.sent]


def _ctrl_c(seconds):
    """The person ends --watch with Ctrl-C after the first poll."""
    raise KeyboardInterrupt


def test_the_approver_session_lives_in_memory_only_and_is_revoked(tmp_path, monkeypatch):
    monkeypatch.setenv("SHAKERSCAN_CONFIG_DIR", str(tmp_path / "cfg"))
    gateway = Gateway(_request())
    terminal = Terminal(TOTP, keys=["a"])
    before = dict(os.environ)
    assert approval.watch(gateway, terminal, enterprise=True, origin=ORIGIN, hunt_id=HUNT, account="alice",
                          sleep=_ctrl_c) == 0
    finishes = [payload for _, path, payload in gateway.sent if path == approval.FINISH_PATH]
    assert finishes[0]["proof"] == {"method": "totp", "code": TOTP}
    assert finishes[1]["proof"]["method"] == "approver_session", "the keypress decided through the session"
    assert gateway.requests[REQUEST]["status"] == "granted"
    assert gateway.sent[-1][1] == approval.SESSION_REVOKE_PATH, "the session ends at the gateway too"
    assert gateway.timeouts[approval.SESSION_REVOKE_PATH] == approval.REVOKE_TIMEOUT_SECONDS
    assert "could not revoke" not in terminal.text
    assert dict(os.environ) == before, "nothing went into the environment"
    assert not any("the-session-secret" in path.read_text(errors="ignore")
                   for path in tmp_path.rglob("*") if path.is_file()), "nothing went to disk"
    assert "the-session-secret" not in terminal.text
    held = approval._HeldSecret("value")
    assert "value" not in repr(held)
    held.wipe()
    assert held() == ""


@pytest.mark.parametrize("failure", [approval.ApprovalError("the ShakerScan API did not answer in time"),
                                     KeyboardInterrupt(), (503, {"detail": "unavailable"})])
def test_a_revoke_that_fails_or_is_interrupted_still_ends_watch_and_wipes_the_secret(failure, monkeypatch):
    gateway = Gateway(_request())
    original = gateway.__call__
    wiped = []
    monkeypatch.setattr(approval._HeldSecret, "wipe", lambda self: wiped.append(True))

    def revoke_fails(method, path, payload=None, headers=None, *, timeout=None):
        if path == approval.SESSION_REVOKE_PATH:
            gateway.sent.append((method, path, payload))
            if isinstance(failure, tuple):
                return failure
            raise failure  # no answer in time, or a second Ctrl-C while waiting for one
        return original(method, path, payload, headers, timeout=timeout)

    terminal = Terminal(TOTP, keys=[])
    assert approval.watch(revoke_fails, terminal, enterprise=True, origin=ORIGIN, hunt_id=HUNT, account="alice",
                          sleep=_ctrl_c) == 0
    assert gateway.sent[-1][1] == approval.SESSION_REVOKE_PATH
    assert "could not revoke the approver session at the gateway; it expires on its own" in terminal.text
    assert wiped == [True]


def test_a_local_watch_decides_on_the_keypress():
    sent = []
    pending = [_request()]

    def engine(method, path, payload=None, headers=None):
        sent.append((method, path, payload))
        if path.endswith("/decision"):
            pending.clear()
            return 200, {"request": {**_request(), "status": "denied"}}
        return 200, {"requests": list(pending)}

    terminal = Terminal(keys=["d"])
    assert approval.watch(engine, terminal, enterprise=False, origin="http://127.0.0.1:8080", hunt_id=HUNT,
                          sleep=_ctrl_c) == 0
    decision = next(payload for _, path, payload in sent if path.endswith("/decision"))
    assert decision["decision"] == "deny" and decision["decision_via"] == "local_confirm"
    assert "[y/N]" not in terminal.text, "the keypress was the confirmation"


def _fake_fido2(monkeypatch, *, device=True):
    """A CTAP2 test authenticator standing in for python-fido2 and a USB key (labelled double)."""
    seen = {}

    class Descriptor:
        def __init__(self, type, id):
            self.id = id

    class Options:
        def __init__(self, **kwargs):
            seen["options"] = kwargs

    class Response:
        raw_id = b"credential-id-1"
        response = types.SimpleNamespace(client_data=b'{"type":"webauthn.get"}', authenticator_data=b"auth-data",
                                         signature=b"signature", user_handle=b"user-1")

    class Client:
        def __init__(self, device, origin=None, user_interaction=None, **kwargs):
            seen["origin"] = origin or kwargs["client_data_collector"].origin
            user_interaction.prompt_up()

        def get_assertion(self, options):
            return types.SimpleNamespace(get_response=lambda index: Response())

    client = types.ModuleType("fido2.client")
    client.Fido2Client = Client
    client.UserInteraction = object
    hid = types.ModuleType("fido2.hid")
    hid.CtapHidDevice = types.SimpleNamespace(list_devices=lambda: iter([object()] if device else []))
    webauthn = types.ModuleType("fido2.webauthn")
    webauthn.PublicKeyCredentialDescriptor = Descriptor
    webauthn.PublicKeyCredentialRequestOptions = Options
    webauthn.PublicKeyCredentialType = types.SimpleNamespace(PUBLIC_KEY="public-key")
    webauthn.UserVerificationRequirement = lambda value: f"uv:{value}"
    for name, module in {"fido2": types.ModuleType("fido2"), "fido2.client": client, "fido2.hid": hid,
                         "fido2.webauthn": webauthn}.items():
        monkeypatch.setitem(sys.modules, name, module)
    return seen


def test_a_security_key_signs_a_challenge_bound_to_the_set(monkeypatch):
    seen = _fake_fido2(monkeypatch)
    gateway = Gateway(_request(), methods=("security_key",))
    nonce = base64.urlsafe_b64encode(b"x" * 32).rstrip(b"=").decode()
    original = gateway.__call__

    def with_key(method, path, payload=None, headers=None):
        status, body = original(method, path, payload, headers)
        if path == approval.BEGIN_PATH:
            body = {**body, "nonce": nonce, "webauthn": {
                "challenge": approval.expected_challenge(nonce, body["set_digest"]), "rpId": "scanner.example.com",
                "allowCredentials": [{"type": "public-key", "id": "Y3JlZA"}], "userVerification": "required",
            }}
        return status, body

    terminal = Terminal()
    assert approval.decide(with_key, terminal, [_request()], "allow", enterprise=True, origin=ORIGIN,
                           account="alice", method="security_key") == 0
    proof = next(payload for _, path, payload in gateway.sent if path == approval.FINISH_PATH)["proof"]
    assert proof["method"] == "security_key"
    credential = proof["credential"]
    assert credential["type"] == "public-key" and credential["rawId"] == credential["id"]
    assert set(credential["response"]) == {"clientDataJSON", "authenticatorData", "signature", "userHandle"}
    assert seen["origin"] == ORIGIN and seen["options"]["rp_id"] == "scanner.example.com"
    # The prompt says what the touch decides (allow or deny, and how many).
    assert "Touch your security key to allow (Ctrl-C to cancel)..." in terminal.text


def test_a_security_key_needs_the_library_and_a_bound_challenge(monkeypatch):
    monkeypatch.setitem(sys.modules, "fido2", None)
    with pytest.raises(approval.ApprovalError, match="pipx inject shakerscan fido2"):
        approval.security_key_assertion({"challenge": "AA"}, ORIGIN, Terminal())
    stepup = approval.StepUp(lambda *a, **k: None, ORIGIN, Terminal(), account="alice", method="security_key")
    with pytest.raises(approval.ApprovalError, match="not bound to this approval"):
        stepup.prove({"methods": ["security_key"], "set_digest": DIGEST, "nonce": "AA",
                      "webauthn": {"challenge": "not-the-binding"}})


# --- the product CLI ---------------------------------------------------------------------------


class Client(v2_cli.ApiClient):
    """A scripted engine behind the product CLI's own client (unit fixture)."""

    def __init__(self, answers, token=None):
        super().__init__("https://scanner.example.com" if token else "http://127.0.0.1:8080", api_token=token)
        self.answers = answers
        self.sent = []

    def request(self, method, path, *, payload=None, idempotency_key=None, headers=None):
        self.sent.append((method, path, payload, dict(headers or {})))
        answer = self.answers[(method, path.split("?")[0])]
        if isinstance(answer, v2_cli.CliError):
            raise answer
        return answer(payload) if callable(answer) else answer


def _parse(*argv):
    return v2_cli.build_parser().parse_args(["--api-url", "http://127.0.0.1:8080", *argv])


def test_hunt_permissions_list_show_and_wait_print_the_servers_text():
    base = f"/hunts/{HUNT}/permission-requests"
    older = v2_cli.CliError("HTTP 404", error_type="api_error", http_status=404, api_detail="Hunt not found")
    client = Client({
        ("GET", approval.FEED_PATH): older,  # an engine before the cross-Hunt feed
        ("GET", "/hunts"): {"hunts": [{"hunt_id": HUNT}]},
        ("GET", base): {"requests": [_request()]},
        ("GET", f"{base}/{REQUEST}"): _request(status="granted"),
    })
    listed = v2_cli._run_hunt(_parse("hunt", "permissions", "list"), client)
    assert listed["requests"][0]["title"] == TITLE and listed["requests"][0]["hunt_id"] == HUNT
    shown = v2_cli._run_hunt(_parse("hunt", "permissions", "show", REQUEST, "--hunt", HUNT), client)
    assert shown["explanation"] == "why"
    waited = v2_cli._run_hunt(_parse("hunt", "permissions", "wait", REQUEST, "--hunt", HUNT, "--seconds", "1"), client)
    assert waited["outcome"] == "granted" and "same idempotency key" in waited["next"]


def test_hunt_start_allow_on_an_open_source_engine_is_sent_as_the_operators(monkeypatch):
    monkeypatch.delenv("SHAKERSCAN_HUNT_ALLOW", raising=False)
    contract = {"schema_version": "hunt-start/v2", "target_kinds": ["web"], "budget_profiles": {"balanced": {}},
                "budget_dimensions": []}
    client = Client({("GET", "/hunts/contract"): contract, ("POST", "/hunts"): lambda payload: {"hunt_id": HUNT}})
    args = _parse("hunt", "start", "--target-id", "t-1", "--target-kind", "web", "--allow", "budget.raise:2x",
                  "--allow", "capability:state-changing", "--propose-allow", "target.authorize:api.example.com")
    v2_cli._run_hunt(args, client)
    _method, _path, payload, headers = client.sent[-1]
    assert payload["allow"] == ["budget.raise:2x", "capability:state-changing"]
    assert payload["proposed_allow"] == ["target.authorize:api.example.com"]
    assert headers == {}


def test_hunt_start_allow_on_enterprise_needs_the_persons_step_up_first(monkeypatch):
    monkeypatch.delenv("SHAKERSCAN_HUNT_ALLOW", raising=False)
    monkeypatch.delenv("SHAKERSCAN_PREAUTHORIZATION_ID", raising=False)
    contract = {"schema_version": "hunt-start/v2", "target_kinds": ["web"], "budget_profiles": {"balanced": {}},
                "budget_dimensions": []}
    closed = v2_cli.CliError("Operators cannot use POST /_enterprise/approvals/begin", error_type="api_error",
                             http_status=403, api_detail="Operators cannot use POST /_enterprise/approvals/begin")
    # A gateway from before the terminal approval (it describes itself to a token, as every one does).
    client = Client({("GET", "/hunts/contract"): contract, ("POST", "/_enterprise/approvals/begin"): closed,
                     ("GET", "/_enterprise/me"): {"user": {"auth": "token"}},
                     ("POST", "/hunts"): lambda payload: {"hunt_id": HUNT}}, token="token-1")
    monkeypatch.setattr(v2_cli.sys, "stdin", types.SimpleNamespace(isatty=lambda: True, readline=lambda: "alice\n"))
    # The person's terminal: stdout (the JSON answer) and stderr, where the prompts go.
    terminal_out, terminal_err = io.StringIO(), io.StringIO()
    terminal_out.isatty = lambda: True  # type: ignore[method-assign]
    terminal_err.isatty = lambda: True  # type: ignore[method-assign]
    monkeypatch.setattr(v2_cli.sys, "stdout", terminal_out)
    monkeypatch.setattr(v2_cli.sys, "stderr", terminal_err)
    args = _parse("hunt", "start", "--target-id", "t-1", "--target-kind", "web", "--allow", "budget.raise:2x")
    with pytest.raises(v2_cli.CliError) as refused:
        v2_cli._run_hunt(args, client)
    assert refused.value.error_type == "preauthorization_required"
    assert "has no terminal approval yet" in str(refused.value) and "No Hunt was started" in str(refused.value)
    assert ("POST", "/hunts") not in [(m, p) for m, p, *_ in client.sent]
    # Naming a pre-authorization from an earlier step-up sends it with the bounds.
    args = _parse("hunt", "start", "--target-id", "t-1", "--target-kind", "web", "--allow", "budget.raise:2x",
                  "--preauthorization", "pre_0042")
    v2_cli._run_hunt(args, client)
    assert client.sent[-1][3] == {"X-ShakerScan-Preauthorization": "pre_0042"}


@pytest.mark.parametrize("switch", [False, True])
def test_hunt_start_allow_with_its_output_piped_asks_as_0_11_1_did(monkeypatch, switch):
    """`HUNT=$(shakerscan hunt start --allow ... | jq -r .hunt_id)`: stdout is the command's data
    channel and its prompt goes to stderr, the person's terminal. With the touch switch off it is
    asked as client 0.11.1 asked it (the code, on stderr) and the Hunt starts; under the switch a
    touch is never asked for a command whose output is captured: refused with exit 3 (a person's
    decision), nothing begun and no Hunt started, the line saying how to run it."""
    monkeypatch.delenv("SHAKERSCAN_HUNT_ALLOW", raising=False)
    monkeypatch.delenv("SHAKERSCAN_PREAUTHORIZATION_ID", raising=False)
    monkeypatch.delenv("SHAKERSCAN_AGENT_NAME", raising=False)
    contract = {"schema_version": "hunt-start/v2", "target_kinds": ["web"], "budget_profiles": {"balanced": {}},
                "budget_dimensions": []}

    def begin(payload):
        document = approval.set_document(payload["purpose"], "alice", payload["origin"], payload)
        return {"schema_version": "shakerscan-approval-challenge/v1", "approval_id": "apv_1",
                "set_digest": approval.set_digest(document), "methods": ["totp", "security_key"],
                "account": "alice"}

    finish = {"schema_version": "shakerscan-approval-result/v1", "decided_by": "alice",
              "preauthorization": {"id": "pre_0042", "allow": ["budget.raise:2x"], "expires_at": "later"}}
    client = Client({("GET", "/hunts/contract"): contract,
                     ("GET", "/_enterprise/me"): {"user": {"auth": "token"}, "person_decision_proof": switch},
                     ("POST", "/_enterprise/approvals/begin"): begin,
                     ("POST", "/_enterprise/approvals/finish"): lambda payload: finish,
                     ("POST", "/hunts"): lambda payload: {"hunt_id": HUNT}}, token="token-1")
    monkeypatch.setattr(v2_cli.sys, "stdin", types.SimpleNamespace(isatty=lambda: True, readline=lambda: "alice\n"))
    piped, terminal_err = io.StringIO(), io.StringIO()
    piped.isatty = lambda: False  # type: ignore[method-assign]
    terminal_err.isatty = lambda: True  # type: ignore[method-assign]
    monkeypatch.setattr(v2_cli.sys, "stdout", piped)
    monkeypatch.setattr(v2_cli.sys, "stderr", terminal_err)
    monkeypatch.setattr(approval.sys, "stderr", terminal_err)
    monkeypatch.setattr(approval.getpass, "getpass", lambda prompt, stream=None: (stream.write(prompt), "123456")[1])
    monkeypatch.setattr(approval, "security_keys_present", lambda: True)
    args = _parse("hunt", "start", "--target-id", "t-1", "--target-kind", "web", "--allow", "budget.raise:2x")
    if switch:
        with pytest.raises(v2_cli.CliError) as refused:
            v2_cli._run_hunt(args, client)
        assert refused.value.error_type == "person_decision_required"
        assert v2_cli.PERSON_DECISION_EXITS[refused.value.error_type] == 3
        text = str(refused.value)
        assert "only when the command's output is your terminal too" in text and "No Hunt was started" in text
        assert "--propose-allow" not in text, "the person piped the output; no agent is told anything"
        assert [(m, p) for m, p, *_ in client.sent if m == "POST"] == [], "nothing begun, nothing started"
        assert terminal_err.getvalue() == "", "no prompt"
        return
    v2_cli._run_hunt(args, client)
    posts = [(m, p) for m, p, *_ in client.sent if m == "POST"]
    assert posts == [("POST", "/_enterprise/approvals/begin"), ("POST", "/_enterprise/approvals/finish"),
                     ("POST", "/hunts")]
    finished = next(payload for m, p, payload, *_ in client.sent if p == "/_enterprise/approvals/finish")
    assert finished["proof"] == {"method": "totp", "code": "123456"}, "the code, as 0.11.1 chose, never the key"
    assert "TOTP code for alice" in terminal_err.getvalue() and piped.getvalue() == ""
    assert client.sent[-1][3] == {"X-ShakerScan-Preauthorization": "pre_0042"}


def test_hunt_start_inherits_the_launch_bounds_of_shakerscan_agent(monkeypatch):
    monkeypatch.setenv("SHAKERSCAN_HUNT_ALLOW", json.dumps(["budget.raise:2x"]))
    monkeypatch.setenv("SHAKERSCAN_PREAUTHORIZATION_ID", "pre_0042")
    contract = {"schema_version": "hunt-start/v2", "target_kinds": ["web"], "budget_profiles": {"balanced": {}},
                "budget_dimensions": []}
    client = Client({("GET", "/hunts/contract"): contract, ("POST", "/hunts"): lambda payload: {"hunt_id": HUNT}},
                    token="token-1")
    v2_cli._run_hunt(_parse("hunt", "start", "--target-id", "t-1", "--target-kind", "web"), client)
    _method, _path, payload, headers = client.sent[-1]
    assert payload["allow"] == ["budget.raise:2x"] and headers == {"X-ShakerScan-Preauthorization": "pre_0042"}


def test_hunt_call_names_the_request_and_the_command_for_a_parked_action():
    parked = v2_cli.CliError("permission required", error_type="api_error", http_status=409, api_detail={
        "code": "permission_required", "action_id": "a-1",
        "permission_request": {"id": REQUEST, "kind": "budget.raise", "title": TITLE},
    })
    client = Client({("GET", f"/hunts/{HUNT}"): {"capabilities": [{"name": "web.crawl"}]},
                     ("POST", f"/hunts/{HUNT}/capabilities/web.crawl"): parked})
    with pytest.raises(v2_cli.CliError) as waiting:
        v2_cli._run_hunt(_parse("hunt", "call", HUNT, "web.crawl", "--idempotency-key", "key-crawl-1"), client)
    assert waiting.value.error_type == "awaiting_permission"
    message = str(waiting.value)
    assert f"`shakerscan approve {REQUEST}`" in message and "--idempotency-key key-crawl-1" in message
    assert f"shakerscan hunt permissions wait {REQUEST}" in message


def test_cli_redirect_errors_name_the_https_origin_and_the_url_option():
    """D17: the CLI named --api-url (an internal flag) and gave no hint."""
    import api_cli

    class Redirecting:
        def open(self, request, timeout=None):
            raise urllib.error.HTTPError(request.full_url, 308, "redirect",
                                         {"Location": "https://scanner.example.com/hunts"}, io.BytesIO(b""))

    request = api_cli.build_request("GET", "/hunts", None, api_url="http://scanner.example.com", token=None)
    with pytest.raises(api_cli.ApiCliError) as refused:
        api_cli.call(request, opener=Redirecting())
    text = str(refused.value)
    assert "--api-url" not in text
    assert "served over HTTPS at https://scanner.example.com" in text and "--url https://scanner.example.com" in text
    error = urllib.error.HTTPError("http://scanner.example.com/hunts", 308, "redirect",
                                   {"Location": "https://scanner.example.com/hunts"}, io.BytesIO(b""))
    assert "--url https://scanner.example.com" in v2_cli._redirect_text(error, "http://scanner.example.com/hunts")


class _Clock:
    """A labelled fake monotonic clock: sleeping and a server's hold advance it."""

    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        assert seconds > 0, "never a zero or negative pause"
        self.now += seconds


def _waiting_engine(clock, *, holds):
    """A pending request behind a scripted engine (unit fixture). ``holds``: the engine keeps the
    long-poll open for the wait it was asked for; otherwise it answers at once (the worst case)."""
    asked = []

    def engine(method, path, payload=None, headers=None):
        assert method == "GET" and path.startswith(f"/hunts/{HUNT}/permission-requests/{REQUEST}?wait_seconds=")
        seconds = int(path.rsplit("=", 1)[1])
        asked.append(seconds)
        if holds:
            clock.now += seconds
        else:
            clock.now += 0.01
        return 200, _request()

    return engine, asked


@pytest.mark.parametrize("seconds", [8, 5, 7.63, 1, 0.4])
def test_wait_never_floods_the_engine_with_zero_second_polls(seconds):
    """L1: the time left was rounded down, so the last second sent ~80 wait_seconds=0 reads."""
    clock = _Clock()
    engine, asked = _waiting_engine(clock, holds=False)
    started = clock()
    current = approval.wait_for(engine, _request(), seconds, clock=clock, sleep=clock.sleep)
    assert current["status"] == "pending"
    assert 0 not in asked, f"a zero-second long-poll was sent: {asked}"
    assert len(asked) <= int(seconds) + 1, f"{len(asked)} reads in {seconds}s: {asked}"
    assert asked[0] == min(25, max(1, -(-seconds // 1))), "the first poll holds for the time left, rounded up"
    assert started + seconds <= clock() <= started + seconds + 0.05, "it ends at the deadline"


@pytest.mark.parametrize("seconds", [8, 7.63, 60])
def test_wait_against_an_engine_that_holds_asks_once_per_hold(seconds):
    clock = _Clock()
    engine, asked = _waiting_engine(clock, holds=True)
    approval.wait_for(engine, _request(), seconds, clock=clock, sleep=clock.sleep)
    assert asked == ([8] if seconds < 25 else [25, 25, 10])
    assert sum(asked) - seconds < 1, "at most the last second's rounding past the deadline"


def test_wait_for_no_time_reads_once():
    clock = _Clock()
    engine, asked = _waiting_engine(clock, holds=False)
    approval.wait_for(engine, _request(), 0, clock=clock, sleep=clock.sleep)
    assert asked == [0]


def test_hunt_permissions_wait_counts_its_requests_against_a_stub_engine():
    """L1 over real HTTP: the stub engine holds each long-poll for the wait it is asked for."""
    from tests.hunt_permission_stub import StubInstance

    with StubInstance() as stub:
        started = time.monotonic()
        code = v2_cli.main(["--api-url", stub.url, "hunt", "permissions", "wait", REQUEST,
                            "--hunt", HUNT, "--seconds", "2.5"])
        elapsed = time.monotonic() - started
    polls = [path for method, path, _ in stub.seen
             if method == "GET" and path.startswith(f"/hunts/{HUNT}/permission-requests/{REQUEST}?")]
    assert code == 0
    assert polls == [f"/hunts/{HUNT}/permission-requests/{REQUEST}?wait_seconds=3"], polls
    assert 2.5 <= elapsed < 6, elapsed


def test_permissions_show_with_arguments_in_the_wrong_order_prints_its_own_usage(capsys):
    """O3: the leftover argument was reported with the whole CLI's usage."""
    with pytest.raises(SystemExit) as exited:
        v2_cli.main(["--api-url", "http://127.0.0.1:8080", "hunt", "permissions", "show", HUNT, REQUEST])
    assert exited.value.code == 2
    err = capsys.readouterr().err
    assert "permissions show [-h] [--hunt HUNT] request_id" in err, err
    assert f"unrecognized arguments: {REQUEST}" in err
    assert "{hunt,approve,deny" not in err, "not the top-level usage"


def _second_request():
    return _request(id="eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", subject_digest="e" * 64,
                    title="Allow state-changing HTTP for this Hunt", created_at="2026-10-09T10:01:00Z")


class _PtyTerminal(approval.Terminal):
    """The real Terminal on a pseudo-terminal, with its output recorded (labelled double)."""

    def __init__(self):
        import pty
        self.master, slave = pty.openpty()
        self.text_out = io.StringIO()
        self.lock = threading.Lock()
        super().__init__(os.fdopen(slave, "r", closefd=True), self)

    def write(self, text):
        with self.lock:
            self.text_out.write(text)

    def flush(self):
        return None

    def require(self, what="it", *, person_runs=None, **_):
        return None

    @property
    def text(self):
        with self.lock:
            return self.text_out.getvalue()

    def wait_for(self, text, count=1, timeout=10.0):
        deadline = time.monotonic() + timeout
        while self.text.count(text) < count:
            assert time.monotonic() < deadline, f"never saw {text!r} x{count}: {self.text}"
            time.sleep(0.01)


def test_a_key_meant_for_a_request_that_ended_never_decides_the_next_one():
    """The switch race: request A ends elsewhere while its prompt waits and request B is shown at
    once. A key pressed for A (here: the moment B is announced) must not decide B; the switch is
    announced and B takes only a fresh key."""

    first, second = _request(), _second_request()
    state = {"first": "pending", "second": "pending", "lists": 0, "sleeps": 0}
    decisions = []

    def engine(method, path, payload=None, headers=None):
        if path.startswith(approval.FEED_PATH + "?"):
            return 404, {"detail": "Hunt not found"}  # an engine before the feed (2.10)
        if path.startswith(f"/hunts/{HUNT}/permission-requests?status=pending"):
            state["lists"] += 1
            return 200, {"requests": [first] if state["lists"] == 1 else
                         ([second] if state["second"] == "pending" else [])}
        if path == f"/hunts/{HUNT}/permission-requests/{first['id']}":
            state["first"] = "expired"  # it expires while its prompt waits
            return 200, {**first, "status": "expired"}
        if path.endswith("/decision"):
            decisions.append((path, payload["decision"]))
            state["second"] = "granted" if payload["decision"] == "allow" else "denied"
            return 200, {"request": {**second, "status": state["second"]}}
        raise AssertionError(path)

    def sleep(seconds):
        state["sleeps"] += 1
        if state["sleeps"] > 1:
            raise KeyboardInterrupt

    terminal = _PtyTerminal()

    def person():
        terminal.wait_for(f"now showing request {second['id']}")
        os.write(terminal.master, b"a")  # meant for the request that just ended
        terminal.wait_for("[q]uit: ", count=2)  # B's own prompt
        os.write(terminal.master, b"d")

    thread = threading.Thread(target=person, daemon=True)
    thread.start()
    assert approval.watch(engine, terminal, enterprise=False, origin="http://127.0.0.1:8080", hunt_id=HUNT,
                          poll_seconds=0.2, sleep=sleep) == 0
    thread.join(5)
    assert f"request {first['id']} ended (expired); now showing request {second['id']} (press a new key for it)" in terminal.text
    assert "(ignored keys pressed before this prompt was ready)" in terminal.text
    assert decisions == [(f"/hunts/{HUNT}/permission-requests/{second['id']}/decision", "deny")], decisions
    os.close(terminal.master)


def test_a_request_gone_with_its_hunt_ends_its_prompt():
    """A 404 while the prompt waits means the request ended with its Hunt; the prompt used to stay
    until the watch's deadline because every read error counted as still pending."""
    def engine(method, path, payload=None, headers=None):
        if "?status=pending" in path:
            return 200, {"requests": [_request()]}
        if path == f"/hunts/{HUNT}/permission-requests/{REQUEST}":
            return 404, {"detail": "Not Found"}
        raise AssertionError(path)

    class Waiting(Terminal):
        def key(self, prompt, choices, *, keep_waiting=None, **_):
            self.stdout.write(prompt)
            self.abandoned = keep_waiting is not None and not keep_waiting()
            return None if self.abandoned else "s"

    terminal = Waiting()
    assert approval.watch(engine, terminal, enterprise=False, origin="http://127.0.0.1:8080", hunt_id=HUNT,
                          sleep=_ctrl_c) == 0
    assert terminal.abandoned, "a 404 ends the prompt"
    assert f"{TITLE}: no longer there (it ended with its Hunt)" in terminal.text


def test_a_failed_read_that_is_not_a_404_keeps_the_prompt():
    def engine(method, path, payload=None, headers=None):
        if "?status=pending" in path:
            return 200, {"requests": [_request()]}
        return 503, {"detail": "unavailable"}

    class Waiting(Terminal):
        def key(self, prompt, choices, *, keep_waiting=None, **_):
            self.kept = keep_waiting()
            return "s"

    terminal = Waiting()
    approval.watch(engine, terminal, enterprise=False, origin="http://127.0.0.1:8080", hunt_id=HUNT, sleep=_ctrl_c)
    assert terminal.kept is True


def test_the_prompt_says_why_a_request_the_start_bounds_covered_is_asked_again():
    """R1: after a person revokes a grant, the start bounds stop granting what it covered; the
    prompt prints the server's reason so the person knows why they are asked again."""
    note = ("Asked again because grant g-1 (state-changing) was revoked at 2026-10-09T10:00:00+00:00 by "
            "alice@example.test. The Hunt's start bounds no longer allow this automatically (it would turn "
            "on allow_state_changing_http again); allowing it now is a new decision.")
    rendered = approval.render_request({**_request(), "auto_grant_withheld_note": note})
    assert f"    note:     {note}" in rendered.splitlines()
    assert "note:" not in approval.render_request(_request())


# --- the cross-Hunt feed (engine 2.11) ---------------------------------------------------------


OTHER_HUNT = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"


class FeedEngine:
    """An engine with GET /hunts/permission-requests (list/v1), scripted (unit fixture)."""

    def __init__(self, pending, *, page=2):
        self.pending, self.page, self.sent, self.stamp = list(pending), page, [], 0

    def __call__(self, method, path, payload=None, headers=None, *, timeout=None):
        self.sent.append((method, path, payload))
        if path.endswith("/decision"):
            request_id = path.split("/")[-2]
            self.pending = [item for item in self.pending if item["id"] != request_id]
            return 200, {"request": {**_request(id=request_id), "status": payload["decision"] + "ed"}}
        parsed = urllib.parse.urlsplit(path)
        assert method == "GET" and parsed.path == approval.FEED_PATH, path
        query = dict(urllib.parse.parse_qsl(parsed.query))
        assert query["status"] == "pending" and query["limit"] == str(approval.FEED_PAGE)
        since = int(query.get("since", "0"))
        rows = [item for item in self.pending if item["stamp"] >= since]
        start = int(query.get("cursor", "0"))
        chunk = rows[start:start + self.page]
        more = start + self.page < len(rows)
        self.stamp += 1
        return 200, {"items": [{k: v for k, v in item.items() if k != "stamp"} for item in chunk],
                     "has_more": more, "next_cursor": str(start + self.page) if more else None,
                     "total_kind": "none", "generated_at": str(self.stamp)}

    def reads(self):
        return [path for _m, path, _p in self.sent if not path.endswith("/decision")]


def _feed_request(index, stamp=0, hunt=HUNT):
    return {**_request(id=f"{index:08d}-aaaa-4aaa-8aaa-aaaaaaaaaaaa", hunt_id=hunt,
                       created_at=f"2026-10-09T10:{index:02d}:00Z"), "stamp": stamp}


def test_all_pending_reads_the_feed_page_by_page_and_never_lists_hunts():
    engine = FeedEngine([_feed_request(3, hunt=OTHER_HUNT), _feed_request(1), _feed_request(2)], page=2)
    listed = approval.list_pending(engine)
    assert [item["id"][:8] for item in listed] == ["00000001", "00000002", "00000003"]
    assert {item["hunt_id"] for item in listed} == {HUNT, OTHER_HUNT}
    reads = engine.reads()
    assert len(reads) == 2 and "cursor=2" in reads[1], reads
    assert not any(path.startswith("/hunts?") for path in reads), "no list of Hunts per status"


def test_watch_reads_one_feed_with_deltas_and_backs_off_while_nothing_arrives():
    engine = FeedEngine([_feed_request(1)], page=50)
    sleeps = []

    def sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) == 2:
            # Raised while the watch waits: it must come back on the next (delta) read.
            engine.pending.append(_feed_request(2, stamp=engine.stamp))
        if len(sleeps) == 7:
            raise KeyboardInterrupt

    terminal = Terminal(keys=["s", "s"])
    assert approval.watch(engine, terminal, enterprise=False, origin="http://127.0.0.1:8080", sleep=sleep) == 0
    reads = engine.reads()
    assert "since=" not in reads[0] and all("since=" in path for path in reads[1:]), reads
    assert len(reads) == 7, "one read per poll, whatever the number of open Hunts"
    assert terminal.text.count(TITLE) == 2
    # 3 s after a request was shown, then doubling while nothing new comes, up to 15 s.
    assert sleeps == [3.0, 6.0, 3.0, 6.0, 12.0, 15.0, 15.0], sleeps


def test_watch_falls_back_to_the_per_hunt_reads_on_an_engine_without_the_feed():
    sent = []

    def engine(method, path, payload=None, headers=None):
        sent.append(path)
        if path.startswith(approval.FEED_PATH):
            return 404, {"detail": "Hunt not found"}  # 2.10: /hunts/{hunt_id} took the path
        if path.startswith("/hunts?status="):
            return 200, {"hunts": [{"hunt_id": HUNT}] if "status=active" in path else [], "total": 1}
        return 200, {"requests": [_request()]}

    count = {"n": 0}

    def sleep(seconds):
        count["n"] += 1
        if count["n"] == 2:
            raise KeyboardInterrupt

    approval.watch(engine, Terminal(keys=["s"]), enterprise=False, origin="http://127.0.0.1:8080", sleep=sleep)
    assert [path for path in sent if path.startswith(approval.FEED_PATH)] == [sent[0]], "asked once, then never again"
    assert sum(path.startswith(f"/hunts/{HUNT}/permission-requests?status=pending") for path in sent) == 2


def test_a_feed_failure_after_it_answered_is_reported_not_taken_for_an_old_engine():
    feed = approval.PendingFeed(FeedEngine([_feed_request(1)]))
    assert len(feed.poll()) == 1
    feed.send = lambda *a, **k: (404, {"detail": "gone"})
    with pytest.raises(approval.ApprovalError, match="HTTP 404"):
        feed.poll()


def test_open_hunts_past_one_page_per_status_are_all_read():
    """An engine without the feed: a status with more than 200 Hunts was cut at the first page."""
    hunts = [f"{index:08d}-cccc-4ccc-8ccc-cccccccccccc" for index in range(450)]
    pages = []

    def engine(method, path, payload=None, headers=None):
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(path).query))
        if query.get("status") != "active":
            return 200, {"hunts": [], "total": 0}
        offset, limit = int(query["offset"]), int(query["limit"])
        pages.append(offset)
        return 200, {"hunts": [{"hunt_id": item} for item in hunts[offset:offset + limit]], "total": len(hunts)}

    assert approval._open_hunts(engine) == hunts
    assert pages == [0, 200, 400]

    def ignores_offset(method, path, payload=None, headers=None):
        pages.append(path)
        active = "status=active" in path
        return 200, {"hunts": [{"hunt_id": item} for item in hunts[:200]] if active else [], "total": 450 if active else 0}

    pages.clear()
    assert approval._open_hunts(ignores_offset) == hunts[:200]
    assert sum("status=active" in path for path in pages) == 2, "a page with nothing new ends the status"


def test_a_request_named_without_its_hunt_is_found_through_the_feed():
    engine = FeedEngine([_feed_request(1, hunt=OTHER_HUNT)])
    wanted = _feed_request(1)["id"]
    original = engine.__call__

    def with_reads(method, path, payload=None, headers=None, **kw):
        if path == f"/hunts/{OTHER_HUNT}/permission-requests/{wanted}":
            engine.sent.append((method, path, payload))
            return 200, _request(id=wanted, hunt_id=OTHER_HUNT)
        return original(method, path, payload, headers, **kw)

    found = approval.find_request(with_reads, wanted)
    assert found["hunt_id"] == OTHER_HUNT
    assert not any(path.startswith("/hunts?") for _m, path, _p in engine.sent), "no scan of every open Hunt"


@pytest.mark.parametrize("state", ["granted", "pending", "failed", "expired"])
def test_sso_handoff_waits_for_exact_gateway_confirmation(state):
    terminal = Terminal("")
    calls = []
    def send(method, path, payload):
        calls.append((method, path, payload))
        return 200, {"schema_version": "shakerscan-approval-status/v1", "state": state}
    stepup = approval.StepUp(send, ORIGIN, terminal, account="sso:employee", method="sso")
    challenge = {
        "approval_id": "apv_test", "set_digest": "d" * 64, "methods": ["sso"],
        "sso": {"authorize_url": ORIGIN + "/_enterprise/approvals/browser/" + "a" * 43},
    }
    if state == "granted":
        assert stepup.prove(challenge) == {"method": "sso"}
    else:
        with pytest.raises(approval.ApprovalError, match="not confirmed"):
            stepup.prove(challenge)
    assert len(calls) == 1
    assert calls[0][1] == "/_enterprise/approvals/sso/status"
    assert calls[0][2]["set_digest"] == challenge["set_digest"]
    assert calls[0][2]["approval_id"] == challenge["approval_id"]
    assert "review the exact decision" in terminal.text
    assert f"Approval digest: {challenge['set_digest']}" in terminal.text


@pytest.mark.parametrize("url", [
    "https://evil.example/_enterprise/approvals/browser/" + "a" * 43,
    ORIGIN + "/_enterprise/approvals/browser/" + "a" * 43 + "?redirect=evil",
    ORIGIN + "/_enterprise/approvals/browser/../login",
    "https://user:password@scanner.example.com/_enterprise/approvals/browser/" + "a" * 43,
    ORIGIN + "/_enterprise/approvals/browser/" + "a" * 43 + "#fragment",
])
def test_sso_handoff_never_opens_an_unbound_url(url):
    def send(*args):
        pytest.fail("an unbound handoff must make no request")
    terminal = Terminal()
    stepup = approval.StepUp(send, ORIGIN, terminal, account="sso:employee")
    with pytest.raises(approval.ApprovalError, match="not on this gateway"):
        stepup.prove({"methods": ["sso"], "sso": {"authorize_url": url}})
    assert terminal.text == ""


def test_enterprise_default_approves_directly_without_stepup_when_oob_is_off():
    """When an Enterprise gateway has hunt_out_of_band_approvals=False (the default),
    `shakerscan approve` confirms in the terminal and posts directly to the token-authenticated
    decision route instead of demanding MFA/TOTP step-up enrollment."""
    seen = []

    def send(method, path, body=None):
        seen.append((method, path, body))
        if method == "GET" and path == "/hunts/contract":
            return 200, {"schema_version": "hunt-start/v2", "hunt_out_of_band_approvals": False}
        if method == "POST" and path.endswith("/decision"):
            return 200, {"request": {"id": REQUEST, "status": "granted", "decided_by": "m4"}}
        pytest.fail(f"Unexpected request: {method} {path}")

    req = {
        "id": REQUEST,
        "hunt_id": HUNT,
        "kind": "capability.enable",
        "title": "Allow http.request",
        "subject_digest": "a" * 64,
        "status": "pending",
    }
    terminal = Terminal("y")
    rc = approval.decide(send, terminal, [req], "allow", enterprise=True, origin=ORIGIN)
    assert rc == 0
    assert any(m == "POST" and p == f"/hunts/{HUNT}/permission-requests/{REQUEST}/decision" for m, p, _ in seen)
    assert not any("/_enterprise/approvals" in p for _, p, _ in seen)
    assert "granted: Allow http.request (by m4, token confirmation)" in terminal.text
