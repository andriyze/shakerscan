"""The engine routes that record a person's decision, and the command the person runs for each.

An AI agent never makes a person's decision: it asks, a person decides, and the agent reads the
outcome. ``shakerscan api`` (api_cli.py) reads this list. Inside an agent that ``shakerscan agent``
launched (SHAKERSCAN_AGENT_NAME is set, the signal hunt_approve.person_at_terminal uses), and
anywhere stdin and stdout are not both a terminal (an agent started without the launcher runs it
from a shell tool; a person's own script opts out with SHAKERSCAN_PERSON_SCRIPT=1), it refuses
every request listed here before anything is sent, and prints the one command the person runs in
their own terminal instead, and how the agent reads the outcome afterwards.

What this is and is not:

- On an open-source engine without authentication this is a guard rail for an agent that follows
  its kit, not a security boundary: any process on the host can call the API directly (curl, its
  own HTTP client), and an agent that unsets the variable or sets the script opt-out is not
  stopped here.
- ShakerScan Enterprise enforces person decisions on the server: its gateway refuses them from a
  service token unless the person proves the decision with their own security key.

The list is the engine's own person-only decisions: every route that records an approval, an
authorization, a grant, an acceptance of risk, a reveal of a secret value or an operator setting,
and every route that changes or withdraws one of those (a revocation, a changed trust anchor, a
deleted exception): what a person decided stays decided until a person decides otherwise.
tests/test_person_decision_routes.py reads every method the engine serves on these resources, so a
new verb on one is classified there or fails.
A route whose body decides whether it is one (a finding's status, a target registered together
with its authorization) names that test in ``when``; a body that is not a JSON object counts as
the decision (fail closed).
"""

from __future__ import annotations

import json
import re
import shlex
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

#: The statuses and triage verdicts that dismiss a finding: a person's decision.
DISMISSING_STATUSES = frozenset({"false_positive", "accepted_risk"})
DISMISSING_VERDICTS = frozenset({"false_positive", "accepted_risk", "duplicate"})
# A path value used as one word of the person's command: an id or a plain name, never an option.
_WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,199}")


def _object(body: Any) -> Mapping[str, Any] | None:
    return body if isinstance(body, Mapping) else None


def _always(body: Any) -> bool:
    return True


def _dismisses_finding(body: Any) -> bool:
    payload = _object(body)
    if payload is None:
        return True
    return payload.get("status") in DISMISSING_STATUSES or payload.get("analyst_verdict") in DISMISSING_VERDICTS


def _dismisses_findings(body: Any) -> bool:
    payload = _object(body)
    return payload is None or payload.get("status") in DISMISSING_STATUSES


def _names(field: str) -> Callable[[Any], bool]:
    def asks(body: Any) -> bool:
        payload = _object(body)
        return payload is None or payload.get(field) is not None
    return asks


def _confirms(field: str) -> Callable[[Any], bool]:
    def asks(body: Any) -> bool:
        payload = _object(body)
        return payload is None or payload.get(field, False) is not False
    return asks


@dataclass(frozen=True)
class PersonRoute:
    """One route that records a person's decision.

    ``command``: the dedicated command the person runs, with ``{name}`` for the path's values;
    None, or a value that is not one plain word, names exactly the request through ``shakerscan
    api`` (person_decision.person_command), which the person runs in their own terminal.
    ``outcome``: how the agent reads the decision once the person made it."""

    method: str
    template: str
    summary: str
    outcome: str
    command: str | None = None
    when: Callable[[Any], bool] = _always

    @property
    def pattern(self) -> re.Pattern[str]:
        return re.compile("".join(
            f"(?P<{part[1:-1]}>[^/]+)" if part.startswith("{") else re.escape(part)
            for part in re.split(r"(\{[a-z_]+\})", self.template)
        ))


_READ_TARGET_AUTHORIZATION = "read GET /targets/{target_id}/authorization"
_READ_HUNT = "read the Hunt (shakerscan_hunt_get, or GET /hunts/{hunt_id})"
_READ_SECRETS = "read the secret's state with `shakerscan secrets list {target_id}` (never its value)"
_READ_PROPOSALS = "read GET /targets/{target_id}/instruction-proposals"
_READ_FINDING = "read GET /findings/{finding_id}"
_SETTINGS = "read GET {path}"

# Target-authorization grant routes: skipped automatically when Enterprise advertises
# target_authorization == "automatic" (or agent_guardrail_mode == "unrestricted").
# Revocation (DELETE /targets/{target_id}/authorization) stays guarded unless unrestricted.
TARGET_AUTH_ROUTES = frozenset({
    ("POST", "/targets/authorization/bulk"),
    ("POST", "/targets/{target_id}/authorization"),
    ("POST", "/targets"),
    ("POST", "/targets/hosts"),
})
TARGET_AUTH_TEMPLATES = frozenset(template for _, template in TARGET_AUTH_ROUTES)

ROUTES: tuple[PersonRoute, ...] = (
    # Target standing authorization (auto-skipped on Enterprise when target_authorization=automatic).
    PersonRoute("POST", "/targets/authorization/bulk", "bulk authorizing targets for active testing",
                "read GET /targets/inventory?authorization=authorized"),
    PersonRoute("POST", "/targets/{target_id}/authorization", "authorizing a target for active testing",
                _READ_TARGET_AUTHORIZATION),
    PersonRoute("DELETE", "/targets/{target_id}/authorization",
                "withdrawing a target's authorization for active testing", _READ_TARGET_AUTHORIZATION,
                command="shakerscan targets unauthorize {target_id}"),
    PersonRoute("POST", "/targets", "registering a target together with its authorization for active testing",
                "find the target with GET /targets/lookup?url=<url>, then read its authorization",
                when=_names("authorized_by")),
    PersonRoute("POST", "/targets/hosts", "registering a host together with its authorization for active testing",
                "find the target with GET /targets?limit=200, then read its authorization",
                when=_names("approved_by")),
    # Hard boundary 1: permanent data deletion & evidence retention sweep.
    PersonRoute("POST", "/data-deletion/execute", "permanently deleting records (a reviewed deletion preview)",
                "ask the person for the deletion receipt their command printed"),
    PersonRoute("POST", "/evidence/retention/sweep", "running an evidence retention sweep",
                "read GET /evidence/retention/executions"),
    # Hard boundary 2: revealing raw plaintext discovered secrets.
    PersonRoute("POST", "/targets/{target_id}/discovered-secrets/{secret_id}/reveal",
                "revealing a discovered secret's value (to the person, in their own terminal)", _READ_SECRETS,
                command="shakerscan secrets reveal {target_id} {secret_id}"),
    # Hard boundary 3: fleet worker membership & join tokens.
    PersonRoute("POST", "/fleet/join-tokens", "issuing a fleet join token", "read GET /fleet/nodes"),
    PersonRoute("DELETE", "/fleet/join-tokens/{token_id}", "revoking a fleet join token",
                "ask the person whether it was revoked"),
    PersonRoute("POST", "/fleet/nodes/{node_id}/revoke", "revoking a fleet node", "read GET /fleet/nodes"),
    # Hard boundary 4: global instance security/execution settings.
    PersonRoute("PUT", "/settings/ai", "changing the AI settings", _SETTINGS),
    PersonRoute("PUT", "/settings/automation", "changing the automation settings", _SETTINGS),
    PersonRoute("PUT", "/settings/scan-execution", "changing the scan execution settings", _SETTINGS),
)


def route_path(path: str) -> str:
    """The route a request path names: its query dropped, percent-escapes decoded, repeated and
    trailing slashes removed, so ``/findings//x/`` or ``/findings/x%2F`` is not a way around."""
    # Split by hand: urlsplit would read a path that starts with "//" as a host.
    route = urllib.parse.unquote(path.split("#", 1)[0].split("?", 1)[0])
    route = "/" + "/".join(part for part in route.split("/") if part)
    return route


def _payload(body: bytes | str | None) -> Any:
    if body is None or body == b"" or body == "":
        return None
    try:
        return json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return None


def match(method: str, path: str, body: bytes | str | None) -> tuple[PersonRoute, dict[str, str]] | None:
    """The person's decision this request records, with the path's values, or None."""
    method, route, payload = method.upper(), route_path(path), _payload(body)
    for entry in ROUTES:
        if entry.method != method:
            continue
        found = entry.pattern.fullmatch(route)
        if found and entry.when(payload):
            return entry, found.groupdict()
    return None


def dedicated_command(entry: PersonRoute, values: Mapping[str, str], body: bytes | str | None) -> str | None:
    """The person's dedicated command for this request, or None when it has none or a value is
    not one plain word (the request is then named through ``shakerscan api``)."""
    if entry.command is None:
        return None
    payload = _object(_payload(body)) or {}
    words = dict(values)
    if "{verb}" in entry.command:
        words["verb"] = "deny" if payload.get("decision") == "deny" else "approve"
    if "{body_target_id}" in entry.command:
        words["body_target_id"] = str(payload.get("target_id") or "")
    if "{body_reason}" in entry.command:
        reason = payload.get("reason")
        words["body_reason"] = reason if reason in DISMISSING_VERDICTS else ""
    if not all(_WORD.fullmatch(value) for value in words.values()):
        return None
    if "{body_note}" in entry.command:
        note = payload.get("note")
        if not isinstance(note, str) or not note.strip() or note.startswith("-"):
            return None
        words["body_note"] = shlex.quote(note)
    return entry.command.format(**words)


def refusal(method: str, path: str, body: bytes | str | None, *, api_url: str | None = None,
            no_terminal: bool = False) -> str | None:
    """One line for an agent that sent a person's decision: what the decision is, that nothing was
    sent, how to read the outcome, and last the person's command (nothing after it, so a copy of
    the line's end takes no punctuation into the command). None for any other request.
    ``no_terminal``: the caller carries no agent signal but is not a person's terminal either; the
    line says so, and where a person's own script finds its opt-out."""
    found = match(method, path, body)
    if found is None:
        return None
    entry, values = found
    try:
        import person_decision
    except ModuleNotFoundError:
        from scripts import person_decision
    raw = body.encode("utf-8") if isinstance(body, str) else body
    command = dedicated_command(entry, values, body)
    command = (person_decision.with_gateway(command, api_url) if command
               else person_decision.person_command(method.upper(), path, raw or None, gateway=api_url))
    outcome = entry.outcome.format(path=route_path(path), **values) if "{" in entry.outcome else entry.outcome
    why = ("this is not a person's terminal (stdin and stdout are not both terminals), and an agent never "
           "makes this decision (a person's own script: docs/agent-mcp-setup.md, \"A person's own scripts\")"
           if no_terminal else "an agent never makes this decision")
    return (f"person decision required: {entry.summary}. Nothing was sent: {why}. Ask the person to run the command below in their own terminal (not this agent's "
            f"shell), or to decide it in the browser; once they say it is done, {outcome}. "
            f"The person's command: {command}")
