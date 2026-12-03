"""A Hunt answer withholds secret values, never the names that say where they are.

Two defects seen in a Hunt of a test application:

* A ``GET /api/v1/users/2`` answer showed a Stripe-format test key in clear while it withheld the
  password and MFA secret beside it. Earlier in the Hunt a form component's descriptor
  (``{"api_key": {"name": "api_key", ...}}``) had its ``name`` withheld as a secret, and so
  sealed: from then on every later echo of ``api_key`` was withheld as a found value, the JSON
  key included, before the key-name rule could read it, so the value under the key was shown.
  An OpenAPI security scheme's ``type``/``in``/``name`` were sealed the same way (``apiKey``,
  ``header``, ``X-API-Key``). And the masked views' provider formats knew ``sk_live_`` only.
* A sign-in page's outline showed its password field's *name* as a withheld marker: the name was
  masked on its own, and a found secret beginning with ``password`` matched it as a value cut at
  a text's edge. The saved login's ready sign-in request then posted the marker as the field
  name and the first sign-in answered 401. An unquoted ``type=password name=...`` also read as
  the secret label ``password name`` and withheld the name.

Every value here is a synthetic unit fixture; no test makes a network call.
"""
from __future__ import annotations

from pathlib import Path as _Path
import sys as _sys

for _root in (_Path(__file__).resolve().parents[1] / "api", _Path(__file__).resolve().parents[1] / "scanner"):
    if str(_root) not in _sys.path:
        _sys.path.append(str(_root))

import json

import httpx
import pytest

from http_experiment import response_summary
from hunt.saved_logins import login_request_for_form
from runtime.archive_body_masking import (
    WithheldValues, collecting_withheld_values, mask_body_text, names_a_secret,
)

ACTION = "00000000-0000-4000-8000-000000000301"
# Unit fixtures: synthetic secrets of the shapes the test application returned.
STRIPE_TEST = "sk_" + "test_" + "Fx7Qm2Lp9Rt4Vb8Nc3Kd6Hs1"  # 32 characters, test mode
RESTRICTED = "rk_" + "live_" + "Wq4Ze8Ty2Ui6Op0As5Df9Gh3"
OPAQUE_KEY = "Zq8xLm2Pw9Rt4Vb7Nc3Kd6Hs"  # no provider format: only its key name says it is one
MFA_SECRET = "JBSWY3DPEHPK3PXP"
PASSWORD = "Pw-fixture-81"


def _masked(text: str, *, found=(), sent=()) -> tuple[str, WithheldValues]:
    collector = WithheldValues(ACTION)
    collector.bind_known(found, found=True)
    collector.bind_known(sent)
    with collecting_withheld_values(collector):
        return mask_body_text(text), collector


def _user(key_value: str) -> str:
    return json.dumps({
        "id": 2, "username": "sam", "password": PASSWORD, "email": "sam@example.test",
        "role": "user", "balance": 500, "api_key": key_value, "mfa_secret": MFA_SECRET,
    })


# --- Defect 1: a found value that is also a key name never unmasks the value under it ----------

DESCRIPTOR_ANSWER = json.dumps({"template": {"api_key": {
    "name": "api_key", "display_name": "API Key", "type": "str", "value": "Tpl-fixture-key-77",
}}})


def test_the_original_case_seals_no_key_name_so_the_next_answer_shows_it():
    """A descriptor answer, then a user record, as the Hunt saw them: what the first answer
    showed withheld is sealed and found in the second."""
    first, collector = _masked(DESCRIPTOR_ANSWER)
    assert '"name": "api_key"' in first and "Tpl-fixture-key-77" not in first
    sealed = list(collector.shown_values(first).values())
    assert "api_key" not in sealed and sealed
    for value in (OPAQUE_KEY, STRIPE_TEST):
        second, _collector = _masked(_user(value), found=sealed)
        shown = json.loads(second)
        assert value not in second and PASSWORD not in second and MFA_SECRET not in second
        assert shown["api_key"].startswith("[withheld:")  # the key name is shown, its value not


@pytest.mark.parametrize("found", [["api_key"], ["api_key", "header", "string", "X-API-Key", "API Key"]])
@pytest.mark.parametrize("value", [OPAQUE_KEY, STRIPE_TEST])
def test_a_found_key_name_never_unmasks_the_value_under_that_key(found, value):
    masked, _collector = _masked(_user(value), found=found)
    assert value not in masked
    assert PASSWORD not in masked and MFA_SECRET not in masked
    # A found value stays withheld wherever it stands, a key name included.
    assert '"api_key"' not in masked


@pytest.mark.parametrize("weak", ["secretpassword", "admin_password", "SuperSecretToken", "changeme_secret"])
def test_a_found_weak_secret_shaped_like_a_key_name_is_still_withheld(weak):
    """A digit-free secret that also reads as a secret name (a default credential, a leaked
    ``.env`` value) stays withheld in every later answer."""
    later = json.dumps({"note": f"temporary login {weak} for the kiosk", "owner": weak,
                        "items": [weak], "api_key": OPAQUE_KEY})
    masked, _collector = _masked(later, found=[weak])
    assert weak not in masked and OPAQUE_KEY not in masked
    masked, _collector = _masked(f"user=kiosk\npassword_hint: {weak}\nmotd: {weak}\n", found=[weak])
    assert weak not in masked


@pytest.mark.parametrize("text", [
    "api_key: {value}\nregion: eu-west-1\n",           # YAML
    "API_KEY={value}\nDEBUG=false\n",                  # dotenv
    "GET /v1/charges?api_key={value}&limit=3",          # a query
    '<input type="hidden" name="api_key" value="{value}">',  # a hidden form field
    '[{{"name": "api_key", "value": "{value}"}}]',     # a descriptor
])
def test_a_found_key_name_never_unmasks_a_value_in_any_format(text):
    masked, _collector = _masked(text.format(value=OPAQUE_KEY), found=["api_key", "API_KEY"])
    assert OPAQUE_KEY not in masked


def test_found_values_that_are_secrets_are_still_withheld_wherever_echoed():
    masked, _collector = _masked(
        json.dumps({"note": f"reset to {PASSWORD} today", "pin": "Hunter2pass"}),
        found=[PASSWORD, "Hunter2pass"])
    assert PASSWORD not in masked and "Hunter2pass" not in masked


def test_names_a_secret():
    for name in ("api_key", "apiKey", "X-API-Key", "client_secret", "API Key", "password"):
        assert names_a_secret(name), name
    for value in ("Hunter2pass", OPAQUE_KEY, "header", "string", "sam", "api_key2"):
        assert not names_a_secret(value), value


@pytest.mark.parametrize("value", [STRIPE_TEST, RESTRICTED])
def test_a_provider_key_in_any_mode_is_withheld_under_any_key(value):
    masked, _collector = _masked(json.dumps({"billing": {"note": value, "plan": "pro"}}))
    assert value not in masked
    masked, _collector = _masked(f"see {value} for billing")
    assert value not in masked


def test_a_secret_scheme_shows_its_descriptive_fields_and_withholds_its_values():
    spec = json.dumps({
        "securityDefinitions": {"ApiKeyAuth": {
            "type": "apiKey", "in": "header", "name": "X-API-Key",
            "description": f"Admin key: {OPAQUE_KEY}"}},
        "definitions": {"Config": {"properties": {"redis_password": {
            "type": "string", "example": "Redis-fixture-77"}}}},
        "components": {"api_key": {"name": "api_key", "display_name": "API Key",
                                   "value": OPAQUE_KEY, "type": "Fixture9Type"}},
    })
    masked, collector = _masked(spec)
    shown = json.loads(masked)
    scheme = shown["securityDefinitions"]["ApiKeyAuth"]
    assert (scheme["type"], scheme["in"], scheme["name"]) == ("apiKey", "header", "X-API-Key")
    assert OPAQUE_KEY not in masked and "Redis-fixture-77" not in masked
    redis = shown["definitions"]["Config"]["properties"]["redis_password"]
    assert redis["type"] == "string" and redis["example"].startswith("[withheld:")
    component = shown["components"]["api_key"]
    assert (component["name"], component["display_name"]) == ("api_key", "API Key")
    # A descriptive field whose value is not a word (a digit in it) is withheld as before.
    assert component["type"].startswith("[withheld:")
    # Nothing descriptive was numbered, so nothing descriptive can be sealed and found later.
    assert not {"apiKey", "header", "X-API-Key", "string", "api_key", "API Key"} & set(collector.values)


def test_a_secret_scheme_in_yaml_shows_its_descriptive_fields():
    spec = ("securityDefinitions:\n  api_key:\n    type: apiKey\n    in: header\n    name: X-API-Key\n"
            f"    x-example: {OPAQUE_KEY}\n")
    masked, _collector = _masked(spec)
    assert "type: apiKey" in masked and "in: header" in masked and "name: X-API-Key" in masked
    assert OPAQUE_KEY not in masked


# --- Defect 2: a sign-in form's field names are shown as the page writes them ------------------

LOGIN_PAGE = (
    '<!DOCTYPE html><html><head><title>Sign in</title></head><body>'
    '<form class="sign-in" method="post" action="/hub/login">'
    '<label>Username\n<input name="username" autocomplete="username" autofocus></label>'
    '<label>Password\n<input name="password" type="password" autocomplete="current-password"></label>'
    '<button type="submit">Sign in</button></form></body></html>'
)
UNQUOTED_LOGIN_PAGE = (
    '<html><body><form method=post action=/hub/login><input type=text name=username>'
    '<input type=password name=password placeholder=Password required>'
    '<input type=password name=confirm value=Prefilled-fixture-9></form></body></html>'
)


def _summary(html: str, *, found=()) -> tuple[dict, WithheldValues]:
    collector = WithheldValues(ACTION)
    collector.bind_known(found, found=True)
    response = httpx.Response(200, headers={"content-type": "text/html; charset=utf-8"},
                              content=html.encode(), request=httpx.Request("GET", "http://app.test/hub/"))
    with collecting_withheld_values(collector):
        return response_summary(response, html.encode()), collector


@pytest.mark.parametrize("found", [[], ["Fz9password"], ["passwordQ7x"], ["Q7xusername"]])
def test_a_sign_in_form_shows_its_field_names_beside_found_secrets(found):
    summary, _collector = _summary(LOGIN_PAGE, found=found)
    (form,) = summary["html"]["forms"]
    assert [field["name"] for field in form["fields"]] == ["username", "password"]
    assert summary["html"]["text_sample"].split() == ["Username", "Password", "Sign", "in"]
    request = login_request_for_form(form, "00000000-0000-4000-8000-000000000302", "/hub/")
    assert set(request["form_body"]) == {"username", "password"}
    assert [item["body_pointer"] for item in request["request_bindings"]] == ["/username", "/password"]


def test_a_found_secret_echoed_whole_in_a_field_name_is_still_withheld():
    page = LOGIN_PAGE.replace('name="username"', f'name="{OPAQUE_KEY}"')
    summary, _collector = _summary(page, found=[OPAQUE_KEY])
    assert OPAQUE_KEY not in json.dumps(summary)


def test_an_unquoted_password_input_keeps_its_name_and_withholds_its_value():
    summary, _collector = _summary(UNQUOTED_LOGIN_PAGE)
    (form,) = summary["html"]["forms"]
    assert [field["name"] for field in form["fields"]] == ["username", "password", "confirm"]
    assert "Prefilled-fixture-9" not in json.dumps(summary)
    masked, _collector = _masked("<input type=password name=password>")
    assert masked == "<input type=password name=password>"


def test_no_saved_login_request_is_suggested_for_a_withheld_field_name():
    for name in ("[withheld:1]", "***"):
        form = {"fields": [{"name": "username", "type": "text"}, {"name": name, "type": "password"}],
                "action": "/hub/login"}
        assert login_request_for_form(form, "00000000-0000-4000-8000-000000000302", "/hub/") is None


def test_shadowed_values_stay_local_and_never_invalidate_collector_scrubbers():
    """Shadowed values from one body must not permanently pollute the collector or rebuild its
    known-value scrubbers on unrelated strings (e.g. HTML outline labels)."""
    collector = WithheldValues(ACTION)
    collector.bind_known(["api_key"], found=True)
    initial_scrubbers = collector.known_scrubbers()
    with collecting_withheld_values(collector):
        # Short value under a shadowed key is masked inside this body...
        masked_first = mask_body_text(json.dumps({"api_key": "yes"}))
        assert '"yes"' not in masked_first
        # ...but does not leak as a permanent substring scrubber into later calls,
        # and the collector's scrubbers stay cached across calls.
        assert mask_body_text("yesterday", edges=False) == "yesterday"
        assert collector.known_scrubbers() is initial_scrubbers
