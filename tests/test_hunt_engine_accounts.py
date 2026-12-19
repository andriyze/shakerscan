"""Accounts the engine makes itself: sign-up, sign-in, the app used as each login, two compared."""
from __future__ import annotations

import asyncio
import json

import pytest

from api.hunt import engine_accounts as ea
from api.hunt import server_sweep
from api.hunt.server_sweep import Sweep


@pytest.fixture(autouse=True)
def _unpaced(monkeypatch):
    from api.hunt import budget_pace
    monkeypatch.setattr(budget_pace, "wire_requests_per_second", lambda: 100_000)
    monkeypatch.setattr(server_sweep, "DEFAULT_CREDENTIAL_PACE_SECONDS", 0)


def test_signup_routes_bodies_values_and_tokens():
    items = [{"endpoint": "POST /api/Users", "params": []},
             {"endpoint": "POST /account/register", "params": ["email", "pass", "pass_confirm"]},
             {"endpoint": "POST /api/feedback", "params": ["comment"]},
             {"endpoint": "POST /settings", "params": ["new_password", "repeat_password"]}]
    assert [path for path, _ in ea.signup_routes(items)] == ["/account/register", "/settings", "/api/Users"]
    account = {"email": "a@example.invalid", "username": "a1", "name": "A", "password": "Ss-x9!"}
    assert ea.signup_body(["email", "pass", "pass_confirm"], account) == {
        "email": "a@example.invalid", "pass": "Ss-x9!", "pass_confirm": "Ss-x9!"}
    assert set(ea.signup_body([], account)) >= {"email", "username", "password", "passwordRepeat"}
    assert ea.field_value("ProductId", account, {"ProductId": "7"}) == 7
    assert ea.field_value("BasketId", account, {"bid": "6"}) == 6 and ea.field_value("UserId", account, {"id": "3"}) == 3
    # An id the account's own answers never named is never guessed (1 is often another user's).
    assert ea.field_value("basket_id", account, {"bid": "6"}) == 6
    for name in ("ProductId", "AddressId", "order_id", "cardId"):
        assert ea.field_value(name, account, {"bid": "6"}) is None, name
    assert ea.field_value("UserId", account, {}) is None
    assert "roleId" not in ea.signup_body(["email", "password", "roleId"], account)
    assert ea.field_value("quantity", account) == 1 and ea.field_value("imageUrl", account).startswith("https://")
    response = {"body_sample": '{"authentication":{"token":"[withheld:2]","bid":6,"umail":"a@x"}}',
                "withheld_values": [{"marker": "[withheld:1]", "ref": "withheld://hunt/x/1"},
                                    {"marker": "[withheld:2]", "ref": "withheld://hunt/x/2"}]}
    assert ea.token_ref(response) == "withheld://hunt/x/2"
    assert ea.own_refs(response) == {"bid": "6"}
    assert ea.own_id("/rest/basket/{id}", {"bid": "6"}) == "6"
    assert ea.own_id("/api/Users/{id}", {"id": "22"}) == "22"
    assert ea.concrete_for("/rest/basket/{id}/items/{itemId}", {"bid": "6"}) == "/rest/basket/6/items/6"
    assert ea.feature_writes([{"endpoint": "POST /api/BasketItems", "params": ["ProductId", "quantity"]},
                              {"endpoint": "DELETE /api/BasketItems/{id}", "params": ["x"]},
                              {"endpoint": "POST /rest/user/reset-password", "params": ["new"]},
                              {"endpoint": "POST /api/Feedbacks", "params": []}]) == [
        ("POST", "/api/BasketItems", ["ProductId", "quantity"])]


class _Shop:
    """A shop with self-registration, a JSON sign-in answering a token, and baskets."""

    def __init__(self):
        self.calls = []
        self.users = {}
        self.candidates = []

    async def call(self, capability, values, key):
        self.calls.append((capability, json.loads(json.dumps(values)), key))
        if capability != "http.request":
            return {"action_id": f"a{len(self.calls)}", "action_result": {"status": "success", "observations": []}}
        method, path = values["method"], values["path"]
        body = values.get("json_body") or {}
        if (method, path) == ("POST", "/api/Users"):
            if "json_body" not in values:
                return self._answer(415, "")
            self.users[body["email"]] = (len(self.users) + 1, body["password"])
            return self._answer(201, json.dumps({"status": "success", "data": {"id": len(self.users)}}))
        if (method, path) == ("POST", "/rest/user/login"):
            uid, password = self.users.get(body.get("email"), (None, None))
            if uid is None or body.get("password") != password:
                return self._answer(401, "Invalid email or password.")
            n = len([c for c in self.calls if c[1].get("path") == "/rest/user/login"])
            return self._answer(200, json.dumps({"authentication": {"token": f"[withheld:{n}]", "bid": 10 + uid}}),
                                withheld=[{"marker": f"[withheld:{n}]", "ref": f"withheld://hunt/{uid}/{n}"}])
        if values.get("request_bindings") or path.startswith("/rest/user/login"):
            return self._answer(200, '{"data":[]}')
        if path == "/rest/user/login" or path.startswith("/rest/basket"):
            return self._answer(401, "")
        return self._answer(200, "{}")

    @staticmethod
    def _answer(status, body, withheld=None):
        response = {"status": status, "body_sample": body, "html": {}}
        if withheld:
            response["withheld_values"] = withheld
        return {"action_id": f"r{status}", "action_result": {"status": "success", "observations": [{"response": response}]}}

    async def create(self, values):
        self.candidates.append(values)
        return {"candidate": {"id": f"c{len(self.candidates)}"}}

    async def live(self):
        return True


def _run(allowed, writes=True, accounts=True):
    return {"id": "h1", "target_id": "t1", "target_kind": "web", "status": "active", "completed_at": None,
            "policy_json": json.dumps({"allowed_capabilities": allowed, "allow_state_changing_http": writes,
                                       "allow_account_creation": accounts,
                                       "active_testing": True, "approval_receipt_id": "r1"}),
            "context_pack": "{}"}


REPORT = {"open": [
    {"endpoint": "POST /api/Users", "untested": ["sqli"], "params": []},
    {"endpoint": "POST /rest/user/login", "untested": ["default_credentials"], "params": []},
    {"endpoint": "GET /rest/basket/{id}", "untested": ["object_authz"], "params": []},
    {"endpoint": "POST /api/BasketItems", "untested": ["sqli"], "params": ["ProductId", "BasketId", "quantity"]},
]}


def test_the_engine_signs_up_twice_signs_in_uses_the_app_as_each_and_compares_them():
    shop = _Shop()
    state = {}
    asyncio.run(Sweep(call=shop.call, create_candidate=shop.create, state=state, live=shop.live)
                .run(_run(["http.request", "authz.verify"]), REPORT))
    signups = [v for cap, v, _ in shop.calls if v.get("path") == "/api/Users" and v.get("method") == "POST"
               and "json_body" in v and "request_bindings" not in v]
    assert len(shop.users) == 2 and len(signups) == 2
    assert signups[0]["json_body"]["email"] != signups[1]["json_body"]["email"]
    logins = state["sweep_stats"]["engine_logins"]
    assert len(logins) == 2 and all(label.startswith("account") for label in logins)
    as_login = [v for cap, v, _ in shop.calls if cap == "http.request" and v.get("request_bindings")]
    baskets = sorted(v["path"] for v in as_login if v["path"].startswith("/rest/basket/"))
    assert baskets == ["/rest/basket/11", "/rest/basket/12"]  # each account reads its own basket
    items = [v for v in as_login if v["path"] == "/api/BasketItems"]
    assert len(items) == 2 and {v["json_body"]["BasketId"] for v in items} == {11, 12}
    assert all(v["json_body"]["quantity"] == 1 for v in items)
    # ProductId: no answer of the account named one, so it is left out (never a guessed 1).
    assert all("ProductId" not in v["json_body"] for v in items)
    assert all(entry.get("omitted") == ["ProductId"] for entry in state["engine_writes"])
    authz = [v for cap, v, _ in shop.calls if cap == "authz.verify" and v["mode"] == "object"]
    assert len(authz) == 1 and authz[0]["routes"] == ["/rest/basket/11"]
    assert authz[0]["primary_bindings"] != authz[0]["secondary_bindings"]
    # Each account's own basket, compared: the first's object, then the second's own as baseline.
    selected = [v for cap, v, _ in shop.calls if cap == "authz.verify" and v["mode"] == "selected_object"]
    assert [v["routes"] for v in selected] == [["/rest/basket/11", "/rest/basket/12"]]
    assert selected[0]["primary_bindings"] == authz[0]["primary_bindings"]
    assert not shop.candidates  # nothing observed crossing: no candidate
    assert all(b[0]["header"] == "Authorization" and b[0]["prefix"] == "Bearer "
               for b in (authz[0]["primary_bindings"], authz[0]["secondary_bindings"]))
    # The operator's clean-up list: each account (never its password) and each write it sent.
    made = state["engine_accounts"]
    assert [entry["signup_route"] for entry in made] == ["POST /api/Users"] * 2
    assert {entry["email"] for entry in made} == set(shop.users) and all("password" not in entry for entry in made)
    assert {entry["request"] for entry in state["engine_writes"]} == {"POST /api/BasketItems"}


def test_without_the_state_changing_permission_no_account_is_made():
    shop = _Shop()
    asyncio.run(Sweep(call=shop.call, create_candidate=shop.create, state={}, live=shop.live)
                .run(_run(["http.request", "authz.verify"], writes=False), REPORT))
    assert not shop.users and not any(v.get("request_bindings") for _, v, _ in shop.calls)


def test_an_accepted_default_pair_becomes_a_login_the_sweep_uses():
    class Admin(_Shop):
        async def call(self, capability, values, key):
            if capability == "http.request" and values.get("request_bindings") and \
                    values["request_bindings"][0].get("default_credential"):
                self.calls.append((capability, json.loads(json.dumps(values)), key))
                pair = values["request_bindings"][0]["default_credential"]
                if pair != "dc-01":
                    return {"action_id": f"x{pair}", "action_result": {"status": "success", "observations": [
                        {"response": {"status": 401, "body_sample": "", "login_attempt": {"verdict": "rejected"}}}]}}
                return {"action_id": "accepted", "action_result": {"status": "success", "observations": [{"response": {
                    "status": 200, "body_sample": '{"token":"[withheld:1]","user":{"id":1}}',
                    "withheld_values": [{"marker": "[withheld:1]", "ref": "withheld://hunt/accepted/1"}],
                    "login_attempt": {"verdict": "accepted"}}}]}}
            return await super().call(capability, values, key)

    admin = Admin()
    state = {}
    report = {"open": [{"endpoint": "POST /api/login", "untested": ["default_credentials"], "params": []},
                       {"endpoint": "GET /api/admin/users", "untested": ["function_authz"], "params": []}]}
    asyncio.run(Sweep(call=admin.call, create_candidate=admin.create, state=state, live=admin.live)
                .run(_run(["http.request"]), report))
    assert state["sweep_stats"]["engine_logins"] == ["default dc-01 (/api/login)"]
    reads = [v for cap, v, _ in admin.calls if v.get("path") == "/api/admin/users" and v.get("request_bindings")]
    assert reads and reads[0]["request_bindings"] == [
        {"withheld_ref": "withheld://hunt/accepted/1", "header": "Authorization", "prefix": "Bearer "}]


def test_writes_go_only_to_the_accounts_own_objects_and_never_touch_secrets_or_roles():
    assert ea.own_path("/api/BasketItems", {}) == "/api/BasketItems"
    assert ea.own_path("/rest/basket/{id}", {"bid": "6"}) == "/rest/basket/6"
    assert ea.own_path("/api/Products/{id}", {"bid": "6"}) is None  # not this account's object
    items = [{"endpoint": "PUT /api/users/{id}", "params": ["email", "password"]},
             {"endpoint": "PATCH /api/profile", "params": ["role"]},
             {"endpoint": "POST /api/Feedbacks", "params": ["comment", "rating"]}]
    assert ea.feature_writes(items) == [("POST", "/api/Feedbacks", ["comment", "rating"])]


def test_a_default_credential_login_reads_but_never_writes():
    class Admin(_Shop):
        async def call(self, capability, values, key):
            bindings = values.get("request_bindings") or []
            if capability == "http.request" and bindings and bindings[0].get("default_credential"):
                self.calls.append((capability, json.loads(json.dumps(values)), key))
                ok = bindings[0]["default_credential"] == "dc-01"
                return {"action_id": "acc" if ok else "rej", "action_result": {"status": "success", "observations": [{"response": {
                    "status": 200 if ok else 401, "body_sample": '{"token":"[withheld:1]"}' if ok else "",
                    "withheld_values": [{"marker": "[withheld:1]", "ref": "withheld://hunt/acc/1"}] if ok else [],
                    "login_attempt": {"verdict": "accepted" if ok else "rejected"}}}]}}
            return await super().call(capability, values, key)

    admin = Admin()
    report = {"open": [{"endpoint": "POST /api/login", "untested": ["default_credentials"], "params": []},
                       {"endpoint": "POST /api/Feedbacks", "untested": ["sqli"], "params": ["comment"]},
                       {"endpoint": "GET /api/admin/users", "untested": ["function_authz"], "params": []}]}
    asyncio.run(Sweep(call=admin.call, create_candidate=admin.create, state={}, live=admin.live)
                .run(_run(["http.request"]), report))
    as_admin = [v for _, v, _ in admin.calls if v.get("request_bindings") and
                v["request_bindings"][0].get("withheld_ref") == "withheld://hunt/acc/1"]
    assert as_admin and all(v["method"] == "GET" for v in as_admin)


def test_accounts_are_made_only_with_the_operators_explicit_account_creation_permission():
    shop = _Shop()
    state = {}
    asyncio.run(Sweep(call=shop.call, create_candidate=shop.create, state=state, live=shop.live)
                .run(_run(["http.request", "authz.verify"], accounts=False), REPORT))
    assert not shop.users and "engine_accounts" not in state and "engine_writes" not in state


def test_the_debrief_lists_what_the_engine_made_on_the_target():
    from api.hunt.coverage_map import build_coverage, debrief_coverage
    discovery = {"engine_accounts": [{"label": "account a (/api/Users)", "signup_route": "POST /api/Users",
                                      "email": "shakerscan-x@example.invalid", "username": "shakerscanx"}],
                 "engine_writes": [{"login": "account a (/api/Users)", "request": "POST /api/BasketItems",
                                    "fields": ["ProductId"]}]}
    report = build_coverage(actions=[], endpoints=[], discovery=discovery)
    debrief = debrief_coverage(report, forced=False, reason=None)
    assert debrief["discovery"]["engine_accounts"] == discovery["engine_accounts"]
    assert debrief["discovery"]["engine_writes"] == discovery["engine_writes"]


@pytest.mark.parametrize("answer, accounts", [("pending", 0), ("unavailable", 0), ("granted", 2)])
def test_without_the_flag_the_engine_asks_and_makes_accounts_only_when_granted(answer, accounts):
    asked = []

    async def ask(flag, routes):
        asked.append((flag, list(routes)))
        return answer

    shop = _Shop()
    state = {}
    asyncio.run(Sweep(call=shop.call, create_candidate=shop.create, state=state, live=shop.live,
                      request_permission=ask).run(_run(["http.request"], accounts=False), REPORT))
    assert asked == [("account-creation", ["/api/Users"])]
    assert len(shop.users) == accounts
    assert ("engine_accounts" in state) == bool(accounts)


def test_a_users_collection_seen_only_as_a_read_is_tried_as_a_sign_up():
    assert [path for path, _ in ea.signup_routes([{"endpoint": "GET /api/Users", "params": []},
                                                  {"endpoint": "GET /api/Products", "params": []}])] == ["/api/Users"]


def test_an_id_the_sign_in_names_and_a_mapped_collection_route_give_the_object_route_to_compare():
    """A signed-out crawl never maps ``/rest/basket/{id}``; the collection route and the account's
    own ``bid`` imply it."""
    assert ea.derived_object_routes(
        [{"endpoint": "GET /rest/basket"}, {"endpoint": "GET /api/Products"}, {"endpoint": "GET /api/Users"},
         {"endpoint": "POST /rest/basket"}], {"bid": "6", "id": "3"}) == ["/rest/basket/{id}"]
    # Nothing is derived without an id of that collection's name, nor repeated when mapped.
    assert ea.derived_object_routes([{"endpoint": "GET /api/Products"}], {"bid": "6"}) == []
    assert ea.derived_object_routes([{"endpoint": "GET /rest/basket"}, {"endpoint": "GET /rest/basket/{id}"}],
                                    {"bid": "6"}) == []
    shop = _Shop()
    report = {"open": [item if item["endpoint"] != "GET /rest/basket/{id}" else {**item, "endpoint": "GET /rest/basket"}
                       for item in REPORT["open"]]}
    asyncio.run(Sweep(call=shop.call, create_candidate=shop.create, state={}, live=shop.live)
                .run(_run(["http.request", "authz.verify"]), report))
    authz = [v for cap, v, _ in shop.calls if cap == "authz.verify" and v["mode"] == "object"]
    assert len(authz) == 1 and authz[0]["routes"] == ["/rest/basket/11"]


def test_an_own_object_another_engine_account_reads_is_an_unverified_bola_candidate():
    """Signed in as two accounts, the second reads the first's basket unchanged: the selected-object
    comparison observes the crossing, and the sweep records it as a bola candidate it never verifies
    (whether the second account is entitled is not established)."""
    class _Crossing(_Shop):
        async def call(self, capability, values, key):
            if capability == "authz.verify" and values.get("mode") == "selected_object":
                self.calls.append((capability, json.loads(json.dumps(values)), key))
                return {"action_id": "11111111-1111-4111-8111-111111111111", "action_result": {
                    "status": "success", "observations": [{
                        "kind": "authz_differential", "mode": "selected_object", "proof_state": "inconclusive",
                        "cross_access_observed": True,
                        "reason": "selected_object_cross_access_observed_entitlement_unproven"}]}}
            return await super().call(capability, values, key)

    shop = _Crossing()
    asyncio.run(Sweep(call=shop.call, create_candidate=shop.create, state={}, live=shop.live)
                .run(_run(["http.request", "authz.verify"]), REPORT))
    bola = [c for c in shop.candidates if c["family"] == "bola"]
    assert len(bola) == 1
    assert bola[0]["locus"] == {"method": "GET", "path": "/rest/basket/11"}
    assert bola[0]["evidence_refs"] == ["action:11111111-1111-4111-8111-111111111111"]
    assert "not established" in bola[0]["claim"]
    assert not [cap for cap, v, _ in shop.calls if cap == "candidate.verify"]


def test_a_sign_in_outside_an_api_prefix_is_a_login_the_engine_signs_in_with():
    """VAmPI's /users/v1/login: the sweep recorded JSON logins only under /api-style prefixes, so
    the engine registered an account and then had no route to sign in with."""
    alias = {"/users/v1/register": "/api/Users", "/users/v1/login": "/rest/user/login"}

    class UsersShop(_Shop):
        async def call(self, capability, values, key):
            if capability == "http.request" and values.get("path") in alias:
                values = {**values, "path": alias[values["path"]]}
            return await super().call(capability, values, key)

    shop = UsersShop()
    report = {"open": [
        {"endpoint": "POST /users/v1/register", "untested": ["sqli"], "params": []},
        {"endpoint": "POST /users/v1/login", "untested": ["default_credentials"], "params": []},
        {"endpoint": "GET /rest/basket/{id}", "untested": ["object_authz"], "params": []},
    ]}
    state = {}
    asyncio.run(Sweep(call=shop.call, create_candidate=shop.create, state=state, live=shop.live)
                .run(_run(["http.request", "authz.verify"]), report))
    assert len(shop.users) == 2
    assert len(state["sweep_stats"]["engine_logins"]) == 2


def test_a_validation_answer_names_the_fields_a_sign_up_still_needs():
    spring = ("{\"message\":\"Validation failed\",\"details\":\"BeanPropertyBindingResult: 1 errors\\n"
              "Field error in object 'signUpForm' on field 'number': rejected value [null]\"}")
    assert ea.named_fields({"status": 400, "body_sample": spring}) == ["number"]
    express = '{"errors":[{"msg":"Invalid value","param":"phone"},{"msg":"Required","path":"terms"}]}'
    assert ea.named_fields({"status": 422, "body_sample": express}) == ["phone", "terms"]
    fastapi = '{"detail":[{"loc":["body","mobile"],"msg":"field required"}]}'
    assert ea.named_fields({"status": 422, "body_sample": fastapi}) == ["mobile"]
    assert ea.named_fields({"status": 500, "body_sample": spring}) == []
    account = ea.new_account()
    assert ea.signup_value("number", account) == account["phone"]
    assert account["phone"].isdigit() and len(account["phone"]) == 10
    # Outside a registration, "number" is still a count.
    assert ea.field_value("number", account) == 1


class _PhoneSignUp(_Shop):
    """crAPI's shape: registration and sign-in seen only as GET routes (each answers 405), and a
    registration that refuses a body without a phone number, naming the field."""

    async def call(self, capability, values, key):
        if capability == "http.request":
            method, path = values["method"], values["path"]
            body = values.get("json_body") or {}
            if (method, path) == ("GET", "/identity/api/auth/signup") or (method, path) == ("GET", "/identity/api/auth/login"):
                return self._answer(405, "")
            if (method, path) == ("POST", "/identity/api/auth/signup"):
                if "json_body" not in values:
                    return self._answer(415, "")
                if not str(body.get("number") or "").isdigit():
                    return self._answer(400, "{\"message\":\"Validation failed\",\"details\":\"Field error in "
                                             "object 'signUpForm' on field 'number': rejected value [null]\"}")
                self.users[body["email"]] = (len(self.users) + 1, body["password"])
                return self._answer(200, '{"message":"User registered successfully!"}')
            if (method, path) == ("POST", "/identity/api/auth/login"):
                values = {**values, "path": "/rest/user/login"}
        return await super().call(capability, values, key)


def test_a_sign_up_that_names_a_missing_field_is_retried_with_it():
    shop = _PhoneSignUp()
    state = {}
    report = {"open": [
        {"endpoint": "GET /identity/api/auth/signup", "untested": ["review"], "params": []},
        {"endpoint": "GET /identity/api/auth/login", "untested": ["review"], "params": []},
    ]}
    asyncio.run(Sweep(call=shop.call, create_candidate=shop.create, state=state, live=shop.live)
                .run(_run(["http.request", "authz.verify"]), report))
    assert len(shop.users) == 2
    assert len(state["sweep_stats"]["engine_logins"]) == 2


class _CrashingLogin(_Shop):
    """Juice Shop's shape: the sign-in route answers a GET with 500 (its handler reads a body)."""

    async def call(self, capability, values, key):
        if capability == "http.request" and (values["method"], values["path"]) == ("GET", "/rest/user/login") \
                and not values.get("request_bindings"):
            return self._answer(500, "TypeError: Cannot read properties of undefined (reading 'email')")
        return await super().call(capability, values, key)


def test_a_sign_in_route_that_answers_get_with_500_is_a_login_the_engine_signs_in_with():
    shop = _CrashingLogin()
    state = {}
    report = {"open": [
        {"endpoint": "POST /api/Users", "untested": ["sqli"], "params": []},
        {"endpoint": "GET /api/Products", "untested": ["review"], "params": []},
        {"endpoint": "GET /rest/user/login", "untested": ["review"], "params": []},
    ]}
    asyncio.run(Sweep(call=shop.call, create_candidate=shop.create, state=state, live=shop.live)
                .run(_run(["http.request", "authz.verify"]), report))
    assert len(shop.users) == 2
    assert len(state["sweep_stats"]["engine_logins"]) == 2


class _MaskedToken(_Shop):
    """A sign-in whose token reaches the sweep masked, with no withheld reference (Juice Shop's long
    token in the 2026-12 lab runs); a sign-in that asks to capture it gets it captured."""

    async def call(self, capability, values, key):
        if capability == "http.request" and (values["method"], values["path"]) == ("POST", "/rest/user/login"):
            result = await super().call(capability, values, key)
            response = result["action_result"]["observations"][0]["response"]
            if response["status"] == 200:
                body = json.loads(response["body_sample"])
                body["authentication"]["token"] = "***"
                response["body_sample"] = json.dumps(body)
                response.pop("withheld_values", None)
                if values.get("capture"):
                    result["action_id"] = f"77777777-7777-4777-8777-{len(self.calls):012d}"
            return result
        return await super().call(capability, values, key)


def test_a_sign_in_token_without_a_withheld_reference_is_captured_by_its_place_in_the_answer():
    shop = _MaskedToken()
    state = {}
    asyncio.run(Sweep(call=shop.call, create_candidate=shop.create, state=state, live=shop.live)
                .run(_run(["http.request", "authz.verify"]), REPORT))
    assert len(state["sweep_stats"]["engine_logins"]) == 2
    captures = [v["capture"] for cap, v, _ in shop.calls if v.get("path") == "/rest/user/login" and v.get("capture")]
    assert captures and all(c == [{"name": "token", "json_pointer": "/authentication/token"}] for c in captures)
    bearer = [b for cap, v, _ in shop.calls if cap == "http.request" for b in v.get("request_bindings") or ()
              if b.get("header") == "Authorization"]
    assert bearer and all(b.get("capture_name") == "token" and b.get("source_action_id") for b in bearer)
    assert ea.token_pointer({"body_sample": '{"data":{"jwt":"x"},"token":5}'}) == "/data/jwt"
    assert ea.token_pointer({"body_sample": "<html>"}) is None


class _SignedInWrite(_Shop):
    """A shop whose voucher check answers GET with 405 and refuses a signed-out caller; signed in, an
    empty body gets a Spring validation answer naming the field it needs."""

    async def call(self, capability, values, key):
        if capability == "http.request" and values.get("path") == "/api/voucher/validate":
            self.calls.append((capability, json.loads(json.dumps(values)), key))
            if values["method"] == "GET":
                return self._answer(405, "")
            if not values.get("request_bindings"):
                return self._answer(401, '{"message":"unauthorized"}')
            return self._answer(400, '{"message":"Validation failed","details":"Field error in object '
                                     "'voucherForm' on field 'voucher_code': rejected value [null]\"}")
        return await super().call(capability, values, key)


def test_a_write_that_refuses_a_signed_out_caller_is_mapped_and_checked_as_an_engine_account():
    shop = _SignedInWrite()
    state, recorded = {}, []
    report = {"open": [*REPORT["open"], {"endpoint": "GET /api/voucher/validate", "untested": ["review"], "params": []}]}

    async def record(found):
        recorded.extend(found)
        return len(found)

    sweep = Sweep(call=shop.call, create_candidate=shop.create, state=state, live=shop.live)
    asyncio.run(sweep.run(_run(["http.request", "request.verify", "authz.verify"]), report, record=record))
    posts = [v for cap, v, _ in shop.calls if cap == "http.request" and v.get("path") == "/api/voucher/validate"
             and v["method"] == "POST"]
    assert [bool(v.get("request_bindings")) for v in posts] == [False, True]
    assert 'POST /api/voucher/validate json:{"voucher_code":"1"}' in recorded
    queued = []
    sweep._queue_request_check = lambda values, **_: queued.append(values)
    sweep._request_checks([{"endpoint": "POST /api/voucher/validate", "untested": ["sqli"],
                            "params": ["voucher_code"]}], writes=True, slots=())
    assert queued and all(values["request_bindings"][0]["header"] == "Authorization" for values in queued)
    assert {values["parameter"] for values in queued} == {"voucher_code"}


def test_checks_sent_as_an_engine_account_touch_only_its_own_objects_and_never_a_destructive_route():
    """Lab run swa1-lc (2026-12-19): request checks on POST /rest/basket/{id}/checkout went 74 times as an
    engine account to basket 1, another user's. A write check as an engine account now goes only to
    the account's own object, and never to a destructive route."""
    shop = _Shop()
    sweep = Sweep(call=shop.call, create_candidate=shop.create, state={}, live=shop.live)
    asyncio.run(sweep.run(_run(["http.request", "authz.verify"]), REPORT))
    routes = ["/rest/basket/{id}/checkout", "/rest/basket/{id}/note", "/api/Notes/{id}", "/api/Feedbacks"]
    sweep.signed_in_only.update(routes)
    queued = []
    sweep._queue_request_check = lambda values, **_: queued.append(values)
    sweep._request_checks([{"endpoint": f"POST {route}", "untested": ["sqli"], "params": ["text"]} for route in routes],
                          writes=True, slots=())
    paths = {values["path"] for values in queued}
    assert paths == {"/rest/basket/11/note", "/api/Feedbacks"}
    assert all(values["request_bindings"][0]["header"] == "Authorization" for values in queued)
    # A planner's own login (not an account the engine made) keeps the route as mapped.
    planner = [{"withheld_ref": "withheld://hunt/p/1", "header": "Authorization", "prefix": "Bearer "}]
    assert sweep._engine_write_path({"request_bindings": planner}, "/api/Notes/{id}") == ""
