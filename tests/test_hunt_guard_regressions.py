"""Offline regression checks for Hunt approval, dispatch, settlement and public receipts."""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
from unittest import IsolatedAsyncioTestCase, TestCase
from unittest.mock import AsyncMock, patch

import httpx

from api.capabilities import http, http_batch, inline
from api.hunt import request_verification
from api.scan.authorization import ActionAuthorityDecision, revalidate_action_authority
from hunt.capability_executor import CapabilityExecutionContext, CapabilityExecutor
from runtime.capability_registry import CAPABILITY_REGISTRY
from runtime.hunt_http_contract import HttpAuthorityWithdrawn, require_http_request_authority
from runtime.hunt_http_exchange import withholding_operation
from runtime.models import TargetBinding


ORIGIN = "https://app.example.test"
OTHER = ORIGIN + ":8443"
TARGET = TargetBinding(target_id="test", target_kind="web", canonical_host="app.example.test",
                       allowed_origins=(ORIGIN, OTHER), allowed_addresses=("192.0.2.1",))
ACTIVE = {"active_testing": True, "allow_state_changing_http": True, "allow_proxy_override_headers": True}
READ = {"method": "GET", "path": "/read"}
FORM = {"method": "POST", "path": "/form", "form_body": {"name": "sample"}, "form_prefetch": True}


class HuntDispatchTests(IsolatedAsyncioTestCase):
    def setUp(self):
        # No real transports, pacing state or backoff state.
        self.send = self.enterContext(patch.object(httpx.AsyncClient, "send", new_callable=AsyncMock))
        self.enterContext(patch.object(http.agent_tools.traffic_attribution, "is_stealth", return_value=False))
        self.enterContext(patch.object(http.origin_pace, "take", new_callable=AsyncMock))
        self.enterContext(patch.object(http.origin_pace, "origin_of", return_value=None))

    async def batch(self, values, *, cancelled=lambda: False, seed=None):
        async def run(cancel):
            return await http_batch.execute_concurrent_http_batch(
                ORIGIN, values, target=TARGET, policy=ACTIVE, cancelled=cancel)

        spec = CAPABILITY_REGISTRY.require("http.concurrent_batch")
        budget = http_batch.batch_budget_requirements(values)
        operation, _ = withholding_operation(spec.name, "test-action", run, seed)
        adapter = inline.HttpConcurrentBatchExecutionAdapter(
            specification=spec, operation=operation, requested_budget=budget, redacted_execution={})
        return await CapabilityExecutor().execute(
            CapabilityExecutionContext(spec, TARGET, budget, adapter_managed_cancellation=True),
            adapter, heartbeat=AsyncMock(), cancelled=cancelled)

    async def test_children_cancel_before_parent_polls(self):
        states = iter([False])
        result = await self.batch({"request": READ, "count": 2}, cancelled=lambda: next(states, True))
        self.assertEqual(result.status, "cancelled")
        self.assertFalse(result.execution_started)
        self.assertEqual(result.actual_budget["http_requests"], 0)
        self.send.assert_not_awaited()

    async def test_malformed_path_fails_before_any_peer_is_sent(self):
        with self.assertRaises(ValueError):
            await http_batch.execute_concurrent_http_batch(
                ORIGIN, {"requests": [FORM, {**READ, "path": "//outside.test"}]}, target=TARGET, policy=ACTIVE)
        self.send.assert_not_awaited()

    async def test_failed_child_does_not_erase_a_sibling_or_echo_exception_text(self):
        async def send(request, **kwargs):
            if request.url.path == "/fail":
                raise RuntimeError("private-marker")
            await asyncio.sleep(0)
            return httpx.Response(200, request=request)

        self.send.side_effect = send
        result = await self.batch({"requests": [READ, {**READ, "path": "/fail"}]})
        self.assertEqual(result.status, "partial")
        self.assertEqual(result.actual_budget["http_requests"], 2)
        self.assertEqual(result.observations[0]["completed_requests"], 2)
        self.assertEqual(result.observations[0]["results"][0]["status"], 200)
        self.assertNotIn("private-marker", json.dumps(result.observations))

    async def test_cancellation_preserves_inflight_write_and_drains_children(self):
        cancelled, drained = asyncio.Event(), asyncio.Event()

        async def send(request, **kwargs):
            cancelled.set()
            try:
                await asyncio.Event().wait()
            finally:
                drained.set()

        self.send.side_effect = send
        result = await asyncio.wait_for(self.batch(
            {"requests": [{"method": "POST", "path": "/write"}, READ], "synchronized": False},
            cancelled=cancelled.is_set), timeout=2)
        self.assertTrue(drained.is_set())
        self.assertEqual(result.status, "cancelled")
        self.assertTrue(result.execution_started)
        self.assertEqual(result.actual_budget["http_requests"], 1)
        self.assertEqual(result.actual_budget["state_changing_requests"], 1)

    async def test_cancellation_between_form_page_and_write_only_charges_page(self):
        cancelled = asyncio.Event()

        def send(request, **kwargs):
            cancelled.set()
            return httpx.Response(200, request=request)

        self.send.side_effect = send
        result = await self.batch({"requests": [FORM, READ], "synchronized": False}, cancelled=cancelled.is_set)
        self.assertEqual(result.status, "cancelled")
        self.assertEqual(result.actual_budget["http_requests"], 1)
        self.assertEqual(result.actual_budget["state_changing_requests"], 0)
        self.send.assert_awaited_once()
        self.assertEqual(self.send.await_args.args[0].method, "GET")

    async def test_hold_after_redirect_only_charges_first_dispatch(self):
        self.send.side_effect = lambda request, **kwargs: httpx.Response(
            302, request=request, headers={"Location": "/held"})
        with patch.object(http.origin_pace, "origin_of", return_value=ORIGIN), \
             patch.object(http.TARGET_BACKOFF, "wait_or_refuse", AsyncMock(side_effect=[0, 40])), \
             patch.object(http.TARGET_BACKOFF, "observe"):
            result = await self.batch({"requests": [
                {**READ, "follow_redirects": True}, {**READ, "origin": "https://outside.test"}]})
        self.assertEqual(result.status, "partial")
        self.assertEqual(result.actual_budget["http_requests"], 1)
        self.send.assert_awaited_once()

    async def test_redirect_form_and_preflight_refusal_settle_actual_dispatches(self):
        def send(request, **kwargs):
            if request.url.path == "/read":
                return httpx.Response(302, headers={"Location": "/done"}, request=request)
            return httpx.Response(200, content=b"ok", request=request)

        self.send.side_effect = send
        values = {"requests": [{**READ, "follow_redirects": True}, FORM,
                               {"method": "POST", "path": "/blocked", "origin": "https://other.test"}]}
        hold = http_batch.batch_budget_requirements(values)
        self.assertEqual(hold["http_requests"], 4 + http.MAX_REDIRECT_HOPS)
        self.assertEqual(hold["state_changing_requests"], 2)
        result = await self.batch(values)
        self.assertEqual(result.status, "partial")
        self.assertEqual(self.send.await_count, 4)
        self.assertEqual(result.actual_budget["http_requests"], 4)
        self.assertEqual(result.actual_budget["state_changing_requests"], 1)

    async def test_single_form_charges_prefetch_and_lost_write(self):
        def send(request, **kwargs):
            if request.method == "POST":
                raise httpx.ReadTimeout("no reply")
            return httpx.Response(200, content=b"ok", request=request)

        self.send.side_effect = send
        adapter = inline.HttpRequestExecutionAdapter(
            specification=CAPABILITY_REGISTRY.require("http.request"),
            operation=lambda: http.execute_bound_http_request(ORIGIN, FORM, target=TARGET, allow_write=True),
            requested_budget={"http_requests": 2, "state_changing_requests": 1}, redacted_execution={})
        result = await adapter.execute(heartbeat=AsyncMock(), cancelled=lambda: False)
        self.assertEqual(result.status, "failed")
        self.assertEqual(result.actual_budget, {"http_requests": 2, "state_changing_requests": 1})

    async def test_query_and_seeded_echo_stay_out_of_public_batch_result(self):
        self.send.side_effect = lambda request, **kwargs: httpx.Response(
            200, request=request, content=b"safe prefix held-value-012345 private-marker")
        result = await self.batch(
            {"request": {**READ, "path": "/read?q=private-marker"}, "count": 2},
            seed=AsyncMock(return_value=["held-value-012345"]))
        self.assertEqual(result.status, "success")
        shown = json.dumps(result.observations)
        self.assertNotIn("private-marker", shown)
        self.assertNotIn("held-value-012345", shown)
        self.assertIn("safe prefix [withheld:", shown)
        self.assertIn("withheld://hunt/test-action/", shown)
        self.assertNotIn("state_changing_requests", result.actual_budget)

    async def test_managed_headers_win_case_insensitively_on_the_wire(self):
        self.send.side_effect = lambda request, **kwargs: httpx.Response(200, request=request)
        result = await http.execute_bound_http_request(
            ORIGIN, {**READ, "headers": {"aUthorization": "caller", "X-Note": "kept"}}, target=TARGET,
            trusted_headers={"Authorization": "managed"}, allow_crafted_auth_headers=True)
        headers = self.send.await_args.args[0].headers
        self.assertEqual(headers.get_list("authorization"), ["managed"])
        self.assertEqual(headers.get("x-note"), "kept")
        self.assertEqual(result["headers_rejected"]["authorization"], "conflicts_with_managed_principal")

    async def test_credentials_stay_on_selected_origin_even_with_two_bound_services(self):
        self.send.side_effect = lambda request, **kwargs: httpx.Response(
            302, request=request, headers={"Location": OTHER + "/destination"})
        for headers in ({"Authorization": "Bearer sample"}, {"Cookie": "sid=sample"}, {"X-API-Key": "sample"}):
            with self.subTest(header=next(iter(headers))):
                self.send.reset_mock()
                result = await http.execute_bound_http_request(
                    ORIGIN, {**READ, "headers": headers, "follow_redirects": True}, target=TARGET,
                    allow_crafted_auth_headers=True, allow_bound_origin_redirects=True)
                self.assertEqual(result["redirect_chain"][0]["stopped"], "credential_destination")
                self.send.assert_awaited_once()


class HuntAuthorityTests(TestCase):
    def test_privileged_reads_recheck_expired_approval(self):
        now = datetime.now(timezone.utc)
        for name in ("X-Original-URL", "X-Forwarded-For", "Authorization", "X-Api-Key", "Accept"):
            decision = revalidate_action_authority(
                action={"capability_name": "http.request", "capability_input": {**READ, "headers": {name: "test"}}},
                target_binding=TARGET, scope_receipt_id="s", approval_receipt_id="a", now=now,
                scope_receipt={"id": "s", "allowed_hosts": [TARGET.canonical_host]},
                approval_receipt={"id": "a", "scope_receipt_id": "s", "expires_at": now - timedelta(seconds=1)})
            expected = ActionAuthorityDecision.ALLOWED if name == "Accept" else ActionAuthorityDecision.REJECTED_EXPIRED
            self.assertEqual(decision, expected, name)

    def test_overrides_require_write_authority_and_reservation(self):
        item = {**READ, "headers": {"X-Http-Method-Override": "POST"}}
        denied = {**ACTIVE, "allow_state_changing_http": False}
        with self.assertRaises(HttpAuthorityWithdrawn):
            require_http_request_authority(item, denied)
        with self.assertRaisesRegex(ValueError, "state_changing_requests"):
            require_http_request_authority(item, ACTIVE, requested_budget={"http_requests": 1, "active_actions": 1})
        self.assertTrue(require_http_request_authority(item, ACTIVE))
        self.assertTrue(request_verification.writes(item))
        self.assertIsNotNone(request_verification.admission_refusal({**item, "check": "cors"}, denied))
        self.assertEqual(http_batch.batch_budget_requirements({"request": item, "count": 2})["state_changing_requests"], 2)
        self.assertFalse(require_http_request_authority({**READ, "headers": {"X-Http-Method": "HEAD"}}, denied))

    def test_verification_refuses_mixed_case_managed_header_conflicts(self):
        for key in ("aUthorization", "COOKIE", "x-Api-key"):
            with self.assertRaisesRegex(request_verification.RequestVerificationRefused, "conflicts_with_managed"):
                request_verification.build_request(
                    {**READ, "headers": {key: "caller"}}, base_url=ORIGIN,
                    headers={"X-API-Key": "managed"}, action_id="test", allow_crafted_auth_headers=True)
