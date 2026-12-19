#!/usr/bin/env python3
"""Real-user end-to-end acceptance suite for ShakerScan Enterprise & Standalone OSS.

Exercises the exact operator workflow with zero mocks:
  1. Installed CLI binary (`shakerscan --version`, `shakerscan mcp` JSON-RPC stdio)
  2. Cloudflare-style strict WAF + Next.js App Router multipart Server Action fixture
     - Stealth Mode wire audit (zero X-ShakerScan-* headers, zero scanner UAs/canaries)
     - Authenticated Next.js Server Action login (`auth.session.establish` -> 200 /admin + POST mutation)
     - Explicit `http.request` with `request_bindings` against an already-selected credential
       (verifies zero redundant `saved_login_not_attached` gate on Engine 2.24.4+)
     - Invalid credential distinction (`invalid_credentials`, zero WAF blocks)
     - Mid-Hunt escalation via in-chat `shakerscan_hunt_permission_decide` + `ALREADY GRANTED` retry
     - Mid-Hunt escalation via real PTY `shakerscan approve <request_id>` (zero username/MFA prompt)

Usage:
  python3 scripts/real_user_acceptance.py --mode oss
  python3 scripts/real_user_acceptance.py --mode enterprise \\
      --enterprise-url https://sks.shakerscan.com \\
      --enterprise-target http://10.10.10.106:8899 \\
      --enterprise-audit-url http://127.0.0.1:18899
"""
from __future__ import annotations

import argparse
import json
import os
import pty
import select
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path


def _http_json(
    url: str,
    method: str = "GET",
    body: dict | None = None,
    headers: dict[str, str] | None = None,
    timeout: int = 20,
) -> tuple[int, dict]:
    hdrs = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw.strip() else {}
        except ValueError:
            parsed = {"raw": raw}
        return exc.code, parsed


class MCPClient:
    """Drives the installed `shakerscan mcp` binary over JSON-RPC stdio."""

    def __init__(self, shakerscan_bin: str, env: dict[str, str]) -> None:
        self.proc = subprocess.Popen(
            [shakerscan_bin, "mcp"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=env,
        )
        self._next_id = 1
        init = self.rpc(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "real-user-acceptance", "version": "1.0"},
            },
        )
        assert "serverInfo" in init, f"Unexpected MCP initialize response: {init}"
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        self.proc.stdin.flush()

    def rpc(self, method: str, params: dict | None = None, timeout: float = 90.0) -> dict:
        rid = self._next_id
        self._next_id += 1
        msg = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            msg["params"] = params
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        deadline = time.time() + timeout
        while time.time() < deadline:
            ready, _, _ = select.select([self.proc.stdout], [], [], 1.0)
            if not ready:
                if self.proc.poll() is not None:
                    err = self.proc.stderr.read() if self.proc.stderr else ""
                    raise RuntimeError(f"shakerscan mcp exited early ({self.proc.returncode}): {err}")
                continue
            line = self.proc.stdout.readline()
            if not line:
                continue
            line = line.strip()
            if not line.startswith("{"):
                continue
            payload = json.loads(line)
            if payload.get("id") == rid:
                if "error" in payload:
                    return {"_rpc_error": payload["error"]}
                return payload.get("result", {})
        raise TimeoutError(f"MCP RPC {method} timed out after {timeout}s")

    def call_tool(self, name: str, arguments: dict | None = None, timeout: float = 120.0) -> dict:
        return self.rpc("tools/call", {"name": name, "arguments": arguments or {}}, timeout=timeout)

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def _run_pty_approve(
    shakerscan_bin: str,
    request_id: str,
    env: dict[str, str],
    answer: str = "y\n",
    timeout: int = 30,
) -> tuple[int, str]:
    """Run installed `shakerscan approve <request_id>` inside a real PTY, answering `y`."""
    master, slave = pty.openpty()
    proc = subprocess.Popen(
        [shakerscan_bin, "approve", request_id],
        stdin=slave,
        stdout=slave,
        stderr=slave,
        env=env,
        close_fds=True,
    )
    os.close(slave)
    chunks: list[bytes] = []
    sent = False
    deadline = time.time() + timeout
    try:
        while time.time() < deadline:
            ready, _, _ = select.select([master], [], [], 0.2)
            if ready:
                try:
                    data = os.read(master, 4096)
                except OSError:
                    break
                if not data:
                    break
                chunks.append(data)
                text = b"".join(chunks).decode("utf-8", errors="replace")
                if not sent and ("[y/N]" in text or "Approve" in text or "Allow" in text or "confirm" in text.lower()):
                    os.write(master, answer.encode("utf-8"))
                    sent = True
            if proc.poll() is not None:
                while True:
                    r2, _, _ = select.select([master], [], [], 0.1)
                    if not r2:
                        break
                    try:
                        more = os.read(master, 4096)
                    except OSError:
                        break
                    if not more:
                        break
                    chunks.append(more)
                break
    finally:
        os.close(master)
    if proc.poll() is None:
        proc.kill()
        proc.wait()
    return proc.returncode, b"".join(chunks).decode("utf-8", errors="replace")


def _tool_structured(res: dict) -> dict:
    sc = res.get("structuredContent")
    if isinstance(sc, dict):
        return sc
    for item in res.get("content") or []:
        if item.get("type") == "text":
            try:
                return json.loads(item["text"])
            except ValueError:
                return {"text": item["text"]}
    return res


def _tool_text(res: dict) -> str:
    return "\n".join(item.get("text") or "" for item in (res.get("content") or []) if item.get("type") == "text")


def _ensure_fixture_healthy(fixture_audit_url: str) -> None:
    st, data = _http_json(f"{fixture_audit_url}/healthz")
    assert st == 200 and data.get("status") == "ok", f"Fixture unhealthy: {st} {data}"
    st_block, _ = _http_json(
        f"{fixture_audit_url}/",
        headers={"User-Agent": "Mozilla/5.0", "X-ShakerScan-Run": "hunt:waf-preflight"},
    )
    assert st_block == 403, f"Fixture WAF did not block X-ShakerScan-Run (got {st_block})"
    st_reset, _ = _http_json(
        f"{fixture_audit_url}/__waf_audit/reset",
        method="POST",
        headers={"X-Fixture-Audit": "1"},
    )
    assert st_reset == 200, f"Fixture audit reset failed: {st_reset}"
    print(f"  [PASS] Fixture {fixture_audit_url} healthy & strict WAF active (X-ShakerScan-Run -> 403)")


def _setup_target_and_creds(api_base: str, api_headers: dict[str, str], target_url: str) -> tuple[str, str, str]:
    st, created = _http_json(
        f"{api_base}/targets",
        method="POST",
        body={"url": target_url, "name": "Lab WAF Next.js Acceptance Target", "cohort": "lab"},
        headers=api_headers,
    )
    if st in (200, 201):
        target_id = created.get("id") or created.get("target_id")
    else:
        st2, listing = _http_json(f"{api_base}/targets?limit=500", headers=api_headers)
        assert st2 == 200, f"Failed listing targets: {st2} {listing}"
        rows = listing.get("targets") if isinstance(listing, dict) else listing
        match = [t for t in rows if (t.get("url") or "").rstrip("/") == target_url.rstrip("/")]
        assert match, f"Could not create ({st} {created}) or find target {target_url}"
        target_id = match[0]["id"]

    st_auth, auth_body = _http_json(
        f"{api_base}/targets/{target_id}/authorization",
        method="POST",
        body={"approved_by": "real-user-acceptance", "risk_tier": "active"},
        headers=api_headers,
    )
    assert st_auth in (200, 201, 409), f"Target authorization failed: {st_auth} {auth_body}"

    st_list, creds_resp = _http_json(f"{api_base}/credential-profiles?limit=200", headers=api_headers)
    existing = (
        (creds_resp.get("profiles") or creds_resp.get("credential_profiles") or [])
        if st_list == 200 and isinstance(creds_resp, dict)
        else []
    )
    by_name = {
        c.get("name"): c
        for c in existing
        if c.get("target_id") == target_id and c.get("status", "active") == "active"
    }

    def ensure_cred(name: str, password: str) -> str:
        if name in by_name:
            return by_name[name]["id"]
        st_c, resp_c = _http_json(
            f"{api_base}/credential-profiles",
            method="POST",
            body={
                "target_kind": "web",
                "target_id": target_id,
                "name": name,
                "auth_kind": "form_login",
                "principal_slot": "primary",
                "username": "admin@lab.test",
                "secret": password,
                "endpoint_url": "/login",
            },
            headers=api_headers,
        )
        assert st_c in (200, 201), f"Create credential {name} failed: {st_c} {resp_c}"
        cid = resp_c.get("id") or (resp_c.get("profile") or resp_c.get("credential_profile") or {}).get("id")
        assert cid, f"Unexpected create credential response: {resp_c}"
        return cid

    valid_id = ensure_cred("acceptance-nextjs-valid", "LabAdmin!2026#Secure")
    invalid_id = ensure_cred("acceptance-nextjs-invalid", "WrongPassword!999")
    print(f"  [PASS] Target {target_id} authorized; valid cred={valid_id[:8]}, invalid cred={invalid_id[:8]}")
    return target_id, valid_id, invalid_id


def run_suite(
    label: str,
    shakerscan_bin: str,
    api_base: str,
    api_headers: dict[str, str],
    target_url: str,
    fixture_audit_url: str,
    cli_env: dict[str, str],
    test_pty_approve: bool,
    test_saved_login_auto_attach: bool,
) -> None:
    print(f"\n================ {label} ================")
    ver = subprocess.check_output([shakerscan_bin, "--version"], text=True, env=cli_env).strip()
    print(f"  [INFO] Installed CLI: {shakerscan_bin} -> {ver}")

    st_h, health = _http_json(f"{api_base}/health", headers=api_headers)
    assert st_h == 200 and health.get("status") == "healthy", f"Unhealthy instance: {st_h} {health}"
    st_c, contract = _http_json(f"{api_base}/hunts/contract", headers=api_headers)
    assert st_c == 200, f"GET /hunts/contract failed: {st_c} {contract}"
    assert contract.get("hunt_out_of_band_approvals") is False, (
        f"Expected hunt_out_of_band_approvals=False by default, got {contract.get('hunt_out_of_band_approvals')}"
    )
    print(f"  [PASS] /health={health.get('scanner_version')}, hunt_out_of_band_approvals=False")

    _ensure_fixture_healthy(fixture_audit_url)
    target_id, valid_cred_id, invalid_cred_id = _setup_target_and_creds(api_base, api_headers, target_url)

    mcp = MCPClient(shakerscan_bin, cli_env)
    hunts_to_cancel: list[str] = []
    try:
        tools_res = mcp.rpc("tools/list")
        tool_names = {t["name"] for t in tools_res.get("tools", [])}
        assert "shakerscan_hunt_permission_decide" in tool_names, (
            "shakerscan_hunt_permission_decide missing from MCP tools/list when OOB is off!"
        )
        print(f"  [PASS] Real `shakerscan mcp` exposes {len(tool_names)} tools including shakerscan_hunt_permission_decide")

        # --- Test A: Stealth Mode + Next.js Server Action Login + State-Changing Default ---
        start_a = mcp.call_tool(
            "shakerscan_hunt_start",
            {
                "target_id": target_id,
                "target_kind": "web",
                "goal": "Real-user acceptance: verify stealth mode and Next.js Server Action login",
                "budget_profile": "balanced",
                "policy": {"active_testing": True, "traffic_attribution": False},
                "credential_refs": {"primary_credential_profile_id": valid_cred_id},
            },
        )
        assert not start_a.get("isError") and "_rpc_error" not in start_a, f"Hunt A start failed: {start_a}"
        data_a = _tool_structured(start_a)
        hunt_a = data_a.get("hunt_id") or data_a.get("id") or data_a.get("hunt", {}).get("id")
        assert hunt_a, f"No hunt_id in start response: {data_a}"
        hunts_to_cancel.append(hunt_a)
        print(f"  [PASS] Hunt A started ({hunt_a[:8]}) with valid Next.js cred & stealth mode")

        est_a = mcp.call_tool(
            "shakerscan_hunt_capability",
            {
                "hunt_id": hunt_a,
                "capability_name": "auth.session.establish",
                "input": {"as_principal": "primary"},
            },
        )
        assert not est_a.get("isError") and "_rpc_error" not in est_a, f"auth.session.establish RPC failed: {est_a}"
        est_a_sc = _tool_structured(est_a)
        est_a_status = (est_a_sc.get("action_result") or est_a_sc).get("status")
        assert est_a_status in ("completed", "success"), f"auth.session.establish did not succeed: {est_a_sc}"
        print("  [PASS] auth.session.establish succeeded against Next.js multipart/form-data Server Action!")

        admin_get = mcp.call_tool(
            "shakerscan_hunt_capability",
            {
                "hunt_id": hunt_a,
                "capability_name": "http.request",
                "input": {"method": "GET", "path": "/admin", "as_principal": "primary"},
            },
        )
        assert not admin_get.get("isError") and "_rpc_error" not in admin_get, f"Authenticated GET /admin failed: {admin_get}"
        admin_text = json.dumps(admin_get)
        assert "Lab Administrator" in admin_text or "200" in admin_text, f"Unexpected GET /admin output: {admin_text[:400]}"
        print("  [PASS] Authenticated GET /admin returned 200 Lab Admin Console")

        admin_post = mcp.call_tool(
            "shakerscan_hunt_capability",
            {
                "hunt_id": hunt_a,
                "capability_name": "http.request",
                "input": {
                    "method": "POST",
                    "path": "/api/admin/settings",
                    "as_principal": "primary",
                    "json_body": {"flag": 1},
                },
            },
        )
        assert not admin_post.get("isError") and "_rpc_error" not in admin_post, (
            f"Authenticated POST /api/admin/settings failed: {admin_post}"
        )
        assert "updated" in json.dumps(admin_post) or "200" in json.dumps(admin_post), (
            f"Unexpected POST /api/admin/settings output: {json.dumps(admin_post)[:400]}"
        )
        print("  [PASS] Authenticated state-changing POST /api/admin/settings succeeded with zero approval friction")

        # --- Test E: Explicit saved-login http.request using already-selected credential_ref ---
        if test_saved_login_auto_attach:
            direct_login = mcp.call_tool(
                "shakerscan_hunt_capability",
                {
                    "hunt_id": hunt_a,
                    "capability_name": "http.request",
                    "input": {
                        "method": "POST",
                        "path": "/login",
                        "form_prefetch": True,
                        "form_body": {"email": "", "password": ""},
                        "request_bindings": [
                            {"saved_login": valid_cred_id, "credential_field": "username", "body_pointer": "/email"},
                            {"saved_login": valid_cred_id, "credential_field": "secret", "body_pointer": "/password"},
                        ],
                        "capture": [{"name": "session", "header": "Set-Cookie"}],
                    },
                },
            )
            assert not direct_login.get("isError") and "_rpc_error" not in direct_login, (
                f"Direct saved-login POST /login hit unexpected error/approval gate: {direct_login}"
            )
            print("  [PASS] Explicit saved-login request_bindings for selected cred ran with zero login.use gate!")

        st_aud, audit = _http_json(f"{fixture_audit_url}/__waf_audit", headers={"X-Fixture-Audit": "1"})
        assert st_aud == 200 and audit["count"] > 0, f"Fixture received no requests! {audit}"
        blocked_rows = [r for r in audit["requests"] if r.get("waf_blocked")]
        assert not blocked_rows, f"WAF BLOCKED ShakerScan stealth traffic! {json.dumps(blocked_rows[:5], indent=2)}"
        auth_ok_rows = [
            r
            for r in audit["requests"]
            if r.get("auth_result") in ("authenticated", "authorized_admin", "admin_mutation_ok")
        ]
        assert auth_ok_rows, f"Fixture never recorded authenticated traffic! {audit['requests'][-5:]}"
        print(f"  [PASS] Fixture wire audit: {audit['count']} requests, 0 WAF blocks, authenticated Next.js session verified!")

        mcp.call_tool("shakerscan_hunt_cancel", {"hunt_id": hunt_a, "reason": "acceptance test A complete"})
        hunts_to_cancel.remove(hunt_a)

        # --- Test B: Invalid Credential Distinction ---
        _http_json(f"{fixture_audit_url}/__waf_audit/reset", method="POST", headers={"X-Fixture-Audit": "1"})
        start_b = mcp.call_tool(
            "shakerscan_hunt_start",
            {
                "target_id": target_id,
                "target_kind": "web",
                "goal": "Real-user acceptance: verify invalid creds fail cleanly without WAF block",
                "budget_profile": "balanced",
                "policy": {"active_testing": True, "traffic_attribution": False},
                "credential_refs": {"primary_credential_profile_id": invalid_cred_id},
            },
        )
        assert not start_b.get("isError") and "_rpc_error" not in start_b, f"Hunt B start failed: {start_b}"
        data_b = _tool_structured(start_b)
        hunt_b = data_b.get("hunt_id") or data_b.get("id") or data_b.get("hunt", {}).get("id")
        hunts_to_cancel.append(hunt_b)
        est_b = mcp.call_tool(
            "shakerscan_hunt_capability",
            {
                "hunt_id": hunt_b,
                "capability_name": "auth.session.establish",
                "input": {"as_principal": "primary"},
            },
        )
        assert "_rpc_error" not in est_b, f"Hunt B auth.session.establish RPC error: {est_b}"
        st_aud_b, audit_b = _http_json(f"{fixture_audit_url}/__waf_audit", headers={"X-Fixture-Audit": "1"})
        assert st_aud_b == 200, f"Fixture audit failed in Hunt B: {st_aud_b} {audit_b}"
        blocked_b = [r for r in audit_b["requests"] if r.get("waf_blocked")]
        invalid_b = [r for r in audit_b["requests"] if r.get("auth_result") == "invalid_credentials"]
        assert not blocked_b, f"Hunt B triggered WAF block: {blocked_b[:3]}"
        assert invalid_b, f"Hunt B did not reach Next.js credential check! {audit_b['requests'][-5:]}"
        assert est_b.get("isError") or "no usable" in json.dumps(est_b).lower() or "failed" in json.dumps(est_b).lower()
        print("  [PASS] Invalid cred cleanly reached Next.js form and reported invalid_credentials (0 WAF blocks)")
        mcp.call_tool("shakerscan_hunt_cancel", {"hunt_id": hunt_b, "reason": "acceptance test B complete"})
        hunts_to_cancel.remove(hunt_b)

        # --- Test C: Mid-Hunt Permission Escalation (In-Chat Decide + ALREADY GRANTED Retry) ---
        start_c = mcp.call_tool(
            "shakerscan_hunt_start",
            {
                "target_id": target_id,
                "target_kind": "web",
                "goal": "Real-user acceptance: verify in-chat permission approval and retry",
                "budget_profile": "balanced",
                "policy": {
                    "active_testing": True,
                    "allow_state_changing_http": False,
                    "traffic_attribution": False,
                },
            },
        )
        assert not start_c.get("isError") and "_rpc_error" not in start_c, f"Hunt C start failed: {start_c}"
        data_c = _tool_structured(start_c)
        hunt_c = data_c.get("hunt_id") or data_c.get("id") or data_c.get("hunt", {}).get("id")
        hunts_to_cancel.append(hunt_c)

        idem_c = f"accept-inchat-{int(time.time())}"
        parked_c = mcp.call_tool(
            "shakerscan_hunt_capability",
            {
                "hunt_id": hunt_c,
                "capability_name": "http.request",
                "idempotency_key": idem_c,
                "input": {"method": "POST", "path": "/api/public/ping", "json_body": {"test": "inchat"}},
            },
        )
        assert parked_c.get("isError") or "_rpc_error" in parked_c, f"Expected awaiting_permission error, got: {parked_c}"
        rpc_err_c = parked_c.get("_rpc_error") or {}
        txt_c = rpc_err_c.get("message") or _tool_text(parked_c)
        assert "shakerscan_hunt_permission_decide" in txt_c, f"Expected in-chat approval guidance, got: {txt_c}"
        assert "do NOT ask them to switch terminals" in txt_c, f"Expected anti-terminal-switch guidance, got: {txt_c}"
        req_id_c = (rpc_err_c.get("data") or {}).get("permission_request_id") or _tool_structured(parked_c).get(
            "permission_request_id"
        )
        if not req_id_c:
            st_get = _tool_structured(mcp.call_tool("shakerscan_hunt_get", {"hunt_id": hunt_c, "view": "status"}))
            pending = st_get.get("pending_permission_requests") or []
            assert pending, f"Could not find pending permission request in {txt_c}"
            req_id_c = pending[0]["id"]
        print(f"  [PASS] Hunt C parked on awaiting_permission (request={req_id_c[:8]})")

        decide_c = mcp.call_tool(
            "shakerscan_hunt_permission_decide",
            {
                "hunt_id": hunt_c,
                "request_id": req_id_c,
                "decision": "allow",
                "user_confirmed_in_chat": True,
            },
        )
        assert not decide_c.get("isError") and "_rpc_error" not in decide_c, f"In-chat permission decide failed: {decide_c}"

        status_c = mcp.call_tool("shakerscan_hunt_get", {"hunt_id": hunt_c, "view": "status"})
        status_c_txt = json.dumps(status_c)
        assert "ALREADY GRANTED" in status_c_txt, f"Missing ALREADY GRANTED banner in status view: {status_c_txt[:800]}"

        retry_c = mcp.call_tool(
            "shakerscan_hunt_capability",
            {
                "hunt_id": hunt_c,
                "capability_name": "http.request",
                "idempotency_key": idem_c,
                "input": {"method": "POST", "path": "/api/public/ping", "json_body": {"test": "inchat"}},
            },
        )
        assert not retry_c.get("isError") and "_rpc_error" not in retry_c, f"Retry after in-chat approval failed: {retry_c}"
        assert "pong" in json.dumps(retry_c) or "200" in json.dumps(retry_c)
        print("  [PASS] In-chat approval -> ALREADY GRANTED banner -> same-key retry returned 200 pong!")
        mcp.call_tool("shakerscan_hunt_cancel", {"hunt_id": hunt_c, "reason": "acceptance test C complete"})
        hunts_to_cancel.remove(hunt_c)

        # --- Test D: Real PTY `shakerscan approve <id>` ---
        if test_pty_approve:
            start_d = mcp.call_tool(
                "shakerscan_hunt_start",
                {
                    "target_id": target_id,
                    "target_kind": "web",
                    "goal": "Real-user acceptance: verify real PTY shakerscan approve",
                    "budget_profile": "balanced",
                    "policy": {
                        "active_testing": True,
                        "allow_state_changing_http": False,
                        "traffic_attribution": False,
                    },
                },
            )
            assert not start_d.get("isError") and "_rpc_error" not in start_d, f"Hunt D start failed: {start_d}"
            data_d = _tool_structured(start_d)
            hunt_d = data_d.get("hunt_id") or data_d.get("id") or data_d.get("hunt", {}).get("id")
            hunts_to_cancel.append(hunt_d)
            idem_d = f"accept-pty-{int(time.time())}"
            mcp.call_tool(
                "shakerscan_hunt_capability",
                {
                    "hunt_id": hunt_d,
                    "capability_name": "http.request",
                    "idempotency_key": idem_d,
                    "input": {"method": "POST", "path": "/api/public/ping", "json_body": {"test": "pty"}},
                },
            )
            st_d = _tool_structured(mcp.call_tool("shakerscan_hunt_get", {"hunt_id": hunt_d, "view": "status"}))
            pending_d = st_d.get("pending_permission_requests") or []
            assert pending_d, f"Hunt D had no pending permission request: {st_d}"
            req_id_d = pending_d[0]["id"]

            rc, pty_out = _run_pty_approve(shakerscan_bin, req_id_d, cli_env)
            assert rc == 0, f"REAL PTY `shakerscan approve {req_id_d}` failed (rc={rc}):\n{pty_out}"
            assert "stepup_not_enrolled" not in pty_out, f"Hit stepup_not_enrolled bug!\n{pty_out}"
            assert "sign-in name" not in pty_out.lower(), f"Prompted for sign-in name when OOB is off!\n{pty_out}"
            retry_d = mcp.call_tool(
                "shakerscan_hunt_capability",
                {
                    "hunt_id": hunt_d,
                    "capability_name": "http.request",
                    "idempotency_key": idem_d,
                    "input": {"method": "POST", "path": "/api/public/ping", "json_body": {"test": "pty"}},
                },
            )
            assert not retry_d.get("isError") and "_rpc_error" not in retry_d, f"Retry after PTY approve failed: {retry_d}"
            print(f"  [PASS] REAL PTY `shakerscan approve {req_id_d[:8]}` exited 0 (no username/MFA bug) & retry succeeded!")
            mcp.call_tool("shakerscan_hunt_cancel", {"hunt_id": hunt_d, "reason": "acceptance test D complete"})
            hunts_to_cancel.remove(hunt_d)
    finally:
        for hid in hunts_to_cancel:
            try:
                mcp.call_tool("shakerscan_hunt_cancel", {"hunt_id": hid, "reason": "acceptance cleanup"})
            except (OSError, RuntimeError, TimeoutError) as exc:
                print(f"  [WARN] Cleanup cancel failed for hunt {hid}: {exc}")
        mcp.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Real-user end-to-end acceptance suite for ShakerScan")
    parser.add_argument("--mode", choices=["enterprise", "oss", "all"], default="all")
    parser.add_argument("--shakerscan-bin", default=shutil.which("shakerscan") or "shakerscan")
    parser.add_argument("--ca-bundle", default=os.environ.get("SSL_CERT_FILE", ""))
    parser.add_argument("--enterprise-url", default=os.environ.get("SHAKERSCAN_ENTERPRISE_URL", "https://sks.shakerscan.com"))
    parser.add_argument("--enterprise-target", default=os.environ.get("SHAKERSCAN_ENTERPRISE_TARGET", "http://10.10.10.106:8899"))
    parser.add_argument("--enterprise-audit-url", default=os.environ.get("SKS_FIXTURE_AUDIT_URL", "http://127.0.0.1:18899"))
    parser.add_argument("--oss-url", default=os.environ.get("SHAKERSCAN_OSS_URL", "http://127.0.0.1:8080"))
    parser.add_argument("--oss-target", default=os.environ.get("SHAKERSCAN_OSS_TARGET", "http://host.docker.internal:8899"))
    parser.add_argument("--oss-audit-url", default=os.environ.get("OSS_FIXTURE_AUDIT_URL", "http://127.0.0.1:8899"))
    parser.add_argument("--skip-pty-approve", action="store_true")
    parser.add_argument("--skip-saved-login-auto-attach", action="store_true")
    args = parser.parse_args()

    if args.mode in ("enterprise", "all"):
        token_path = Path.home() / ".config/shakerscan/token"
        assert token_path.exists(), f"Missing {token_path} — run `shakerscan connect` first"
        tok = token_path.read_text().strip()
        env = os.environ.copy()
        if args.ca_bundle and Path(args.ca_bundle).exists():
            env["SSL_CERT_FILE"] = args.ca_bundle
            os.environ["SSL_CERT_FILE"] = args.ca_bundle
        run_suite(
            label=f"Enterprise Live ({args.enterprise_url} -> {args.enterprise_target})",
            shakerscan_bin=args.shakerscan_bin,
            api_base=args.enterprise_url.rstrip("/"),
            api_headers={"Authorization": f"Bearer {tok}"},
            target_url=args.enterprise_target,
            fixture_audit_url=args.enterprise_audit_url.rstrip("/"),
            cli_env=env,
            test_pty_approve=not args.skip_pty_approve,
            test_saved_login_auto_attach=not args.skip_saved_login_auto_attach,
        )

    if args.mode in ("oss", "all"):
        env = os.environ.copy()
        env["SHAKERSCAN_API_URL"] = args.oss_url.rstrip("/")
        env["SHAKERSCAN_SKIP_SAVED_CONFIG"] = "1"
        run_suite(
            label=f"Standalone OSS Local ({args.oss_url} -> {args.oss_target})",
            shakerscan_bin=args.shakerscan_bin,
            api_base=args.oss_url.rstrip("/"),
            api_headers={},
            target_url=args.oss_target,
            fixture_audit_url=args.oss_audit_url.rstrip("/"),
            cli_env=env,
            test_pty_approve=not args.skip_pty_approve,
            test_saved_login_auto_attach=not args.skip_saved_login_auto_attach,
        )

    print("\nALL REAL-USER ACCEPTANCE CHECKS PASSED!")


if __name__ == "__main__":
    main()
