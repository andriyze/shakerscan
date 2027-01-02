"""Live-stack API, CLI and MCP E2E checks for changes since release 2.25.1.

Called from ``tests/e2e/run_e2e.py`` against an assembled live ShakerScan stack
(real API + PostgreSQL + Redis, zero mocks and zero direct SQL seeding).
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
MCP_ADAPTER = ROOT / "scripts" / "shakerscan_mcp.py"


def _http_with_headers(base_url: str, method: str, path: str, *, headers: dict[str, str] | None = None,
                       body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req_headers = {"Accept": "application/json", **(headers or {})}
    if data is not None:
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{base_url.rstrip('/')}{path}", data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            return exc.code, json.loads(raw) if raw else {}
        except ValueError:
            return exc.code, {"raw": raw}


def _run_cli(base_url: str, cfg_dir: str, args: list[str]) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("SHAKERSCAN_")}
    env.update({
        "SHAKERSCAN_API_URL": base_url,
        "SHAKERSCAN_CONFIG_DIR": cfg_dir,
        "PYTHONPATH": str(ROOT / "client" / "src"),
    })
    return subprocess.run(
        [sys.executable, "-m", "shakerscan", *args],
        cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30,
    )


def _mcp_exchange(base_url: str, calls: list[tuple[str, dict | None]]) -> list[dict]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("SHAKERSCAN_")}
    env["SHAKERSCAN_API_URL"] = base_url
    proc = subprocess.Popen(
        [sys.executable, str(MCP_ADAPTER)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=env, cwd=str(ROOT),
    )
    replies: list[dict] = []
    try:
        assert proc.stdin and proc.stdout
        for idx, (method, params) in enumerate(calls, start=1):
            msg: dict = {"jsonrpc": "2.0", "id": idx, "method": method}
            if params is not None:
                msg["params"] = params
            proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
            proc.stdin.flush()
            line = proc.stdout.readline()
            if not line:
                stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
                raise RuntimeError(f"MCP exited early on {method}: {stderr}")
            replies.append(json.loads(line))
    finally:
        if proc.stdin:
            proc.stdin.close()
        proc.wait(timeout=15)
    return replies


def run_post_225_platform_checks(sc, *, base_url: str, target_id: str, finding_id: str) -> None:
    """Exercise Assessments API, CLI and MCP against the live stack's disposable target/finding."""
    snap_id = ""
    cfg_dir = tempfile.mkdtemp(prefix="shakerscan-e2e-cli-")
    try:
        # P-13: Investigations notes locking and frozen assessment integrity.
        # H-5a checks Hunt visibility on a target with a completed Hunt.
        s1, note1 = _http_with_headers(
            base_url, "PUT", f"/targets/{target_id}/assessments/notes",
            body={"notes": "Live platform E2E note", "revision": 0},
        )
        s_conflict, _ = _http_with_headers(
            base_url, "PUT", f"/targets/{target_id}/assessments/notes",
            body={"notes": "Stale live write", "revision": 0},
        )
        s_snap, snap = _http_with_headers(
            base_url, "POST", f"/targets/{target_id}/assessments/snapshots", body={},
        )
        snap_id = str(snap.get("id") or "")
        s_get, detail = _http_with_headers(
            base_url, "GET", f"/targets/{target_id}/assessments/snapshots/{snap_id}",
        ) if snap_id else (0, {})
        sc.check(
            "P-13 assessments notes locking and frozen snapshot integrity",
            s1 == 200 and note1.get("revision") == 1
            and s_conflict == 409
            and s_snap == 200 and bool(snap_id)
            and s_get == 200 and detail.get("finding_count") == len(detail.get("findings") or [])
            and any(f.get("id") == finding_id for f in (detail.get("findings") or [])),
            f"put={s1} conflict={s_conflict} snap={s_snap} get={s_get} count={detail.get('finding_count')}",
        )
        workspace = f"/targets/{target_id}/assessments"
        s_visible, visible = _http_with_headers(base_url, "GET", workspace)
        s_deny, denied = _http_with_headers(
            base_url, "GET", workspace, headers={"X-ShakerScan-Model-Egress": "deny"},
        )
        name = "P-13a model egress denial hides configured assessment reviewers"
        providers = visible.get("providers")
        restricted = s_deny == 200 and denied.get("providers") == []
        if (s_visible == 200 and providers == [] and restricted
                and not os.environ.get("CI") and os.environ.get("INSTALLED_STACK_SMOKE_E2E") != "1"):
            sc.skip(name, "Start the API with REVIEW_AI_URL and REVIEW_AI_MODEL to test provider visibility.")
        else:
            sc.check(
                name, s_visible == 200 and isinstance(providers, list) and bool(providers) and restricted,
                f"baseline={s_visible} has_provider={bool(providers)} deny={s_deny} restricted={restricted}",
            )

        # P-14: Real CLI subprocess against the live stack (catalog, api, removed `ssh`).
        ssh_res = _run_cli(base_url, cfg_dir, ["ssh", "hosts"])
        cli_cat = _run_cli(base_url, cfg_dir, ["catalog", "cli", "--json"])
        rest_cat = _run_cli(
            base_url, cfg_dir, ["catalog", "rest", "--area", "targets", "--search", "assessments", "--json"],
        )
        cli_snap = _run_cli(base_url, cfg_dir, ["api", "GET", f"/targets/{target_id}/assessments/snapshots/{snap_id}"])
        cli_cmds = {r.get("command") for r in json.loads(cli_cat.stdout).get("commands", [])} if cli_cat.returncode == 0 else set()
        rest_paths = {
            (r.get("method"), r.get("path")) for r in json.loads(rest_cat.stdout).get("routes", [])
        } if rest_cat.returncode == 0 else set()
        sc.check(
            "P-14 CLI catalog, removed ssh command and live assessments API round-trip",
            ssh_res.returncode != 0
            and cli_cat.returncode == 0 and "shakerscan ssh" not in cli_cmds and "shakerscan api" in cli_cmds
            and rest_cat.returncode == 0
            and ("GET", "/targets/{target_id}/assessments") in rest_paths
            and ("POST", "/targets/{target_id}/assessments/snapshots") in rest_paths
            and cli_snap.returncode == 0 and json.loads(cli_snap.stdout).get("id") == snap_id,
            f"ssh_rc={ssh_res.returncode} cli_rc={cli_cat.returncode} rest_rc={rest_cat.returncode} snap_rc={cli_snap.returncode}",
        )

        # P-15: Real MCP stdio JSON-RPC 2.0 server against the live stack.
        replies = _mcp_exchange(base_url, [
            ("initialize", {
                "protocolVersion": "2024-11-05", "capabilities": {},
                "clientInfo": {"name": "platform-e2e", "version": "1.0"},
            }),
            ("tools/list", None),
            ("tools/call", {"name": "shakerscan_catalog", "arguments": {"section": "cli"}}),
            ("tools/call", {
                "name": "shakerscan_catalog",
                "arguments": {"section": "rest", "area": "targets", "search": "assessments"},
            }),
            ("tools/call", {"name": "shakerscan_targets", "arguments": {"limit": 100}}),
            ("tools/call", {"name": "shakerscan_target", "arguments": {"action": "get", "target_id": target_id}}),
            ("tools/call", {"name": "shakerscan_findings", "arguments": {"limit": 50}}),
            ("tools/call", {"name": "shakerscan_hunt_skills", "arguments": {"target_kind": "web"}}),
            ("tools/call", {"name": "shakerscan_finding", "arguments": {"action": "get", "finding_id": finding_id}}),
        ])
        mcp_tools = {t["name"] for t in replies[1].get("result", {}).get("tools", [])}
        mcp_cli = {c.get("command") for c in replies[2]["result"]["structuredContent"].get("commands", [])}
        mcp_rest = {r.get("path") for r in replies[3]["result"]["structuredContent"].get("routes", [])}
        # Check the list contracts separately. A new record can be many pages
        # into a sorted list, especially an informational finding on a busy stack.
        mcp_targets = replies[4]["result"]["structuredContent"]["targets"]
        mcp_target_get = replies[5]["result"]["structuredContent"]
        mcp_findings = replies[6]["result"]["structuredContent"]["findings"]
        mcp_skills = replies[7]["result"]["structuredContent"].get("skills") or []
        mcp_finding_get = replies[8]["result"]["structuredContent"]
        sc.check(
            "P-15 MCP stdio server discovers catalog, targets, findings and Hunt skills on live stack",
            bool(replies[0].get("result", {}).get("serverInfo"))
            and {"shakerscan_catalog", "shakerscan_targets", "shakerscan_target",
                 "shakerscan_findings", "shakerscan_finding", "shakerscan_hunt_skills"} <= mcp_tools
            and "shakerscan ssh" not in mcp_cli
            and "/targets/{target_id}/assessments" in mcp_rest
            and 0 < len(mcp_targets) <= 100 and all(row.get("id") for row in mcp_targets)
            and mcp_target_get.get("id") == target_id and "untrusted_data" in mcp_target_get
            and 0 < len(mcp_findings) <= 50 and all(row.get("id") for row in mcp_findings)
            and mcp_finding_get.get("id") == finding_id and mcp_finding_get.get("target_id") == target_id
            and len(mcp_skills) > 0,
            f"tools={len(mcp_tools)} targets={len(mcp_targets)} findings={len(mcp_findings)} skills={len(mcp_skills)}",
        )
    except Exception as exc:
        sc.error("P-13 through P-15 post-2.25.1 API/CLI/MCP checks", exc)
    finally:
        if snap_id:
            _http_with_headers(base_url, "DELETE", f"/targets/{target_id}/assessments/snapshots/{snap_id}")
        import shutil
        shutil.rmtree(cfg_dir, ignore_errors=True)
