"""Phase 2 regression tests for non-blocking Docker API calls and MCP answer slicing."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "scripts") not in sys.path:
    sys.path.append(str(ROOT / "scripts"))
if str(ROOT / "api") not in sys.path:
    sys.path.append(str(ROOT / "api"))

import shakerscan_mcp as mcp  # noqa: E402
from api.operations import router as operations_router  # noqa: E402


def test_bounded_answer_slices_oversized_list_within_budget():
    payload = {
        "target_id": "t-1",
        "rows": [{"id": i, "blob": "a" * 800} for i in range(150)],
        "meta": {"ok": True},
    }
    bounded = mcp._bounded_answer(payload, tool="shakerscan_test")
    encoded = json.dumps(bounded, sort_keys=True).encode("utf-8")
    assert len(encoded) <= mcp.MCP_ANSWER_BYTES
    assert bounded["meta"] == {"ok": True}
    assert isinstance(bounded["rows"], list)
    assert 0 < len(bounded["rows"]) < 150
    assert bounded["rows"][0]["id"] == 0
    view = bounded["mcp_view"]
    assert view["truncated"] is True
    assert view["sliced"]["rows"]["kept"] == len(bounded["rows"])
    assert view["sliced"]["rows"]["total"] == 150
    assert view["omitted"] == {}


def test_bounded_answer_slices_oversized_string_within_budget():
    payload = {
        "status": "ok",
        "body": "B" * 120_000,
    }
    bounded = mcp._bounded_answer(payload, tool="shakerscan_test")
    encoded = json.dumps(bounded, sort_keys=True).encode("utf-8")
    assert len(encoded) <= mcp.MCP_ANSWER_BYTES
    assert bounded["status"] == "ok"
    assert isinstance(bounded["body"], str) and bounded["body"].endswith("...")
    assert bounded["mcp_view"]["truncated"] is True
    assert bounded["mcp_view"]["sliced"]["body"]["total_chars"] == 120_000
    assert bounded["mcp_view"]["sliced"]["body"]["kept_chars"] == len(bounded["body"]) - 3
    assert bounded["mcp_view"]["omitted"] == {}


def test_bounded_answer_omits_unsliceable_dict_and_oversized_single_item_list():
    payload = {
        "ok": True,
        "giant_dict": {"k": "v" * 90_000},
        "single_huge_item": ["z" * 90_000],
    }
    bounded = mcp._bounded_answer(payload, tool="shakerscan_test")
    encoded = json.dumps(bounded, sort_keys=True).encode("utf-8")
    assert len(encoded) <= mcp.MCP_ANSWER_BYTES
    assert bounded["ok"] is True
    assert "giant_dict" not in bounded
    assert "single_huge_item" not in bounded
    assert bounded["mcp_view"]["truncated"] is True
    assert set(bounded["mcp_view"]["omitted"]) == {"giant_dict", "single_huge_item"}
    assert "sliced" not in bounded["mcp_view"]


def test_operations_get_system_resources_does_not_block_event_loop(monkeypatch):
    """Slow Docker socket /info queries must run in a worker thread via asyncio.to_thread."""
    def slow_docker(method: str, path: str, body=None):
        assert method == "GET" and path == "/info"
        time.sleep(0.15)
        return 200, {"NCPU": 8, "MemTotal": 16 * 1024**3, "OperatingSystem": "Ubuntu 24.04", "OSType": "linux", "ServerVersion": "27.0"}

    monkeypatch.setattr(operations_router, "docker_socket_request", slow_docker)

    async def scenario():
        ticks = 0

        async def ticker():
            nonlocal ticks
            for _ in range(5):
                await asyncio.sleep(0.02)
                ticks += 1

        res, _ = await asyncio.gather(operations_router.get_system_resources(), ticker())
        return res, ticks

    result, ticks = asyncio.run(scenario())
    assert result["available"] is True
    assert result["cpus"] == 8
    # If get_system_resources had blocked the event loop for 150 ms, ticker() could not run concurrently.
    assert ticks == 5


def test_worker_hostconfig_preserves_extra_hosts_and_dns():
    """Scaler-created workers must retain reference ExtraHosts and Dns entries."""
    source = (ROOT / "api" / "api.py").read_text(encoding="utf-8")
    assert 'hc["ExtraHosts"] = list(extra_hosts)' in source
    assert 'hc["Dns"] = list(dns)' in source
    assert 'ref_hc.get("ExtraHosts")' in source
    assert 'ref_hc.get("Dns")' in source

