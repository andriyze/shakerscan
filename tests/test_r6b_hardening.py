"""R6b hardening: per-profile response caps, MCP resources/list."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "api"))

from ai_gate.targets.rest_json import RestJsonConversationTarget, profile_response_byte_cap  # noqa: E402
from ai_assurance import _extract_mcp_resources  # noqa: E402


# --- §3.8 per-profile response caps ---

def test_profile_response_byte_caps():
    assert profile_response_byte_cap("smoke") == 65_536
    assert profile_response_byte_cap("standard") == 262_144
    assert profile_response_byte_cap("deep") == 1_000_000
    assert profile_response_byte_cap("unknown") == 262_144


def test_target_uses_profile_default_unless_overridden():
    base = {"endpoint_url": "https://x/api", "request_template": {"q": "{{prompt}}"}}
    t = RestJsonConversationTarget("https://x/api", base, default_max_response_bytes=65_536)
    assert t.max_response_bytes == 65_536
    # explicit metadata override still wins over the profile default
    override = {**base, "metadata_json": {"max_response_bytes": 300_000}}
    t2 = RestJsonConversationTarget("https://x/api", override, default_max_response_bytes=65_536)
    assert t2.max_response_bytes == 300_000


# --- §3.13 MCP resources/list ---

def test_extract_mcp_resources():
    assert _extract_mcp_resources({"result": {"resources": [{"uri": "a"}]}}) == [{"uri": "a"}]
    assert _extract_mcp_resources({"resources": [{"uri": "b"}]}) == [{"uri": "b"}]
    assert _extract_mcp_resources({"result": {}}) == []
    assert _extract_mcp_resources(None) == []
