"""Unit tests for Stealth / Traffic Attribution toggle across engine, settings, CLI, and MCP."""

from __future__ import annotations

import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
for candidate in (ROOT / "api", ROOT / "scanner", ROOT):
    if str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))

from scanner_tools import traffic_attribution  # noqa: E402
from agent_tools import _with_attribution  # noqa: E402
from capabilities import open_redirect  # noqa: E402
from scan import posture_findings  # noqa: E402
from scan.negative_control import is_negative_control_url, negative_control_entries  # noqa: E402
from settings_routes.router import (  # noqa: E402
    AutomationSettingsUpdate,
    default_traffic_attribution_enabled,
)
from scripts import scan_cli, v2_cli  # noqa: E402


class StealthTrafficAttributionTests(unittest.TestCase):
    def test_stealth_headers_and_user_agent_omit_scanner_identifiers(self) -> None:
        with traffic_attribution.bound_run("hunt", "11111111-1111-1111-1111-111111111111", enabled=False):
            self.assertTrue(traffic_attribution.is_stealth())
            self.assertEqual(traffic_attribution.headers(), {})
            self.assertEqual(traffic_attribution.subprocess_environment(), {traffic_attribution.RUN_ENV: "off"})

            ua = traffic_attribution.with_user_agent("python-httpx/0.28.1")
            self.assertEqual(ua, traffic_attribution.STEALTH_BROWSER_USER_AGENT)
            self.assertNotIn("shakerscan", ua.lower())
            self.assertNotIn("httpx", ua.lower())

            ua_missing = traffic_attribution.with_user_agent(None)
            self.assertEqual(ua_missing, traffic_attribution.STEALTH_BROWSER_USER_AGENT)

            stealth_hdrs = traffic_attribution.stealth_headers({"accept"})
            self.assertEqual(stealth_hdrs["User-Agent"], traffic_attribution.STEALTH_BROWSER_USER_AGENT)
            self.assertNotIn("Accept", stealth_hdrs)
            self.assertIn("Accept-Language", stealth_hdrs)
            self.assertNotIn(traffic_attribution.HEADER, stealth_hdrs)

            curl_args = traffic_attribution.curl_arguments(["curl", "-sS", "https://example.test/"])
            self.assertNotIn(traffic_attribution.HEADER, " ".join(curl_args))
            self.assertIn("-A", curl_args)
            self.assertIn(traffic_attribution.STEALTH_BROWSER_USER_AGENT, curl_args)

            nuclei_args = traffic_attribution.tool_arguments("nuclei")
            joined = " ".join(nuclei_args)
            self.assertNotIn("X-ShakerScan", joined)
            self.assertIn(f"User-Agent: {traffic_attribution.STEALTH_BROWSER_USER_AGENT}", joined)
            self.assertIn("Accept-Language:", joined)

    def test_identified_mode_keeps_run_header_and_scanner_ua(self) -> None:
        with traffic_attribution.bound_run("scan", "22222222-2222-2222-2222-222222222222", enabled=True):
            self.assertFalse(traffic_attribution.is_stealth())
            self.assertEqual(
                traffic_attribution.headers(),
                {traffic_attribution.HEADER: "scan:22222222-2222-2222-2222-222222222222"},
            )
            self.assertIn("ShakerScan", traffic_attribution.with_user_agent("ShakerScan/2.23"))
            self.assertIn("shakerscan", traffic_attribution.probe_domain("cors").lower())
            self.assertEqual(traffic_attribution.control_path_prefix(), ".shakerscan-absent-")

    def test_probe_names_canaries_and_sqlmap_ua_neutralized_in_stealth(self) -> None:
        with traffic_attribution.bound_run("scan", "33333333-3333-3333-3333-333333333333", enabled=False):
            self.assertEqual(traffic_attribution.control_path_prefix(), ".probe-absent-")
            self.assertEqual(traffic_attribution.probe_domain("cors"), "cors-probe.invalid")
            self.assertEqual(traffic_attribution.probe_control_header(), "X-Request-Control")
            entries = negative_control_entries(2, seed="stealth-test")
            self.assertTrue(all(e.startswith(".probe-absent-") for e in entries))
            self.assertTrue(all("shakerscan" not in e.lower() for e in entries))
            self.assertTrue(is_negative_control_url(f"https://example.test/{entries[0]}"))

            cors_origin = posture_findings.cors_probe_origin_for("baseline.cors")
            self.assertEqual(cors_origin, posture_findings.STEALTH_CORS_PROBE_ORIGIN)
            self.assertNotIn("shakerscan", cors_origin.lower())
            verdict = posture_findings.cors_probe_verdict(
                cors_origin,
                {"access-control-allow-origin": cors_origin},
                {"body_sample": '{"ok": true}'},
            )
            self.assertTrue(verdict["sent_origin_granted"])
            self.assertEqual(verdict["sent_origin"], cors_origin)
            findings = posture_findings.cors_findings(
                "baseline.cors",
                {"origin": "https://example.test", "path": "/"},
                {
                    "status": 200,
                    "security_headers": {"access-control-allow-origin": cors_origin},
                    "cors_probe": verdict,
                },
                make=lambda *args, **kwargs: {"args": args, **kwargs},
            )
            self.assertEqual(len(findings), 1)
            self.assertIn("cors_reflected_origin", str(findings[0]))

            canary_host = posture_findings.redirect_canary_host()
            self.assertEqual(canary_host, posture_findings.STEALTH_REDIRECT_CANARY_HOST)
            self.assertNotIn("shakerscan", canary_host.lower())
            probed = open_redirect.probe_url("https://example.test/login?next=/", "next")
            self.assertIn(canary_host, probed)
            self.assertNotIn("shakerscan", probed.lower())
            self.assertTrue(posture_findings.redirects_to_canary(f"https://{canary_host}/"))

            sqlmap_cmd = _with_attribution(
                "sqlmap",
                ["sqlmap", "-u", "https://example.test/?id=1", "--user-agent", "shakerscan-sqlmap/1.0"],
                None,
            )
            self.assertNotIn("shakerscan-sqlmap/1.0", sqlmap_cmd)
            self.assertIn(traffic_attribution.STEALTH_BROWSER_USER_AGENT, sqlmap_cmd)
            self.assertNotIn("X-ShakerScan-Run", " ".join(sqlmap_cmd))

    def test_settings_model_accepts_traffic_attribution_toggle(self) -> None:
        update = AutomationSettingsUpdate(traffic_attribution_enabled=False)
        self.assertIs(update.traffic_attribution_enabled, False)
        with patch.dict(os.environ, {"SHAKERSCAN_TRAFFIC_ATTRIBUTION": "false"}, clear=False):
            self.assertFalse(default_traffic_attribution_enabled())
        with patch.dict(os.environ, {"SHAKERSCAN_TRAFFIC_ATTRIBUTION": "true"}, clear=False):
            self.assertTrue(default_traffic_attribution_enabled())

    def test_cli_stealth_flags_for_scan_and_hunt(self) -> None:
        scan_parser = scan_cli._parser()
        base = ["--api-url", "http://127.0.0.1:8080", "--ui-url", "http://127.0.0.1:3000", "https://example.test"]
        args_default = scan_parser.parse_args(base)
        self.assertIsNone(args_default.traffic_attribution)
        args = scan_parser.parse_args([*base, "--stealth"])
        self.assertIs(args.traffic_attribution, False)
        args_on = scan_parser.parse_args([*base, "--traffic-attribution"])
        self.assertIs(args_on.traffic_attribution, True)

        v2_parser = v2_cli.build_parser()
        v2_base = [
            "--api-url", "http://127.0.0.1:8080",
            "hunt", "start",
            "--target-id", "11111111-1111-1111-1111-111111111111",
            "--target-kind", "web",
            "--goal", "Test hunt",
        ]
        hunt_default = v2_parser.parse_args(v2_base)
        self.assertIsNone(hunt_default.traffic_attribution)
        hunt_args = v2_parser.parse_args([*v2_base, "--stealth"])
        self.assertIs(hunt_args.traffic_attribution, False)
        hunt_args_on = v2_parser.parse_args([*v2_base, "--traffic-attribution"])
        self.assertIs(hunt_args_on.traffic_attribution, True)

    def test_hunt_persisted_policy_preserves_traffic_attribution_flag(self) -> None:
        from hunt.start_contract import normalize_hunt_start_payload

        base = {
            "target_id": "11111111-1111-1111-1111-111111111111",
            "target_kind": "web",
            "objective": "Verify stealth policy persistence",
            "budget_profile": "fast",
            "policy": {"active_testing": False, "traffic_attribution": False},
        }
        stealth_contract = normalize_hunt_start_payload(base)
        persisted_stealth = stealth_contract.persisted_policy(
            approval_validated=False,
            credential_access=False,
            approval_receipt_id=None,
            scope_receipt_id=None,
            budget=stealth_contract.resolved_budget_object,
            allowed_capabilities=["http.request"],
        )
        self.assertIs(persisted_stealth["traffic_attribution"], False)

        default_contract = normalize_hunt_start_payload({
            **base,
            "policy": {"active_testing": False},
        })
        persisted_default = default_contract.persisted_policy(
            approval_validated=False,
            credential_access=False,
            approval_receipt_id=None,
            scope_receipt_id=None,
            budget=default_contract.resolved_budget_object,
            allowed_capabilities=["http.request"],
        )
        self.assertIs(persisted_default["traffic_attribution"], True)


if __name__ == "__main__":
    unittest.main()
