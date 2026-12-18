"""Unit tests for Stealth / Traffic Attribution toggle across engine, settings, CLI, and MCP."""

from __future__ import annotations

import os
from pathlib import Path
import sys
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
for candidate in (ROOT, ROOT / "scanner", ROOT / "api"):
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
            self.assertEqual(traffic_attribution.control_path_prefix(), "not-found-")
            self.assertEqual(traffic_attribution.probe_domain("cors"), "cors-probe.invalid")
            self.assertEqual(traffic_attribution.probe_control_header(), "X-Request-Control")
            entries = negative_control_entries(2, seed="stealth-test")
            self.assertTrue(all(e.startswith("not-found-") for e in entries))
            self.assertTrue(all(not e.startswith(".") for e in entries))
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

    def test_stealth_browser_headers_and_sanitization_neutralize_scanners(self) -> None:
        with traffic_attribution.bound_run("hunt", "55555555-5555-5555-5555-555555555555", enabled=False):
            # Coherent Chrome client hints & fetch metadata present
            for required_hdr in (
                "Accept", "Accept-Language", "Sec-Ch-Ua", "Sec-Ch-Ua-Mobile",
                "Sec-Ch-Ua-Platform", "Sec-Fetch-Dest", "Sec-Fetch-Mode",
                "Sec-Fetch-Site", "Sec-Fetch-User", "Upgrade-Insecure-Requests",
            ):
                self.assertIn(required_hdr, traffic_attribution.STEALTH_BROWSER_HEADERS)
            # All scanner / truncated UAs normalize to desktop Chrome
            for bad_ua in (
                "Mozilla/5.0",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                "Mozilla/5.0 (compatible; SecurityScanner/1.0)",
                "ShakerScan-NSE",
                "ShakerScan-Device/1",
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 HeadlessChrome/131.0.0.0 Safari/537.36",
                "python-httpx/0.28.1",
            ):
                self.assertEqual(
                    traffic_attribution.with_user_agent(bad_ua),
                    traffic_attribution.STEALTH_BROWSER_USER_AGENT,
                    f"expected {bad_ua!r} to be normalized in stealth mode",
                )
            # Sanitizer strips X-ShakerScan-* and preserves caller headers
            cleaned = traffic_attribution.sanitize_outbound_headers(
                {
                    "X-ShakerScan-Run": "hunt:55555555-5555-5555-5555-555555555555",
                    "X-ShakerScan-Trace-Test": "abc",
                    "User-Agent": "Mozilla/5.0 (compatible; SecurityScanner/1.0)",
                    "Accept": "application/json",
                    "Authorization": "Bearer red",
                }
            )
            self.assertFalse(any(k.lower().startswith("x-shakerscan-") for k in cleaned))
            self.assertEqual(cleaned["User-Agent"], traffic_attribution.STEALTH_BROWSER_USER_AGENT)
            self.assertEqual(cleaned["Accept"], "application/json")
            self.assertEqual(cleaned["Authorization"], "Bearer red")
            self.assertEqual(cleaned["Sec-Ch-Ua-Mobile"], "?0")
            # Trace test header & multipart boundary are neutralized in stealth mode
            self.assertEqual(traffic_attribution.trace_test_header(), "X-Request-Trace")
            self.assertNotIn("shakerscan", traffic_attribution.trace_test_header().lower())
            self.assertTrue(traffic_attribution.multipart_boundary("abc").startswith("----WebKitFormBoundary"))
            from scanner_tools import web_identity
            self.assertTrue(web_identity.control_path("/").startswith("/not-found-"))
            self.assertNotIn("shakerscan", web_identity.control_path("/").lower())
        # Outside stealth mode, trace header stays attributed
        with traffic_attribution.bound_run("scan", "66666666-6666-6666-6666-666666666666", enabled=True):
            self.assertEqual(traffic_attribution.trace_test_header(), "X-ShakerScan-Trace-Test")

    def test_admin_stealth_setting_propagates_to_redis_loader_and_scan_options(self) -> None:
        import importlib
        api_module = importlib.import_module("api")
        if not hasattr(api_module, "_load_effective_automation_settings"):
            api_module = importlib.import_module("api.api")
        from request_models import ScanPublicCompatibilityOptions

        fake_redis = MagicMock()
        fake_redis.hgetall.return_value = {"traffic_attribution_enabled": "false"}
        with patch.object(api_module, "get_redis", return_value=fake_redis):
            loaded = api_module._load_effective_automation_settings()
            self.assertIs(loaded.get("traffic_attribution_enabled"), False)
            self.assertFalse(default_traffic_attribution_enabled(loaded))
            # ScanPublicCompatibilityOptions with omitted traffic_attribution must inherit False (not default True)
            exec_opts = api_module._scan_execution_options(ScanPublicCompatibilityOptions())
            self.assertIs(exec_opts.traffic_attribution, False)
            # Explicit True still overrides instance stealth default
            explicit_on = api_module._scan_execution_options(
                ScanPublicCompatibilityOptions(traffic_attribution=True)
            )
            self.assertIs(explicit_on.traffic_attribution, True)

    def test_durable_traffic_attribution_reads_postgres_when_redis_empty(self) -> None:
        import asyncio
        import settings_routes.router as settings_router

        fake_redis = MagicMock()
        fake_redis.hgetall.return_value = {}

        async def _fake_read_durable(_conn, key):
            return "false" if key == "traffic_attribution_enabled" else None

        with (
            patch.object(settings_router, "get_redis", return_value=fake_redis),
            patch.object(settings_router, "_read_durable_setting", side_effect=_fake_read_durable),
        ):
            enabled = asyncio.run(
                settings_router.default_traffic_attribution_enabled_durable(conn=object())
            )
            self.assertIs(enabled, False)
            fake_redis.hset.assert_not_called()


if __name__ == "__main__":
    unittest.main()
