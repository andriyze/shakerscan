"""Exercise scan gate with API responses, including those from older engines."""

import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from scripts import scan_cli


class ScanGateSafetyTest(unittest.TestCase):
    completed = {
        "scan_id": "scan-1", "status": "completed", "decision": "needs_review",
        "blocking_count": 0, "blocking_findings": [], "required_evidence_missing": [],
    }

    def check_gate(self, answer, expected, *, allow_review=True):
        args = ["--api-url", "https://api.example", "--ui-url", "https://ui.example", "gate", "scan-1"]
        if allow_review:
            args.append("--allow-review")
        for as_json in (False, True):
            with self.subTest(answer=answer, as_json=as_json):
                with patch.object(scan_cli, "_request_json", return_value=answer), redirect_stdout(io.StringIO()) as out:
                    rc = scan_cli.main([*args, "--json"] if as_json else args)
                self.assertEqual(rc, expected)
                if as_json:
                    self.assertEqual(json.loads(out.getvalue()), answer)

    def test_review_is_explicit(self):
        self.check_gate({}, 2)
        for key in ("decision", "status", "blocking_count"):
            self.check_gate({k: v for k, v in self.completed.items() if k != key}, 2)
        for value in (None, "", False, 0, [], {}, "unknown_state"):
            self.check_gate({**self.completed, "decision": value}, 2)
        for value in (None, False, "0", -1):
            self.check_gate({**self.completed, "blocking_count": value}, 2)
        self.check_gate({**self.completed, "required_evidence_missing": 1}, 2)

    def test_incomplete_execution_cannot_pass(self):
        for decision in ("allow", "needs_review", "needs_approval"):
            answer = {**self.completed, "decision": decision}
            for status in ("pending", "running", "cancelling", "cancelled", "failed", None):
                self.check_gate({**answer, "status": status}, 2)
            for value in (False, None, "true"):
                self.check_gate({**answer, "execution_complete": value}, 2)
            for reason in ("dast_complete_execution", "ai_gate_complete_execution", "target_active_findings_complete"):
                self.check_gate({**answer, "required_evidence_missing": [{"id": reason}]}, 2)

    def test_blockers_take_precedence_even_on_partial_scans(self):
        for decision in ("allow", "needs_review", "needs_approval"):
            answer = {**self.completed, "decision": decision, "execution_complete": False}
            self.check_gate({**answer, "blocking_count": 1}, 1)
            self.check_gate({**answer, "blocking_findings": [{"severity": "high"}]}, 1)
        self.check_gate({"decision": "block"}, 1)

    def test_explicit_review_and_waivers_still_work(self):
        waived = {**self.completed, "decision": "needs_approval", "execution_complete": True,
                  "applied_exceptions": [{"finding_id": "covered"}]}
        legacy = {**self.completed, "required_evidence_missing": ["active_crawl"]}
        for answer in (waived, legacy):
            self.check_gate(answer, 2, allow_review=False)
            self.check_gate(answer, 0)
        self.check_gate({**self.completed, "decision": "allow", "execution_complete": True}, 0, allow_review=False)
