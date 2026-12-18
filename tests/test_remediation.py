from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from tracechain_fd.remediation import build_remediation_plan, validate_remediation
from tracechain_fd.report import write_remediation_html


def _result(*, decision: str = "VIOLATION", coverage: str = "within_declared_scope", reason: str = "DUP_CLEARED_CLOEXEC") -> dict:
    return {
        "run_id": "before", "policy_decision": decision, "coverage_status": coverage,
        "findings": [] if decision != "VIOLATION" else [{
            "finding_id": "f1", "reason_code": reason, "resource_id": "secret", "boundary_id": "b1",
            "residual_slots": [{"fd": 4, "open_id": "open:1:1", "cloexec": False}, {"fd": 7, "open_id": "open:1:1", "cloexec": False}],
            "evidence_ids": ["p1:e1", "p1:e8"],
        }],
    }


class RemediationTests(unittest.TestCase):
    def test_plan_covers_all_aliases_and_is_deterministic(self) -> None:
        plan = build_remediation_plan(_result())
        self.assertEqual(plan["status"], "ACTION_REQUIRED")
        self.assertEqual(plan["coverage"]["coverage_rate"], 100.0)
        self.assertEqual(plan["coverage"]["residual_slot_count"], 2)
        self.assertEqual(plan["coverage"]["distinct_open_id_count"], 1)
        self.assertIn("dup3", plan["actions"][0]["snippets"]["c"])
        self.assertEqual(plan["actions"][0]["action_id"], build_remediation_plan(_result())["actions"][0]["action_id"])

    def test_unknown_reason_and_incomplete_evidence_are_conservative(self) -> None:
        unknown = build_remediation_plan(_result(reason="FUTURE_UNKNOWN"))
        self.assertEqual(unknown["coverage"]["coverage_rate"], 0.0)
        self.assertEqual(unknown["coverage"]["uncovered_reason_codes"], ["FUTURE_UNKNOWN"])
        incomplete = build_remediation_plan(_result(coverage="inconclusive"))
        self.assertEqual(incomplete["status"], "BLOCKED_EVIDENCE")

    def test_joint_validation_accepts_fix_and_rejects_overfix(self) -> None:
        fixed = {"run_id": "fixed", "policy_decision": "PASS", "coverage_status": "within_declared_scope", "findings": [], "verification": {"function_status": "pass", "repair_status": "PASS", "target_reached": True, "resource_precondition": True}}
        over = {"run_id": "over", "policy_decision": "PASS", "coverage_status": "within_declared_scope", "findings": [], "verification": {"function_status": "fail", "repair_status": "FAIL_FUNCTION_OR_EVIDENCE", "target_reached": True, "resource_precondition": True}}
        validation = validate_remediation(_result(), fixed, over)
        self.assertEqual(validation["status"], "PASS")
        self.assertTrue(validation["checks"]["overfix_is_rejected"])

    def test_report_contains_action_templates_and_guardrails(self) -> None:
        plan = build_remediation_plan(_result())
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "repair.html"
            write_remediation_html(plan, output)
            rendered = output.read_text(encoding="utf-8")
        self.assertIn("可验证的自动修复顾问", rendered)
        self.assertIn("dup3", rendered)
        self.assertIn("调试符号解析成功时才展示源码行", rendered)

    def test_source_location_is_promoted_into_action(self) -> None:
        result = _result()
        result["source_mapping"] = {"event_locations": {"p1:e1": {"primary": {
            "resolved": True, "project_frame": True, "source_file": "/project/main.c",
            "source_line": 42, "function": "copy_fd", "module": "/project/app",
        }}}}
        action = build_remediation_plan(result)["actions"][0]
        self.assertIn("/project/main.c:42", action["location_hint"])
        self.assertEqual(action["source_locations"][0]["function"], "copy_fd")


if __name__ == "__main__":
    unittest.main()
