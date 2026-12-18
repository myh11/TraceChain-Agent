from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from tracechain_fd.ci_gate import EXIT_EVIDENCE, EXIT_FUNCTION, EXIT_SECURITY, evaluate_gate, to_sarif, write_gate_artifacts
from tracechain_fd.policy_forge import build_policy, build_policy_from_payload, parse_assignment, parse_pair, policy_preview


def result(*, decision: str = "PASS", count: int = 0, coverage: str = "within_declared_scope", function: str = "pass") -> dict[str, object]:
    findings = [{
        "finding_id": f"finding-{index}", "decision": "VIOLATION", "rule_id": "deny-secret",
        "resource_id": "secret", "boundary_id": f"b{index}", "reason_code": "DUP_CLEARED_CLOEXEC",
        "evidence_ids": [f"p1:e{index}"],
    } for index in range(1, count + 1)]
    boundaries = [{"boundary_id": f"b{index}", "role_id": "helper"} for index in range(1, count + 1)]
    locations = {f"p1:e{index}": {"primary": {"source_file": "/project/main.c", "source_line": 40 + index}} for index in range(1, count + 1)}
    return {
        "run_id": f"run-{decision.lower()}-{count}", "policy_decision": decision,
        "coverage_status": coverage, "pipeline_status": "complete", "findings": findings,
        "boundaries": boundaries, "verification": {"function_status": function},
        "source_mapping": {"event_locations": locations},
    }


class PolicyForgeTests(unittest.TestCase):
    def test_policy_matrix_defaults_to_deny_and_preserves_explicit_allow(self) -> None:
        policy = build_policy(
            "项目隔离策略",
            [{"id": "secret", "path": "${PROJECT_ROOT}/secret.env"}, {"id": "audit", "path": "/var/tmp/audit.log"}],
            [{"id": "helper", "executable": "${PROJECT_ROOT}/bin/helper"}],
            [("helper", "audit")],
        )
        preview = policy_preview(policy)
        self.assertEqual(preview["summary"]["matrix_cell_count"], 2)
        self.assertEqual(preview["summary"]["deny_count"], 1)
        self.assertEqual(preview["summary"]["allow_count"], 1)
        self.assertEqual([cell["effect"] for cell in preview["matrix"][0]["cells"]], ["deny", "allow"])
        self.assertEqual(len(preview["policy_sha256"]), 64)

    def test_payload_and_cli_assignments_are_validated(self) -> None:
        preview = build_policy_from_payload({
            "policy_id": "web-policy",
            "resources": [{"id": "secret", "path": "/safe/secret"}],
            "targets": [{"id": "helper", "executable": "/safe/helper"}],
            "allow": [],
        })
        self.assertEqual(preview["summary"]["deny_count"], 1)
        self.assertEqual(parse_assignment("secret=/safe/secret", "资源"), ("secret", "/safe/secret"))
        self.assertEqual(parse_pair("helper:secret"), ("helper", "secret"))
        with self.assertRaises(ValueError):
            parse_assignment("missing-separator", "资源")


class GateTests(unittest.TestCase):
    def test_strict_gate_blocks_violation_and_emits_source_sarif(self) -> None:
        gate = evaluate_gate([result(decision="VIOLATION", count=1)])
        self.assertEqual((gate["status"], gate["exit_code"]), ("BLOCK", EXIT_SECURITY))
        self.assertEqual(gate["summary"]["regression_count"], 0)
        self.assertEqual(gate["summary"]["blocking_finding_count"], 1)
        sarif = to_sarif(gate)
        finding = sarif["runs"][0]["results"][0]
        self.assertEqual(finding["locations"][0]["physicalLocation"]["region"]["startLine"], 41)
        self.assertIn("DUP_CLEARED_CLOEXEC", finding["ruleId"])

    def test_baseline_gate_allows_same_debt_but_blocks_growth(self) -> None:
        baseline = result(decision="VIOLATION", count=1)
        unchanged = evaluate_gate([result(decision="VIOLATION", count=1)], [baseline])
        grown = evaluate_gate([result(decision="VIOLATION", count=2)], [baseline])
        self.assertEqual((unchanged["status"], unchanged["exit_code"]), ("PASS", 0))
        self.assertEqual(grown["exit_code"], EXIT_SECURITY)
        self.assertEqual(grown["summary"]["regression_count"], 1)
        self.assertEqual(len(grown["reported_findings"]), 1)

    def test_evidence_and_function_failures_use_stable_exit_codes(self) -> None:
        incomplete = evaluate_gate([result(decision="INCONCLUSIVE", coverage="inconclusive")])
        broken = evaluate_gate([result(function="fail")])
        self.assertEqual(incomplete["exit_code"], EXIT_EVIDENCE)
        self.assertEqual(broken["exit_code"], EXIT_FUNCTION)

    def test_gate_artifacts_are_written(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            paths = write_gate_artifacts(evaluate_gate([result()]), output)
            self.assertTrue(all(path.is_file() for path in paths))
            self.assertEqual(json.loads(paths[0].read_text(encoding="utf-8"))["status"], "PASS")


if __name__ == "__main__":
    unittest.main()
