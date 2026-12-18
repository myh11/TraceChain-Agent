from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from tracechain_fd.comparator import _policy_signature, compare_runs


class ComparatorTests(unittest.TestCase):
    def test_dynamic_paths_do_not_prevent_semantic_comparison(self) -> None:
        first = {"protected_resources": [{"id": "secret", "path": "/run/a/secret"}], "target_roles": [{"id": "helper", "executable": "/run/a/helper"}], "rules": [{"id": "deny", "target_role": "helper", "resource_id": "secret", "effect": "deny_inherited_handle"}]}
        second = {"protected_resources": [{"id": "secret", "path": "/run/b/secret"}], "target_roles": [{"id": "helper", "executable": "/run/b/helper"}], "rules": [{"id": "deny", "target_role": "helper", "resource_id": "secret", "effect": "deny_inherited_handle"}]}
        self.assertEqual(_policy_signature(first), _policy_signature(second))

    def test_different_policy_semantics_are_not_comparable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            runs = [root / "a", root / "b"]
            for index, run in enumerate(runs):
                run.mkdir()
                (run / "result.json").write_text(json.dumps({
                    "run_id": run.name, "policy_decision": "PASS", "findings": [],
                    "verification": {"repair_status": "PASS", "function_status": "pass"},
                }), encoding="utf-8")
                (run / "manifest.json").write_text(json.dumps({"secret_sha256": "same"}), encoding="utf-8")
                (run / "policy.json").write_text(json.dumps({
                    "protected_resources": [{"id": "secret"}],
                    "target_roles": [{"id": "helper"}],
                    "rules": [{"id": f"rule-{index}", "target_role": "helper", "resource_id": "secret", "effect": "deny_inherited_handle"}],
                }), encoding="utf-8")
            comparison = compare_runs(runs)
        self.assertFalse(comparison["compatible"])
        self.assertIn("拒绝", comparison["notes"][0])
        self.assertFalse(comparison["compatibility_checks"]["policy_semantics"])
        self.assertTrue(comparison["compatibility_checks"]["input_digest"])

    def test_allow_rules_are_part_of_policy_signature(self) -> None:
        base = {
            "protected_resources": [{"id": "secret"}],
            "target_roles": [{"id": "helper", "sha256": "abc"}],
            "rules": [],
        }
        allowed = {**base, "allow_inherited": [{"target_role": "helper", "resource_id": "secret"}]}
        self.assertNotEqual(_policy_signature(base), _policy_signature(allowed))

    def test_target_program_digest_has_its_own_compatibility_check(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            runs = [root / "a", root / "b"]
            for index, run in enumerate(runs):
                run.mkdir()
                (run / "result.json").write_text(json.dumps({"analyzer_version": "1", "policy_decision": "PASS", "findings": []}), encoding="utf-8")
                (run / "manifest.json").write_text(json.dumps({"secret_sha256": "same"}), encoding="utf-8")
                (run / "policy.json").write_text(json.dumps({
                    "protected_resources": [{"id": "secret"}],
                    "target_roles": [{"id": "helper", "sha256": f"binary-{index}"}],
                    "rules": [{"id": "deny", "target_role": "helper", "resource_id": "secret", "effect": "deny_inherited_handle"}],
                }), encoding="utf-8")
            comparison = compare_runs(runs)
        self.assertFalse(comparison["compatible"])
        self.assertTrue(comparison["compatibility_checks"]["policy_semantics"])
        self.assertFalse(comparison["compatibility_checks"]["target_programs"])


if __name__ == "__main__":
    unittest.main()
