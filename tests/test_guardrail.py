from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from tracechain_fd.guard import build_guard_environment, guard_policy_scope, read_guard_audit


class GuardRailTests(unittest.TestCase):
    def _policy(self, root: Path) -> dict:
        target_a, target_b, resource_a, resource_b = (root / name for name in ("a", "b", "ra", "rb"))
        for path in (target_a, target_b, resource_a, resource_b):
            path.write_text(path.name, encoding="utf-8")
        return {
            "schema_version": "1.0", "policy_id": "guard-test",
            "protected_resources": [
                {"id": "ra", "kind": "regular_file", "path": str(resource_a)},
                {"id": "rb", "kind": "regular_file", "path": str(resource_b)},
            ],
            "target_roles": [
                {"id": "a", "executable": str(target_a)},
                {"id": "b", "executable": str(target_b)},
            ],
            "rules": [{"id": "deny-a-ra", "boundary": "successful_exec", "target_role": "a", "resource_id": "ra", "effect": "deny_inherited_handle"}],
            "allow_inherited": [{"target_role": "b", "resource_id": "rb"}],
        }

    def test_scope_contains_only_explicit_deny_pairs(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            policy = self._policy(Path(raw))
            scope = guard_policy_scope(policy)
            self.assertEqual(scope["target_count"], 1)
            self.assertEqual(scope["resource_count"], 1)
            self.assertEqual(scope["rules"][0]["rule_id"], "deny-a-ra")

    def test_environment_is_minimal_and_auditable(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            policy = self._policy(root)
            library = root / "guard.so"
            library.write_bytes(b"test")
            environment = build_guard_environment(policy, library, root / "audit.jsonl", "enforce")
            self.assertEqual(environment["TRACECHAIN_GUARD_MODE"], "enforce")
            self.assertIn("\t", environment["TRACECHAIN_GUARD_RULES"])
            self.assertNotIn("PATH", environment)
            self.assertTrue(environment["LD_PRELOAD"].startswith(str(library.resolve())))

    def test_audit_reader_counts_actions_and_rejects_damage(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "audit.jsonl"
            rows = [
                {"event": "fd_action", "pid": 1, "target": "/t", "fd": 3, "resource": "/r", "outcome": "protected"},
                {"event": "boundary", "pid": 1, "target": "/t", "fd": -1, "resource": "", "outcome": "target_matched"},
            ]
            path.write_text("\n".join(json.dumps(row) for row in rows) + "\nnot-json\n", encoding="utf-8")
            audit = read_guard_audit(path)
            self.assertEqual(audit["protected_fd_count"], 1)
            self.assertEqual(audit["counts"]["protected"], 1)
            self.assertFalse(audit["complete"])
            self.assertEqual(len(audit["errors"]), 1)

    def test_invalid_mode_and_missing_resource_fail_closed_during_configuration(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            policy = self._policy(root)
            library = root / "guard.so"
            library.write_bytes(b"test")
            with self.assertRaises(ValueError):
                build_guard_environment(policy, library, root / "audit", "unknown")
            Path(policy["protected_resources"][0]["path"]).unlink()
            with self.assertRaises(ValueError):
                guard_policy_scope(policy)


if __name__ == "__main__":
    unittest.main()
