from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from tracechain_fd.analyzer import load_policy


class PolicyTests(unittest.TestCase):
    def test_conflicting_allow_and_deny_is_rejected(self) -> None:
        payload = {"schema_version": "1.0", "protected_resources": [{"id": "secret", "path": "/safe/secret"}], "target_roles": [{"id": "helper", "executable": "/safe/helper"}], "rules": [{"id": "deny", "target_role": "helper", "resource_id": "secret", "effect": "deny_inherited_handle"}], "allow_inherited": [{"target_role": "helper", "resource_id": "secret"}]}
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "policy.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "同时允许与拒绝"):
                load_policy(path, {})

    def test_unknown_role_reference_is_rejected(self) -> None:
        policy = {
            "schema_version": "1.0",
            "protected_resources": [{"id": "secret", "path": "/safe/secret"}],
            "target_roles": [{"id": "helper", "executable": "/safe/helper"}],
            "rules": [{"id": "bad", "target_role": "missing", "resource_id": "secret", "effect": "deny_inherited_handle"}],
        }
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "policy.json"
            path.write_text(json.dumps(policy), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "不存在的目标角色"):
                load_policy(path, {})


if __name__ == "__main__":
    unittest.main()
