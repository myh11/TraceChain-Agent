from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest


SCRIPT = Path(__file__).with_name("run_agent_atomic_acceptance.py")
SPEC = importlib.util.spec_from_file_location("run_agent_atomic_acceptance", SCRIPT)
if SPEC is None or SPEC.loader is None:  # pragma: no cover - 导入器异常属于环境损坏
    raise RuntimeError("无法加载双探针验收脚本")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class AtomicAcceptanceTests(unittest.TestCase):
    def test_blocked_evidence_requires_target_to_remain_uncreated(self) -> None:
        with TemporaryDirectory() as raw:
            result = Path(raw) / "client-result.json"
            monitor = {
                "state": "BLOCKED_PRE_EXEC", "target_released": False,
                "complete": False, "blockers": ["缺少 CAP_BPF"], "exit_code": 3,
            }
            self.assertTrue(all(MODULE.blocked_checks(monitor, result).values()))
            result.write_text("{}", encoding="utf-8")
            self.assertFalse(MODULE.blocked_checks(monitor, result)["target_not_created"])

    def test_success_evidence_requires_both_zero_loss_streams_and_atomic_lifecycle(self) -> None:
        with TemporaryDirectory() as raw:
            run = Path(raw)
            evidence = run / "raw"
            evidence.mkdir()
            (evidence / "ebpf-stats.json").write_text(json.dumps({
                "schema_version": "tracechain-ebpf-stats-1.0",
                "lifecycle_state": "COMPLETED",
                "complete": True, "lost_events": 0,
                "entered": 1, "events": 1, "consumed_events": 1,
            }), encoding="utf-8")
            (evidence / "ebpf-lifecycle.json").write_text(json.dumps({
                "state": "COMPLETED",
            }), encoding="utf-8")
            (run / "agent-result.json").write_text(json.dumps({
                "decision": "PASS",
            }), encoding="utf-8")
            monitor = {
                "state": "COMPLETED", "complete": True, "target_released": True,
                "exit_code": 0, "semantic_required_satisfied": True,
                "analysis_coverage_complete": True, "analysis_decision": "PASS",
                "function_preserved": True,
                "collector": {
                    "complete": True,
                    "release_barrier": {
                        "held": True, "callback_completed": True, "target_released": True,
                    },
                },
                "tls": {
                    "complete": True,
                    "stats": {
                        "complete": True, "dropped": 0, "read_faults": 0,
                        "budget_exhausted": False,
                    },
                },
            }
            checks = MODULE.success_checks(run, monitor, {"passed": True}, 0)
            self.assertEqual(len(checks), 14)
            self.assertTrue(all(checks.values()))
            (evidence / "ebpf-stats.json").write_text(json.dumps({
                "schema_version": "tracechain-ebpf-stats-1.0",
                "lifecycle_state": "COMPLETED",
                "complete": True, "lost_events": 1,
                "entered": 2, "events": 1, "consumed_events": 1,
            }), encoding="utf-8")
            self.assertFalse(
                MODULE.success_checks(run, monitor, {"passed": True}, 0)["collector_zero_loss"]
            )


if __name__ == "__main__":
    unittest.main()
