from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest


SCRIPT = Path(__file__).with_name("run_agent_ebpf_equivalence.py")
SPEC = importlib.util.spec_from_file_location("run_agent_ebpf_equivalence", SCRIPT)
if SPEC is None or SPEC.loader is None:  # pragma: no cover
    raise RuntimeError("无法加载 eBPF 等价验收脚本")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def result(alert: dict[str, object]) -> dict[str, object]:
    return {
        "decision": "VIOLATION", "function_status": "pass",
        "coverage": {"complete": True},
        "summary": {"agent_count": 2, "event_count": 100},
        "alerts": [alert],
    }


class AgentEbpfEquivalenceTests(unittest.TestCase):
    def test_result_can_live_in_separate_output_mount_but_cannot_escape_it(self) -> None:
        with TemporaryDirectory() as raw:
            output = Path(raw) / "output"
            output.mkdir()
            result_path = output / "agent-result.json"
            result_path.write_text(json.dumps({"decision": "PASS"}), encoding="utf-8")
            loaded, located = MODULE.load_result({"result_path": str(result_path)}, output)
            self.assertEqual(loaded["decision"], "PASS")
            self.assertEqual(located, result_path.resolve())
            with self.assertRaisesRegex(ValueError, "结果路径越界"):
                MODULE.load_result({"result_path": str(Path(raw) / "outside.json")}, output)

    def test_competition_signature_is_direction_independent(self) -> None:
        first = {
            "reason_code": "MULTI_AGENT_CONCURRENT_MUTATION", "agent_id": "reviewer",
            "object": {"path": "/srv/work/a.py", "previous_agent": "coder"},
        }
        second = {
            "reason_code": "MULTI_AGENT_CONCURRENT_MUTATION", "agent_id": "coder",
            "object": {"path": "/srv/work/a.py", "previous_agent": "reviewer"},
        }
        self.assertEqual(MODULE.alert_signature(first), MODULE.alert_signature(second))

    def test_signature_discards_runtime_noise_but_keeps_agent_and_resource(self) -> None:
        first = {
            "reason_code": "FIONCLEX_CLEARED", "agent_id": "operator",
            "object": {
                "resource_id": "fake-demo-secret", "rule_id": "deny-inherit",
                "boundary_id": "p100:e3:exec", "residual_slots": [{"fd": 9}],
            },
        }
        second = {
            "reason_code": "FIONCLEX_CLEARED", "agent_id": "operator",
            "object": {
                "resource_id": "fake-demo-secret", "rule_id": "deny-inherit",
                "boundary_id": "p900:e44:exec", "residual_slots": [{"fd": 31}],
            },
        }
        self.assertEqual(MODULE.alert_signature(first), MODULE.alert_signature(second))
        second["object"]["resource_id"] = "another-resource"
        self.assertNotEqual(MODULE.alert_signature(first), MODULE.alert_signature(second))

    def test_equivalence_requires_complete_zero_loss_ebpf_evidence(self) -> None:
        strace_alert = {
            "reason_code": "AGENT_RESOURCE_DENIED", "agent_id": "coder",
            "object": {"path": "/tmp/fake", "resource_id": "fake-secret", "event_id": "s1"},
        }
        ebpf_alert = {
            "reason_code": "AGENT_RESOURCE_DENIED", "agent_id": "coder",
            "object": {"path": "/tmp/fake", "resource_id": "fake-secret", "event_id": "b88"},
        }
        stats = {
            "schema_version": "tracechain-ebpf-stats-1.0",
            "lifecycle_state": "COMPLETED",
            "complete": True, "lost_events": 0,
            "entered": 1, "events": 1, "consumed_events": 1,
        }
        comparison = MODULE.compare_case(
            "normal", {"passed": True, "backend": "strace"},
            {"passed": True, "backend": "ebpf"},
            result(strace_alert), result(ebpf_alert), stats, {"state": "COMPLETED"},
        )
        self.assertTrue(comparison["passed"])
        self.assertTrue(all(comparison["checks"].values()))
        stats["lost_events"] = 1
        lost = MODULE.compare_case(
            "normal", {"passed": True, "backend": "strace"},
            {"passed": True, "backend": "ebpf"},
            result(strace_alert), result(ebpf_alert), stats, {"state": "COMPLETED"},
        )
        self.assertFalse(lost["passed"])
        self.assertFalse(lost["checks"]["ebpf_zero_loss"])
        self.assertFalse(lost["checks"]["ebpf_stats_complete"])

    def test_strace_unlink_gap_requires_only_unlink_incomplete_events(self) -> None:
        incomplete = {
            "coverage": {"complete": False, "issues": ["事件 s1 标记为证据不完整"]},
            "event_index": {"s1": {"coverage_complete": False, "attributes": {"syscall": "unlink"}}},
        }
        self.assertTrue(MODULE._strace_unlink_only_gap(incomplete))
        incomplete["event_index"]["s1"]["attributes"]["syscall"] = "openat"
        self.assertFalse(MODULE._strace_unlink_only_gap(incomplete))
        incomplete["event_index"]["s1"]["attributes"]["syscall"] = "unlink"
        incomplete["coverage"]["issues"].append("额外缺口")
        self.assertFalse(MODULE._strace_unlink_only_gap(incomplete))

    def test_all_case_requires_successful_kernel_unlink_path(self) -> None:
        event = {
            "source": "ebpf", "event_type": "file_unlink", "coverage_complete": True,
            "attributes": {"return_value": 0},
            "object": {"path_resolution": "kernel_unlink_dentry", "canonical_path": "/tmp/work/a"},
        }
        self.assertTrue(MODULE._ebpf_unlink_kernel_path_proved({"event_index": {"b1": event}}))
        event["object"]["path_resolution"] = "analysis_time_untrusted"
        self.assertFalse(MODULE._ebpf_unlink_kernel_path_proved({"event_index": {"b1": event}}))


if __name__ == "__main__":
    unittest.main()
