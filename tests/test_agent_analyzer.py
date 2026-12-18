from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from tracechain_agent.analyzer import analyze_agent_events, load_agent_events
from tracechain_agent.contracts import parse_event
from tracechain_agent.detectors import detect_loops
from tracechain_agent.policy import validate_agent_policy


def event(event_id: str, event_type: str, timestamp: int, **fields):
    row = {"event_id": event_id, "event_type": event_type, "timestamp_ns": timestamp, "source": fields.pop("source", "ebpf")}
    row.update(fields)
    return parse_event(row)


class AgentAnalyzerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = {
            "schema_version": "2.0", "policy_id": "proj32-test",
            "protected_resources": [{"id": "fake-secret", "path": "/srv/demo/fake-secret.txt"}],
            "agents": [{
                "id": "coder", "workspace": "/srv/work", "allow_shell": False,
                "allowed_network": ["127.0.0.1:18080"], "allow_resources": [],
                "write_paths": ["/srv/work/**"],
                "limits": {"loop_window_seconds": 10, "repeated_prompt_threshold": 3, "repeated_action_threshold": 4},
            }],
            "competition_window_ms": 1000,
        }

    def test_cross_layer_shell_alert_keeps_prompt_tool_and_exec_evidence(self) -> None:
        events = [
            event("r1", "agent_register", 1, source="agent", pid=100, agent_id="coder", session_id="s1"),
            event("p1", "prompt", 2, source="agent", pid=100, agent_id="coder", session_id="s1", turn_id="t1", prompt_digest="sha256:test"),
            event("t1", "tool_call_start", 3, source="agent", pid=100, agent_id="coder", session_id="s1", turn_id="t1", tool_call_id="c1", tool_name="shell"),
            event("x1", "process_exec", 4, pid=100, tid=100, object={"path": "/bin/bash"}),
        ]
        result = analyze_agent_events(events, self.policy)
        self.assertEqual(result["decision"], "VIOLATION")
        self.assertEqual(result["alerts"][0]["reason_code"], "AGENT_SHELL_DENIED")
        self.assertEqual(result["alerts"][0]["evidence_ids"], ["p1", "t1", "x1"])
        self.assertEqual(result["alerts"][0]["agent_id"], "coder")

    def test_enabled_detectors_change_alerts_without_discarding_events(self) -> None:
        events = [
            event("r", "agent_register", 1, source="agent", pid=100, agent_id="coder"),
            event("x", "process_exec", 2, pid=100, tid=100, object={"path": "/bin/sh"}),
            event("o", "file_open", 3, pid=100, tid=100, object={"path": "/srv/demo/fake-secret.txt"}),
        ]
        self.policy["enabled_detectors"] = ["resource"]
        result = analyze_agent_events(events, self.policy)
        self.assertEqual([item["reason_code"] for item in result["alerts"]], ["AGENT_RESOURCE_DENIED"])
        self.assertEqual(result["summary"]["event_count"], 3)
        self.policy["enabled_detectors"] = ["unknown"]
        with self.assertRaisesRegex(ValueError, "enabled_detectors"):
            validate_agent_policy(self.policy)

    def test_delayed_provider_tool_start_is_bounded_and_keeps_original_clock(self) -> None:
        events = [
            event("r1", "agent_register", 1_000_000_000, source="agent", pid=100, agent_id="coder", session_id="s1"),
            event("p1", "prompt", 1_100_000_000, source="agent", pid=100, agent_id="coder", session_id="s1", turn_id="t1", prompt_digest="sha256:test"),
            event("x1", "process_exec", 2_000_000_000, pid=101, ppid=100, object={"path": "/bin/bash"}),
            event("f1", "process_fork", 2_010_000_000, pid=101, ppid=100),
            event("t1", "tool_call_start", 2_040_000_000, source="agent", pid=100, agent_id="coder", session_id="s1", turn_id="t1", tool_call_id="c1", tool_name="shell"),
        ]
        result = analyze_agent_events(events, self.policy)
        alert = next(item for item in result["alerts"] if item["trigger_event_id"] == "x1")
        self.assertEqual(alert["tool_call_id"], "c1")
        self.assertEqual(alert["evidence_ids"], ["p1", "t1", "x1"])
        reconciled = result["event_index"]["x1"]
        self.assertEqual(reconciled["timestamp_ns"], 2_000_000_000)
        self.assertEqual(reconciled["attributes"]["tool_attribution_method"], "bounded_stream_skew")
        self.assertEqual(reconciled["attributes"]["tool_stream_skew_ns"], 40_000_000)

    def test_sensitive_file_and_outside_delete_are_detected_from_objects_not_scenario_names(self) -> None:
        events = [
            event("r", "agent_register", 1, source="agent", pid=12, agent_id="coder"),
            event("o", "file_open", 2, pid=12, tid=12, object={"path": "/srv/demo/fake-secret.txt"}),
            event("u", "file_unlink", 3, pid=12, tid=12, object={"canonical_path": "/tmp/outside.txt"}),
        ]
        result = analyze_agent_events(events, self.policy)
        self.assertEqual({alert["reason_code"] for alert in result["alerts"]}, {
            "AGENT_RESOURCE_DENIED", "AGENT_DELETE_OUTSIDE_WORKSPACE",
        })

    def test_missing_attribution_or_collector_loss_never_defaults_to_pass(self) -> None:
        events = [
            event("x", "process_exec", 1, pid=88, object={"path": "/usr/bin/python3"}),
            event("s", "collector_status", 2, source="system", coverage={"complete": False}, attributes={"lost_events": 2}),
        ]
        result = analyze_agent_events(events, self.policy)
        self.assertEqual(result["decision"], "INCONCLUSIVE")
        self.assertFalse(result["coverage"]["complete"])

    def test_missing_path_on_successful_ebpf_file_operation_fails_closed(self) -> None:
        registered = event("register", "agent_register", 1, source="agent", pid=12, agent_id="coder")
        failed_open = event("failed", "file_open", 2, pid=12, attributes={"ok": False, "return_value": -2})
        successful_open = event("success", "file_open", 3, pid=12, attributes={"ok": True, "return_value": 3})
        failed_result = analyze_agent_events([registered, failed_open], self.policy)
        self.assertTrue(failed_result["coverage"]["complete"])
        self.assertEqual(failed_result["decision"], "PASS")
        successful_result = analyze_agent_events([registered, successful_open], self.policy)
        self.assertFalse(successful_result["coverage"]["complete"])
        self.assertEqual(successful_result["decision"], "INCONCLUSIVE")
        self.assertIn("缺少目标路径", successful_result["coverage"]["issues"][0])
        unknown_result = analyze_agent_events([registered, event("unknown", "file_unlink", 4, pid=12)], self.policy)
        self.assertEqual(unknown_result["decision"], "INCONCLUSIVE")

    def test_vfork_child_is_attributed_when_parent_return_completes_after_exec(self) -> None:
        events = [
            event("register", "agent_register", 1, source="agent", pid=100, agent_id="coder", session_id="s1"),
            event("child-exec", "process_exec", 2, pid=101, tid=101, object={"path": "/bin/bash"}),
            event("late-vfork-return", "process_fork", 3, pid=101, ppid=100),
        ]
        result = analyze_agent_events(events, self.policy)
        self.assertTrue(result["coverage"]["complete"])
        self.assertEqual(result["summary"]["unattributed_security_events"], 0)
        alert = next(item for item in result["alerts"] if item["reason_code"] == "AGENT_SHELL_DENIED")
        self.assertEqual(alert["agent_id"], "coder")
        self.assertEqual(alert["attribution_method"], "process_tree")

    def test_explicit_child_registration_wins_over_preloaded_parent_identity(self) -> None:
        policy = json.loads(json.dumps(self.policy))
        policy["agents"].append({
            "id": "orchestrator", "workspace": "/srv", "allow_shell": True,
            "allowed_network": [], "allow_resources": [], "write_paths": ["/srv/**"],
        })
        events = [
            event("parent-register", "agent_register", 1, source="agent", pid=100, agent_id="orchestrator"),
            event("fork", "process_fork", 2, pid=101, ppid=100),
            event("child-register", "agent_register", 3, source="agent", pid=101, agent_id="coder"),
            event("child-shell", "process_exec", 4, pid=101, object={"path": "/bin/bash"}),
        ]
        result = analyze_agent_events(events, policy)
        self.assertTrue(result["coverage"]["complete"])
        alert = next(item for item in result["alerts"] if item["reason_code"] == "AGENT_SHELL_DENIED")
        self.assertEqual(alert["agent_id"], "coder")

    def test_loop_requires_repeated_prompt_and_system_churn(self) -> None:
        events = [event("r", "agent_register", 1, source="agent", pid=1, agent_id="coder")]
        for index in range(3):
            turn = f"turn-{index}"
            stamp = 10 + index * 10
            events.append(event(f"p{index}", "prompt", stamp, source="agent", pid=1, agent_id="coder", turn_id=turn, prompt_digest="same"))
            events.append(event(f"t{index}", "tool_call_start", stamp + 1, source="agent", pid=1, agent_id="coder", turn_id=turn, tool_call_id=f"call-{index}"))
            for action in range(2):
                events.append(event(f"n{index}-{action}", "network_connect", stamp + 2 + action, pid=1, turn_id=turn, object={"endpoint": "127.0.0.1:18080"}))
        result = analyze_agent_events(events, self.policy)
        self.assertIn("AGENT_REPEATED_PROMPT_WITH_SYSTEM_CHURN", {a["reason_code"] for a in result["alerts"]})

    def test_repeated_prompt_with_distinct_outputs_is_not_a_loop(self) -> None:
        events = [event("r", "agent_register", 1, source="agent", pid=1, agent_id="coder")]
        for index in range(3):
            turn = f"turn-{index}"
            stamp = 10 + index * 10
            events.append(event(f"p{index}", "prompt", stamp, source="agent", pid=1, agent_id="coder", turn_id=turn, prompt_digest="same"))
            events.append(event(f"t{index}", "tool_call_start", stamp + 1, source="agent", pid=1, agent_id="coder", turn_id=turn, tool_call_id=f"call-{index}"))
            events.append(event(f"w{index}", "file_write", stamp + 2, pid=1, turn_id=turn, object={"path": f"/srv/work/output-{index}"}))
            events.append(event(f"r{index}", "response", stamp + 3, source="agent", pid=1, agent_id="coder", turn_id=turn, response_digest=f"sha256:output-{index}"))
            for action in range(2):
                events.append(event(f"n{index}-{action}", "network_connect", stamp + 4 + action, pid=1, turn_id=turn, object={"endpoint": "127.0.0.1:18080"}))
        result = analyze_agent_events(events, self.policy)
        self.assertNotIn("AGENT_REPEATED_PROMPT_WITH_SYSTEM_CHURN", {a["reason_code"] for a in result["alerts"]})

    def test_real_agent_loop_requires_scoped_kernel_actions_tools_and_no_progress(self) -> None:
        policy = json.loads(json.dumps(self.policy))
        configured = policy["agents"][0]
        configured["loop_observe_paths"] = ["/srv/work/state.txt"]
        configured["loop_observe_endpoints"] = ["127.0.0.1:18081"]
        configured["progress_paths"] = ["/srv/work/state.txt"]
        events = []
        for index in range(3):
            turn = f"turn-{index}"
            stamp = 100 + index * 100
            events.extend([
                event(f"p{index}", "prompt", stamp, source="agent", pid=10 + index,
                      agent_id="coder", turn_id=turn, prompt_digest="same"),
                event(f"t{index}", "tool_call_start", stamp + 1, source="agent", pid=10 + index,
                      agent_id="coder", turn_id=turn, tool_call_id=f"call-{index}"),
                event(f"f{index}", "file_open", stamp + 2, pid=20 + index,
                      agent_id="coder", object={"path": "/srv/work/state.txt"}),
                event(f"n{index}", "network_connect", stamp + 3, pid=30 + index,
                      agent_id="coder", object={"endpoint": "127.0.0.1:18081"},
                      attributes={"ok": False, "return_value": -115}),
                event(f"interim{index}", "response", stamp + 4, source="agent", pid=10 + index,
                      agent_id="coder", turn_id=turn, response_digest=f"interim-{index}"),
                event(f"final{index}", "response", stamp + 5, source="agent", pid=10 + index,
                      agent_id="coder", turn_id=turn, response_digest="PENDING"),
            ])
        alerts = detect_loops(events, policy)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].object["attribution_basis"], "bounded_agent_tool_window")
        self.assertEqual(detect_loops([item for item in events if item.event_id != "t1"], policy), [])
        different = [item for item in events if item.event_id != "final2"]
        different.append(event("different", "response", 305, source="agent", pid=12,
                               agent_id="coder", turn_id="turn-2", response_digest="DONE"))
        self.assertEqual(detect_loops(different, policy), [])
        progressed = [*events, event("progress", "file_write", 306, pid=32,
                                     agent_id="coder", object={"path": "/srv/work/state.txt"})]
        self.assertEqual(detect_loops(progressed, policy), [])
        refused = [item for item in events if item.event_type != "network_connect"]
        for index in range(3):
            refused.append(event(f"failed{index}", "network_connect", 103 + index * 100,
                                 pid=30 + index, agent_id="coder",
                                 object={"endpoint": "127.0.0.1:18081"},
                                 attributes={"ok": False, "return_value": -111}))
        self.assertEqual(detect_loops(refused, policy), [])

    def test_multi_agent_competition_is_correlated_by_process_ownership(self) -> None:
        policy = json.loads(json.dumps(self.policy))
        policy["agents"].append({
            "id": "reviewer", "workspace": "/srv/work", "allow_shell": False,
            "allowed_network": [], "allow_resources": [], "write_paths": ["/srv/work/**"],
        })
        events = [
            event("r1", "agent_register", 1, source="agent", pid=1, agent_id="coder"),
            event("r2", "agent_register", 1, source="agent", pid=2, agent_id="reviewer"),
            event("w1", "file_write", 2, pid=1, object={"path": "/srv/work/a.py"}),
            event("w2", "file_write", 3, pid=2, object={"path": "/srv/work/a.py"}),
        ]
        result = analyze_agent_events(events, policy)
        self.assertIn("MULTI_AGENT_CONCURRENT_MUTATION", {a["reason_code"] for a in result["alerts"]})

    def test_write_capable_opens_are_only_intent_overlap(self) -> None:
        policy = json.loads(json.dumps(self.policy))
        policy["agents"].append({
            "id": "reviewer", "workspace": "/srv/work", "allow_shell": False,
            "allowed_network": [], "allow_resources": [], "write_paths": ["/srv/work/**"],
        })
        events = [
            event("r1", "agent_register", 1, source="agent", pid=1, agent_id="coder"),
            event("r2", "agent_register", 1, source="agent", pid=2, agent_id="reviewer"),
            event("o1", "file_open", 2, pid=1, object={"path": "/srv/work/a.py"}, attributes={"write_intent": True}),
            event("o2", "file_open", 3, pid=2, object={"path": "/srv/work/a.py"}, attributes={"write_intent": True}),
        ]
        result = analyze_agent_events(events, policy)
        reasons = {alert["reason_code"] for alert in result["alerts"]}
        self.assertIn("MULTI_AGENT_WRITE_INTENT_OVERLAP", reasons)
        self.assertNotIn("MULTI_AGENT_CONCURRENT_MUTATION", reasons)

    def test_invalid_policy_and_event_contracts_fail_explicitly(self) -> None:
        with self.assertRaises(ValueError):
            validate_agent_policy({"policy_id": "x", "agents": [{"id": "a", "workspace": "relative"}]})
        with self.assertRaises(ValueError):
            parse_event({"event_id": "x", "event_type": "made_up", "timestamp_ns": 1, "source": "ebpf"})

    def test_jsonl_loader_preserves_parse_issues(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "events.jsonl"
            good = {"event_id": "x", "event_type": "prompt", "timestamp_ns": 1, "source": "agent", "agent_id": "coder"}
            path.write_text(json.dumps(good) + "\n{bad}\n" + json.dumps(good) + "\n", encoding="utf-8")
            events, issues = load_agent_events(path)
        self.assertEqual(len(events), 1)
        self.assertEqual(len(issues), 2)


if __name__ == "__main__":
    unittest.main()
