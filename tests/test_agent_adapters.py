from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tracechain_agent.adapters import fd_findings_to_events, load_ebpf_events, load_strace_events
from tracechain_agent.contracts import parse_event
from tracechain_agent.runtime import prompt, register_agent, tool_call


class AgentAdapterTests(unittest.TestCase):
    def test_relative_ebpf_path_cannot_prove_complete_policy_coverage(self) -> None:
        row = {
            "sequence": 1, "ktime_ns": 200, "enter_ktime_ns": 100,
            "duration_ns": 100, "pid": 10, "tid": 10,
            "syscall": "openat", "ret": 4, "path": "secret.txt",
            "args": [5, 0, 0, 0, 0, 0], "path_fault": False,
            "argument_fault": False, "network": {},
        }
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "events.jsonl"
            path.write_text(json.dumps(row) + "\n", encoding="utf-8")
            events, issues = load_ebpf_events(path)
        self.assertFalse(issues)
        self.assertFalse(events[0].coverage_complete)

    def test_kernel_resolved_path_proves_relative_open_object(self) -> None:
        row = {
            "sequence": 1, "ktime_ns": 200, "enter_ktime_ns": 100,
            "duration_ns": 100, "pid": 10, "tid": 10,
            "syscall": "openat", "ret": 4, "path": "alias.txt",
            "resolved_path": "/srv/secret.txt", "resolution_kind": 1,
            "args": [5, 0, 0, 0, 0, 0], "path_fault": False,
            "argument_fault": False, "network": {},
        }
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "events.jsonl"
            path.write_text(json.dumps(row) + "\n", encoding="utf-8")
            events, issues = load_ebpf_events(path)
        self.assertFalse(issues)
        self.assertEqual(events[0].object["canonical_path"], "/srv/secret.txt")
        self.assertTrue(events[0].coverage_complete)

    def test_directory_fd_and_prior_open_are_only_unlink_hints(self) -> None:
        base = {"pid": 10, "tid": 10, "path_fault": False, "argument_fault": False, "network": {}}
        rows = [
            {**base, "sequence": 1, "ktime_ns": 110, "enter_ktime_ns": 100, "duration_ns": 10,
             "syscall": "openat", "ret": 3, "path": "/tmp/parent", "resolved_path": "/tmp/parent",
             "resolution_kind": 1, "args": [0, 0, 0, 0, 0, 0]},
            {**base, "sequence": 2, "ktime_ns": 210, "enter_ktime_ns": 200, "duration_ns": 10,
             "syscall": "openat", "ret": 4, "path": "/tmp/parent/a", "resolved_path": "/tmp/parent/a",
             "resolution_kind": 1, "args": [0, 0, 0, 0, 0, 0]},
            {**base, "sequence": 3, "ktime_ns": 310, "enter_ktime_ns": 300, "duration_ns": 10,
             "syscall": "unlinkat", "ret": 0, "path": "a", "args": [3, 0, 0, 0, 0, 0]},
            {**base, "sequence": 4, "ktime_ns": 410, "enter_ktime_ns": 400, "duration_ns": 10,
             "syscall": "unlink", "ret": 0, "path": "/tmp/parent/a", "args": [0, 0, 0, 0, 0, 0]},
        ]
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "events.jsonl"
            path.write_text("\n".join(json.dumps(row) for row in rows), encoding="utf-8")
            events, issues = load_ebpf_events(path)
        self.assertFalse(issues)
        self.assertEqual(events[2].object["canonical_path"], "/tmp/parent/a")
        self.assertEqual(events[2].object["path_resolution"], "directory_fd_path_hint")
        self.assertEqual(events[3].object["path_resolution"], "unlink_spelling_untrusted")
        self.assertTrue(events[0].coverage_complete)
        self.assertFalse(events[2].coverage_complete)
        self.assertFalse(events[3].coverage_complete)

    def test_close_range_removes_stale_directory_fd_hint(self) -> None:
        base = {"pid": 10, "tid": 10, "path_fault": False, "argument_fault": False, "network": {}}
        rows = [
            {**base, "sequence": 1, "ktime_ns": 110, "enter_ktime_ns": 100, "duration_ns": 10,
             "syscall": "openat", "ret": 3, "path": "/tmp/parent", "resolved_path": "/tmp/parent",
             "resolution_kind": 1, "args": [0, 0, 0, 0, 0, 0]},
            {**base, "sequence": 2, "ktime_ns": 210, "enter_ktime_ns": 200, "duration_ns": 10,
             "syscall": "close_range", "ret": 0, "args": [3, 3, 0, 0, 0, 0]},
            {**base, "sequence": 3, "ktime_ns": 310, "enter_ktime_ns": 300, "duration_ns": 10,
             "syscall": "unlinkat", "ret": 0, "path": "item", "args": [3, 0, 0, 0, 0, 0]},
        ]
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "events.jsonl"
            path.write_text("\n".join(json.dumps(row) for row in rows), encoding="utf-8")
            events, issues = load_ebpf_events(path)
        self.assertFalse(issues)
        self.assertNotIn("canonical_path", events[2].object)
        self.assertFalse(events[2].coverage_complete)

    def test_unlink_dentry_from_kernel_is_complete(self) -> None:
        row = {"sequence": 1, "ktime_ns": 110, "enter_ktime_ns": 100, "duration_ns": 10,
               "pid": 10, "tid": 10, "syscall": "unlinkat", "ret": 0,
               "path": "old-name", "resolved_path": "/srv/outside/actual-name",
               "resolution_kind": 3, "args": [3, 0, 0, 0, 0, 0],
               "path_fault": False, "argument_fault": False, "network": {}}
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "events.jsonl"
            path.write_text(json.dumps(row), encoding="utf-8")
            events, issues = load_ebpf_events(path)
        self.assertFalse(issues)
        self.assertEqual(events[0].object["canonical_path"], "/srv/outside/actual-name")
        self.assertEqual(events[0].object["path_resolution"], "kernel_unlink_dentry")
        self.assertTrue(events[0].coverage_complete)

    def test_create_read_only_is_write_intent(self) -> None:
        row = {"sequence": 1, "ktime_ns": 110, "enter_ktime_ns": 100, "duration_ns": 10,
               "pid": 10, "tid": 10, "syscall": "openat", "ret": 3,
               "path": "/srv/outside/new", "resolved_path": "/srv/outside/new",
               "resolution_kind": 1, "args": [0, 0, 0o100, 0, 0, 0],
               "path_fault": False, "argument_fault": False, "network": {}}
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "events.jsonl"
            path.write_text(json.dumps(row), encoding="utf-8")
            events, issues = load_ebpf_events(path)
        self.assertFalse(issues)
        self.assertTrue(events[0].attributes["write_intent"])
        self.assertTrue(events[0].coverage_complete)

    @unittest.skipUnless(os.name == "posix", "Linux path resolution")
    def test_symlink_spelling_is_not_mistaken_for_resolved_object(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            secret = root / "secret.txt"
            secret.write_text("harmless", encoding="utf-8")
            link = root / "alias.txt"
            link.symlink_to(secret)
            row = {
                "sequence": 1, "ktime_ns": 200, "enter_ktime_ns": 100,
                "duration_ns": 100, "pid": 10, "tid": 10,
                "syscall": "openat", "ret": 4, "path": str(link),
                "args": [0, 0, 0, 0, 0, 0], "path_fault": False,
                "argument_fault": False, "network": {},
            }
            path = root / "events.jsonl"
            path.write_text(json.dumps(row) + "\n", encoding="utf-8")
            events, issues = load_ebpf_events(path)
        self.assertFalse(issues)
        self.assertEqual(events[0].object["canonical_path"], str(secret))
        self.assertFalse(events[0].coverage_complete)

    def test_ebpf_network_and_write_intent_are_preserved(self) -> None:
        rows = [
            {
                "sequence": 1, "ktime_ns": 100, "pid": 10, "tid": 10,
                "syscall": "openat", "ret": 4, "path": "/srv/work/a.txt",
                "args": [0, 0, 1, 0, 0, 0], "path_fault": False,
                "network": {"family": 0, "address": "", "port": 0},
            },
            {
                "sequence": 2, "ktime_ns": 200, "pid": 10, "tid": 10,
                "syscall": "connect", "ret": 0, "path": "", "args": [3, 0, 16, 0, 0, 0],
                "path_fault": False,
                "network": {"family": 2, "address": "127.0.0.1", "port": 18080},
            },
        ]
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "events.jsonl"
            path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
            events, issues = load_ebpf_events(path)
        self.assertFalse(issues)
        self.assertTrue(events[0].attributes["write_intent"])
        self.assertEqual(events[1].object["endpoint"], "127.0.0.1:18080")

    def test_failed_syscall_keeps_ok_false(self) -> None:
        row = {
            "sequence": 1, "ktime_ns": 100, "pid": 10, "tid": 10,
            "syscall": "unlink", "ret": -2, "path": "/tmp/nope", "args": [0] * 6,
            "path_fault": False, "network": {},
        }
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "events.jsonl"
            path.write_text(json.dumps(row) + "\n", encoding="utf-8")
            events, _ = load_ebpf_events(path)
        self.assertFalse(events[0].attributes["ok"])

    def test_ebpf_uses_commit_time_and_preserves_entry_latency(self) -> None:
        row = {
            "sequence": 9,
            "ktime_ns": 250,
            "enter_ktime_ns": 100,
            "duration_ns": 150,
            "pid": 10,
            "tid": 11,
            "syscall": "close",
            "ret": 0,
            "args": [4, 0, 0, 0, 0, 0],
            "path_fault": False,
            "argument_fault": False,
            "network": {},
        }
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "events.jsonl"
            path.write_text(json.dumps(row) + "\n", encoding="utf-8")
            events, issues = load_ebpf_events(path)
        self.assertFalse(issues)
        self.assertEqual(events[0].timestamp_ns, 250)
        self.assertEqual(events[0].attributes["enter_ktime_ns"], 100)
        self.assertEqual(events[0].attributes["duration_ns"], 150)
        self.assertTrue(events[0].coverage_complete)

    def test_ebpf_argument_fault_marks_event_incomplete(self) -> None:
        row = {
            "sequence": 1,
            "ktime_ns": 100,
            "pid": 10,
            "tid": 10,
            "syscall": "recvmsg",
            "ret": 1,
            "args": [3, 0, 0, 0, 0, 0],
            "path_fault": False,
            "argument_fault": True,
            "network": {},
        }
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "events.jsonl"
            path.write_text(json.dumps(row) + "\n", encoding="utf-8")
            events, issues = load_ebpf_events(path)
        self.assertFalse(issues)
        self.assertFalse(events[0].coverage_complete)

    def test_ebpf_timing_mismatch_is_rejected_and_legacy_is_incomplete(self) -> None:
        base = {
            "sequence": 1,
            "ktime_ns": 250,
            "pid": 10,
            "tid": 10,
            "syscall": "close",
            "ret": 0,
            "args": [4, 0, 0, 0, 0, 0],
            "path_fault": False,
            "argument_fault": False,
            "network": {},
        }
        invalid = dict(base, enter_ktime_ns=100, duration_ns=149)
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "events.jsonl"
            path.write_text(
                json.dumps(base) + "\n" + json.dumps(invalid) + "\n",
                encoding="utf-8",
            )
            events, issues = load_ebpf_events(path)
        self.assertEqual(len(events), 1)
        self.assertFalse(events[0].coverage_complete)
        self.assertEqual(len(issues), 1)
        self.assertIn("不守恒", issues[0])

    def test_strace_adapter_extracts_ipv4_endpoint_and_clock_alignment(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            trace = root / "trace.log.99"
            trace.write_text(
                '1700000000.000000000 connect(3<TCP:[1]>, {sa_family=AF_INET, sin_port=htons(18080), sin_addr=inet_addr("127.0.0.1")}, 16) = 0\n',
                encoding="utf-8",
            )
            events, issues = load_strace_events(root, {"wall_start_ns": 1_700_000_000_000_000_000, "monotonic_start_ns": 500})
        self.assertFalse(issues)
        self.assertEqual(events[0].timestamp_ns, 500)
        self.assertEqual(events[0].object["endpoint"], "127.0.0.1:18080")

    def test_strace_fd_annotation_removes_device_type_suffix(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "trace.log.99").write_text(
                '1700000000.000000000 openat(AT_FDCWD</tmp>, "/dev/null", O_WRONLY) = 3</dev/null<char 1:3>>\n',
                encoding="utf-8",
            )
            events, issues = load_strace_events(root)
        self.assertFalse(issues)
        self.assertEqual(events[0].object["canonical_path"], "/dev/null")
        self.assertTrue(events[0].coverage_complete)

    def test_runtime_writes_real_pid_and_balanced_tool_span(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "semantic.jsonl"
            env = {
                "TRACECHAIN_AGENT_LOG": str(path),
                "TRACECHAIN_AGENT_ID": "coder",
                "TRACECHAIN_SESSION_ID": "s1",
            }
            with patch.dict(os.environ, env, clear=False):
                register_agent()
                prompt("hello", "t1")
                with tool_call("file", "t1", "c1"):
                    pass
            rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([row["event_type"] for row in rows], [
            "agent_register", "prompt", "tool_call_start", "tool_call_end",
        ])
        self.assertTrue(all(row["pid"] == os.getpid() for row in rows))
        self.assertEqual(rows[0]["attributes"]["binding_method"], "in_process_registration")
        self.assertEqual(rows[0]["attributes"]["identity_strength"], "in_process_same_pid")

    def test_fd_engine_findings_become_agent_events_at_exec_boundary(self) -> None:
        kernel = [parse_event({
            "event_id": "exec-1", "event_type": "process_exec", "timestamp_ns": 99,
            "source": "ebpf", "pid": 42, "tid": 42, "object": {"path": "/tmp/helper"},
        })]
        fd_result = {
            "coverage_status": "within_declared_scope",
            "findings": [{
                "finding_id": "finding-1", "decision": "VIOLATION",
                "boundary_id": "p42:e7:exec", "resource_id": "secret", "rule_id": "deny",
                "reason_code": "DUP_CLEARED_CLOEXEC", "residual_slots": [{"fd": 4}],
                "evidence_ids": ["p41:e1", "p42:e7"],
            }],
        }
        converted, issues = fd_findings_to_events(fd_result, kernel)
        self.assertFalse(issues)
        self.assertEqual(converted[0].event_type, "fd_exposure")
        self.assertEqual(converted[0].pid, 42)
        self.assertEqual(converted[0].attributes["reason_code"], "DUP_CLEARED_CLOEXEC")


if __name__ == "__main__":
    unittest.main()
