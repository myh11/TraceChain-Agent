from __future__ import annotations

import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tracechain_agent.atomic_monitor import atomic_monitor_run


def policy(workspace: Path) -> dict[str, object]:
    linux_workspace = workspace.as_posix()
    return {
        "schema_version": "2.0", "policy_id": "atomic-test",
        "agents": [{
            "id": "coder", "workspace": linux_workspace, "allow_shell": False,
            "allowed_network": [], "allow_resources": [], "write_paths": [linux_workspace + "/**"],
        }],
        "protected_resources": [],
    }


class AtomicMonitorTests(unittest.TestCase):
    def test_capability_failure_blocks_before_target_creation(self) -> None:
        with TemporaryDirectory() as raw:
            root = Path(raw)
            workspace = Path("/tmp/tracechain-atomic-test")
            library = root / "libssl.so"; library.write_bytes(b"ELF")
            policy_path = root / "policy.json"; policy_path.write_text("{}", encoding="utf-8")
            run_dir = root / "run"
            with (
                patch("tracechain_agent.atomic_monitor.platform.system", return_value="Linux"),
                patch("tracechain_agent.atomic_monitor.ebpf_capabilities", return_value={
                    "collector": {"available": False, "reasons": ["缺少 CAP_BPF"]},
                    "tls": {"available": False, "reasons": ["非特权 BPF 已禁用"]},
                }),
                patch("tracechain_agent.atomic_monitor.collect_ebpf") as collector,
            ):
                result = atomic_monitor_run(
                    run_dir=run_dir, command=["/bin/false"], policy=policy(workspace),
                    policy_path=policy_path, agent_id="coder", session_id="s1",
                    workspace=workspace, library=library, working_directory=root,
                    timeout=5, expect_exit=0, max_bytes=512, preview_bytes=0,
                    max_events=10,
                )
            collector.assert_not_called()
            self.assertEqual(result["state"], "BLOCKED_PRE_EXEC")
            self.assertFalse(result["target_released"])
            self.assertEqual(result["exit_code"], 3)
            stored = json.loads((run_dir / "atomic-monitor.json").read_text(encoding="utf-8"))
            self.assertIn("缺少 CAP_BPF", stored["blockers"])

    def test_both_probes_attach_before_release_and_produce_complete_analysis(self) -> None:
        with TemporaryDirectory() as raw:
            root = Path(raw)
            workspace = Path("/tmp/tracechain-atomic-test")
            library = root / "libssl.so"; library.write_bytes(b"ELF")
            collector_binary = root / "collector"; collector_binary.write_bytes(b"ELF")
            tls_binary = root / "tls"; tls_binary.write_bytes(b"ELF")
            policy_path = root / "policy.json"; policy_path.write_text("{}", encoding="utf-8")
            run_dir = root / "run"

            class FakeTls:
                def __init__(self, command: list[str]) -> None:
                    self.command = command
                    self.pid = 700
                    self.returncode: int | None = None
                    self.events = Path(command[command.index("--out") + 1])
                    self.stats = Path(command[command.index("--stats") + 1])
                    self.ready = Path(command[command.index("--ready") + 1])
                    self.ready.write_text(json.dumps({
                        "schema_version": "tracechain-tls-lifecycle-1.0",
                        "state": "ATTACHED", "probe_pairs": 4,
                    }), encoding="utf-8")

                def poll(self) -> int | None:
                    return self.returncode

                def communicate(self, timeout: float | None = None) -> tuple[str, str]:
                    rows = []
                    for sequence, (direction, preview) in enumerate((
                        ("send", 'POST /v1/chat/completions {"messages":['),
                        ("receive", 'HTTP/1.1 200 {"choices":['),
                    ), 1):
                        rows.append({
                            "schema_version": "tracechain-tls-event-1.0",
                            "sequence": sequence, "ktime_ns": sequence * 10 + 2,
                            "pid": 4321, "tid": 4321, "direction": direction,
                            "api": "SSL_write" if direction == "send" else "SSL_read",
                            "ssl_pointer": "0x1234", "requested_bytes": len(preview),
                            "returned_bytes": len(preview), "captured_bytes": len(preview),
                            "truncated": False, "payload_sha256": ("a" if sequence == 1 else "b") * 64,
                            "digest_scope": "captured_prefix", "preview": preview,
                            "preview_bytes": len(preview),
                        })
                    self.events.write_text(
                        "".join(json.dumps(item) + "\n" for item in rows), encoding="utf-8",
                    )
                    self.stats.write_text(json.dumps({
                        "schema_version": "tracechain-tls-stats-1.0", "complete": True,
                        "emitted": 2, "dropped": 0, "read_faults": 0,
                        "pending_misses": 0, "budget_exhausted": False,
                    }), encoding="utf-8")
                    self.returncode = 0
                    return "", ""

            tls_instances: list[FakeTls] = []

            def fake_tls_popen(command: list[str], **_: object) -> FakeTls:
                process = FakeTls(command)
                tls_instances.append(process)
                return process

            def fake_collect(
                command: list[str], output: Path, timeout: int, cwd: Path,
                environment: dict[str, str], profile: str, before_target_release,
            ) -> dict[str, object]:
                callback = before_target_release(4321)
                self.assertTrue(callback["tls_attached"])
                self.assertEqual(command[:3], [sys.executable, "-m", "tracechain_agent.launcher"])
                self.assertEqual(profile, "agent")
                (output / "semantic-events.jsonl").write_text(json.dumps({
                    "event_id": "register", "event_type": "agent_register",
                    "timestamp_ns": 1, "source": "agent", "pid": 4321, "tid": 4321,
                    "agent_id": "coder", "session_id": "s1",
                    "attributes": {"binding_method": "in_process_registration"},
                }) + "\n", encoding="utf-8")
                evidence = output / "raw"
                (evidence / "ebpf-events.jsonl").write_text(json.dumps({
                    "sequence": 1, "ktime_ns": 20, "enter_ktime_ns": 10,
                    "duration_ns": 10, "pid": 4321, "tid": 4321,
                    "syscall": "execve", "ret": 0, "path": "/usr/bin/agent",
                    "resolved_path": "/usr/bin/agent", "resolution_kind": 1,
                    "args": [0, 0, 0, 0, 0, 0], "path_fault": False,
                    "argument_fault": False, "network": {},
                }) + "\n", encoding="utf-8")
                (evidence / "ebpf-stats.json").write_text(json.dumps({
                    "schema_version": "tracechain-ebpf-stats-1.0",
                    "lifecycle_state": "COMPLETED", "complete": True,
                    "lost_events": 0,
                }), encoding="utf-8")
                return {
                    "collector_failure": False, "target_released": True,
                    "returncode": 0, "ebpf": {"complete": True, "lost_events": 0},
                    "release_barrier": {
                        "requested": True, "held": True, "child_pid": 4321,
                        "callback_completed": True, "target_released": True,
                    },
                    "release_callback_error": None,
                }

            with (
                patch("tracechain_agent.atomic_monitor.platform.system", return_value="Linux"),
                patch("tracechain_agent.atomic_monitor.ebpf_capabilities", return_value={
                    "collector": {"available": True, "binary": str(collector_binary), "reasons": []},
                    "tls": {"available": True, "binary": str(tls_binary), "reasons": []},
                }),
                patch("tracechain_agent.atomic_monitor.collect_ebpf", side_effect=fake_collect),
                patch("tracechain_agent.atomic_monitor.subprocess.Popen", side_effect=fake_tls_popen),
            ):
                result = atomic_monitor_run(
                    run_dir=run_dir, command=["/usr/bin/agent"], policy=policy(workspace),
                    policy_path=policy_path, agent_id="coder", session_id="s1",
                    workspace=workspace, library=library, working_directory=root,
                    timeout=10, expect_exit=0, max_bytes=512, preview_bytes=128,
                    max_events=100, require_tls_semantic=True,
                )
            self.assertEqual(len(tls_instances), 1)
            self.assertEqual(result["state"], "COMPLETED", result.get("blockers"))
            self.assertTrue(result["complete"])
            self.assertTrue(result["target_released"])
            self.assertTrue(result["semantic_required_satisfied"])
            self.assertTrue(result["analysis_coverage_complete"])
            self.assertEqual(result["exit_code"], 0)
            analysis = json.loads((run_dir / "agent-result.json").read_text(encoding="utf-8"))
            self.assertEqual(analysis["decision"], "PASS")


if __name__ == "__main__":
    unittest.main()
