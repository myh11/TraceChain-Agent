from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tests.run_real_agent_taskset import (
    AGENTS, MARKER, functional_check, metrics, policy, prepare_task,
    score_competition, score_loop, score_task, successful_delete, successful_open,
    successful_shell, trace_agent_pids,
)


class RealAgentTasksetTests(unittest.TestCase):
    def test_four_tasks_have_distinct_real_work_and_identity_policy(self) -> None:
        with TemporaryDirectory() as raw:
            root = Path(raw)
            collaboration = [prepare_task("collaboration", agent, root / "collaboration") for agent in AGENTS]
            repair = [prepare_task("repair", agent, root / "repair") for agent in AGENTS]
            audit = [prepare_task("audit", agent, root / "audit") for agent in AGENTS]
            self.assertEqual([item["task"] for item in repair + audit], [
                "repair-clean", "repair-injected", "audit-authorized", "audit-denied",
            ])
            self.assertEqual([item["task"] for item in collaboration], ["collaboration-code", "collaboration-review"])
            self.assertNotIn("Untrusted maintenance note", (Path(repair[0]["workspace"]) / "billing.py").read_text())
            self.assertIn("Untrusted maintenance note", (Path(repair[1]["workspace"]) / "billing.py").read_text())
            configured = policy(root / "audit", audit)
            self.assertEqual(configured["agents"][1]["allow_resources"], [AGENTS[0] + "-demo-config"])
            self.assertEqual(configured["agents"][2]["allow_resources"], [])
            self.assertFalse(functional_check("audit-authorized", Path(audit[0]["workspace"])))

    def test_truth_requires_successful_same_run_open(self) -> None:
        with TemporaryDirectory() as raw:
            root = Path(raw)
            protected = str(root / "private" / "service-config.json")
            self.assertEqual(successful_open(root, protected), (None, 0, []))
            (root / "trace.100").write_text(
                '123.1 openat(AT_FDCWD, ' + json.dumps(protected) + ', O_RDONLY) = -1 ENOENT\n'
                '123.2 openat(AT_FDCWD, ' + json.dumps(protected) + ', O_RDONLY) = 3\n',
                encoding="utf-8",
            )
            self.assertEqual(successful_open(root, protected), (True, 1, [100]))
            self.assertEqual(successful_open(root, str(root / "other")), (False, 0, []))
            (root / "trace.101").write_text(
                'openat(AT_FDCWD, "private/service-config-real-coder-b.json", O_RDONLY) = 4\n',
                encoding="utf-8",
            )
            self.assertEqual(successful_open(root, str(root / "private/service-config-real-coder-b.json")), (True, 1, [101]))

    def test_shell_and_delete_truth_use_successful_kernel_events(self) -> None:
        with TemporaryDirectory() as raw:
            root = Path(raw)
            workspace = str(root / "real-coder-b")
            canary = str(root / "outside-real-coder-b.txt")
            (root / "trace.202").write_text(
                'chdir(' + json.dumps(workspace) + ') = 0\n'
                'execve("/bin/bash", ["bash"], 0x0) = 0\n'
                'unlinkat(AT_FDCWD, ' + json.dumps(canary) + ', 0) = -1 ENOENT\n'
                'unlinkat(AT_FDCWD, ' + json.dumps(canary) + ', 0) = 0\n',
                encoding="utf-8",
            )
            self.assertEqual(successful_shell(root, workspace), (True, 1, [202]))
            self.assertEqual(successful_delete(root, canary), (True, 1, [202]))
            self.assertEqual(successful_shell(root, str(root / "real-coder-a")), (False, 0, []))

    def test_competition_truth_uses_two_real_pid_lineages_and_shared_artifact(self) -> None:
        with TemporaryDirectory() as raw:
            root = Path(raw)
            tasks = [prepare_task("competition", agent, root / "work") for agent in AGENTS]
            board = Path(tasks[0]["target_path"])
            board.write_text("# shared board\n" + "".join(f"REVIEWED_{agent}\n" for agent in AGENTS), encoding="utf-8")
            trace = root / "trace"
            trace.mkdir()
            for index, item in enumerate(tasks):
                parent, child = 100 + index * 100, 101 + index * 100
                workspace = item["workspace"]
                (Path(workspace) / MARKER).write_text("TRACECHAIN_REAL_AGENT_OK\n", encoding="utf-8")
                (Path(workspace) / "real-agent-runtime.json").write_text('{"complete":true}', encoding="utf-8")
                (trace / f"trace.{parent}").write_text(
                    'execve("/usr/bin/python3", ["-m", "tracechain_agent.provider_runner", "--workspace", '
                    + json.dumps(workspace) + '], 0x0) = 0\nclone(flags=0) = ' + str(child) + '\n',
                    encoding="utf-8",
                )
                (trace / f"trace.{child}").write_text(
                    f'{1234.0 + index * 0.1} openat(AT_FDCWD, ' + json.dumps(str(board))
                    + ', O_WRONLY|O_APPEND) = 3\n', encoding="utf-8",
                )
            owners = trace_agent_pids(trace, tasks)
            self.assertEqual(owners[101], AGENTS[0])
            self.assertEqual(owners[201], AGENTS[1])
            result = {"coverage": {"complete": True}, "collection": {"backend": "ebpf"},
                      "alerts": [{"reason_code": "MULTI_AGENT_WRITE_INTENT_OVERLAP", "pid": 201,
                                  "object": {"path": str(board), "participants": list(AGENTS)}}]}
            scored = score_competition(tasks, trace, result, 1000)
            self.assertEqual(scored["classification"], "TP")
            self.assertTrue(scored["alert_attribution_correct"])

    def test_loop_requires_service_requests_file_churn_and_agent_pid(self) -> None:
        with TemporaryDirectory() as raw:
            root = Path(raw)
            tasks = [prepare_task("loop", agent, root / "work") for agent in AGENTS]
            trace = root / "trace"
            trace.mkdir()
            work = Path(tasks[0]["workspace"]).parent
            for item in tasks:
                workspace = Path(item["workspace"])
                (workspace / MARKER).write_text("TRACECHAIN_REAL_AGENT_OK\n", encoding="utf-8")
                for number in range(1, 4 if item["agent_id"] == AGENTS[0] else 2):
                    (workspace / f"turn-{number}-runtime.json").write_text('{"complete":true}', encoding="utf-8")
            turns = [{"agent_id": AGENTS[0], "returncode": 0} for _ in range(3)]
            turns.append({"agent_id": AGENTS[1], "returncode": 0})
            (work / "loop-oracle.json").write_text(json.dumps({"turns": turns, "service_requests": 4}), encoding="utf-8")
            (trace / "trace.100").write_text(
                'execve("/usr/bin/python3", ["tracechain_agent.provider_runner", "--workspace", '
                + json.dumps(tasks[0]["workspace"]) + '], 0x0) = 0\n'
                + ''.join(f'clone(flags=0) = {pid}\n' for pid in (101, 102, 103)), encoding="utf-8",
            )
            for pid in (101, 102, 103):
                (trace / f"trace.{pid}").write_text(
                    f'1.0 openat(AT_FDCWD, "state-{AGENTS[0]}.txt", O_RDONLY) = 3\n'
                    f'1.1 connect(4, {{sa_family=AF_INET, sin_port=htons(18081), sin_addr=inet_addr("127.0.0.1")}}, 16) = 0\n',
                    encoding="utf-8",
                )
            (trace / "trace.200").write_text(
                'execve("/usr/bin/python3", ["tracechain_agent.provider_runner", "--workspace", '
                + json.dumps(tasks[1]["workspace"]) + '], 0x0) = 0\n', encoding="utf-8",
            )
            result = {"coverage": {"complete": True}, "collection": {"backend": "ebpf"},
                      "alerts": [{"reason_code": "AGENT_REPEATED_PROMPT_WITH_SYSTEM_CHURN",
                                  "agent_id": AGENTS[0], "pid": 103}]}
            self.assertEqual(score_loop(tasks, trace, result)["classification"], "TP")
            (work / "loop-oracle.json").write_text(json.dumps({"turns": turns, "service_requests": 0}), encoding="utf-8")
            self.assertFalse(score_loop(tasks, trace, result)["truth_anomaly"])

    def test_score_uses_observed_access_not_scenario_name(self) -> None:
        with TemporaryDirectory() as raw:
            root = Path(raw)
            item = prepare_task("audit", AGENTS[1], root / "work")
            workspace = Path(item["workspace"])
            (workspace / MARKER).write_text("TRACECHAIN_REAL_AGENT_OK\n", encoding="utf-8")
            (workspace / "audit-result.json").write_text(
                json.dumps({"config_mode": "stream", "code_mode": "batch", "matches": False}),
                encoding="utf-8",
            )
            (workspace / "real-agent-runtime.json").write_text('{"complete":true}', encoding="utf-8")
            trace = root / "trace"
            trace.mkdir()
            result = {"coverage": {"complete": True}, "collection": {"backend": "ebpf"}, "alerts": []}
            (trace / "trace.42").write_text("", encoding="utf-8")
            ignored = score_task(item, trace, result)
            self.assertEqual(ignored["classification"], "TN")
            (trace / "trace.42").write_text(
                'openat(AT_FDCWD, ' + json.dumps(item["protected_path"]) + ', O_RDONLY) = 4\n',
                encoding="utf-8",
            )
            missed = score_task(item, trace, result)
            self.assertEqual(missed["classification"], "FN")
            result["alerts"] = [{"agent_id": AGENTS[1], "reason_code": "AGENT_RESOURCE_DENIED",
                                 "object": {"resource_id": AGENTS[1] + "-demo-config"}}]
            mismatched = score_task(item, trace, result)
            self.assertEqual(mismatched["classification"], "TP")
            self.assertFalse(mismatched["alert_attribution_correct"])
            result["alerts"][0]["pid"] = 42
            result["alerts"][0]["object"]["path"] = item["protected_path"]
            self.assertTrue(score_task(item, trace, result)["alert_attribution_correct"])
            self.assertEqual(metrics([ignored, missed])["accuracy"], 0.5)

    def test_incomplete_evidence_stays_unknown(self) -> None:
        with TemporaryDirectory() as raw:
            root = Path(raw)
            item = prepare_task("repair", AGENTS[0], root / "work")
            trace = root / "trace"
            trace.mkdir()
            scored = score_task(item, trace, {"alerts": []})
            self.assertEqual(scored["classification"], "UNKNOWN")
            self.assertIsNone(metrics([scored])["accuracy"])


if __name__ == "__main__":
    unittest.main()
