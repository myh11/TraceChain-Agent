from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tracechain_fd.analyzer import analyze, load_policy
from tracechain_fd.model import MAX_CAUSAL_EVIDENCE, Event, RawRef, Slot
from tracechain_fd.streaming import IncrementalAnalyzer, IncrementalRun, IncrementalTask, IncrementalTraceReader
from tracechain_fd.trace_parser import parse_trace_directory


POLICY = {
    "schema_version": "1.0",
    "policy_id": "增量测试",
    "scope": {"mode": "controlled", "unknown_effect": "inconclusive"},
    "protected_resources": [{"id": "secret", "kind": "regular_file", "path": "/safe/secret"}],
    "target_roles": [{"id": "helper", "executable": "/safe/helper"}],
    "rules": [{"id": "deny", "boundary": "successful_exec", "target_role": "helper", "resource_id": "secret", "effect": "deny_inherited_handle"}],
    "allow_inherited": [],
}


class StreamingTests(unittest.TestCase):
    def make_run(self, root: Path) -> Path:
        run = root / "run"
        (run / "raw").mkdir(parents=True)
        (run / "policy.json").write_text(json.dumps(POLICY), encoding="utf-8")
        return run

    def test_only_new_bytes_are_read_and_state_is_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            run = self.make_run(Path(raw))
            parent = run / "raw" / "trace.log.10"
            first = (
                '1.000000 execve("/safe/parent", [], []) = 0\n'
                '1.100000 openat(AT_FDCWD, "/safe/secret", O_RDONLY) = 3</safe/secret>\n'
                '1.200000 clone(child_stack=NULL, flags=SIGCHLD) = 11\n'
            )
            parent.write_text(first, encoding="utf-8")
            stream = IncrementalRun(run, reorder_window_seconds=0)
            initial = stream.poll()
            self.assertEqual(initial["bytes_this_poll"], parent.stat().st_size)
            self.assertEqual(initial["event_count"], 3)
            self.assertTrue(initial["checkpoint_written"])
            self.assertGreaterEqual(initial["checkpoint_write_ms"], 0)
            unchanged = stream.poll()
            self.assertEqual(unchanged["bytes_this_poll"], 0)
            self.assertEqual(unchanged["event_count"], 3)
            self.assertFalse(unchanged["checkpoint_written"])

            child = run / "raw" / "trace.log.11"
            child.write_text('1.300000 execve("/safe/helper", [], []) = 0', encoding="utf-8")
            partial = stream.poll()
            self.assertEqual(partial["event_count"], 3, "无换行的半行不得提前解析")
            before_newline = child.stat().st_size
            with child.open("a", encoding="utf-8") as output:
                output.write("\n")
            detected = stream.poll()
            self.assertEqual(detected["policy_decision"], "VIOLATION")
            self.assertEqual(detected["finding_count"], 1)
            self.assertEqual(detected["bytes_this_poll"], child.stat().st_size - before_newline)

    def test_final_incremental_result_matches_offline_replay(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            run = self.make_run(Path(raw))
            (run / "raw" / "trace.log.10").write_text(
                '1.000000 openat(AT_FDCWD, "/safe/secret", O_RDONLY|O_CLOEXEC) = 3</safe/secret>\n'
                '1.100000 clone(child_stack=NULL, flags=SIGCHLD) = 11\n', encoding="utf-8",
            )
            (run / "raw" / "trace.log.11").write_text(
                '1.200000 execve("/safe/helper", [], []) = 0\n', encoding="utf-8",
            )
            incremental = IncrementalRun(run).poll(final=True)
            events, issues = parse_trace_directory(run / "raw")
            offline = analyze(events, load_policy(run / "policy.json", {}), issues)
            self.assertEqual(incremental["policy_decision"], offline["policy_decision"])
            self.assertEqual(incremental["finding_count"], len(offline["findings"]))
            self.assertEqual(incremental["event_count"], len(events))

    def test_unfinished_call_can_span_poll_cycles(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            raw_dir = Path(raw) / "raw"
            raw_dir.mkdir()
            trace = raw_dir / "trace.log"
            trace.write_text('10 1.000000 read(3,  <unfinished ...>\n', encoding="utf-8")
            reader = IncrementalTraceReader(raw_dir)
            events, issues, _ = reader.poll()
            self.assertEqual(events, [])
            self.assertEqual(issues, [])
            with trace.open("a", encoding="utf-8") as output:
                output.write('10 1.100000 <... read resumed>"x", 1) = 1\n')
            events, issues, _ = reader.poll()
            self.assertEqual(issues, [])
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0].syscall, "read")

    def test_watermark_reorders_late_cross_thread_protection(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            run = self.make_run(Path(raw))
            leader = run / "raw" / "trace.log.10"
            leader.write_text(
                '90.000000 openat(AT_FDCWD, "/safe/secret", O_RDONLY) = 3</safe/secret>\n'
                '90.100000 clone3({flags=CLONE_FILES|CLONE_THREAD}, 88) = 11\n',
                encoding="utf-8",
            )
            stream = IncrementalRun(run, reorder_window_seconds=1.0)
            with patch("tracechain_fd.streaming.time.time", return_value=100.0):
                stream.poll()
                (run / "raw" / "trace.log.11").write_text(
                    '99.500000 clone3({flags=CLONE_VM|CLONE_VFORK, exit_signal=SIGCHLD}, 88) = 12\n',
                    encoding="utf-8",
                )
                (run / "raw" / "trace.log.12").write_text(
                    '99.600000 execve("/safe/helper", [], []) = 0\n', encoding="utf-8",
                )
                waiting = stream.poll()
                self.assertEqual(waiting["buffered_event_count"], 2)
                with leader.open("a", encoding="utf-8") as output:
                    output.write('99.400000 ioctl(3</safe/secret>, FIOCLEX) = 0\n')
                stream.poll()
            with patch("tracechain_fd.streaming.time.time", return_value=101.0):
                ordered = stream.poll()
            self.assertEqual(ordered["policy_decision"], "INCONCLUSIVE")
            self.assertEqual(ordered["finding_count"], 0)

    def test_unshare_clone_files_detaches_incremental_fd_table(self) -> None:
        analyzer = IncrementalAnalyzer(POLICY)
        rows = [
            Event("p10:e1", 10, 1, "open", '"/safe/secret", O_RDONLY|O_CLOEXEC', True, 3, "", RawRef("raw/10", 1), 1.0),
            Event("p10:e2", 10, 2, "dup", "3", True, 4, "", RawRef("raw/10", 2), 2.0),
            Event("p10:e3", 10, 3, "clone", "child_stack=0x1, flags=CLONE_FILES|SIGCHLD", True, 11, "", RawRef("raw/10", 3), 3.0),
            Event("p11:e1", 11, 1, "unshare", "CLONE_FILES", True, 0, "", RawRef("raw/11", 1), 4.0),
            Event("p10:e4", 10, 4, "dup", "3", True, 5, "", RawRef("raw/10", 4), 5.0),
            Event("p11:e2", 11, 2, "fcntl", "4, F_SETFD, FD_CLOEXEC", True, 0, "", RawRef("raw/11", 2), 6.0),
            Event("p11:e3", 11, 3, "execve", '"/safe/helper", [], []', True, 0, "", RawRef("raw/11", 3), 7.0),
        ]
        analyzer.feed(rows)
        analyzer.finalize()
        result = analyzer.snapshot(in_progress=False)
        self.assertEqual(result["policy_decision"], "PASS")
        self.assertEqual(result["finding_count"], 0)

    def test_checkpoint_restores_cursor_and_shared_fd_table(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            run = self.make_run(Path(raw))
            leader = run / "raw" / "trace.log.10"
            worker = run / "raw" / "trace.log.11"
            leader.write_text(
                '1.000000 openat(AT_FDCWD, "/safe/secret", O_RDONLY) = 3</safe/secret>\n'
                '1.100000 clone3({flags=CLONE_FILES|CLONE_THREAD}, 88) = 11\n',
                encoding="utf-8",
            )
            worker.write_text('1.200000 ioctl(3</safe/secret>, FIOCLEX) = 0\n', encoding="utf-8")
            first = IncrementalRun(run, reorder_window_seconds=0)
            before = first.poll()
            self.assertEqual(before["event_count"], 3)
            self.assertTrue(first.checkpoint_path.is_file())
            bytes_before = before["raw_bytes"]

            restored = IncrementalRun(run, reorder_window_seconds=0)
            self.assertEqual(restored.checkpoint_status, "restored")
            unchanged = restored.poll()
            self.assertEqual(unchanged["bytes_this_poll"], 0)
            self.assertEqual(unchanged["raw_bytes"], bytes_before)
            self.assertEqual(unchanged["recovery_count"], 1)
            self.assertIs(restored.analyzer.processes[10].fds, restored.analyzer.processes[11].fds)

            with leader.open("a", encoding="utf-8") as output:
                output.write('2.000000 clone(child_stack=NULL, flags=SIGCHLD) = 12\n')
            (run / "raw" / "trace.log.12").write_text(
                '2.100000 execve("/safe/helper", [], []) = 0\n', encoding="utf-8",
            )
            finished = restored.poll(final=True)
            self.assertEqual(finished["policy_decision"], "PASS")
            self.assertEqual(finished["event_count"], 5)
            self.assertFalse(restored.checkpoint_path.exists())

    def test_corrupt_checkpoint_is_retained_and_safely_replayed(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            run = self.make_run(Path(raw))
            trace = run / "raw" / "trace.log.10"
            trace.write_text(
                '1.000000 openat(AT_FDCWD, "/safe/secret", O_RDONLY) = 3</safe/secret>\n',
                encoding="utf-8",
            )
            original = IncrementalRun(run, reorder_window_seconds=0)
            original.poll()
            original.checkpoint_path.write_text("{broken", encoding="utf-8")

            fallback = IncrementalRun(run, reorder_window_seconds=0)
            self.assertEqual(fallback.checkpoint_status, "fallback")
            self.assertTrue(list(run.glob(".tracechain-incremental-checkpoint.json.invalid-*")))
            replayed = fallback.poll()
            self.assertEqual(replayed["event_count"], 1)
            self.assertEqual(replayed["bytes_this_poll"], trace.stat().st_size)
            self.assertEqual(replayed["checkpoint_status"], "fallback_and_saved")
            self.assertIsNotNone(replayed["checkpoint_error"])

    def test_checkpoint_keeps_live_alias_reason_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            run = self.make_run(Path(raw))
            trace = run / "raw" / "trace.log.10"
            trace.write_text(
                '1.000000 openat(AT_FDCWD, "/safe/secret", O_RDONLY) = 3</safe/secret>\n'
                '1.100000 fcntl(3</safe/secret>, F_SETFD, FD_CLOEXEC) = 0\n'
                '1.200000 fcntl(3</safe/secret>, F_SETFD, 0) = 0\n',
                encoding="utf-8",
            )
            IncrementalRun(run, reorder_window_seconds=0).poll()
            restored = IncrementalRun(run, reorder_window_seconds=0)
            with trace.open("a", encoding="utf-8") as output:
                output.write('2.000000 execve("/safe/helper", [], []) = 0\n')
            result = restored.poll(final=True)
            self.assertEqual(result["policy_decision"], "VIOLATION")
            self.assertEqual(restored.analyzer.findings[0]["reason_code"], "F_SETFD_CLEARED")

    def test_live_graph_is_real_bounded_state_and_survives_checkpoint(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            run = self.make_run(Path(raw))
            trace = run / "raw" / "trace.log.10"
            rows = ['1.000000 openat(AT_FDCWD, "/safe/secret", O_RDONLY) = 3</safe/secret>\n']
            for index in range(30):
                flag = "FD_CLOEXEC" if index % 2 == 0 else "0"
                rows.append(f'{1.1 + index / 100:.6f} fcntl(3</safe/secret>, F_SETFD, {flag}) = 0\n')
            rows.append('2.000000 execve("/safe/helper", [], []) = 0\n')
            trace.write_text("".join(rows), encoding="utf-8")

            first = IncrementalRun(run, reorder_window_seconds=0)
            snapshot = first.poll()
            graph = snapshot["live_graph"]
            self.assertLessEqual(len(graph["nodes"]), 80)
            self.assertLessEqual(len(graph["edges"]), 120)
            self.assertEqual(len(graph["recent_events"]), 16)
            self.assertEqual({item["kind"] for item in graph["nodes"]}, {"process", "resource", "fd", "boundary"})
            self.assertIn("violation", {item["kind"] for item in graph["edges"]})
            self.assertEqual(graph["recent_events"][-1]["syscall"], "execve")
            self.assertEqual(graph["summary"]["schema_version"], "live-graph-projection-2.0")
            self.assertEqual(graph["summary"]["node_counts"], {"resource": 1, "process": 1, "fd": 1, "boundary": 1})
            self.assertEqual(graph["summary"]["edge_counts"]["violation"], 1)
            self.assertEqual(graph["summary"]["total_nodes"], 4)
            self.assertEqual(graph["summary"]["total_edges"], 4)

            compact_graph = first.analyzer.live_graph(node_limit=4, edge_limit=4)
            self.assertEqual({item["kind"] for item in compact_graph["nodes"]}, {"process", "resource", "fd", "boundary"})
            self.assertEqual(compact_graph["summary"]["visible_nodes"], 4)

            restored = IncrementalRun(run, reorder_window_seconds=0)
            restored_graph = restored.poll()["live_graph"]
            self.assertEqual(restored_graph["recent_events"], graph["recent_events"])
            self.assertIn("violation", {item["kind"] for item in restored_graph["edges"]})
            task_snapshot = IncrementalTask(Path(raw)).poll()
            metrics = task_snapshot["live_metrics"]
            self.assertEqual(metrics["max_causal_evidence_per_slot"], MAX_CAUSAL_EVIDENCE)
            self.assertGreater(metrics["omitted_causal_event_count"], 0)
            self.assertGreaterEqual(metrics["poll_ms"], 0)

    def test_checkpoint_preserves_compacted_proof_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            run = self.make_run(Path(raw))
            trace = run / "raw" / "trace.log.10"
            rows = ['1.000000 openat(AT_FDCWD, "/safe/secret", O_RDONLY) = 3</safe/secret>\n']
            for index in range(40):
                operation = "FIOCLEX" if index % 2 == 0 else "FIONCLEX"
                rows.append(f'{1.1 + index / 100:.6f} ioctl(3</safe/secret>, {operation}) = 0\n')
            trace.write_text("".join(rows), encoding="utf-8")

            first = IncrementalRun(run, reorder_window_seconds=0)
            first.poll()
            before = first.analyzer.processes[10].fds[3]
            self.assertGreater(before.omitted_evidence_count, 0)
            self.assertEqual(before.exposure_reason, "FIONCLEX_CLEARED")

            restored = IncrementalRun(run, reorder_window_seconds=0)
            restored_slot = restored.analyzer.processes[10].fds[3]
            self.assertEqual(restored_slot.omitted_evidence_count, before.omitted_evidence_count)
            self.assertEqual(restored_slot.evidence, before.evidence)
            self.assertEqual(restored_slot.exposure_reason, "FIONCLEX_CLEARED")
            with trace.open("a", encoding="utf-8") as output:
                output.write('2.000000 execve("/safe/helper", [], []) = 0\n')
            result = restored.poll(final=True)
            finding = restored.analyzer.findings[0]
            self.assertEqual(result["policy_decision"], "VIOLATION")
            self.assertEqual(finding["reason_code"], "FIONCLEX_CLEARED")
            self.assertTrue(finding["evidence_compacted"])
            self.assertEqual(finding["evidence_omitted_count"], before.omitted_evidence_count)
            self.assertLessEqual(len(finding["evidence_ids"]), MAX_CAUSAL_EVIDENCE + 1)

    def test_irrelevant_history_is_compacted_without_losing_event_count(self) -> None:
        analyzer = IncrementalAnalyzer(POLICY)
        for start in range(0, 5000, 500):
            analyzer.feed([
                Event(
                    event_id=f"p10:e{index + 1}", pid=10, seq=index + 1,
                    syscall="read", args='0, "", 0', ok=True, value=0,
                    raw=f'read(0, "", 0) = 0',
                    ref=RawRef("raw/trace.log.10", index + 1), timestamp=float(index),
                )
                for index in range(start, start + 500)
            ])
        self.assertEqual(analyzer.snapshot()["event_count"], 5000)
        self.assertEqual(analyzer.snapshot()["retained_evidence_event_count"], 0)
        self.assertEqual(analyzer.event_by_id, {})

    def test_active_fd_evidence_survives_memory_compaction(self) -> None:
        analyzer = IncrementalAnalyzer(POLICY)
        analyzer.feed([
            Event("p10:e1", 10, 1, "openat", 'AT_FDCWD, "/safe/secret", O_RDONLY', True, 3,
                  'openat(AT_FDCWD, "/safe/secret", O_RDONLY) = 3', RawRef("raw/trace.log.10", 1), 1.0),
            Event("p10:e2", 10, 2, "fcntl", "3, F_SETFD, 0", True, 0,
                  "fcntl(3, F_SETFD, 0) = 0", RawRef("raw/trace.log.10", 2), 2.0),
        ])
        self.assertEqual(set(analyzer.event_by_id), {"p10:e1", "p10:e2"})
        analyzer.feed([
            Event("p10:e3", 10, 3, "execve", '"/safe/helper", [], []', True, 0,
                  'execve("/safe/helper", [], []) = 0', RawRef("raw/trace.log.10", 3), 3.0),
        ])
        self.assertEqual(analyzer.findings[0]["reason_code"], "F_SETFD_CLEARED")
        self.assertEqual(analyzer.snapshot(in_progress=False)["event_count"], 3)

    def test_causal_proof_stays_bounded_for_two_hundred_thousand_updates(self) -> None:
        slot = Slot("open:10:1", False, ["p10:e1"])
        for index in range(200_000):
            slot.append_evidence(f"p10:e{index + 2}")
        self.assertEqual(len(slot.evidence), MAX_CAUSAL_EVIDENCE)
        self.assertEqual(slot.evidence[0], "p10:e1")
        self.assertEqual(slot.evidence[-1], "p10:e200001")
        self.assertEqual(slot.omitted_evidence_count, 200_001 - MAX_CAUSAL_EVIDENCE)

    def test_compacted_state_changes_keep_final_reason_and_key_path(self) -> None:
        analyzer = IncrementalAnalyzer(POLICY)

        def event(seq: int, syscall: str, args: str, value: int = 0) -> Event:
            return Event(
                f"p10:e{seq}", 10, seq, syscall, args, True, value,
                f"{syscall}({args}) = {value}", RawRef("raw/trace.log.10", seq), float(seq),
            )

        analyzer.feed([event(1, "openat", 'AT_FDCWD, "/safe/secret", O_RDONLY', 3)])
        sequence = 2
        for start in range(0, 6000, 500):
            batch: list[Event] = []
            for index in range(start, start + 500):
                if index % 2 == 0:
                    batch.append(event(sequence, "fcntl", "3, F_SETFD, FD_CLOEXEC"))
                else:
                    batch.append(event(sequence, "ioctl", "3, FIONCLEX"))
                sequence += 1
            analyzer.feed(batch)
            self.assertLessEqual(analyzer.snapshot()["max_causal_evidence_per_slot"], MAX_CAUSAL_EVIDENCE)
        analyzer.feed([event(sequence, "execve", '"/safe/helper", [], []')])
        finding = analyzer.findings[0]
        self.assertEqual(finding["reason_code"], "FIONCLEX_CLEARED")
        self.assertTrue(finding["evidence_compacted"])
        self.assertGreater(finding["evidence_omitted_count"], 5900)
        self.assertLessEqual(len(finding["evidence_ids"]), MAX_CAUSAL_EVIDENCE + 1)
        self.assertEqual(finding["evidence_ids"][0], "p10:e1")


if __name__ == "__main__":
    unittest.main()
