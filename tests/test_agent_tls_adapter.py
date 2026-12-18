from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tracechain_agent.tls_adapter import load_tls_events
from tracechain_agent.adapters import load_run_events


def row(direction: str, preview: str, *, sequence: int = 1, truncated: bool = False) -> dict[str, object]:
    return {
        "schema_version": "tracechain-tls-event-1.0",
        "sequence": sequence,
        "ktime_ns": 1000 + sequence,
        "pid": 42,
        "tid": 43,
        "direction": direction,
        "api": "SSL_write" if direction == "send" else "SSL_read",
        "ssl_pointer": "0x1234",
        "requested_bytes": 80,
        "returned_bytes": 80,
        "captured_bytes": 40 if truncated else 80,
        "truncated": truncated,
        "payload_sha256": "a" * 64,
        "digest_scope": "captured_prefix",
        "preview": preview,
        "preview_bytes": len(preview),
    }


class TlsAdapterTests(unittest.TestCase):
    def load(self, values: list[dict[str, object]]) -> tuple[list, list[str]]:
        with TemporaryDirectory() as raw:
            path = Path(raw) / "tls-events.jsonl"
            path.write_text("".join(json.dumps(value) + "\n" for value in values), encoding="utf-8")
            return load_tls_events(path)

    def test_strict_llm_markers_become_prompt_and_response(self) -> None:
        events, issues = self.load([
            row("send", 'POST /v1/chat/completions HTTP/1.1\\r\\n\\r\\n{"messages":['),
            row("receive", 'HTTP/1.1 200 OK\\r\\n\\r\\n{"choices":[', sequence=2),
        ])
        self.assertEqual([event.event_type for event in events], ["prompt", "response"])
        self.assertEqual(events[0].prompt_digest, "sha256:" + "a" * 64)
        self.assertEqual(events[0].source, "ebpf")
        self.assertEqual(issues, [])

    def test_unrecognized_tls_is_network_event_not_fake_prompt(self) -> None:
        events, issues = self.load([row("send", "GET /health HTTP/1.1")])
        self.assertEqual(events[0].event_type, "network_send")
        self.assertTrue(any("严格协议标记" in issue for issue in issues))

    def test_zero_preview_uses_bounded_loader_marker_without_persisting_content(self) -> None:
        request = row("send", "", sequence=1)
        request.update({"preview_bytes": 0, "semantic_hint": "prompt", "semantic_marker": '"messages"'})
        response = row("receive", "", sequence=2)
        response.update({"preview_bytes": 0, "semantic_hint": "response", "semantic_marker": '"choices"'})
        events, issues = self.load([request, response])
        self.assertEqual([event.event_type for event in events], ["prompt", "response"])
        self.assertEqual(events[0].attributes["semantic_classifier"], "bounded_payload_marker_no_preview")
        self.assertEqual(events[0].attributes["payload_preview"], "")
        self.assertEqual(issues, [])

    def test_inconsistent_loader_marker_is_rejected(self) -> None:
        forged = row("send", "", sequence=1)
        forged.update({"preview_bytes": 0, "semantic_hint": "response", "semantic_marker": '"choices"'})
        events, issues = self.load([forged])
        self.assertEqual(events, [])
        self.assertTrue(any("语义标记" in issue for issue in issues))

    def test_protocol_marker_split_across_tls_calls_is_reassembled_without_duplicate(self) -> None:
        values = [
            row("send", "POST /v1/chat/complet", sequence=1),
            row("send", "ions HTTP/1.1", sequence=2),
            row("send", " unrelated body", sequence=3),
            row("receive", 'HTTP/1.1 200 {"cho', sequence=4),
            row("receive", 'ices":[', sequence=5),
        ]
        events, issues = self.load(values)
        self.assertEqual(
            [event.event_type for event in events],
            ["network_send", "prompt", "network_send", "network_receive", "response"],
        )
        self.assertEqual(events[1].attributes["semantic_classifier"], "bounded_stream_marker")
        self.assertEqual(events[1].attributes["semantic_marker"], "/v1/chat/completions")
        self.assertEqual(events[1].attributes["semantic_reassembly_segments"], 2)
        self.assertEqual(events[4].attributes["semantic_classifier"], "bounded_stream_marker")
        self.assertEqual(issues, [])

    def test_reassembly_is_isolated_by_pid_ssl_pointer_and_direction(self) -> None:
        first = row("send", "POST /v1/chat/complet", sequence=1)
        other = row("send", "ions HTTP/1.1", sequence=2)
        other["ssl_pointer"] = "0x9999"
        events, issues = self.load([first, other])
        self.assertEqual([event.event_type for event in events], ["network_send", "network_send"])
        self.assertTrue(any("严格协议标记" in issue for issue in issues))

    def test_reassembly_state_eviction_is_fail_closed(self) -> None:
        values = []
        for sequence in range(1, 1026):
            item = row("send", "GET /health", sequence=sequence)
            item["ssl_pointer"] = f"0x{sequence:x}"
            values.append(item)
        events, issues = self.load(values)
        self.assertEqual(len(events), 1025)
        self.assertTrue(any("1024" in issue and "淘汰" in issue for issue in issues))

    def test_truncation_lowers_coverage_and_bad_digest_is_rejected(self) -> None:
        bad = row("send", '{"prompt":"hello"}', truncated=True)
        bad["payload_sha256"] = "not-a-digest"
        events, issues = self.load([bad])
        self.assertEqual(events, [])
        self.assertTrue(any("payload_sha256" in issue for issue in issues))
        good_events, _ = self.load([row("send", '{"prompt":"hello"}', truncated=True)])
        self.assertFalse(good_events[0].coverage_complete)

    def test_run_loader_projects_tls_collector_loss_fail_closed(self) -> None:
        with TemporaryDirectory() as raw:
            run_dir = Path(raw)
            evidence = run_dir / "raw"
            evidence.mkdir()
            (run_dir / "semantic-events.jsonl").write_text(json.dumps({
                "event_id": "register", "event_type": "agent_register",
                "timestamp_ns": 1, "source": "agent", "pid": 42,
                "agent_id": "coder", "session_id": "s1",
            }) + "\n", encoding="utf-8")
            (evidence / "tls-events.jsonl").write_text(
                json.dumps(row("send", 'POST /v1/chat/completions {"messages":[')) + "\n",
                encoding="utf-8",
            )
            (evidence / "tls-stats.json").write_text(json.dumps({
                "schema_version": "tracechain-tls-stats-1.0", "complete": False,
                "dropped": 1, "read_faults": 0, "pending_misses": 0,
                "budget_exhausted": False, "truncated_events": 0,
            }), encoding="utf-8")
            events, issues = load_run_events(run_dir)
        status = next(event for event in events if event.event_id == "tls-collector:status")
        self.assertFalse(status.coverage_complete)
        self.assertEqual(status.attributes["lost_events"], 1)
        self.assertTrue(any("strace" in issue for issue in issues))

    def test_failed_tls_observation_taints_even_existing_system_trace(self) -> None:
        with TemporaryDirectory() as raw:
            run_dir = Path(raw)
            evidence = run_dir / "raw"
            evidence.mkdir()
            (evidence / "trace.log.42").write_text("", encoding="utf-8")
            (run_dir / "semantic-events.jsonl").write_text(json.dumps({
                "event_id": "register", "event_type": "agent_register",
                "timestamp_ns": 1, "source": "agent", "pid": 42, "agent_id": "coder",
            }) + "\n", encoding="utf-8")
            (run_dir / "tls-observation.json").write_text(json.dumps({
                "schema_version": "tracechain-tls-observation-1.0",
                "state": "FAILED_CLOSED", "complete": False,
                "stderr": "libbpf: Operation not permitted",
            }), encoding="utf-8")
            _, issues = load_run_events(run_dir)
        self.assertTrue(any("TLS uprobe 观察失败关闭" in issue for issue in issues))
        self.assertTrue(any("Operation not permitted" in issue for issue in issues))


if __name__ == "__main__":
    unittest.main()
