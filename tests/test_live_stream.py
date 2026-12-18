from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from webapp.live_stream import JsonlCursor, project_alert, project_event, project_proof_event


class LiveStreamTests(unittest.TestCase):
    def test_alert_projection_keeps_evidence_but_hides_prompt_and_external_path(self) -> None:
        alert = {"alert_id": "a1", "reason_code": "AGENT_RESOURCE_DENIED", "agent_id": "coder",
                 "pid": 14, "trigger_event_id": "ebpf:4", "evidence_ids": ["agent:1", "ebpf:4"],
                 "object": {"path": "/home/user/private-token", "resource_id": "demo-config",
                            "prompt_preview": "SECRET-PROMPT"}}
        trigger = {"event_type": "file_open", "attributes": {"syscall": "openat", "ok": True,
                                                         "return_value": 10, "prompt_text": "SECRET-PROMPT"}}
        value = project_alert(alert, {"ebpf:4": trigger})
        self.assertEqual(value["observation"]["resource_id"], "demo-config")
        self.assertEqual(value["observation"]["path"], "")
        self.assertEqual(value["observation"]["return_value"], 10)
        self.assertNotIn("SECRET-PROMPT", json.dumps(value))
        self.assertNotIn("private-token", json.dumps(value))

    def test_proof_projection_omits_prompt_and_external_path(self) -> None:
        row = {"event_id": "agent:2", "event_type": "prompt", "agent_id": "coder",
               "pid": 14, "prompt_preview": "SECRET-PROMPT",
               "object": {"path": "/home/user/private-token"}}
        proof = project_proof_event(row)
        self.assertEqual(proof["id"], "agent:2")
        self.assertNotIn("SECRET-PROMPT", json.dumps(proof))
        self.assertNotIn("private-token", json.dumps(proof))

    def test_projection_never_exposes_prompt_body_or_uncontrolled_path(self) -> None:
        semantic = project_event({"event_id": "agent:1", "event_type": "prompt", "agent_id": "coder",
                                  "pid": 12, "prompt_preview": "SECRET-PROMPT", "turn_id": "t1"}, "agent")
        kernel = project_event({"sequence": 4, "syscall": "openat", "pid": 12,
                                "resolved_path": "/home/user/private-token"}, "ebpf")
        self.assertNotIn("SECRET-PROMPT", json.dumps(semantic))
        self.assertEqual(kernel["object"], "")
        self.assertEqual(kernel["id"], "ebpf:4")

    def test_cursor_waits_for_complete_jsonl_and_counts_actual_lines(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "ebpf-events.jsonl"
            row = json.dumps({"sequence": 7, "syscall": "execve", "pid": 123,
                              "path": "/tmp/tracechain-agent-lab/helper"})
            cursor = JsonlCursor()
            path.write_text(row[:20], encoding="utf-8")
            self.assertEqual(cursor.read(path, "ebpf"), (0, []))
            with path.open("a", encoding="utf-8") as stream:
                stream.write(row[20:] + "\n")
            count, events = cursor.read(path, "ebpf")
            self.assertEqual(count, 1)
            self.assertEqual(events[0]["id"], "ebpf:7")
            self.assertEqual(cursor.read(path, "ebpf"), (0, []))
