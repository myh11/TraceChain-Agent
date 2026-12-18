from __future__ import annotations

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tracechain_agent.analyzer import analyze_agent_events, load_agent_events
from tracechain_agent.semantic_import import import_semantic_jsonl


def mapping() -> dict[str, object]:
    return {
        "schema_version": "tracechain-semantic-mapping-1.0",
        "provider": "test-agent",
        "clock": {"field": "timestamp_ms", "domain": "wall", "unit": "ms"},
        "fields": {
            "event_type": "kind", "event_id": "id", "pid": "process.pid",
            "agent_id": "agent.id", "session_id": "session.id",
            "turn_id": "turn.id", "tool_call_id": "tool.call_id",
            "tool_name": "tool.name", "text": "message.content",
            "status": "tool.status",
        },
        "event_types": {
            "user.prompt": "prompt", "model.response": "response",
            "tool.start": "tool_call_start", "tool.end": "tool_call_end",
        },
    }


def policy() -> dict[str, object]:
    return {
        "schema_version": "2.0", "policy_id": "semantic-import-test",
        "protected_resources": [],
        "agents": [{
            "id": "coder", "workspace": "/tmp/work", "allow_shell": False,
            "allowed_network": [], "allow_resources": [], "write_paths": ["/tmp/work/**"],
        }],
    }


class AgentSemanticImportTests(unittest.TestCase):
    def _run(self, root: Path, *, registered: bool = True) -> tuple[Path, Path, Path]:
        run_dir = root / "run"; run_dir.mkdir()
        (run_dir / "agent-manifest.json").write_text(json.dumps({
            "clock_alignment": {
                "wall_start_ns": 1_000_000_000_000,
                "monotonic_start_ns": 5_000_000_000_000,
            }
        }), encoding="utf-8")
        if registered:
            (run_dir / "semantic-events.jsonl").write_text(json.dumps({
                "event_id": "register-1", "event_type": "agent_register",
                "timestamp_ns": 5_000_000_000_000, "source": "agent",
                "pid": 321, "tid": 321, "agent_id": "coder", "session_id": "session-1",
                "attributes": {"binding_method": "in_process_registration"},
            }) + "\n", encoding="utf-8")
        mapping_path = root / "mapping.json"
        mapping_path.write_text(json.dumps(mapping()), encoding="utf-8")
        source = root / "agent.jsonl"
        return run_dir, mapping_path, source

    def test_wall_clock_import_is_private_deterministic_and_auditable(self) -> None:
        with TemporaryDirectory() as raw:
            root = Path(raw); run_dir, mapping_path, source = self._run(root)
            secret = "do not persist this complete prompt"
            rows = [
                {"id": "p1", "kind": "user.prompt", "timestamp_ms": 1_000_001,
                 "process": {"pid": 321}, "agent": {"id": "coder"},
                 "session": {"id": "session-1"}, "turn": {"id": "turn-1"},
                 "message": {"content": secret}},
                {"id": "t1", "kind": "tool.start", "timestamp_ms": 1_000_002,
                 "process": {"pid": 321}, "agent": {"id": "coder"},
                 "tool": {"call_id": "call-1", "name": "shell"}},
                {"id": "ignored", "kind": "telemetry.heartbeat", "timestamp_ms": 1_000_003},
                {"id": "r1", "kind": "model.response", "timestamp_ms": 1_000_004,
                 "process": {"pid": 321}, "agent": {"id": "coder"},
                 "message": {"content": "done"}},
            ]
            source.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
            receipt = import_semantic_jsonl(
                run_dir=run_dir, input_path=source, mapping_path=mapping_path,
                default_session_id="session-1",
            )
            self.assertEqual(receipt["imported_events"], 3)
            self.assertEqual(receipt["skipped_unknown_events"], 1)
            self.assertTrue(receipt["coverage_complete"])
            stored = (run_dir / "semantic-events.jsonl").read_text(encoding="utf-8")
            self.assertNotIn(secret, stored)
            events, issues = load_agent_events(run_dir / "semantic-events.jsonl")
            self.assertEqual(issues, [])
            prompt = next(item for item in events if item.event_type == "prompt")
            self.assertEqual(prompt.timestamp_ns, 5_000_001_000_000)
            self.assertEqual(prompt.prompt_digest, "sha256:" + hashlib.sha256(secret.encode()).hexdigest())
            self.assertFalse(prompt.attributes["raw_content_persisted"])
            response = next(item for item in events if item.event_type == "response")
            self.assertIn("response_digest", response.attributes)
            with self.assertRaisesRegex(ValueError, "已经导入"):
                import_semantic_jsonl(run_dir=run_dir, input_path=source, mapping_path=mapping_path)
            Path(receipt["semantic_output"]).with_name(
                "semantic-import-" + receipt["input_sha256"][:16] + ".json"
            ).unlink()
            with self.assertRaisesRegex(ValueError, "已经存在"):
                import_semantic_jsonl(run_dir=run_dir, input_path=source, mapping_path=mapping_path)

    def test_unregistered_agent_is_rejected_or_explicitly_inconclusive(self) -> None:
        with TemporaryDirectory() as raw:
            root = Path(raw); run_dir, mapping_path, source = self._run(root, registered=False)
            source.write_text(json.dumps({
                "kind": "user.prompt", "timestamp_ms": 1_000_001,
                "agent": {"id": "coder"}, "message": {"content": "hello"},
            }) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "PID/session 与可信进程注册不匹配"):
                import_semantic_jsonl(run_dir=run_dir, input_path=source, mapping_path=mapping_path)
            self.assertFalse((run_dir / "semantic-events.jsonl").exists())
            receipt = import_semantic_jsonl(
                run_dir=run_dir, input_path=source, mapping_path=mapping_path,
                allow_unregistered=True,
            )
            self.assertFalse(receipt["coverage_complete"])
            events, issues = load_agent_events(run_dir / "semantic-events.jsonl")
            result = analyze_agent_events(events, policy(), issues)
            self.assertEqual(result["decision"], "INCONCLUSIVE")
            self.assertFalse(result["coverage"]["complete"])

    def test_registered_agent_cannot_claim_another_pid_or_session(self) -> None:
        with TemporaryDirectory() as raw:
            root = Path(raw); run_dir, mapping_path, source = self._run(root)
            for process, session in (({"pid": 999}, "session-1"), ({"pid": 321}, "other-session")):
                source.write_text(json.dumps({
                    "kind": "user.prompt", "timestamp_ms": 1_000_001,
                    "process": process, "agent": {"id": "coder"},
                    "session": {"id": session}, "message": {"content": "hello"},
                }) + "\n", encoding="utf-8")
                with self.subTest(process=process, session=session), self.assertRaisesRegex(
                    ValueError, "PID/session 与可信进程注册不匹配",
                ):
                    import_semantic_jsonl(run_dir=run_dir, input_path=source, mapping_path=mapping_path)

    def test_bad_line_is_atomic_and_external_registration_is_forbidden(self) -> None:
        with TemporaryDirectory() as raw:
            root = Path(raw); run_dir, mapping_path, source = self._run(root)
            before = (run_dir / "semantic-events.jsonl").read_bytes()
            source.write_text(
                json.dumps({"kind": "user.prompt", "timestamp_ms": 1_000_001,
                            "agent": {"id": "coder"}, "message": {"content": "ok"}})
                + "\n{broken}\n", encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "第 2 行"):
                import_semantic_jsonl(run_dir=run_dir, input_path=source, mapping_path=mapping_path)
            self.assertEqual((run_dir / "semantic-events.jsonl").read_bytes(), before)
            forbidden = mapping(); forbidden["event_types"] = {"agent.start": "agent_register"}
            mapping_path.write_text(json.dumps(forbidden), encoding="utf-8")
            source.write_text(json.dumps({"kind": "agent.start", "timestamp_ms": 1_000_001}) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "不能导入事件类型"):
                import_semantic_jsonl(run_dir=run_dir, input_path=source, mapping_path=mapping_path)


if __name__ == "__main__":
    unittest.main()
