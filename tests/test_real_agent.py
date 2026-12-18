from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tracechain_agent.real_agent import (
    live_agent_preflight, native_linux_executable, provider_actions, provider_command,
    redacted_provider_record,
)


class RealAgentTests(unittest.TestCase):
    def test_codex_stream_maps_tools_and_response_without_command(self) -> None:
        started = {"type": "item.started", "item": {"id": "call-1", "type": "command_execution", "command": "cat secret"}}
        completed = {"type": "item.completed", "item": {"id": "call-1", "type": "command_execution", "status": "completed", "aggregated_output": "secret"}}
        message = {"type": "item.completed", "item": {"id": "msg-1", "type": "agent_message", "text": "done"}}
        self.assertEqual(provider_actions("codex", started)[0]["kind"], "tool_start")
        self.assertEqual(provider_actions("codex", completed)[0]["kind"], "tool_end")
        self.assertEqual(provider_actions("codex", message), [{"kind": "response", "text": "done"}])
        redacted = redacted_provider_record("codex", completed)
        self.assertNotIn("command", redacted)
        self.assertNotIn("aggregated_output", redacted)
        self.assertNotIn("secret", str(redacted))

    def test_claude_stream_maps_tool_and_result(self) -> None:
        assistant = {"type": "assistant", "message": {"role": "assistant", "content": [{"type": "tool_use", "id": "u1", "name": "Bash", "input": {"command": "cat secret"}}]}}
        result = {"type": "result", "result": "finished"}
        self.assertEqual(provider_actions("claude", assistant)[0], {"kind": "tool_start", "call_id": "u1", "tool": "Bash"})
        self.assertEqual(provider_actions("claude", result), [{"kind": "response", "text": "finished"}])
        self.assertNotIn("cat secret", str(redacted_provider_record("claude", assistant)))

    def test_commands_use_stdin_and_never_dangerous_bypass(self) -> None:
        with patch.dict("os.environ", {}, clear=True):
            command = provider_command("codex", Path("/usr/bin/codex"), Path("/tmp/lab"))
        rendered = " ".join(command)
        self.assertEqual(command[-1], "-")
        self.assertIn("workspace-write", command)
        self.assertNotIn("dangerously", rendered)
        self.assertNotIn("API", rendered)
        pinned = provider_command("codex", Path("/usr/bin/codex"), Path("/tmp/lab"), "test-model")
        self.assertEqual(pinned[pinned.index("--model") + 1], "test-model")
        with self.assertRaises(ValueError):
            provider_command("codex", Path("/usr/bin/codex"), Path("/tmp/lab"), "bad model")

    def test_full_access_requires_declared_ephemeral_container(self) -> None:
        with patch.dict("os.environ", {"TRACECHAIN_PROVIDER_SANDBOX": "danger-full-access"}, clear=True):
            with self.assertRaises(ValueError):
                provider_command("codex", Path("/usr/bin/codex"), Path("/tmp/lab"))
        with patch.dict("os.environ", {
            "TRACECHAIN_PROVIDER_SANDBOX": "danger-full-access",
            "TRACECHAIN_EPHEMERAL_CONTAINER": "1",
        }, clear=True):
            command = provider_command("codex", Path("/usr/bin/codex"), Path("/tmp/lab"))
        self.assertIn("danger-full-access", command)

    def test_preflight_fails_closed_without_linux_or_consent(self) -> None:
        with TemporaryDirectory() as raw, patch("tracechain_agent.real_agent.platform.system", return_value="Windows"):
            checks, blockers, _ = live_agent_preflight(
                provider="codex", executable="definitely-missing-codex",
                workspace=Path(raw), consent_live_agent=False,
            )
        self.assertFalse(checks["linux_runtime"])
        self.assertFalse(checks["explicit_live_agent_consent"])
        self.assertFalse(checks["provider_executable_available"])
        self.assertTrue(any("费用" in item for item in blockers))

    def test_wsl_windows_cli_is_not_accepted_as_linux_agent(self) -> None:
        with TemporaryDirectory() as raw:
            mounted = Path(raw) / "codex.exe"
            mounted.write_bytes(b"MZ")
            self.assertFalse(native_linux_executable(mounted))
            native = Path(raw) / "codex"
            native.write_text("#!/bin/sh\n", encoding="utf-8")
            native.chmod(0o700)
            self.assertTrue(native_linux_executable(native))

    def test_claude_live_tool_execution_is_blocked_until_system_sandbox_exists(self) -> None:
        with self.assertRaises(ValueError):
            provider_command("claude", Path("/usr/bin/claude"), Path("/tmp/lab"))


if __name__ == "__main__":
    unittest.main()
