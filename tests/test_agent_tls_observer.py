from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tracechain_agent.analyzer import load_agent_events
from tracechain_agent.contracts import parse_event
from tracechain_agent.identity import IdentityIndex
from tracechain_agent.tls_observer import TlsTarget, observe_tls, parse_target, resolve_targets


def policy() -> dict[str, object]:
    return {
        "schema_version": "2.0", "policy_id": "tls-product-test",
        "agents": [
            {"id": "coder", "workspace": "/tmp/work", "allow_shell": False},
            {"id": "reviewer", "workspace": "/tmp/work", "allow_shell": False},
        ],
        "protected_resources": [],
    }


class TlsObserverTests(unittest.TestCase):
    def test_target_contract_is_strict(self) -> None:
        self.assertEqual(parse_target("coder=123"), ("coder", 123))
        for value in ("coder", "coder=0", "bad id=12", "=12", "coder=x"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                parse_target(value)

    @patch("tracechain_agent.tls_observer._process_identity", return_value=(900, "/usr/bin/agent", "a" * 64))
    def test_policy_binding_rejects_unknown_agent_and_pid_alias(self, _: object) -> None:
        targets = resolve_targets(["coder=123", "reviewer=124"], policy())
        self.assertEqual([(item.agent_id, item.pid) for item in targets], [("coder", 123), ("reviewer", 124)])
        with self.assertRaisesRegex(ValueError, "不在策略"):
            resolve_targets(["operator=123"], policy())
        with self.assertRaisesRegex(ValueError, "同一 PID"):
            resolve_targets(["coder=123", "reviewer=123"], policy())

    def test_observation_writes_auditable_binding_and_requires_lifecycle(self) -> None:
        with TemporaryDirectory() as raw:
            root = Path(raw)
            run_dir = root / "run"
            (run_dir / "raw").mkdir(parents=True)
            (run_dir / "raw" / "trace.log.123").write_text("", encoding="utf-8")
            library = root / "libssl.so.3"; library.write_bytes(b"ELF")
            loader = root / "tracechain-ebpf-tls"; loader.write_bytes(b"ELF")
            target = TlsTarget("coder", 123, "/tmp/work", 900, "/usr/bin/agent", "a" * 64)

            def completed(command: list[str], **_: object) -> SimpleNamespace:
                stats = Path(command[command.index("--stats") + 1])
                output = Path(command[command.index("--out") + 1])
                ready = Path(command[command.index("--ready") + 1])
                output.write_text('{"schema_version":"tracechain-tls-event-1.0"}\n', encoding="utf-8")
                stats.write_text(json.dumps({
                    "schema_version": "tracechain-tls-stats-1.0", "complete": True,
                    "emitted": 1, "dropped": 0, "read_faults": 0, "pending_misses": 0,
                }), encoding="utf-8")
                ready.write_text(json.dumps({
                    "schema_version": "tracechain-tls-lifecycle-1.0", "state": "ATTACHED",
                }), encoding="utf-8")
                return SimpleNamespace(returncode=0, stdout="", stderr="")

            with (
                patch("tracechain_agent.tls_observer.platform.system", return_value="Linux"),
                patch("tracechain_agent.tls_observer.resolve_targets", return_value=[target]),
                patch("tracechain_agent.tls_observer.ebpf_capabilities", return_value={"tls": {"binary": str(loader)}}),
                patch("tracechain_agent.tls_observer.subprocess.run", side_effect=completed),
            ):
                result = observe_tls(
                    run_dir=run_dir, library=library, target_values=["coder=123"],
                    policy=policy(), policy_path=root / "policy.json", session_id="session-1",
                    max_bytes=256, preview_bytes=64, max_events=128, duration=1,
                )
            self.assertTrue(result["complete"])
            self.assertEqual(result["state"], "COMPLETED")
            self.assertEqual(result["event_count"], 1)
            self.assertIn("--max-events", result["command"])
            bindings, issues = load_agent_events(run_dir / "semantic-events.jsonl")
            self.assertEqual(issues, [])
            self.assertEqual(bindings[0].agent_id, "coder")
            self.assertEqual(bindings[0].attributes["identity_strength"], "pid_plus_proc_start_ticks")
            self.assertIn("cmdline_sha256", bindings[0].attributes)
            self.assertNotIn("cmdline", bindings[0].attributes)
            identity = IdentityIndex()
            self.assertEqual(identity.observe(bindings[0]).method, "operator_declared_pid")
            inherited = identity.observe(parse_event({
                "event_id": "kernel-1", "event_type": "file_open", "timestamp_ns": 2,
                "source": "ebpf", "pid": 123, "object": {"path": "/tmp/a"},
            }))
            self.assertEqual(inherited.agent_id, "coder")
            self.assertEqual(inherited.method, "operator_declared_pid")

    def test_untrusted_binding_method_cannot_spoof_attribution_label(self) -> None:
        event = parse_event({
            "event_id": "register-1", "event_type": "agent_register", "timestamp_ns": 1,
            "source": "agent", "pid": 123, "agent_id": "coder",
            "attributes": {"binding_method": "trusted_by_attacker"},
        })
        self.assertEqual(IdentityIndex().observe(event).method, "explicit")

    def test_tls_only_requires_explicit_opt_in(self) -> None:
        with TemporaryDirectory() as raw:
            root = Path(raw); run_dir = root / "run"; run_dir.mkdir()
            library = root / "libssl.so.3"; library.write_bytes(b"ELF")
            with patch("tracechain_agent.tls_observer.platform.system", return_value="Linux"):
                with self.assertRaisesRegex(ValueError, "--allow-tls-only"):
                    observe_tls(
                        run_dir=run_dir, library=library, target_values=["coder=123"],
                        policy=policy(), policy_path=root / "policy.json", session_id="s",
                        max_bytes=1, preview_bytes=0, max_events=1, duration=1,
                    )

    def test_auto_library_is_resolved_from_real_target_binding(self) -> None:
        with TemporaryDirectory() as raw:
            root = Path(raw)
            run_dir = root / "run"
            (run_dir / "raw").mkdir(parents=True)
            (run_dir / "raw" / "trace.log.123").write_text("", encoding="utf-8")
            library = root / "libssl.so.3"; library.write_bytes(b"ELF")
            loader = root / "tracechain-ebpf-tls"; loader.write_bytes(b"ELF")
            target = TlsTarget("coder", 123, "/tmp/work", 900, "/usr/bin/agent", "a" * 64)

            def completed(command: list[str], **_: object) -> SimpleNamespace:
                Path(command[command.index("--out") + 1]).write_text("", encoding="utf-8")
                Path(command[command.index("--stats") + 1]).write_text(json.dumps({
                    "schema_version": "tracechain-tls-stats-1.0", "complete": True,
                    "emitted": 0,
                }), encoding="utf-8")
                Path(command[command.index("--ready") + 1]).write_text(json.dumps({
                    "schema_version": "tracechain-tls-lifecycle-1.0", "state": "ATTACHED",
                }), encoding="utf-8")
                return SimpleNamespace(returncode=0, stdout="", stderr="")

            with (
                patch("tracechain_agent.tls_observer.platform.system", return_value="Linux"),
                patch("tracechain_agent.tls_observer.resolve_targets", return_value=[target]),
                patch("tracechain_agent.tls_observer.discover_ssl_library", return_value=library) as discover,
                patch("tracechain_agent.tls_observer.ebpf_capabilities", return_value={"tls": {"binary": str(loader)}}),
                patch("tracechain_agent.tls_observer.subprocess.run", side_effect=completed),
            ):
                result = observe_tls(
                    run_dir=run_dir, library=Path("auto"), target_values=["coder=123"],
                    policy=policy(), policy_path=root / "policy.json", session_id="session-1",
                    max_bytes=256, preview_bytes=0, max_events=128, duration=1,
                )
            discover.assert_called_once_with([123])
            self.assertEqual(result["library_selection"], "verified_process_maps_and_symbols")
            self.assertEqual(result["library"], str(library))


if __name__ == "__main__":
    unittest.main()
