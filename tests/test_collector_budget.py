from __future__ import annotations

from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tracechain_fd.collector import (
    COLLECTOR_MODEL_VERSION,
    MODELED_FD_SYSCALLS,
    collect,
    collector_capabilities,
    resolve_collector_backend,
)
from tracechain_fd.model import FD_STATE_SYSCALLS, FD_TABLE_MUTATING_SYSCALLS


class CollectorBudgetTests(unittest.TestCase):
    def _collect(self, profile: str) -> tuple[dict[str, object], list[str]]:
        with tempfile.TemporaryDirectory() as temporary, patch(
            "tracechain_fd.collector.shutil.which", return_value="/usr/bin/strace"
        ), patch(
            "tracechain_fd.collector.subprocess.run",
            return_value=SimpleNamespace(returncode=0, stdout="OK\n", stderr=""),
        ) as runner:
            result = collect(["/bin/true"], Path(temporary), profile=profile, backend="strace")
            return result, runner.call_args.args[0]

    def test_focused_profile_adds_versioned_semantic_filter(self) -> None:
        result, command = self._collect("focused")
        self.assertEqual(result["collector_profile"], "focused")
        self.assertEqual(result["collector_model"], COLLECTOR_MODEL_VERSION)
        self.assertEqual(result["syscall_filter"], list(MODELED_FD_SYSCALLS))
        self.assertIn("-e", command)
        self.assertEqual(command[command.index("-e") + 1], "trace=" + ",".join(MODELED_FD_SYSCALLS))
        self.assertGreaterEqual(result["collector_ms"], 0)

    def test_filter_contract_covers_state_mutations_and_process_propagation(self) -> None:
        self.assertEqual(MODELED_FD_SYSCALLS, FD_STATE_SYSCALLS)
        self.assertTrue(set(FD_TABLE_MUTATING_SYSCALLS).issubset(MODELED_FD_SYSCALLS))
        self.assertTrue({"fork", "vfork", "clone", "clone3"}.issubset(MODELED_FD_SYSCALLS))

    def test_full_profile_does_not_filter_syscalls(self) -> None:
        result, command = self._collect("full")
        self.assertIsNone(result["syscall_filter"])
        self.assertNotIn("-e", command)

    def test_environment_overrides_are_merged_but_only_names_are_recorded(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, patch(
            "tracechain_fd.collector.shutil.which", return_value="/usr/bin/strace"
        ), patch(
            "tracechain_fd.collector.subprocess.run",
            return_value=SimpleNamespace(returncode=0, stdout="", stderr=""),
        ) as runner:
            result = collect(
                ["/bin/true"], Path(temporary), backend="strace",
                environment={"TRACECHAIN_GUARD_MODE": "audit", "TRACECHAIN_TEST_SECRET": "not-in-manifest"},
            )
            child_environment = runner.call_args.kwargs["env"]
            self.assertEqual(child_environment["TRACECHAIN_GUARD_MODE"], "audit")
            self.assertIn("PATH", child_environment)
            self.assertEqual(result["environment_override_names"], ["TRACECHAIN_GUARD_MODE", "TRACECHAIN_TEST_SECRET"])
            self.assertNotIn("not-in-manifest", str(result))

    def test_auto_fallback_is_explicit_and_ebpf_request_fails_closed(self) -> None:
        capabilities = {
            "ebpf": {"available": False, "implemented": True, "reasons": ["测试环境无 BPF 权限"]},
            "strace": {"available": True},
        }
        with patch("tracechain_fd.collector.collector_capabilities", return_value=capabilities):
            selected = resolve_collector_backend("auto")
            self.assertEqual(selected["selected"], "strace")
            self.assertIn("回退", selected["fallback_reason"])
            with self.assertRaisesRegex(RuntimeError, "eBPF 采集后端当前不可用"):
                resolve_collector_backend("ebpf")

    def test_capability_report_separates_implementation_from_runtime_availability(self) -> None:
        capability = collector_capabilities()
        self.assertTrue(capability["ebpf"]["implemented"])
        self.assertIsInstance(capability["ebpf"]["available"], bool)
        if capability["ebpf"]["available"]:
            self.assertFalse(capability["ebpf"]["reasons"])
        else:
            self.assertTrue(capability["ebpf"]["reasons"])

    def test_available_ebpf_is_selected_without_a_fallback_claim(self) -> None:
        with patch("tracechain_fd.collector.collector_capabilities", return_value={
            "ebpf": {"available": True, "reasons": []}, "strace": {"available": True},
        }), patch("tracechain_fd.collector.probe_ebpf_collector", return_value={
            "available": True, "reasons": [], "attempted": True,
        }) as probe:
            selected = resolve_collector_backend("auto")
            explicit = resolve_collector_backend("ebpf")
            forced_strace = resolve_collector_backend("strace")
        self.assertEqual(selected["selected"], "ebpf")
        self.assertIsNone(selected["fallback_reason"])
        self.assertEqual(explicit["selected"], "ebpf")
        self.assertEqual(forced_strace["selected"], "strace")
        self.assertEqual(probe.call_count, 1)

    def test_runtime_probe_failure_falls_back_for_auto_and_explicit_defers_to_loader(self) -> None:
        capabilities = {"ebpf": {"available": True, "reasons": []}, "strace": {"available": True}}
        probe = {"available": False, "reasons": ["加载被内核拒绝"], "attempted": True}
        with patch("tracechain_fd.collector.collector_capabilities", return_value=capabilities), patch(
            "tracechain_fd.collector.probe_ebpf_collector", return_value=probe,
        ):
            automatic = resolve_collector_backend("auto")
            explicit = resolve_collector_backend("ebpf")
        self.assertEqual(automatic["selected"], "strace")
        self.assertIn("工作负载尚未启动", automatic["fallback_reason"])
        self.assertEqual(explicit["selected"], "ebpf")

    def test_explicit_ebpf_loader_failure_does_not_fallback_or_claim_success(self) -> None:
        capabilities = {"ebpf": {"available": True, "reasons": []}, "strace": {"available": True}}
        failed_before_fork = {
            "returncode": 125, "stderr": "内核拒绝 BPF 加载", "end_reason": "program_or_collector_failed",
            "collector_failure": True, "safe_to_retry": True, "target_released": False,
        }
        with tempfile.TemporaryDirectory() as directory, patch(
            "tracechain_fd.collector.collector_capabilities", return_value=capabilities,
        ), patch(
            "tracechain_fd.collector.probe_ebpf_collector",
        ) as probe, patch(
            "tracechain_fd.collector.collect_ebpf", return_value=failed_before_fork,
        ), patch("tracechain_fd.collector.subprocess.run") as strace_runner:
            with self.assertRaisesRegex(RuntimeError, "显式eBPF请求不允许静默降级"):
                collect(["/bin/true"], Path(directory), profile="focused", backend="ebpf")
        probe.assert_not_called()
        strace_runner.assert_not_called()

    def test_unknown_profile_and_backend_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(ValueError, "未知采集配置"):
                collect(["/bin/true"], Path(temporary), profile="magic")
        with self.assertRaisesRegex(ValueError, "未知采集后端"):
            resolve_collector_backend("magic")

    def test_ebpf_dispatch_preserves_shared_model_and_real_raw_summary(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)

            def fake_collect(command, run_dir, timeout, working_directory, environment):
                raw = run_dir / "raw"
                raw.mkdir(parents=True)
                (raw / "trace.log").write_text('1 1.0 close(3) = 0\n', encoding="utf-8")
                return {"returncode": 0, "stdout": "", "stderr": "", "end_reason": "normal_exit", "collector_ms": 1.0, "ebpf": {"complete": True, "lost_events": 0}}

            with patch("tracechain_fd.collector.resolve_collector_backend", return_value={
                "selected": "ebpf", "fallback_reason": None, "capabilities": {},
            }), patch("tracechain_fd.collector.collect_ebpf", side_effect=fake_collect):
                result = collect(["/bin/true"], root, profile="focused", backend="ebpf")
        self.assertEqual(result["collector_backend"], "ebpf")
        self.assertEqual(result["collector_model"], "fd-state-ebpf-v1")
        self.assertEqual(result["raw_file_count"], 1)
        self.assertTrue(result["ebpf"]["complete"])

    def test_ebpf_refuses_full_and_source_stack_modes(self) -> None:
        available = {"selected": "ebpf", "fallback_reason": None, "capabilities": {}}
        with tempfile.TemporaryDirectory() as temporary, patch(
            "tracechain_fd.collector.resolve_collector_backend", return_value=available
        ):
            with self.assertRaisesRegex(RuntimeError, "只实现"):
                collect(["/bin/true"], Path(temporary), profile="full", backend="ebpf")
            with self.assertRaisesRegex(RuntimeError, "SourceLens"):
                collect(["/bin/true"], Path(temporary), profile="focused", backend="ebpf", stack_traces=True)

    def test_pre_exec_ebpf_failure_can_fallback_without_double_execution(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)

            def fail_before_target(command, run_dir, timeout, working_directory, environment):
                raw = run_dir / "raw"
                raw.mkdir(parents=True)
                (raw / "trace.log").write_text("", encoding="utf-8")
                return {
                    "returncode": 125, "stderr": "load denied", "end_reason": "program_or_collector_failed",
                    "collector_failure": True, "safe_to_retry": True, "target_released": False,
                    "ebpf_lifecycle": {"state": "ATTACHED_NO_TARGET"},
                }

            with patch("tracechain_fd.collector.resolve_collector_backend", return_value={
                "selected": "ebpf", "fallback_reason": None, "capabilities": {},
            }), patch("tracechain_fd.collector.collect_ebpf", side_effect=fail_before_target), patch(
                "tracechain_fd.collector.shutil.which", return_value="/usr/bin/strace",
            ), patch("tracechain_fd.collector.subprocess.run", return_value=SimpleNamespace(
                returncode=0, stdout="OK", stderr="",
            )) as runner:
                result = collect(["/bin/true"], root, profile="focused", backend="auto")
        self.assertEqual(result["collector_backend"], "strace")
        self.assertTrue(result["ebpf_fallback"]["safe_to_retry"])
        self.assertIn("不会重复执行", result["collector_fallback_reason"])
        self.assertEqual(runner.call_count, 1)

    def test_post_release_ebpf_failure_never_retries_workload(self) -> None:
        failure = {
            "returncode": None, "stderr": "consumer failed", "end_reason": "timeout",
            "collector_failure": True, "safe_to_retry": False, "target_released": True,
            "ebpf_lifecycle": {"state": "TARGET_RELEASED"},
        }
        with tempfile.TemporaryDirectory() as temporary, patch(
            "tracechain_fd.collector.resolve_collector_backend", return_value={
                "selected": "ebpf", "fallback_reason": None, "capabilities": {},
            },
        ), patch("tracechain_fd.collector.collect_ebpf", return_value=failure), patch(
            "tracechain_fd.collector.subprocess.run",
        ) as strace_runner:
            with self.assertRaisesRegex(RuntimeError, "禁止自动重试"):
                collect(["/bin/true"], Path(temporary), profile="focused", backend="auto")
        strace_runner.assert_not_called()


if __name__ == "__main__":
    unittest.main()
