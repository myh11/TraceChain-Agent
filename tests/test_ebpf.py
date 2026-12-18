from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tracechain_fd.ebpf import (
    _bpffs_mount_status,
    _kernel_version_supported,
    _parse_kernel_version,
    _validate_ebpf_stats,
    _wait_for_target_hold,
    collect_ebpf,
    compile_kernel_guard_policy,
    ebpf_capabilities,
    probe_ebpf_collector,
    read_kernel_guard_audit,
    write_kernel_guard_policy_map,
)


class EbpfBackendTests(unittest.TestCase):
    def test_kernel_version_gate_accepts_5_15_or_newer_only(self) -> None:
        self.assertEqual(_parse_kernel_version("6.6.87.2-microsoft-standard-WSL2"), (6, 6, 87))
        self.assertEqual(_parse_kernel_version("5.15.0-107-generic"), (5, 15, 0))
        self.assertEqual(_parse_kernel_version("5.15-custom"), (5, 15, 0))
        self.assertIsNone(_parse_kernel_version("unknown"))
        self.assertTrue(_kernel_version_supported("5.15.0"))
        self.assertTrue(_kernel_version_supported("6.1.12"))
        self.assertFalse(_kernel_version_supported("5.14.21"))
        self.assertFalse(_kernel_version_supported("unknown"))

    def _policy(self, root: Path) -> dict[str, object]:
        target = root / "target"
        resource = root / "resource"
        target.write_bytes(b"target")
        resource.write_bytes(b"resource")
        return {
            "schema_version": "1.0", "policy_id": "kernel-guard-test",
            "protected_resources": [{"id": "secret", "kind": "regular_file", "path": str(resource)}],
            "target_roles": [{"id": "helper", "executable": str(target)}],
            "rules": [{
                "id": "deny", "boundary": "successful_exec", "target_role": "helper",
                "resource_id": "secret", "effect": "deny_inherited_handle",
            }],
            "allow_inherited": [],
        }

    def test_sources_are_implemented_without_claiming_this_windows_session_can_load_them(self) -> None:
        capability = ebpf_capabilities()
        self.assertTrue(capability["implemented"])
        self.assertTrue(all(capability["sources"].values()))
        self.assertTrue(capability["guard"]["incremental_index"]["implemented"])
        self.assertEqual(capability["guard"]["incremental_index"]["resource_limit"], 64)
        self.assertIn("map_pressure_metrics", capability["guard"]["incremental_index"]["resilience"])
        self.assertFalse(capability["guard"]["incremental_index"]["runtime_verified"])
        self.assertEqual(capability["tls"]["scope"], "explicit_pid_allowlist")
        self.assertEqual(capability["tls"]["privacy"]["default_preview_bytes"], 0)
        self.assertEqual(capability["tls"]["privacy"]["default_event_budget"], 10000)
        self.assertFalse(capability["tls"]["privacy"]["raw_payload_persisted"])
        if os.name != "nt":
            self.assertIn("release", capability["kernel"])
            self.assertIn("machine", capability["kernel"])
            self.assertIn("version_supported", capability["kernel"])
            self.assertIn("architecture_supported", capability["kernel"])
        if os.name == "nt":
            self.assertFalse(capability["collector"]["available"])
            self.assertFalse(capability["guard"]["available"])
            self.assertFalse(capability["tls"]["available"])

    def test_bpffs_probe_requires_a_real_bpf_mount(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            mountinfo = Path(raw) / "mountinfo"
            mountinfo.write_text(
                "31 22 0:27 / /sys rw,nosuid,nodev,noexec,relatime - sysfs sysfs rw\n"
                "32 31 0:27 /fs/bpf /sys/fs/bpf rw,nosuid,nodev - sysfs sysfs rw\n",
                encoding="utf-8",
            )
            mounted, filesystem = _bpffs_mount_status(mountinfo)
            self.assertFalse(mounted)
            self.assertEqual(filesystem, "sysfs")
            mountinfo.write_text(
                "40 31 0:34 / /sys/fs/bpf rw,nosuid,nodev,noexec,relatime - bpf bpf rw,mode=700\n",
                encoding="utf-8",
            )
            mounted, filesystem = _bpffs_mount_status(mountinfo)
            self.assertTrue(mounted)
            self.assertEqual(filesystem, "bpf")

    def test_bpffs_probe_does_not_accept_an_unmounted_directory(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            mountinfo = Path(raw) / "mountinfo"
            mountinfo.write_text(
                "31 22 0:27 / /sys rw,nosuid,nodev,noexec,relatime - sysfs sysfs rw\n",
                encoding="utf-8",
            )
            mounted, filesystem = _bpffs_mount_status(mountinfo)
        self.assertFalse(mounted)
        self.assertIsNone(filesystem)

    def test_collector_tracks_thread_groups_exec_identity_and_map_pressure_conservatively(self) -> None:
        project = Path(__file__).resolve().parents[1]
        source = (project / "ebpf" / "tracechain_collect.bpf.c").read_text(encoding="utf-8")
        loader = (project / "ebpf" / "tracechain_collect.c").read_text(encoding="utf-8")
        shared = (project / "ebpf" / "tracechain_shared.h").read_text(encoding="utf-8")
        for marker in (
            "tracked_thread_counts", "TC_CLONE_THREAD", "current_clone_kind",
            "BPF_CORE_READ(context, old_pid)", "sched_process_exit", "exit_cleanups",
            "BPF_CORE_READ(sk, __sk_common.skc_family)", "read_network_endpoint(pending)",
            "map_update_failures", "tracking_failures",
            "BPF_MAP_TYPE_HASH", "note_unmatched_call",
            "argument_faults", "pending->transferred_fds",
            "enter_ktime_ns", "event->ktime_ns = bpf_ktime_get_ns()",
        ):
            self.assertIn(marker, source + loader + shared)
        self.assertIn("stats->map_update_failures == 0", loader)
        self.assertIn("stats->tracking_failures == 0", loader)
        self.assertIn("skeleton->maps.tracked_thread_counts", loader)
        self.assertIn("bpf_spin_lock", source + shared)

    def test_collector_stats_fail_closed_on_map_or_tracking_loss(self) -> None:
        for field in ("map_update_failures", "tracking_failures", "lost_events"):
            stats = {
                "schema_version": "tracechain-ebpf-stats-1.0",
                "lifecycle_state": "COMPLETED",
                "complete": True,
                "entered": 1,
                "events": 0,
                "consumed_events": 0,
                field: 1,
            }
            self.assertFalse(_validate_ebpf_stats(stats), field)
            self.assertFalse(stats["complete"], field)
        self.assertTrue(_validate_ebpf_stats({
            "schema_version": "tracechain-ebpf-stats-1.0",
            "lifecycle_state": "COMPLETED",
            "complete": True,
            "entered": 0,
            "events": 0,
            "consumed_events": 0,
        }))
        mismatch = {
            "schema_version": "tracechain-ebpf-stats-1.0",
            "lifecycle_state": "COMPLETED",
            "complete": True,
            "entered": 2,
            "events": 1,
            "consumed_events": 1,
            "lost_events": 0,
        }
        self.assertFalse(_validate_ebpf_stats(mismatch))
        self.assertFalse(mismatch["complete"])
        consumer_gap = {
            "schema_version": "tracechain-ebpf-stats-1.0",
            "lifecycle_state": "COMPLETED",
            "complete": True,
            "entered": 2,
            "events": 2,
            "consumed_events": 1,
            "lost_events": 0,
        }
        self.assertFalse(_validate_ebpf_stats(consumer_gap))
        self.assertFalse(consumer_gap["complete"])

    def test_runtime_probe_requires_real_load_and_attach_confirmation(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            binary = Path(raw) / "collector"
            binary.write_bytes(b"ELF")
            capability = {"collector": {"available": True, "binary": str(binary), "reasons": []}}
            completed = SimpleNamespace(
                returncode=0,
                stdout='noise\n{"schema_version":"tracechain-ebpf-probe-1.0","load":true,"attach":true}\n',
                stderr="",
            )
            with patch("tracechain_fd.ebpf.subprocess.run", return_value=completed):
                result = probe_ebpf_collector(capability=capability)
        self.assertTrue(result["attempted"])
        self.assertTrue(result["available"])
        self.assertEqual(result["returncode"], 0)

    def test_runtime_probe_rejects_zero_exit_without_contract_payload(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            binary = Path(raw) / "collector"
            binary.write_bytes(b"ELF")
            capability = {"collector": {"available": True, "binary": str(binary), "reasons": []}}
            completed = SimpleNamespace(returncode=0, stdout="unexpected output\n", stderr="")
            with patch("tracechain_fd.ebpf.subprocess.run", return_value=completed):
                result = probe_ebpf_collector(capability=capability)
        self.assertFalse(result["available"])
        self.assertTrue(result["reasons"])

    def test_target_hold_contract_rejects_an_already_released_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            lifecycle = Path(raw) / "lifecycle.json"
            lifecycle.write_text(json.dumps({
                "schema_version": "tracechain-ebpf-lifecycle-1.0",
                "state": "TARGET_RELEASED", "child_pid": 321,
            }), encoding="utf-8")
            process = SimpleNamespace(poll=lambda: None)
            with self.assertRaisesRegex(RuntimeError, "绕过启动屏障"):
                _wait_for_target_hold(process, lifecycle, time.monotonic() + 0.1)

    def test_collect_ebpf_releases_held_target_only_after_callback(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            binary = root / "collector"
            binary.write_bytes(b"ELF")
            callback_pids: list[int] = []

            class FakeCollector:
                def __init__(self, read_fd: int, lifecycle: Path, stats: Path) -> None:
                    self.read_fd = os.dup(read_fd)
                    self.lifecycle = lifecycle
                    self.stats = stats
                    self.pid = 900
                    self.returncode: int | None = None
                    lifecycle.write_text(json.dumps({
                        "schema_version": "tracechain-ebpf-lifecycle-1.0",
                        "state": "TARGET_HELD", "child_pid": 321,
                    }), encoding="utf-8")

                def poll(self) -> int | None:
                    return self.returncode

                def communicate(self, timeout: float) -> tuple[str, str]:
                    token = os.read(self.read_fd, 1)
                    os.close(self.read_fd)
                    self.returncode = 0 if token == b"R" else 125
                    if token == b"R":
                        self.stats.write_text(json.dumps({
                            "schema_version": "tracechain-ebpf-stats-1.0",
                            "lifecycle_state": "COMPLETED", "complete": True,
                            "lost_events": 0, "entered": 0, "events": 0,
                            "consumed_events": 0,
                        }), encoding="utf-8")
                        self.lifecycle.write_text(json.dumps({
                            "schema_version": "tracechain-ebpf-lifecycle-1.0",
                            "state": "COMPLETED", "child_pid": -1,
                        }), encoding="utf-8")
                    return "", ""

            def fake_popen(command: list[str], **_: object) -> FakeCollector:
                release_fd = int(command[command.index("--release-fd") + 1])
                lifecycle = Path(command[command.index("--lifecycle") + 1])
                stats = Path(command[command.index("--stats") + 1])
                return FakeCollector(release_fd, lifecycle, stats)

            with patch("tracechain_fd.ebpf.ebpf_capabilities", return_value={
                "collector": {"available": True, "binary": str(binary), "reasons": []},
            }), patch("tracechain_fd.ebpf.subprocess.Popen", side_effect=fake_popen):
                result = collect_ebpf(
                    ["/bin/true"], root, 5,
                    before_target_release=lambda pid: callback_pids.append(pid) or {"tls_ready": True},
                )
                blocked_root = root / "blocked"
                blocked_root.mkdir()

                def reject_release(_: int) -> None:
                    raise RuntimeError("TLS 探针未就绪")

                blocked = collect_ebpf(
                    ["/bin/false"], blocked_root, 5,
                    before_target_release=reject_release,
                )
        self.assertEqual(callback_pids, [321], result)
        self.assertTrue(result["release_barrier"]["held"])
        self.assertTrue(result["release_barrier"]["callback_completed"])
        self.assertTrue(result["release_barrier"]["target_released"])
        self.assertEqual(result["release_callback_result"], {"tls_ready": True})
        self.assertIsNone(result["release_callback_error"])
        self.assertTrue(blocked["release_barrier"]["held"])
        self.assertFalse(blocked["release_barrier"]["callback_completed"])
        self.assertFalse(blocked["release_barrier"]["target_released"])
        self.assertTrue(blocked["safe_to_retry"])
        self.assertEqual(blocked["release_callback_error"], "TLS 探针未就绪")

    def test_kernel_policy_uses_inode_identity_and_writes_bounded_map_format(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            policy = self._policy(root)
            compiled = compile_kernel_guard_policy(policy)
            target_stat = Path(policy["target_roles"][0]["executable"]).stat()
            expected_device = (
                (os.major(target_stat.st_dev) << 32) | os.minor(target_stat.st_dev)
                if hasattr(os, "major") else target_stat.st_dev
            )
            self.assertEqual(compiled["targets"][0]["dev"], expected_device)
            self.assertEqual(compiled["targets"][0]["ino"], target_stat.st_ino)
            destination = write_kernel_guard_policy_map(compiled, root / "policy.map")
            lines = destination.read_text(encoding="ascii").splitlines()
            self.assertEqual(sum(line.startswith("T ") for line in lines), 1)
            self.assertEqual(sum(line.startswith("R ") for line in lines), 1)
            self.assertEqual(sum(line.startswith("P ") for line in lines), 1)
            self.assertEqual(compiled["resources"][0]["slot"], 0)

    def test_kernel_audit_loss_is_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "audit.jsonl"
            rows = [
                {"event": "exec_boundary", "outcome": "blocked", "fd": 4},
                {"event": "collector_status", "outcome": "incomplete", "lost_events": 2},
            ]
            path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
            audit = read_kernel_guard_audit(path)
        self.assertEqual(audit["blocked_count"], 1)
        self.assertEqual(audit["lost_events"], 2)
        self.assertFalse(audit["complete"])

    def test_kernel_audit_incomplete_scan_is_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "audit.jsonl"
            rows = [
                {"event": "exec_boundary", "outcome": "incomplete", "fd": -1},
                {"event": "collector_status", "outcome": "complete", "lost_events": 0},
            ]
            path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
            audit = read_kernel_guard_audit(path)
        self.assertEqual(audit["incomplete_count"], 1)
        self.assertFalse(audit["complete"])

    def test_kernel_audit_separates_incremental_hits_from_fallbacks(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "audit.jsonl"
            rows = [
                {
                    "event": "exec_boundary", "outcome": "would_block",
                    "decision_path": "incremental_index", "coverage_reason": "complete",
                },
                {
                    "event": "exec_boundary", "outcome": "would_block",
                    "decision_path": "bounded_scan", "coverage_reason": "shared_files",
                },
                {"event": "collector_status", "outcome": "complete", "lost_events": 0},
            ]
            path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
            audit = read_kernel_guard_audit(path)
        self.assertEqual(audit["incremental_index_hits"], 1)
        self.assertEqual(audit["bounded_scan_hits"], 1)
        self.assertEqual(audit["coverage_fallbacks"], 1)
        self.assertTrue(audit["complete"])

    def test_kernel_audit_exposes_map_pressure_and_lifecycle_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "audit.jsonl"
            rows = [
                {
                    "event": "exec_boundary", "outcome": "would_block",
                    "decision_path": "bounded_scan", "coverage_reason": "map_pressure",
                },
                {
                    "event": "collector_status", "outcome": "incomplete", "lost_events": 0,
                    "fd_state_updates": 20, "fd_state_deletes": 18,
                    "resource_count_creates": 4, "resource_count_deletes": 3,
                    "map_update_failures": 1, "tracking_failures": 1,
                    "witness_fallbacks": 2, "ancestry_recoveries": 1, "exit_cleanups": 3,
                },
            ]
            path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
            audit = read_kernel_guard_audit(path)
        self.assertEqual(audit["coverage_reasons"]["map_pressure"], 1)
        self.assertEqual(audit["runtime_stats"]["map_update_failures"], 1)
        self.assertEqual(audit["runtime_stats"]["ancestry_recoveries"], 1)
        self.assertEqual(audit["runtime_stats"]["exit_cleanups"], 3)
        self.assertFalse(audit["complete"])

    def test_kernel_incremental_index_rejects_more_than_64_resources(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            target = root / "target"
            target.write_bytes(b"target")
            resources = []
            rules = []
            for index in range(65):
                resource = root / f"resource-{index}"
                resource.write_bytes(str(index).encode("ascii"))
                resources.append({"id": f"secret-{index}", "kind": "regular_file", "path": str(resource)})
                rules.append({
                    "id": f"deny-{index}", "boundary": "successful_exec", "target_role": "helper",
                    "resource_id": f"secret-{index}", "effect": "deny_inherited_handle",
                })
            policy = {
                "schema_version": "1.0", "policy_id": "too-many-kernel-resources",
                "protected_resources": resources,
                "target_roles": [{"id": "helper", "executable": str(target)}],
                "rules": rules, "allow_inherited": [],
            }
            with self.assertRaisesRegex(ValueError, "64"):
                compile_kernel_guard_policy(policy)


if __name__ == "__main__":
    unittest.main()
