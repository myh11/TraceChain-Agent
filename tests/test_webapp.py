from __future__ import annotations

import json
import hashlib
from contextlib import closing
from http import HTTPStatus
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from webapp.database import agent_summary, connect, create_task, get_agent_run, get_run, get_task, list_runs, list_tasks, page_agent_runs, page_runs, summary, sync_runs, update_task
from webapp.server import AppServer, Handler, _analysis_summary, _clean_task_log, _decode_wsl_output, _kernel_validation_directory, _select_wsl_distribution, _task_command, _task_completion_log, _task_failure_reason, load_agent_run_detail, load_competition_readiness, load_kernel_capabilities, load_run_detail


class WebDatabaseTests(unittest.TestCase):
    def test_agent_failure_explains_failed_coverage_check(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "summary.json").write_text(json.dumps({"runs": [{
                "backend": "strace", "checks": {"coverage_complete": False, "required_alerts": True},
            }]}), encoding="utf-8")
            result = root / "run-1"
            result.mkdir()
            (result / "agent-result.json").write_text(json.dumps({
                "coverage": {"issues": ["事件 strace:p123:e11 标记为证据不完整"]},
            }), encoding="utf-8")
            reason = _task_failure_reason("agent", root, 1)
            self.assertIn("采集证据不完整", reason)
            self.assertIn("strace", reason)
            self.assertIn("strace:p123:e11", reason)
            self.assertEqual(_task_failure_reason("demo", root, 1), "采集或分析进程退出码 1")

    def test_agent_command_uses_submitted_policy_snapshot(self) -> None:
        command = " ".join(_task_command("agent", "fd_leak", "policy123", wsl_distribution="Ubuntu", agent_policy_snapshot=True))
        self.assertIn("--policy runs/online-tasks/policy123/agent-policy.json", command)

    def test_readiness_marks_latest_continuous_run_stale_after_source_change(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            runs = root / "runs"
            runs.mkdir()
            code = root / "module.py"
            code.write_text("old", encoding="utf-8")
            manifest = root / "SHA256SUMS.txt"
            manifest.write_text(hashlib.sha256(code.read_bytes()).hexdigest() + "  module.py\n", encoding="utf-8")
            legacy = runs / "competition-readiness-proj32-final"
            legacy.mkdir()
            (legacy / "summary.json").write_text(json.dumps({
                "schema_version": "competition-readiness-2.0-proj32", "status": "TECHNICAL_PASS_FORMAL_BLOCKED",
                "technical_pass": True, "formal_pass": False,
                "technical_checks": {"old": {"passed": True, "detail": "历史证据"}},
                "formal_checks": {"deck": {"passed": False, "detail": "待提交"}},
            }), encoding="utf-8")
            latest = runs / "proj32-docker-competition-new"
            latest.mkdir()
            stages = []
            acceptance_id = "test-continuous-chain"
            previous_link = None
            for index, name in enumerate(("equivalence", "tls", "atomic", "real_agent", "performance_matrix"), 1):
                stage = latest / name
                stage.mkdir()
                source = stage / "summary.json"
                source.write_text("{}", encoding="utf-8")
                summary_hash = hashlib.sha256(source.read_bytes()).hexdigest()
                link = {"acceptance_id": acceptance_id, "index": index, "stage": name,
                        "summary_sha256": summary_hash, "previous_sha256": previous_link}
                link_hash = hashlib.sha256(json.dumps(link, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
                stages.append({"name": name, "status": "PASS", "passed": True,
                               "summary_sha256": summary_hash, "continuity_checks": {"same_boot_id": True},
                               "evidence_link": {**link, "link_sha256": link_hash}})
                previous_link = link_hash
            (latest / "summary.json").write_text(json.dumps({
                "profile": "competition", "created_utc": "2026-11-18T00:00:00+00:00",
                "status": "PASS", "evidence_chain_valid": True, "stages": stages,
                "acceptance_id": acceptance_id, "evidence_chain_head": previous_link,
                "initial_attestation": {"source_manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest()},
            }), encoding="utf-8")
            fresh = load_competition_readiness(runs)
            self.assertTrue(fresh["technical_pass"])
            self.assertEqual(fresh["continuous_acceptance"]["status"], "PASS")
            code.write_text("new", encoding="utf-8")
            stale = load_competition_readiness(runs)
            self.assertFalse(stale["technical_pass"])
            self.assertEqual(stale["continuous_acceptance"]["status"], "STALE_SOURCE")
            code.write_text("old", encoding="utf-8")
            tampered = json.loads((latest / "summary.json").read_text(encoding="utf-8"))
            tampered["stages"][2]["evidence_link"]["previous_sha256"] = "forged"
            (latest / "summary.json").write_text(json.dumps(tampered), encoding="utf-8")
            broken = load_competition_readiness(runs)
            self.assertEqual(broken["continuous_acceptance"]["status"], "FAIL")
            newest = runs / "custom-correctness-audit"
            newest.mkdir()
            (newest / "summary.json").write_text(json.dumps({
                "profile": "competition", "created_utc": "2026-11-19T00:00:00+00:00",
                "status": "FAIL", "stages": [{"name": "equivalence", "status": "FAIL"}],
            }), encoding="utf-8")
            current = load_competition_readiness(runs)
            self.assertEqual(current["continuous_acceptance"]["run_id"], newest.name)
            self.assertEqual(current["continuous_acceptance"]["status"], "FAIL")

    def test_kernel_evidence_prefers_strict_bpffs_validation(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            runs = Path(raw)
            legacy = runs / "ebpf-kernel-validation-final"
            strict = runs / "ebpf-kernel-validation-bpffs-final"
            newest = runs / "ebpf-kernel-validation-strict-final"
            legacy.mkdir()
            strict.mkdir()
            newest.mkdir()
            (legacy / "summary.json").write_text("{}", encoding="utf-8")
            (strict / "summary.json").write_text("{}", encoding="utf-8")
            (newest / "summary.json").write_text("{}", encoding="utf-8")
            self.assertEqual(_kernel_validation_directory(runs), newest.resolve())
            (newest / "summary.json").unlink()
            self.assertEqual(_kernel_validation_directory(runs), strict.resolve())
            (strict / "summary.json").unlink()
            self.assertEqual(_kernel_validation_directory(runs), legacy.resolve())

    def test_run_archive_uses_stable_cursor_pagination_and_server_side_filters(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            with closing(connect(Path(raw) / "test.db")) as db:
                for index in range(1, 7):
                    decision = "VIOLATION" if index % 2 else "PASS"
                    db.execute(
                        "INSERT INTO runs (source_path, run_id, fixture_case, created_utc, policy_decision, "
                        "repair_status, function_status, coverage_status, pipeline_status, finding_count, "
                        "issue_count, event_count, report_exists, updated_utc) "
                        "VALUES (?, ?, ?, ?, ?, NULL, 'pass', 'within_declared_scope', 'complete', 0, 0, ?, 0, ?)",
                        (f"/run/{index}", f"run-{index}", f"service-{index}", f"2026-10-{index:02d}T00:00:00+00:00", decision, index, f"2026-10-{index:02d}T00:00:00+00:00"),
                    )
                db.commit()

                first = page_runs(db, limit=2)
                second = page_runs(db, limit=2, cursor=first["next_cursor"])
                third = page_runs(db, limit=2, cursor=second["next_cursor"])
                self.assertEqual([item["id"] for item in first["items"]], [6, 5])
                self.assertEqual([item["id"] for item in second["items"]], [4, 3])
                self.assertEqual([item["id"] for item in third["items"]], [2, 1])
                self.assertEqual((first["total"], first["page_count"]), (6, 3))
                self.assertEqual(second["previous_cursor"], None)
                self.assertEqual(third["previous_cursor"], first["next_cursor"])
                self.assertFalse(third["has_more"])

                filtered = page_runs(db, limit=5, decision="VIOLATION", search="service")
                self.assertEqual(filtered["total"], 3)
                self.assertTrue(all(item["policy_decision"] == "VIOLATION" for item in filtered["items"]))
                literal_wildcard = page_runs(db, search="service_%")
                self.assertEqual(literal_wildcard["total"], 0)

    def test_run_archive_endpoint_rejects_invalid_cursor(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            frontend = root / "frontend"
            runs = root / "runs"
            frontend.mkdir()
            runs.mkdir()
            server = AppServer(("127.0.0.1", 0), Handler)
            server.db_path = root / "test.db"
            server.runs_dir = runs
            server.frontend_dir = frontend
            with closing(connect(server.db_path)):
                pass
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                with self.assertRaises(HTTPError) as context:
                    urlopen(f"http://127.0.0.1:{server.server_port}/api/runs?cursor=bad", timeout=3)
                self.assertEqual(context.exception.code, HTTPStatus.BAD_REQUEST)
                payload = json.loads(context.exception.read().decode("utf-8"))
                self.assertIn("正整数", payload["error"])
                with self.assertRaises(HTTPError) as limit_context:
                    urlopen(f"http://127.0.0.1:{server.server_port}/api/runs?limit=0", timeout=3)
                self.assertEqual(limit_context.exception.code, HTTPStatus.BAD_REQUEST)
            finally:
                server.shutdown()
                server.server_close()
                worker.join(timeout=3)

    def test_competition_readiness_endpoint_uses_bounded_real_summary(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            frontend = root / "frontend"
            run = root / "runs" / "competition-readiness-final"
            frontend.mkdir()
            run.mkdir(parents=True)
            summary_value = {
                "schema_version": "competition-readiness-1.0",
                "created_utc": "2026-10-26T00:00:00+00:00",
                "status": "TECHNICAL_PASS_FORMAL_BLOCKED",
                "technical_pass": True,
                "formal_pass": False,
                "technical_checks": {"真实 Linux 集成": {"passed": True, "detail": "41/41"}},
                "formal_checks": {"项目许可证": {"passed": False, "detail": "待选择"}},
            }
            (run / "summary.json").write_text(json.dumps(summary_value), encoding="utf-8")
            (run / "report.html").write_text("<html>readiness</html>", encoding="utf-8")
            kernel_run = root / "runs" / "ebpf-kernel-validation-final"
            kernel_run.mkdir()
            kernel_value = {
                "schema_version": "ebpf-kernel-validation-1.0",
                "created_utc": "2026-10-27T00:00:00+00:00",
                "status": "COMPILED_RUNTIME_BLOCKED",
                "platform": "Linux-test",
                "capabilities": {
                    "implemented": True,
                    "kernel": {
                        "release": "6.6.0-test", "minimum_version": [5, 15],
                        "version_supported": True, "machine": "x86_64",
                        "architecture_supported": True, "btf": True,
                        "bpffs": True, "bpffs_type": "bpf", "bpffs_mountpoint": "/sys/fs/bpf",
                        "lsm": [], "effective_capabilities": "0x0",
                        "unprivileged_bpf_disabled": "2",
                    },
                    "collector": {"available": False, "reasons": ["缺少CAP_BPF"]},
                    "guard": {
                        "available": False, "reasons": ["LSM未启用bpf"],
                        "incremental_index": {
                            "implemented": True, "runtime_verified": False, "resource_limit": 64,
                            "tracked_mutations": ["open", "dup", "SCM_RIGHTS"],
                            "fallback": "bounded_fd_scan_fail_closed",
                            "resilience": ["map_pressure_metrics", "backup_witness", "ancestry_recovery", "exit_cleanup"],
                        },
                    },
                },
                "binaries": {
                    "collector": {"sha256": "a" * 64},
                    "guard": {"sha256": "b" * 64},
                },
                "workload_smoke": {
                    "passed": True,
                    "runs": [{"mode": mode, "returncode": 0} for mode in ("open", "cloexec", "highfd", "scm", "shared")],
                    "invalid_mode": {"returncode": 2, "passed": True},
                },
                "load_probes": {"collector": {"returncode": 125}, "guard": {"returncode": 125}},
            }
            (kernel_run / "summary.json").write_text(json.dumps(kernel_value), encoding="utf-8")
            (kernel_run / "report.html").write_text("<html>kernel</html>", encoding="utf-8")
            model_run = root / "runs" / "kernel-index-model-final"
            model_run.mkdir()
            (model_run / "summary.json").write_text(json.dumps({
                "schema_version": "kernel-index-model-check-1.0", "status": "PASS",
                "scope": "deterministic_userspace_model_not_kernel_runtime",
                "metrics": {
                    "operations": 128000, "exec_checks": 12160, "false_negatives": 0,
                    "false_positives": 0, "index_oracle_mismatches": 0,
                    "fail_closed_with_exposure": 70,
                },
                "explicit_scenarios": {"witness": True, "map压力": True},
                "deterministic_trace_sha256": "c" * 64,
            }), encoding="utf-8")
            (model_run / "report.html").write_text("<html>model</html>", encoding="utf-8")
            tls_run = root / "runs" / "tls-uprobe-validation-final"
            tls_run.mkdir()
            (tls_run / "summary.json").write_text(json.dumps({
                "schema_version": "tracechain-tls-uprobe-validation-1.0",
                "status": "COMPILED_RUNTIME_BLOCKED",
                "capabilities": {
                    "scope": "explicit_pid_allowlist",
                    "privacy": {
                        "max_capture_bytes": 512, "max_preview_bytes": 128,
                        "default_event_budget": 10000,
                    },
                },
                "artifacts": {
                    "loader": {"sha256": "d" * 64},
                    "bpf_object": {"sha256": "e" * 64},
                },
                "workload_smoke": {"passed": True},
                "load_probe": {"passed": False, "returncode": 1},
                "blockers": ["缺少 CAP_BPF"],
            }), encoding="utf-8")
            (tls_run / "report.html").write_text("<html>tls-uprobe</html>", encoding="utf-8")
            atomic_run = root / "runs" / "agent-atomic-acceptance-final"
            atomic_run.mkdir()
            (atomic_run / "summary.json").write_text(json.dumps({
                "schema_version": "tracechain-agent-atomic-acceptance-1.0",
                "status": "BLOCKED_RUNTIME_CAPABILITY",
                "checks": {
                    "preexec_blocked": True, "target_not_released": True,
                    "target_not_created": True, "incomplete_not_reported_safe": True,
                    "blocker_recorded": True, "stable_exit_code": True,
                },
                "target_created": False,
                "monitor": {
                    "state": "BLOCKED_PRE_EXEC", "complete": False,
                    "target_released": False,
                },
                "blockers": ["缺少 CAP_BPF"],
            }), encoding="utf-8")
            (atomic_run / "report.html").write_text("<html>atomic-dual-probe</html>", encoding="utf-8")
            equivalence_run = root / "runs" / "agent-ebpf-equivalence-final"
            equivalence_run.mkdir()
            (equivalence_run / "summary.json").write_text(json.dumps({
                "schema_version": "tracechain-agent-ebpf-equivalence-1.0",
                "status": "PASS", "workloads_executed": True,
                "runtime_probe": {"available": True},
                "metrics": {
                    "semantic_equivalence_rate": 100.0, "ebpf_lost_events": 0,
                    "case_count": 2,
                },
            }), encoding="utf-8")
            (equivalence_run / "report.html").write_text("<html>equivalence</html>", encoding="utf-8")
            projection = load_competition_readiness(root / "runs")
            self.assertEqual((projection["technical_passed"], projection["technical_total"]), (1, 1))
            self.assertEqual((projection["formal_passed"], projection["formal_total"]), (0, 1))
            kernel_projection = load_kernel_capabilities(root / "runs")
            self.assertTrue(kernel_projection["collector"]["built"])
            self.assertTrue(kernel_projection["kernel"]["version_supported"])
            self.assertTrue(kernel_projection["kernel"]["architecture_supported"])
            self.assertEqual(kernel_projection["kernel"]["release"], "6.6.0-test")
            self.assertEqual(kernel_projection["kernel"]["bpffs_type"], "bpf")
            self.assertFalse(kernel_projection["collector"]["runtime_available"])
            self.assertTrue(kernel_projection["collector"]["runtime_verified"])
            self.assertEqual(
                kernel_projection["collector_runtime_evidence"]["semantic_equivalence_rate"], 100.0,
            )
            self.assertTrue(kernel_projection["guard"]["incremental_index"]["implemented"])
            self.assertEqual(kernel_projection["guard"]["incremental_index"]["resource_limit"], 64)
            self.assertEqual(len(kernel_projection["guard"]["incremental_index"]["resilience"]), 4)
            self.assertEqual(kernel_projection["validation_workload"]["passed_modes"], 5)
            self.assertTrue(kernel_projection["validation_workload"]["invalid_mode_rejected"])
            self.assertEqual(kernel_projection["model_verification"]["operations"], 128000)
            self.assertEqual(kernel_projection["model_verification"]["false_negatives"], 0)
            self.assertTrue(kernel_projection["tls_uprobe"]["built"])
            self.assertTrue(kernel_projection["tls_uprobe"]["function_smoke_passed"])
            self.assertFalse(kernel_projection["tls_uprobe"]["runtime_verified"])
            self.assertEqual(kernel_projection["tls_uprobe"]["default_event_budget"], 10000)
            self.assertTrue(kernel_projection["atomic_acceptance"]["available"])
            self.assertFalse(kernel_projection["atomic_acceptance"]["runtime_verified"])
            self.assertEqual(kernel_projection["atomic_acceptance"]["checks_passed"], 6)
            self.assertEqual(kernel_projection["atomic_acceptance"]["checks_total"], 6)
            self.assertFalse(kernel_projection["atomic_acceptance"]["target_released"])
            self.assertEqual(kernel_projection["safe_fallback"]["contract"], "PRE_EXEC_ONLY")
            self.assertTrue(kernel_projection["safe_fallback"]["probe_first_atomic_release"])
            self.assertIn("TARGET_HELD", kernel_projection["safe_fallback"]["lifecycle_states"])

            server = AppServer(("127.0.0.1", 0), Handler)
            server.db_path = root / "test.db"
            server.runs_dir = root / "runs"
            server.frontend_dir = frontend
            with closing(connect(server.db_path)):
                pass
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                response = json.loads(urlopen(f"http://127.0.0.1:{server.server_port}/api/readiness", timeout=3).read().decode("utf-8"))
                self.assertEqual(response["status"], "TECHNICAL_PASS_FORMAL_BLOCKED")
                self.assertTrue(response["technical_pass"])
                self.assertFalse(response["formal_pass"])
                report = urlopen(f"http://127.0.0.1:{server.server_port}/api/readiness/report", timeout=3)
                self.assertIn(b"readiness", report.read())
                kernel = json.loads(urlopen(f"http://127.0.0.1:{server.server_port}/api/kernel-capabilities", timeout=3).read().decode("utf-8"))
                self.assertEqual(kernel["status"], "COMPILED_RUNTIME_BLOCKED")
                self.assertEqual(kernel["collector"]["probe_returncode"], 125)
                self.assertTrue(kernel["validation_workload"]["passed"])
                self.assertEqual(kernel["model_verification"]["exec_checks"], 12160)
                kernel_report = urlopen(f"http://127.0.0.1:{server.server_port}/api/kernel-capabilities/report", timeout=3)
                self.assertIn(b"kernel", kernel_report.read())
                model_report = urlopen(f"http://127.0.0.1:{server.server_port}/api/kernel-capabilities/model-report", timeout=3)
                self.assertIn(b"model", model_report.read())
                tls_report = urlopen(f"http://127.0.0.1:{server.server_port}/api/kernel-capabilities/tls-report", timeout=3)
                self.assertIn(b"tls-uprobe", tls_report.read())
                atomic_report = urlopen(f"http://127.0.0.1:{server.server_port}/api/kernel-capabilities/atomic-report", timeout=3)
                self.assertIn(b"atomic-dual-probe", atomic_report.read())
            finally:
                server.shutdown()
                server.server_close()
                worker.join(timeout=3)

    def test_policy_preview_endpoint_compiles_deny_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            frontend = root / "frontend"
            runs = root / "runs"
            frontend.mkdir()
            runs.mkdir()
            server = AppServer(("127.0.0.1", 0), Handler)
            server.db_path = root / "test.db"
            server.runs_dir = runs
            server.frontend_dir = frontend
            with closing(connect(server.db_path)):
                pass
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                body = json.dumps({
                    "policy_id": "web-test", "resources": [{"id": "secret", "path": "/safe/secret"}],
                    "targets": [{"id": "helper", "executable": "/safe/helper"}], "allow": [],
                }).encode("utf-8")
                request = Request(f"http://127.0.0.1:{server.server_port}/api/policy/preview", data=body, headers={"Content-Type": "application/json"})
                response = json.loads(urlopen(request, timeout=3).read().decode("utf-8"))
                self.assertEqual(response["summary"]["deny_count"], 1)
                self.assertEqual(response["matrix"][0]["cells"][0]["effect"], "deny")
            finally:
                server.shutdown()
                server.server_close()
                worker.join(timeout=3)

    def test_gate_preview_endpoint_uses_indexed_real_result(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            frontend = root / "frontend"
            runs = root / "runs"
            frontend.mkdir()
            run = runs / "violation"
            run.mkdir(parents=True)
            (run / "result.json").write_text(json.dumps({
                "run_id": "violation", "policy_decision": "VIOLATION", "coverage_status": "within_declared_scope",
                "pipeline_status": "complete", "verification": {"function_status": "pass"},
                "boundaries": [{"boundary_id": "b1", "role_id": "helper"}],
                "findings": [{"decision": "VIOLATION", "rule_id": "deny", "resource_id": "secret", "boundary_id": "b1", "reason_code": "LIVE_ALIAS_AT_EXEC"}],
            }), encoding="utf-8")
            database = root / "test.db"
            with closing(connect(database)) as db:
                sync_runs(db, runs)
                record_id = list_runs(db)[0]["id"]
            server = AppServer(("127.0.0.1", 0), Handler)
            server.db_path = database
            server.runs_dir = runs
            server.frontend_dir = frontend
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                body = json.dumps({"run_ids": [record_id], "require_function": True}).encode("utf-8")
                request = Request(f"http://127.0.0.1:{server.server_port}/api/gate/preview", data=body, headers={"Content-Type": "application/json"})
                response = json.loads(urlopen(request, timeout=3).read().decode("utf-8"))
                self.assertEqual((response["status"], response["exit_code"]), ("BLOCK", 10))
            finally:
                server.shutdown()
                server.server_close()
                worker.join(timeout=3)

    def test_completion_log_contains_auditable_final_metrics(self) -> None:
        text = _task_completion_log(
            success=True, decision="VIOLATION", coverage="within_declared_scope",
            findings=1, events=4064, stream_consistent=True,
            metrics={
                "analysis_events_per_second": 8817.837,
                "max_causal_evidence_per_slot": 12,
                "omitted_causal_event_count": 3879,
                "checkpoint_bytes": 537771,
                "process_count": 15,
                "expected_process_count": 15,
                "observed_depth": 3,
                "resource_count": 4,
                "boundary_count": 8,
            },
        )
        self.assertIn("策略结论：VIOLATION", text)
        self.assertIn("真实事件：4064", text)
        self.assertIn("8817.8 事件/秒", text)
        self.assertIn("因果窗口峰值：12/12", text)
        self.assertIn("拓扑规模：15/15 进程", text)
        self.assertIn("在线增量分析与最终复盘：一致", text)

    def test_wsl_mixed_encoding_diagnostic_is_removed_from_task_log(self) -> None:
        dirty = "w\x00s\x00l\x00:\x00 \ufffdnoise\n\x00\n策略结论：VIOLATION\nTraceChain-FD 在线任务\n命令：safe"
        cleaned = _clean_task_log(dirty)
        self.assertTrue(cleaned.startswith("TraceChain-FD 在线任务\n命令：safe"))
        self.assertIn("策略结论：VIOLATION", cleaned)
        self.assertNotIn("\x00", cleaned)
        self.assertNotIn("\ufffd", cleaned)

    def test_live_summary_never_declares_pass_before_completion(self) -> None:
        partial = [{"policy_decision": "PASS", "coverage_status": "within_declared_scope", "findings": []}]
        self.assertEqual(_analysis_summary(partial, in_progress=True), ("INCONCLUSIVE", "in_progress", 0))
        self.assertEqual(_analysis_summary(partial, in_progress=False), ("PASS", "within_declared_scope", 0))
        violation = [{"policy_decision": "VIOLATION", "coverage_status": "inconclusive", "findings": [{}, {}]}]
        self.assertEqual(_analysis_summary(violation, in_progress=True), ("VIOLATION", "in_progress", 2))

    def test_online_task_command_uses_isolated_result_directory(self) -> None:
        distro = "Ubuntu-22.04"
        command = " ".join(_task_command("service", "fixed", "task123", wsl_distribution=distro))
        self.assertIn("runs/online-tasks/task123", command)
        self.assertIn("run_real_service_workload.py", command)
        stress = " ".join(_task_command("causal_stress", "1000", "stress123", wsl_distribution=distro))
        self.assertIn("run_live_causal_stress.py", stress)
        self.assertIn("--loops 1000", stress)
        self.assertIn("runs/online-tasks/stress123", stress)
        topology = " ".join(_task_command("topology_scale", "3x2x4", "tree123", wsl_distribution=distro))
        self.assertIn("run_topology_scale.py", topology)
        self.assertIn("--depth 3", topology)
        self.assertIn("--fanout 2", topology)
        self.assertIn("--resources 4", topology)
        self.assertIn("runs/online-tasks/tree123", topology)
        remediation = " ".join(_task_command("remediation", "alias_gap", "repair123", wsl_distribution=distro))
        self.assertIn("run_remediation_validation.py", remediation)
        self.assertIn("runs/online-tasks/repair123", remediation)
        source_lens = " ".join(_task_command("source_lens", "alias_source", "source123", wsl_distribution=distro))
        self.assertIn("--source-map", source_lens)
        self.assertIn("runs/online-tasks/source123", source_lens)
        collector_budget = " ".join(_task_command("collector_budget", "profile_compare", "budget123", wsl_distribution=distro))
        self.assertIn("run_collector_profile_benchmark.py", collector_budget)
        self.assertIn("--repeat 3", collector_budget)
        self.assertIn("runs/online-tasks/budget123", collector_budget)
        guardrail = " ".join(_task_command("guardrail", "audit_enforce", "guard123", wsl_distribution=distro))
        self.assertIn("run_guardrail_validation.py", guardrail)
        self.assertIn("runs/online-tasks/guard123", guardrail)
        concurrency_guard = " ".join(_task_command("guardrail", "concurrency_atomicity", "guard456", wsl_distribution=distro))
        self.assertIn("run_guardrail_concurrency.py", concurrency_guard)
        self.assertIn("runs/online-tasks/guard456", concurrency_guard)
        agent = " ".join(_task_command("agent", "all", "agent123", wsl_distribution=distro))
        self.assertIn("run_agent_integration.py", agent)
        self.assertIn("--case all", agent)
        self.assertIn("runs/online-tasks/agent123", agent)
        with self.assertRaises(ValueError):
            _task_command("topology_scale", "9x9x9", "unsafe", wsl_distribution=distro)
        with self.assertRaises(ValueError):
            _task_command("collector_budget", "unsafe", "unsafe", wsl_distribution=distro)
        with self.assertRaises(ValueError):
            _task_command("guardrail", "unsafe", "unsafe", wsl_distribution=distro)
        with self.assertRaises(ValueError):
            _task_command("agent", "unsafe", "unsafe", wsl_distribution=distro)

    def test_wsl_output_decode_and_capability_selection(self) -> None:
        names = "Ubuntu\r\nUbuntu-22.04\r\n"
        self.assertEqual(_decode_wsl_output(names.encode("utf-16")), names)
        self.assertEqual(_decode_wsl_output(names.encode("utf-8")), names)
        _select_wsl_distribution.cache_clear()
        with (
            patch("webapp.server._wsl_project_path", return_value="/mnt/d/project"),
            patch("webapp.server._wsl_distributions", return_value=["Ubuntu", "Ubuntu-22.04"]),
            patch("webapp.server._probe_wsl_distribution", side_effect=[(False, "缺少 strace"), (True, "")]) as probe,
            patch.dict(os.environ, {}, clear=False),
        ):
            os.environ.pop("TRACECHAIN_WSL_DISTRO", None)
            self.assertEqual(_select_wsl_distribution(), "Ubuntu-22.04")
            self.assertEqual(probe.call_count, 2)
        _select_wsl_distribution.cache_clear()

    def test_wsl_override_must_exist_and_pass_probe(self) -> None:
        _select_wsl_distribution.cache_clear()
        with (
            patch("webapp.server._wsl_project_path", return_value="/mnt/d/project"),
            patch("webapp.server._wsl_distributions", return_value=["Ubuntu-22.04"]),
            patch.dict(os.environ, {"TRACECHAIN_WSL_DISTRO": "Missing"}, clear=False),
        ):
            with self.assertRaisesRegex(RuntimeError, "不在已安装发行版"):
                _select_wsl_distribution()
        _select_wsl_distribution.cache_clear()
        with (
            patch("webapp.server._wsl_project_path", return_value="/mnt/d/project"),
            patch("webapp.server._wsl_distributions", return_value=["Ubuntu", "Ubuntu-22.04"]),
            patch("webapp.server._probe_wsl_distribution", return_value=(True, "")) as probe,
            patch.dict(os.environ, {"TRACECHAIN_WSL_DISTRO": "Ubuntu-22.04"}, clear=False),
        ):
            self.assertEqual(_select_wsl_distribution(), "Ubuntu-22.04")
            probe.assert_called_once_with("Ubuntu-22.04", "/mnt/d/project")
        _select_wsl_distribution.cache_clear()

    def test_sync_indexes_real_result_and_report(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            run = root / "runs" / "run-test"
            run.mkdir(parents=True)
            (run / "result.json").write_text(json.dumps({
                "run_id": "run-test", "policy_decision": "VIOLATION",
                "coverage_status": "within_declared_scope", "pipeline_status": "complete",
                "event_count": 7, "findings": [{}], "issues": [],
                "verification": {"repair_status": "FAIL_SECURITY", "function_status": "pass"},
            }), encoding="utf-8")
            (run / "manifest.json").write_text(json.dumps({"fixture_case": "exposed", "created_utc": "2026-01-01T00:00:00+00:00"}), encoding="utf-8")
            (run / "report.html").write_text("<html></html>", encoding="utf-8")
            with closing(connect(root / "data" / "test.db")) as db:
                self.assertEqual(sync_runs(db, root / "runs"), {"imported": 1, "errors": 0})
                self.assertEqual(summary(db)["decisions"], {"VIOLATION": 1})
                self.assertEqual(summary(db)["event_total"], 7)
                self.assertEqual(summary(db)["finding_total"], 1)
                self.assertEqual(summary(db)["complete_coverage_total"], 1)
                rows = list_runs(db)
                self.assertEqual(rows[0]["fixture_case"], "exposed")
                self.assertEqual(get_run(db, rows[0]["id"])["report_exists"], 1)

    def test_sync_indexes_agent_result_and_projects_bounded_causal_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            run = root / "runs" / "agent-1"
            run.mkdir(parents=True)
            events = {
                f"event-{index}": {
                    "event_id": f"event-{index}", "event_type": "prompt" if index == 0 else "process_exec",
                    "timestamp_ns": index, "source": "agent" if index == 0 else "strace",
                    "pid": 10, "tid": 10, "agent_id": "coder", "object": {"path": f"/tmp/{index}"},
                }
                for index in range(220)
            }
            result = {
                "run_id": "agent-1", "decision": "VIOLATION", "policy_id": "test-policy",
                "function_status": "pass", "coverage": {"complete": True, "issues": []},
                "summary": {"event_count": 220, "agent_count": 2, "agents": ["coder", "reviewer"], "alert_count": 1, "semantic_event_count": 1},
                "collection": {"backend": "strace"},
                "alerts": [{"alert_id": "a1", "reason_code": "AGENT_SHELL_DENIED", "evidence_ids": list(events), "trigger_event_id": "event-219"}],
                "event_index": events,
                "topology": {"nodes": [{"id": f"p:{index}"} for index in range(300)], "edges": []},
            }
            (run / "agent-result.json").write_text(json.dumps(result), encoding="utf-8")
            (run / "agent-manifest.json").write_text(json.dumps({"run_id": "agent-1", "collector_backend": "strace"}), encoding="utf-8")
            (run / "agent-report.html").write_text("<html></html>", encoding="utf-8")
            with closing(connect(root / "test.db")) as db:
                sync_runs(db, root / "runs")
                self.assertEqual(agent_summary(db)["alert_total"], 1)
                page = page_agent_runs(db)
                self.assertEqual(page["items"][0]["agents"], ["coder", "reviewer"])
                row = get_agent_run(db, page["items"][0]["id"])
            detail = load_agent_run_detail(root / "runs", row)
            self.assertEqual(detail["overview"]["decision"], "VIOLATION")
            self.assertEqual(len(detail["evidence"]), 160)
            self.assertEqual(len(detail["topology"]["nodes"]), 240)
            self.assertGreater(detail["truncated"]["event_count"], 0)

    def test_corrupt_result_is_counted_and_not_indexed(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            run = root / "runs" / "broken"
            run.mkdir(parents=True)
            (run / "result.json").write_text("{broken", encoding="utf-8")
            with closing(connect(root / "test.db")) as db:
                self.assertEqual(sync_runs(db, root / "runs"), {"imported": 0, "errors": 1})
                self.assertEqual(summary(db)["total"], 0)

    def test_task_lifecycle_is_persisted(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            with closing(connect(root / "test.db")) as db:
                created = create_task(db, "task-1", "demo", "exposed", "safe command", str(root / "task.log"))
                self.assertEqual(created["status"], "queued")
                update_task(
                    db, "task-1", status="running", stage="正在采集并实时分析",
                    event_count=12, raw_bytes=2048, process_count=3,
                    live_decision="VIOLATION", live_coverage="within_declared_scope",
                    live_finding_count=2, process_pid=4321,
                    analysis_mode="incremental-checkpoint", checkpoint_status="saved",
                    checkpoint_bytes=8192, recovery_count=1,
                    live_graph_json=json.dumps({
                        "nodes": [{"id": "process:10", "kind": "process"}],
                        "edges": [], "recent_events": [{"syscall": "openat"}],
                    }),
                    live_metrics_json=json.dumps({
                        "max_causal_evidence_per_slot": 12,
                        "omitted_causal_event_count": 5000,
                        "poll_ms": 2.5,
                    }),
                )
                running = get_task(db, "task-1")
                self.assertEqual(running["stage"], "正在采集并实时分析")
                self.assertEqual(running["event_count"], 12)
                self.assertEqual(running["live_decision"], "VIOLATION")
                self.assertEqual(running["live_finding_count"], 2)
                self.assertEqual(running["process_pid"], 4321)
                self.assertEqual(running["checkpoint_status"], "saved")
                self.assertEqual(running["checkpoint_bytes"], 8192)
                self.assertEqual(running["recovery_count"], 1)
                self.assertEqual(running["live_graph"]["nodes"][0]["id"], "process:10")
                self.assertNotIn("live_graph_json", running)
                self.assertEqual(running["live_metrics"]["max_causal_evidence_per_slot"], 12)
                self.assertEqual(running["live_metrics"]["omitted_causal_event_count"], 5000)
                self.assertNotIn("live_metrics_json", running)
                update_task(db, "task-1", status="completed", stage="任务完成", returncode=0, result_path="runs/run-test")
                update_task(db, "task-1", analysis_mode="incremental-checkpoint", stream_consistent=1)
                completed = list_tasks(db)[0]
                self.assertEqual(completed["result_path"], "runs/run-test")
                self.assertEqual(completed["analysis_mode"], "incremental-checkpoint")
                self.assertEqual(completed["stream_consistent"], 1)

    def test_run_detail_is_bounded_and_keeps_causal_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            run = root / "runs" / "run-detail"
            run.mkdir(parents=True)
            events = {
                f"p10:e{index}": {
                    "file": "raw/trace.log.10", "line": index,
                    "raw": "X" * 2000,
                } for index in range(1, 220)
            }
            (run / "result.json").write_text(json.dumps({
                "run_id": "run-detail", "policy_decision": "VIOLATION",
                "coverage_status": "within_declared_scope", "pipeline_status": "complete",
                "event_count": 219, "process_count": 2, "analysis_ms": 12.5,
                "findings": [{
                    "finding_id": "finding-1", "reason_code": "DUP_CLEARED_CLOEXEC",
                    "resource_id": "secret", "boundary_id": "b1",
                    "residual_slots": [{"fd": 4, "open_id": "open:10:1", "cloexec": False}],
                    "evidence_ids": [f"p10:e{index}" for index in range(1, 190)],
                    "evidence_omitted_count": 300000, "evidence_compacted": True,
                }],
                "open_sources": {"open:10:1": {"resource_id": "secret", "path": "/safe/secret", "event_id": "p10:e1"}},
                "boundaries": [{"boundary_id": "b1", "pid": 10, "role_id": "helper", "event_id": "p10:e189"}],
                "process_edges": [], "issues": [], "event_index": events,
                "causal_proof": {"omitted_event_count": 300000, "max_retained_events_per_path": 13},
            }), encoding="utf-8")
            detail = load_run_detail(root / "runs", {"source_path": "run-detail", "event_count": 219})
            self.assertEqual(detail["overview"]["policy_decision"], "VIOLATION")
            self.assertEqual(detail["causal_proof"]["omitted_event_count"], 300000)
            self.assertLessEqual(len(detail["evidence"]), 160)
            self.assertTrue(all(len(item["raw"]) <= 1601 for item in detail["evidence"].values()))
            self.assertEqual(detail["remediation"]["status"], "ACTION_REQUIRED")
            self.assertEqual(detail["remediation"]["coverage"]["coverage_rate"], 100.0)

    def test_run_detail_bounds_source_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            run = root / "runs" / "source-detail"
            run.mkdir(parents=True)
            locations = {f"p1:e{i}": {"primary": {"source_file": "/project/main.c", "source_line": i}} for i in range(100)}
            (run / "result.json").write_text(json.dumps({
                "run_id": "source-detail", "policy_decision": "PASS", "coverage_status": "within_declared_scope",
                "findings": [], "issues": [], "source_mapping": {"status": "PARTIAL", "summary": {"requested_event_count": 100}, "event_locations": locations},
            }), encoding="utf-8")
            detail = load_run_detail(root / "runs", {"source_path": "source-detail", "event_count": 1})
        self.assertEqual(detail["source_mapping"]["status"], "PARTIAL")
        self.assertEqual(len(detail["source_mapping"]["event_locations"]), 80)

    def test_static_404_uses_utf8_without_handler_crash(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            frontend = root / "frontend"
            runs = root / "runs"
            frontend.mkdir()
            runs.mkdir()
            server = AppServer(("127.0.0.1", 0), Handler)
            server.db_path = root / "test.db"
            server.runs_dir = runs
            server.frontend_dir = frontend
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                with self.assertRaises(HTTPError) as raised:
                    urlopen(f"http://127.0.0.1:{server.server_port}/missing.txt", timeout=3)
                self.assertEqual(raised.exception.code, HTTPStatus.NOT_FOUND)
                self.assertIn("文件不存在", raised.exception.read().decode("utf-8"))
            finally:
                server.shutdown()
                server.server_close()
                worker.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
