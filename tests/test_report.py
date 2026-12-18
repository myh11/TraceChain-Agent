from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from tracechain_fd.report import write_comparison_html, write_html


class ReportTests(unittest.TestCase):
    def test_external_text_is_html_escaped(self) -> None:
        payload = "<script>window.tracechainPwned=true</script>"
        result = {
            "run_id": payload,
            "policy_decision": "INCONCLUSIVE",
            "coverage_status": "inconclusive",
            "findings": [],
            "issues": [payload],
        }
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "report.html"
            write_html(result, output)
            rendered = output.read_text(encoding="utf-8")
        self.assertNotIn(payload, rendered)
        self.assertIn("&lt;script&gt;", rendered)

    def test_report_contains_process_and_evidence_sections(self) -> None:
        result = {
            "run_id": "demo", "policy_decision": "VIOLATION", "coverage_status": "within_declared_scope",
            "findings": [{
                "finding_id": "f1", "resource_id": "secret", "boundary_id": "b1",
                "reason_code": "LIVE_ALIAS_AT_EXEC", "residual_slots": [{"fd": 3, "open_id": "o1"}],
                "evidence_ids": ["e1", "e2", "e3"], "evidence_omitted_count": 42,
                "evidence_compacted": True,
            }],
            "process_edges": [{"parent_pid": 10, "child_pid": 11, "syscall": "fork", "event_id": "e2"}],
            "boundaries": [{"boundary_id": "b1", "pid": 11, "role_id": "helper", "target_path": "/safe/helper", "event_id": "e3"}],
            "allowed_inherited": [], "open_sources": {"o1": {"event_id": "e1"}}, "issues": [],
            "causal_proof": {"omitted_event_count": 42, "max_retained_events_per_path": 3},
            "event_index": {"e1": {"file": "raw/trace.log.10", "line": 1, "raw": "open(...) = 3"}},
        }
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "report.html"
            write_html(result, output)
            rendered = output.read_text(encoding="utf-8")
        self.assertIn("进程创建关系", rendered)
        self.assertIn("传播证据链", rendered)
        self.assertIn("执行边界仍有存活入口", rendered)
        self.assertIn("恢复目标路径", rendered)
        self.assertIn("/safe/helper", rendered)
        self.assertIn("已压缩省略 42 个中间事件", rendered)
        self.assertIn("单路径最多保留 3 个", rendered)

    def test_comparison_statuses_have_chinese_labels(self) -> None:
        comparison = {"compatible": True, "compatibility_checks": {
            "policy_semantics": True, "target_programs": True,
            "input_digest": True, "analyzer_version": True,
        }, "notes": [], "runs": [{
            "run_id": "r1", "fixture_case": "fixed", "policy_decision": "PASS",
            "repair_status": "PASS", "function_status": "pass", "finding_count": 0,
        }]}
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "comparison.html"
            write_comparison_html(comparison, output)
            rendered = output.read_text(encoding="utf-8")
        self.assertIn("通过（PASS）", rendered)
        self.assertIn("正常（pass）", rendered)
        self.assertIn("目标程序摘要一致", rendered)
        self.assertIn("兼容性逐项检查", rendered)

    def test_report_shows_concurrency_and_external_source_evidence(self) -> None:
        result = {
            "run_id": "race", "policy_decision": "INCONCLUSIVE", "coverage_status": "inconclusive",
            "findings": [], "issues": ["并发顺序不可证明"], "process_edges": [], "boundaries": [],
            "allowed_inherited": [], "open_sources": {}, "event_index": {},
            "shared_fd_tables": [{"leader_pid": 10, "member_pid": 11, "thread_group": True, "event_id": "e1"}],
            "external_scm": [{"event_id": "e2", "pid": 11, "socket_key": [1, 2], "received_fds": [4], "source": "external_or_untraced"}],
            "ordering_uncertainty": [{"left_event_id": "e3", "right_event_id": "e4", "timestamp": 1.0, "pids": [10, 11]}],
        }
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "report.html"
            write_html(result, output)
            rendered = output.read_text(encoding="utf-8")
        self.assertIn("共享 FD 表", rendered)
        self.assertIn("外部 SCM_RIGHTS 来源", rendered)
        self.assertIn("并发顺序不确定区间", rendered)
        self.assertIn("external_or_untraced", rendered)

    def test_live_causal_stress_metrics_are_rendered(self) -> None:
        result = {
            "run_id": "stress", "policy_decision": "VIOLATION", "coverage_status": "within_declared_scope",
            "findings": [], "issues": [], "process_edges": [], "boundaries": [], "allowed_inherited": [],
            "open_sources": {}, "event_index": {},
            "causal_proof": {"omitted_event_count": 1991, "max_retained_events_per_path": 13},
            "workload": {
                "kind": "live_causal_chain", "loops": 1000, "expected_fd_mutations": 4003,
                "analysis_events_per_second": 4419.721, "analysis_ms": 919.5,
                "raw_bytes": 1514952, "collection_ms": 5100.0,
                "checkpoint": {"checkpoint_bytes": 22745, "checkpoint_restore_ms": 31.2},
            },
        }
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "report.html"
            write_html(result, output)
            rendered = output.read_text(encoding="utf-8")
        self.assertIn("真实内核状态变更", rendered)
        self.assertIn("4,003", rendered)
        self.assertIn("分析吞吐", rendered)
        self.assertIn("可恢复检查点", rendered)

    def test_topology_scale_metrics_are_rendered(self) -> None:
        result = {
            "run_id": "topology", "policy_decision": "VIOLATION", "coverage_status": "within_declared_scope",
            "findings": [], "issues": [], "process_edges": [], "boundaries": [], "allowed_inherited": [],
            "open_sources": {}, "event_index": {},
            "workload": {
                "kind": "topology_scale", "process_count": 31, "expected_process_count": 31,
                "observed_depth": 4, "fanout": 2, "resource_count": 6,
                "boundary_count": 16, "finding_count": 96, "expected_finding_count": 96,
                "analysis_events_per_second": 7250.5, "events_per_process": 34.2,
                "checkpoint": {"checkpoint_bytes": 188000, "checkpoint_restore_ms": 24.5},
            },
        }
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "report.html"
            write_html(result, output)
            rendered = output.read_text(encoding="utf-8")
        self.assertIn("真实传播树", rendered)
        self.assertIn("31 / 31 进程", rendered)
        self.assertIn("多资源边界矩阵", rendered)
        self.assertIn("96 / 96", rendered)

    def test_source_lens_locations_are_rendered(self) -> None:
        result = {
            "run_id": "source", "policy_decision": "VIOLATION", "coverage_status": "within_declared_scope",
            "findings": [], "issues": [], "process_edges": [], "boundaries": [], "allowed_inherited": [],
            "open_sources": {}, "event_index": {},
            "source_mapping": {"status": "PARTIAL", "summary": {
                "project_event_count": 1, "requested_event_count": 2, "project_coverage_rate": 50.0, "frame_count": 4,
            }, "event_locations": {"p1:e2": {"primary": {
                "function": "copy_fd", "source_file": "/project/main.c", "source_line": 42, "project_frame": True,
            }}}},
        }
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "report.html"
            write_html(result, output)
            rendered = output.read_text(encoding="utf-8")
        self.assertIn("SourceLens 源码调用点关联", rendered)
        self.assertIn("/project/main.c", rendered)
        self.assertIn("50.0%", rendered)

    def test_tracebudget_collection_provenance_is_rendered(self) -> None:
        result = {
            "run_id": "budget", "policy_decision": "PASS", "coverage_status": "within_declared_scope",
            "findings": [], "issues": [], "process_edges": [], "boundaries": [], "allowed_inherited": [],
            "open_sources": {}, "event_index": {},
            "collection": {
                "backend_requested": "auto", "backend": "strace", "profile": "focused",
                "model": "fd-state-v1", "syscall_filter": ["openat", "dup", "execve"],
                "collector_ms": 12.5, "raw_bytes": 4096,
                "fallback_reason": "eBPF 不可用，已安全回退到 strace",
            },
        }
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "report.html"
            write_html(result, output)
            rendered = output.read_text(encoding="utf-8")
        self.assertIn("TraceBudget 采集面", rendered)
        self.assertIn("3 类调用", rendered)
        self.assertIn("已安全回退", rendered)
        self.assertIn("4,096 字节", rendered)

    def test_guardrail_action_audit_is_rendered_without_claiming_kernel_isolation(self) -> None:
        result = {
            "run_id": "guard", "policy_decision": "PASS", "coverage_status": "within_declared_scope",
            "findings": [], "issues": [], "process_edges": [], "boundaries": [], "allowed_inherited": [],
            "open_sources": {}, "event_index": {},
            "guardrail": {"mode": "enforce", "action": "cloexec", "strict": True,
                "audit_path": "/run/guard-audit.jsonl", "audit": {
                    "candidate_fd_count": 2, "protected_fd_count": 1, "event_count": 4,
                    "blocked_count": 0, "complete": True, "counts": {"protected": 1}, "errors": [],
                }},
        }
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "report.html"
            write_html(result, output)
            rendered = output.read_text(encoding="utf-8")
        self.assertIn("GuardRail 执行边界动作审计", rendered)
        self.assertIn("2 / 1", rendered)
        self.assertIn("guard-audit.jsonl", rendered)
        self.assertIn("不等同于内核 LSM/MAC", rendered)


if __name__ == "__main__":
    unittest.main()
