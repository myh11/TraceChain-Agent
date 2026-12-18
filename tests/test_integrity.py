from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tracechain_fd.analyzer import analyze
from tracechain_fd.cli import _manifest_issues
from tracechain_fd.cli import _verify
from tracechain_fd.collector import collect, raw_summary
from tracechain_fd.model import Event, RawRef


class IntegrityTests(unittest.TestCase):
    def test_collector_resolves_relative_run_directory_before_building_output_path(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            previous = Path.cwd()
            try:
                os.chdir(temporary)
                with patch("tracechain_fd.collector.shutil.which", return_value="/usr/bin/strace"), patch(
                    "tracechain_fd.collector.subprocess.run",
                    return_value=SimpleNamespace(returncode=0, stdout="", stderr=""),
                ) as run:
                    result = collect(["/bin/true"], Path("relative-run"))
                command = run.call_args.args[0]
                output = Path(command[command.index("-o") + 1])
                self.assertTrue(output.is_absolute())
                self.assertEqual(run.call_args.kwargs["cwd"], Path(temporary, "relative-run").absolute())
                self.assertEqual(result["end_reason"], "normal_exit")
            finally:
                os.chdir(previous)

    def test_manifest_hash_mismatch_is_explicit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            run = Path(temporary)
            raw = run / "raw"
            raw.mkdir()
            (raw / "trace.log.1").write_text('open("/safe", O_RDONLY) = 3\n', encoding="utf-8")
            manifest = raw_summary(raw)
            manifest["raw_sha256"] = "0" * 64
            (run / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            issues = _manifest_issues(run)
        self.assertEqual(issues, ["manifest 的 raw_sha256 与原始日志不一致"])

    def test_ebpf_loss_or_missing_stats_makes_evidence_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            run = Path(temporary)
            raw = run / "raw"
            raw.mkdir()
            (raw / "trace.log").write_text('1 1.0 close(3) = 0\n', encoding="utf-8")
            manifest = {**raw_summary(raw), "collector_backend": "ebpf", "ebpf": {"complete": False, "lost_events": 1}}
            (run / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            issues = _manifest_issues(run)
        self.assertIn("eBPF 采集统计不完整或存在丢失/未配对/路径读取错误", issues)

    def test_missing_truth_cannot_pass_repair_verification(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            missing = Path(temporary) / "missing-truth.json"
            result = {"policy_decision": "PASS", "open_sources": {"o": {}}, "boundaries": [{"id": "b"}]}
            verification = _verify(result, {"returncode": 0, "stdout": "HELPER_OK\n"}, missing)
        self.assertEqual(verification["repair_status"], "FAIL_FUNCTION_OR_EVIDENCE")
        self.assertEqual(verification["function_status"], "fail")

    def test_truth_file_cannot_change_analyzer_decision(self) -> None:
        policy = {
            "schema_version": "1.0",
            "protected_resources": [{"id": "secret", "path": "/safe/secret"}],
            "target_roles": [{"id": "helper", "executable": "/safe/helper"}],
            "rules": [{"id": "deny", "target_role": "helper", "resource_id": "secret", "effect": "deny_inherited_handle"}],
        }
        rows = [
            Event("p1:e1", 1, 1, "open", '"/safe/secret", O_RDONLY', True, 3, "", RawRef("raw/trace.log.1", 1)),
            Event("p1:e2", 1, 2, "execve", '"/safe/helper", [], []', True, 0, "", RawRef("raw/trace.log.1", 2)),
        ]
        before = analyze(rows, policy, [])
        with tempfile.TemporaryDirectory() as temporary:
            (Path(temporary) / "truth.json").write_text('{"expected":"PASS"}', encoding="utf-8")
            after = analyze(rows, policy, [])
        self.assertEqual(before, after)
        self.assertEqual(after["policy_decision"], "VIOLATION")


if __name__ == "__main__":
    unittest.main()
