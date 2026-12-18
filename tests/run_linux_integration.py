#!/usr/bin/env python3
"""真实 Linux/strace 集成验收入口；不具备条件时明确跳过。"""
from __future__ import annotations

import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

PROJECT = Path(__file__).resolve().parents[1]
EXPECTED = {
    "exposed": ("VIOLATION", "FAIL_SECURITY", {0}),
    "protected": ("PASS", "PASS", {0}),
    "partial": ("VIOLATION", "FAIL_SECURITY", {0}),
    "fixed_fcntl": ("PASS", "PASS", {0}),
    "fixed_dup3": ("PASS", "PASS", {0}),
    "fixed_close": ("PASS", "PASS", {0}),
    "fixed_f_dupfd": ("PASS", "PASS", {0}),
    "partial_f_dupfd": ("VIOLATION", "FAIL_SECURITY", {0}),
    "clear_cloexec": ("VIOLATION", "FAIL_SECURITY", {0}),
    "reopened": ("VIOLATION", "FAIL_SECURITY", {0}),
    "partial_f_dupfd_busy": ("VIOLATION", "FAIL_SECURITY", {0}),
    "dup2_same": ("PASS", "PASS", {0}),
    "dup3_same_fail": ("PASS", "PASS", {0}),
    "dup2_invalid_source": ("VIOLATION", "FAIL_SECURITY", {0}),
    "dup2_replace": ("VIOLATION", "FAIL_SECURITY", {0}),
    "exec_failed": ("NOT_APPLICABLE", "INCONCLUSIVE", {3}),
    "execveat": ("VIOLATION", "FAIL_SECURITY", {0}),
    "execveat_absolute": ("VIOLATION", "FAIL_SECURITY", {0}),
    "execveat_relative": ("VIOLATION", "FAIL_SECURITY", {0}),
    "execveat_cwd_relative": ("VIOLATION", "FAIL_SECURITY", {0}),
    "fd_reuse": ("VIOLATION", "FAIL_SECURITY", {0}),
    "to_stdout": ("VIOLATION", "FAIL_SECURITY", {0}),
    "helper_close_after_exec": ("VIOLATION", "FAIL_SECURITY", {0}),
    "helper_reopen": ("PASS", "PASS", {0}),
    "allowed": ("PASS", "PASS", {0}),
    "parent_close": ("VIOLATION", "FAIL_SECURITY", {0}),
    "parent_only_cloexec": ("VIOLATION", "FAIL_SECURITY", {0}),
    "multi_hop": ("VIOLATION", "FAIL_SECURITY", {0}),
    "multi_hop_fixed": ("PASS", "PASS", {0}),
    "multi_target": ("VIOLATION", "FAIL_SECURITY", {0}),
    "open_failed": ("NOT_APPLICABLE", "INCONCLUSIVE", {3}),
    "overclosed": ("PASS", "FAIL_FUNCTION_OR_EVIDENCE", {0}),
    "unfinished_resumed": ("VIOLATION", "FAIL_SECURITY", {0}),
    "html_path": ("VIOLATION", "FAIL_SECURITY", {0}),
    "vfork_order": ("VIOLATION", "FAIL_SECURITY", {0}),
    "clone_files": ("PASS", "PASS", {0}),
    "close_range_close": ("PASS", "PASS", {0}),
    "close_range_cloexec": ("PASS", "PASS", {0}),
    "close_range_partial": ("VIOLATION", "FAIL_SECURITY", {0}),
    "close_range_unshare": ("PASS", "PASS", {0}),
    "scm_rights": ("VIOLATION", "FAIL_SECURITY", {0}),
}


def run(command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, cwd=PROJECT, text=True, capture_output=True, timeout=60, check=False)


def main() -> int:
    if platform.system() != "Linux" or shutil.which("strace") is None:
        print("跳过真实集成测试：需要 Linux 和 PATH 中的 strace。")
        return 77
    with tempfile.TemporaryDirectory(prefix="tracechain-fd-integration-") as raw:
        output = Path(raw)
        run_dirs: list[Path] = []
        run_dirs_by_case: dict[str, Path] = {}
        for case, expected in EXPECTED.items():
            expected_decision, expected_repair, allowed_codes = expected
            proc = run([sys.executable, "-m", "tracechain_fd", "demo", case, "--out", str(output)])
            if proc.returncode not in allowed_codes:
                print(f"{case} 运行失败（{proc.returncode}）：{proc.stdout}{proc.stderr}", file=sys.stderr)
                return 1
            candidates = sorted(output.glob(f"run-{case}-*"))
            if len(candidates) != 1:
                print(f"{case} 未生成唯一运行目录", file=sys.stderr)
                return 1
            result = json.loads((candidates[0] / "result.json").read_text(encoding="utf-8"))
            actual = (result["policy_decision"], result["verification"]["repair_status"])
            if actual != (expected_decision, expected_repair):
                print(f"{case} 结果不符：期望 {(expected_decision, expected_repair)}，实际 {actual}", file=sys.stderr)
                return 1
            if case == "multi_target" and (len(result.get("allowed_inherited", [])) != 1 or len(result.get("findings", [])) != 1):
                print("multi_target 未同时保留允许传播和违规传播记录", file=sys.stderr)
                return 1
            if case == "helper_reopen":
                oracle = result.get("verification", {}).get("oracle") or {}
                if oracle.get("reopened_by_path") is not True or oracle.get("observed_sensitive_fd_count") != 1 or not result.get("verification", {}).get("scope_note"):
                    print("helper_reopen 未区分路径重开与继承暴露", file=sys.stderr)
                    return 1
            if case == "unfinished_resumed":
                raw_text = "\n".join(path.read_text(encoding="utf-8", errors="replace") for path in sorted((candidates[0] / "raw").glob("trace.log*")))
                if "<unfinished ...>" not in raw_text or "resumed>" not in raw_text or result.get("coverage_status") != "within_declared_scope":
                    print("unfinished_resumed 未产生并完整合并真实 unfinished/resumed 记录", file=sys.stderr)
                    return 1
            if case == "html_path":
                rendered = (candidates[0] / "report.html").read_text(encoding="utf-8")
                marker = "<script>tracechain_marker<script>"
                if marker in rendered or "&lt;script&gt;tracechain_marker&lt;script&gt;" not in rendered:
                    print("html_path 报告未正确转义真实路径文本", file=sys.stderr)
                    return 1
            if case == "vfork_order":
                lines = (candidates[0] / "raw" / "trace.log").read_text(encoding="utf-8", errors="replace").splitlines()
                starts = [index for index, line in enumerate(lines) if "vfork(" in line and "<unfinished ...>" in line]
                ends = [index for index, line in enumerate(lines) if "<... vfork resumed>" in line]
                if not starts or not ends or not any("execve(" in line for line in lines[starts[0] + 1:ends[0]]):
                    print("vfork_order 未产生子 execve 先于父 vfork resumed 的真实顺序", file=sys.stderr)
                    return 1
            if case == "clone_files":
                if result.get("coverage_status") != "within_declared_scope" or result.get("findings") or result.get("issues"):
                    print("clone_files 共享 FD 表未按顺序模型完整重建", file=sys.stderr)
                    return 1
            if case.startswith("close_range_"):
                raw_text = "\n".join(path.read_text(encoding="utf-8", errors="replace") for path in sorted((candidates[0] / "raw").glob("trace.log*")))
                if "close_range(" not in raw_text or result.get("coverage_status") != "within_declared_scope" or result.get("issues"):
                    print(f"{case} 未完整建模真实 close_range 调用", file=sys.stderr)
                    return 1
            if case == "scm_rights":
                oracle = result.get("verification", {}).get("oracle") or {}
                evidence = " ".join(str(item) for finding in result.get("findings", []) for item in finding.get("evidence_ids", []))
                if result.get("coverage_status") != "within_declared_scope" or len(result.get("findings", [])) != 1 or oracle.get("observed_sensitive_fd_count") != 1 or "p" not in evidence:
                    print("scm_rights 未完整重建真实 FD 传递", file=sys.stderr)
                    return 1
            run_dirs.append(candidates[0])
            run_dirs_by_case[case] = candidates[0]
        core = [run_dirs_by_case[item] for item in ("exposed", "partial", "fixed_fcntl", "overclosed")]
        proc = run([sys.executable, "-m", "tracechain_fd", "compare", *(str(item) for item in core), "--out", str(output / "comparison")])
        if proc.returncode != 0:
            print(f"多运行比较失败：{proc.stdout}{proc.stderr}", file=sys.stderr)
            return 1
        comparison = json.loads((output / "comparison" / "comparison.json").read_text(encoding="utf-8"))
        if not comparison["compatible"]:
            print("多运行比较错误地拒绝了相同策略与输入。", file=sys.stderr)
            return 1
    print(f"真实 Linux 集成验收：{len(EXPECTED)} 个场景和核心对照均通过。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
