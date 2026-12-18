#!/usr/bin/env python3
"""编译并验证虚构文件的描述符语义样例；本脚本不使用 strace。"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

CASES = {
    "exposed": (1, True),
    "protected": (0, True),
    "partial": (1, True),
    "fixed_fcntl": (0, True),
    "fixed_dup3": (0, True),
    "fixed_close": (0, True),
    "fixed_f_dupfd": (0, True),
    "partial_f_dupfd": (1, True),
    "clear_cloexec": (1, True),
    "reopened": (1, True),
    "fd_reuse": (1, True),
    "to_stdout": (1, False),
    "helper_close_after_exec": (0, True),
    "helper_reopen": (1, True),
    "allowed": (1, True),
    "parent_close": (1, True),
    "parent_only_cloexec": (1, True),
    "multi_hop": (1, True),
    "multi_hop_fixed": (0, True),
    "overclosed": (0, False),
    "unfinished_resumed": (1, True),
    "vfork_order": (1, True),
    "clone_files": (0, True),
    "close_range_close": (0, True),
    "close_range_cloexec": (0, True),
    "close_range_partial": (1, True),
    "close_range_unshare": (0, True),
    "scm_rights": (1, True),
    "execveat": (1, True),
    "execveat_absolute": (1, True),
    "execveat_relative": (1, True),
    "execveat_cwd_relative": (1, True),
}

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, default=Path("prototype_results.json"))
    ap.add_argument("--repeat", type=int, default=1)
    ns = ap.parse_args()
    if not 1 <= ns.repeat <= 100:
        ap.error("--repeat must be between 1 and 100")
    if platform.system() != "Linux" or not Path("/proc/self/fd").is_dir():
        print("需要具备 /proc 的 Linux；未运行测试。", file=sys.stderr)
        return 2
    gcc = shutil.which("gcc")
    if gcc is None:
        print("需要 gcc；未运行测试。", file=sys.stderr)
        return 2
    source = Path(__file__).with_name("fd_demo.c")
    results: list[dict[str, object]] = []
    with tempfile.TemporaryDirectory(prefix="tracechain-fd-prototype-") as raw:
        work = Path(raw)
        demo, helper = work / "fd_demo", work / "fd_helper"
        base = [gcc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"]
        try:
            subprocess.run(base + [str(source), "-o", str(demo)], check=True, timeout=30, capture_output=True, text=True)
            subprocess.run(base + ["-DBUILD_HELPER", str(source), "-o", str(helper)], check=True, timeout=30, capture_output=True, text=True)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            print(f"编译失败：{exc}\n{getattr(exc, 'stderr', '')}", file=sys.stderr)
            return 2
        fake = work / "fake_secret.txt"
        fake.write_text("FAKE_EDUCATIONAL_DATA_ONLY\n", encoding="utf-8")
        fake.chmod(0o600)
        for case, (expected_fds, expected_output) in CASES.items():
            for iteration in range(ns.repeat):
                truth_path = work / f"{case}-{iteration}.truth.json"
                try:
                    proc = subprocess.run(
                        [str(demo), case, str(fake), str(helper), str(truth_path)],
                        capture_output=True, text=True, timeout=10, close_fds=True,
                    )
                    observed = json.loads(truth_path.read_text(encoding="utf-8"))
                    output_ok = proc.stdout == "HELPER_OK\n"
                    expected_exit = 0 if expected_output else 4
                    passed = (
                        observed["observed_sensitive_fd_count"] == expected_fds
                        and observed["readable_sensitive_fd_count"] == expected_fds
                        and observed["stdout_write_ok"] is expected_output
                        and output_ok is expected_output
                        and proc.returncode == expected_exit
                        and proc.stderr == ""
                    )
                    results.append({"case": case, "iteration": iteration + 1,
                        "expected_fd_count": expected_fds, "expected_output_ok": expected_output,
                        "observed": observed, "stdout": proc.stdout,
                        "returncode": proc.returncode, "passed": passed})
                except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
                    results.append({"case": case, "iteration": iteration + 1, "passed": False, "error": str(exc)})
    failed = sum(not row["passed"] for row in results)
    payload = {
        "artifact_kind": "fixture_semantics_test_only",
        "not_implemented_here": ["strace_collector", "trace_parser", "state_reconstructor", "policy_analyzer", "product_html_report"],
        "environment": {"system": platform.system(), "machine": platform.machine(),
            "kernel": platform.release(), "python": platform.python_version(),
            "gcc": subprocess.run([gcc, "--version"], text=True, capture_output=True, check=True).stdout.splitlines()[0],
            "strace_available": shutil.which("strace") is not None},
        "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "total": len(results), "passed": len(results) - failed, "failed": failed,
        "cases": results,
    }
    ns.out.parent.mkdir(parents=True, exist_ok=True)
    ns.out.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"样例检查：{payload['passed']}/{payload['total']} 通过。结果：{ns.out}")
    return 0 if failed == 0 else 1

if __name__ == "__main__":
    raise SystemExit(main())
