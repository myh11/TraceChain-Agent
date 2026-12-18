#!/usr/bin/env python3
"""在真实 Linux/strace 上执行“未修复→建议修复→过度修复”闭环实验。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import subprocess
import sys
import time

from tracechain_fd.comparator import compare_runs
from tracechain_fd.remediation import build_remediation_plan, validate_remediation
from tracechain_fd.report import write_comparison_html, write_remediation_html


def _json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _run_case(case: str, output: Path) -> Path:
    before = set(output.glob(f"run-{case}-*"))
    command = [sys.executable, "-m", "tracechain_fd", "demo", case, "--out", str(output)]
    completed = subprocess.run(command, text=True, capture_output=True, check=False, timeout=90)
    if completed.returncode != 0:
        raise RuntimeError(f"{case} 运行失败（{completed.returncode}）：{completed.stderr or completed.stdout}")
    created = sorted(set(output.glob(f"run-{case}-*")) - before, key=lambda path: path.stat().st_mtime_ns)
    if len(created) != 1:
        raise RuntimeError(f"{case} 未生成唯一运行目录")
    return created[0]


def _read_result(path: Path) -> dict[str, object]:
    return json.loads((path / "result.json").read_text(encoding="utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description="TraceChain-FD 真实自动修复闭环实验")
    parser.add_argument("--out", type=Path, default=Path("runs/remediation-validation"))
    args = parser.parse_args()
    if platform.system() != "Linux":
        print("必须在真实 Linux 或 WSL2 Linux 中运行。", file=sys.stderr)
        return 2
    root = args.out.resolve()
    root.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter()
    try:
        before_dir = _run_case("partial", root)
        candidate_dir = _run_case("fixed_fcntl", root)
        overfixed_dir = _run_case("overclosed", root)
        before = _read_result(before_dir)
        candidate = _read_result(candidate_dir)
        overfixed = _read_result(overfixed_dir)
        plan = build_remediation_plan(before)
        comparison = compare_runs([before_dir, candidate_dir, overfixed_dir])
        validation = validate_remediation(before, candidate, overfixed, compatible=bool(comparison["compatible"]))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        print(f"修复闭环实验失败：{exc}", file=sys.stderr)
        return 2

    _json(root / "remediation.json", plan)
    _json(root / "comparison.json", comparison)
    _json(root / "validation.json", validation)
    write_comparison_html(comparison, root / "comparison.html")
    write_remediation_html(plan, root / "remediation.html", validation)
    summary = {
        "schema_version": "1.0", "kind": "remediation_validation",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "status": validation["status"], "duration_ms": round((time.perf_counter() - started) * 1000, 3),
        "before_run": before_dir.name, "candidate_run": candidate_dir.name, "overfixed_run": overfixed_dir.name,
        "plan_coverage_rate": plan["coverage"]["coverage_rate"],
        "action_count": len(plan["actions"]), "residual_slot_count": plan["coverage"]["residual_slot_count"],
        "security_fixed": validation["checks"]["candidate_security_pass"],
        "function_preserved": validation["checks"]["candidate_function_pass"],
        "overfix_rejected": validation["checks"].get("overfix_is_rejected", False),
        "compatible": comparison["compatible"], "checks": validation["checks"],
    }
    _json(root / "summary.json", summary)
    print(f"修复计划覆盖率：{summary['plan_coverage_rate']:.1f}%")
    print(f"联合验证：{summary['status']}；过度修复识别：{'通过' if summary['overfix_rejected'] else '失败'}")
    print(f"中文决策报告：{root / 'remediation.html'}")
    return 0 if validation["status"] == "PASS" else 3


if __name__ == "__main__":
    raise SystemExit(main())
