#!/usr/bin/env python3
"""真实验证确定性重放、truth 缺失以及三类不可比较运行。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import uuid


PROJECT = Path(__file__).resolve().parents[1]


def run(command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, cwd=PROJECT, text=True, capture_output=True, timeout=90, check=False)


def newest(parent: Path, case: str) -> Path:
    matches = sorted(parent.glob(f"run-{case}-*"))
    if len(matches) != 1:
        raise RuntimeError(f"{case} 没有生成唯一运行目录")
    return matches[0]


def demo(parent: Path, *extra: str) -> Path:
    proc = run([sys.executable, "-m", "tracechain_fd", "demo", "protected", "--out", str(parent), *extra])
    if proc.returncode != 0:
        raise RuntimeError(f"protected 真实采集失败：{proc.stdout}{proc.stderr}")
    candidates = sorted(parent.glob("run-protected-*"), key=lambda path: path.stat().st_mtime_ns)
    if not candidates:
        raise RuntimeError("protected 没有生成运行目录")
    return candidates[-1]


def analyze(run_dir: Path, expected_code: int = 0) -> dict[str, object]:
    proc = run([sys.executable, "-m", "tracechain_fd", "analyze", str(run_dir), "--policy", str(run_dir / "policy.json")])
    if proc.returncode != expected_code:
        raise RuntimeError(f"{run_dir.name} 离线分析退出码应为 {expected_code}，实际为 {proc.returncode}：{proc.stdout}{proc.stderr}")
    return json.loads((run_dir / "result.json").read_text(encoding="utf-8"))


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compare(first: Path, second: Path, output: Path, failed_check: str) -> None:
    proc = run([sys.executable, "-m", "tracechain_fd", "compare", str(first), str(second), "--out", str(output)])
    if proc.returncode != 3:
        raise RuntimeError(f"不兼容比较未以退出码 3 拒绝：{proc.stdout}{proc.stderr}")
    result = json.loads((output / "comparison.json").read_text(encoding="utf-8"))
    checks = result.get("compatibility_checks", {})
    if result.get("compatible") is not False or checks.get(failed_check) is not False:
        raise RuntimeError(f"比较器没有标明不兼容项 {failed_check}")
    if not (output / "comparison.html").is_file():
        raise RuntimeError("不兼容比较没有生成中文报告")


def execute(output: Path) -> None:
    output.mkdir(parents=True, exist_ok=False)
    captures = output / "captures"
    captures.mkdir()
    baseline = demo(captures / "baseline")

    replay = output / "deterministic-replay"
    shutil.copytree(baseline, replay)
    analyze(replay)
    first_digests = {name: digest(replay / name) for name in ("result.json", "report.html")}
    analyze(replay)
    second_digests = {name: digest(replay / name) for name in ("result.json", "report.html")}
    if first_digests != second_digests:
        raise RuntimeError("同一日志与策略的离线重放结果不确定")
    (replay / "replay_digests.json").write_text(json.dumps({"first": first_digests, "second": second_digests}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    missing_truth = output / "missing-truth"
    shutil.copytree(baseline, missing_truth)
    (missing_truth / "truth.json").unlink()
    missing_result = analyze(missing_truth)
    verification = missing_result.get("verification", {})
    if missing_result.get("policy_decision") != "PASS" or verification.get("repair_status") != "FAIL_FUNCTION_OR_EVIDENCE" or not verification.get("oracle_error"):
        raise RuntimeError("truth 缺失没有保持检测结论并阻止修复通过")

    policy_a = output / "policy-a"
    policy_b = output / "policy-b"
    shutil.copytree(baseline, policy_a)
    shutil.copytree(baseline, policy_b)
    policy = json.loads((policy_b / "policy.json").read_text(encoding="utf-8"))
    policy["rules"][0]["id"] += "-变体"
    (policy_b / "policy.json").write_text(json.dumps(policy, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    analyze(policy_a)
    analyze(policy_b)
    compare(policy_a, policy_b, output / "comparison-policy-mismatch", "policy_semantics")

    input_run = demo(captures / "alternate-input", "--secret-variant", "alternate")
    compare(baseline, input_run, output / "comparison-input-mismatch", "input_digest")

    helper_run = demo(captures / "alternate-helper", "--helper-variant", "alternate")
    baseline_policy = json.loads((baseline / "policy.json").read_text(encoding="utf-8"))
    helper_policy = json.loads((helper_run / "policy.json").read_text(encoding="utf-8"))
    if baseline_policy["target_roles"][0]["sha256"] == helper_policy["target_roles"][0]["sha256"]:
        raise RuntimeError("辅助程序构建变体未产生不同二进制摘要")
    compare(baseline, helper_run, output / "comparison-helper-mismatch", "target_programs")

    summary = {
        "schema_version": "1.0",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "checks": [
            {"case": "固定日志确定性重放", "status": "PASS", "evidence": "deterministic-replay/replay_digests.json"},
            {"case": "独立真值缺失", "status": "PASS", "decision": missing_result["policy_decision"], "repair": verification["repair_status"], "evidence": "missing-truth/report.html"},
            {"case": "不同策略拒绝比较", "status": "PASS", "evidence": "comparison-policy-mismatch/comparison.html"},
            {"case": "不同输入拒绝比较", "status": "PASS", "evidence": "comparison-input-mismatch/comparison.html"},
            {"case": "不同辅助程序拒绝比较", "status": "PASS", "evidence": "comparison-helper-mismatch/comparison.html"},
        ],
    }
    (output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="持久化证据的父目录；省略时使用临时目录")
    ns = parser.parse_args()
    if platform.system() != "Linux" or shutil.which("strace") is None:
        print("跳过可靠性集成：需要 Linux 和 PATH 中的 strace。")
        return 77
    try:
        if ns.out is None:
            with tempfile.TemporaryDirectory(prefix="tracechain-fd-reliability-") as temporary:
                execute(Path(temporary) / "evidence")
        else:
            parent = ns.out.resolve()
            parent.mkdir(parents=True, exist_ok=True)
            output = parent / f"reliability-validation-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
            execute(output)
            print(f"可靠性验收目录：{output}")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"可靠性集成失败：{exc}", file=sys.stderr)
        return 1
    print("可靠性端到端验收：5/5 通过。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
