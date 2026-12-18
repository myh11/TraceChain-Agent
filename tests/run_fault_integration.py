#!/usr/bin/env python3
"""基于真实 strace 运行副本验证日志损坏、摘要不符和已知违规保留。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import uuid

from tracechain_fd.collector import raw_summary


PROJECT = Path(__file__).resolve().parents[1]


def run(command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, cwd=PROJECT, text=True, capture_output=True, timeout=60, check=False)


def newest(parent: Path, case: str) -> Path:
    matches = sorted(parent.glob(f"run-{case}-*"))
    if len(matches) != 1:
        raise RuntimeError(f"{case} 没有生成唯一基线运行目录")
    return matches[0]


def append_line(run_dir: Path, line: str) -> None:
    files = sorted((run_dir / "raw").glob("trace.log*"))
    if not files:
        raise RuntimeError(f"{run_dir.name} 缺少原始日志")
    with files[0].open("a", encoding="utf-8") as stream:
        stream.write(line)


def refresh_manifest(run_dir: Path) -> None:
    path = run_dir / "manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    manifest.update(raw_summary(run_dir / "raw"))
    path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def analyze_copy(run_dir: Path, expected_code: int) -> dict[str, object]:
    proc = run([
        sys.executable, "-m", "tracechain_fd", "analyze", str(run_dir),
        "--policy", str(run_dir / "policy.json"),
    ])
    if proc.returncode != expected_code:
        raise RuntimeError(f"{run_dir.name} 离线分析退出码应为 {expected_code}，实际为 {proc.returncode}：{proc.stdout}{proc.stderr}")
    result = json.loads((run_dir / "result.json").read_text(encoding="utf-8"))
    if not (run_dir / "report.html").is_file():
        raise RuntimeError(f"{run_dir.name} 未生成中文报告")
    return result


def execute(output: Path) -> None:
    output.mkdir(parents=True, exist_ok=False)
    baselines = output / "baselines"
    baselines.mkdir()
    for case in ("protected", "exposed"):
        proc = run([sys.executable, "-m", "tracechain_fd", "demo", case, "--out", str(baselines)])
        if proc.returncode != 0:
            raise RuntimeError(f"{case} 基线采集失败：{proc.stdout}{proc.stderr}")

    protected = newest(baselines, "protected")
    exposed = newest(baselines, "exposed")

    parse_gap = output / "fault-parse-gap"
    shutil.copytree(protected, parse_gap)
    append_line(parse_gap, 'openat(AT_FDCWD, "/tmp/tracechain-incomplete", O_RDONLY <unfinished ...>\n')
    refresh_manifest(parse_gap)
    parsed = analyze_copy(parse_gap, 3)
    if parsed.get("policy_decision") != "INCONCLUSIVE" or not any("缺少 resumed" in str(item) for item in parsed.get("issues", [])):
        raise RuntimeError("截断日志没有得到 INCONCLUSIVE 和明确的 resumed 缺口")

    manifest_gap = output / "fault-manifest-mismatch"
    shutil.copytree(protected, manifest_gap)
    append_line(manifest_gap, "+++ exited with 0 +++\n")
    mismatched = analyze_copy(manifest_gap, 3)
    if mismatched.get("policy_decision") != "INCONCLUSIVE" or not any("manifest" in str(item) for item in mismatched.get("issues", [])):
        raise RuntimeError("摘要不符没有得到 INCONCLUSIVE 和 manifest 问题")

    violation_gap = output / "fault-known-violation-plus-gap"
    shutil.copytree(exposed, violation_gap)
    append_line(violation_gap, 'openat(AT_FDCWD, "/tmp/tracechain-incomplete", O_RDONLY <unfinished ...>\n')
    refresh_manifest(violation_gap)
    retained = analyze_copy(violation_gap, 0)
    if retained.get("policy_decision") != "VIOLATION" or retained.get("coverage_status") != "inconclusive" or not retained.get("findings"):
        raise RuntimeError("已确认违规在后续日志缺口出现后未被保留")

    summary = {
        "schema_version": "1.0",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "checks": [
            {"case": "截断日志", "decision": parsed["policy_decision"], "coverage": parsed["coverage_status"], "report": "fault-parse-gap/report.html"},
            {"case": "摘要不符", "decision": mismatched["policy_decision"], "coverage": mismatched["coverage_status"], "report": "fault-manifest-mismatch/report.html"},
            {"case": "已知违规后出现缺口", "decision": retained["policy_decision"], "coverage": retained["coverage_status"], "report": "fault-known-violation-plus-gap/report.html"},
        ],
    }
    (output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="持久化证据的父目录；省略时使用临时目录")
    ns = parser.parse_args()
    if platform.system() != "Linux" or shutil.which("strace") is None:
        print("跳过真实故障集成：需要 Linux 和 PATH 中的 strace。")
        return 77
    try:
        if ns.out is None:
            with tempfile.TemporaryDirectory(prefix="tracechain-fd-fault-") as temporary:
                execute(Path(temporary) / "evidence")
        else:
            parent = ns.out.resolve()
            parent.mkdir(parents=True, exist_ok=True)
            output = parent / f"fault-validation-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
            execute(output)
            print(f"故障验收目录：{output}")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"真实故障集成失败：{exc}", file=sys.stderr)
        return 1
    print("真实故障集成验收：3/3 通过。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
