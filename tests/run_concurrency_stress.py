#!/usr/bin/env python3
"""真实 Linux 并发压力实验：多线程共享 FD 表、复制/关闭和 exec 边界。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys

PROJECT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=PROJECT / "runs" / "concurrency-stress")
    parser.add_argument("--threads", default="8,16,32")
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--loops", type=int, default=100)
    args = parser.parse_args()
    if platform.system() != "Linux" or shutil.which("strace") is None:
        print("需要 Linux 和 strace；未伪造并发压力结果。", file=sys.stderr)
        return 77
    levels = [int(item) for item in args.threads.split(",") if item.strip()]
    args.out.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, object]] = []
    for threads in levels:
        level_out = args.out / f"threads-{threads}"
        command = [sys.executable, str(PROJECT / "tests" / "run_complex_workload.py"), "--out", str(level_out), "--threads", str(threads), "--loops", str(args.loops), "--repeat", str(args.repeat)]
        completed = subprocess.run(command, cwd=PROJECT, text=True, capture_output=True, check=False)
        summary_path = level_out / "summary.json"
        if completed.returncode != 0 or not summary_path.is_file():
            rows.append({"threads": threads, "status": "failed", "returncode": completed.returncode, "stderr": completed.stderr[-2000:]})
            continue
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        service = [row for row in summary["runs"] if row.get("kind") == "service_chain"]
        decisions = {row.get("policy_decision") for row in service}
        coverage = {row.get("coverage_status") for row in service}
        rows.append({
            "threads": threads, "status": "ok", "service_runs": len(service),
            "same_decision": len(decisions) <= 1, "same_coverage": len(coverage) <= 1,
            "stability_rate": 1.0 if service and len({(row.get("policy_decision"), row.get("coverage_status")) for row in service}) == 1 else 0.0,
            "policy_decisions": sorted(decisions), "coverage_statuses": sorted(coverage),
            "max_process_count": max((int(row.get("process_count", 0)) for row in service), default=0),
            "max_event_count": max((int(row.get("event_count", 0)) for row in service), default=0),
            "max_raw_bytes": max((int(row.get("raw_bytes", 0) or 0) for row in service), default=0),
            "max_analysis_ms": max((float(row.get("analysis_ms", 0)) for row in service), default=0.0),
            "evidence_dir": str(level_out),
        })
    successful = [row for row in rows if row.get("status") == "ok"]
    result = {
        "schema_version": "1.0", "created_utc": datetime.now(timezone.utc).isoformat(),
        "scope": "真实 strace 采集；每个线程级别运行复杂服务链并重复采集，结论一致性不等同于无竞态形式化证明。",
        "threads": levels, "repeat": args.repeat, "loops": args.loops,
        "levels": rows,
        "overall_stability_rate": round(sum(row["stability_rate"] == 1.0 for row in successful) / len(successful), 4) if successful else 0.0,
        "max_process_count": max((row["max_process_count"] for row in successful), default=0),
        "max_event_count": max((row["max_event_count"] for row in successful), default=0),
        "max_raw_bytes": max((row["max_raw_bytes"] for row in successful), default=0),
        "max_analysis_ms": max((row["max_analysis_ms"] for row in successful), default=0.0),
    }
    (args.out / "summary.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"并发压力实验完成：{len(successful)}/{len(levels)} 个线程级别；汇总：{args.out / 'summary.json'}")
    return 0 if len(successful) == len(levels) else 1


if __name__ == "__main__":
    raise SystemExit(main())
