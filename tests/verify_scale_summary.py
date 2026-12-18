#!/usr/bin/env python3
"""对已完成的真实规模/长稳汇总执行可复现门槛验收。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("summary", type=Path)
    parser.add_argument("--min-events", type=int, default=0)
    parser.add_argument("--min-processes", type=int, default=0)
    parser.add_argument("--min-duration", type=int, default=0)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    raw = args.summary.read_bytes()
    summary = json.loads(raw.decode("utf-8"))
    runs = summary.get("runs") if isinstance(summary, dict) else None
    scale = summary.get("scale") if isinstance(summary, dict) else None
    if not isinstance(runs, list) or not runs or not isinstance(scale, dict):
        raise ValueError("summary.json 缺少真实运行或规模指标")
    service_runs = [row for row in runs if row.get("kind") == "service_chain"]
    checks = {
        "event_target": int(scale.get("max_event_count") or 0) >= args.min_events,
        "process_target": int(scale.get("max_process_count") or 0) >= args.min_processes,
        "duration_target": int(summary.get("duration_seconds") or 0) >= args.min_duration,
        "coverage_complete": all(row.get("coverage_status") == "within_declared_scope" for row in runs),
        "no_analysis_issues": all(int(row.get("issues") or 0) == 0 for row in runs),
        "checkpoint_consistent": bool(service_runs) and all(
            isinstance(row.get("incremental_checkpoint"), dict)
            and row["incremental_checkpoint"].get("consistent") is True
            and int(row["incremental_checkpoint"].get("post_restore_bytes_read") or 0) == 0
            for row in service_runs
        ),
    }
    result = {
        "schema_version": "1.0",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "summary": str(args.summary),
        "summary_sha256": hashlib.sha256(raw).hexdigest(),
        "requirements": {
            "min_events": args.min_events,
            "min_processes": args.min_processes,
            "min_duration_seconds": args.min_duration,
        },
        "observed": {
            "max_event_count": int(scale.get("max_event_count") or 0),
            "max_process_count": int(scale.get("max_process_count") or 0),
            "duration_seconds": int(summary.get("duration_seconds") or 0),
        },
        "checks": checks,
        "passed": all(checks.values()),
    }
    output = args.out or args.summary.with_name("acceptance.json")
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
