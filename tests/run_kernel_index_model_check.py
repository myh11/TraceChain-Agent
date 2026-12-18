#!/usr/bin/env python3
"""运行内核FD增量索引的确定性差分模型检验。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from tracechain_fd.kernel_index_model import run_model_check, write_model_report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("runs/kernel-index-model"))
    parser.add_argument("--seeds", type=int, default=64)
    parser.add_argument("--steps", type=int, default=2000)
    args = parser.parse_args()
    output = args.out.resolve()
    if output.exists() and any(output.iterdir()):
        print(f"模型检验拒绝复用非空证据目录：{output}", file=sys.stderr)
        return 2
    output.mkdir(parents=True, exist_ok=True)
    try:
        summary = run_model_check(seeds=args.seeds, steps_per_seed=args.steps)
    except ValueError as exc:
        print(f"模型检验参数无效：{exc}", file=sys.stderr)
        return 2
    summary["created_utc"] = datetime.now(timezone.utc).isoformat()
    (output / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8",
    )
    write_model_report(summary, output / "report.html")
    metrics = summary["metrics"]
    print(
        f"内核索引模型={summary['status']}；操作={metrics['operations']}；"
        f"exec对照={metrics['exec_checks']}；假阴性={metrics['false_negatives']}；"
        f"报告={output / 'report.html'}"
    )
    return 0 if summary["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

