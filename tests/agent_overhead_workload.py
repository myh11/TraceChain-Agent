#!/usr/bin/env python3
"""重复执行真实 proj32 工作负载，降低短进程计时噪声。"""
from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys


PROJECT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=3)
    parser.add_argument("--case", choices=["normal", "shell", "multi"], default="normal")
    parser.add_argument("--root", type=Path)
    args = parser.parse_args()
    if args.iterations < 1:
        parser.error("iterations 必须大于 0")
    command = [sys.executable, str(PROJECT / "prototype" / "agent_workload.py"), args.case]
    if args.root:
        command.extend(["--root", str(args.root)])
    for index in range(args.iterations):
        completed = subprocess.run(
            command, cwd=PROJECT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        if completed.returncode != 0:
            print(f"第 {index + 1} 次 normal 工作负载失败：{completed.stderr[-500:]}", file=sys.stderr)
            return completed.returncode or 1
    print(f"TraceChain-Agent 性能工作负载完成：{args.case} x {args.iterations}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
