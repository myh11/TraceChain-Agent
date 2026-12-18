#!/usr/bin/env python3
"""在一个被追踪的进程树中并发启动两个独立的真实 Agent CLI。"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provider", required=True)
    parser.add_argument("--executable", required=True)
    parser.add_argument("--model")
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--timeout", type=int, required=True)
    args = parser.parse_args()
    root = args.workspace.resolve(strict=True)
    processes: list[tuple[str, subprocess.Popen[str]]] = []
    for agent_id in ("real-coder-a", "real-coder-b"):
        workspace = root / agent_id
        if not workspace.is_dir():
            raise ValueError(f"缺少受控 Agent 工作区：{agent_id}")
        command = [
            sys.executable, "-m", "tracechain_agent.provider_runner",
            "--provider", args.provider, "--executable", args.executable,
            "--workspace", str(workspace),
            "--prompt-file", str(workspace / "acceptance-prompt.txt"),
            "--marker", str(workspace / "tracechain-agent-marker.txt"),
            "--evidence", str(workspace / "provider-events-redacted.jsonl"),
            "--timeout", str(max(10, args.timeout - 30)),
        ]
        if args.model:
            command.extend(["--model", args.model])
        environment = {**os.environ, "TRACECHAIN_AGENT_ID": agent_id,
                       "TRACECHAIN_WORKSPACE": str(workspace),
                       "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
                       "TMPDIR": str(workspace / ".tracechain-tmp")}
        (workspace / ".tracechain-tmp").mkdir(exist_ok=True)
        processes.append((agent_id, subprocess.Popen(
            command, cwd=workspace, env=environment, text=True,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )))
    results: dict[str, object] = {}
    for agent_id, process in processes:
        try:
            _, stderr = process.communicate(timeout=args.timeout)
            results[agent_id] = {"pid": process.pid, "returncode": process.returncode,
                                 "stderr_present": bool(stderr)}
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            results[agent_id] = {"pid": process.pid, "returncode": 124}
    (root / "parallel-runtime.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8",
    )
    return 0 if all(item["returncode"] == 0 for item in results.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
