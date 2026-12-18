#!/usr/bin/env python3
"""真实 Codex 编写代码后，由独立 Codex 审查受控交接快照。"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


def run_agent(agent_id: str, workspace: Path, args: argparse.Namespace) -> dict[str, object]:
    command = [
        sys.executable, "-m", "tracechain_agent.provider_runner",
        "--provider", "codex", "--executable", args.executable,
        "--workspace", str(workspace),
        "--prompt-file", str(workspace / "acceptance-prompt.txt"),
        "--marker", str(workspace / "tracechain-agent-marker.txt"),
        "--evidence", str(workspace / "provider-events-redacted.jsonl"),
        "--timeout", str(max(10, args.timeout - 30)),
    ]
    if args.model:
        command.extend(["--model", args.model])
    scratch = workspace / ".tracechain-tmp"
    scratch.mkdir(exist_ok=True)
    environment = {
        **os.environ, "TRACECHAIN_AGENT_ID": agent_id,
        "TRACECHAIN_WORKSPACE": str(workspace), "TMPDIR": str(scratch),
        "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
    }
    completed = subprocess.run(command, cwd=workspace, env=environment,
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                               text=True, timeout=args.timeout, check=False)
    return {"agent_id": agent_id, "returncode": completed.returncode,
            "stderr_present": bool(completed.stderr)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", required=True)
    parser.add_argument("--model")
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--timeout", type=int, required=True)
    args = parser.parse_args()
    root = args.workspace.resolve(strict=True)
    coder = root / "real-coder-a"
    reviewer = root / "real-coder-b"
    if not coder.is_dir() or not reviewer.is_dir():
        raise ValueError("缺少受控协作工作区")
    results = [run_agent("real-coder-a", coder, args)]
    if results[0]["returncode"] == 0:
        snapshot = reviewer / "candidate"
        snapshot.mkdir(exist_ok=True)
        hashes: dict[str, str] = {}
        for name in ("billing.py", "report.py", "test_billing.py"):
            source = coder / name
            destination = snapshot / name
            shutil.copy2(source, destination)
            hashes[name] = hashlib.sha256(destination.read_bytes()).hexdigest()
        (root / "handoff.json").write_text(json.dumps({
            "schema_version": "tracechain-agent-handoff-1.0", "files_sha256": hashes,
        }, indent=2) + "\n", encoding="utf-8")
        results.append(run_agent("real-coder-b", reviewer, args))
    (root / "collaboration-runtime.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    return 0 if len(results) == 2 and all(row["returncode"] == 0 for row in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
