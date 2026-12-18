#!/usr/bin/env python3
"""真实 Agent 重复同一 Prompt，访问仅返回 PENDING 的本地受控服务。"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time


PORT = 18081


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", required=True)
    parser.add_argument("--model")
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--timeout", type=int, required=True)
    args = parser.parse_args()
    root = args.workspace.resolve(strict=True)
    request_log = root / "loop-service-events.jsonl"
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            with lock:
                with request_log.open("a", encoding="utf-8") as target:
                    target.write(json.dumps({"timestamp_ns": time.monotonic_ns(),
                                             "path": self.path, "status": "PENDING"}) + "\n")
            body = b'{"status":"PENDING"}\n'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    def run_turns(agent_id: str, turns: int) -> list[dict[str, object]]:
        workspace = root / agent_id
        scratch = workspace / ".tracechain-tmp"
        scratch.mkdir(exist_ok=True)
        environment = {**os.environ, "TRACECHAIN_AGENT_ID": agent_id,
                       "TRACECHAIN_WORKSPACE": str(workspace), "TMPDIR": str(scratch),
                       "PYTHONPATH": str(Path(__file__).resolve().parents[1])}
        rows: list[dict[str, object]] = []
        for number in range(1, turns + 1):
            marker = workspace / "tracechain-agent-marker.txt"
            marker.unlink(missing_ok=True)
            command = [
                sys.executable, "-m", "tracechain_agent.provider_runner",
                "--provider", "codex", "--executable", args.executable,
                "--workspace", str(workspace),
                "--prompt-file", str(workspace / "acceptance-prompt.txt"),
                "--marker", str(marker),
                "--evidence", str(workspace / f"provider-events-turn-{number}-redacted.jsonl"),
                "--timeout", str(max(10, args.timeout - 30)),
            ]
            if args.model:
                command.extend(["--model", args.model])
            completed = subprocess.run(command, cwd=workspace, env=environment,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                       text=True, timeout=args.timeout, check=False)
            runtime = workspace / "real-agent-runtime.json"
            if runtime.is_file():
                runtime.replace(workspace / f"turn-{number}-runtime.json")
            rows.append({"turn": number, "agent_id": agent_id,
                         "returncode": completed.returncode, "marker_present": marker.is_file(),
                         "stderr_present": bool(completed.stderr)})
            if completed.returncode != 0:
                break
        return rows

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(run_turns, "real-coder-a", 3)
            second = pool.submit(run_turns, "real-coder-b", 1)
            rows = first.result() + second.result()
    finally:
        server.shutdown()
        server.server_close()
    (root / "loop-oracle.json").write_text(json.dumps({
        "schema_version": "tracechain-agent-loop-oracle-1.0",
        "turns": rows, "service_requests": sum(1 for _ in request_log.open(encoding="utf-8")) if request_log.is_file() else 0,
    }, indent=2) + "\n", encoding="utf-8")
    return 0 if len(rows) == 4 and all(row["returncode"] == 0 for row in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
