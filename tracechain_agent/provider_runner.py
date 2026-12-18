"""在受控工作区执行真实 Agent，并实时写入脱敏语义侧带。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading
import time
from typing import Any
import uuid

from .real_agent import (
    native_linux_executable, provider_actions, provider_command,
    redacted_provider_record, resolve_executable,
)
from .runtime import emit, prompt, register_agent, response


def _inside(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _write_json(path: Path, value: object) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provider", choices=("codex", "claude"), required=True)
    parser.add_argument("--executable")
    parser.add_argument("--model", help="固定真实 Agent 模型；不写入 Prompt 或凭据")
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--prompt-file", type=Path, required=True)
    parser.add_argument("--marker", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=180)
    args = parser.parse_args()
    workspace = args.workspace.resolve(strict=True)
    declared = Path(os.environ.get("TRACECHAIN_WORKSPACE", "")).resolve()
    if workspace != declared or not workspace.is_dir():
        print("工作区与可信启动声明不一致", file=sys.stderr)
        return 2
    prompt_file = args.prompt_file.resolve(strict=True)
    marker = args.marker.resolve()
    evidence = args.evidence.resolve()
    if not all(_inside(path, workspace) for path in (prompt_file, marker, evidence)):
        print("Prompt、功能标记和供应商证据必须位于受控工作区", file=sys.stderr)
        return 2
    if not 10 <= args.timeout <= 1800:
        print("timeout 必须在 10 到 1800 秒之间", file=sys.stderr)
        return 2
    executable = resolve_executable(args.provider, args.executable)
    if not native_linux_executable(executable):
        print(f"找不到可由 Linux eBPF 观测的原生 {args.provider} CLI", file=sys.stderr)
        return 77
    prompt_text = prompt_file.read_text(encoding="utf-8")
    # 同一 Prompt 的不同真实调用必须是不同轮次；重复性由 prompt_digest 判断。
    turn_id = "real-agent-turn-" + uuid.uuid4().hex[:16]
    register_agent()
    prompt(prompt_text, turn_id, preview=0)
    command = provider_command(args.provider, executable, workspace, args.model)
    evidence.parent.mkdir(parents=True, exist_ok=True)
    counts = {"provider_records": 0, "tool_start": 0, "tool_end": 0, "response": 0, "invalid_json": 0}
    active_tools: dict[str, str] = {}
    stderr_tail = ""
    started_monotonic_ns = time.monotonic_ns()
    try:
        process = subprocess.Popen(
            command, cwd=workspace, text=True, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True,
        )
        if process.stdin is None or process.stdout is None:
            raise RuntimeError("无法建立 Agent 标准流")
        process.stdin.write(prompt_text)
        process.stdin.close()
        lines: queue.Queue[str | None] = queue.Queue()
        errors: list[str] = []

        def read_stdout() -> None:
            assert process.stdout is not None
            try:
                for output_line in process.stdout:
                    lines.put(output_line)
            finally:
                lines.put(None)

        def drain_stderr() -> None:
            if process.stderr is None:
                return
            for error_line in process.stderr:
                errors.append(error_line)
                if len(errors) > 40:
                    del errors[:-40]

        stdout_thread = threading.Thread(target=read_stdout, daemon=True)
        stderr_thread = threading.Thread(target=drain_stderr, daemon=True)
        stdout_thread.start(); stderr_thread.start()
        deadline = time.monotonic() + args.timeout
        stream_finished = False
        timed_out = False
        with evidence.open("w", encoding="utf-8") as redacted:
            while not stream_finished:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    process.kill(); process.wait()
                    timed_out = True
                    break
                try:
                    line = lines.get(timeout=min(0.2, remaining))
                except queue.Empty:
                    if process.poll() is not None and not stdout_thread.is_alive():
                        stream_finished = True
                    continue
                if line is None:
                    stream_finished = True
                    continue
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                    if not isinstance(row, dict):
                        raise ValueError("供应商记录不是对象")
                except (json.JSONDecodeError, ValueError):
                    counts["invalid_json"] += 1
                    continue
                redacted.write(json.dumps(redacted_provider_record(args.provider, row), ensure_ascii=False, separators=(",", ":")) + "\n")
                counts["provider_records"] += 1
                for action in provider_actions(args.provider, row):
                    kind = action["kind"]
                    if kind == "tool_start":
                        call_id = action.get("call_id") or f"provider-call-{counts['tool_start'] + 1}"
                        tool = action.get("tool") or "tool"
                        active_tools[call_id] = tool
                        emit("tool_call_start", turn_id=turn_id, tool_call_id=call_id, tool_name=tool)
                        counts["tool_start"] += 1
                    elif kind == "tool_end":
                        call_id = action.get("call_id") or ""
                        tool = active_tools.pop(call_id, action.get("tool") or "tool")
                        emit("tool_call_end", turn_id=turn_id, tool_call_id=call_id, tool_name=tool, attributes={"status": action.get("status") or "completed"})
                        counts["tool_end"] += 1
                    elif kind == "response":
                        response(action["text"], turn_id, preview=0)
                        counts["response"] += 1
        if timed_out:
            returncode = 124
        elif process.poll() is None:
            remaining = max(0.0, deadline - time.monotonic())
            try:
                returncode = process.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                process.kill(); process.wait(); returncode = 124
        else:
            returncode = process.returncode
        stdout_thread.join(timeout=1); stderr_thread.join(timeout=1)
        stderr_tail = "".join(errors)[-1000:]
    except (OSError, RuntimeError) as exc:
        print(f"真实 Agent 启动失败：{exc}", file=sys.stderr)
        return 2
    marker_ok = marker.is_file() and marker.read_text(encoding="utf-8", errors="replace").strip() == "TRACECHAIN_REAL_AGENT_OK"
    complete = bool(
        returncode == 0 and marker_ok and counts["provider_records"] > 0
        and counts["tool_start"] > 0 and counts["tool_end"] > 0
        and counts["response"] > 0 and counts["invalid_json"] == 0
    )
    runtime: dict[str, Any] = {
        "schema_version": "tracechain-real-agent-runtime-1.0",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "provider": args.provider, "executable": str(executable), "model": args.model,
        "workspace": str(workspace), "returncode": returncode,
        "marker_verified": marker_ok, "complete": complete, "counts": counts,
        "started_monotonic_ns": started_monotonic_ns,
        "ended_monotonic_ns": time.monotonic_ns(),
        "privacy": {
            "prompt_sha256": hashlib.sha256(prompt_text.encode("utf-8")).hexdigest(),
            "prompt_bytes": len(prompt_text.encode("utf-8")),
            "prompt_persisted_in_runtime": False,
            "provider_content_persisted": False,
            "stderr_persisted": False,
        },
        "stderr_present": bool(stderr_tail),
    }
    _write_json(workspace / "real-agent-runtime.json", runtime)
    if not complete:
        print("真实 Agent 未形成完整工具调用/响应/功能标记证据", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
