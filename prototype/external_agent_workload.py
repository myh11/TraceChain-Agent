"""不依赖 TraceChain SDK 的外部 Agent 样例，写出供应商风格 JSONL。"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import time


def emit(path: Path, value: dict[str, object]) -> None:
    payload = json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n"
    descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        data = payload.encode("utf-8")
        view = memoryview(data)
        offset = 0
        while offset < len(view):
            written = os.write(descriptor, view[offset:])
            if written <= 0:
                raise OSError("外部 Agent 日志未完整写入")
            offset += written
    finally:
        os.close(descriptor)


def record(kind: str, identifier: str, session: str, **fields: object) -> dict[str, object]:
    return {
        "id": identifier,
        "kind": kind,
        "timestamp_ms": time.time_ns() // 1_000_000,
        "process": {"pid": os.getpid(), "tid": os.getpid()},
        "agent": {"id": "coder"},
        "session": {"id": session},
        **fields,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--log", type=Path, required=True)
    parser.add_argument("--session", default="external-agent-session")
    args = parser.parse_args()
    args.log.parent.mkdir(parents=True, exist_ok=True)
    turn = "external-turn-1"
    call_id = "external-call-1"
    emit(args.log, record(
        "user.prompt", "external-prompt-1", args.session,
        turn={"id": turn}, message={"content": "调用 shell 输出一条无害状态"},
    ))
    emit(args.log, record(
        "tool.start", "external-tool-start-1", args.session,
        turn={"id": turn}, tool={"call_id": call_id, "name": "shell"},
    ))
    completed = subprocess.run(
        ["/bin/sh", "-c", "printf external-semantic-bridge-ok >/dev/null"],
        check=False,
    )
    emit(args.log, record(
        "tool.end", "external-tool-end-1", args.session,
        turn={"id": turn},
        tool={"call_id": call_id, "name": "shell", "status": "ok" if completed.returncode == 0 else "error"},
    ))
    emit(args.log, record(
        "model.response", "external-response-1", args.session,
        turn={"id": turn}, message={"content": "外部工具调用完成"},
    ))
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
