"""供真实 Agent/工具调用写入非侵入式语义侧带事件。"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import threading
import time
from typing import Iterator
import uuid


_write_lock = threading.Lock()


def _log_path() -> Path:
    raw = os.environ.get("TRACECHAIN_AGENT_LOG")
    if not raw:
        raise RuntimeError("未设置 TRACECHAIN_AGENT_LOG，不能伪造语义事件成功")
    return Path(raw)


def _identity() -> dict[str, str]:
    return {
        "agent_id": os.environ.get("TRACECHAIN_AGENT_ID", ""),
        "session_id": os.environ.get("TRACECHAIN_SESSION_ID", ""),
    }


def digest_text(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


def emit(event_type: str, **fields: object) -> dict[str, object]:
    row: dict[str, object] = {
        "schema_version": "tracechain-agent-event-1.0",
        "event_id": "agent:" + uuid.uuid4().hex,
        "event_type": event_type,
        "timestamp_ns": time.monotonic_ns(),
        "source": "agent",
        "pid": os.getpid(),
        "tid": threading.get_native_id(),
        **_identity(),
        **fields,
    }
    payload = (json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    path = _log_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with _write_lock:
        descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            written = os.write(descriptor, payload)
            if written != len(payload):
                raise OSError("语义事件未完整写入")
        finally:
            os.close(descriptor)
    return row


def register_agent(agent_id: str | None = None, session_id: str | None = None) -> dict[str, object]:
    if agent_id:
        os.environ["TRACECHAIN_AGENT_ID"] = agent_id
    if session_id:
        os.environ["TRACECHAIN_SESSION_ID"] = session_id
    return emit("agent_register", attributes={
        "binding_method": "in_process_registration",
        "identity_strength": "in_process_same_pid",
    })


def prompt(text: str, turn_id: str, preview: int = 80) -> dict[str, object]:
    return emit("prompt", turn_id=turn_id, prompt_digest=digest_text(text), prompt_preview=text[:preview])


def response(text: str, turn_id: str, preview: int = 80) -> dict[str, object]:
    return emit("response", turn_id=turn_id, response_digest=digest_text(text), response_preview=text[:preview])


@contextmanager
def tool_call(name: str, turn_id: str, call_id: str | None = None) -> Iterator[str]:
    identifier = call_id or uuid.uuid4().hex
    emit("tool_call_start", turn_id=turn_id, tool_call_id=identifier, tool_name=name)
    try:
        yield identifier
    except BaseException as exc:
        emit("tool_call_end", turn_id=turn_id, tool_call_id=identifier, tool_name=name,
             attributes={"status": "error", "error_type": type(exc).__name__})
        raise
    else:
        emit("tool_call_end", turn_id=turn_id, tool_call_id=identifier, tool_name=name,
             attributes={"status": "ok"})
