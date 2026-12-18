"""proj32 使用的跨层事件契约与严格校验。"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


SEMANTIC_EVENTS = {
    "agent_register", "agent_unregister", "prompt", "response",
    "tool_call_start", "tool_call_end",
}
KERNEL_EVENTS = {
    "process_fork", "process_exec", "process_exit",
    "file_open", "file_read", "file_write", "file_unlink", "file_rename",
    "fd_duplicate", "fd_close", "fd_transfer", "fd_exposure",
    "network_connect", "network_accept", "network_send", "network_receive",
    "collector_status",
}
KNOWN_EVENTS = SEMANTIC_EVENTS | KERNEL_EVENTS
SECURITY_RELEVANT_EVENTS = {
    "process_exec", "file_open", "file_write", "file_unlink", "file_rename",
    "fd_exposure", "network_connect",
}


@dataclass
class UnifiedEvent:
    event_id: str
    event_type: str
    timestamp_ns: int
    source: str
    pid: int | None = None
    tid: int | None = None
    ppid: int | None = None
    cgroup_id: int | None = None
    sequence: int = 0
    agent_id: str | None = None
    session_id: str | None = None
    turn_id: str | None = None
    tool_call_id: str | None = None
    tool_name: str | None = None
    prompt_digest: str | None = None
    object: dict[str, Any] = field(default_factory=dict)
    attributes: dict[str, Any] = field(default_factory=dict)
    coverage_complete: bool = True
    raw: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "timestamp_ns": self.timestamp_ns,
            "source": self.source,
            "pid": self.pid,
            "tid": self.tid,
            "ppid": self.ppid,
            "cgroup_id": self.cgroup_id,
            "sequence": self.sequence,
            "agent_id": self.agent_id,
            "session_id": self.session_id,
            "turn_id": self.turn_id,
            "tool_call_id": self.tool_call_id,
            "tool_name": self.tool_name,
            "prompt_digest": self.prompt_digest,
            "object": self.object,
            "attributes": self.attributes,
            "coverage_complete": self.coverage_complete,
        }


def _optional_int(value: Any, name: str) -> int | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise ValueError(f"事件字段 {name} 必须是整数")
    try:
        converted = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"事件字段 {name} 必须是整数") from exc
    if converted < 0:
        raise ValueError(f"事件字段 {name} 不能为负数")
    return converted


def parse_event(row: dict[str, Any], line_number: int = 0) -> UnifiedEvent:
    """把 JSON 对象转换为统一事件；未知或不完整数据显式失败。"""
    if not isinstance(row, dict):
        raise ValueError(f"第 {line_number} 行不是 JSON 对象")
    event_type = str(row.get("event_type") or "").strip()
    if event_type not in KNOWN_EVENTS:
        raise ValueError(f"第 {line_number} 行包含未知事件类型：{event_type or '空'}")
    event_id = str(row.get("event_id") or "").strip()
    if not event_id:
        raise ValueError(f"第 {line_number} 行缺少 event_id")
    timestamp_ns = _optional_int(row.get("timestamp_ns"), "timestamp_ns")
    if timestamp_ns is None:
        raise ValueError(f"第 {line_number} 行缺少 timestamp_ns")
    source = str(row.get("source") or "").strip()
    if source not in {"agent", "ebpf", "strace", "fd_engine", "system"}:
        raise ValueError(f"第 {line_number} 行 source 无效：{source or '空'}")
    object_value = row.get("object") or {}
    attributes = row.get("attributes") or {}
    if not isinstance(object_value, dict) or not isinstance(attributes, dict):
        raise ValueError(f"第 {line_number} 行 object/attributes 必须是对象")
    coverage = row.get("coverage") or {}
    if not isinstance(coverage, dict):
        raise ValueError(f"第 {line_number} 行 coverage 必须是对象")
    coverage_complete = bool(coverage.get("complete", row.get("coverage_complete", True)))
    return UnifiedEvent(
        event_id=event_id,
        event_type=event_type,
        timestamp_ns=timestamp_ns,
        source=source,
        pid=_optional_int(row.get("pid"), "pid"),
        tid=_optional_int(row.get("tid"), "tid"),
        ppid=_optional_int(row.get("ppid"), "ppid"),
        cgroup_id=_optional_int(row.get("cgroup_id"), "cgroup_id"),
        sequence=_optional_int(row.get("sequence", 0), "sequence") or 0,
        agent_id=str(row.get("agent_id") or "").strip() or None,
        session_id=str(row.get("session_id") or "").strip() or None,
        turn_id=str(row.get("turn_id") or "").strip() or None,
        tool_call_id=str(row.get("tool_call_id") or "").strip() or None,
        tool_name=str(row.get("tool_name") or "").strip() or None,
        prompt_digest=str(row.get("prompt_digest") or "").strip() or None,
        object=dict(object_value),
        attributes=dict(attributes),
        coverage_complete=coverage_complete,
        raw=dict(row),
    )
