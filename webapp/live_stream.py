"""只读投影受控任务正在写入的 JSONL；不持久化 Prompt 正文。"""
from __future__ import annotations

import json
from pathlib import Path


def project_event(row: dict[str, object], source: str) -> dict[str, object] | None:
    if source == "agent":
        kind = str(row.get("event_type") or "")
        if kind not in {"agent_register", "prompt", "tool_call_start", "tool_call_end"}:
            return None
        return {
            "id": str(row.get("event_id") or ""), "source": "agent", "kind": kind,
            "agent_id": str(row.get("agent_id") or ""), "pid": row.get("pid"),
            "turn_id": str(row.get("turn_id") or ""),
            "object": str(row.get("tool_name") or ""),
            "timestamp_ns": row.get("timestamp_ns"),
        }
    syscall = str(row.get("syscall") or "")
    if syscall in {"execve", "execveat", "clone", "clone3", "fork", "vfork"}:
        kind = "process"
    elif syscall in {"open", "openat", "openat2", "unlink", "unlinkat", "rename", "renameat", "renameat2"}:
        kind = "file"
    elif syscall in {"connect", "sendto", "recvfrom", "sendmsg", "recvmsg"}:
        kind = "network"
    elif syscall in {"dup", "dup2", "dup3", "fcntl", "ioctl", "close", "close_range"}:
        kind = "fd"
    else:
        return None
    path = str(row.get("resolved_path") or row.get("path") or "")
    # 只展示受控实验路径；普通系统文件和环境信息不进入实时画面。
    target = path if path.startswith("/tmp/tracechain-agent-lab/") else ""
    if kind == "network":
        network = row.get("network") if isinstance(row.get("network"), dict) else {}
        address = str(network.get("address") or "")
        target = f"{address}:{network.get('port')}" if address in {"127.0.0.1", "::1"} else ""
    return {
        "id": f"ebpf:{row.get('sequence')}", "source": "ebpf", "kind": kind,
        "syscall": syscall, "pid": row.get("pid"), "tid": row.get("tid"),
        "ret": row.get("ret"), "object": target,
        "timestamp_ns": row.get("ktime_ns"),
    }


class JsonlCursor:
    def __init__(self) -> None:
        self.offset = 0
        self.remainder = b""

    def read(self, path: Path, source: str) -> tuple[int, list[dict[str, object]]]:
        if not path.is_file():
            return 0, []
        with path.open("rb") as stream:
            stream.seek(self.offset)
            chunk = stream.read(2_000_000)
            self.offset = stream.tell()
        if not chunk:
            return 0, []
        pieces = (self.remainder + chunk).split(b"\n")
        self.remainder = pieces.pop()
        count = 0
        recent: list[dict[str, object]] = []
        for line in pieces:
            if not line:
                continue
            count += 1
            try:
                row = json.loads(line)
            except (ValueError, UnicodeDecodeError):
                continue
            if isinstance(row, dict):
                event = project_event(row, source)
                if event:
                    recent.append(event)
                    if len(recent) > 32:
                        recent.pop(0)
        return count, recent


def project_proof_event(row: dict[str, object]) -> dict[str, object]:
    object_value = row.get("object") if isinstance(row.get("object"), dict) else {}
    path = str(object_value.get("canonical_path") or object_value.get("path") or "")
    label = path if path.startswith("/tmp/tracechain-agent-lab/") else str(row.get("tool_name") or "")
    return {
        "id": str(row.get("event_id") or ""), "kind": str(row.get("event_type") or ""),
        "agent_id": str(row.get("agent_id") or ""), "pid": row.get("pid"),
        "label": label, "source": str(row.get("source") or ""),
    }


def project_alert(alert: dict[str, object], event_index: dict[str, object]) -> dict[str, object]:
    """给实时网页提供最小、可核对的告警事实，不传 Prompt 正文或任意路径。"""
    trigger_id = str(alert.get("trigger_event_id") or "")
    trigger = event_index.get(trigger_id)
    trigger = trigger if isinstance(trigger, dict) else {}
    attributes = trigger.get("attributes") if isinstance(trigger.get("attributes"), dict) else {}
    source_object = alert.get("object") if isinstance(alert.get("object"), dict) else {}
    path = str(source_object.get("path") or "")
    endpoint = str(source_object.get("endpoint") or "")
    slots = source_object.get("residual_slots")
    first_slot = slots[0] if isinstance(slots, list) and slots and isinstance(slots[0], dict) else {}
    shell_path = path if path in {"/bin/sh", "/bin/bash", "/bin/dash", "/usr/bin/sh", "/usr/bin/bash", "/usr/bin/dash"} else ""
    observation = {
        "path": path[:180] if path.startswith("/tmp/tracechain-agent-lab/") else shell_path,
        "resource_id": str(source_object.get("resource_id") or "")[:80],
        "endpoint": endpoint[:100] if endpoint.startswith(("127.0.0.1:", "[::1]:")) else "",
        "fd": first_slot.get("fd") if isinstance(first_slot.get("fd"), int) else None,
        "prompt_count": source_object.get("prompt_count") if isinstance(source_object.get("prompt_count"), int) else None,
        "action_count": source_object.get("action_count") if isinstance(source_object.get("action_count"), int) else None,
        "participants": [str(value)[:80] for value in source_object.get("participants", [])[:4]]
        if isinstance(source_object.get("participants"), list) else [],
        "event_type": str(trigger.get("event_type") or "")[:64],
        "syscall": str(attributes.get("syscall") or "")[:64],
        "return_value": attributes.get("return_value") if isinstance(attributes.get("return_value"), int) else None,
        "ok": attributes.get("ok") if isinstance(attributes.get("ok"), bool) else None,
    }
    return {
        "alert_id": str(alert.get("alert_id") or ""),
        "reason_code": str(alert.get("reason_code") or ""),
        "agent_id": str(alert.get("agent_id") or ""),
        "pid": alert.get("pid"), "tid": alert.get("tid"),
        "trigger_event_id": trigger_id,
        "evidence_ids": alert.get("evidence_ids") if isinstance(alert.get("evidence_ids"), list) else [],
        "attribution_method": str(alert.get("attribution_method") or ""),
        "observation": observation,
    }
