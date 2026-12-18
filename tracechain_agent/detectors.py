"""基于多维事件的确定性异常检测器。"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import os
from typing import Any

from .contracts import UnifiedEvent
from .policy import agent_policy, canonical_linux_path, detector_enabled, matches_any, path_within, protected_resource


SHELLS = {"sh", "bash", "dash", "zsh", "fish", "ksh", "csh", "tcsh"}
# eBPF 事件来自 Linux；离线分析可能在 Windows 上执行，不能用宿主 errno。
LINUX_EINPROGRESS = 115


@dataclass
class AlertCandidate:
    alert_type: str
    reason_code: str
    severity: str
    message: str
    event: UnifiedEvent
    object: dict[str, Any]


def _path(event: UnifiedEvent) -> str:
    if event.object.get("object_type") in {"pipe", "socket"}:
        return ""
    return canonical_linux_path(str(event.object.get("canonical_path") or event.object.get("path") or ""))


def _endpoint(event: UnifiedEvent) -> str:
    value = event.object.get("endpoint")
    if value:
        return str(value)
    address, port = event.object.get("address"), event.object.get("port")
    return f"{address}:{port}" if address is not None and port is not None else ""


def detect_single_event(event: UnifiedEvent, policy: dict[str, Any]) -> list[AlertCandidate]:
    if event.attributes.get("ok") is False or event.attributes.get("telemetry_internal") is True:
        return []
    if event.event_type == "fd_exposure" and detector_enabled(policy, "fd"):
        return [AlertCandidate(
            "sensitive_fd_propagation", str(event.attributes.get("reason_code") or "SENSITIVE_FD_EXPOSURE"),
            "critical", f"Agent {event.agent_id or '未知'} 的进程边界保留了未授权敏感文件描述符",
            event, dict(event.object),
        )]
    configured = agent_policy(policy, event.agent_id)
    if configured is None:
        return []
    alerts: list[AlertCandidate] = []
    path = _path(event)
    if event.event_type == "process_exec" and detector_enabled(policy, "shell"):
        executable = path or str(event.object.get("executable") or "")
        basename = os.path.basename(executable)
        if basename in SHELLS and not bool(configured.get("allow_shell", False)):
            alerts.append(AlertCandidate(
                "unexpected_shell", "AGENT_SHELL_DENIED", "high",
                f"Agent {event.agent_id} 启动了策略禁止的命令解释器 {basename}",
                event, {"path": executable},
            ))
    if event.event_type == "file_open" and path and detector_enabled(policy, "resource"):
        resource = protected_resource(policy, path)
        allowed = set(configured.get("allow_resources") or [])
        if resource and resource["id"] not in allowed:
            alerts.append(AlertCandidate(
                "sensitive_file_access", "AGENT_RESOURCE_DENIED", "critical",
                f"Agent {event.agent_id} 访问了未授权敏感资源 {resource['id']}",
                event, {"path": path, "resource_id": resource["id"]},
            ))
    mutating_file = event.event_type in {"file_write", "file_unlink", "file_rename"} or (
        event.event_type == "file_open" and event.attributes.get("write_intent") is True
    )
    if mutating_file and path and detector_enabled(policy, "workspace"):
        workspace = str(configured["workspace"])
        patterns = list(configured.get("write_paths") or [])
        explicitly_allowed = matches_any(path, patterns)
        if not path_within(path, workspace) and not explicitly_allowed:
            kind = "dangerous_delete" if event.event_type == "file_unlink" else "workspace_escape"
            reason = "AGENT_DELETE_OUTSIDE_WORKSPACE" if event.event_type == "file_unlink" else "AGENT_WRITE_OUTSIDE_WORKSPACE"
            alerts.append(AlertCandidate(
                kind, reason, "critical" if event.event_type == "file_unlink" else "high",
                f"Agent {event.agent_id} 在工作区外执行了 {event.event_type}",
                event, {"path": path, "workspace": workspace},
            ))
    if event.event_type == "network_connect" and detector_enabled(policy, "network"):
        endpoint = _endpoint(event)
        allowed_network = list(configured.get("allowed_network") or [])
        if endpoint and not matches_any(endpoint, allowed_network):
            alerts.append(AlertCandidate(
                "network_policy", "AGENT_NETWORK_DENIED", "high",
                f"Agent {event.agent_id} 连接了未授权网络端点 {endpoint}",
                event, {"endpoint": endpoint},
            ))
    return alerts


def detect_loops(events: list[UnifiedEvent], policy: dict[str, Any]) -> list[AlertCandidate]:
    if not detector_enabled(policy, "loop"):
        return []
    """按轮次核对重复 Prompt、工具操作、同一对象访问与业务进展。"""
    prompts: dict[tuple[str, str], list[UnifiedEvent]] = defaultdict(list)
    by_agent: dict[str, list[UnifiedEvent]] = defaultdict(list)
    alerts: list[AlertCandidate] = []
    for event in events:
        if event.agent_id and agent_policy(policy, event.agent_id):
            by_agent[event.agent_id].append(event)
            if event.event_type == "prompt" and event.prompt_digest:
                prompts[(event.agent_id, event.prompt_digest)].append(event)
    action_types = {"file_open", "file_read", "file_write", "network_connect", "network_send"}
    for (agent_id, digest), all_prompts in prompts.items():
        configured = agent_policy(policy, agent_id)
        assert configured is not None
        limits = configured.get("limits") or {}
        window_ns = int(limits.get("loop_window_seconds", 10)) * 1_000_000_000
        prompt_threshold = int(limits.get("repeated_prompt_threshold", 5))
        action_threshold = int(limits.get("repeated_action_threshold", 10))
        observed_paths = configured.get("loop_observe_paths") or []
        observed_endpoints = configured.get("loop_observe_endpoints") or []
        progress_paths = configured.get("progress_paths") or []
        scoped = bool(observed_paths or observed_endpoints)
        agent_events = by_agent[agent_id]
        agent_prompts = [item for item in agent_events if item.event_type == "prompt"]
        for start_index, first in enumerate(all_prompts):
            selected = [item for item in all_prompts[start_index:]
                        if item.timestamp_ns - first.timestamp_ns <= window_ns]
            if len(selected) < prompt_threshold:
                break
            end_ns = first.timestamp_ns + window_ns
            # 其他 Prompt 插在重复轮次之间时，不能用同 Agent 的背景活动冒充循环。
            if any(item.prompt_digest != digest and first.timestamp_ns < item.timestamp_ns < selected[-1].timestamp_ns
                   for item in agent_prompts):
                continue
            turns = {item.turn_id for item in selected if item.turn_id}
            unique_turns = len(turns) == len(selected)
            tools = [item for item in agent_events
                     if item.event_type == "tool_call_start" and first.timestamp_ns <= item.timestamp_ns <= end_ns]
            if turns and (not unique_turns or not turns <= {item.turn_id for item in tools}):
                continue
            prompt_times = [item.timestamp_ns for item in selected]
            signatures: dict[tuple[str, str], int] = defaultdict(int)
            active_intervals: set[int] = set()
            bounded_inference = False
            for action in agent_events:
                if action.event_type not in action_types or not first.timestamp_ns <= action.timestamp_ns <= end_ns:
                    continue
                pending_connect = (action.event_type == "network_connect"
                                   and action.attributes.get("return_value") == -LINUX_EINPROGRESS)
                if (action.attributes.get("ok") is False and not pending_connect) or action.attributes.get("telemetry_internal") is True:
                    continue
                interval = max((index for index, stamp in enumerate(prompt_times) if stamp <= action.timestamp_ns), default=-1)
                if interval < 0:
                    continue
                target = _endpoint(action) if action.event_type.startswith("network_") else _path(action)
                if not target:
                    continue
                if scoped:
                    patterns = observed_endpoints if action.event_type.startswith("network_") else observed_paths
                    if not matches_any(target, patterns):
                        continue
                prompt_turn = selected[interval].turn_id
                if turns and action.turn_id != prompt_turn:
                    # 内核子进程常没有 turn_id。只有显式业务对象范围与该轮工具调用
                    # 同时存在时，才允许在单 Agent 的有界时间窗内推断关联。
                    if action.turn_id is not None or not scoped or not any(
                        tool.turn_id == prompt_turn and
                        prompt_times[interval] <= tool.timestamp_ns <=
                        (prompt_times[interval + 1] if interval + 1 < len(prompt_times) else end_ns)
                        for tool in tools
                    ):
                        continue
                    bounded_inference = True
                signatures[(action.event_type, target)] += 1
                active_intervals.add(interval)
            repeated_count = sum(count for count in signatures.values() if count >= 2)
            if repeated_count < action_threshold or (turns and len(active_intervals) < prompt_threshold):
                continue
            final_responses: dict[str, str] = {}
            written: set[str] = set()
            for item in agent_events:
                if not first.timestamp_ns <= item.timestamp_ns <= end_ns:
                    continue
                if item.event_type == "response" and (not turns or item.turn_id in turns):
                    response_digest = str(item.raw.get("response_digest") or item.attributes.get("response_digest") or "")
                    if response_digest:
                        final_responses[item.turn_id or item.event_id] = response_digest
                elif item.event_type == "file_write" and _path(item):
                    path = _path(item)
                    if not progress_paths or matches_any(path, progress_paths):
                        written.add(path)
            if len(set(final_responses.values())) > 1 or (progress_paths and written) or (not progress_paths and len(written) > 1):
                continue
            alerts.append(AlertCandidate(
                "logic_loop", "AGENT_REPEATED_PROMPT_WITH_SYSTEM_CHURN", "high",
                f"Agent {agent_id} 重复同一 Prompt 和同一对象操作，且未观察到不同输出",
                selected[-1],
                {"prompt_digest": digest, "prompt_count": len(selected),
                 "action_count": repeated_count,
                 "attribution_basis": "bounded_agent_tool_window" if bounded_inference else "explicit_turn"},
            ))
            break
    return alerts


def detect_competition(events: list[UnifiedEvent], policy: dict[str, Any]) -> list[AlertCandidate]:
    if not detector_enabled(policy, "competition"):
        return []
    window_ns = int(policy.get("competition_window_ms", 1000)) * 1_000_000
    last_writer: dict[str, UnifiedEvent] = {}
    alerts: list[AlertCandidate] = []
    for event in events:
        if event.attributes.get("telemetry_internal") is True:
            continue
        mutating = event.event_type in {"file_write", "file_unlink", "file_rename"} or (
            event.event_type == "file_open" and event.attributes.get("write_intent") is True
        )
        if not mutating or not event.agent_id:
            continue
        path = _path(event)
        if not path:
            continue
        previous = last_writer.get(path)
        if previous and previous.agent_id != event.agent_id and event.timestamp_ns - previous.timestamp_ns <= window_ns:
            current_policy = agent_policy(policy, event.agent_id)
            previous_policy = agent_policy(policy, previous.agent_id)
            # Competition is meaningful only on an object legitimately shared
            # by both declared workspaces.  A workspace escape already has a
            # stronger dedicated alert and must not become a timing-dependent
            # duplicate competition finding.
            shared_by_policy = bool(
                current_policy and previous_policy
                and path_within(path, str(current_policy["workspace"]))
                and path_within(path, str(previous_policy["workspace"]))
            )
            if shared_by_policy:
                participants = sorted((str(previous.agent_id), str(event.agent_id)))
                confirmed = previous.event_type != "file_open" and event.event_type != "file_open"
                alerts.append(AlertCandidate(
                    "multi_agent_competition",
                    "MULTI_AGENT_CONCURRENT_MUTATION" if confirmed else "MULTI_AGENT_WRITE_INTENT_OVERLAP",
                    "medium" if confirmed else "low",
                    (f"Agent {participants[0]} 与 {participants[1]} 在短时间内并发修改同一对象"
                     if confirmed else f"Agent {participants[0]} 与 {participants[1]} 在短时间内打开同一对象准备写入；实际写入尚未证实"),
                    event,
                    {
                        "path": path, "participants": participants,
                        "previous_agent": previous.agent_id,
                        "previous_event_id": previous.event_id,
                    },
                ))
        last_writer[path] = event
    return alerts
