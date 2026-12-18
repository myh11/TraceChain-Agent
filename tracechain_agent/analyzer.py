"""多智能体跨层关联、异常检测与紧凑因果证明。"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable

from .contracts import SECURITY_RELEVANT_EVENTS, UnifiedEvent, parse_event
from .detectors import AlertCandidate, detect_competition, detect_loops, detect_single_event
from .identity import Attribution, IdentityIndex
from .policy import validate_agent_policy


MAX_CAUSAL_EVENTS = 12
MAX_TOOL_STREAM_SKEW_NS = 250_000_000


def _reconcile_delayed_tool_events(events: list[UnifiedEvent]) -> None:
    """对齐“内核先发生、CLI 流式通知稍后到达”的短暂时序偏差。

    Codex 在启动命令后才把 ``item.started`` 写入 JSON 流，因而 eBPF 的
    ``execve`` 可能早几十毫秒。这里只在 Agent/会话一致、内核事件已通过
    进程树归属且偏差不超过 250ms 时补充 Tool Call 身份；原始时间戳不改写。
    """
    tools = [item for item in events if item.event_type == "tool_call_start" and item.agent_id]
    for event in events:
        if event.event_type != "process_exec" or not event.agent_id or event.tool_call_id:
            continue
        matches = [
            tool for tool in tools
            if tool.agent_id == event.agent_id
            and (not event.session_id or not tool.session_id or tool.session_id == event.session_id)
            and 0 <= tool.timestamp_ns - event.timestamp_ns <= MAX_TOOL_STREAM_SKEW_NS
        ]
        if not matches:
            continue
        tool = min(matches, key=lambda item: item.timestamp_ns - event.timestamp_ns)
        skew = tool.timestamp_ns - event.timestamp_ns
        event.session_id = event.session_id or tool.session_id
        event.turn_id = tool.turn_id
        event.tool_call_id = tool.tool_call_id
        event.tool_name = tool.tool_name
        event.attributes["tool_attribution_method"] = "bounded_stream_skew"
        event.attributes["tool_stream_skew_ns"] = skew


def load_agent_events(path: Path) -> tuple[list[UnifiedEvent], list[str]]:
    events: list[UnifiedEvent] = []
    issues: list[str] = []
    seen: set[str] = set()
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            event = parse_event(row, line_number)
            if event.event_id in seen:
                raise ValueError(f"第 {line_number} 行 event_id 重复：{event.event_id}")
            seen.add(event.event_id)
            events.append(event)
        except (json.JSONDecodeError, ValueError) as exc:
            issues.append(str(exc))
    return events, issues


def _apply_attribution(event: UnifiedEvent, attribution: Attribution) -> None:
    event.agent_id = event.agent_id or attribution.agent_id
    event.session_id = event.session_id or attribution.session_id
    event.turn_id = event.turn_id or attribution.turn_id
    event.tool_call_id = event.tool_call_id or attribution.tool_call_id
    event.tool_name = event.tool_name or attribution.tool_name
    event.attributes["attribution_method"] = attribution.method
    event.attributes["attribution_ambiguous"] = attribution.ambiguous


def _causal_ids(
    event: UnifiedEvent, history: dict[str, list[UnifiedEvent]], process_parents: dict[int, int],
) -> list[str]:
    if not event.agent_id:
        return [event.event_id]
    all_candidates = history.get(event.agent_id, [])
    candidates = [item for item in all_candidates if item.timestamp_ns <= event.timestamp_ns]
    prompts = [item for item in candidates if item.event_type == "prompt"]
    tools = [item for item in candidates if item.event_type == "tool_call_start"]
    if event.tool_call_id:
        delayed = [
            item for item in all_candidates
            if item.event_type == "tool_call_start"
            and item.tool_call_id == event.tool_call_id
            and 0 <= item.timestamp_ns - event.timestamp_ns <= MAX_TOOL_STREAM_SKEW_NS
        ]
        if delayed:
            tools.append(min(delayed, key=lambda item: item.timestamp_ns - event.timestamp_ns))
    lineage: set[int] = set()
    current = event.pid
    while current is not None and current not in lineage:
        lineage.add(current)
        current = process_parents.get(current)
    process = [
        item for item in candidates
        if item.event_type in {"process_fork", "process_exec"}
        and item.pid is not None and item.pid in lineage
    ]
    ordered: list[UnifiedEvent] = []
    if prompts or tools:
        if prompts:
            ordered.append(prompts[-1])
        if tools:
            ordered.append(tools[-1])
    ordered.extend(process[-(MAX_CAUSAL_EVENTS - len(ordered) - 1):])
    ordered.append(event)
    deduplicated: list[str] = []
    for item in ordered:
        if item.event_id not in deduplicated:
            deduplicated.append(item.event_id)
    return deduplicated[-MAX_CAUSAL_EVENTS:]


def _alert(
    candidate: AlertCandidate, index: int, history: dict[str, list[UnifiedEvent]],
    process_parents: dict[int, int],
) -> dict[str, Any]:
    event = candidate.event
    return {
        "alert_id": f"alert-{index:04d}",
        "type": candidate.alert_type,
        "reason_code": candidate.reason_code,
        "severity": candidate.severity,
        "message": candidate.message,
        "timestamp_ns": event.timestamp_ns,
        "pid": event.pid,
        "tid": event.tid,
        "agent_id": event.agent_id,
        "session_id": event.session_id,
        "turn_id": event.turn_id,
        "tool_call_id": event.tool_call_id,
        "tool_name": event.tool_name,
        "object": candidate.object,
        "trigger_event_id": event.event_id,
        "evidence_ids": _causal_ids(event, history, process_parents),
        "attribution_method": event.attributes.get("attribution_method"),
    }


def _topology(events: Iterable[UnifiedEvent], alerts: list[dict[str, Any]]) -> dict[str, Any]:
    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[tuple[str, str, str], dict[str, Any]] = {}
    for event in events:
        if event.agent_id:
            agent = f"agent:{event.agent_id}"
            nodes[agent] = {"id": agent, "kind": "agent", "label": event.agent_id}
            if event.pid is not None:
                process = f"process:{event.pid}"
                nodes[process] = {"id": process, "kind": "process", "label": f"PID {event.pid}"}
                edges[(agent, process, "owns")] = {"source": agent, "target": process, "kind": "owns"}
        if event.event_type == "process_fork" and event.ppid is not None and event.pid is not None:
            parent, child = f"process:{event.ppid}", f"process:{event.pid}"
            nodes[parent] = {"id": parent, "kind": "process", "label": f"PID {event.ppid}"}
            nodes[child] = {"id": child, "kind": "process", "label": f"PID {event.pid}"}
            edges[(parent, child, "fork")] = {"source": parent, "target": child, "kind": "fork"}
    for alert in alerts:
        alert_id = f"alert-node:{alert['alert_id']}"
        nodes[alert_id] = {"id": alert_id, "kind": "alert", "label": alert["type"]}
        if alert.get("pid") is not None:
            process = f"process:{alert['pid']}"
            edges[(process, alert_id, "violates")] = {"source": process, "target": alert_id, "kind": "violates"}
    return {"nodes": list(nodes.values()), "edges": list(edges.values())}


def analyze_agent_events(
    events: list[UnifiedEvent], policy: dict[str, Any], parse_issues: list[str] | None = None,
) -> dict[str, Any]:
    validate_agent_policy(policy)
    issues = list(parse_issues or [])
    ordered = sorted(events, key=lambda item: (item.timestamp_ns, item.sequence, item.event_id))
    identity = IdentityIndex()
    # 启动包装器要先执行 Python 导入才能写出注册事件。预读同一运行中的真实注册
    # 记录，可把该 PID 的启动阶段内核事件归入 Agent，而不是因记录时序晚几毫秒
    # 产生大量伪“未知主体”。身份仍来自真实 PID 注册，不按进程名猜测。
    for event in ordered:
        if event.event_type == "agent_register":
            identity.observe(event)
    # `vfork` 在子进程 exec/exit 后才从父进程返回，完成时刻顺序可能是
    # child exec -> parent process_fork。先对完整父子图做固定点传播，避免
    # 把真实 Agent 子程序错误降级为未知主体。
    identity.preload_process_tree(ordered)
    history: dict[str, list[UnifiedEvent]] = {}
    process_parents: dict[int, int] = {}
    candidates: list[AlertCandidate] = []
    unattributed_security_events = 0
    for event in ordered:
        attribution = identity.observe(event)
        _apply_attribution(event, attribution)
        if event.event_type == "process_fork" and event.pid is not None and event.ppid is not None:
            process_parents[event.pid] = event.ppid
        if event.agent_id:
            history.setdefault(event.agent_id, []).append(event)
        if event.event_type == "collector_status":
            lost = int(event.attributes.get("lost_events", event.object.get("lost_events", 0)) or 0)
            if lost or not event.coverage_complete:
                issues.append(f"采集器证据不完整：lost_events={lost}")
        if not event.coverage_complete:
            issues.append(f"事件 {event.event_id} 标记为证据不完整")
        if (event.source == "ebpf" and event.event_type in {"file_open", "file_unlink"}
                and event.attributes.get("ok") is not False
                and not (event.object.get("canonical_path") or event.object.get("path"))):
            # 失败的 open/unlink 没有实际访问目标；成功或结果未知的操作缺路径时，
            # 无法可靠判断资源与工作区策略，必须拒绝给出完整覆盖结论。
            issues.append(f"事件 {event.event_id} 的文件操作已成功或结果未知，但缺少目标路径")
        if event.event_type in SECURITY_RELEVANT_EVENTS and not event.agent_id:
            unattributed_security_events += 1
        if event.attributes.get("attribution_ambiguous"):
            issues.append(f"事件 {event.event_id} 的 Agent 身份存在冲突")
    _reconcile_delayed_tool_events(ordered)
    for event in ordered:
        candidates.extend(detect_single_event(event, policy))
    if unattributed_security_events:
        issues.append(f"存在 {unattributed_security_events} 个无法归属 Agent 的安全相关事件")
    candidates.extend(detect_loops(ordered, policy))
    candidates.extend(detect_competition(ordered, policy))
    candidates.sort(key=lambda item: (item.event.timestamp_ns, item.reason_code, item.event.event_id))
    alerts = [
        _alert(candidate, index, history, process_parents)
        for index, candidate in enumerate(candidates, 1)
    ]
    unique_issues = list(dict.fromkeys(issues))
    decision = "VIOLATION" if alerts else ("INCONCLUSIVE" if unique_issues else "PASS")
    agent_ids = sorted({event.agent_id for event in ordered if event.agent_id})
    event_index = {event.event_id: event.as_dict() for event in ordered}
    return {
        "schema_version": "tracechain-agent-result-1.0",
        "product": "TraceChain-Agent",
        "policy_id": policy["policy_id"],
        "decision": decision,
        "coverage": {"complete": not unique_issues, "issues": unique_issues},
        "summary": {
            "event_count": len(ordered),
            "agent_count": len(agent_ids),
            "agents": agent_ids,
            "alert_count": len(alerts),
            "unattributed_security_events": unattributed_security_events,
            "ebpf_event_count": sum(event.source == "ebpf" for event in ordered),
            "semantic_event_count": sum(event.source == "agent" for event in ordered),
        },
        "alerts": alerts,
        "event_index": event_index,
        "topology": _topology(ordered, alerts),
    }
