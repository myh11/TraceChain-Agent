"""Agent、会话、Tool Call 与内核进程的确定性关联。"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from .contracts import UnifiedEvent


@dataclass
class Attribution:
    agent_id: str | None = None
    session_id: str | None = None
    turn_id: str | None = None
    tool_call_id: str | None = None
    tool_name: str | None = None
    method: str = "unattributed"
    ambiguous: bool = False


class IdentityIndex:
    _EXPLICIT_BINDING_METHODS = {
        "operator_declared_pid",
        "in_process_registration",
    }

    def __init__(self) -> None:
        self.by_pid: dict[int, Attribution] = {}
        self.by_cgroup: dict[int, Attribution] = {}
        self.active_tool: dict[tuple[str, int | None], Attribution] = {}
        self.explicit_pids: set[int] = set()

    def preload_process_tree(self, events: Iterable[UnifiedEvent]) -> None:
        """在时间序列归因前传播已注册身份。

        `vfork` 的父进程只有在子进程 exec/exit 后才返回，因此按系统调用完成
        时刻排序时，子进程事件可能先于 `process_fork`。这里对完整运行中的真实
        父子边做固定点传播；显式注册的子进程身份始终优先，不会被父身份覆盖。
        """
        relations = [
            (event.pid, event.ppid)
            for event in events
            if event.event_type == "process_fork"
            and event.pid is not None
            and event.ppid is not None
        ]
        for _ in range(len(relations) + 1):
            changed = False
            for child, parent in relations:
                if child in self.by_pid:
                    continue
                inherited = self.by_pid.get(parent)
                if inherited is None:
                    continue
                self.by_pid[child] = Attribution(
                    inherited.agent_id, inherited.session_id, inherited.turn_id,
                    inherited.tool_call_id, inherited.tool_name, "process_tree", False,
                )
                changed = True
            if not changed:
                break

    @staticmethod
    def _from_event(event: UnifiedEvent, method: str) -> Attribution:
        resolved_method = method
        if method == "explicit":
            declared = event.attributes.get("binding_method")
            if declared in IdentityIndex._EXPLICIT_BINDING_METHODS:
                resolved_method = declared
        return Attribution(
            event.agent_id, event.session_id, event.turn_id,
            event.tool_call_id, event.tool_name, resolved_method, False,
        )

    def observe(self, event: UnifiedEvent) -> Attribution:
        explicit = self._from_event(event, "explicit") if event.agent_id else None
        if event.event_type == "agent_register" and explicit:
            if event.pid is not None:
                self.by_pid[event.pid] = explicit
                self.explicit_pids.add(event.pid)
            if event.cgroup_id is not None:
                self.by_cgroup[event.cgroup_id] = explicit
        if event.event_type == "process_fork" and event.pid is not None:
            parent = event.ppid if event.ppid is not None else event.attributes.get("parent_pid")
            inherited = self.by_pid.get(int(parent)) if parent is not None else None
            if inherited and event.pid not in self.explicit_pids:
                self.by_pid[event.pid] = Attribution(
                    inherited.agent_id, inherited.session_id, inherited.turn_id,
                    inherited.tool_call_id, inherited.tool_name, "process_tree", False,
                )
        candidates: list[Attribution] = []
        if explicit:
            candidates.append(explicit)
        if event.pid is not None and event.pid in self.by_pid:
            candidates.append(self.by_pid[event.pid])
        if event.cgroup_id is not None and event.cgroup_id in self.by_cgroup:
            candidates.append(self.by_cgroup[event.cgroup_id])
        identities = {(item.agent_id, item.session_id) for item in candidates if item.agent_id}
        if len(identities) > 1:
            return Attribution(method="conflicting_identity", ambiguous=True)
        attributed = candidates[0] if candidates else Attribution()
        if event.event_type == "tool_call_start" and event.agent_id:
            tool = self._from_event(event, "tool_span")
            self.active_tool[(event.agent_id, event.pid)] = tool
            if event.pid is not None:
                self.by_pid[event.pid] = tool
            attributed = tool
        elif event.event_type == "tool_call_end" and event.agent_id:
            self.active_tool.pop((event.agent_id, event.pid), None)
        elif attributed.agent_id:
            tool = self.active_tool.get((attributed.agent_id, event.pid))
            if tool:
                attributed = tool
        if event.event_type == "process_exec" and event.pid is not None and attributed.agent_id:
            self.by_pid[event.pid] = attributed
        return attributed
