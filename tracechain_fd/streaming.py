"""增长中 strace 日志的单次读取与持久化 FD 状态分析。"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import time
from typing import Any

from .analyzer import (
    UNSUPPORTED,
    _exec_target_path,
    _flags_cloexec,
    _scm_rights_fds,
    _target_role,
    _unix_socket_key,
    load_policy,
)
from .model import Event, FD_TABLE_MUTATING_SYSCALLS, ProcessState, RawRef, Slot
from .trace_parser import (
    _CALL_RE,
    _PID_PREFIX_RE,
    _RESUMED_RE,
    _TIMESTAMP_RE,
    _UNFINISHED_RE,
    _parse_result,
    int_arg,
    quoted_first,
    split_args,
)


@dataclass
class _FileCursor:
    offset: int = 0
    buffer: str = ""
    line_no: int = 0
    fixed_pid: int | None = None
    combined: bool = False
    pending: dict[int, tuple[str, str, int, str]] = field(default_factory=dict)
    sequences: dict[int, int] = field(default_factory=dict)
    tail: bytes = b""


class IncrementalTraceReader:
    """每个原始文件只读取新增字节，并跨轮次保留半行和 unfinished 调用。"""

    def __init__(self, raw_dir: Path):
        self.raw_dir = raw_dir
        self.cursors: dict[Path, _FileCursor] = {}
        self.total_bytes_read = 0
        self.total_events = 0
        self.issues: list[str] = []

    def _cursor(self, path: Path) -> _FileCursor | None:
        if path in self.cursors:
            return self.cursors[path]
        suffix = path.name.removeprefix("trace.log")
        pid_match = re.search(r"\.(\d+)$", suffix)
        fixed_pid = int(pid_match.group(1)) if pid_match else None
        combined = path.name == "trace.log"
        if fixed_pid is None and not combined:
            self.issues.append(f"无法从文件名确定 PID：{path.name}")
            return None
        cursor = _FileCursor(fixed_pid=fixed_pid, combined=combined)
        self.cursors[path] = cursor
        return cursor

    def poll(self, final: bool = False) -> tuple[list[Event], list[str], int]:
        events: list[Event] = []
        new_issues: list[str] = []
        bytes_this_poll = 0
        for path in sorted(self.raw_dir.glob("trace.log*")) if self.raw_dir.exists() else []:
            cursor = self._cursor(path)
            if cursor is None:
                continue
            try:
                size = path.stat().st_size
                if size < cursor.offset:
                    issue = f"{path.name} 在在线分析期间被截断；拒绝复用旧状态"
                    if issue not in self.issues:
                        self.issues.append(issue)
                        new_issues.append(issue)
                    continue
                with path.open("rb") as stream:
                    stream.seek(cursor.offset)
                    data = stream.read()
            except OSError as exc:
                issue = f"读取 {path.name} 失败：{exc}"
                self.issues.append(issue)
                new_issues.append(issue)
                continue
            if data:
                cursor.offset += len(data)
                cursor.tail = (cursor.tail + data)[-4096:]
                bytes_this_poll += len(data)
                self.total_bytes_read += len(data)
                cursor.buffer += data.decode("utf-8", errors="replace")
            lines = cursor.buffer.splitlines(keepends=True)
            cursor.buffer = ""
            for index, raw_line in enumerate(lines):
                complete = raw_line.endswith(("\n", "\r"))
                if not complete and not final:
                    cursor.buffer = "".join(lines[index:])
                    break
                line = raw_line.rstrip("\r\n")
                cursor.line_no += 1
                event, issue = self._parse_line(path, cursor, line)
                if event is not None:
                    events.append(event)
                    self.total_events += 1
                if issue:
                    self.issues.append(issue)
                    new_issues.append(issue)
            if final:
                for pid, saved in sorted(cursor.pending.items()):
                    issue = f"{path.name}:{saved[2]} 的 PID {pid} unfinished 调用缺少 resumed 记录"
                    self.issues.append(issue)
                    new_issues.append(issue)
                cursor.pending.clear()
        return events, new_issues, bytes_this_poll

    def _parse_line(self, path: Path, cursor: _FileCursor, line: str) -> tuple[Event | None, str | None]:
        stripped = line.strip()
        if not stripped or stripped.startswith("strace:"):
            return None, None
        if not cursor.combined and stripped.startswith("> "):
            return None, None
        if cursor.combined:
            pid_prefix = _PID_PREFIX_RE.match(stripped)
            if not pid_prefix:
                return None, f"{path.name}:{cursor.line_no} 的合并日志缺少 PID 前缀"
            pid = int(pid_prefix.group(1))
            stripped = pid_prefix.group(2)
            if stripped.lstrip().startswith("> "):
                return None, None
        else:
            assert cursor.fixed_pid is not None
            pid = cursor.fixed_pid
        timestamp_match = _TIMESTAMP_RE.match(stripped)
        timestamp = float(timestamp_match.group(1)) if timestamp_match else None
        unfinished = _UNFINISHED_RE.match(stripped)
        if unfinished:
            if pid in cursor.pending:
                return None, f"{path.name}:{cursor.line_no} 的 PID {pid} 存在嵌套 unfinished 调用"
            cursor.pending[pid] = (unfinished.group(1), unfinished.group(2), cursor.line_no, line)
            return None, None
        resumed = _RESUMED_RE.match(stripped)
        raw = line
        event_line = cursor.line_no
        if resumed:
            saved = cursor.pending.get(pid)
            if saved is None or saved[0] != resumed.group(1):
                return None, f"{path.name}:{cursor.line_no} 存在未匹配的 resumed 调用"
            name, prefix, event_line, start_raw = saved
            del cursor.pending[pid]
            stripped = f"{name}({prefix}{resumed.group(2)}"
            raw = f"{start_raw}\n{line}"
        if "+++ exited" in stripped or "--- SIG" in stripped:
            return None, None
        match = _CALL_RE.match(stripped)
        if not match:
            return None, f"{path.name}:{event_line} 无法解析的记录"
        cursor.sequences[pid] = cursor.sequences.get(pid, 0) + 1
        seq = cursor.sequences[pid]
        ok, value = _parse_result(match.group(3))
        event = Event(
            event_id=f"p{pid}:e{seq}", pid=pid, seq=seq, syscall=match.group(1),
            args=match.group(2), ok=ok, value=value, raw=raw,
            ref=RawRef(f"raw/{path.name}", event_line), timestamp=timestamp,
        )
        return event, None


class IncrementalAnalyzer:
    """仅对新增事件执行状态转移的持久化分析器。"""

    def __init__(self, policy: dict[str, Any]):
        self.policy = policy
        self.resources = {str(item["path"]): str(item["id"]) for item in policy["protected_resources"]}
        self.allowed_pairs = {(str(item.get("target_role")), str(item.get("resource_id"))) for item in policy.get("allow_inherited", [])}
        self.processes: dict[int, ProcessState] = {}
        self.pending_by_pid: dict[int, list[Event]] = defaultdict(list)
        self.pending_age: dict[int, int] = {}
        self.declared_children: set[int] = set()
        self.event_by_id: dict[str, Event] = {}
        self.analyzed_event_count = 0
        self.issues: list[str] = []
        self.findings: list[dict[str, Any]] = []
        self.open_sources: dict[str, dict[str, Any]] = {}
        self.boundaries: list[dict[str, Any]] = []
        self.allowed_inherited: list[dict[str, Any]] = []
        self.process_edges: list[dict[str, Any]] = []
        self.shared_fd_tables: list[dict[str, Any]] = []
        self.external_scm: list[dict[str, Any]] = []
        self.ordering_uncertainty: list[dict[str, Any]] = []
        self.scm_queues: dict[tuple[int, int], list[list[Slot | None]]] = defaultdict(list)
        self.next_open = 0
        self.last_mutation: dict[int, tuple[float | None, int, str]] = {}
        # 只保留最近状态转移的轻量投影；完整证据仍位于 raw/，避免在线视图扩大内存占用。
        self.recent_transitions: list[dict[str, Any]] = []

    def add_issues(self, issues: list[str]) -> None:
        self.issues.extend(item for item in issues if item not in self.issues)

    def feed(self, events: list[Event]) -> None:
        if not events:
            self._promote_waiting_roots()
            self._compact_event_index()
            return
        accepted: list[Event] = []
        for event in events:
            if event.event_id in self.event_by_id:
                self.add_issues([f"事件 ID 重复：{event.event_id}"])
                continue
            self.event_by_id[event.event_id] = event
            self.analyzed_event_count += 1
            accepted.append(event)
            if event.syscall in {"fork", "vfork", "clone", "clone3"} and event.ok and event.value and event.value > 0:
                self.declared_children.add(event.value)
        ordered = sorted(accepted, key=lambda item: (float("inf") if item.timestamp is None else item.timestamp, item.pid, item.seq))
        if not self.processes and ordered:
            root_pid = ordered[0].pid
            self.processes[root_pid] = ProcessState(root_pid)
        for event in ordered:
            if event.pid not in self.processes:
                self.pending_by_pid[event.pid].append(event)
                self.pending_age.setdefault(event.pid, 0)
                continue
            self._apply(event)
        self._promote_waiting_roots()
        self._compact_event_index()

    def _compact_event_index(self) -> None:
        """只保留未来状态转移仍会引用的完整事件，原始证据继续由 raw/ 持久保存。"""
        needed = {
            event_id
            for state in self.processes.values()
            for slot in state.fds.values()
            for event_id in slot.evidence
        }
        needed.update(
            event.event_id
            for events in self.pending_by_pid.values()
            for event in events
        )
        for batches in self.scm_queues.values():
            for batch in batches:
                for slot in batch:
                    if slot is not None:
                        needed.update(slot.evidence)
        if len(needed) != len(self.event_by_id):
            self.event_by_id = {
                event_id: event
                for event_id, event in self.event_by_id.items()
                if event_id in needed
            }

    def _promote_waiting_roots(self, final: bool = False) -> None:
        for pid in list(self.pending_by_pid):
            if pid in self.declared_children:
                continue
            self.pending_age[pid] = self.pending_age.get(pid, 0) + 1
            if final or self.pending_age[pid] >= 2:
                self.processes[pid] = ProcessState(pid)
                pending = self.pending_by_pid.pop(pid)
                self.pending_age.pop(pid, None)
                for event in sorted(pending, key=lambda item: item.seq):
                    self._apply(event)

    def finalize(self) -> None:
        self._promote_waiting_roots(final=True)
        for pid in list(self.pending_by_pid):
            if pid not in self.processes:
                self.add_issues([f"无法为 PID {pid} 建立 FD 表初始状态"])

    def _note_mutation(self, state: ProcessState, event: Event) -> None:
        table = id(state.fds)
        previous = self.last_mutation.get(table)
        if previous and previous[0] is not None and event.timestamp is not None and previous[0] == event.timestamp and previous[1] != event.pid:
            item = {"left_event_id": previous[2], "right_event_id": event.event_id, "timestamp": event.timestamp, "pids": [previous[1], event.pid]}
            self.ordering_uncertainty.append(item)
            self.add_issues([f"共享 FD 表存在相同时间戳的并发变更：{previous[2]} / {event.event_id}"])
        self.last_mutation[table] = (event.timestamp, event.pid, event.event_id)

    def _apply(self, event: Event) -> None:
        state = self.processes[event.pid]
        args = split_args(event.args)
        supported_execveat = event.syscall == "execveat" and _exec_target_path(event.syscall, args) is not None
        if event.syscall in UNSUPPORTED and event.ok and not supported_execveat:
            self.add_issues([f"{event.event_id} 使用当前范围外操作 {event.syscall}"])
        mutating = set(FD_TABLE_MUTATING_SYSCALLS)
        if event.syscall in mutating:
            self._note_mutation(state, event)
            self.recent_transitions.append({
                "event_id": event.event_id,
                "pid": event.pid,
                "syscall": event.syscall,
                "ok": event.ok,
            })
            del self.recent_transitions[:-24]
        if event.syscall in {"open", "openat", "openat2"} and event.ok and event.value is not None:
            path_arg = args[0] if event.syscall == "open" else (args[1] if len(args) > 1 else "")
            path = quoted_first(path_arg)
            if path in self.resources:
                self.next_open += 1
                open_id = f"open:{event.pid}:{self.next_open}"
                self.open_sources[open_id] = {"resource_id": self.resources[path], "path": path, "event_id": event.event_id}
                flags_arg = args[1] if event.syscall == "open" else (args[2] if len(args) > 2 else "")
                state.fds[event.value] = Slot(open_id, _flags_cloexec(flags_arg), [event.event_id])
        elif event.syscall in {"dup", "dup2", "dup3"} and event.ok and event.value is not None:
            old = int_arg(args[0]) if args else None
            if old is None:
                self.add_issues([f"{event.event_id} 的复制来源不可用"])
            elif old not in state.fds:
                if event.syscall in {"dup2", "dup3"} and old != event.value:
                    state.fds.pop(event.value, None)
            elif event.syscall == "dup2" and old == event.value:
                pass
            else:
                source = state.fds[old]
                cloexec = event.syscall == "dup3" and len(args) >= 3 and _flags_cloexec(args[2])
                reason = None if cloexec else "DUP_CLEARED_CLOEXEC" if source.cloexec else source.exposure_reason
                state.fds[event.value] = source.derive(event.event_id, cloexec, reason)
        elif event.syscall == "fcntl" and event.ok and args:
            old = int_arg(args[0])
            op = args[1] if len(args) > 1 else ""
            if old is not None and old in state.fds:
                source = state.fds[old]
                if op in {"F_DUPFD", "F_DUPFD_CLOEXEC"} and event.value is not None:
                    cloexec = op == "F_DUPFD_CLOEXEC"
                    reason = None if cloexec else "DUP_CLEARED_CLOEXEC" if source.cloexec else source.exposure_reason
                    state.fds[event.value] = source.derive(event.event_id, cloexec, reason)
                elif op == "F_SETFD" and len(args) >= 3:
                    source.cloexec = _flags_cloexec(args[2])
                    source.exposure_reason = None if source.cloexec else "F_SETFD_CLEARED"
                    source.append_evidence(event.event_id)
        elif event.syscall == "ioctl" and event.ok and len(args) >= 2:
            fd = int_arg(args[0])
            op = args[1].strip()
            if fd is not None and fd in state.fds and op in {"FIOCLEX", "FIONCLEX"}:
                state.fds[fd].cloexec = op == "FIOCLEX"
                state.fds[fd].exposure_reason = None if op == "FIOCLEX" else "FIONCLEX_CLEARED"
                state.fds[fd].append_evidence(event.event_id)
        elif event.syscall == "close" and event.ok and args:
            fd = int_arg(args[0])
            if fd is not None:
                state.fds.pop(fd, None)
        elif event.syscall == "close_range" and event.ok:
            self._close_range(state, event, args)
        elif event.syscall == "unshare" and event.ok and "CLONE_FILES" in event.args:
            state.fds = {
                fd: slot.derive(event.event_id, slot.cloexec, slot.exposure_reason)
                for fd, slot in state.fds.items()
            }
        elif event.syscall in {"sendmsg", "recvmsg"} and event.ok:
            self._scm(state, event, args)
        elif event.syscall in {"fork", "vfork", "clone", "clone3"} and event.ok and event.value and event.value > 0:
            child = event.value
            if child in self.processes:
                self.add_issues([f"{event.event_id} 的子 PID {child} 重复出现"])
            elif event.syscall in {"clone", "clone3"} and "CLONE_FILES" in event.args:
                self.processes[child] = ProcessState(child, state.image, state.fds)
                self.shared_fd_tables.append({"leader_pid": event.pid, "member_pid": child, "thread_group": "CLONE_THREAD" in event.args, "event_id": event.event_id})
            else:
                self.processes[child] = state.fork_copy(child, event.event_id)
            self.process_edges.append({"parent_pid": event.pid, "child_pid": child, "event_id": event.event_id, "syscall": event.syscall})
            pending = self.pending_by_pid.pop(child, [])
            self.pending_age.pop(child, None)
            for child_event in sorted(pending, key=lambda item: item.seq):
                self._apply(child_event)
        elif event.syscall in {"execve", "execveat"} and event.ok and (event.syscall == "execve" or supported_execveat):
            self._exec(state, event, args)

    def _close_range(self, state: ProcessState, event: Event, args: list[str]) -> None:
        first = int_arg(args[0]) if len(args) >= 1 else None
        last = int_arg(args[1]) if len(args) >= 2 else None
        last_unbounded = len(args) >= 2 and args[1].strip() in {"~0U", "~0UL", "UINT_MAX"}
        flags = args[2].strip() if len(args) >= 3 else ""
        tokens = {item.strip() for item in flags.split("|")}
        valid = int_arg(flags) == 0 or (bool(tokens) and tokens <= {"CLOSE_RANGE_CLOEXEC", "CLOSE_RANGE_UNSHARE"})
        if first is None or (last is None and not last_unbounded) or not valid or (last is not None and first > last):
            self.add_issues([f"{event.event_id} 的 close_range 参数或标志无法安全解释"])
            return
        if "CLOSE_RANGE_UNSHARE" in tokens:
            state.fds = {
                fd: slot.derive(None, slot.cloexec, slot.exposure_reason)
                for fd, slot in state.fds.items()
            }
        selected = [fd for fd in state.fds if fd >= first and (last is None or fd <= last)]
        if "CLOSE_RANGE_CLOEXEC" in tokens:
            for fd in selected:
                state.fds[fd].cloexec = True
                state.fds[fd].exposure_reason = None
                state.fds[fd].append_evidence(event.event_id)
        else:
            for fd in selected:
                state.fds.pop(fd, None)

    def _scm(self, state: ProcessState, event: Event, args: list[str]) -> None:
        transferred = _scm_rights_fds(event.args)
        if transferred is None:
            return
        key = _unix_socket_key(args)
        if not transferred or key is None:
            self.add_issues([f"{event.event_id} 的 SCM_RIGHTS 控制消息无法安全解释"])
        elif event.syscall == "sendmsg":
            sent: list[Slot | None] = []
            for fd in transferred:
                source = state.fds.get(fd)
                if source is None:
                    sent.append(None)
                else:
                    reason = "SCM_RIGHTS_WITHOUT_CLOEXEC" if source.cloexec else source.exposure_reason
                    sent.append(source.derive(event.event_id, False, reason))
            self.scm_queues[key].append(sent)
        elif not self.scm_queues.get(key):
            self.external_scm.append({"event_id": event.event_id, "pid": event.pid, "socket_key": list(key), "received_fds": transferred, "source": "external_or_untraced"})
            self.add_issues([f"{event.event_id} 的 SCM_RIGHTS 接收来源不在当前采集证据中，无法确认敏感资源来源"])
        else:
            sent = self.scm_queues[key].pop(0)
            if len(sent) != len(transferred):
                self.add_issues([f"{event.event_id} 的 SCM_RIGHTS 发送与接收 FD 数量不一致"])
            cloexec = len(args) >= 3 and "MSG_CMSG_CLOEXEC" in args[2]
            for fd, source in zip(transferred, sent):
                state.fds.pop(fd, None)
                if source is not None:
                    reason = None if cloexec else source.exposure_reason
                    state.fds[fd] = source.derive(event.event_id, cloexec, reason)

    def _exec(self, state: ProcessState, event: Event, args: list[str]) -> None:
        target_path = _exec_target_path(event.syscall, args)
        role = _target_role(target_path, self.policy)
        before = dict(state.fds)
        state.fds = {fd: slot for fd, slot in state.fds.items() if not slot.cloexec}
        state.image += 1
        if not role:
            return
        boundary_id = f"{event.event_id}:exec"
        self.boundaries.append({
            "boundary_id": boundary_id, "pid": event.pid, "role_id": role,
            "target_path": target_path, "event_id": event.event_id,
        })
        for fd, slot in sorted(state.fds.items()):
            origin = self.open_sources.get(slot.open_id)
            if not origin:
                continue
            if (role, origin["resource_id"]) in self.allowed_pairs:
                self.allowed_inherited.append({
                    "boundary_id": boundary_id, "resource_id": origin["resource_id"],
                    "fd": fd, "open_id": slot.open_id, **slot.proof_fields(event.event_id),
                })
                continue
            matching = [rule for rule in self.policy["rules"] if rule["target_role"] == role and rule["resource_id"] == origin["resource_id"] and rule["effect"] == "deny_inherited_handle"]
            if not matching:
                continue
            reason = slot.exposure_reason or "LIVE_ALIAS_AT_EXEC"
            if reason == "LIVE_ALIAS_AT_EXEC" and any(candidate.open_id == slot.open_id and candidate.cloexec for candidate in before.values()):
                reason = "DUP_CLEARED_CLOEXEC"
            self.findings.append({
                "finding_id": f"finding-{len(self.findings) + 1}", "rule_id": matching[0]["id"],
                "resource_id": origin["resource_id"], "boundary_id": boundary_id,
                "decision": "VIOLATION", "reason_code": reason,
                "residual_slots": [{"fd": fd, "open_id": slot.open_id, "cloexec": False}],
                **slot.proof_fields(event.event_id),
            })

    def snapshot(self, in_progress: bool = True) -> dict[str, Any]:
        if self.findings:
            decision = "VIOLATION"
        elif in_progress or self.issues:
            decision = "INCONCLUSIVE"
        elif not self.boundaries:
            decision = "NOT_APPLICABLE"
        else:
            decision = "PASS"
        coverage = "in_progress" if in_progress else ("inconclusive" if self.issues else "within_declared_scope")
        active_slots: dict[int, Slot] = {}
        for state in self.processes.values():
            active_slots.update((id(slot), slot) for slot in state.fds.values())
        for batches in self.scm_queues.values():
            for batch in batches:
                active_slots.update((id(slot), slot) for slot in batch if slot is not None)
        return {
            "policy_decision": decision,
            "coverage_status": coverage,
            "finding_count": len(self.findings),
            "event_count": self.analyzed_event_count,
            "retained_evidence_event_count": len(self.event_by_id),
            "max_causal_evidence_per_slot": max((len(slot.evidence) for slot in active_slots.values()), default=0),
            "omitted_causal_event_count": sum(slot.omitted_evidence_count for slot in active_slots.values()),
            "process_count": len(self.processes),
            "issue_count": len(self.issues),
        }

    def live_graph(self, node_limit: int = 80, edge_limit: int = 120) -> dict[str, Any]:
        """返回当前状态的有界可视化投影，不复制完整事件或因果历史。"""
        candidate_nodes: dict[str, dict[str, Any]] = {}
        candidate_edges: list[dict[str, str]] = []

        def add_node(value: dict[str, Any]) -> None:
            node_id = str(value["id"])
            candidate_nodes.setdefault(node_id, value)

        def add_edge(source: str, target: str, kind: str, label: str) -> None:
            candidate_edges.append({"source": source, "target": target, "kind": kind, "label": label})

        for pid, state in sorted(self.processes.items()):
            add_node({"id": f"process:{pid}", "kind": "process", "label": f"PID {pid}", "pid": pid, "image": state.image})
        for relation in self.process_edges:
            add_edge(
                f"process:{relation['parent_pid']}", f"process:{relation['child_pid']}",
                "process", str(relation.get("syscall") or "fork"),
            )

        for pid, state in sorted(self.processes.items()):
            for fd, slot in sorted(state.fds.items()):
                origin = self.open_sources.get(slot.open_id)
                if not origin:
                    continue
                resource_id = f"resource:{slot.open_id}"
                fd_id = f"fd:{pid}:{fd}"
                add_node({
                    "id": resource_id, "kind": "resource",
                    "label": str(origin.get("resource_id") or "敏感资源"),
                    "path": str(origin.get("path") or ""), "open_id": slot.open_id,
                })
                add_node({
                    "id": fd_id, "kind": "fd", "label": f"FD {fd}", "pid": pid, "fd": fd,
                    "cloexec": slot.cloexec, "exposure_reason": slot.exposure_reason,
                    "omitted_evidence_count": slot.omitted_evidence_count,
                })
                add_edge(resource_id, fd_id, "resource", "来源")
                add_edge(f"process:{pid}", fd_id, "owns", "持有")

        boundary_pids: dict[str, int] = {}
        for boundary in self.boundaries:
            boundary_id = str(boundary["boundary_id"])
            pid = int(boundary["pid"])
            boundary_pids[boundary_id] = pid
            node_id = f"boundary:{boundary_id}"
            add_node({
                "id": node_id, "kind": "boundary", "label": str(boundary.get("role_id") or "执行边界"),
                "pid": pid, "target_path": str(boundary.get("target_path") or ""),
            })
            add_edge(f"process:{pid}", node_id, "exec", "exec")
        for finding in self.findings:
            boundary_id = str(finding.get("boundary_id") or "")
            pid = boundary_pids.get(boundary_id)
            if pid is None:
                continue
            for residual in finding.get("residual_slots") or []:
                fd = residual.get("fd")
                if fd is not None:
                    add_edge(
                        f"fd:{pid}:{fd}", f"boundary:{boundary_id}", "violation",
                        str(finding.get("reason_code") or "暴露"),
                    )

        node_limit = max(1, node_limit)
        edge_limit = max(1, edge_limit)
        kind_order = ("resource", "process", "fd", "boundary")
        buckets = {
            kind: [node_id for node_id, node in candidate_nodes.items() if node.get("kind") == kind]
            for kind in kind_order
        }
        selected_ids: list[str] = []
        selected_set: set[str] = set()

        def select(node_id: str) -> None:
            if node_id in candidate_nodes and node_id not in selected_set and len(selected_ids) < node_limit:
                selected_ids.append(node_id)
                selected_set.add(node_id)

        # 每类至少保留两个入口，避免大量进程节点先占满预算后资源/FD/边界完全消失。
        for kind in kind_order:
            for node_id in buckets[kind][:2]:
                select(node_id)
        critical_ids = {
            endpoint
            for edge in candidate_edges if edge["kind"] == "violation"
            for endpoint in (edge["source"], edge["target"])
        }
        for node_id in candidate_nodes:
            if node_id in critical_ids:
                select(node_id)
        cursor = {kind: 0 for kind in kind_order}
        while len(selected_ids) < min(node_limit, len(candidate_nodes)):
            changed = False
            for kind in kind_order:
                bucket = buckets[kind]
                while cursor[kind] < len(bucket) and bucket[cursor[kind]] in selected_set:
                    cursor[kind] += 1
                if cursor[kind] < len(bucket):
                    select(bucket[cursor[kind]])
                    cursor[kind] += 1
                    changed = True
                if len(selected_ids) >= node_limit:
                    break
            if not changed:
                break

        nodes = [candidate_nodes[node_id] for node_id in selected_ids]
        edges = [
            edge for edge in candidate_edges
            if edge["source"] in selected_set and edge["target"] in selected_set
        ][:edge_limit]
        node_counts = {
            kind: sum(1 for node in candidate_nodes.values() if node.get("kind") == kind)
            for kind in kind_order
        }
        edge_kinds = ("process", "resource", "owns", "exec", "violation")
        edge_counts = {
            kind: sum(1 for edge in candidate_edges if edge["kind"] == kind)
            for kind in edge_kinds
        }
        return {
            "nodes": nodes,
            "edges": edges,
            "recent_events": list(self.recent_transitions[-16:]),
            "summary": {
                "schema_version": "live-graph-projection-2.0",
                "total_nodes": len(candidate_nodes),
                "total_edges": len(candidate_edges),
                "visible_nodes": len(nodes),
                "visible_edges": len(edges),
                "node_counts": node_counts,
                "edge_counts": edge_counts,
                "violation_edge_count": edge_counts["violation"],
            },
            "truncated": {
                "nodes": max(0, len(candidate_nodes) - len(nodes)),
                "edges": max(0, len(candidate_edges) - len(edges)),
                "node_limit": node_limit,
                "edge_limit": edge_limit,
            },
        }


CHECKPOINT_SCHEMA_VERSION = 1
CHECKPOINT_NAME = ".tracechain-incremental-checkpoint.json"


def _event_to_dict(event: Event) -> dict[str, Any]:
    return {
        "event_id": event.event_id, "pid": event.pid, "seq": event.seq,
        "syscall": event.syscall, "args": event.args, "ok": event.ok,
        "value": event.value, "raw": event.raw,
        "ref": {"file": event.ref.file, "line": event.ref.line},
        "timestamp": event.timestamp,
    }


def _event_from_dict(value: dict[str, Any]) -> Event:
    ref = value["ref"]
    return Event(
        event_id=str(value["event_id"]), pid=int(value["pid"]), seq=int(value["seq"]),
        syscall=str(value["syscall"]), args=str(value["args"]), ok=bool(value["ok"]),
        value=None if value.get("value") is None else int(value["value"]), raw=str(value["raw"]),
        ref=RawRef(str(ref["file"]), int(ref["line"])),
        timestamp=None if value.get("timestamp") is None else float(value["timestamp"]),
    )


def _slot_to_dict(slot: Slot) -> dict[str, Any]:
    return {
        "open_id": slot.open_id, "cloexec": slot.cloexec,
        "evidence": list(slot.evidence),
        "omitted_evidence_count": slot.omitted_evidence_count,
        "exposure_reason": slot.exposure_reason,
    }


def _slot_from_dict(value: dict[str, Any]) -> Slot:
    return Slot(
        str(value["open_id"]), bool(value["cloexec"]),
        [str(item) for item in value.get("evidence", [])],
        int(value.get("omitted_evidence_count", 0)),
        None if value.get("exposure_reason") is None else str(value["exposure_reason"]),
    )


class IncrementalRun:
    def __init__(self, run_dir: Path, reorder_window_seconds: float = 1.0, restore_checkpoint: bool = True):
        self.run_dir = run_dir
        self.reader = IncrementalTraceReader(run_dir / "raw")
        self.analyzer = IncrementalAnalyzer(load_policy(run_dir / "policy.json", {}))
        self.last_bytes_this_poll = 0
        self.reorder_window_seconds = max(0.0, reorder_window_seconds)
        self.event_buffer: list[Event] = []
        self.checkpoint_path = run_dir / CHECKPOINT_NAME
        self.checkpoint_status = "new"
        self.checkpoint_error: str | None = None
        self.recovery_count = 0
        self.checkpoint_interval_seconds = 2.0
        self._last_checkpoint_monotonic = float("-inf")
        self._checkpoint_dirty = False
        if restore_checkpoint and self.checkpoint_path.is_file():
            self._restore_checkpoint()

    def _policy_digest(self) -> str:
        return hashlib.sha256((self.run_dir / "policy.json").read_bytes()).hexdigest()

    def _checkpoint_data(self) -> dict[str, Any]:
        table_ids: dict[int, int] = {}
        tables: list[dict[str, Any]] = []
        for state in self.analyzer.processes.values():
            identity = id(state.fds)
            if identity not in table_ids:
                table_ids[identity] = len(tables)
                tables.append({str(fd): _slot_to_dict(slot) for fd, slot in state.fds.items()})
        processes = [
            {"pid": state.pid, "image": state.image, "table": table_ids[id(state.fds)]}
            for state in self.analyzer.processes.values()
        ]
        cursors = [{
            "file": path.name, "offset": cursor.offset, "buffer": cursor.buffer,
            "line_no": cursor.line_no, "fixed_pid": cursor.fixed_pid, "combined": cursor.combined,
            "pending": {str(pid): list(value) for pid, value in cursor.pending.items()},
            "sequences": {str(pid): seq for pid, seq in cursor.sequences.items()},
            "tail_hex": cursor.tail.hex(),
        } for path, cursor in self.reader.cursors.items()]
        scm_queues = [{
            "key": list(key),
            "batches": [[None if slot is None else _slot_to_dict(slot) for slot in batch] for batch in batches],
        } for key, batches in self.analyzer.scm_queues.items()]
        # 历史事件原文已保存在 raw/。检查点只保留仍被活动 FD/SCM 状态引用的事件，
        # 避免把整份 strace 再复制一遍，同时保留未来 exec 原因分类所需证据。
        needed_events = {
            event_id
            for table in tables for slot in table.values() for event_id in slot.get("evidence", [])
        }
        needed_events.update(
            event.event_id for events in self.analyzer.pending_by_pid.values() for event in events
        )
        for batches in self.analyzer.scm_queues.values():
            for batch in batches:
                for slot in batch:
                    if slot is not None:
                        needed_events.update(slot.evidence)
        last_mutation = [
            {"table": table_ids[identity], "value": list(value)}
            for identity, value in self.analyzer.last_mutation.items() if identity in table_ids
        ]
        return {
            "schema_version": CHECKPOINT_SCHEMA_VERSION,
            "policy_sha256": self._policy_digest(),
            "saved_unix": time.time(),
            "reorder_window_seconds": self.reorder_window_seconds,
            "reader": {
                "total_bytes_read": self.reader.total_bytes_read,
                "total_events": self.reader.total_events,
                "issues": list(self.reader.issues), "cursors": cursors,
            },
            "analyzer": {
                "fd_tables": tables, "processes": processes,
                "pending_by_pid": {str(pid): [_event_to_dict(item) for item in events] for pid, events in self.analyzer.pending_by_pid.items()},
                "pending_age": {str(pid): age for pid, age in self.analyzer.pending_age.items()},
                "declared_children": sorted(self.analyzer.declared_children),
                "analyzed_event_count": self.analyzer.analyzed_event_count,
                "events": [
                    _event_to_dict(item) for event_id, item in self.analyzer.event_by_id.items()
                    if event_id in needed_events
                ],
                "issues": list(self.analyzer.issues), "findings": self.analyzer.findings,
                "open_sources": self.analyzer.open_sources, "boundaries": self.analyzer.boundaries,
                "allowed_inherited": self.analyzer.allowed_inherited,
                "process_edges": self.analyzer.process_edges,
                "shared_fd_tables": self.analyzer.shared_fd_tables,
                "external_scm": self.analyzer.external_scm,
                "ordering_uncertainty": self.analyzer.ordering_uncertainty,
                "scm_queues": scm_queues, "next_open": self.analyzer.next_open,
                "last_mutation": last_mutation,
                "recent_transitions": list(self.analyzer.recent_transitions),
            },
            "event_buffer": [_event_to_dict(item) for item in self.event_buffer],
            "recovery_count": self.recovery_count,
        }

    def save_checkpoint(self) -> int:
        """原子保存可恢复状态；返回落盘字节数。"""
        encoded = json.dumps(self._checkpoint_data(), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        temporary = self.checkpoint_path.with_suffix(self.checkpoint_path.suffix + ".tmp")
        with temporary.open("wb") as output:
            output.write(encoded)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, self.checkpoint_path)
        self._last_checkpoint_monotonic = time.monotonic()
        self._checkpoint_dirty = False
        if self.recovery_count > 0:
            self.checkpoint_status = "restored_and_saved"
        elif self.checkpoint_status.startswith("fallback"):
            self.checkpoint_status = "fallback_and_saved"
        else:
            self.checkpoint_status = "saved"
        return len(encoded)

    def _validate_cursor(self, item: dict[str, Any]) -> Path:
        name = str(item["file"])
        if Path(name).name != name or not name.startswith("trace.log"):
            raise ValueError(f"检查点含非法日志文件名：{name}")
        path = self.run_dir / "raw" / name
        offset = int(item["offset"])
        if offset < 0 or not path.is_file() or path.stat().st_size < offset:
            raise ValueError(f"日志 {name} 已丢失或短于检查点偏移")
        expected = bytes.fromhex(str(item.get("tail_hex", "")))
        if expected:
            with path.open("rb") as stream:
                stream.seek(offset - len(expected))
                actual = stream.read(len(expected))
            if actual != expected:
                raise ValueError(f"日志 {name} 的已读区域与检查点不一致")
        return path

    def _restore_checkpoint(self) -> None:
        try:
            data = json.loads(self.checkpoint_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or data.get("schema_version") != CHECKPOINT_SCHEMA_VERSION:
                raise ValueError("检查点版本不受支持")
            if data.get("policy_sha256") != self._policy_digest():
                raise ValueError("策略文件已变化")
            reader_data = data["reader"]
            analyzer_data = data["analyzer"]
            validated = [(self._validate_cursor(item), item) for item in reader_data.get("cursors", [])]

            restored_reader = IncrementalTraceReader(self.run_dir / "raw")
            restored_reader.total_bytes_read = int(reader_data.get("total_bytes_read", 0))
            restored_reader.total_events = int(reader_data.get("total_events", 0))
            restored_reader.issues = [str(item) for item in reader_data.get("issues", [])]
            for path, item in validated:
                restored_reader.cursors[path] = _FileCursor(
                    offset=int(item["offset"]), buffer=str(item.get("buffer", "")),
                    line_no=int(item.get("line_no", 0)),
                    fixed_pid=None if item.get("fixed_pid") is None else int(item["fixed_pid"]),
                    combined=bool(item.get("combined")),
                    pending={int(pid): tuple(value) for pid, value in item.get("pending", {}).items()},
                    sequences={int(pid): int(seq) for pid, seq in item.get("sequences", {}).items()},
                    tail=bytes.fromhex(str(item.get("tail_hex", ""))),
                )

            restored_analyzer = IncrementalAnalyzer(load_policy(self.run_dir / "policy.json", {}))
            tables = [{int(fd): _slot_from_dict(slot) for fd, slot in table.items()} for table in analyzer_data.get("fd_tables", [])]
            for item in analyzer_data.get("processes", []):
                table_index = int(item["table"])
                restored_analyzer.processes[int(item["pid"])] = ProcessState(
                    int(item["pid"]), int(item.get("image", 0)), tables[table_index]
                )
            restored_analyzer.pending_by_pid = defaultdict(list, {
                int(pid): [_event_from_dict(item) for item in events]
                for pid, events in analyzer_data.get("pending_by_pid", {}).items()
            })
            restored_analyzer.pending_age = {int(pid): int(age) for pid, age in analyzer_data.get("pending_age", {}).items()}
            restored_analyzer.declared_children = {int(pid) for pid in analyzer_data.get("declared_children", [])}
            restored_analyzer.event_by_id = {
                event.event_id: event for event in (_event_from_dict(item) for item in analyzer_data.get("events", []))
            }
            restored_analyzer.analyzed_event_count = int(
                analyzer_data.get(
                    "analyzed_event_count",
                    max(0, restored_reader.total_events - len(data.get("event_buffer", []))),
                )
            )
            for name in ("issues", "findings", "boundaries", "allowed_inherited", "process_edges", "shared_fd_tables", "external_scm", "ordering_uncertainty"):
                setattr(restored_analyzer, name, list(analyzer_data.get(name, [])))
            restored_analyzer.open_sources = dict(analyzer_data.get("open_sources", {}))
            restored_analyzer.scm_queues = defaultdict(list)
            for item in analyzer_data.get("scm_queues", []):
                key = tuple(int(value) for value in item["key"])
                restored_analyzer.scm_queues[key] = [
                    [None if slot is None else _slot_from_dict(slot) for slot in batch]
                    for batch in item.get("batches", [])
                ]
            restored_analyzer.next_open = int(analyzer_data.get("next_open", 0))
            restored_analyzer.last_mutation = {
                id(tables[int(item["table"])]): (
                    None if item["value"][0] is None else float(item["value"][0]),
                    int(item["value"][1]), str(item["value"][2]),
                ) for item in analyzer_data.get("last_mutation", [])
            }
            restored_analyzer.recent_transitions = list(analyzer_data.get("recent_transitions", []))[-24:]
            self.reader = restored_reader
            self.analyzer = restored_analyzer
            self.event_buffer = [_event_from_dict(item) for item in data.get("event_buffer", [])]
            self.reorder_window_seconds = float(data.get("reorder_window_seconds", self.reorder_window_seconds))
            self.recovery_count = int(data.get("recovery_count", 0)) + 1
            self.checkpoint_status = "restored"
        except (OSError, ValueError, TypeError, KeyError, IndexError, json.JSONDecodeError) as exc:
            self.checkpoint_status = "fallback"
            self.checkpoint_error = str(exc)
            invalid = self.checkpoint_path.with_name(f"{self.checkpoint_path.name}.invalid-{int(time.time() * 1000)}")
            try:
                os.replace(self.checkpoint_path, invalid)
            except OSError:
                pass

    def poll(self, final: bool = False) -> dict[str, Any]:
        poll_started = time.perf_counter()
        events, issues, read_bytes = self.reader.poll(final=final)
        self.last_bytes_this_poll = read_bytes
        self.analyzer.add_issues(issues)
        self.event_buffer.extend(events)
        if final:
            ready, self.event_buffer = self.event_buffer, []
        else:
            watermark = time.time() - self.reorder_window_seconds
            ready = []
            waiting = []
            for event in self.event_buffer:
                (ready if event.timestamp is not None and event.timestamp <= watermark else waiting).append(event)
            self.event_buffer = waiting
        had_pending = bool(self.analyzer.pending_by_pid)
        self.analyzer.feed(ready)
        self._checkpoint_dirty = self._checkpoint_dirty or bool(events or issues or ready or had_pending)
        if final:
            self.analyzer.finalize()
        result = self.analyzer.snapshot(in_progress=not final)
        result["live_graph"] = self.analyzer.live_graph()
        # 事件计数表示已增量读取的完整记录；状态机可能为跨文件排序暂存最近事件。
        result["event_count"] = self.reader.total_events
        result["buffered_event_count"] = len(self.event_buffer)
        result["raw_bytes"] = self.reader.total_bytes_read
        result["bytes_this_poll"] = read_bytes
        result["checkpoint_written"] = False
        result["checkpoint_write_ms"] = 0.0
        if final:
            try:
                self.checkpoint_path.unlink(missing_ok=True)
            except OSError as exc:
                self.checkpoint_error = f"清理检查点失败：{exc}"
        else:
            result["checkpoint_bytes"] = self.checkpoint_path.stat().st_size if self.checkpoint_path.is_file() else 0
            due = time.monotonic() - self._last_checkpoint_monotonic >= self.checkpoint_interval_seconds
            urgent = self.checkpoint_status in {"new", "restored", "fallback"}
            if self._checkpoint_dirty and (due or urgent):
                try:
                    checkpoint_started = time.perf_counter()
                    result["checkpoint_bytes"] = self.save_checkpoint()
                    result["checkpoint_write_ms"] = round((time.perf_counter() - checkpoint_started) * 1000, 3)
                    result["checkpoint_written"] = True
                except OSError as exc:
                    self.checkpoint_status = "save_failed"
                    self.checkpoint_error = str(exc)
        result["checkpoint_status"] = self.checkpoint_status
        result["checkpoint_error"] = self.checkpoint_error
        result["recovery_count"] = self.recovery_count
        result["poll_ms"] = round((time.perf_counter() - poll_started) * 1000, 3)
        return result


class IncrementalTask:
    """发现一个任务目录内的运行，并汇总其持久化增量状态。"""

    def __init__(self, task_root: Path):
        self.task_root = task_root
        self.runs: dict[Path, IncrementalRun] = {}

    def poll(self, final: bool = False) -> dict[str, Any]:
        if self.task_root.exists():
            for policy_path in sorted(self.task_root.rglob("policy.json")):
                run_dir = policy_path.parent
                if (run_dir / "raw").is_dir() and run_dir not in self.runs:
                    try:
                        self.runs[run_dir] = IncrementalRun(run_dir)
                    except (OSError, ValueError):
                        continue
        snapshots = [run.poll(final=final) for run in self.runs.values()]
        live_graph: dict[str, Any] = {"nodes": [], "edges": [], "recent_events": [], "truncated": {"nodes": 0, "edges": 0}}
        for run_index, snapshot in enumerate(snapshots):
            graph = snapshot.get("live_graph") or {}
            prefix = f"r{run_index}:"
            remaining_nodes = max(0, 80 - len(live_graph["nodes"]))
            selected_nodes = list(graph.get("nodes") or [])[:remaining_nodes]
            selected_ids = {str(item.get("id")) for item in selected_nodes}
            live_graph["nodes"].extend({**item, "id": prefix + str(item["id"]), "run": run_index + 1} for item in selected_nodes)
            remaining_edges = max(0, 120 - len(live_graph["edges"]))
            live_graph["edges"].extend(
                {**item, "source": prefix + str(item["source"]), "target": prefix + str(item["target"]), "run": run_index + 1}
                for item in list(graph.get("edges") or [])
                if str(item.get("source")) in selected_ids and str(item.get("target")) in selected_ids
            )
            del live_graph["edges"][120:]
            live_graph["recent_events"].extend(
                {**item, "run": run_index + 1} for item in list(graph.get("recent_events") or [])
            )
            truncated = graph.get("truncated") or {}
            live_graph["truncated"]["nodes"] += int(truncated.get("nodes") or 0) + max(0, len(graph.get("nodes") or []) - remaining_nodes)
            live_graph["truncated"]["edges"] += int(truncated.get("edges") or 0) + max(0, len(graph.get("edges") or []) - remaining_edges)
        live_graph["recent_events"] = live_graph["recent_events"][-16:]
        live_graph["truncated"].update({"node_limit": 80, "edge_limit": 120})
        decisions = {item["policy_decision"] for item in snapshots}
        if "VIOLATION" in decisions:
            decision: str | None = "VIOLATION"
        elif snapshots:
            decision = "INCONCLUSIVE" if not final or "INCONCLUSIVE" in decisions else "PASS" if "PASS" in decisions else "NOT_APPLICABLE"
        else:
            decision = None
        if final:
            coverage = "inconclusive" if any(item["coverage_status"] != "within_declared_scope" for item in snapshots) else "within_declared_scope" if snapshots else None
        else:
            coverage = "in_progress"
        return {
            "live_decision": decision,
            "live_coverage": coverage,
            "live_finding_count": sum(int(item["finding_count"]) for item in snapshots),
            "event_count": sum(int(item["event_count"]) for item in snapshots),
            "retained_evidence_event_count": sum(int(item.get("retained_evidence_event_count") or 0) for item in snapshots),
            "max_causal_evidence_per_slot": max((int(item.get("max_causal_evidence_per_slot") or 0) for item in snapshots), default=0),
            "omitted_causal_event_count": sum(int(item.get("omitted_causal_event_count") or 0) for item in snapshots),
            "process_count": sum(int(item["process_count"]) for item in snapshots),
            "raw_bytes": sum(int(item["raw_bytes"]) for item in snapshots),
            "bytes_this_poll": sum(int(item["bytes_this_poll"]) for item in snapshots),
            "run_count": len(snapshots),
            "checkpoint_bytes": sum(int(item.get("checkpoint_bytes") or 0) for item in snapshots),
            "checkpoint_written": any(bool(item.get("checkpoint_written")) for item in snapshots),
            "checkpoint_write_ms": round(sum(float(item.get("checkpoint_write_ms") or 0) for item in snapshots), 3),
            "poll_ms": round(sum(float(item.get("poll_ms") or 0) for item in snapshots), 3),
            "checkpoint_status": (
                "fallback" if any(str(item.get("checkpoint_status", "")).startswith("fallback") for item in snapshots)
                else "save_failed" if any(item.get("checkpoint_status") == "save_failed" for item in snapshots)
                else "restored" if any(int(item.get("recovery_count") or 0) > 0 for item in snapshots)
                else "saved" if snapshots else "waiting"
            ),
            "recovery_count": sum(int(item.get("recovery_count") or 0) for item in snapshots),
            "live_graph": live_graph,
            "live_metrics": {
                "retained_evidence_event_count": sum(int(item.get("retained_evidence_event_count") or 0) for item in snapshots),
                "max_causal_evidence_per_slot": max((int(item.get("max_causal_evidence_per_slot") or 0) for item in snapshots), default=0),
                "omitted_causal_event_count": sum(int(item.get("omitted_causal_event_count") or 0) for item in snapshots),
                "buffered_event_count": sum(int(item.get("buffered_event_count") or 0) for item in snapshots),
                "poll_ms": round(sum(float(item.get("poll_ms") or 0) for item in snapshots), 3),
                "checkpoint_write_ms": round(sum(float(item.get("checkpoint_write_ms") or 0) for item in snapshots), 3),
                "checkpoint_bytes": sum(int(item.get("checkpoint_bytes") or 0) for item in snapshots),
            },
        }
