"""FD 状态重建、边界策略判定和别名覆盖解释。"""
from __future__ import annotations

from collections import defaultdict
from pathlib import Path
import json
import posixpath
import re
from typing import Any

from .model import Event, FD_TABLE_MUTATING_SYSCALLS, ProcessState, Slot
from .trace_parser import int_arg, quoted_first, split_args

UNSUPPORTED = {"execveat"}

_UNIX_STREAM_RE = re.compile(r"UNIX-(?:STREAM|DGRAM):\[(\d+)(?:->|<->)(\d+)[^\]]*\]")
_SCM_RIGHTS_RE = re.compile(r"cmsg_type=SCM_RIGHTS,\s*cmsg_data=\[([^]]*)\]")


def _scm_rights_fds(args: str) -> list[int] | None:
    """提取 strace -yy 展开的 SCM_RIGHTS FD 列表；无控制消息返回 None。"""
    match = _SCM_RIGHTS_RE.search(args)
    if not match:
        return None
    values: list[int] = []
    for item in split_args(match.group(1)):
        fd = int_arg(item)
        if fd is None:
            return []
        values.append(fd)
    return values


def _unix_socket_key(args: list[str]) -> tuple[int, int] | None:
    """以 socket 两端内核标识构造方向无关的受控消息队列键。"""
    if not args:
        return None
    match = _UNIX_STREAM_RE.search(args[0])
    if not match:
        return None
    first, second = int(match.group(1)), int(match.group(2))
    return (min(first, second), max(first, second))


def _annotated_linux_path(value: str) -> str | None:
    """读取 strace -yy 的 FD/AT_FDCWD 路径注释，只接受可验证的绝对路径。"""
    match = re.search(r"<(.+)>", value)
    if not match:
        return None
    path = quoted_first(f'"{match.group(1)}"')
    if not path or not path.startswith("/") or path.endswith(" (deleted)"):
        return None
    return posixpath.normpath(path)


def _exec_target_path(syscall: str, args: list[str]) -> str | None:
    if syscall == "execve":
        return quoted_first(args[0]) if args else None
    if syscall != "execveat" or len(args) < 5:
        return None
    pathname = quoted_first(args[1])
    if pathname is None:
        return None
    if pathname == "":
        return _annotated_linux_path(args[0]) if "AT_EMPTY_PATH" in args[4] else None
    if pathname.startswith("/"):
        return posixpath.normpath(pathname)
    base = _annotated_linux_path(args[0])
    return posixpath.normpath(posixpath.join(base, pathname)) if base else None


def validate_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """验证已经解析的策略对象，并返回原对象供生成器复用。"""
    if not isinstance(policy, dict):
        raise ValueError("策略根节点必须是 JSON 对象")
    if policy.get("schema_version") != "1.0":
        raise ValueError("不支持的策略 schema_version")
    resources = policy.get("protected_resources")
    roles = policy.get("target_roles")
    if not isinstance(resources, list) or not resources or not isinstance(roles, list) or not roles:
        raise ValueError("策略缺少 protected_resources 或 target_roles")
    allowed = policy.get("allow_inherited", [])
    rules = policy.get("rules", [])
    if not isinstance(allowed, list) or not isinstance(rules, list):
        raise ValueError("rules 和 allow_inherited 必须为数组")
    if any(not isinstance(item, dict) for item in resources + roles + allowed + rules):
        raise ValueError("策略数组中的每一项都必须是对象")

    resource_ids = [str(item.get("id", "")) for item in resources]
    resource_paths = [str(item.get("path", "")) for item in resources]
    role_ids = [str(item.get("id", "")) for item in roles]
    role_paths = [str(item.get("executable", "")) for item in roles]
    if any(not value for value in resource_ids + resource_paths + role_ids + role_paths):
        raise ValueError("资源和目标角色必须具有非空 id 及路径")
    if len(resource_ids) != len(set(resource_ids)) or len(resource_paths) != len(set(resource_paths)):
        raise ValueError("受保护资源的 id 和 path 必须唯一")
    if len(role_ids) != len(set(role_ids)) or len(role_paths) != len(set(role_paths)):
        raise ValueError("目标角色的 id 和 executable 必须唯一")

    known_resources = set(resource_ids)
    known_roles = set(role_ids)
    rule_ids: set[str] = set()
    for rule in rules:
        rule_id = str(rule.get("id", ""))
        if not rule_id or rule_id in rule_ids:
            raise ValueError("规则 id 必须非空且唯一")
        rule_ids.add(rule_id)
        if rule.get("effect") != "deny_inherited_handle":
            raise ValueError(f"规则 {rule_id} 使用不支持的 effect")
        if str(rule.get("target_role", "")) not in known_roles or str(rule.get("resource_id", "")) not in known_resources:
            raise ValueError(f"规则 {rule_id} 引用了不存在的目标角色或资源")
    for item in allowed:
        if str(item.get("target_role", "")) not in known_roles or str(item.get("resource_id", "")) not in known_resources:
            raise ValueError("allow_inherited 引用了不存在的目标角色或资源")
    allowed_pairs = {(str(item.get("target_role")), str(item.get("resource_id"))) for item in allowed}
    denied_pairs = {(str(item.get("target_role")), str(item.get("resource_id"))) for item in rules if item.get("effect") == "deny_inherited_handle"}
    if allowed_pairs & denied_pairs:
        raise ValueError("同一资源和目标角色不能同时允许与拒绝继承")
    return policy


def load_policy(path: Path, variables: dict[str, str]) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    for name, value in variables.items():
        raw = raw.replace("${" + name + "}", value)
    return validate_policy(json.loads(raw))


def _flags_cloexec(flags: str) -> bool:
    return "O_CLOEXEC" in flags or "FD_CLOEXEC" in flags


def _target_role(path: str | None, policy: dict[str, Any]) -> str | None:
    if path is None:
        return None
    for role in policy["target_roles"]:
        if path == role.get("executable"):
            return str(role["id"])
    return None


def analyze(events: list[Event], policy: dict[str, Any], parse_issues: list[str]) -> dict[str, Any]:
    """以父进程事件先于子进程流的约束重建受控单线程进程族。"""
    resources = {str(item["path"]): str(item["id"]) for item in policy["protected_resources"]}
    allowed_pairs = {(str(item.get("target_role")), str(item.get("resource_id"))) for item in policy.get("allow_inherited", [])}
    by_pid: dict[int, list[Event]] = defaultdict(list)
    for event in events:
        by_pid[event.pid].append(event)
    for rows in by_pid.values():
        rows.sort(key=lambda item: item.seq)
    processes: dict[int, ProcessState] = {}
    findings: list[dict[str, Any]] = []
    issues = list(parse_issues)
    identifiers = [event.event_id for event in events]
    if len(identifiers) != len(set(identifiers)):
        issues.append("事件 ID 重复，拒绝将该日志视为完整证据")
    open_sources: dict[str, dict[str, Any]] = {}
    target_boundaries: list[dict[str, Any]] = []
    allowed_inherited: list[dict[str, Any]] = []
    process_edges: list[dict[str, Any]] = []
    shared_fd_tables: list[dict[str, Any]] = []
    external_scm: list[dict[str, Any]] = []
    ordering_uncertainty: list[dict[str, Any]] = []
    next_open = 0
    processed: set[int] = set()
    positions: dict[int, int] = defaultdict(int)
    input_order = {id(event): index for index, event in enumerate(events)}
    # 每个元素对应一次成功 sendmsg 中的 FD 列表。None 表示该 FD 并非受保护资源。
    scm_queues: dict[tuple[int, int], list[list[Slot | None]]] = defaultdict(list)

    # 先从全部成功创建事件推导子 PID。这样即使子进程的日志文件或时间戳
    # 先出现，也不会把它误当作一个空 FD 表的独立根进程。
    declared_children = {
        int(event.value)
        for event in events
        if event.syscall in {"fork", "vfork", "clone", "clone3"}
        and event.ok and event.value is not None and event.value > 0
    }
    roots = sorted(pid for pid in by_pid if pid not in declared_children)
    if not roots and by_pid:
        issues.append("无法从进程创建事件确定根进程")

    # 有依赖约束的全局时间线：子进程必须先由创建事件取得 FD 表，但一旦
    # 状态建立，就与父进程按时间戳逐事件交错重放，不能按 PID 整段处理。
    # 后者会把 CLONE_FILES 父进程的退出清理错误地提前到子进程 exec 之前。
    while len(processed) < len(by_pid):
        candidates = [pid for pid in roots if pid not in processed and pid not in processes]
        for candidate in candidates:
            processes[candidate] = ProcessState(candidate)
        progress = False
        available = [
            pid for pid in by_pid
            if pid in processes and pid not in processed and positions[pid] < len(by_pid[pid])
        ]
        if available:
            def scheduling_key(candidate_pid: int) -> tuple[float, int, int]:
                candidate_event = by_pid[candidate_pid][positions[candidate_pid]]
                timestamp = candidate_event.timestamp
                return (
                    timestamp if timestamp is not None else float("inf"),
                    input_order[id(candidate_event)], candidate_pid,
                )

            pid = min(available, key=scheduling_key)
            state = processes[pid]
            event = by_pid[pid][positions[pid]]
            positions[pid] += 1
            for event in (event,):
                args = split_args(event.args)
                supported_execveat = event.syscall == "execveat" and _exec_target_path(event.syscall, args) is not None
                if event.syscall in UNSUPPORTED and event.ok and not supported_execveat:
                    issues.append(f"{event.event_id} 使用当前范围外操作 {event.syscall}")
                if event.syscall in {"open", "openat", "openat2"} and event.ok and event.value is not None:
                    path_arg = args[0] if event.syscall == "open" else (args[1] if len(args) > 1 else "")
                    path = quoted_first(path_arg)
                    if path in resources:
                        next_open += 1
                        open_id = f"open:{pid}:{next_open}"
                        open_sources[open_id] = {"resource_id": resources[path], "path": path, "event_id": event.event_id}
                        flags_arg = args[1] if event.syscall == "open" else (args[2] if len(args) > 2 else "")
                        state.fds[event.value] = Slot(open_id, _flags_cloexec(flags_arg), [event.event_id])
                elif event.syscall in {"dup", "dup2", "dup3"} and event.ok and event.value is not None:
                    old = int_arg(args[0]) if args else None
                    if old is None:
                        issues.append(f"{event.event_id} 的复制来源不可用")
                    elif old not in state.fds:
                        # 分析器只保存受保护资源的槽位。复制普通 FD 本身不是证据
                        # 缺口；若 dup2/dup3 成功覆盖了已跟踪目标，则旧敏感映射消失。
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
                    # CPython 的 os.set_inheritable() 在 Linux 上通过
                    # FIOCLEX/FIONCLEX 修改 FD_CLOEXEC，而不一定调用 fcntl。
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
                    first = int_arg(args[0]) if len(args) >= 1 else None
                    last = int_arg(args[1]) if len(args) >= 2 else None
                    last_unbounded = len(args) >= 2 and args[1].strip() in {"~0U", "~0UL", "UINT_MAX"}
                    flags = args[2].strip() if len(args) >= 3 else ""
                    flag_tokens = {item.strip() for item in flags.split("|")}
                    known_flags = {"CLOSE_RANGE_CLOEXEC", "CLOSE_RANGE_UNSHARE"}
                    zero_flags = int_arg(flags) == 0
                    flags_valid = zero_flags or (bool(flag_tokens) and flag_tokens <= known_flags)
                    if first is None or (last is None and not last_unbounded) or not flags_valid:
                        issues.append(f"{event.event_id} 的 close_range 参数或标志无法安全解释")
                    elif last is not None and first > last:
                        issues.append(f"{event.event_id} 的 close_range 范围无效")
                    else:
                        selected = [fd for fd in state.fds if fd >= first and (last is None or fd <= last)]
                        if "CLOSE_RANGE_CLOEXEC" in flag_tokens:
                            for fd in selected:
                                state.fds[fd].cloexec = True
                                state.fds[fd].exposure_reason = None
                                state.fds[fd].append_evidence(event.event_id)
                        else:
                            for fd in selected:
                                state.fds.pop(fd, None)
                elif event.syscall == "unshare" and event.ok and "CLONE_FILES" in event.args:
                    # 内核为当前任务复制 files_struct；随后其他共享者的变更不再
                    # 影响本任务。Slot 也复制，避免后续 F_SETFD 修改旧表对象。
                    state.fds = {
                        fd: slot.derive(event.event_id, slot.cloexec, slot.exposure_reason)
                        for fd, slot in state.fds.items()
                    }
                elif event.syscall in {"sendmsg", "recvmsg"} and event.ok:
                    transferred = _scm_rights_fds(event.args)
                    if transferred is None:
                        # 普通 socket 数据收发不会改变 FD 表。
                        continue
                    key = _unix_socket_key(args)
                    if not transferred or key is None:
                        issues.append(f"{event.event_id} 的 SCM_RIGHTS 控制消息无法安全解释")
                    elif event.syscall == "sendmsg":
                        sent: list[Slot | None] = []
                        for fd in transferred:
                            source = state.fds.get(fd)
                            if source is None:
                                sent.append(None)
                            else:
                                reason = "SCM_RIGHTS_WITHOUT_CLOEXEC" if source.cloexec else source.exposure_reason
                                sent.append(source.derive(event.event_id, False, reason))
                        scm_queues[key].append(sent)
                    elif not scm_queues.get(key):
                        external_scm.append({"event_id": event.event_id, "pid": event.pid, "socket_key": list(key), "received_fds": transferred, "source": "external_or_untraced"})
                        issues.append(f"{event.event_id} 的 SCM_RIGHTS 接收来源不在当前采集证据中，无法确认敏感资源来源")
                    else:
                        sent = scm_queues[key].pop(0)
                        if len(sent) != len(transferred):
                            issues.append(f"{event.event_id} 的 SCM_RIGHTS 发送与接收 FD 数量不一致")
                        cloexec = len(args) >= 3 and "MSG_CMSG_CLOEXEC" in args[2]
                        for fd, source in zip(transferred, sent):
                            # recvmsg 分配的新槽位会替换分析器中可能残留的旧编号。
                            state.fds.pop(fd, None)
                            if source is not None:
                                reason = None if cloexec else source.exposure_reason
                                state.fds[fd] = source.derive(event.event_id, cloexec, reason)
                elif event.syscall in {"fork", "vfork", "clone", "clone3"} and event.ok and event.value and event.value > 0:
                    child = event.value
                    if child in processes:
                        issues.append(f"{event.event_id} 的子 PID {child} 重复出现")
                    else:
                        if event.syscall in {"clone", "clone3"} and "CLONE_FILES" in event.args:
                            # CLONE_FILES 共享同一个打开文件描述表；线程和进程
                            # 都引用同一 dict，因此复制、关闭和 CLOEXEC 修改会互相可见。
                            processes[child] = ProcessState(child, state.image, state.fds)
                            shared_fd_tables.append({"leader_pid": pid, "member_pid": child, "thread_group": "CLONE_THREAD" in event.args, "event_id": event.event_id})
                        else:
                            processes[child] = state.fork_copy(child, event.event_id)
                        process_edges.append({"parent_pid": pid, "child_pid": child, "event_id": event.event_id, "syscall": event.syscall})
                elif event.syscall in {"execve", "execveat"} and event.ok and (event.syscall == "execve" or supported_execveat):
                    target_path = _exec_target_path(event.syscall, args)
                    role = _target_role(target_path, policy)
                    before = dict(state.fds)
                    state.fds = {fd: slot for fd, slot in state.fds.items() if not slot.cloexec}
                    state.image += 1
                    if role:
                        boundary_id = f"{event.event_id}:exec"
                        target_boundaries.append({
                            "boundary_id": boundary_id, "pid": pid, "role_id": role,
                            "target_path": target_path, "event_id": event.event_id,
                        })
                        for fd, slot in sorted(state.fds.items()):
                            origin = open_sources.get(slot.open_id)
                            if not origin:
                                continue
                            if (role, origin["resource_id"]) in allowed_pairs:
                                allowed_inherited.append({
                                    "boundary_id": boundary_id,
                                    "resource_id": origin["resource_id"],
                                    "fd": fd,
                                    "open_id": slot.open_id,
                                    **slot.proof_fields(event.event_id),
                                })
                                continue
                            matching = [r for r in policy["rules"] if r["target_role"] == role and r["resource_id"] == origin["resource_id"] and r["effect"] == "deny_inherited_handle"]
                            if matching:
                                reason = slot.exposure_reason or "LIVE_ALIAS_AT_EXEC"
                                if reason == "LIVE_ALIAS_AT_EXEC" and len(before) and any(s.open_id == slot.open_id and s.cloexec for s in before.values()):
                                    reason = "DUP_CLEARED_CLOEXEC"
                                findings.append({
                                    "finding_id": f"finding-{len(findings)+1}", "rule_id": matching[0]["id"],
                                    "resource_id": origin["resource_id"], "boundary_id": boundary_id,
                                    "decision": "VIOLATION", "reason_code": reason,
                                    "residual_slots": [{"fd": fd, "open_id": slot.open_id, "cloexec": False}],
                                    **slot.proof_fields(event.event_id),
                                })
            if positions[pid] >= len(by_pid[pid]):
                processed.add(pid)
            progress = True
        if not progress:
            break
    for pid in by_pid:
        if pid not in processed:
            issues.append(f"无法为 PID {pid} 建立 FD 表初始状态")
    # strace 时间戳精度不足时，不对共享 FD 表的同刻度变更擅自排序。
    mutating = set(FD_TABLE_MUTATING_SYSCALLS)
    shared_members: dict[int, set[int]] = defaultdict(set)
    for table in shared_fd_tables:
        leader, member = int(table["leader_pid"]), int(table["member_pid"])
        shared_members[leader].add(member)
        shared_members[member].add(leader)
    for leader, members in shared_members.items():
        group = {leader, *members}
        rows = sorted((event for event in events if event.pid in group and event.timestamp is not None and event.syscall in mutating), key=lambda item: item.seq)
        for left, right in zip(rows, rows[1:]):
            if left.pid != right.pid and left.timestamp == right.timestamp:
                ordering_uncertainty.append({"left_event_id": left.event_id, "right_event_id": right.event_id, "timestamp": left.timestamp, "pids": [left.pid, right.pid]})
    if ordering_uncertainty:
        issues.append(f"共享 FD 表存在 {len(ordering_uncertainty)} 组相同时间戳的并发变更，先后顺序不可证明")
    coverage = "within_declared_scope" if not issues else "inconclusive"
    if findings:
        decision = "VIOLATION"
    elif issues:
        decision = "INCONCLUSIVE"
    elif not target_boundaries:
        decision = "NOT_APPLICABLE"
    else:
        decision = "PASS"
    proof_rows = [*findings, *allowed_inherited]
    evidence_identifiers = {
        str(event_id)
        for row in proof_rows
        for event_id in row.get("evidence_ids", [])
    }
    for collection in (open_sources.values(), target_boundaries, process_edges, shared_fd_tables, external_scm):
        evidence_identifiers.update(str(row.get("event_id", "")) for row in collection)
    for row in ordering_uncertainty:
        evidence_identifiers.update((str(row.get("left_event_id", "")), str(row.get("right_event_id", ""))))
    evidence_identifiers.discard("")
    compact_event_index = {
        event.event_id: {"file": event.ref.file, "line": event.ref.line, "raw": event.raw}
        for event in events if event.event_id in evidence_identifiers
    }
    causal_proof = {
        "max_retained_events_per_path": max((len(row.get("evidence_ids", [])) for row in proof_rows), default=0),
        "omitted_event_count": sum(int(row.get("evidence_omitted_count", 0)) for row in proof_rows),
        "compacted_path_count": sum(1 for row in proof_rows if row.get("evidence_compacted")),
        "indexed_event_count": len(compact_event_index),
    }
    return {
        "pipeline_status": "complete" if not issues else "incomplete",
        "coverage_status": coverage, "policy_decision": decision, "findings": findings,
        "issues": issues, "open_sources": open_sources, "boundaries": target_boundaries, "allowed_inherited": allowed_inherited,
        "process_edges": process_edges, "shared_fd_tables": shared_fd_tables, "external_scm": external_scm, "ordering_uncertainty": ordering_uncertainty,
        "causal_proof": causal_proof,
        "event_index": compact_event_index,
    }
