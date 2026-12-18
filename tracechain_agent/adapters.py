"""把 eBPF、strace 与 Agent 语义日志适配为统一事件。"""
from __future__ import annotations

import json
import os
from pathlib import Path
import posixpath
import re
from typing import Any

from tracechain_fd.trace_parser import parse_trace_directory, quoted_first, split_args

from .contracts import UnifiedEvent, parse_event
from .tls_adapter import load_tls_events


_SYSCALL_TYPES = {
    "open": "file_open", "openat": "file_open", "openat2": "file_open",
    "execve": "process_exec", "execveat": "process_exec",
    "fork": "process_fork", "vfork": "process_fork", "clone": "process_fork", "clone3": "process_fork",
    "unlink": "file_unlink", "unlinkat": "file_unlink",
    "socket": "network_connect", "connect": "network_connect",
    "dup": "fd_duplicate", "dup2": "fd_duplicate", "dup3": "fd_duplicate", "fcntl": "fd_duplicate",
    "close": "fd_close", "close_range": "fd_close", "sendmsg": "fd_transfer", "recvmsg": "fd_transfer",
}

_LINUX_O_CREAT = 0o100
_LINUX_O_TRUNC = 0o1000
_LINUX_O_TMPFILE = 0o20000000


def _object_for_row(syscall: str, row: dict[str, Any]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    path = str(row.get("path") or "")
    if path:
        value["path"] = path
    canonical = str(row.get("canonical_path") or "")
    resolved = str(row.get("resolved_path") or "")
    kind = int(row.get("resolution_kind") or 0)
    if kind == 1 and resolved.startswith("/"):
        canonical = resolved
        value["path_resolution"] = "kernel_vfs_object"
    elif kind == 3 and resolved.startswith("/"):
        canonical = resolved
        value["path_resolution"] = "kernel_unlink_dentry"
    elif kind == 1 and (resolved.startswith("pipe:[") or resolved.startswith("socket:[")):
        value["object_type"] = "pipe" if resolved.startswith("pipe:[") else "socket"
        value["kernel_identity"] = resolved
        value["path_resolution"] = "kernel_non_file_object"
    elif kind == 2 and resolved.startswith("/") and path:
        canonical = posixpath.join(resolved, posixpath.basename(path.rstrip("/")))
        value["path_resolution"] = "kernel_vfs_parent"
    if canonical.startswith("/"):
        value["canonical_path"] = posixpath.normpath(canonical)
    network = row.get("network") or {}
    if isinstance(network, dict) and network.get("address") and network.get("port"):
        value.update({
            "address": str(network["address"]), "port": int(network["port"]),
            "endpoint": f"{network['address']}:{int(network['port'])}",
            "family": int(network.get("family") or 0),
        })
    if syscall in {"open", "openat", "openat2"} and int(row.get("ret", -1)) >= 0:
        value["fd"] = int(row["ret"])
    if row.get("transferred_fds"):
        value["fds"] = list(row["transferred_fds"])
    return value


def load_ebpf_events(path: Path) -> tuple[list[UnifiedEvent], list[str]]:
    events: list[UnifiedEvent] = []
    issues: list[str] = []
    fd_tables: dict[int, dict[int, str]] = {}
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            syscall = str(row.get("syscall") or "")
            event_type = _SYSCALL_TYPES.get(syscall)
            if not event_type:
                continue
            commit_ktime_ns = int(row.get("ktime_ns") or 0)
            has_enter_ktime = "enter_ktime_ns" in row
            has_duration = "duration_ns" in row
            if has_enter_ktime != has_duration:
                raise ValueError("eBPF 时间证据必须同时包含 enter_ktime_ns 与 duration_ns")
            enter_ktime_ns = int(row.get("enter_ktime_ns") or 0)
            duration_ns = int(row.get("duration_ns") or 0)
            if has_enter_ktime:
                if commit_ktime_ns < enter_ktime_ns:
                    raise ValueError("eBPF 状态提交时刻早于系统调用进入时刻")
                if duration_ns != commit_ktime_ns - enter_ktime_ns:
                    raise ValueError("eBPF duration_ns 与进入/提交时刻不守恒")
            pid = int(row.get("pid") or 0)
            ret = int(row.get("ret") or 0)
            arguments = list(row.get("args") or [])
            object_value = _object_for_row(syscall, row)
            path_operation = syscall in {"open", "openat", "openat2", "unlink", "unlinkat", "execve", "execveat"}
            raw_path = str(object_value.get("path") or "")
            if ret >= 0 and int(row.get("resolution_kind") or 0) != 3 and syscall == "unlinkat" and raw_path and not raw_path.startswith("/") and "/" not in raw_path and arguments:
                directory_fd = int(arguments[0])
                parent = fd_tables.get(pid, {}).get(directory_fd, "")
                if parent.startswith("/"):
                    object_value["canonical_path"] = posixpath.join(parent, raw_path)
                    object_value["path_resolution"] = "directory_fd_path_hint"
            if ret >= 0 and int(row.get("resolution_kind") or 0) != 3 and syscall in {"unlink", "unlinkat"} and raw_path.startswith("/"):
                # A prior open or analysis-time lookup cannot prove what the
                # unlink syscall removed after a concurrent rename/replacement.
                # Keep the spelling as a diagnostic hint, never a safe PASS.
                object_value["canonical_path"] = posixpath.normpath(raw_path)
                object_value["path_resolution"] = "unlink_spelling_untrusted"
            # A user pointer is a spelling, not a kernel-resolved file object.
            # Relative paths and symlinks cannot establish policy identity from
            # this event alone; keep the event for diagnosis but fail coverage.
            unresolved_path = bool(
                ret >= 0 and path_operation and (
                    ("canonical_path" not in object_value and "object_type" not in object_value)
                    or (syscall in {"unlink", "unlinkat"} and int(row.get("resolution_kind") or 0) not in {2, 3})
                )
            )
            if unresolved_path and os.name == "posix" and raw_path.startswith("/"):
                # Useful for detecting a violation, never for asserting PASS:
                # the path may have changed between the syscall and analysis.
                object_value["canonical_path"] = os.path.realpath(raw_path)
                object_value["path_resolution"] = "analysis_time_untrusted"
            flags_index = 1 if syscall == "open" else 2
            write_intent = bool(
                syscall in {"open", "openat", "openat2"}
                and len(arguments) > flags_index
                and (
                    (int(arguments[flags_index]) & 3) in {1, 2}
                    or (int(arguments[flags_index]) & (_LINUX_O_CREAT | _LINUX_O_TRUNC)) != 0
                    or (int(arguments[flags_index]) & _LINUX_O_TMPFILE) == _LINUX_O_TMPFILE
                )
            )
            ppid = None
            if event_type == "process_fork" and ret > 0:
                ppid, pid = pid, ret
            unified = {
                "event_id": f"ebpf:{int(row.get('sequence') or line_number)}",
                "event_type": event_type,
                "timestamp_ns": commit_ktime_ns,
                "source": "ebpf",
                "sequence": int(row.get("sequence") or line_number),
                "pid": pid, "tid": int(row.get("tid") or pid), "ppid": ppid,
                "object": object_value,
                "attributes": {
                    "syscall": syscall,
                    "return_value": ret,
                    "ok": ret >= 0,
                    "write_intent": write_intent,
                    # ktime_ns is sampled at sys_exit and therefore represents
                    # the state-commit boundary used by the replay engine.  Keep
                    # the entry boundary and latency as evidence instead of
                    # accidentally using the entry time for concurrent ordering.
                    "enter_ktime_ns": enter_ktime_ns,
                    "duration_ns": duration_ns,
                },
                "coverage": {
                    # Pre-upgrade event files remain readable, but without both
                    # temporal boundaries they cannot prove concurrent replay
                    # order and therefore cannot contribute a safe PASS.
                    # Failed syscalls did not commit an object operation.  A
                    # no-fault argument read miss remains visible on the raw
                    # event, but only a successful operation with missing
                    # object evidence makes security coverage incomplete.
                    "complete": bool(has_enter_ktime) and not unresolved_path and not bool(
                        ret >= 0
                        and (row.get("path_fault") or row.get("argument_fault"))
                    ),
                },
            }
            events.append(parse_event(unified, line_number))
            if ret >= 0:
                table = fd_tables.setdefault(int(row.get("pid") or 0), {})
                if syscall in {"open", "openat", "openat2"}:
                    canonical = str(object_value.get("canonical_path") or "")
                    if canonical.startswith("/") and object_value.get("path_resolution") == "kernel_vfs_object":
                        table[ret] = canonical
                    else:
                        table.pop(ret, None)
                elif syscall == "close" and arguments:
                    table.pop(int(arguments[0]), None)
                elif syscall in {"dup", "dup2", "dup3"} and arguments:
                    original = table.get(int(arguments[0]))
                    if original:
                        table[ret] = original
                    else:
                        table.pop(ret, None)
                elif syscall == "fcntl" and len(arguments) > 1 and int(arguments[1]) in {0, 1030}:
                    original = table.get(int(arguments[0]))
                    if original:
                        table[ret] = original
                    else:
                        table.pop(ret, None)
                elif syscall == "close_range" and len(arguments) > 2:
                    if int(arguments[2]) & 2:  # CLOSE_RANGE_UNSHARE
                        table = dict(table)
                        fd_tables[int(row.get("pid") or 0)] = table
                    if not (int(arguments[2]) & 4):  # CLOSE_RANGE_CLOEXEC does not close
                        first, last = int(arguments[0]), int(arguments[1])
                        for fd in list(table):
                            if first <= fd <= last:
                                table.pop(fd, None)
                elif syscall in {"fork", "vfork", "clone", "clone3"} and ret > 0:
                    shares_files = syscall in {"clone", "clone3"} and bool(arguments and (int(arguments[0]) & 0x400))
                    fd_tables[ret] = table if shares_files else dict(table)
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            issues.append(f"{path.name}:{line_number} 无法适配：{exc}")
    return events, issues


def _network_from_strace(arguments: str) -> dict[str, Any]:
    address = re.search(r'(?:inet_addr|inet_pton\([^,]+,)\("([^"]+)"\)', arguments)
    if address is None:
        address = re.search(r'sin6?_addr=[^\"]*\"([^\"]+)\"', arguments)
    port = re.search(r'sin6?_port=htons\((\d+)\)', arguments)
    if not address or not port:
        return {}
    endpoint = f"{address.group(1)}:{int(port.group(1))}"
    return {"address": address.group(1), "port": int(port.group(1)), "endpoint": endpoint}


def load_strace_events(raw_dir: Path, clock_alignment: dict[str, int] | None = None) -> tuple[list[UnifiedEvent], list[str]]:
    parsed, issues = parse_trace_directory(raw_dir)
    events: list[UnifiedEvent] = []
    for original in parsed:
        event_type = _SYSCALL_TYPES.get(original.syscall)
        if not event_type:
            continue
        arguments = split_args(original.args)
        path = quoted_first(original.args) or ""
        object_value: dict[str, Any] = {"path": path} if path else {}
        path_operation = original.syscall in {"open", "openat", "openat2", "unlink", "unlinkat", "execve", "execveat"}
        if original.ok and original.syscall in {"open", "openat", "openat2"}:
            # strace -yy resolves the returned descriptor while the tracee is
            # stopped at syscall exit, before it can close or reuse that FD.
            annotation = re.search(r"\)\s+=\s+\d+<(/[^>]*)>", original.raw)
            if annotation:
                object_value["canonical_path"] = annotation.group(1).split("<", 1)[0]
                object_value["path_resolution"] = "strace_fd_annotation"
        if original.ok and original.syscall in {"unlink", "unlinkat"} and path:
            parent = ""
            if path.startswith("/"):
                parent = posixpath.dirname(path)
            else:
                directory = re.search(r"(?:AT_FDCWD|\d+)<(/[^>]*)>", original.args)
                if directory:
                    parent = posixpath.join(directory.group(1), posixpath.dirname(path))
            if parent and os.name == "posix":
                object_value["canonical_path"] = posixpath.join(os.path.realpath(parent), posixpath.basename(path))
                object_value["path_resolution"] = "strace_parent_postcheck"
        if original.ok and original.syscall in {"execve", "execveat"} and path.startswith("/") and os.name == "posix":
            object_value["canonical_path"] = os.path.realpath(path)
            object_value["path_resolution"] = "strace_exec_postcheck"
        unresolved_path = bool(
            original.ok and path_operation and (
                "canonical_path" not in object_value
                or original.syscall in {"unlink", "unlinkat"}
            )
        )
        if original.syscall == "connect":
            object_value.update(_network_from_strace(original.args))
        if original.syscall in {"open", "openat", "openat2"} and original.ok and original.value is not None:
            object_value["fd"] = original.value
        pid, ppid = original.pid, None
        if event_type == "process_fork" and original.ok and original.value and original.value > 0:
            ppid, pid = original.pid, original.value
        timestamp_ns = int((original.timestamp or 0.0) * 1_000_000_000)
        if clock_alignment and timestamp_ns:
            timestamp_ns = int(clock_alignment["monotonic_start_ns"]) + (
                timestamp_ns - int(clock_alignment["wall_start_ns"])
            )
        row = {
            "event_id": f"strace:{original.event_id}", "event_type": event_type,
            "timestamp_ns": timestamp_ns, "source": "strace", "sequence": original.seq,
            "pid": pid, "tid": pid, "ppid": ppid, "object": object_value,
            "attributes": {
                "syscall": original.syscall, "return_value": original.value,
                "ok": original.ok, "raw_ref": {"file": original.ref.file, "line": original.ref.line},
                "argument_count": len(arguments),
                "write_intent": bool(
                    original.syscall in {"open", "openat", "openat2"}
                    and any(flag in original.args for flag in ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC"))
                ),
            },
            "coverage": {"complete": not unresolved_path},
        }
        events.append(parse_event(row))
    return events, issues


def load_run_events(run_dir: Path, semantic_path: Path | None = None) -> tuple[list[UnifiedEvent], list[str]]:
    from .analyzer import load_agent_events

    events: list[UnifiedEvent] = []
    issues: list[str] = []
    semantic = semantic_path or run_dir / "semantic-events.jsonl"
    if semantic.exists():
        loaded, found = load_agent_events(semantic)
        events.extend(loaded); issues.extend(found)
    tls_path = run_dir / "raw" / "tls-events.jsonl"
    if tls_path.exists():
        loaded, found = load_tls_events(tls_path)
        events.extend(loaded); issues.extend(found)
    if not any(event.event_type in {"agent_register", "prompt", "response", "tool_call_start", "tool_call_end"} for event in events):
        issues.append("缺少可识别的 Agent 语义事件：既无语义侧带，也无严格分类的 TLS Prompt/Response")
    ebpf_path = run_dir / "raw" / "ebpf-events.jsonl"
    if ebpf_path.exists():
        loaded, found = load_ebpf_events(ebpf_path)
    else:
        alignment = None
        try:
            manifest = json.loads((run_dir / "agent-manifest.json").read_text(encoding="utf-8"))
            candidate = manifest.get("clock_alignment")
            if isinstance(candidate, dict) and {"wall_start_ns", "monotonic_start_ns"} <= set(candidate):
                alignment = candidate
        except (OSError, json.JSONDecodeError):
            pass
        loaded, found = load_strace_events(run_dir / "raw", alignment)
    events.extend(loaded); issues.extend(found)
    semantic_text = str(semantic)
    for event in events:
        observed_path = str(event.object.get("canonical_path") or event.object.get("path") or "")
        if observed_path == semantic_text:
            event.attributes["telemetry_internal"] = True
    stats_path = run_dir / "raw" / "ebpf-stats.json"
    if stats_path.exists():
        try:
            stats = json.loads(stats_path.read_text(encoding="utf-8"))
            events.append(parse_event({
                "event_id": "collector:status", "event_type": "collector_status",
                "timestamp_ns": max((event.timestamp_ns for event in events), default=0) + 1,
                "source": "system", "attributes": {"lost_events": int(stats.get("lost_events") or 0)},
                "coverage": {"complete": stats.get("complete") is True},
            }))
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            issues.append(f"eBPF 统计无法读取：{exc}")
    tls_stats_path = run_dir / "raw" / "tls-stats.json"
    if tls_stats_path.exists():
        try:
            stats = json.loads(tls_stats_path.read_text(encoding="utf-8"))
            lost = sum(int(stats.get(name) or 0) for name in ("dropped", "read_faults", "pending_misses"))
            events.append(parse_event({
                "event_id": "tls-collector:status", "event_type": "collector_status",
                "timestamp_ns": max((event.timestamp_ns for event in events), default=0) + 1,
                "source": "system",
                "attributes": {
                    "collector": "openssl_uprobe", "lost_events": lost,
                    "budget_exhausted": stats.get("budget_exhausted") is True,
                    "truncated_events": int(stats.get("truncated_events") or 0),
                },
                "coverage": {"complete": stats.get("complete") is True},
            }))
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            issues.append(f"TLS uprobe 统计无法读取：{exc}")
    tls_observation_path = run_dir / "tls-observation.json"
    if tls_observation_path.exists():
        try:
            observation = json.loads(tls_observation_path.read_text(encoding="utf-8"))
            if not isinstance(observation, dict) or observation.get("schema_version") != "tracechain-tls-observation-1.0":
                raise ValueError("schema_version 不受支持")
            if observation.get("state") != "COMPLETED" or observation.get("complete") is not True:
                detail = str(observation.get("stderr") or "未生成完整 TLS 生命周期与统计")
                issues.append("TLS uprobe 观察失败关闭：" + detail.strip().splitlines()[-1][:300])
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            issues.append(f"TLS uprobe 观察清单无法读取：{exc}")
    return events, issues


def fd_findings_to_events(
    fd_result: dict[str, Any], kernel_events: list[UnifiedEvent],
) -> tuple[list[UnifiedEvent], list[str]]:
    """将成熟的 TraceChain-FD 传播结论接入 Agent 因果图，不重写 FD 状态机。"""
    converted: list[UnifiedEvent] = []
    issues: list[str] = []
    exec_by_pid: dict[int, list[UnifiedEvent]] = {}
    for event in kernel_events:
        if event.event_type == "process_exec" and event.pid is not None:
            exec_by_pid.setdefault(event.pid, []).append(event)
    coverage_complete = fd_result.get("coverage_status") in {"complete", "within_declared_scope"}
    for index, finding in enumerate(fd_result.get("findings") or [], 1):
        if not isinstance(finding, dict) or finding.get("decision") != "VIOLATION":
            continue
        boundary = str(finding.get("boundary_id") or "")
        match = re.match(r"p(\d+):", boundary)
        pid = int(match.group(1)) if match else None
        trigger = exec_by_pid.get(pid or -1, [])[-1] if pid is not None and exec_by_pid.get(pid) else None
        if trigger is None:
            issues.append(f"FD 发现 {finding.get('finding_id', index)} 无法关联到 exec 事件")
        timestamp_ns = trigger.timestamp_ns if trigger else max((item.timestamp_ns for item in kernel_events), default=0) + index
        converted.append(parse_event({
            "event_id": f"fd:{finding.get('finding_id') or index}",
            "event_type": "fd_exposure", "timestamp_ns": timestamp_ns,
            "source": "fd_engine", "sequence": index, "pid": pid,
            "tid": trigger.tid if trigger else pid,
            "object": {
                "resource_id": finding.get("resource_id"),
                "rule_id": finding.get("rule_id"),
                "boundary_id": boundary,
                "residual_slots": finding.get("residual_slots") or [],
            },
            "attributes": {
                "reason_code": finding.get("reason_code"),
                "fd_evidence_ids": finding.get("evidence_ids") or [],
                "evidence_omitted_count": finding.get("evidence_omitted_count", 0),
            },
            "coverage": {"complete": coverage_complete},
        }))
    if not coverage_complete:
        issues.append("TraceChain-FD 传播分析证据不完整")
    return converted, issues
