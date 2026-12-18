#!/usr/bin/env python3
"""以 30 万级 FD 状态变更验证紧凑因果证明的内存上界与可解释性。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import sys
import time

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from tracechain_fd.model import MAX_CAUSAL_EVIDENCE, Event, RawRef
from tracechain_fd.report import write_html
from tracechain_fd.streaming import IncrementalAnalyzer


POLICY = {
    "schema_version": "1.0",
    "policy_id": "超长因果链压力策略",
    "scope": {"mode": "controlled_stress", "unknown_effect": "inconclusive"},
    "protected_resources": [
        {"id": "stress_secret", "kind": "regular_file", "path": "/tracechain/stress-secret"}
    ],
    "target_roles": [{"id": "stress_helper", "executable": "/tracechain/stress-helper"}],
    "rules": [{
        "id": "deny_stress_inheritance", "boundary": "successful_exec",
        "target_role": "stress_helper", "resource_id": "stress_secret",
        "effect": "deny_inherited_handle",
    }],
    "allow_inherited": [],
}


def rss_kb() -> int:
    """返回当前常驻内存；无可移植来源时明确返回 0。"""
    status = Path("/proc/self/status")
    if status.is_file():
        for line in status.read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    try:
        import psutil  # type: ignore[import-not-found]
        return int(psutil.Process().memory_info().rss // 1024)
    except (ImportError, OSError):
        return 0


def make_event(seq: int, syscall: str, args: str, value: int | None) -> Event:
    raw_result = value if value is not None else 0
    return Event(
        event_id=f"p9001:e{seq}", pid=9001, seq=seq,
        syscall=syscall, args=args, ok=True, value=value,
        raw=f"{syscall}({args}) = {raw_result}",
        ref=RawRef("generated/causal-proof-stress", seq), timestamp=float(seq),
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--per-operation", type=int, default=100_000,
                        help="F_SETFD、ioctl 和 dup 各自的变更次数")
    parser.add_argument("--batch-size", type=int, default=1_000)
    parser.add_argument("--out", type=Path, default=PROJECT / "runs" / "causal-proof-benchmark")
    args = parser.parse_args()
    if args.per_operation < 1 or args.batch_size < 1:
        parser.error("变更次数和批大小必须大于 0")

    analyzer = IncrementalAnalyzer(POLICY)
    sequence = 1
    max_retained_index = 0
    max_path = 0
    max_rss = rss_kb()
    rss_before = max_rss
    started = time.perf_counter()

    def feed(rows: list[Event]) -> None:
        nonlocal max_retained_index, max_path, max_rss
        analyzer.feed(rows)
        snapshot = analyzer.snapshot()
        max_retained_index = max(max_retained_index, int(snapshot["retained_evidence_event_count"]))
        max_path = max(max_path, int(snapshot["max_causal_evidence_per_slot"]))
        max_rss = max(max_rss, rss_kb())

    feed([make_event(sequence, "openat", 'AT_FDCWD, "/tracechain/stress-secret", O_RDONLY|O_CLOEXEC', 3)])
    sequence += 1

    batch: list[Event] = []
    for index in range(args.per_operation):
        flag = "0" if index % 2 == 0 else "FD_CLOEXEC"
        batch.append(make_event(sequence, "fcntl", f"3, F_SETFD, {flag}", 0))
        sequence += 1
        if len(batch) == args.batch_size:
            feed(batch)
            batch = []
    if batch:
        feed(batch)

    batch = []
    for index in range(args.per_operation):
        operation = "FIONCLEX" if index % 2 == 0 else "FIOCLEX"
        batch.append(make_event(sequence, "ioctl", f"3, {operation}", 0))
        sequence += 1
        if len(batch) == args.batch_size:
            feed(batch)
            batch = []
    if batch:
        feed(batch)

    current_fd = 3
    batch = []
    for _ in range(args.per_operation):
        target_fd = 4 if current_fd == 3 else 3
        batch.append(make_event(sequence, "dup2", f"{current_fd}, {target_fd}", target_fd))
        sequence += 1
        batch.append(make_event(sequence, "close", str(current_fd), 0))
        sequence += 1
        current_fd = target_fd
        if len(batch) >= args.batch_size:
            feed(batch)
            batch = []
    if batch:
        feed(batch)

    terminal = make_event(sequence, "execve", '"/tracechain/stress-helper", [], []', 0)
    feed([terminal])
    analyzer.finalize()
    final = analyzer.snapshot(in_progress=False)
    elapsed = time.perf_counter() - started
    finding = analyzer.findings[0] if analyzer.findings else {}
    state_slot = analyzer.processes[9001].fds.get(current_fd)

    transition_count = args.per_operation * 3
    checks = {
        "three_hundred_thousand_or_more_transitions": transition_count >= 300_000,
        "bounded_path": max_path <= MAX_CAUSAL_EVIDENCE,
        "bounded_event_index": max_retained_index <= MAX_CAUSAL_EVIDENCE,
        "origin_retained": bool(finding.get("evidence_ids")) and finding["evidence_ids"][0] == "p9001:e1",
        "terminal_retained": bool(finding.get("evidence_ids")) and finding["evidence_ids"][-1] == terminal.event_id,
        "intermediate_events_compacted": (
            bool(finding.get("evidence_compacted"))
            and int(finding.get("evidence_omitted_count", 0))
            >= transition_count + 1 - MAX_CAUSAL_EVIDENCE
        ),
        "correct_decision": final["policy_decision"] == "VIOLATION",
        "correct_reason": finding.get("reason_code") == "DUP_CLEARED_CLOEXEC",
        "no_analysis_issue": not analyzer.issues,
        "active_slot_preserved": state_slot is not None and state_slot.open_id == "open:9001:1",
    }
    metrics = {
        "state_transition_count": transition_count,
        "maintenance_close_count": args.per_operation,
        "analyzed_event_count": int(final["event_count"]),
        "elapsed_seconds": round(elapsed, 6),
        "events_per_second": round(int(final["event_count"]) / elapsed, 3),
        "batch_size": args.batch_size,
        "proof_limit": MAX_CAUSAL_EVIDENCE,
        "max_retained_events_per_slot": max_path,
        "max_retained_full_events": max_retained_index,
        "final_retained_full_events": int(final["retained_evidence_event_count"]),
        "finding_evidence_count": len(finding.get("evidence_ids", [])),
        "omitted_intermediate_event_count": int(finding.get("evidence_omitted_count", 0)),
        "rss_kb": {"before": rss_before, "max": max_rss, "growth": max(0, max_rss - rss_before)},
        "platform": platform.platform(),
    }
    acceptance = {"checks": checks, "passed": all(checks.values())}
    summary = {
        "schema_version": "1.0",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "workload": "deterministic_incremental_analyzer_stress",
        "scope_note": "该基准直接向增量状态机输入确定性系统调用事件，用于隔离验证内存上界；真实内核采集能力由 Linux 集成测试另行验证。",
        "metrics": metrics,
        "decision": final["policy_decision"],
        "reason_code": finding.get("reason_code"),
        "acceptance": acceptance,
    }
    output = args.out.resolve()
    output.mkdir(parents=True, exist_ok=True)
    (output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    event_index = {
        event_id: {
            "file": event.ref.file, "line": event.ref.line, "raw": event.raw,
        }
        for event_id, event in analyzer.event_by_id.items()
        if event_id in set(finding.get("evidence_ids", []))
    }
    event_index[terminal.event_id] = {
        "file": terminal.ref.file, "line": terminal.ref.line, "raw": terminal.raw,
    }
    report_result = {
        "run_id": "causal-proof-benchmark",
        "pipeline_status": "complete" if acceptance["passed"] else "incomplete",
        "coverage_status": final["coverage_status"],
        "policy_decision": final["policy_decision"],
        "findings": analyzer.findings,
        "issues": analyzer.issues,
        "open_sources": analyzer.open_sources,
        "boundaries": analyzer.boundaries,
        "allowed_inherited": analyzer.allowed_inherited,
        "process_edges": analyzer.process_edges,
        "shared_fd_tables": analyzer.shared_fd_tables,
        "external_scm": analyzer.external_scm,
        "ordering_uncertainty": analyzer.ordering_uncertainty,
        "causal_proof": {
            "max_retained_events_per_path": len(finding.get("evidence_ids", [])),
            "omitted_event_count": int(finding.get("evidence_omitted_count", 0)),
            "compacted_path_count": int(bool(finding.get("evidence_compacted"))),
            "indexed_event_count": len(event_index),
        },
        "event_index": event_index,
    }
    write_html(report_result, output / "report.html")
    print(
        f"紧凑因果证明基准：{transition_count} 次状态变更，"
        f"最多保留 {max_path} 个路径事件，省略 {metrics['omitted_intermediate_event_count']} 个中间事件，"
        f"验收={'通过' if acceptance['passed'] else '失败'}；{output}"
    )
    return 0 if acceptance["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
