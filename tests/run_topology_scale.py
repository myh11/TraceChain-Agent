#!/usr/bin/env python3
"""真实多层进程树、多敏感资源和多跳 FD 别名传播规模实验。"""
from __future__ import annotations

import argparse
from collections import defaultdict, deque
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import shutil
import sys
import tempfile
import time

from tracechain_fd.collector import collect
from tracechain_fd.report import write_html

from run_complex_workload import analyze_run, compile_workload, make_policy, measure_incremental_checkpoint


PROJECT = Path(__file__).resolve().parents[1]


def expected_nodes(depth: int, fanout: int) -> int:
    return sum(fanout ** level for level in range(depth + 1))


def observed_depth(edges: list[dict[str, object]]) -> int:
    children: dict[int, list[int]] = defaultdict(list)
    child_ids: set[int] = set()
    parent_ids: set[int] = set()
    for edge in edges:
        parent, child = int(edge["parent_pid"]), int(edge["child_pid"])
        children[parent].append(child)
        parent_ids.add(parent)
        child_ids.add(child)
    roots = sorted(parent_ids - child_ids)
    if not roots:
        return 0
    maximum = 0
    queue = deque((root, 0) for root in roots)
    seen: set[int] = set()
    while queue:
        pid, depth = queue.popleft()
        if pid in seen:
            continue
        seen.add(pid)
        maximum = max(maximum, depth)
        queue.extend((child, depth + 1) for child in children.get(pid, []))
    return maximum


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=PROJECT / "runs" / "topology-scale")
    parser.add_argument("--depth", type=int, default=3)
    parser.add_argument("--fanout", type=int, default=2)
    parser.add_argument("--resources", type=int, default=4)
    parser.add_argument("--timeout", type=int, default=240)
    args = parser.parse_args()
    node_target = expected_nodes(args.depth, args.fanout) if args.depth >= 0 and args.fanout >= 0 else 0
    if not 1 <= args.depth <= 6 or not 1 <= args.fanout <= 4 or not 1 <= args.resources <= 16 or node_target > 256:
        parser.error("规模必须满足：深度 1..6、分支 1..4、资源 1..16、总进程不超过 256")
    if platform.system() != "Linux" or shutil.which("strace") is None:
        print("需要 Linux 和 PATH 中的 strace；未伪造拓扑规模结果。", file=sys.stderr)
        return 77

    output = args.out.resolve()
    output.mkdir(parents=True, exist_ok=True)
    run_dir = output / f"topology-d{args.depth}-f{args.fanout}-r{args.resources}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-%f')[:23]}"
    data = run_dir / "data"
    data.mkdir(parents=True)
    resources = [data / f"topology_secret_{index + 1:02d}.txt" for index in range(args.resources)]
    for index, path in enumerate(resources, 1):
        path.write_text(f"FAKE_TOPOLOGY_RESOURCE_{index:02d}\n", encoding="utf-8")

    with tempfile.TemporaryDirectory(prefix="tracechain-fd-topology-build-") as build_raw:
        workload, helper = compile_workload(Path(build_raw))
        policy_path = make_policy(run_dir, helper, resources)
        started = time.perf_counter()
        metadata = collect(
            [str(workload), "topology_tree", str(helper), str(args.depth), str(args.fanout), *(str(path) for path in resources)],
            run_dir, timeout=args.timeout,
        )
        collection_ms = round((time.perf_counter() - started) * 1000, 3)
        if metadata.get("end_reason") != "normal_exit" or metadata.get("returncode") != 0:
            raise RuntimeError(
                f"真实拓扑采集失败：{metadata.get('end_reason')} / {metadata.get('returncode')}；"
                f"{str(metadata.get('stderr') or '')[-1000:]}"
            )
        result = analyze_run(run_dir, policy_path)

    edges = list(result.get("process_edges") or [])
    boundaries = list(result.get("boundaries") or [])
    findings = list(result.get("findings") or [])
    process_count = int(result.get("process_count") or 0)
    leaves = args.fanout ** args.depth
    expected_findings = leaves * args.resources
    depth_seen = observed_depth(edges)
    checkpoint = measure_incremental_checkpoint(run_dir, result)
    analysis_ms = float(result.get("analysis_ms") or 0)
    event_count = int(result.get("event_count") or 0)
    resource_ids = {str(item.get("resource_id")) for item in findings}
    metrics = {
        "depth": args.depth,
        "fanout": args.fanout,
        "resource_count": args.resources,
        "expected_process_count": node_target,
        "process_count": process_count,
        "expected_leaf_count": leaves,
        "boundary_count": len(boundaries),
        "process_edge_count": len(edges),
        "observed_depth": depth_seen,
        "finding_count": len(findings),
        "expected_finding_count": expected_findings,
        "event_count": event_count,
        "raw_bytes": int(metadata.get("raw_bytes") or 0),
        "collection_ms": collection_ms,
        "analysis_ms": analysis_ms,
        "analysis_events_per_second": round(event_count / (analysis_ms / 1000), 3) if analysis_ms else 0,
        "events_per_process": round(event_count / max(1, process_count), 3),
        "raw_bytes_per_process": round(int(metadata.get("raw_bytes") or 0) / max(1, process_count), 3),
        "checkpoint": checkpoint,
    }
    result["workload"] = {"kind": "topology_scale", **metrics}
    checks = {
        "process_count_exact": process_count == node_target,
        "tree_edges_exact": len(edges) == node_target - 1,
        "depth_reconstructed": depth_seen == args.depth,
        "all_leaf_boundaries_seen": len(boundaries) == leaves,
        "all_resource_boundary_pairs_found": len(findings) == expected_findings,
        "all_resources_represented": len(resource_ids) == args.resources,
        "decision_is_violation": result.get("policy_decision") == "VIOLATION",
        "coverage_complete": result.get("coverage_status") == "within_declared_scope",
        "checkpoint_consistent": bool(checkpoint.get("consistent")),
        "checkpoint_reads_no_history": checkpoint.get("post_restore_bytes_read") == 0,
    }
    created = datetime.now(timezone.utc).isoformat()
    summary = {
        "schema_version": "1.0",
        "created_utc": created,
        "run_dir": str(run_dir),
        "metrics": metrics,
        "result": {
            "policy_decision": result.get("policy_decision"),
            "coverage_status": result.get("coverage_status"),
            "issue_count": len(result.get("issues") or []),
        },
        "acceptance": {"checks": checks, "passed": all(checks.values())},
    }
    (run_dir / "manifest.json").write_text(json.dumps({
        "fixture_case": f"传播拓扑-{node_target}进程-{args.resources}资源",
        "created_utc": created,
        "collector": metadata,
        "topology": {"depth": args.depth, "fanout": args.fanout, "resources": args.resources},
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (run_dir / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    write_html(result, run_dir / "report.html")
    (output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(
        f"传播拓扑完成：{process_count}/{node_target} 进程，{len(boundaries)}/{leaves} 执行边界，"
        f"{len(findings)}/{expected_findings} 资源暴露，验收 {'通过' if summary['acceptance']['passed'] else '失败'}"
    )
    return 0 if summary["acceptance"]["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
