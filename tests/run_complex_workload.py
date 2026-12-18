#!/usr/bin/env python3
"""真实复杂工作负载、外部 SCM_RIGHTS 和规模指标实验。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time

try:
    import resource
except ImportError:
    resource = None

from tracechain_fd.analyzer import analyze, load_policy
from tracechain_fd.collector import collect
from tracechain_fd.report import write_html
from tracechain_fd.streaming import IncrementalRun
from tracechain_fd.trace_parser import parse_trace_directory

PROJECT = Path(__file__).resolve().parents[1]


def compile_workload(build: Path) -> tuple[Path, Path]:
    gcc = shutil.which("gcc")
    if not gcc:
        raise RuntimeError("需要 Linux gcc")
    source = PROJECT / "prototype" / "complex_workload.c"
    workload, helper = build / "complex_workload", build / "complex_helper"
    build.mkdir(parents=True, exist_ok=True)
    commands = [
        [gcc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread", str(source), "-o", str(workload)],
        [gcc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-DADVANCED_HELPER", str(source), "-o", str(helper)],
    ]
    for command in commands:
        subprocess.run(command, check=True, capture_output=True, text=True, timeout=30)
    return workload, helper


def make_policy(run_dir: Path, helper: Path, resources: list[Path]) -> Path:
    policy = {
        "schema_version": "1.0", "policy_id": "复杂工作负载-禁止敏感资源进入辅助程序",
        "scope": {"mode": "controlled_single_thread", "unknown_effect": "inconclusive"},
        "protected_resources": [{"id": f"资源{i + 1}", "kind": "regular_file", "path": str(path)} for i, path in enumerate(resources)],
        "target_roles": [{"id": "复杂辅助程序", "executable": str(helper), "sha256": hashlib.sha256(helper.read_bytes()).hexdigest()}],
        "rules": [{"id": f"禁止资源{i + 1}", "boundary": "successful_exec", "target_role": "复杂辅助程序", "resource_id": f"资源{i + 1}", "effect": "deny_inherited_handle"} for i in range(len(resources))],
        "allow_inherited": [],
        "verification": {"require_complete_relevant_scope": True},
    }
    path = run_dir / "policy.json"
    path.write_text(json.dumps(policy, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path


def analyze_run(run_dir: Path, policy_path: Path) -> dict[str, object]:
    rss_before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss if resource else 0
    started = time.perf_counter()
    events, issues = parse_trace_directory(run_dir / "raw")
    policy = load_policy(policy_path, {})
    result = analyze(events, policy, issues)
    result.update({
        "schema_version": "1.0", "run_id": run_dir.name, "event_count": len(events),
        "process_count": len({event.pid for event in events}),
        "thread_clone_events": sum("CLONE_THREAD" in event.args for event in events),
    })
    result["analysis_ms"] = round((time.perf_counter() - started) * 1000, 3)
    rss_after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss if resource else 0
    result["analysis_max_rss_kb"] = int(rss_after)
    result["analysis_rss_delta_kb"] = max(0, int(rss_after - rss_before))
    (run_dir / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    write_html(result, run_dir / "report.html")
    return result


def measure_incremental_checkpoint(run_dir: Path, expected: dict[str, object]) -> dict[str, object]:
    stream = IncrementalRun(run_dir, reorder_window_seconds=0, restore_checkpoint=False)
    started = time.perf_counter()
    live = stream.poll()
    create_ms = (time.perf_counter() - started) * 1000
    checkpoint_bytes = stream.checkpoint_path.stat().st_size
    started = time.perf_counter()
    restored = IncrementalRun(run_dir, reorder_window_seconds=0)
    restore_ms = (time.perf_counter() - started) * 1000
    resumed = restored.poll()
    stream.checkpoint_path.unlink(missing_ok=True)
    return {
        "checkpoint_bytes": checkpoint_bytes,
        "checkpoint_create_ms": round(create_ms, 3),
        "checkpoint_restore_ms": round(restore_ms, 3),
        "post_restore_bytes_read": resumed["bytes_this_poll"],
        "recovery_count": resumed["recovery_count"],
        "consistent": (
            live["live_decision"] if "live_decision" in live else live["policy_decision"]
        ) == expected.get("policy_decision") and live["event_count"] == expected.get("event_count"),
    }


def run_service(
    workload: Path, helper: Path, output: Path, threads: int, loops: int,
    duration_seconds: int = 0, pause_us: int = 0, collector_timeout: int = 0,
) -> dict[str, object]:
    run_dir = output / f"service-chain-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ%f')[:-3]}"
    (run_dir / "data").mkdir(parents=True)
    resources = [run_dir / "data" / "service_secret_a.txt", run_dir / "data" / "service_secret_b.txt"]
    for index, path in enumerate(resources): path.write_text(f"FAKE_COMPLEX_RESOURCE_{index}\n", encoding="utf-8")
    policy_path = make_policy(run_dir, helper, resources)
    if duration_seconds > 0:
        command = [str(workload), "service_chain_soak", *(str(path) for path in resources), str(helper), str(threads), str(duration_seconds), str(pause_us)]
    else:
        command = [str(workload), "service_chain", *(str(path) for path in resources), str(helper), str(threads), str(loops)]
    collection_started = time.perf_counter()
    automatic_timeout = max(120, duration_seconds + 120, (threads * loops) // 100 + 60)
    metadata = collect(command, run_dir, timeout=collector_timeout or automatic_timeout)
    collection_ms = round((time.perf_counter() - collection_started) * 1000, 3)
    if metadata.get("end_reason") != "normal_exit" or metadata.get("returncode") != 0:
        raise RuntimeError(
            f"复杂工作负载采集失败：{metadata.get('end_reason')} / {metadata.get('returncode')}；"
            f"{str(metadata.get('stderr') or '')[-1000:]}"
        )
    result = analyze_run(run_dir, policy_path)
    result["workload"] = {
        "kind": "service_chain", "threads": threads, "loops": loops,
        "duration_seconds": duration_seconds, "pause_us": pause_us,
        "resources": len(resources), "raw_bytes": metadata["raw_bytes"],
        "collection_ms": collection_ms,
        "process_edges": len(result.get("process_edges", [])),
        "process_count": result.get("process_count", 0),
        "thread_clone_events": result.get("thread_clone_events", 0),
    }
    result["incremental_checkpoint"] = measure_incremental_checkpoint(run_dir, result)
    (run_dir / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"run_dir": str(run_dir), "result": result, "collector": metadata}


def run_external_scm(workload: Path, helper: Path, output: Path) -> dict[str, object]:
    run_dir = output / f"external-scm-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ%f')[:-3]}"
    (run_dir / "data").mkdir(parents=True)
    secret = run_dir / "data" / "external_secret.txt"
    secret.write_text("FAKE_EXTERNAL_RESOURCE\n", encoding="utf-8")
    socket_path = Path("/tmp") / f"tracechain-fd-external-{os.getpid()}.sock"
    strace = shutil.which("strace")
    if strace is None:
        raise RuntimeError("需要 strace 才能记录外部 SCM_RIGHTS 发送端")
    sender_prefix = run_dir / "raw" / "trace.log.sender"
    (run_dir / "raw").mkdir(parents=True, exist_ok=True)
    sender_command = [strace, "-ff", "-ttt", "-T", "-v", "-s", "4096", "-yy", "-o", str(sender_prefix), "--", str(workload), "sender", str(socket_path), str(secret)]
    sender = subprocess.Popen(sender_command, cwd=run_dir, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    for _ in range(50):
        if socket_path.exists(): break
        time.sleep(0.02)
    policy_path = make_policy(run_dir, helper, [secret])
    metadata = collect([str(workload), "receiver", str(socket_path), str(helper)], run_dir)
    sender_output, sender_error = sender.communicate(timeout=10)
    socket_path.unlink(missing_ok=True)
    if metadata.get("end_reason") != "normal_exit" or metadata.get("returncode") != 0 or sender.returncode != 0:
        raise RuntimeError("SCM_RIGHTS 真实采集失败，拒绝分析不完整日志")
    metadata["raw_bytes"] = sum(path.stat().st_size for path in (run_dir / "raw").glob("trace.log*"))
    result = analyze_run(run_dir, policy_path)
    result["workload"] = {"kind": "external_scm_rights", "sender_pid": sender.pid, "sender_returncode": sender.returncode, "sender_stdout": sender_output, "sender_stderr": sender_error, "sender_traced": True, "raw_bytes": metadata["raw_bytes"]}
    (run_dir / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"run_dir": str(run_dir), "result": result, "collector": metadata}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=PROJECT / "runs" / "advanced-workloads")
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--loops", type=int, default=100)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--duration-seconds", type=int, default=0, help="大于零时改为持续运行模式")
    parser.add_argument("--pause-us", type=int, default=0, help="持续模式每轮线程休眠微秒数")
    parser.add_argument("--skip-external-scm", action="store_true", help="规模/长稳实验只运行服务链")
    parser.add_argument("--collector-timeout", type=int, default=0, help="采集超时秒数；0 表示按规模自动计算")
    parser.add_argument("--require-min-events", type=int, default=0, help="不足该事件数则验收失败")
    parser.add_argument("--require-min-processes", type=int, default=0, help="不足该进程规模则验收失败")
    parser.add_argument("--require-min-duration", type=int, default=0, help="持续模式目标秒数不足则验收失败")
    args = parser.parse_args()
    if platform.system() != "Linux" or shutil.which("strace") is None:
        print("需要 Linux 和 PATH 中的 strace；未伪造复杂工作负载结果。", file=sys.stderr)
        return 77
    args.out = args.out.resolve()
    args.out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="tracechain-fd-advanced-build-") as build_raw:
        workload, helper = compile_workload(Path(build_raw))
        rows: list[dict[str, object]] = []
        for _ in range(args.repeat):
            rows.append(run_service(
                workload, helper, args.out, args.threads, args.loops,
                args.duration_seconds, args.pause_us, args.collector_timeout,
            ))
        if not args.skip_external_scm:
            rows.append(run_external_scm(workload, helper, args.out))
    summary = {
        "schema_version": "1.0", "created_utc": datetime.now(timezone.utc).isoformat(),
        "threads": args.threads, "loops": args.loops,
        "duration_seconds": args.duration_seconds, "pause_us": args.pause_us,
        "service_repeats": args.repeat,
        "runs": [{
            "run_dir": row["run_dir"], "kind": row["result"].get("workload", {}).get("kind"),
            "policy_decision": row["result"]["policy_decision"], "coverage_status": row["result"]["coverage_status"],
            "event_count": row["result"]["event_count"], "process_count": row["result"].get("process_count", 0),
            "thread_clone_events": row["result"].get("thread_clone_events", 0),
            "analysis_ms": row["result"]["analysis_ms"],
            "analysis_events_per_second": round(
                row["result"]["event_count"] / (row["result"]["analysis_ms"] / 1000), 3
            ) if row["result"]["analysis_ms"] else None,
            "analysis_max_rss_kb": row["result"].get("analysis_max_rss_kb", 0),
            "analysis_rss_delta_kb": row["result"].get("analysis_rss_delta_kb", 0),
            "raw_bytes": row["result"].get("workload", {}).get("raw_bytes"),
            "collection_ms": row["result"].get("workload", {}).get("collection_ms"),
            "collection_events_per_second": round(
                row["result"]["event_count"] / (row["result"].get("workload", {}).get("collection_ms") / 1000), 3
            ) if row["result"].get("workload", {}).get("collection_ms") else None,
            "incremental_checkpoint": row["result"].get("incremental_checkpoint"),
            "issues": len(row["result"].get("issues", [])),
        } for row in rows],
    }
    service_rows = [row for row in summary["runs"] if row["kind"] == "service_chain"]
    summary["stability"] = {
        "service_runs": len(service_rows),
        "same_policy_decision": len({row["policy_decision"] for row in service_rows}) <= 1,
        "same_coverage_status": len({row["coverage_status"] for row in service_rows}) <= 1,
        "stable_rate": 1.0 if service_rows and len({(row["policy_decision"], row["coverage_status"]) for row in service_rows}) == 1 else 0.0,
    }
    summary["scale"] = {
        "max_process_count": max((row["process_count"] for row in summary["runs"]), default=0),
        "max_event_count": max((row["event_count"] for row in summary["runs"]), default=0),
        "max_raw_bytes": max((row["raw_bytes"] or 0 for row in summary["runs"]), default=0),
        "max_analysis_ms": max((row["analysis_ms"] for row in summary["runs"]), default=0),
        "max_analysis_rss_kb": max((row["analysis_max_rss_kb"] for row in summary["runs"]), default=0),
        "max_collection_ms": max((row["collection_ms"] or 0 for row in summary["runs"]), default=0),
        "max_checkpoint_bytes": max(((row["incremental_checkpoint"] or {}).get("checkpoint_bytes", 0) for row in summary["runs"]), default=0),
        "max_checkpoint_create_ms": max(((row["incremental_checkpoint"] or {}).get("checkpoint_create_ms", 0) for row in summary["runs"]), default=0),
        "max_checkpoint_restore_ms": max(((row["incremental_checkpoint"] or {}).get("checkpoint_restore_ms", 0) for row in summary["runs"]), default=0),
    }
    checks = {
        "event_target": summary["scale"]["max_event_count"] >= args.require_min_events,
        "process_target": summary["scale"]["max_process_count"] >= args.require_min_processes,
        "duration_target": args.duration_seconds >= args.require_min_duration,
        "coverage_complete": bool(service_rows) and all(row["coverage_status"] == "within_declared_scope" for row in service_rows),
        "checkpoint_consistent": bool(service_rows) and all((row["incremental_checkpoint"] or {}).get("consistent") for row in service_rows),
    }
    summary["acceptance"] = {
        "requirements": {
            "min_events": args.require_min_events,
            "min_processes": args.require_min_processes,
            "min_duration_seconds": args.require_min_duration,
        },
        "checks": checks,
        "passed": all(checks.values()),
    }
    (args.out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"复杂工作负载完成：{len(rows)} 个真实运行，汇总：{args.out / 'summary.json'}")
    return 0 if summary["acceptance"]["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
