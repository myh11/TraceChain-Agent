#!/usr/bin/env python3
"""真实在线长稳：strace 采集期间持续增量分析、落检查点并记录抖动。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))
sys.path.insert(0, str(PROJECT / "tests"))

from run_complex_workload import analyze_run, compile_workload, make_policy
from tracechain_fd.report import write_html
from tracechain_fd.streaming import IncrementalRun


def percentile(values: list[float], fraction: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[max(0, math.ceil(len(ordered) * fraction) - 1)]


def current_rss_kb() -> int:
    try:
        for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=PROJECT / "runs" / "live-soak")
    parser.add_argument("--duration-seconds", type=int, default=1800)
    parser.add_argument("--threads", type=int, default=8)
    parser.add_argument("--pause-us", type=int, default=100000)
    parser.add_argument("--poll-seconds", type=float, default=0.7)
    parser.add_argument("--min-events", type=int, default=0)
    parser.add_argument("--min-processes", type=int, default=0)
    args = parser.parse_args()
    if platform.system() != "Linux" or shutil.which("strace") is None:
        print("需要 Linux 和 strace；未伪造在线长稳结果。", file=sys.stderr)
        return 77
    if args.duration_seconds < 1 or args.threads < 1 or args.pause_us < 0 or args.poll_seconds <= 0:
        parser.error("持续时间、线程数和轮询间隔必须有效")

    output = args.out.resolve()
    run_dir = output / f"live-soak-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ%f')[:-3]}"
    data_dir = run_dir / "data"
    raw_dir = run_dir / "raw"
    data_dir.mkdir(parents=True)
    raw_dir.mkdir()
    resources = [data_dir / "soak_secret_a.txt", data_dir / "soak_secret_b.txt"]
    for index, path in enumerate(resources):
        path.write_text(f"FAKE_LIVE_SOAK_RESOURCE_{index}\n", encoding="utf-8")

    with tempfile.TemporaryDirectory(prefix="tracechain-fd-live-soak-build-") as build_raw:
        workload, helper = compile_workload(Path(build_raw))
        policy_path = make_policy(run_dir, helper, resources)
        command = [
            shutil.which("strace") or "strace", "-ff", "-ttt", "-T", "-v", "-s", "4096", "-yy",
            "-o", str(raw_dir / "trace.log"), "--", str(workload), "service_chain_soak",
            str(resources[0]), str(resources[1]), str(helper), str(args.threads),
            str(args.duration_seconds), str(args.pause_us),
        ]
        stream = IncrementalRun(run_dir)
        samples: list[dict[str, object]] = []
        disk_before = shutil.disk_usage(output).free
        rss_before = current_rss_kb()
        started_wall = datetime.now(timezone.utc).isoformat()
        started = time.monotonic()
        process = subprocess.Popen(
            command, cwd=run_dir, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, close_fds=True,
        )
        while process.poll() is None:
            cycle_started = time.monotonic()
            live = stream.poll()
            samples.append({
                "elapsed_seconds": round(cycle_started - started, 3),
                "event_count": live["event_count"], "raw_bytes": live["raw_bytes"],
                "retained_evidence_event_count": live["retained_evidence_event_count"],
                "max_causal_evidence_per_slot": live["max_causal_evidence_per_slot"],
                "omitted_causal_event_count": live["omitted_causal_event_count"],
                "process_count": live["process_count"], "policy_decision": live["policy_decision"],
                "bytes_this_poll": live["bytes_this_poll"], "poll_ms": live["poll_ms"],
                "checkpoint_written": live["checkpoint_written"],
                "checkpoint_write_ms": live["checkpoint_write_ms"],
                "checkpoint_bytes": live.get("checkpoint_bytes", 0),
                "checkpoint_status": live["checkpoint_status"],
                "rss_kb": current_rss_kb(),
            })
            remaining = args.poll_seconds - (time.monotonic() - cycle_started)
            if remaining > 0:
                time.sleep(remaining)
        stdout, stderr = process.communicate(timeout=30)
        final_stream = stream.poll(final=True)
        elapsed = time.monotonic() - started
        disk_after = shutil.disk_usage(output).free

        result = analyze_run(run_dir, policy_path)
        checkpoint_writes = [float(item["checkpoint_write_ms"]) for item in samples if item["checkpoint_written"]]
        poll_times = [float(item["poll_ms"]) for item in samples]
        rss_values = [int(item["rss_kb"]) for item in samples]
        raw_bytes = sum(path.stat().st_size for path in raw_dir.glob("trace.log*"))
        metrics = {
            "target_duration_seconds": args.duration_seconds,
            "observed_elapsed_seconds": round(elapsed, 3),
            "threads": args.threads, "pause_us": args.pause_us,
            "sample_count": len(samples),
            "event_count": result["event_count"], "raw_bytes": raw_bytes,
            "events_per_second": round(result["event_count"] / elapsed, 3),
            "retained_evidence_event_count": {
                "final": int(final_stream["retained_evidence_event_count"]),
                "max_sampled": max((int(item["retained_evidence_event_count"]) for item in samples), default=0),
            },
            "causal_proof_compaction": {
                "max_retained_events_per_slot": max(
                    [int(final_stream["max_causal_evidence_per_slot"]), *(
                        int(item["max_causal_evidence_per_slot"]) for item in samples
                    )]
                ),
                "final_omitted_event_count": int(final_stream["omitted_causal_event_count"]),
                "max_sampled_omitted_event_count": max(
                    (int(item["omitted_causal_event_count"]) for item in samples), default=0
                ),
            },
            "checkpoint_write_count": len(checkpoint_writes),
            "checkpoint_write_ms": {
                "median": round(statistics.median(checkpoint_writes), 3) if checkpoint_writes else 0,
                "p95": round(percentile(checkpoint_writes, 0.95), 3),
                "max": round(max(checkpoint_writes), 3) if checkpoint_writes else 0,
            },
            "poll_ms": {
                "median": round(statistics.median(poll_times), 3) if poll_times else 0,
                "p95": round(percentile(poll_times, 0.95), 3),
                "max": round(max(poll_times), 3) if poll_times else 0,
            },
            "rss_kb": {
                "before": rss_before, "final": current_rss_kb(),
                "max_sampled": max(rss_values, default=rss_before),
                "growth": max(0, max(rss_values, default=rss_before) - rss_before),
            },
            "disk_bytes_consumed": max(0, disk_before - disk_after),
            "collector_returncode": process.returncode,
            "collector_stdout": stdout, "collector_stderr": stderr,
            "live_final": final_stream,
            "offline_analysis_ms": result["analysis_ms"],
        }
        consistent = (
            final_stream["policy_decision"] == result["policy_decision"]
            and final_stream["finding_count"] == len(result.get("findings") or [])
            and final_stream["event_count"] == result["event_count"]
        )
        checks = {
            "collector_success": process.returncode == 0,
            "duration_target": elapsed >= args.duration_seconds,
            "event_target": int(result["event_count"]) >= args.min_events,
            "process_target": int(result["process_count"]) >= args.min_processes,
            "coverage_complete": result["coverage_status"] == "within_declared_scope",
            "no_analysis_issues": not result.get("issues"),
            "checkpoint_written": bool(checkpoint_writes),
            "no_checkpoint_failure": all(item["checkpoint_status"] not in {"save_failed", "fallback"} for item in samples),
            "live_offline_consistent": consistent,
        }
        acceptance = {
            "schema_version": "1.0", "created_utc": datetime.now(timezone.utc).isoformat(),
            "started_utc": started_wall,
            "requirements": {
                "duration_seconds": args.duration_seconds,
                "min_events": args.min_events, "min_processes": args.min_processes,
            },
            "checks": checks, "passed": all(checks.values()),
        }
        result["workload"] = {"kind": "live_soak", **metrics}
        result["live_soak_acceptance"] = acceptance
        (run_dir / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        write_html(result, run_dir / "report.html")
        (run_dir / "soak_metrics.json").write_text(json.dumps({"metrics": metrics, "samples": samples}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        (run_dir / "acceptance.json").write_text(json.dumps(acceptance, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    output.mkdir(parents=True, exist_ok=True)
    summary = {
        "schema_version": "1.0", "created_utc": datetime.now(timezone.utc).isoformat(),
        "run_dir": str(run_dir), "result": result["policy_decision"],
        "event_count": result["event_count"], "process_count": result["process_count"],
        "coverage_status": result["coverage_status"], "metrics": metrics,
        "acceptance": acceptance,
    }
    (output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"在线长稳完成：{result['event_count']} 个事件；验收={'通过' if acceptance['passed'] else '失败'}；{run_dir}")
    return 0 if acceptance["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
