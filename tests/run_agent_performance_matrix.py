#!/usr/bin/env python3
"""无监测/eBPF/strace/eBPF+完整分析四组连续性能实验。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import html
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time
from typing import Any

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from tracechain_agent.adapters import load_run_events
from tracechain_agent.analyzer import analyze_agent_events
from tracechain_agent.experiment_stats import describe, paired_percent_overheads
from tracechain_agent.policy import load_agent_policy
from tracechain_agent.report import write_agent_html
from tracechain_fd.collector import collect
from tracechain_fd.ebpf import _validate_ebpf_stats, ebpf_capabilities, probe_ebpf_collector


MODES = ("baseline", "ebpf", "strace", "ebpf_full")
SCHEMA = "tracechain-agent-performance-matrix-1.0"
WORKLOAD_ITERATIONS = 3
WORKLOAD_CASE = "multi"


def _write_json(path: Path, value: object) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def _workload(run_dir: Path, root: Path) -> tuple[list[str], dict[str, str]]:
    semantic = run_dir / "semantic-events.jsonl"
    command = [
        sys.executable, "-m", "tracechain_agent.launcher", "--",
        sys.executable, str(PROJECT / "tests" / "agent_overhead_workload.py"),
        "--case", WORKLOAD_CASE, "--iterations", str(WORKLOAD_ITERATIONS),
        "--root", str(root),
    ]
    environment = {
        **os.environ, "PYTHONPATH": str(PROJECT), "PYTHONDONTWRITEBYTECODE": "1",
        "TRACECHAIN_AGENT_LOG": str(semantic), "TRACECHAIN_AGENT_ID": "coder",
        "TRACECHAIN_SESSION_ID": "performance-matrix", "TRACECHAIN_WORKSPACE": str(root / "workspace"),
    }
    return command, environment


def _worker(mode: str, run_dir: Path, root: Path, policy_path: Path) -> int:
    run_dir.mkdir(parents=True, exist_ok=False)
    command, environment = _workload(run_dir, root)
    started_ns = time.monotonic_ns()
    if mode == "baseline":
        completed = subprocess.run(command, cwd=PROJECT, env=environment, text=True, capture_output=True, check=False)
        metadata: dict[str, Any] = {"returncode": completed.returncode, "raw_bytes": 0, "collector_backend": "none"}
    else:
        backend = "strace" if mode == "strace" else "ebpf"
        metadata = collect(
            command, run_dir, timeout=120, split_by_pid=True, stack_traces=False,
            working_directory=PROJECT, profile="agent", backend=backend, environment=environment,
        )
    collection_complete_ns = time.monotonic_ns()
    detection_latency_ms: float | None = None
    alert_count: int | None = None
    if mode == "ebpf_full" and metadata.get("returncode") == 0:
        events, issues = load_run_events(run_dir)
        result = analyze_agent_events(events, load_agent_policy(policy_path), issues)
        result["run_id"] = run_dir.name
        result["collection"] = {"backend": "ebpf", "raw_bytes": metadata.get("raw_bytes")}
        _write_json(run_dir / "agent-result.json", result)
        write_agent_html(result, run_dir / "agent-report.html")
        analysis_complete_ns = time.monotonic_ns()
        alerts = result.get("alerts") if isinstance(result.get("alerts"), list) else []
        alert_count = len(alerts)
        trigger_times = [int(item.get("timestamp_ns")) for item in alerts if isinstance(item, dict) and item.get("timestamp_ns") is not None]
        if trigger_times and analysis_complete_ns >= max(trigger_times):
            detection_latency_ms = (analysis_complete_ns - max(trigger_times)) / 1_000_000
    stats: dict[str, Any] = {}
    if mode in {"ebpf", "ebpf_full"}:
        stats_path = run_dir / "raw" / "ebpf-stats.json"
        stats = json.loads(stats_path.read_text(encoding="utf-8")) if stats_path.is_file() else {}
    event_count = int(stats.get("events") or 0) if stats else (
        sum(1 for path in (run_dir / "raw").glob("trace.log*") for line in path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip())
        if mode == "strace" else 0
    )
    lost_events = int(stats.get("lost_events") or 0) if stats else None
    loss_rate = (
        float(lost_events) / float(event_count + lost_events)
        if lost_events is not None and event_count + lost_events > 0 else (0.0 if lost_events == 0 and event_count > 0 else None)
    )
    worker = {
        "schema_version": "tracechain-performance-worker-1.0", "mode": mode,
        "returncode": metadata.get("returncode"), "functional": metadata.get("returncode") == 0,
        "collector_backend": metadata.get("collector_backend"),
        "raw_bytes": int(metadata.get("raw_bytes") or 0),
        "target_runtime_ms": float(stats.get("target_runtime_ms") or ((collection_complete_ns - started_ns) / 1_000_000)),
        "lost_events": lost_events, "event_count": event_count,
        "event_loss_rate": loss_rate,
        "ebpf_stats_complete": _validate_ebpf_stats(stats) if stats else None,
        "detection_latency_ms": detection_latency_ms, "alert_count": alert_count,
    }
    _write_json(run_dir / "worker.json", worker)
    return 0 if worker["functional"] and (mode != "ebpf_full" or (alert_count or 0) > 0) else 1


def _time_metrics(path: Path) -> dict[str, float]:
    # GNU time prepends a diagnostic line when the child exits nonzero.  The
    # final tab-separated line is still the actual measurement and exit code.
    lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    values = lines[-1].split("\t") if lines else []
    if len(values) != 5:
        raise ValueError(f"GNU time 输出字段数错误：{path}")
    return {
        "wall_ms": float(values[0]) * 1000.0, "user_cpu_s": float(values[1]),
        "system_cpu_s": float(values[2]), "max_rss_kb": float(values[3]),
        "time_exit_code": float(values[4]),
    }


def _run_sample(time_binary: str, script: Path, mode: str, run_dir: Path, root: Path, policy: Path) -> dict[str, Any]:
    run_dir.parent.mkdir(parents=True, exist_ok=True)
    metrics_path = run_dir.parent / f"{run_dir.name}-time.tsv"
    command = [
        time_binary, "-f", "%e\t%U\t%S\t%M\t%x", "-o", str(metrics_path),
        sys.executable, str(script), "--worker", mode, "--worker-dir", str(run_dir),
        "--worker-root", str(root), "--worker-policy", str(policy),
    ]
    wall_started_ns = time.monotonic_ns()
    completed = subprocess.run(command, cwd=PROJECT, text=True, capture_output=True, check=False)
    monotonic_wall_ms = (time.monotonic_ns() - wall_started_ns) / 1_000_000
    worker_path = run_dir / "worker.json"
    worker = json.loads(worker_path.read_text(encoding="utf-8")) if worker_path.is_file() else {}
    gnu_time = _time_metrics(metrics_path)
    gnu_wall_ms = gnu_time.pop("wall_ms")
    disagreement = abs(gnu_wall_ms - monotonic_wall_ms)
    return {
        **worker, **gnu_time,
        "wall_ms": monotonic_wall_ms,
        "gnu_time_wall_ms": gnu_wall_ms,
        "time_source_disagreement_ms": disagreement,
        "time_source_issue": gnu_wall_ms <= 0 or disagreement > max(500.0, monotonic_wall_ms * 0.2),
        "driver_returncode": completed.returncode,
        "driver_stderr": completed.stderr[-4000:],
    }


def _policy(root: Path) -> dict[str, Any]:
    return {
        "schema_version": "2.0", "policy_id": "performance-matrix-multi-agent",
        "protected_resources": [], "competition_window_ms": 1000,
        "agents": [{"id": agent_id, "workspace": str(root / "workspace"), "allow_shell": False,
                    "allowed_network": ["127.0.0.1:18080"], "allow_resources": [],
                    "write_paths": [str(root / "workspace" / "**"), "/dev/null"]}
                   for agent_id in ("coder", "reviewer")],
    }


def _report(summary: dict[str, Any], path: Path) -> None:
    target_overheads = summary.get("paired_target_runtime_overhead_percent") or {}
    wall_overheads = summary.get("paired_end_to_end_wall_overhead_percent") or {}
    rows = "".join(
        f"<tr><td>{mode}</td><td>{data.get('wall_ms', {}).get('median', '—')}</td>"
        f"<td>{target_overheads.get(mode, {}).get('median', '—')}</td>"
        f"<td>{wall_overheads.get(mode, {}).get('median', '—')}</td>"
        f"<td>{data.get('max_rss_kb', {}).get('median', '—')}</td>"
        f"<td>{data.get('user_cpu_s', {}).get('median', '—')}</td></tr>"
        for mode, data in (summary.get("distributions") or {}).items()
    )
    claim = summary.get("performance_claim") or {}
    confidence = "是" if claim.get("can_claim_stable_under_5_percent") else "否／证据不足"
    path.write_text(f"""<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>TraceChain-Agent 四组性能矩阵</title><style>body{{background:#07121e;color:#e8f8ff;font:15px/1.6 system-ui;margin:0}}main{{max-width:1100px;margin:auto;padding:40px}}table{{width:100%;border-collapse:collapse;background:#0c2030}}td,th{{padding:10px;border-bottom:1px solid #24465a;text-align:left}}</style><main><p>TRACECHAIN-AGENT / PERFORMANCE MATRIX</p><h1>四组性能对照实验</h1><h2>{html.escape(str(summary.get('status')))}</h2><p>95% 区间支持稳定低于 5%：{confidence}</p><table><tr><th>模式</th><th>墙钟中位数 ms</th><th>目标运行开销中位数 %</th><th>端到端墙钟开销中位数 %</th><th>最大 RSS 中位数 KB</th><th>用户 CPU 中位数 s</th></tr>{rows}</table><p>目标运行开销只计目标释放到退出；端到端墙钟包含采集器启动、卸载与分析。5% 门禁采用目标运行开销中位数。异常值按 Tukey 规则标注但不从主统计静默删除；区间为确定性 bootstrap 95% CI。</p></main></html>""", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeat", type=int, default=30)
    parser.add_argument("--out", type=Path, default=Path("runs/agent-performance-matrix"))
    parser.add_argument("--worker", choices=MODES)
    parser.add_argument("--worker-dir", type=Path)
    parser.add_argument("--worker-root", type=Path)
    parser.add_argument("--worker-policy", type=Path)
    args = parser.parse_args()
    if args.worker:
        if not args.worker_dir or not args.worker_root or not args.worker_policy:
            return 2
        return _worker(args.worker, args.worker_dir, args.worker_root, args.worker_policy)
    output = args.out.resolve()
    if output.exists() and any(output.iterdir()):
        print(f"拒绝复用非空实验目录：{output}", file=sys.stderr); return 2
    output.mkdir(parents=True, exist_ok=True)
    capability = ebpf_capabilities(PROJECT)
    time_binary = shutil.which("time")
    checks = {
        "linux_runtime": platform.system() == "Linux", "repeat_at_least_15": args.repeat >= 15,
        "gnu_time_available": bool(time_binary), "strace_available": shutil.which("strace") is not None,
        "ebpf_capability_available": bool((capability.get("collector") or {}).get("available")),
    }
    blockers = [str(item) for item in (capability.get("collector") or {}).get("reasons", [])]
    summary: dict[str, Any] = {
        "schema_version": SCHEMA, "created_utc": datetime.now(timezone.utc).isoformat(),
        "status": "PRECHECK", "preflight_checks": checks, "capabilities": capability,
        "blockers": blockers, "required_samples_per_mode": args.repeat, "samples": [],
    }
    if not all(checks.values()):
        summary["status"] = "BLOCKED_PREREQUISITE"
        _write_json(output / "summary.json", summary); _report(summary, output / "report.html")
        print(f"四组性能实验=BLOCKED_PREREQUISITE；报告={output / 'report.html'}")
        return 77
    probe = probe_ebpf_collector(PROJECT)
    summary["runtime_probe"] = probe
    if probe.get("available") is not True:
        summary["status"] = "BLOCKED_RUNTIME_CAPABILITY"; summary["blockers"] = probe.get("reasons") or []
        _write_json(output / "summary.json", summary); _report(summary, output / "report.html")
        return 77
    root = output / "controlled-workspace"
    (root / "workspace").mkdir(parents=True)
    policy = output / "policy.json"; _write_json(policy, _policy(root))
    script = Path(__file__).resolve()
    samples_path = output / "samples.jsonl"
    # 每种模式各预热一次，预热证据保留但不进入统计。
    for mode in MODES:
        warmup = _run_sample(str(time_binary), script, mode, output / "warmup" / mode, root, policy)
        if warmup.get("driver_returncode") != 0 or warmup.get("functional") is not True:
            summary.update({
                "status": "FAIL", "blockers": [f"{mode} 预热失败，正式样本未启动"],
                "warmup_failure": warmup,
            })
            _write_json(output / "summary.json", summary); _report(summary, output / "report.html")
            return 1
    with samples_path.open("w", encoding="utf-8") as ledger:
        for round_index in range(args.repeat):
            order = tuple(MODES[(round_index + offset) % len(MODES)] for offset in range(len(MODES)))
            for position, mode in enumerate(order):
                sample = _run_sample(str(time_binary), script, mode, output / "samples" / f"round-{round_index + 1:03d}-{mode}", root, policy)
                sample.update({"round": round_index + 1, "order_position": position + 1, "execution_order": list(order)})
                summary["samples"].append(sample)
                ledger.write(json.dumps(sample, ensure_ascii=False, separators=(",", ":")) + "\n"); ledger.flush()
                if sample.get("driver_returncode") != 0 or sample.get("functional") is not True:
                    summary.update({
                        "status": "FAIL",
                        "blockers": [f"第 {round_index + 1} 轮 {mode} 实验执行失败，保留原始样本并停止"],
                        "failed_sample": sample,
                    })
                    _write_json(output / "summary.json", summary)
                    _report(summary, output / "report.html")
                    return 1
    distributions: dict[str, Any] = {}
    for mode in MODES:
        rows = [item for item in summary["samples"] if item["mode"] == mode]
        distributions[mode] = {
            metric: describe(float(item[metric]) for item in rows)
            for metric in ("wall_ms", "user_cpu_s", "system_cpu_s", "max_rss_kb", "target_runtime_ms", "raw_bytes", "event_count")
        }
        latencies = [float(item["detection_latency_ms"]) for item in rows if item.get("detection_latency_ms") is not None]
        distributions[mode]["detection_latency_ms"] = describe(latencies) if latencies else None
        loss_rates = [float(item["event_loss_rate"]) for item in rows if item.get("event_loss_rate") is not None]
        distributions[mode]["event_loss_rate"] = describe(loss_rates) if loss_rates else None
    baseline = [item for item in summary["samples"] if item["mode"] == "baseline"]
    overheads: dict[str, Any] = {}
    wall_overheads: dict[str, Any] = {}
    for mode in MODES[1:]:
        measured = [item for item in summary["samples"] if item["mode"] == mode]
        paired = paired_percent_overheads(
            [float(item["target_runtime_ms"]) for item in baseline],
            [float(item["target_runtime_ms"]) for item in measured],
        )
        overheads[mode] = describe(paired)
        wall_overheads[mode] = describe(paired_percent_overheads(
            [float(item["wall_ms"]) for item in baseline],
            [float(item["wall_ms"]) for item in measured],
        ))
    complete = all(
        item.get("functional") is True and item.get("driver_returncode") == 0
        and float(item.get("wall_ms") or 0) > 0
        and (item["mode"] not in {"ebpf", "ebpf_full"} or item.get("ebpf_stats_complete") is True)
        and (item["mode"] != "ebpf_full" or item.get("detection_latency_ms") is not None)
        for item in summary["samples"]
    )
    lost = sum(int(item.get("lost_events") or 0) for item in summary["samples"] if item["mode"] in {"ebpf", "ebpf_full"})
    time_source_issues = [
        {"round": item["round"], "mode": item["mode"],
         "gnu_time_wall_ms": item["gnu_time_wall_ms"], "monotonic_wall_ms": item["wall_ms"]}
        for item in summary["samples"] if item.get("time_source_issue")
    ]
    ebpf_median = float(overheads["ebpf"]["median"])
    ebpf_ci_upper = float(overheads["ebpf"]["median_bootstrap_95_ci"][1])
    checks = {
        "all_samples_functional_and_complete": complete,
        "zero_lost_events": lost == 0,
        "ebpf_median_overhead_at_most_5_percent": ebpf_median <= 5.0,
    }
    status = "PASS" if all(checks.values()) else "FAIL"
    failure_reasons = []
    if not complete:
        failure_reasons.append("样本功能、采集完整性或检测延迟存在缺口")
    if lost:
        failure_reasons.append(f"eBPF 丢失事件 {lost} 条")
    if ebpf_median > 5.0:
        failure_reasons.append(f"eBPF 配对中位开销 {ebpf_median:.3f}% 超过 5% 门槛")
    summary.update({
        "status": status, "checks": checks, "blockers": failure_reasons,
        "distributions": distributions, "paired_target_runtime_overhead_percent": overheads,
        "paired_end_to_end_wall_overhead_percent": wall_overheads,
        "time_source_issues": time_source_issues,
        "performance_claim": {
            "target_median_gate_passed": ebpf_median <= 5.0,
            "target_median_ci_upper_percent": ebpf_ci_upper,
            "can_claim_stable_under_5_percent": complete and lost == 0 and ebpf_ci_upper <= 5.0,
            "scope": "当前受控工作负载和 Linux 运行环境；不外推到其他机器",
        },
        "metrics": {"lost_events": lost, "valid_samples": len(summary["samples"]), "expected_samples": args.repeat * len(MODES)},
        "method": {"warmup_excluded": True, "order": "balanced_rotating", "outliers_removed": False,
                   "confidence_interval": "deterministic bootstrap 95%", "minimum_repeats": 15,
                   "target_runtime_scope": "eBPF: target release to child exit; baseline: subprocess invocation to exit; collector setup excluded only for eBPF",
                   "end_to_end_scope": "outer monotonic wall clock includes collector startup, teardown, and analysis in ebpf_full; raw GNU time wall retained for clock diagnostics",
                   "workload": f"proj32 concurrent coder/reviewer plus controlled shell x {WORKLOAD_ITERATIONS} per sample",
                   "resource_measurement": "GNU time process-and-children user/system CPU and max RSS",
                   "detection_latency": "trigger kernel event monotonic timestamp to analysis artifact completion"},
    })
    _write_json(output / "summary.json", summary); _report(summary, output / "report.html")
    print(f"四组性能实验={status}；报告={output / 'report.html'}")
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        print(f"四组性能实验失败：{exc}", file=sys.stderr)
        raise SystemExit(2)
