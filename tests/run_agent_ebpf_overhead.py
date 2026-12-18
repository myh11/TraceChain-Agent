#!/usr/bin/env python3
"""配对测量 proj32 eBPF Agent 采集开销；能力不足时明确输出 BLOCKED。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import html
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import time
from typing import Any

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from tracechain_fd.collector import collect
from tracechain_fd.ebpf import _validate_ebpf_stats, ebpf_capabilities, probe_ebpf_collector


def workload(log: Path, iterations: int) -> tuple[list[str], dict[str, str]]:
    command = [
        sys.executable, "-m", "tracechain_agent.launcher", "--",
        sys.executable, str(PROJECT / "tests" / "agent_overhead_workload.py"),
        "--iterations", str(iterations),
    ]
    environment = {
        **os.environ,
        "PYTHONPATH": str(PROJECT),
        "PYTHONDONTWRITEBYTECODE": "1",
        "TRACECHAIN_AGENT_LOG": str(log),
        "TRACECHAIN_AGENT_ID": "orchestrator",
        "TRACECHAIN_SESSION_ID": "agent-overhead",
        "TRACECHAIN_WORKSPACE": "/tmp/tracechain-agent-lab",
    }
    return command, environment


def percentile95(values: list[float]) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, max(0, int(len(ordered) * .95) - 1))]


def write_report(value: dict[str, Any], destination: Path) -> None:
    metrics = value.get("metrics") or {}
    blockers = "".join(f"<li>{html.escape(str(item))}</li>" for item in value.get("blockers") or []) or "<li>无运行阻断</li>"
    destination.write_text(f"""<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>TraceChain-Agent eBPF 开销门禁</title><style>
body{{margin:0;background:#07111f;color:#ddecff;font:14px/1.6 system-ui,"Microsoft YaHei"}}main{{max-width:980px;margin:auto;padding:40px 22px}}.grid{{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}}article{{padding:16px;border:1px solid #21415f;border-radius:12px;background:#0d1d31}}strong{{display:block;font-size:24px}}.status{{color:#ffd166}}code{{color:#63e9d4}}@media(max-width:700px){{.grid{{grid-template-columns:1fr 1fr}}}}
</style><main><p>PROJ32 / PAIRED RUNTIME GATE</p><h1>eBPF 采集性能开销门禁</h1><h2 class='status'>{html.escape(str(value['status']))}</h2><div class='grid'>
<article>基线中位数<strong>{metrics.get('baseline_median_ms','—')} ms</strong></article><article>eBPF 中位数<strong>{metrics.get('ebpf_median_ms','—')} ms</strong></article><article>中位运行时开销<strong>{metrics.get('median_overhead_percent','—')}%</strong></article><article>丢失事件<strong>{metrics.get('lost_events','—')}</strong></article><article>完整账本<strong>{metrics.get('complete_samples',0)} / {metrics.get('required_samples','—')}</strong></article><article>功能保持<strong>{metrics.get('functional_samples',0)} / {metrics.get('required_samples','—')}</strong></article></div>
<h2>真实能力阻断</h2><ul>{blockers}</ul><p>阈值：AB/BA 交错实验的配对中位性能损耗不大于 <code>5%</code> 且丢失事件为 0。独立中位数比与 P95 同时披露，不把负值解释为加速。仅构建成功不能替代加载、附加与工作负载运行证据。</p></main></html>""", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeat", type=int, default=7)
    parser.add_argument("--workload-iterations", type=int, default=3)
    parser.add_argument("--out", type=Path, default=Path("runs/agent-ebpf-overhead"))
    args = parser.parse_args()
    if platform.system() != "Linux" or args.repeat < 7 or args.workload_iterations < 1:
        print("必须在 Linux 上执行，repeat 至少为 7，workload-iterations 至少为 1。", file=sys.stderr)
        return 2
    output = args.out.resolve(); output.mkdir(parents=True, exist_ok=True)
    capability = ebpf_capabilities()
    probe = probe_ebpf_collector()
    blockers = list(probe.get("reasons") or capability.get("collector", {}).get("reasons") or [])
    baseline: list[float] = []
    monitored: list[float] = []
    monitored_total: list[float] = []
    lost_events = 0
    complete_samples = 0
    functional_samples = 0
    samples: list[dict[str, Any]] = []
    if probe.get("available") is True:
        # 先让 Python 导入、动态链接器、页缓存和 BPF JIT 进入稳态；预热不计入样本。
        warm_command, warm_environment = workload(output / "warmup-baseline.jsonl", 1)
        warm_baseline = subprocess.run(
            warm_command, cwd=PROJECT, env=warm_environment,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
        )
        if warm_baseline.returncode:
            raise RuntimeError(f"基线预热失败：{warm_baseline.stderr[-500:]}")
        warm_dir = output / "warmup-ebpf"
        warm_command, warm_environment = workload(warm_dir / "semantic-events.jsonl", 1)
        warm_metadata = collect(
            warm_command, warm_dir, timeout=60, split_by_pid=True, stack_traces=False,
            working_directory=PROJECT, profile="agent", backend="ebpf", environment=warm_environment,
        )
        if warm_metadata.get("returncode") != 0:
            raise RuntimeError("eBPF 预热工作负载失败")

        def run_baseline(index: int) -> float:
            command, environment = workload(
                output / f"baseline-{index}.jsonl", args.workload_iterations,
            )
            started = time.perf_counter_ns()
            completed = subprocess.run(
                command, cwd=PROJECT, env=environment,
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
            )
            elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
            if completed.returncode:
                raise RuntimeError(f"基线工作负载失败：{completed.stderr[-500:]}")
            return elapsed_ms

        def run_monitored(index: int) -> tuple[float, float, dict[str, Any], dict[str, Any]]:
            run_dir = output / f"ebpf-{index}"
            command, environment = workload(
                run_dir / "semantic-events.jsonl", args.workload_iterations,
            )
            started = time.perf_counter_ns()
            metadata = collect(
                command, run_dir, timeout=90, split_by_pid=True, stack_traces=False,
                working_directory=PROJECT, profile="agent", backend="ebpf", environment=environment,
            )
            total_ms = (time.perf_counter_ns() - started) / 1_000_000
            stats_path = run_dir / "raw" / "ebpf-stats.json"
            stats = json.loads(stats_path.read_text(encoding="utf-8")) if stats_path.is_file() else {}
            target_ms = float(stats.get("target_runtime_ms") or 0)
            if target_ms <= 0:
                raise RuntimeError("eBPF 统计缺少有效 target_runtime_ms，禁止用总启动耗时冒充运行开销")
            return target_ms, total_ms, metadata, stats

        for index in range(args.repeat):
            # 交错 AB/BA 顺序，避免持续升温或后台负载单向偏置某一后端。
            if index % 2 == 0:
                baseline_ms = run_baseline(index)
                monitored_ms, monitored_total_ms, metadata, stats = run_monitored(index)
                order = "baseline_then_ebpf"
            else:
                monitored_ms, monitored_total_ms, metadata, stats = run_monitored(index)
                baseline_ms = run_baseline(index)
                order = "ebpf_then_baseline"
            lost = int(stats.get("lost_events") or 0); lost_events += lost
            stats_complete = isinstance(stats, dict) and _validate_ebpf_stats(stats)
            function_preserved = metadata.get("returncode") == 0
            complete_samples += int(stats_complete)
            functional_samples += int(function_preserved)
            baseline.append(baseline_ms); monitored.append(monitored_ms)
            monitored_total.append(monitored_total_ms)
            samples.append({
                "round": index + 1, "baseline_ms": baseline_ms,
                "ebpf_ms": monitored_ms, "ebpf_total_ms": monitored_total_ms,
                "ebpf_setup_teardown_ms": max(0.0, monitored_total_ms - monitored_ms),
                "lost_events": lost,
                "stats_complete": stats_complete,
                "function_preserved": function_preserved,
                "execution_order": order,
                "metadata": metadata,
            })
    metrics: dict[str, Any] = {
        "lost_events": lost_events,
        "complete_samples": complete_samples,
        "functional_samples": functional_samples,
        "required_samples": args.repeat,
    }
    status = "BLOCKED_RUNTIME_CAPABILITY"
    if baseline:
        deltas = [(monitored[index] - baseline[index]) / baseline[index] * 100 for index in range(len(baseline))]
        baseline_median = statistics.median(baseline)
        monitored_median = statistics.median(monitored)
        metrics.update({
            "baseline_median_ms": round(baseline_median, 3),
            "ebpf_median_ms": round(monitored_median, 3),
            "ebpf_total_median_ms": round(statistics.median(monitored_total), 3),
            "setup_teardown_median_ms": round(statistics.median(
                [max(0.0, monitored_total[i] - monitored[i]) for i in range(len(monitored))]
            ), 3),
            "median_overhead_percent": round(statistics.median(deltas), 3),
            "independent_median_ratio_percent": round(
                (monitored_median - baseline_median) / baseline_median * 100, 3,
            ),
            "p95_overhead_percent": round(percentile95(deltas), 3),
            "paired_overheads_percent": [round(value, 3) for value in deltas],
            "workload_iterations_per_sample": args.workload_iterations,
            "warmup_excluded": True,
            "order": "alternating_ab_ba",
        })
        status = "PASS" if (
            metrics["median_overhead_percent"] <= 5
            and lost_events == 0
            and complete_samples == args.repeat
            and functional_samples == args.repeat
        ) else "FAIL"
    value = {
        "schema_version": "tracechain-agent-ebpf-overhead-1.0",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "status": status, "threshold_percent": 5.0,
        "runtime_probe": probe, "capabilities": capability,
        "blockers": blockers, "metrics": metrics, "samples": samples,
    }
    (output / "summary.json").write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    write_report(value, output / "report.html")
    print(f"TraceChain-Agent eBPF 性能门禁：{status}；报告={output / 'report.html'}")
    return 0 if status == "PASS" else (3 if status.startswith("BLOCKED") else 1)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        print(f"eBPF 性能门禁失败：{exc}", file=sys.stderr)
        raise SystemExit(2)
