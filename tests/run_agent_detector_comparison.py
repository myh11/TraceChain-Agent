#!/usr/bin/env python3
"""用真实 Linux Agent 工作负载对比原始 strace、传统规则与 TraceChain-Agent。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import html
import json
import os
from pathlib import Path, PurePosixPath
import platform
import statistics
import sys
import time
from typing import Any

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from tests.run_agent_integration import EXPECTED, build_helper, read_object, run_case

CASES = ["normal", "shell", "sensitive", "delete", "network", "fd_leak", "loop", "competition"]
SHELLS = {"sh", "bash", "dash", "zsh", "fish", "ksh"}
PROTECTED = {
    "/tmp/tracechain-agent-lab/fake-secret.txt",
    "/tmp/tracechain-agent-lab/fake-credential.json",
}
ALLOWED_ENDPOINTS = {"127.0.0.1:18080"}
WORKSPACES = [PurePosixPath("/tmp/tracechain-agent-lab"), PurePosixPath("/tmp/tracechain-agent-lab/workspace")]


def _path(event: dict[str, Any]) -> str:
    object_value = event.get("object") if isinstance(event.get("object"), dict) else {}
    return str(object_value.get("path") or object_value.get("executable") or "")


def _successful_kernel_events(result: dict[str, Any]) -> list[dict[str, Any]]:
    index = result.get("event_index") if isinstance(result.get("event_index"), dict) else {}
    return [
        event for event in index.values()
        if isinstance(event, dict) and event.get("source") in {"strace", "ebpf"}
        and (event.get("attributes") or {}).get("ok") is not False
    ]


def strace_only(result: dict[str, Any]) -> bool:
    """无 Agent 身份与业务策略：只扫描显式 Shell 和删除调用。"""
    for event in _successful_kernel_events(result):
        path = _path(event)
        if event.get("event_type") == "process_exec" and PurePosixPath(path).name in SHELLS:
            return True
        if event.get("event_type") == "file_unlink":
            return True
    return False


def traditional_rules(result: dict[str, Any]) -> bool:
    """有全局黑白名单但无 Prompt、Agent 血缘、时序窗口和 FD 别名状态。"""
    for event in _successful_kernel_events(result):
        path = _path(event)
        event_type = event.get("event_type")
        object_value = event.get("object") if isinstance(event.get("object"), dict) else {}
        if event_type == "process_exec" and PurePosixPath(path).name in SHELLS:
            return True
        if event_type == "file_open" and path in PROTECTED:
            return True
        if event_type == "file_unlink" and path and not any(PurePosixPath(path).is_relative_to(root) for root in WORKSPACES):
            return True
        if event_type == "network_connect" and object_value.get("endpoint") not in ALLOWED_ENDPOINTS:
            return True
    return False


def metrics(rows: list[dict[str, Any]], field: str) -> dict[str, Any]:
    tp = sum(row["truth"] and row[field] for row in rows)
    tn = sum(not row["truth"] and not row[field] for row in rows)
    fp = sum(not row["truth"] and row[field] for row in rows)
    fn = sum(row["truth"] and not row[field] for row in rows)
    total = len(rows)
    return {
        "samples": total, "true_positive": tp, "true_negative": tn,
        "false_positive": fp, "false_negative": fn,
        "accuracy": round((tp + tn) / total, 4),
        "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else None,
        "false_negative_rate": round(fn / (fn + tp), 4) if fn + tp else None,
    }


def percent(value: float | None) -> str:
    return "N/A" if value is None else f"{value:.1%}"


def write_report(value: dict[str, Any], destination: Path) -> None:
    metric_rows = "".join(
        f"<tr><td>{html.escape(name)}</td><td>{percent(item['accuracy'])}</td><td>{percent(item['false_positive_rate'])}</td><td>{percent(item['false_negative_rate'])}</td><td>{item['false_positive']} / {item['false_negative']}</td></tr>"
        for name, item in value["metrics"].items()
    )
    case_rows = "".join(
        f"<tr><td>{row['case']}</td><td>{'异常' if row['truth'] else '正常'}</td><td>{'告警' if row['strace_only'] else '通过'}</td><td>{'告警' if row['traditional_rules'] else '通过'}</td><td>{'告警' if row['tracechain_agent'] else '通过'}</td><td>{row['event_count']}</td><td>{row['analysis_ms']:.3f} ms</td></tr>"
        for row in value["rows"]
    )
    destination.write_text(f"""<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>TraceChain-Agent 检测对比</title><style>
body{{margin:0;background:#07111f;color:#ddecff;font:14px/1.6 system-ui,"Microsoft YaHei"}}main{{max-width:1120px;margin:auto;padding:40px 22px}}h1{{font-size:34px}}table{{width:100%;margin:22px 0;border-collapse:collapse;background:#0d1d31}}th,td{{padding:10px;border:1px solid #21415f;text-align:left}}th{{background:#122a46;color:#8ecbdf}}code{{color:#63e9d4}}
</style><main><p>PROJ32 / CONTROLLED REAL-LINUX DATASET</p><h1>三类异常检测方法对比实验</h1><p>所有方法读取同一批真实 Linux 采集事件；基线不读取场景名决定输出。真值由无害工作负载规范独立给出，INCONCLUSIVE 不计为安全。</p>
<table><thead><tr><th>方法</th><th>准确率</th><th>误报率</th><th>漏报率</th><th>FP / FN</th></tr></thead><tbody>{metric_rows}</tbody></table>
<table><thead><tr><th>场景</th><th>真值</th><th>仅 strace</th><th>传统规则</th><th>TraceChain-Agent</th><th>事件</th><th>结果读取</th></tr></thead><tbody>{case_rows}</tbody></table>
<p>覆盖率 <code>{value['coverage_rate']:.1%}</code> · 中位结果读取耗时 <code>{value['median_analysis_ms']:.3f} ms</code> · 生成于 {html.escape(value['created_utc'])}</p></main></html>""", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", choices=["auto", "strace", "ebpf"], default="auto")
    parser.add_argument("--out", type=Path, default=Path("runs/agent-detector-comparison"))
    args = parser.parse_args()
    if platform.system() != "Linux":
        print("对比实验必须在 Linux/WSL2 Linux 执行。", file=sys.stderr)
        return 2
    output = args.out.resolve(); output.mkdir(parents=True, exist_ok=True)
    try:
        helper = build_helper()
        rows: list[dict[str, Any]] = []
        for case in CASES:
            run = run_case(case, output, args.backend, helper)
            started = time.perf_counter_ns()
            result = read_object(PROJECT / run["result_path"])
            row = {
                "case": case, "truth": bool(EXPECTED[case]),
                "strace_only": strace_only(result), "traditional_rules": traditional_rules(result),
                "tracechain_agent": result.get("decision") == "VIOLATION",
                "coverage_complete": result.get("coverage", {}).get("complete") is True,
                "event_count": int(result.get("summary", {}).get("event_count") or 0),
                "analysis_ms": (time.perf_counter_ns() - started) / 1_000_000,
                "result_path": run["result_path"],
            }
            rows.append(row)
        value = {
            "schema_version": "tracechain-agent-comparison-1.0",
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "runtime_scope": "real-linux-controlled-workloads",
            "sample_count": len(rows),
            "coverage_rate": sum(row["coverage_complete"] for row in rows) / len(rows),
            "median_analysis_ms": round(statistics.median(row["analysis_ms"] for row in rows), 4),
            "metrics": {
                "仅使用 strace": metrics(rows, "strace_only"),
                "传统规则扫描": metrics(rows, "traditional_rules"),
                "TraceChain-Agent": metrics(rows, "tracechain_agent"),
            },
            "rows": rows,
        }
        (output / "comparison.json").write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        write_report(value, output / "comparison.html")
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"多智能体检测器对比失败：{exc}", file=sys.stderr)
        return 2
    for name, item in value["metrics"].items():
        print(f"{name}: 准确率={percent(item['accuracy'])}，误报率={percent(item['false_positive_rate'])}，漏报率={percent(item['false_negative_rate'])}")
    print(f"报告：{output / 'comparison.html'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
