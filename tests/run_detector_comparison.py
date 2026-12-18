#!/usr/bin/env python3
"""在真实运行证据上比较简单规则与 TraceChain-FD。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import time
from html import escape

from tracechain_fd.analyzer import analyze, load_policy
from tracechain_fd.trace_parser import parse_trace_directory

CASES = (
    "exposed", "protected", "partial", "fixed_fcntl", "fixed_dup3", "fixed_close",
    "fixed_f_dupfd", "partial_f_dupfd", "clear_cloexec", "reopened", "parent_close",
    "parent_only_cloexec", "multi_hop", "multi_hop_fixed", "overclosed",
    "close_range_close", "close_range_cloexec", "close_range_partial", "close_range_unshare",
    "scm_rights", "execveat",
)


def latest_runs(root: Path) -> list[Path]:
    selected: list[Path] = []
    for case in CASES:
        candidates = [path for path in root.glob(f"run-{case}-*") if (path / "result.json").is_file()]
        if candidates:
            selected.append(max(candidates, key=lambda path: path.stat().st_mtime_ns))
    return selected


def raw_text(run_dir: Path) -> str:
    return "\n".join(path.read_text(encoding="utf-8", errors="replace") for path in sorted((run_dir / "raw").glob("trace.log*")))


def baseline_predictions(run_dir: Path) -> tuple[bool, bool]:
    result = json.loads((run_dir / "result.json").read_text(encoding="utf-8"))
    source = next(iter((result.get("open_sources") or {}).values()), {})
    basename = Path(str(source.get("path", "fake_secret.txt"))).name
    text = raw_text(run_dir)
    target_seen = "execve(" in text or "execveat(" in text
    # strace-only：只看敏感路径打开行是否缺少 O_CLOEXEC，不追踪别名和子进程。
    strace_only = target_seen and any(basename in line and "O_CLOEXEC" not in line for line in text.splitlines())
    # 传统规则：在 strace-only 基础上把 dup/F_DUPFD 视作永久风险，不能理解后续 close/范围关闭。
    traditional = strace_only or (target_seen and bool(re.search(r"\bdup(?:2|3)?\(|F_DUPFD(?:_CLOEXEC)?", text)))
    return strace_only, traditional


def score(rows: list[dict[str, object]], field: str) -> dict[str, float | int]:
    usable = [row for row in rows if row["oracle_available"]]
    tp = sum(bool(row["truth"]) and bool(row[field]) for row in usable)
    tn = sum(not bool(row["truth"]) and not bool(row[field]) for row in usable)
    fp = sum(not bool(row["truth"]) and bool(row[field]) for row in usable)
    fn = sum(bool(row["truth"]) and not bool(row[field]) for row in usable)
    total = len(usable)
    return {"samples": total, "accuracy": round((tp + tn) / total, 4) if total else 0.0, "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else 0.0, "false_negative_rate": round(fn / (fn + tp), 4) if fn + tp else 0.0, "true_positive": tp, "true_negative": tn, "false_positive": fp, "false_negative": fn}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs-root", type=Path, default=Path("runs"))
    parser.add_argument("--out", type=Path, default=Path("runs/detector-comparison"))
    args = parser.parse_args()
    rows: list[dict[str, object]] = []
    for run_dir in latest_runs(args.runs_root):
        result = json.loads((run_dir / "result.json").read_text(encoding="utf-8"))
        verification = result.get("verification") or {}
        oracle = verification.get("oracle") if isinstance(verification, dict) else None
        truth_available = isinstance(oracle, dict) and isinstance(oracle.get("observed_sensitive_fd_count"), int)
        strace_only, traditional = baseline_predictions(run_dir)
        policy = load_policy(run_dir / "policy.json", {})
        events, issues = parse_trace_directory(run_dir / "raw")
        started = time.perf_counter()
        replay = analyze(events, policy, issues)
        analysis_ms = (time.perf_counter() - started) * 1000
        rows.append({
            "case": run_dir.name.split("-", 2)[1], "run_id": run_dir.name,
            "truth": bool(oracle and oracle.get("observed_sensitive_fd_count", 0) > 0),
            "oracle_available": truth_available,
            "strace_only": strace_only, "traditional_rules": traditional,
            "tracechain_fd": replay.get("policy_decision") == "VIOLATION",
            "tracechain_coverage": replay.get("coverage_status"),
            "event_count": len(events), "raw_bytes": sum(path.stat().st_size for path in (run_dir / "raw").glob("trace.log*")),
            "analysis_ms": round(analysis_ms, 3), "issues": len(replay.get("issues", [])),
        })
    result = {
        "schema_version": "1.0", "created_utc": datetime.now(timezone.utc).isoformat(),
        "scope": "使用已有真实 strace 运行和独立 helper truth；truth 表示辅助程序最终观察到敏感 FD，不能替代 exec 边界语义。",
        "sample_count": len(rows), "usable_truth_samples": sum(bool(row["oracle_available"]) for row in rows),
        "metrics": {name: score(rows, name) for name in ("strace_only", "traditional_rules", "tracechain_fd")},
        "coverage_rate": round(sum(row["tracechain_coverage"] == "within_declared_scope" for row in rows) / len(rows), 4) if rows else 0.0,
        "median_analysis_ms": sorted(row["analysis_ms"] for row in rows)[len(rows) // 2] if rows else 0.0,
        "max_event_count": max((row["event_count"] for row in rows), default=0),
        "max_raw_bytes": max((row["raw_bytes"] for row in rows), default=0),
        "rows": rows,
    }
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "comparison.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    rows_html = "".join(
        f"<tr><td>{escape(str(row['case']))}</td><td>{'是' if row['truth'] else '否'}</td><td>{'是' if row['strace_only'] else '否'}</td><td>{'是' if row['traditional_rules'] else '否'}</td><td>{'是' if row['tracechain_fd'] else '否'}</td><td>{row['event_count']}</td><td>{row['raw_bytes']}</td><td>{row['analysis_ms']}</td></tr>"
        for row in rows
    )
    metric_html = "".join(
        f"<tr><td>{escape(name)}</td><td>{metrics['accuracy']:.1%}</td><td>{metrics['false_positive_rate']:.1%}</td><td>{metrics['false_negative_rate']:.1%}</td></tr>"
        for name, metrics in result["metrics"].items()
    )
    html = f"<!doctype html><meta charset='utf-8'><title>TraceChain-FD 检测器对比</title><style>body{{font-family:system-ui, sans-serif;margin:2rem}}table{{border-collapse:collapse;margin:1rem 0}}th,td{{border:1px solid #bbb;padding:.35rem .6rem}}th{{background:#eef}}code{{background:#f4f4f4;padding:.1rem .3rem}}</style><h1>TraceChain-FD 检测器对比实验</h1><p>样本数：{result['sample_count']}；覆盖率：{result['coverage_rate']:.1%}；中位分析耗时：{result['median_analysis_ms']} ms。</p><table><tr><th>方法</th><th>准确率</th><th>误报率</th><th>漏报率</th></tr>{metric_html}</table><table><tr><th>场景</th><th>真实暴露</th><th>仅 strace</th><th>传统规则</th><th>TraceChain-FD</th><th>事件数</th><th>原始字节</th><th>分析 ms</th></tr>{rows_html}</table>"
    (args.out / "comparison.html").write_text(html, encoding="utf-8")
    print(f"检测器对比完成：{len(rows)} 个真实运行；结果：{args.out / 'comparison.json'}")
    for name, metrics in result["metrics"].items(): print(f"{name}: 准确率={metrics['accuracy']:.1%}，误报率={metrics['false_positive_rate']:.1%}，漏报率={metrics['false_negative_rate']:.1%}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
