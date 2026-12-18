#!/usr/bin/env python3
"""在真实 Linux 上比较全量 strace 与 TraceBudget 聚焦采集的语义和开销。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import html
import json
from pathlib import Path
import statistics
import subprocess
import sys
import time

from tracechain_fd.analyzer import analyze, load_policy
from tracechain_fd.cli import _build_fixture, _collection_provenance, _fixture_policy, _verify
from tracechain_fd.collector import MODELED_FD_SYSCALLS, collect, collector_capabilities
from tracechain_fd.report import write_html
from tracechain_fd.trace_parser import parse_trace_directory


def dump(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def signature(result: dict[str, object]) -> dict[str, object]:
    verification = result.get("verification") if isinstance(result.get("verification"), dict) else {}
    return {
        "decision": result.get("policy_decision"),
        "coverage": result.get("coverage_status"),
        "findings": sorted(str(item.get("reason_code") or item.get("reason")) for item in result.get("findings", []) if isinstance(item, dict)),
        "function": verification.get("function_status"),
        "repair": verification.get("repair_status"),
    }


def traced_run(root: Path, executable: Path, helper: Path, case: str, profile: str, repeat: int) -> tuple[dict[str, object], dict[str, object]]:
    run_dir = root / f"{case}-{profile}-{repeat}"
    (run_dir / "data").mkdir(parents=True)
    secret = run_dir / "data" / "fake_secret.txt"
    secret.write_text("FAKE_TRACEBUDGET_DATA_ONLY\n", encoding="utf-8")
    truth = run_dir / "truth.json"
    policy_path = _fixture_policy(run_dir, helper, case)
    metadata = collect(
        [str(executable), case, str(secret), str(helper), str(truth)], run_dir,
        timeout=30, profile=profile, backend="auto",
    )
    dump(run_dir / "manifest.json", {
        "run_id": run_dir.name, "created_utc": datetime.now(timezone.utc).isoformat(),
        "fixture_case": f"TraceBudget-{case}-{profile}", **metadata,
    })
    events, issues = parse_trace_directory(run_dir / "raw")
    result = analyze(events, load_policy(policy_path, {}), issues)
    result.update({"schema_version": "1.0", "run_id": run_dir.name, "event_count": len(events)})
    result["collection"] = _collection_provenance(metadata)
    result["verification"] = _verify(result, metadata, truth)
    result["workload"] = {
        "kind": "collector_budget", "case": case, "profile": profile,
        "collector_ms": metadata["collector_ms"], "raw_bytes": metadata["raw_bytes"],
    }
    dump(run_dir / "result.json", result)
    write_html(result, run_dir / "report.html")
    return metadata, result


def direct_run(executable: Path, helper: Path, root: Path, case: str, repeat: int) -> float:
    direct = root / "direct"
    direct.mkdir(exist_ok=True)
    secret, truth = direct / "fake_secret.txt", direct / f"truth-{case}-{repeat}.json"
    secret.write_text("FAKE_TRACEBUDGET_DATA_ONLY\n", encoding="utf-8")
    started = time.perf_counter()
    proc = subprocess.run(
        [str(executable), case, str(secret), str(helper), str(truth)],
        text=True, capture_output=True, timeout=30, check=False,
    )
    elapsed = (time.perf_counter() - started) * 1000
    if proc.returncode != 0 or proc.stdout != "HELPER_OK\n":
        raise RuntimeError(f"直接运行功能失败：{case} rc={proc.returncode} stdout={proc.stdout!r}")
    return round(elapsed, 3)


def median(rows: list[dict[str, object]], key: str) -> float:
    return round(statistics.median(float(item[key]) for item in rows), 3)


def write_summary_html(summary: dict[str, object], path: Path) -> None:
    metrics = summary["metrics"]
    rows = "".join(
        f"<tr><td>{html.escape(str(row['case']))}</td><td>{row['repeat']}</td><td>{html.escape(str(row['equivalent']))}</td>"
        f"<td>{row['full_bytes']:,}</td><td>{row['focused_bytes']:,}</td><td>{row['full_ms']:.2f}</td><td>{row['focused_ms']:.2f}</td></tr>"
        for row in summary["runs"]
    )
    path.write_text(f"""<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>TraceBudget 实验报告</title>
<style>body{{background:#071018;color:#dcecf1;font:15px system-ui;margin:0;padding:40px}}main{{max-width:1100px;margin:auto}}h1{{font-size:38px}}.cards{{display:grid;grid-template-columns:repeat(4,1fr);gap:14px}}.card,table{{background:#0c1c25;border:1px solid #244958;border-radius:14px}}.card{{padding:18px}}.card b{{display:block;font-size:27px;color:#72f1c6}}.warn{{color:#ffb866}}table{{width:100%;margin-top:24px;border-collapse:collapse;overflow:hidden}}th,td{{padding:12px;text-align:left;border-bottom:1px solid #183743}}th{{color:#7c9eaa}}code{{color:#76d8ff}}@media(max-width:760px){{.cards{{grid-template-columns:1fr 1fr}}}}</style>
<main><p>TRACECHAIN-FD / COLLECTOR BUDGET</p><h1>TraceBudget 真实采集预算报告</h1><div class='cards'>
<div class='card'><span>语义等价率</span><b>{metrics['semantic_equivalence_rate']:.1f}%</b></div>
<div class='card'><span>日志缩减</span><b>{metrics['raw_reduction_percent']:.1f}%</b></div>
<div class='card'><span>全量中位耗时</span><b>{metrics['full_median_ms']:.1f} ms</b></div>
<div class='card'><span>聚焦中位耗时</span><b>{metrics['focused_median_ms']:.1f} ms</b></div></div>
<p class='warn'>eBPF：{html.escape(str(summary['ebpf']['status']))}。系统自动回退到可审计的 focused-strace。</p>
<p>聚焦集合（{len(MODELED_FD_SYSCALLS)}）：<code>{', '.join(MODELED_FD_SYSCALLS)}</code></p>
<table><thead><tr><th>场景</th><th>轮次</th><th>结论等价</th><th>全量字节</th><th>聚焦字节</th><th>全量耗时</th><th>聚焦耗时</th></tr></thead><tbody>{rows}</tbody></table></main></html>""", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--out", type=Path, default=Path("runs/collector-budget"))
    args = parser.parse_args()
    if args.repeat < 1:
        parser.error("--repeat 必须至少为 1")
    root = args.out.resolve()
    if root.exists() and any(root.iterdir()):
        print(f"TraceBudget 拒绝复用非空证据目录：{root}", file=sys.stderr)
        print("请指定新的 --out；旧原始日志不会被删除或混入本轮结论。", file=sys.stderr)
        return 2
    root.mkdir(parents=True, exist_ok=True)
    project = Path(__file__).resolve().parents[1]
    executable, helper = _build_fixture(project, root / "build")
    records: list[dict[str, object]] = []
    for case in ("partial", "fixed_fcntl"):
        for repeat in range(1, args.repeat + 1):
            direct_ms = direct_run(executable, helper, root, case, repeat)
            full_meta, full_result = traced_run(root, executable, helper, case, "full", repeat)
            focused_meta, focused_result = traced_run(root, executable, helper, case, "focused", repeat)
            records.append({
                "case": case, "repeat": repeat, "direct_ms": direct_ms,
                "full_ms": full_meta["collector_ms"], "focused_ms": focused_meta["collector_ms"],
                "full_bytes": full_meta["raw_bytes"], "focused_bytes": focused_meta["raw_bytes"],
                "full_events": full_result["event_count"], "focused_events": focused_result["event_count"],
                "equivalent": signature(full_result) == signature(focused_result),
                "signature": signature(focused_result),
            })
    full_bytes = median(records, "full_bytes")
    focused_bytes = median(records, "focused_bytes")
    full_ms, focused_ms = median(records, "full_ms"), median(records, "focused_ms")
    direct_ms = median(records, "direct_ms")
    equivalence = sum(bool(row["equivalent"]) for row in records) / len(records) * 100
    metrics = {
        "repeat_count": len(records), "syscall_count": len(MODELED_FD_SYSCALLS),
        "direct_median_ms": direct_ms,
        "full_median_ms": full_ms, "focused_median_ms": focused_ms,
        "full_raw_bytes": int(full_bytes), "focused_raw_bytes": int(focused_bytes),
        "raw_reduction_percent": round((1 - focused_bytes / full_bytes) * 100, 3) if full_bytes else 0,
        "elapsed_reduction_percent": round((1 - focused_ms / full_ms) * 100, 3) if full_ms else 0,
        "full_slowdown_ratio": round(full_ms / direct_ms, 3) if direct_ms else 0,
        "focused_slowdown_ratio": round(focused_ms / direct_ms, 3) if direct_ms else 0,
        "semantic_equivalence_rate": round(equivalence, 3),
    }
    capability = collector_capabilities()
    summary = {
        "schema_version": "1.0", "status": "PASS" if equivalence == 100 else "FAIL",
        "collector_model": "fd-state-v1", "metrics": metrics,
        "ebpf": {"status": "UNAVAILABLE" if not capability["ebpf"]["available"] else "AVAILABLE",
                 "reasons": capability["ebpf"]["reasons"]},
        "checks": {
            "semantic_equivalence": equivalence == 100,
            "focused_log_smaller": focused_bytes < full_bytes,
            "all_functional": all(row["signature"]["function"] == "pass" for row in records),
        },
        "runs": records,
    }
    if not all(summary["checks"].values()):
        summary["status"] = "FAIL"
    dump(root / "summary.json", summary)
    write_summary_html(summary, root / "report.html")
    print(f"TraceBudget={summary['status']}；语义等价={equivalence:.1f}%；日志缩减={metrics['raw_reduction_percent']:.1f}%")
    print(f"报告：{root / 'report.html'}")
    return 0 if summary["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
