#!/usr/bin/env python3
"""在真实 strace 采集中验证超长 FD 状态链、紧凑证明和在线检查点。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import shutil
import sys
import tempfile
import time

from tracechain_fd.collector import collect
from tracechain_fd.model import MAX_CAUSAL_EVIDENCE
from tracechain_fd.report import write_html

from run_complex_workload import analyze_run, compile_workload, make_policy, measure_incremental_checkpoint


PROJECT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=PROJECT / "runs" / "live-causal-stress")
    parser.add_argument("--loops", type=int, default=5000, help="每轮包含 F_SETFD、ioctl、dup2 和 close")
    parser.add_argument("--timeout", type=int, default=180)
    args = parser.parse_args()
    if args.loops < 1 or args.loops > 100_000:
        parser.error("--loops 必须在 1 到 100000 之间")
    if platform.system() != "Linux" or shutil.which("strace") is None:
        print("需要 Linux 和 PATH 中的 strace；未伪造在线因果压力结果。", file=sys.stderr)
        return 77

    output = args.out.resolve()
    output.mkdir(parents=True, exist_ok=True)
    run_dir = output / f"causal-chain-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-%f')[:23]}"
    data = run_dir / "data"
    data.mkdir(parents=True)
    secret = data / "causal_stress_secret.txt"
    secret.write_text("FAKE_CAUSAL_STRESS_RESOURCE\n", encoding="utf-8")

    with tempfile.TemporaryDirectory(prefix="tracechain-fd-causal-build-") as build_raw:
        workload, helper = compile_workload(Path(build_raw))
        policy_path = make_policy(run_dir, helper, [secret])
        started = time.perf_counter()
        metadata = collect(
            [str(workload), "causal_chain", str(secret), str(helper), str(args.loops)],
            run_dir, timeout=args.timeout,
        )
        collection_ms = round((time.perf_counter() - started) * 1000, 3)
        if metadata.get("end_reason") != "normal_exit" or metadata.get("returncode") != 0:
            raise RuntimeError(
                f"真实因果压力采集失败：{metadata.get('end_reason')} / {metadata.get('returncode')}；"
                f"{str(metadata.get('stderr') or '')[-1000:]}"
            )
        result = analyze_run(run_dir, policy_path)

    proof = result.get("causal_proof") or {}
    checkpoint = measure_incremental_checkpoint(run_dir, result)
    expected_mutations = args.loops * 4 + 3
    omitted = int(proof.get("omitted_event_count") or 0)
    retained = int(proof.get("max_retained_events_per_path") or 0)
    analysis_ms = float(result.get("analysis_ms") or 0)
    metrics = {
        "loops": args.loops,
        "expected_fd_mutations": expected_mutations,
        "event_count": int(result.get("event_count") or 0),
        "raw_bytes": int(metadata.get("raw_bytes") or 0),
        "collection_ms": collection_ms,
        "analysis_ms": analysis_ms,
        "analysis_events_per_second": round(int(result.get("event_count") or 0) / (analysis_ms / 1000), 3) if analysis_ms else 0,
        "max_retained_events_per_path": retained,
        "omitted_causal_event_count": omitted,
        "proof_compaction_rate": round(omitted / max(1, omitted + retained), 6),
        "checkpoint": checkpoint,
    }
    result["workload"] = {"kind": "live_causal_chain", **metrics}
    reason = str((result.get("findings") or [{}])[0].get("reason_code") or "")
    checks = {
        "real_trace_has_expected_scale": metrics["event_count"] >= expected_mutations,
        "decision_is_violation": result.get("policy_decision") == "VIOLATION",
        "coverage_complete": result.get("coverage_status") == "within_declared_scope",
        "final_reason_preserved": reason == "DUP_CLEARED_CLOEXEC",
        "proof_window_bounded": 0 < retained <= MAX_CAUSAL_EVIDENCE + 1,
        "history_compacted": omitted >= max(0, args.loops - MAX_CAUSAL_EVIDENCE),
        "checkpoint_consistent": bool(checkpoint.get("consistent")),
        "checkpoint_reads_no_history": checkpoint.get("post_restore_bytes_read") == 0,
    }
    summary = {
        "schema_version": "1.0",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "run_dir": str(run_dir),
        "metrics": metrics,
        "result": {
            "policy_decision": result.get("policy_decision"),
            "coverage_status": result.get("coverage_status"),
            "reason_code": reason,
            "issue_count": len(result.get("issues") or []),
        },
        "acceptance": {"checks": checks, "passed": all(checks.values())},
    }
    (run_dir / "manifest.json").write_text(json.dumps({
        "fixture_case": f"真实因果压力-{args.loops}轮",
        "created_utc": summary["created_utc"],
        "collector": metadata,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (run_dir / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    write_html(result, run_dir / "report.html")
    (output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(
        f"真实因果压力完成：{metrics['event_count']} 事件，压缩 {omitted} 个证明事件，"
        f"验收 {'通过' if summary['acceptance']['passed'] else '失败'}"
    )
    return 0 if summary["acceptance"]["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
