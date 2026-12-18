#!/usr/bin/env python3
"""采集真实 Python HTTP 服务、线程池和插件启动链。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import shutil
import sys
import time

from tracechain_fd.analyzer import analyze, load_policy
from tracechain_fd.collector import collect
from tracechain_fd.report import write_html
from tracechain_fd.trace_parser import parse_trace_directory

PROJECT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", choices=("exposed", "partial", "fixed"), required=True)
    parser.add_argument("--out", type=Path, default=PROJECT / "runs" / "real-service")
    args = parser.parse_args()
    if platform.system() != "Linux" or shutil.which("strace") is None:
        print("需要 Linux 和 strace；未伪造真实服务结果。", file=sys.stderr)
        return 77
    args.out = args.out.resolve()
    run_dir = args.out / f"service-{args.scenario}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{time.time_ns() & 0xfffffff:07x}"
    data_dir = run_dir / "data"
    data_dir.mkdir(parents=True)
    resources = [data_dir / "database_token.txt", data_dir / "service_key.txt"]
    for index, path in enumerate(resources):
        path.write_text(f"FAKE_SERVICE_SECRET_{index}\n", encoding="utf-8")
    program = PROJECT / "prototype" / "real_service.py"
    policy = {
        "schema_version": "1.0", "policy_id": "真实 Python 服务插件隔离",
        "scope": {"mode": "controlled_multithread", "unknown_effect": "inconclusive"},
        "protected_resources": [{"id": f"service-resource-{index + 1}", "kind": "regular_file", "path": str(path)} for index, path in enumerate(resources)],
        "target_roles": [{"id": "python-plugin", "executable": sys.executable}],
        "rules": [{"id": f"deny-service-resource-{index + 1}", "boundary": "successful_exec", "target_role": "python-plugin", "resource_id": f"service-resource-{index + 1}", "effect": "deny_inherited_handle"} for index in range(len(resources))],
        "allow_inherited": [], "verification": {"require_complete_relevant_scope": True},
    }
    policy_path = run_dir / "policy.json"
    policy_path.write_text(json.dumps(policy, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    command = [sys.executable, str(program), "supervisor", args.scenario, *(str(path) for path in resources)]
    metadata = collect(command, run_dir, timeout=45)
    events, issues = parse_trace_directory(run_dir / "raw")
    started = time.perf_counter()
    result = analyze(events, load_policy(policy_path, {}), issues)
    analysis_ms = (time.perf_counter() - started) * 1000
    observed = []
    health_ok = False
    for line in str(metadata.get("stdout", "")).splitlines():
        if line.startswith("REAL_SERVICE_PLUGIN "):
            payload = json.loads(line.removeprefix("REAL_SERVICE_PLUGIN "))
            observed = payload.get("sensitive_fds") or []
            health_ok = payload.get("health") == "SERVICE_HEALTH_OK"
    expected = 0 if args.scenario == "fixed" else 2
    expected_decision = "PASS" if args.scenario == "fixed" else "VIOLATION"
    security_ok = len(observed) == 0 and result["policy_decision"] == "PASS"
    result.update({
        "schema_version": "1.0", "run_id": run_dir.name, "event_count": len(events), "analysis_ms": round(analysis_ms, 3),
        "workload": {"kind": "python_http_service", "scenario": args.scenario, "threads": 4, "resources": 2, "process_count": len({event.pid for event in events}), "raw_bytes": metadata["raw_bytes"]},
        "verification": {
            "target_reached": bool(result.get("boundaries")), "resource_precondition": True,
            "function_status": "pass" if metadata.get("returncode") == 0 and health_ok else "fail",
            "repair_status": "PASS" if security_ok and health_ok else "FAIL_SECURITY" if len(observed) else "FAIL_FUNCTION_OR_EVIDENCE",
            "oracle": {"observed_sensitive_fd_count": len(observed), "readable_sensitive_fd_count": len(observed), "stdout_write_ok": True},
            "expected_observed_count": expected,
        },
    })
    (run_dir / "manifest.json").write_text(json.dumps({
        "schema_version": "1.0", "run_id": run_dir.name,
        "fixture_case": f"real_service_{args.scenario}",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "program_sha256": hashlib.sha256(program.read_bytes()).hexdigest(),
        **metadata,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (run_dir / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    write_html(result, run_dir / "report.html")
    print(f"真实服务运行目录：{run_dir}")
    print(f"场景={args.scenario}；策略={result['policy_decision']}；观察敏感FD={len(observed)}；功能={'正常' if health_ok else '失败'}")
    if len(observed) != expected or result["policy_decision"] != expected_decision or not health_ok:
        print(
            f"验证不符合预期：敏感FD期望 {expected}/实际 {len(observed)}，"
            f"策略期望 {expected_decision}/实际 {result['policy_decision']}，健康={health_ok}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
