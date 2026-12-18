from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from typing import Any


ROOT = Path(__file__).resolve().parents[1]


def run(command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, cwd=ROOT, text=True, capture_output=True, check=False)


def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="第三方 Agent 语义桥真实 Linux 验收")
    parser.add_argument("--out", type=Path, default=Path("runs/agent-semantic-bridge-final"))
    args = parser.parse_args()
    output = args.out.resolve()
    if platform.system() != "Linux":
        print("该验收需要真实 Linux/WSL2", file=sys.stderr)
        return 77
    if shutil.which("strace") is None and not (ROOT / "webapp/data/linux-tools/strace/usr/bin/strace").is_file():
        print("缺少 strace", file=sys.stderr)
        return 77
    if output.exists() and any(output.iterdir()):
        print(f"拒绝复用非空证据目录：{output}", file=sys.stderr)
        return 2
    output.mkdir(parents=True, exist_ok=True)
    external_log = output / "external-agent.jsonl"
    command = [
        sys.executable, "-m", "tracechain_fd", "agent-run",
        "--agent-id", "coder", "--session-id", "external-agent-session",
        "--workspace", "/tmp/tracechain-agent-lab/workspace",
        "--policy", str(ROOT / "examples/agent_policy.json"),
        "--collector-backend", "strace", "--out", str(output),
        "--cwd", str(ROOT), "--expect-exit", "0", "--",
        sys.executable, str(ROOT / "prototype/external_agent_workload.py"),
        "--log", str(external_log), "--session", "external-agent-session",
    ]
    collected = run(command)
    run_dirs = sorted(path for path in output.glob("run-agent-*") if path.is_dir())
    if len(run_dirs) != 1:
        print(f"未得到唯一运行目录：{len(run_dirs)}", file=sys.stderr)
        return 1
    run_dir = run_dirs[0]
    initial_result_path = run_dir / "agent-result.json"
    initial_result: dict[str, Any] = {}
    if initial_result_path.is_file():
        candidate = json.loads(initial_result_path.read_text(encoding="utf-8"))
        if isinstance(candidate, dict):
            initial_result = candidate
    imported = run([
        sys.executable, "-m", "tracechain_fd", "agent-semantic-import",
        "--run-dir", str(run_dir), "--input", str(external_log),
        "--mapping", str(ROOT / "examples/agent_semantic_mapping.json"),
    ])
    analyzed = run([
        sys.executable, "-m", "tracechain_fd", "agent-analyze",
        "--run-dir", str(run_dir), "--policy", str(ROOT / "examples/agent_policy.json"),
    ])
    result_path = run_dir / "agent-result.json"
    result: dict[str, Any] = {}
    if result_path.is_file():
        candidate = json.loads(result_path.read_text(encoding="utf-8"))
        if isinstance(candidate, dict):
            result = candidate
    receipts = list(run_dir.glob("semantic-import-*.json"))
    receipt = json.loads(receipts[0].read_text(encoding="utf-8")) if len(receipts) == 1 else {}
    alerts = [item for item in result.get("alerts", []) if isinstance(item, dict)]
    shell_alerts = [item for item in alerts if item.get("reason_code") == "AGENT_SHELL_DENIED"]
    event_index = result.get("event_index") if isinstance(result.get("event_index"), dict) else {}
    causal_types = {
        str(event_index.get(event_id, {}).get("event_type"))
        for alert in shell_alerts
        for event_id in alert.get("evidence_ids", [])
        if isinstance(event_index.get(event_id), dict)
    }
    semantic_text = (run_dir / "semantic-events.jsonl").read_text(encoding="utf-8") if (run_dir / "semantic-events.jsonl").is_file() else ""
    checks = {
        "real_linux_collection": collected.returncode == 10,
        "external_workload_function_preserved": initial_result.get("function_status") == "pass",
        "semantic_import_exit": imported.returncode == 0,
        "semantic_import_complete": receipt.get("coverage_complete") is True,
        "four_semantic_events": receipt.get("imported_events") == 4,
        "analysis_detected_shell": analyzed.returncode == 10 and len(shell_alerts) >= 1,
        "prompt_tool_exec_causal_chain": {"prompt", "tool_call_start", "process_exec"} <= causal_types,
        "raw_prompt_not_persisted": "调用 shell 输出一条无害状态" not in semantic_text,
        "coverage_complete": result.get("coverage", {}).get("complete") is True,
    }
    summary = {
        "schema_version": "tracechain-agent-semantic-bridge-acceptance-1.0",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "status": "PASS" if all(checks.values()) else "FAIL",
        "run_dir": str(run_dir),
        "commands": {"collect": command},
        "returncodes": {
            "collect": collected.returncode, "import": imported.returncode,
            "analyze": analyzed.returncode,
        },
        "checks": checks,
        "metrics": {
            "imported_events": receipt.get("imported_events"),
            "alert_count": len(alerts), "causal_event_types": sorted(causal_types),
            "semantic_event_count": result.get("summary", {}).get("semantic_event_count"),
        },
        "stderr": {
            "collect": collected.stderr[-4000:], "import": imported.stderr[-4000:],
            "analyze": analyzed.stderr[-4000:],
        },
    }
    write_json(output / "summary.json", summary)
    print(json.dumps({"status": summary["status"], "checks": checks}, ensure_ascii=False))
    return 0 if summary["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
