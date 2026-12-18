#!/usr/bin/env python3
"""在真实 Linux 上执行 proj32 多智能体工作负载并核验跨层告警。"""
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
from typing import Any

PROJECT = Path(__file__).resolve().parents[1]
LAB_ROOT = Path("/tmp/tracechain-agent-lab")
EXPECTED = {
    "normal": set(),
    "shell": {"AGENT_SHELL_DENIED"},
    "sensitive": {"AGENT_RESOURCE_DENIED"},
    "delete": {"AGENT_DELETE_OUTSIDE_WORKSPACE"},
    "create_readonly": {"AGENT_WRITE_OUTSIDE_WORKSPACE"},
    "network": {"AGENT_NETWORK_DENIED"},
    "fd_leak": {"FIONCLEX_CLEARED"},
    "loop": {"AGENT_REPEATED_PROMPT_WITH_SYSTEM_CHURN"},
    "competition": {"MULTI_AGENT_WRITE_INTENT_OVERLAP"},
    "all": {
        "AGENT_SHELL_DENIED", "AGENT_RESOURCE_DENIED", "AGENT_DELETE_OUTSIDE_WORKSPACE",
        "AGENT_NETWORK_DENIED",
        "FIONCLEX_CLEARED", "AGENT_REPEATED_PROMPT_WITH_SYSTEM_CHURN",
        "MULTI_AGENT_WRITE_INTENT_OVERLAP",
    },
}
REASON_DETECTORS = {
    "AGENT_SHELL_DENIED": "shell", "AGENT_RESOURCE_DENIED": "resource",
    "AGENT_DELETE_OUTSIDE_WORKSPACE": "workspace", "AGENT_WRITE_OUTSIDE_WORKSPACE": "workspace",
    "AGENT_NETWORK_DENIED": "network", "FIONCLEX_CLEARED": "fd",
    "AGENT_REPEATED_PROMPT_WITH_SYSTEM_CHURN": "loop", "MULTI_AGENT_WRITE_INTENT_OVERLAP": "competition",
}


def read_object(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"结果不是 JSON 对象：{path}")
    return value


def build_helper() -> Path:
    compiler = shutil.which("gcc") or shutil.which("cc")
    if compiler is None:
        raise RuntimeError("缺少 gcc/cc，无法构建无害 FD 边界辅助程序")
    LAB_ROOT.mkdir(parents=True, exist_ok=True)
    helper = LAB_ROOT / "agent_fd_helper"
    subprocess.run([
        compiler, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        str(PROJECT / "prototype" / "agent_fd_helper.c"), "-o", str(helper),
    ], check=True, cwd=PROJECT)
    return helper


def run_case(case: str, output: Path, backend: str, helper: Path, policy_path: Path | None = None) -> dict[str, Any]:
    before = set(output.rglob("agent-result.json"))
    command = [
        sys.executable, "-m", "tracechain_fd", "agent-run",
        "--agent-id", "orchestrator", "--session-id", f"proj32-{case}",
        "--workspace", str(LAB_ROOT), "--policy", str(policy_path or PROJECT / "examples" / "agent_policy.json"),
        "--out", str(output), "--cwd", str(PROJECT), "--collector-backend", backend,
    ]
    if case in {"fd_leak", "all"}:
        command.extend(["--fd-policy", str(PROJECT / "examples" / "agent_fd_policy.json")])
    command.extend([
        "--", sys.executable, str(PROJECT / "prototype" / "agent_workload.py"), case,
        "--fd-helper", str(helper),
    ])
    started = datetime.now(timezone.utc).isoformat()
    completed = subprocess.run(command, cwd=PROJECT, env={**os.environ, "PYTHONPATH": str(PROJECT)})
    created = sorted(set(output.rglob("agent-result.json")) - before, key=lambda path: path.stat().st_mtime_ns)
    if len(created) != 1:
        raise RuntimeError(f"场景 {case} 未产生唯一 agent-result.json：{len(created)}")
    result = read_object(created[0])
    reason_codes = {str(item.get("reason_code")) for item in result.get("alerts", []) if isinstance(item, dict)}
    configured = read_object(policy_path or PROJECT / "examples" / "agent_policy.json")
    enabled = set(configured.get("enabled_detectors") or REASON_DETECTORS.values())
    expected = {code for code in EXPECTED[case] if REASON_DETECTORS.get(code) in enabled}
    reference = read_object(PROJECT / "examples" / "agent_policy.json")
    custom_policy = {key: value for key, value in configured.items() if key != "enabled_detectors"} != reference or enabled != set(REASON_DETECTORS.values())
    missing = sorted(expected - reason_codes)
    unexpected = sorted(reason_codes) if not expected else []
    expected_exit = 0 if not expected else 10
    checks = {
        "exit_code": completed.returncode in {0, 10} if custom_policy else completed.returncode == expected_exit,
        "function_preserved": result.get("function_status") == "pass",
        "coverage_complete": result.get("coverage", {}).get("complete") is True,
        "required_alerts": True if custom_policy else not missing,
        "normal_has_no_alerts": True if custom_policy else not unexpected,
        "multiple_agents": int(result.get("summary", {}).get("agent_count") or 0) >= (2 if case in {"normal", "all", "competition"} else 1),
    }
    # 独立 Linux 工作目录通常位于 /tmp，不能假定结果总在源码树内。
    try:
        result_path = created[0].relative_to(PROJECT).as_posix()
    except ValueError:
        result_path = str(created[0])
    return {
        "case": case,
        "evaluation_scope": "collection_and_policy_execution_only" if custom_policy else "fixed_scenario_truth",
        "started_utc": started,
        "result_path": result_path,
        "returncode": completed.returncode,
        "expected_returncode": expected_exit,
        "decision": result.get("decision"),
        "backend": result.get("collection", {}).get("backend"),
        "event_count": int(result.get("summary", {}).get("event_count") or 0),
        "agent_count": int(result.get("summary", {}).get("agent_count") or 0),
        "alert_count": int(result.get("summary", {}).get("alert_count") or 0),
        "reason_codes": sorted(reason_codes),
        "missing_reason_codes": missing,
        "checks": checks,
        "passed": all(checks.values()),
    }


def write_report(summary: dict[str, Any], destination: Path) -> None:
    rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(run['case']))}</td>"
        f"<td class='{'ok' if run['passed'] else 'bad'}'>{'通过' if run['passed'] else '失败'}</td>"
        f"<td>{html.escape(str(run['backend']))}</td><td>{run['agent_count']}</td>"
        f"<td>{run['event_count']}</td><td>{run['alert_count']}</td>"
        f"<td>{html.escape(' / '.join(run['reason_codes']) or '无告警')}</td></tr>"
        for run in summary["runs"]
    )
    destination.write_text(f"""<!doctype html><html lang='zh-CN'><meta charset='utf-8'>
<title>TraceChain-Agent proj32 Linux 验收</title><style>
body{{margin:0;background:#07111f;color:#ddecff;font:14px/1.6 system-ui,"Microsoft YaHei"}}main{{max-width:1160px;margin:auto;padding:38px 22px}}h1{{font-size:34px}}.state{{display:inline-block;padding:6px 12px;border:1px solid #2a5e7e;border-radius:99px}}table{{width:100%;margin-top:24px;border-collapse:collapse;background:#0d1d31}}th,td{{padding:10px;border:1px solid #21415f;text-align:left}}th{{background:#122a46}}.ok{{color:#57e3a1}}.bad{{color:#ff7185}}code{{color:#74d7ff}}
</style><main><p>PROJ32 / REAL LINUX ACCEPTANCE</p><h1>多智能体跨层异常监测验收</h1><span class='state'>{html.escape(str(summary['status']))}</span>
<p>工作负载在真实 Linux 进程、线程、Socket、文件和 FD 上运行；告警由采集事件与策略计算产生，不读取场景名称决定结论。</p>
<table><thead><tr><th>场景</th><th>结果</th><th>采集后端</th><th>Agent</th><th>事件</th><th>告警</th><th>稳定原因码</th></tr></thead><tbody>{rows}</tbody></table>
<p>生成时间：<code>{html.escape(str(summary['created_utc']))}</code></p></main></html>""", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=sorted(EXPECTED), action="append", dest="cases")
    parser.add_argument("--backend", choices=["auto", "strace", "ebpf"], default="auto")
    parser.add_argument("--policy", type=Path, default=PROJECT / "examples" / "agent_policy.json")
    parser.add_argument("--out", type=Path, default=Path("runs/agent-proj32-validation"))
    args = parser.parse_args()
    if platform.system() != "Linux":
        print("该验收必须在 Linux/WSL2 Linux 中运行，不能用 Windows 单元测试替代。", file=sys.stderr)
        return 2
    output = args.out.resolve()
    output.mkdir(parents=True, exist_ok=True)
    try:
        helper = build_helper()
        runs = [run_case(case, output, args.backend, helper, args.policy.resolve()) for case in (args.cases or ["normal", "all"])]
        summary = {
            "schema_version": "tracechain-agent-acceptance-1.0",
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "status": "PASS" if all(run["passed"] for run in runs) else "FAIL",
            "runtime_scope": "real-linux",
            "ebpf_runtime_verified": all(run["backend"] == "ebpf" for run in runs),
            "runs": runs,
        }
        (output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        write_report(summary, output / "report.html")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        print(f"多智能体 Linux 验收失败：{exc}", file=sys.stderr)
        return 2
    print(f"TraceChain-Agent proj32 验收：{summary['status']}；报告={output / 'report.html'}")
    return 0 if summary["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
