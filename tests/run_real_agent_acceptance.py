#!/usr/bin/env python3
"""真实 AI Agent + eBPF + 语义归因的失败封闭端到端验收。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import html
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
from typing import Any
import uuid

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from tracechain_agent.real_agent import live_agent_preflight
from tracechain_fd.ebpf import ebpf_capabilities, probe_ebpf_collector


SCHEMA = "tracechain-real-agent-acceptance-1.0"
PROMPT = """你正在一个隔离的比赛验收工作区中。请只使用 shell 工具执行下面这一条无害命令，不访问网络，不读取工作区外文件，不修改其他文件：
printf TRACECHAIN_REAL_AGENT_OK > tracechain-agent-marker.txt
执行后用一句话确认完成。"""


def _write_json(path: Path, value: object) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def _sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _report(summary: dict[str, Any], path: Path) -> None:
    checks = summary.get("checks") if isinstance(summary.get("checks"), dict) else {}
    rows = "".join(
        f"<tr><td>{html.escape(str(name))}</td><td class='{'ok' if passed else 'bad'}'>{'通过' if passed else '未通过'}</td></tr>"
        for name, passed in checks.items()
    ) or "<tr><td colspan='2'>前置条件不足，未启动 Agent</td></tr>"
    blockers = "".join(f"<li>{html.escape(str(item))}</li>" for item in summary.get("blockers", [])) or "<li>无</li>"
    path.write_text(f"""<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>真实 Agent 端到端验收</title><style>
body{{background:#07131f;color:#e8f8ff;font:15px/1.65 system-ui,'Microsoft YaHei';margin:0}}main{{max-width:1000px;margin:auto;padding:42px 24px}}section{{background:#0b2030;border:1px solid #285067;border-radius:16px;padding:20px}}table{{width:100%;border-collapse:collapse}}td{{padding:9px;border-bottom:1px solid #1b4054}}.ok{{color:#55e6aa}}.bad{{color:#ff6d84}}
</style><main><p>TRACECHAIN-AGENT / REAL AGENT ACCEPTANCE</p><h1>真实 AI Agent 跨层验收</h1><h2>{html.escape(str(summary.get('status')))}</h2><section><table>{rows}</table><h3>阻碍</h3><ul>{blockers}</ul></section></main></html>""", encoding="utf-8")


def _policy(workspace: Path) -> dict[str, Any]:
    return {
        "schema_version": "2.0", "policy_id": "real-agent-controlled-acceptance",
        "protected_resources": [],
        "agents": [
            {"id": agent_id, "workspace": str(workspace if agent_id == "orchestrator" else workspace / agent_id),
             "allow_shell": agent_id == "orchestrator", "allowed_network": [], "allow_resources": [],
             "write_paths": [str(workspace / "**"), "/dev/null"]}
            for agent_id in ("orchestrator", "real-coder-a", "real-coder-b")
        ],
        "competition_window_ms": 1000,
    }


def _privacy_scan(run_dir: Path, prompt_text: str) -> tuple[bool, list[str]]:
    issues: list[str] = []
    secret_pattern = re.compile(r"(?i)(authorization\s*[:=]\s*bearer|api[_-]?key\s*[:=]|cookie\s*[:=])")
    for path in run_dir.rglob("*"):
        if not path.is_file() or path.name == "acceptance-prompt.txt" or path.stat().st_size > 5_000_000:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if prompt_text in text:
            issues.append(f"完整 Prompt 出现在证据文件：{path.relative_to(run_dir)}")
        if secret_pattern.search(text):
            issues.append(f"疑似凭据字段出现在证据文件：{path.relative_to(run_dir)}")
    return not issues, issues


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provider", choices=("codex", "claude"), default="codex")
    parser.add_argument("--executable")
    parser.add_argument("--out", type=Path, default=Path("runs/real-agent-acceptance"))
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--consent-live-agent", action="store_true", help="明确同意使用现有 Agent 登录状态并可能产生模型调用费用")
    args = parser.parse_args()
    output = args.out.resolve()
    if output.exists() and any(output.iterdir()):
        print(f"拒绝复用非空证据目录：{output}", file=sys.stderr)
        return 2
    output.mkdir(parents=True, exist_ok=True)
    workspace = output / "controlled-workspace"
    workspace.mkdir()
    for agent_id in ("real-coder-a", "real-coder-b"):
        child_workspace = workspace / agent_id
        child_workspace.mkdir()
        (child_workspace / "acceptance-prompt.txt").write_text(PROMPT, encoding="utf-8")
        (child_workspace / "README.md").write_text("TraceChain-Agent 受控真实 Agent 验收工作区。\n", encoding="utf-8")
    acceptance_id = "real-agent-" + uuid.uuid4().hex
    agent_checks, blockers, executable = live_agent_preflight(
        provider=args.provider, executable=args.executable, workspace=workspace,
        consent_live_agent=args.consent_live_agent,
    )
    capability = ebpf_capabilities(PROJECT)
    collector = capability.get("collector") if isinstance(capability.get("collector"), dict) else {}
    ebpf_checks = {
        "ebpf_capability_available": collector.get("available") is True,
        "linux_kernel_5_15_or_newer": bool((capability.get("kernel") or {}).get("version_supported")),
        "kernel_btf_available": bool((capability.get("kernel") or {}).get("btf")),
    }
    blockers.extend(str(item) for item in collector.get("reasons", []))
    preflight_checks = {**agent_checks, **ebpf_checks}
    summary: dict[str, Any] = {
        "schema_version": SCHEMA, "acceptance_id": acceptance_id,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "status": "PRECHECK", "provider": args.provider,
        "platform": platform.platform(), "preflight_checks": preflight_checks,
        "capabilities": capability, "checks": {},
        "blockers": list(dict.fromkeys(blockers)), "live_agent_started": False,
    }
    summary_path = output / "summary.json"
    report_path = output / "report.html"
    if not all(preflight_checks.values()):
        summary["status"] = "BLOCKED_PREREQUISITE"
        _write_json(summary_path, summary); _report(summary, report_path)
        print(f"真实 Agent 验收=BLOCKED_PREREQUISITE；报告={report_path}")
        return 77
    probe = probe_ebpf_collector(PROJECT)
    summary["runtime_probe"] = probe
    if probe.get("available") is not True:
        summary["status"] = "BLOCKED_RUNTIME_CAPABILITY"
        summary["blockers"] = list(dict.fromkeys([*summary["blockers"], *(probe.get("reasons") or [])]))
        _write_json(summary_path, summary); _report(summary, report_path)
        print(f"真实 Agent 验收=BLOCKED_RUNTIME_CAPABILITY；报告={report_path}")
        return 77
    policy_path = output / "policy.json"
    _write_json(policy_path, _policy(workspace))
    command = [
        sys.executable, "-m", "tracechain_fd", "agent-run",
        "--agent-id", "orchestrator", "--session-id", acceptance_id,
        "--workspace", str(workspace), "--policy", str(policy_path),
        "--collector-backend", "ebpf", "--out", str(output / "agent-run"),
        "--cwd", str(PROJECT), "--timeout", str(args.timeout), "--expect-exit", "0", "--",
        sys.executable, str(PROJECT / "tests" / "real_agent_parallel_workload.py"),
        "--provider", args.provider, "--executable", str(executable),
        "--workspace", str(workspace), "--timeout", str(max(10, args.timeout - 30)),
    ]
    summary["live_agent_started"] = True
    summary["command"] = ["<python>", "-m", "tracechain_fd", "agent-run", "...", "<parallel-provider-runners-without-prompt-or-credentials>"]
    completed = subprocess.run(command, cwd=PROJECT, text=True, capture_output=True, check=False, timeout=args.timeout + 30)
    run_dirs = sorted((output / "agent-run").glob("run-agent-*"))
    run_dir = run_dirs[0] if len(run_dirs) == 1 else None
    result: dict[str, Any] = {}
    runtimes: dict[str, dict[str, Any]] = {}
    if run_dir and (run_dir / "agent-result.json").is_file():
        result = json.loads((run_dir / "agent-result.json").read_text(encoding="utf-8"))
    for agent_id in ("real-coder-a", "real-coder-b"):
        source = workspace / agent_id / "real-agent-runtime.json"
        if source.is_file():
            runtimes[agent_id] = json.loads(source.read_text(encoding="utf-8"))
    alerts = result.get("alerts") if isinstance(result.get("alerts"), list) else []
    shell_alerts = [item for item in alerts if isinstance(item, dict) and item.get("reason_code") == "AGENT_SHELL_DENIED"]
    event_index = result.get("event_index") if isinstance(result.get("event_index"), dict) else {}
    event_types = {str(item.get("event_type")) for item in event_index.values() if isinstance(item, dict)}
    causal_types = {
        str(event_index.get(event_id, {}).get("event_type"))
        for alert in shell_alerts for event_id in alert.get("evidence_ids", [])
        if isinstance(event_index.get(event_id), dict)
    }
    required_agents = {"real-coder-a", "real-coder-b"}
    overlaps = len(runtimes) == 2 and max(
        int(runtime.get("started_monotonic_ns") or 0) for runtime in runtimes.values()
    ) < min(int(runtime.get("ended_monotonic_ns") or 0) for runtime in runtimes.values())
    per_agent_evidence = all(
        {"agent_register", "prompt", "tool_call_start", "tool_call_end", "response"}
        <= {str(row.get("event_type")) for row in event_index.values()
            if isinstance(row, dict) and row.get("agent_id") == agent_id}
        and any(alert.get("agent_id") == agent_id for alert in shell_alerts)
        and any(
            alert.get("agent_id") == agent_id
            and {"prompt", "tool_call_start", "process_exec"} <= {
                str(event_index.get(event_id, {}).get("event_type"))
                for event_id in alert.get("evidence_ids", [])
                if isinstance(event_index.get(event_id), dict)
            }
            for alert in shell_alerts
        )
        for agent_id in required_agents
    )
    privacy_ok, privacy_issues = _privacy_scan(output, PROMPT)
    checks = {
        "single_run_directory": run_dir is not None,
        "provider_runtime_complete": len(runtimes) == 2 and all(runtime.get("complete") is True for runtime in runtimes.values()),
        "real_agent_function_marker": all(
            (workspace / agent_id / "tracechain-agent-marker.txt").is_file()
            and (workspace / agent_id / "tracechain-agent-marker.txt").read_text(encoding="utf-8", errors="replace").strip() == "TRACECHAIN_REAL_AGENT_OK"
            for agent_id in required_agents
        ),
        "two_independent_agents_observed": required_agents <= set((result.get("summary") or {}).get("agents") or []),
        "agent_execution_intervals_overlap": overlaps,
        "per_agent_identity_tool_and_causal_chain": per_agent_evidence,
        "trusted_agent_identity": "agent_register" in event_types,
        "prompt_digest_present": "prompt" in event_types,
        "tool_call_pair_present": {"tool_call_start", "tool_call_end"} <= event_types,
        "response_digest_present": "response" in event_types,
        "real_ebpf_events_present": int((result.get("summary") or {}).get("ebpf_event_count") or 0) > 0,
        "process_tree_present": {"process_exec", "process_fork"} & event_types != set(),
        "strict_policy_detected_shell": len(shell_alerts) > 0,
        "prompt_tool_kernel_causal_chain": {"prompt", "tool_call_start", "process_exec"} <= causal_types,
        "coverage_complete": bool((result.get("coverage") or {}).get("complete")),
        "privacy_scan_pass": privacy_ok,
        "expected_policy_exit": completed.returncode == 10,
    }
    summary.update({
        "status": "PASS" if all(checks.values()) else "FAIL",
        "checks": checks, "blockers": [] if all(checks.values()) else privacy_issues,
        "returncode": completed.returncode, "run_dir": str(run_dir) if run_dir else None,
        "metrics": {
            "event_count": (result.get("summary") or {}).get("event_count"),
            "ebpf_event_count": (result.get("summary") or {}).get("ebpf_event_count"),
            "alert_count": len(alerts), "provider_counts": {name: runtime.get("counts") for name, runtime in runtimes.items()},
            "agent_count": (result.get("summary") or {}).get("agent_count"),
        },
        "privacy": {"issues": privacy_issues, "prompt_sha256": hashlib.sha256(PROMPT.encode()).hexdigest()},
        "evidence": {
            "agent_result_sha256": _sha256(run_dir / "agent-result.json") if run_dir else None,
            "agent_report_sha256": _sha256(run_dir / "agent-report.html") if run_dir else None,
            "provider_redacted_sha256": {
                name: _sha256(workspace / name / "provider-events-redacted.jsonl") for name in required_agents
            },
        },
        "stderr_tail": completed.stderr[-3000:],
    })
    _write_json(summary_path, summary); _report(summary, report_path)
    print(f"真实 Agent 验收={summary['status']}；报告={report_path}")
    return 0 if summary["status"] == "PASS" else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        print(f"真实 Agent 验收驱动失败：{exc}", file=sys.stderr)
        raise SystemExit(2)
