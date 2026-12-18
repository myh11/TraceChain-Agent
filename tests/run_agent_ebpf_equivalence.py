#!/usr/bin/env python3
"""同一 proj32 工作负载的 strace/eBPF 跨后端语义等价严格验收。"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import html
import json
from pathlib import Path
import platform
import subprocess
import sys
from typing import Any

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from tracechain_fd.ebpf import _validate_ebpf_stats, ebpf_capabilities, probe_ebpf_collector


CASES = ("normal", "all", "create_readonly")
STABLE_OBJECT_KEYS = (
    "path", "resource_id", "rule_id", "endpoint", "workspace", "previous_agent",
)


def write_json(path: Path, value: object) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def read_object(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"不是 JSON 对象：{path}")
    return value


def alert_signature(alert: dict[str, Any]) -> str:
    """删除 PID/FD/事件号等运行噪声，保留检测语义和实际操作对象。"""
    object_value = alert.get("object") if isinstance(alert.get("object"), dict) else {}
    stable_object = {
        key: object_value[key]
        for key in STABLE_OBJECT_KEYS
        if key in object_value and isinstance(object_value[key], (str, int, float, bool))
    }
    reason_code = str(alert.get("reason_code") or "")
    agent_id = str(alert.get("agent_id") or "")
    if reason_code in {"MULTI_AGENT_CONCURRENT_MUTATION", "MULTI_AGENT_WRITE_INTENT_OVERLAP"}:
        previous = str(object_value.get("previous_agent") or "")
        participants = sorted(item for item in (agent_id, previous) if item)
        stable_object.pop("previous_agent", None)
        stable_object["participants"] = "|".join(participants)
        agent_id = ""
    payload = {
        "reason_code": reason_code,
        "agent_id": agent_id,
        "object": stable_object,
    }
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def result_signatures(result: dict[str, Any]) -> Counter[str]:
    alerts = result.get("alerts") if isinstance(result.get("alerts"), list) else []
    return Counter(alert_signature(item) for item in alerts if isinstance(item, dict))


def compare_case(
    case: str, strace_run: dict[str, Any], ebpf_run: dict[str, Any],
    strace_result: dict[str, Any], ebpf_result: dict[str, Any],
    ebpf_stats: dict[str, Any], ebpf_lifecycle: dict[str, Any],
) -> dict[str, Any]:
    strace_signatures = result_signatures(strace_result)
    ebpf_signatures = result_signatures(ebpf_result)
    strace_coverage = strace_result.get("coverage") if isinstance(strace_result.get("coverage"), dict) else {}
    ebpf_coverage = ebpf_result.get("coverage") if isinstance(ebpf_result.get("coverage"), dict) else {}
    stats_complete = _validate_ebpf_stats(ebpf_stats) if isinstance(ebpf_stats, dict) else False
    strace_unlink_gap = case == "all" and _strace_unlink_only_gap(strace_result)
    strace_checks = strace_run.get("checks") if isinstance(strace_run.get("checks"), dict) else {}
    strace_case_valid = strace_run.get("passed") is True or bool(
        strace_unlink_gap and strace_checks.get("coverage_complete") is False
        and all(value is True for name, value in strace_checks.items() if name != "coverage_complete")
    )
    checks = {
        "strace_case_passed_or_declared_unlink_gap": strace_case_valid,
        "ebpf_case_passed": ebpf_run.get("passed") is True,
        "backend_identity": strace_run.get("backend") == "strace" and ebpf_run.get("backend") == "ebpf",
        "decision_equivalent": strace_result.get("decision") == ebpf_result.get("decision"),
        "alert_semantics_equivalent": strace_signatures == ebpf_signatures,
        "agent_count_equivalent": (
            int((strace_result.get("summary") or {}).get("agent_count") or 0)
            == int((ebpf_result.get("summary") or {}).get("agent_count") or 0)
        ),
        "function_preserved": (
            strace_result.get("function_status") == "pass"
            and ebpf_result.get("function_status") == "pass"
        ),
        "ebpf_coverage_complete": ebpf_coverage.get("complete") is True,
        "ebpf_unlink_kernel_path_proved": case != "all" or _ebpf_unlink_kernel_path_proved(ebpf_result),
        "strace_coverage_complete_or_unlink_only_gap": (
            strace_coverage.get("complete") is True or strace_unlink_gap
        ),
        "ebpf_stats_complete": stats_complete,
        "ebpf_zero_loss": int(ebpf_stats.get("lost_events") or 0) == 0,
        "ebpf_lifecycle_completed": ebpf_lifecycle.get("state") == "COMPLETED",
    }
    missing = list((strace_signatures - ebpf_signatures).elements())
    extra = list((ebpf_signatures - strace_signatures).elements())
    return {
        "case": case, "passed": all(checks.values()), "checks": checks,
        "strace": {
            "decision": strace_result.get("decision"),
            "event_count": int((strace_result.get("summary") or {}).get("event_count") or 0),
            "alert_count": sum(strace_signatures.values()),
        },
        "ebpf": {
            "decision": ebpf_result.get("decision"),
            "event_count": int((ebpf_result.get("summary") or {}).get("event_count") or 0),
            "alert_count": sum(ebpf_signatures.values()),
            "lost_events": int(ebpf_stats.get("lost_events") or 0),
        },
        "missing_signatures": missing[:16], "extra_signatures": extra[:16],
        "strace_unlink_only_coverage_gap": strace_unlink_gap,
    }


def _strace_unlink_only_gap(result: dict[str, Any]) -> bool:
    """Only the known strace unlink object gap may be dominated by eBPF."""
    coverage = result.get("coverage") if isinstance(result.get("coverage"), dict) else {}
    index = result.get("event_index") if isinstance(result.get("event_index"), dict) else {}
    incomplete = {
        event_id: event for event_id, event in index.items()
        if isinstance(event, dict) and event.get("coverage_complete") is False
    }
    if coverage.get("complete") is not False or not incomplete:
        return False
    if not all(
        isinstance(event.get("attributes"), dict)
        and event["attributes"].get("syscall") in {"unlink", "unlinkat"}
        for event in incomplete.values()
    ):
        return False
    return set(coverage.get("issues") or []) == {
        f"事件 {event_id} 标记为证据不完整" for event_id in incomplete
    }


def _ebpf_unlink_kernel_path_proved(result: dict[str, Any]) -> bool:
    """The all case needs an actual successful unlink with a kernel-time path."""
    index = result.get("event_index") if isinstance(result.get("event_index"), dict) else {}
    return any(
        isinstance(event, dict)
        and event.get("source") == "ebpf"
        and event.get("event_type") == "file_unlink"
        and event.get("coverage_complete") is True
        and isinstance(event.get("attributes"), dict)
        and event["attributes"].get("return_value") == 0
        and isinstance(event.get("object"), dict)
        and event["object"].get("path_resolution") == "kernel_unlink_dentry"
        and isinstance(event["object"].get("canonical_path"), str)
        and event["object"]["canonical_path"].startswith("/")
        for event in index.values()
    )


def run_backend(backend: str, output: Path, timeout: int) -> dict[str, Any]:
    command = [
        sys.executable, str(PROJECT / "tests" / "run_agent_integration.py"),
        "--backend", backend, "--out", str(output),
    ]
    for case in CASES:
        command.extend(("--case", case))
    completed = subprocess.run(
        command, cwd=PROJECT, text=True, capture_output=True, check=False, timeout=timeout,
    )
    summary_path = output / "summary.json"
    summary = read_object(summary_path) if summary_path.is_file() else {}
    return {
        "command": command, "returncode": completed.returncode,
        "stdout": completed.stdout[-4000:], "stderr": completed.stderr[-4000:],
        "summary": summary,
    }


def indexed_runs(payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
    summary = payload.get("summary") if isinstance(payload.get("summary"), dict) else {}
    runs = summary.get("runs") if isinstance(summary.get("runs"), list) else []
    return {
        str(item.get("case")): item for item in runs
        if isinstance(item, dict) and str(item.get("case") or "") in CASES
    }


def load_result(run: dict[str, Any], allowed_root: Path) -> tuple[dict[str, Any], Path]:
    relative = str(run.get("result_path") or "")
    path = (PROJECT / relative).resolve()
    try:
        # 验收输出可位于独立挂载点；只接受本轮输出树中的文件。
        path.relative_to(allowed_root.resolve())
    except ValueError as exc:
        raise ValueError(f"结果路径越界：{relative}") from exc
    return read_object(path), path


def write_report(summary: dict[str, Any], destination: Path) -> None:
    rows = "".join(
        "<tr><td>" + html.escape(str(item.get("case"))) + "</td><td class='"
        + ("ok" if item.get("passed") else "bad") + "'>"
        + ("等价" if item.get("passed") else "不等价") + "</td><td>"
        + html.escape(str((item.get("strace") or {}).get("decision"))) + "</td><td>"
        + html.escape(str((item.get("ebpf") or {}).get("decision"))) + "</td><td>"
        + str((item.get("ebpf") or {}).get("lost_events", "—")) + "</td></tr>"
        for item in summary.get("comparisons", []) if isinstance(item, dict)
    )
    destination.write_text(f"""<!doctype html><html lang='zh-CN'><meta charset='utf-8'>
<title>TraceChain-Agent eBPF/strace 语义等价验收</title><style>
body{{margin:0;background:#061019;color:#eaffff;font:15px/1.65 system-ui,"Microsoft YaHei"}}main{{max-width:1040px;margin:auto;padding:44px 24px}}section{{padding:20px;border:1px solid #24536b;border-radius:16px;background:#0a2130}}h1{{font-size:38px}}table{{width:100%;border-collapse:collapse}}th,td{{padding:10px;border-bottom:1px solid #183d50;text-align:left}}.ok{{color:#4debc4}}.bad{{color:#ff6b80}}pre{{white-space:pre-wrap;word-break:break-word}}
</style><main><p>TRACECHAIN-AGENT / PROJ32 BACKEND EQUIVALENCE</p><h1>eBPF 与 strace 跨后端语义等价验收</h1><h2>{html.escape(str(summary.get('status')))}</h2>
<p>同一 normal/all/create_readonly 多智能体工作负载分别由 strace 与 eBPF 采集；仅比较稳定语义，不比较 PID、FD、事件号等运行噪声。eBPF 丢失或覆盖不完整一律失败。strace 的 unlink 路径缺口仅在逐事件确认且 eBPF 内核路径证据完整时记为已声明的基线限制，不把 strace 自身结果改成通过。</p><section><table><thead><tr><th>场景</th><th>结果</th><th>strace</th><th>eBPF</th><th>eBPF 丢失</th></tr></thead><tbody>{rows or '<tr><td colspan="5">能力不足，未执行工作负载</td></tr>'}</tbody></table><pre>{html.escape(json.dumps(summary.get('blockers', []), ensure_ascii=False, indent=2))}</pre></section></main></html>""", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("runs/agent-ebpf-equivalence"))
    parser.add_argument("--timeout", type=int, default=240)
    args = parser.parse_args()
    output = args.out.resolve()
    if output.exists() and any(output.iterdir()):
        print(f"跨后端等价验收拒绝复用非空目录：{output}", file=sys.stderr)
        return 2
    output.mkdir(parents=True, exist_ok=True)
    capability = ebpf_capabilities(PROJECT)
    collector = capability.get("collector") if isinstance(capability.get("collector"), dict) else {}
    summary: dict[str, Any] = {
        "schema_version": "tracechain-agent-ebpf-equivalence-1.0",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "platform": platform.platform(), "capabilities": capability,
        "workloads_executed": False, "comparisons": [],
    }
    if platform.system() != "Linux":
        summary.update({"status": "BLOCKED_PREREQUISITE", "blockers": ["必须在真实 Linux/WSL2 Linux 运行"]})
        write_json(output / "summary.json", summary); write_report(summary, output / "report.html")
        return 77
    if not collector.get("available"):
        summary.update({
            "status": "BLOCKED_RUNTIME_CAPABILITY",
            "blockers": [str(item) for item in collector.get("reasons", [])],
        })
        write_json(output / "summary.json", summary); write_report(summary, output / "report.html")
        print("跨后端等价验收=BLOCKED_RUNTIME_CAPABILITY；工作负载未执行")
        return 77
    probe = probe_ebpf_collector(PROJECT, capability=capability)
    summary["runtime_probe"] = probe
    if probe.get("available") is not True:
        summary.update({
            "status": "BLOCKED_RUNTIME_PROBE",
            "blockers": [str(item) for item in probe.get("reasons", [])],
        })
        write_json(output / "summary.json", summary); write_report(summary, output / "report.html")
        print("跨后端等价验收=BLOCKED_RUNTIME_PROBE；工作负载未执行")
        return 77
    try:
        strace_payload = run_backend("strace", output / "strace", args.timeout)
        ebpf_payload = run_backend("ebpf", output / "ebpf", args.timeout)
        summary["workloads_executed"] = True
        summary["drivers"] = {"strace": strace_payload, "ebpf": ebpf_payload}
        strace_runs, ebpf_runs = indexed_runs(strace_payload), indexed_runs(ebpf_payload)
        comparisons: list[dict[str, Any]] = []
        for case in CASES:
            if case not in strace_runs or case not in ebpf_runs:
                raise ValueError(f"缺少场景结果：{case}")
            strace_result, _ = load_result(strace_runs[case], output)
            ebpf_result, ebpf_result_path = load_result(ebpf_runs[case], output)
            raw = ebpf_result_path.parent / "raw"
            comparisons.append(compare_case(
                case, strace_runs[case], ebpf_runs[case], strace_result, ebpf_result,
                read_object(raw / "ebpf-stats.json"),
                read_object(raw / "ebpf-lifecycle.json"),
            ))
        driver_ok = strace_payload["returncode"] in {0, 1} and ebpf_payload["returncode"] == 0
        passed = driver_ok and len(comparisons) == len(CASES) and all(item["passed"] for item in comparisons)
        summary.update({
            "status": "PASS" if passed else "FAIL", "comparisons": comparisons,
            "metrics": {
                "case_count": len(comparisons),
                "equivalent_cases": sum(item["passed"] is True for item in comparisons),
                "semantic_equivalence_rate": round(
                    100.0 * sum(item["passed"] is True for item in comparisons) / max(1, len(comparisons)), 3
                ),
                "ebpf_lost_events": sum(int((item.get("ebpf") or {}).get("lost_events") or 0) for item in comparisons),
            },
            "blockers": [] if passed else ["跨后端稳定语义、声明的 strace 删除路径缺口、功能或 eBPF 完整性不一致"],
        })
        exit_code = 0 if passed else 1
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        summary.update({"status": "FAIL", "blockers": [str(exc)]})
        exit_code = 1
    write_json(output / "summary.json", summary)
    write_report(summary, output / "report.html")
    print(f"跨后端等价验收={summary['status']}；报告={output / 'report.html'}")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
