"""将检测结果转换为可供 CI 阻断、基线迁移和代码扫描平台读取的门禁产物。"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Iterable


EXIT_SECURITY = 10
EXIT_EVIDENCE = 11
EXIT_FUNCTION = 12


def load_result_path(path: Path) -> dict[str, Any]:
    candidate = path / "result.json" if path.is_dir() else path
    data = json.loads(candidate.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not data.get("policy_decision"):
        raise ValueError(f"不是有效的 TraceChain-FD result.json：{candidate}")
    return data


def _role_by_boundary(result: dict[str, Any]) -> dict[str, str]:
    return {str(item.get("boundary_id")): str(item.get("role_id") or "unknown-role") for item in result.get("boundaries", []) if isinstance(item, dict)}


def finding_key(result: dict[str, Any], finding: dict[str, Any]) -> str:
    roles = _role_by_boundary(result)
    parts = (
        str(finding.get("rule_id") or "unknown-rule"),
        str(finding.get("resource_id") or "unknown-resource"),
        roles.get(str(finding.get("boundary_id")), "unknown-role"),
        str(finding.get("reason_code") or "UNKNOWN_REASON"),
    )
    return "|".join(parts)


def finding_inventory(results: Iterable[dict[str, Any]]) -> Counter[str]:
    inventory: Counter[str] = Counter()
    for result in results:
        for finding in result.get("findings", []):
            if isinstance(finding, dict) and finding.get("decision", "VIOLATION") == "VIOLATION":
                inventory[finding_key(result, finding)] += 1
    return inventory


def _source_location(result: dict[str, Any], finding: dict[str, Any]) -> dict[str, object] | None:
    locations = result.get("source_mapping", {}).get("event_locations", {})
    for event_id in finding.get("evidence_ids", []):
        primary = locations.get(str(event_id), {}).get("primary", {})
        if primary.get("source_file") and primary.get("source_line"):
            return {"file": primary["source_file"], "line": int(primary["source_line"]), "function": primary.get("function")}
    return None


def evaluate_gate(
    results: list[dict[str, Any]], baseline_results: list[dict[str, Any]] | None = None,
    *, require_function: bool = True,
) -> dict[str, Any]:
    if not results:
        raise ValueError("门禁至少需要一个检测结果")
    current = finding_inventory(results)
    baseline = finding_inventory(baseline_results or [])
    baseline_mode = baseline_results is not None
    regressions = ({key: count - baseline.get(key, 0) for key, count in current.items() if count > baseline.get(key, 0)} if baseline_mode else {})
    remaining_regressions = Counter(regressions)
    incomplete = []
    function_failures = []
    run_rows = []
    finding_rows = []
    for result in results:
        run_id = str(result.get("run_id") or "unknown-run")
        coverage_ok = result.get("coverage_status") == "within_declared_scope" and result.get("pipeline_status", "complete") == "complete"
        decision = str(result.get("policy_decision"))
        if not coverage_ok or decision in {"INCONCLUSIVE", "NOT_APPLICABLE"}:
            incomplete.append(run_id)
        function_status = result.get("verification", {}).get("function_status")
        if require_function and function_status == "fail":
            function_failures.append(run_id)
        run_rows.append({
            "run_id": run_id, "policy_decision": decision,
            "coverage_status": result.get("coverage_status"),
            "pipeline_status": result.get("pipeline_status"),
            "function_status": function_status,
            "finding_count": len(result.get("findings", [])),
        })
        for finding in result.get("findings", []):
            if not isinstance(finding, dict):
                continue
            key = finding_key(result, finding)
            should_report = not baseline_mode or remaining_regressions.get(key, 0) > 0
            if should_report:
                finding_rows.append({
                    "fingerprint": key, "run_id": run_id,
                    "rule_id": finding.get("rule_id"), "resource_id": finding.get("resource_id"),
                    "reason_code": finding.get("reason_code"),
                    "location": _source_location(result, finding),
                })
                if baseline_mode:
                    remaining_regressions[key] -= 1
    security_failed = bool(regressions) if baseline_mode else bool(current)
    if function_failures:
        status, exit_code, reason = "BLOCK", EXIT_FUNCTION, "正常功能检查失败"
    elif incomplete:
        status, exit_code, reason = "BLOCK", EXIT_EVIDENCE, "证据或覆盖不完整"
    elif security_failed:
        status, exit_code, reason = "BLOCK", EXIT_SECURITY, "发现新增敏感 FD 暴露" if baseline_mode else "发现敏感 FD 暴露"
    else:
        status, exit_code, reason = "PASS", 0, "未发现门禁范围内的新增风险" if baseline_mode else "安全、证据与功能门槛均通过"
    return {
        "schema_version": "gate-1.0",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "status": status, "exit_code": exit_code, "reason": reason,
        "mode": "baseline-diff" if baseline_mode else "strict",
        "summary": {
            "run_count": len(results), "finding_count": sum(current.values()),
            "finding_type_count": len(current), "baseline_finding_count": sum(baseline.values()),
            "regression_count": sum(regressions.values()), "incomplete_run_count": len(incomplete),
            "function_failure_count": len(function_failures),
            "blocking_finding_count": sum(regressions.values()) if baseline_mode else sum(current.values()),
        },
        "runs": run_rows,
        "finding_fingerprints": [{"fingerprint": key, "count": count} for key, count in sorted(current.items())],
        "regressions": [{"fingerprint": key, "new_occurrences": count} for key, count in sorted(regressions.items())],
        "reported_findings": finding_rows,
    }


def to_sarif(gate: dict[str, Any]) -> dict[str, Any]:
    results = []
    for finding in gate.get("reported_findings", []):
        item: dict[str, Any] = {
            "ruleId": f"TraceChain-FD/{finding.get('reason_code') or 'FD_EXPOSURE'}",
            "level": "error",
            "message": {"text": f"敏感资源 {finding.get('resource_id')} 在执行边界仍有未保护入口（{finding.get('reason_code')}）"},
            "partialFingerprints": {"tracechainFinding": finding["fingerprint"]},
            "properties": {"run_id": finding.get("run_id"), "policy_rule": finding.get("rule_id")},
        }
        location = finding.get("location")
        if location:
            item["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": location["file"]}, "region": {"startLine": location["line"]}}}]
        results.append(item)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "TraceChain-FD", "informationUri": "https://localhost/tracechain-fd", "rules": []}},
            "automationDetails": {"id": f"tracechain-fd/{gate.get('mode', 'strict')}"},
            "results": results,
            "properties": {"gateStatus": gate.get("status"), "gateReason": gate.get("reason")},
        }],
    }


def write_gate_artifacts(gate: dict[str, Any], output: Path) -> tuple[Path, Path]:
    output.mkdir(parents=True, exist_ok=True)
    json_path = output / "gate.json"
    sarif_path = output / "tracechain-fd.sarif"
    json_path.write_text(json.dumps(gate, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    sarif_path.write_text(json.dumps(to_sarif(gate), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return json_path, sarif_path
