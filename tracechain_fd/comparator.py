"""多次独立运行的语义对照；不使用 PID、FD 编号或场景名作判定依据。"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def _policy_signature(policy: dict[str, Any]) -> dict[str, object]:
    return {
        "resources": sorted(str(item["id"]) for item in policy.get("protected_resources", [])),
        "roles": sorted((str(item["id"]), str(item.get("sha256"))) for item in policy.get("target_roles", [])),
        "rules": sorted((str(rule.get("id")), str(rule.get("target_role")), str(rule.get("resource_id")), str(rule.get("effect"))) for rule in policy.get("rules", [])),
        "allows": sorted((str(item.get("target_role")), str(item.get("resource_id"))) for item in policy.get("allow_inherited", [])),
    }


def _semantic_signature(policy: dict[str, Any]) -> dict[str, object]:
    """不含目标二进制摘要的策略语义，用于给出精确的不兼容原因。"""
    return {
        "resources": sorted(str(item["id"]) for item in policy.get("protected_resources", [])),
        "roles": sorted(str(item["id"]) for item in policy.get("target_roles", [])),
        "rules": sorted((str(rule.get("id")), str(rule.get("target_role")), str(rule.get("resource_id")), str(rule.get("effect"))) for rule in policy.get("rules", [])),
        "allows": sorted((str(item.get("target_role")), str(item.get("resource_id"))) for item in policy.get("allow_inherited", [])),
    }


def _target_signature(policy: dict[str, Any]) -> list[tuple[str, str]]:
    return sorted((str(item["id"]), str(item.get("sha256"))) for item in policy.get("target_roles", []))


def compare_runs(run_dirs: list[Path]) -> dict[str, Any]:
    if len(run_dirs) < 2:
        raise ValueError("至少提供两次运行才能比较")
    rows: list[dict[str, Any]] = []
    semantic_signatures: list[dict[str, object]] = []
    target_signatures: list[list[tuple[str, str]]] = []
    hashes: list[str | None] = []
    analyzer_versions: list[str | None] = []
    for run_dir in run_dirs:
        result = json.loads((run_dir / "result.json").read_text(encoding="utf-8"))
        manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
        policy = json.loads((run_dir / "policy.json").read_text(encoding="utf-8"))
        semantic_signatures.append(_semantic_signature(policy))
        target_signatures.append(_target_signature(policy))
        hashes.append(manifest.get("secret_sha256"))
        analyzer_versions.append(result.get("analyzer_version"))
        verification = result.get("verification", {})
        rows.append({
            "run_id": str(result.get("run_id", run_dir.name)), "fixture_case": manifest.get("fixture_case"),
            "policy_decision": str(result.get("policy_decision")),
            "repair_status": str(verification.get("repair_status", "缺少验证")),
            "function_status": str(verification.get("function_status", "缺少验证")),
            "finding_count": len(result.get("findings", [])),
        })
    notes: list[str] = []
    checks = {
        "policy_semantics": all(item == semantic_signatures[0] for item in semantic_signatures[1:]),
        "target_programs": all(item == target_signatures[0] for item in target_signatures[1:]),
        "input_digest": all(item == hashes[0] for item in hashes[1:]),
        "analyzer_version": all(item == analyzer_versions[0] for item in analyzer_versions[1:]),
    }
    compatible = all(checks.values())
    if not compatible:
        notes.append("策略语义、目标程序摘要、虚构输入摘要或分析器版本不一致，拒绝给出修复优劣结论。")
        labels = {
            "policy_semantics": "策略资源、角色或允许/禁止规则不一致。",
            "target_programs": "目标程序摘要不一致。",
            "input_digest": "虚构输入摘要不一致。",
            "analyzer_version": "分析器版本不一致。",
        }
        notes.extend(labels[key] for key, passed in checks.items() if not passed)
    else:
        notes.append("已核对资源标识、目标角色及程序摘要、允许/禁止规则、虚构输入摘要和分析器版本；未按 PID 或 FD 编号匹配。")
    if any(row["policy_decision"] == "INCONCLUSIVE" for row in rows):
        notes.append("至少一条运行不完整，不能作为修复通过证据。")
    return {"schema_version": "1.0", "compatible": compatible, "compatibility_checks": checks, "runs": rows, "notes": notes}
