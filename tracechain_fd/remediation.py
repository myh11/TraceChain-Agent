"""根据检测证据生成可审计的修复方案，并联合验证安全性与功能。

本模块只消费分析器已经重建出的事实，不根据测试场景名或预期答案作判断。
strace 无法可靠恢复源码行号，因此建议只定位到执行边界、FD、打开实例和事件编号。
"""
from __future__ import annotations

import hashlib
from typing import Any


_RECIPES: dict[str, dict[str, object]] = {
    "DUP_CLEARED_CLOEXEC": {
        "title": "封闭复制产生的未保护别名",
        "primary_fix": "创建别名时原子设置执行时关闭；不能原子设置时，复制后立即设置 FD_CLOEXEC。",
        "alternatives": ["使用 dup3(oldfd, newfd, O_CLOEXEC)", "对每个保留别名调用 fcntl(fd, F_SETFD, FD_CLOEXEC)", "若子程序无需该入口，在 exec 前关闭全部同源别名"],
        "c": "if (dup3(src_fd, dst_fd, O_CLOEXEC) == -1) { /* 处理错误 */ }\n/* 或：fcntl(dst_fd, F_SETFD, FD_CLOEXEC); */",
        "python": "alias_fd = os.dup(source_fd)\nos.set_inheritable(alias_fd, False)",
    },
    "F_SETFD_CLEARED": {
        "title": "阻止 F_SETFD 清除执行时关闭标志",
        "primary_fix": "不要在执行边界前清除 FD_CLOEXEC；设置标志时保留已有位。",
        "alternatives": ["删除清除 FD_CLOEXEC 的调用", "读取 F_GETFD 后按位加入 FD_CLOEXEC", "不再需要时直接关闭该入口"],
        "c": "int flags = fcntl(fd, F_GETFD);\nif (flags == -1 || fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == -1) { /* 处理错误 */ }",
        "python": "os.set_inheritable(fd, False)",
    },
    "FIONCLEX_CLEARED": {
        "title": "用 FIOCLEX 恢复执行时关闭保护",
        "primary_fix": "移除 FIONCLEX，改用 FIOCLEX 或等价的 FD_CLOEXEC 设置。",
        "alternatives": ["调用 ioctl(fd, FIOCLEX)", "调用 fcntl(fd, F_SETFD, FD_CLOEXEC)", "执行前关闭该入口"],
        "c": "if (ioctl(fd, FIOCLEX) == -1) { /* 处理错误 */ }",
        "python": "os.set_inheritable(fd, False)",
    },
    "SCM_RIGHTS_WITHOUT_CLOEXEC": {
        "title": "保护 SCM_RIGHTS 接收的外部入口",
        "primary_fix": "接收控制消息时原子请求 MSG_CMSG_CLOEXEC，并复核每个接收 FD。",
        "alternatives": ["recvmsg(..., MSG_CMSG_CLOEXEC)", "逐个为接收 FD 设置 FD_CLOEXEC", "拒绝来源或用途不明的外部入口"],
        "c": "ssize_t n = recvmsg(sock, &msg, MSG_CMSG_CLOEXEC);\n/* 遍历控制消息并验证每个收到的 FD */",
        "python": "data, ancdata, flags, addr = sock.recvmsg(bufsize, ancbufsize, socket.MSG_CMSG_CLOEXEC)",
    },
    "LIVE_ALIAS_AT_EXEC": {
        "title": "在执行边界前消除全部存活入口",
        "primary_fix": "从资源打开开始设置 O_CLOEXEC，并在 exec 前覆盖同一打开实例派生出的全部别名。",
        "alternatives": ["open/openat 使用 O_CLOEXEC", "对全部同源别名设置 FD_CLOEXEC", "使用 close_range 或显式关闭不需要的入口"],
        "c": "int fd = open(path, O_RDONLY | O_CLOEXEC);\n/* exec 前复核并关闭或保护所有派生别名 */",
        "python": "fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)\nos.set_inheritable(fd, False)",
    },
}


def _stable_action_id(key: tuple[str, str, str]) -> str:
    digest = hashlib.sha256("\0".join(key).encode("utf-8")).hexdigest()[:10]
    return f"repair-{digest}"


def build_remediation_plan(result: dict[str, Any]) -> dict[str, Any]:
    """构建确定性的别名感知修复计划；证据不完整时绝不宣称无需修复。"""
    findings = [item for item in result.get("findings", []) if isinstance(item, dict)]
    decision = str(result.get("policy_decision", "INCONCLUSIVE"))
    complete = result.get("coverage_status") == "within_declared_scope"
    if not complete or decision == "INCONCLUSIVE":
        status = "BLOCKED_EVIDENCE"
    elif findings:
        status = "ACTION_REQUIRED"
    elif decision == "PASS":
        status = "NOT_NEEDED"
    else:
        status = "BLOCKED_EVIDENCE"

    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for finding in findings:
        key = (
            str(finding.get("boundary_id", "未知边界")),
            str(finding.get("resource_id", "未知资源")),
            str(finding.get("reason_code", "UNKNOWN")),
        )
        groups.setdefault(key, []).append(finding)

    actions: list[dict[str, Any]] = []
    covered = 0
    all_open_ids: set[str] = set()
    residual_count = 0
    reason_counts: dict[str, int] = {}
    uncovered_reasons: set[str] = set()
    source_mapping = result.get("source_mapping") if isinstance(result.get("source_mapping"), dict) else {}
    event_locations = source_mapping.get("event_locations") if isinstance(source_mapping.get("event_locations"), dict) else {}
    for key in sorted(groups):
        boundary_id, resource_id, reason_code = key
        group = groups[key]
        recipe = _RECIPES.get(reason_code)
        slots: list[dict[str, object]] = []
        seen_slots: set[tuple[str, str]] = set()
        evidence_ids: list[str] = []
        finding_ids: list[str] = []
        for finding in group:
            finding_ids.append(str(finding.get("finding_id", "未知")))
            evidence_ids.extend(str(value) for value in finding.get("evidence_ids", []))
            for slot in finding.get("residual_slots", []):
                if not isinstance(slot, dict):
                    continue
                marker = (str(slot.get("fd", "未知")), str(slot.get("open_id", "未知")))
                if marker in seen_slots:
                    continue
                seen_slots.add(marker)
                slots.append({"fd": slot.get("fd"), "open_id": slot.get("open_id"), "cloexec": slot.get("cloexec")})
                all_open_ids.add(marker[1])
        reason_counts[reason_code] = reason_counts.get(reason_code, 0) + len(group)
        residual_count += len(slots)
        if recipe is None:
            uncovered_reasons.add(reason_code)
            recipe = {
                "title": "人工复核未知传播原因",
                "primary_fix": "当前版本没有该原因的安全修复模板；请保持结果为未完成并人工复核证据。",
                "alternatives": [], "c": "/* 无自动模板：请勿据此直接修改源码 */", "python": "# 无自动模板：请勿据此直接修改源码",
            }
        else:
            covered += len(group)
        source_locations: list[dict[str, object]] = []
        seen_locations: set[tuple[str, object, str]] = set()
        for event_id in dict.fromkeys(evidence_ids):
            location = event_locations.get(event_id)
            primary = location.get("primary") if isinstance(location, dict) else None
            if not isinstance(primary, dict) or not primary.get("resolved"):
                continue
            marker = (str(primary.get("source_file")), primary.get("source_line"), str(primary.get("function")))
            if marker in seen_locations:
                continue
            seen_locations.add(marker)
            source_locations.append({
                "event_id": event_id, "source_file": primary.get("source_file"),
                "source_line": primary.get("source_line"), "function": primary.get("function"),
                "module": primary.get("module"), "project_frame": primary.get("project_frame"),
            })
        exact_project_locations = [item for item in source_locations if item.get("project_frame") and item.get("source_line") is not None]
        project_locations = [item for item in source_locations if item.get("project_frame")]
        best_location = (exact_project_locations or project_locations or source_locations or [None])[0]
        location_hint = (
            f"调试符号定位：{best_location['source_file']}:{best_location.get('source_line') or '?'}"
            f"（{best_location.get('function') or '未知函数'}，事件 {best_location['event_id']}）。"
            if best_location else "依据系统调用事件定位；当前没有可用调试符号，无法可靠给出源码行号。"
        )
        actions.append({
            "action_id": _stable_action_id(key), "priority": "P0", "title": recipe["title"],
            "reason_code": reason_code, "resource_id": resource_id, "boundary_id": boundary_id,
            "finding_ids": sorted(set(finding_ids)), "residual_slots": slots,
            "open_ids": sorted({str(slot["open_id"]) for slot in slots}),
            "evidence_ids": list(dict.fromkeys(evidence_ids)),
            "location_hint": location_hint, "source_locations": source_locations,
            "primary_fix": recipe["primary_fix"], "alternatives": recipe["alternatives"],
            "snippets": {"c": recipe["c"], "python": recipe["python"]},
            "verification_checks": ["目标执行边界不再保留该资源的任何同源 FD", "辅助程序退出码与标准输出保持预期", "采集与分析证据完整，结论不是 INCONCLUSIVE"],
        })

    total = len(findings)
    rate = round(covered / total * 100, 2) if total else (100.0 if status == "NOT_NEEDED" else 0.0)
    return {
        "schema_version": "1.0", "engine": "evidence-driven-alias-aware", "status": status,
        "source_run_id": result.get("run_id"), "actions": actions,
        "coverage": {
            "finding_total": total, "covered_findings": covered, "coverage_rate": rate,
            "residual_slot_count": residual_count, "distinct_open_id_count": len(all_open_ids),
            "reason_counts": dict(sorted(reason_counts.items())), "uncovered_reason_codes": sorted(uncovered_reasons),
        },
        "guardrails": [
            "建议由真实检测证据生成，不使用场景名称或预期答案。",
            "本计划不会自动修改任意业务源码；只有 strace -k 与调试符号解析成功时才展示源码行。",
            "必须重新采集修复版本，同时通过安全性与功能完整性验证。",
            "证据不完整或出现未知原因时，不得默认修复成功。",
        ],
    }


def validate_remediation(
    before_result: dict[str, Any], candidate_result: dict[str, Any],
    overfixed_result: dict[str, Any] | None = None, *, compatible: bool = True,
) -> dict[str, Any]:
    """验证候选修复是否同时满足安全、功能和证据要求。"""
    plan = build_remediation_plan(before_result)
    candidate_verification = candidate_result.get("verification") if isinstance(candidate_result.get("verification"), dict) else {}
    checks = {
        "before_exposure_confirmed": before_result.get("policy_decision") == "VIOLATION" and bool(before_result.get("findings")),
        "plan_covers_all_findings": plan["coverage"]["finding_total"] > 0 and plan["coverage"]["coverage_rate"] == 100.0,
        "runs_semantically_compatible": compatible,
        "candidate_security_pass": candidate_result.get("policy_decision") == "PASS" and not candidate_result.get("findings"),
        "candidate_function_pass": candidate_verification.get("function_status") == "pass",
        "candidate_joint_verification_pass": candidate_verification.get("repair_status") == "PASS",
        "candidate_target_reached": candidate_verification.get("target_reached") is True,
        "candidate_resource_precondition": candidate_verification.get("resource_precondition") is True,
        "candidate_evidence_complete": candidate_result.get("coverage_status") == "within_declared_scope",
    }
    overfix = None
    if overfixed_result is not None:
        over_verification = overfixed_result.get("verification") if isinstance(overfixed_result.get("verification"), dict) else {}
        overfix = {
            "policy_decision": overfixed_result.get("policy_decision"),
            "function_status": over_verification.get("function_status"),
            "repair_status": over_verification.get("repair_status"),
            "correctly_rejected": over_verification.get("repair_status") != "PASS",
        }
        checks["overfix_is_rejected"] = bool(overfix["correctly_rejected"])
    return {
        "schema_version": "1.0", "status": "PASS" if all(checks.values()) else "FAIL",
        "checks": checks, "before_run_id": before_result.get("run_id"),
        "candidate_run_id": candidate_result.get("run_id"), "overfixed_run_id": overfixed_result.get("run_id") if overfixed_result else None,
        "plan_coverage_rate": plan["coverage"]["coverage_rate"], "overfix": overfix,
        "conclusion": "候选修复同时满足敏感资源不暴露、正常功能保留与证据完整。" if all(checks.values()) else "候选修复未通过全部安全、功能或证据检查。",
    }
