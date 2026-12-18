"""把简洁的资源/目标声明编译成 TraceChain-FD 访问传播策略。"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Iterable

from .analyzer import validate_policy


MAX_MATRIX_SIDE = 16


def _text(value: object, label: str, *, limit: int = 240) -> str:
    result = str(value or "").strip()
    if not result or len(result) > limit or any(ord(char) < 32 for char in result):
        raise ValueError(f"{label} 必须是 1—{limit} 个可打印字符")
    return result


def parse_assignment(value: str, label: str) -> tuple[str, str]:
    if "=" not in value:
        raise ValueError(f"{label} 必须使用 id=路径 格式")
    identifier, path = value.split("=", 1)
    return _text(identifier, f"{label} id", limit=80), _text(path, f"{label}路径")


def parse_pair(value: str) -> tuple[str, str]:
    if ":" not in value:
        raise ValueError("允许项必须使用 目标角色:资源 格式")
    role_id, resource_id = value.split(":", 1)
    return _text(role_id, "目标角色 id", limit=80), _text(resource_id, "资源 id", limit=80)


def build_policy(
    policy_id: str,
    resources: Iterable[dict[str, object]],
    targets: Iterable[dict[str, object]],
    allowed_pairs: Iterable[tuple[str, str]] = (),
) -> dict[str, Any]:
    resource_rows = list(resources)
    target_rows = list(targets)
    if not 1 <= len(resource_rows) <= MAX_MATRIX_SIDE or not 1 <= len(target_rows) <= MAX_MATRIX_SIDE:
        raise ValueError(f"资源和目标角色数量必须分别为 1—{MAX_MATRIX_SIDE}")
    normalized_resources = [
        {
            "id": _text(item.get("id"), "资源 id", limit=80),
            "kind": _text(item.get("kind") or "regular_file", "资源类型", limit=40),
            "path": _text(item.get("path"), "资源路径"),
        }
        for item in resource_rows
    ]
    normalized_targets = []
    for item in target_rows:
        row: dict[str, object] = {
            "id": _text(item.get("id"), "目标角色 id", limit=80),
            "executable": _text(item.get("executable"), "目标程序路径"),
            "sha256": item.get("sha256") or None,
        }
        digest = row["sha256"]
        if digest is not None and (len(str(digest)) != 64 or any(char not in "0123456789abcdefABCDEF" for char in str(digest))):
            raise ValueError(f"目标角色 {row['id']} 的 sha256 无效")
        normalized_targets.append(row)
    allowed = {(str(role), str(resource)) for role, resource in allowed_pairs}
    known_roles = {str(item["id"]) for item in normalized_targets}
    known_resources = {str(item["id"]) for item in normalized_resources}
    unknown = [(role, resource) for role, resource in allowed if role not in known_roles or resource not in known_resources]
    if unknown:
        raise ValueError(f"允许项引用了未知目标或资源：{unknown[0][0]}:{unknown[0][1]}")
    allow_rows = [
        {"target_role": role, "resource_id": resource, "reason": "由策略向导显式允许"}
        for role, resource in sorted(allowed)
    ]
    rules = []
    sequence = 0
    for target in normalized_targets:
        for resource in normalized_resources:
            pair = (str(target["id"]), str(resource["id"]))
            if pair in allowed:
                continue
            sequence += 1
            rules.append({
                "id": f"禁止继承-{sequence:03d}",
                "boundary": "successful_exec",
                "target_role": pair[0],
                "resource_id": pair[1],
                "effect": "deny_inherited_handle",
            })
    policy: dict[str, Any] = {
        "schema_version": "1.0",
        "policy_id": _text(policy_id, "策略 id", limit=120),
        "scope": {
            "mode": "controlled_process_family",
            "identity_mode": "immutable_workspace_paths",
            "unknown_effect": "inconclusive",
        },
        "protected_resources": normalized_resources,
        "target_roles": normalized_targets,
        "rules": rules,
        "allow_inherited": allow_rows,
        "verification": {
            "require_target_reached": True,
            "require_resource_precondition": True,
            "require_complete_relevant_scope": True,
            "require_independent_oracle": True,
            "require_function_assertions": True,
        },
    }
    return validate_policy(policy)


def policy_preview(policy: dict[str, Any]) -> dict[str, Any]:
    canonical = json.dumps(policy, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    allowed = {(str(item["target_role"]), str(item["resource_id"])) for item in policy.get("allow_inherited", [])}
    matrix = []
    for target in policy["target_roles"]:
        matrix.append({
            "target_role": target["id"],
            "cells": [
                {"resource_id": resource["id"], "effect": "allow" if (str(target["id"]), str(resource["id"])) in allowed else "deny"}
                for resource in policy["protected_resources"]
            ],
        })
    total = len(policy["protected_resources"]) * len(policy["target_roles"])
    return {
        "policy": policy,
        "policy_sha256": hashlib.sha256(canonical).hexdigest(),
        "summary": {
            "resource_count": len(policy["protected_resources"]),
            "target_count": len(policy["target_roles"]),
            "matrix_cell_count": total,
            "deny_count": len(policy["rules"]),
            "allow_count": len(policy.get("allow_inherited", [])),
            "unknown_effect": policy.get("scope", {}).get("unknown_effect"),
        },
        "matrix": matrix,
    }


def build_policy_from_payload(payload: dict[str, object]) -> dict[str, Any]:
    resources = payload.get("resources")
    targets = payload.get("targets")
    allowed = payload.get("allow") or []
    if not isinstance(resources, list) or not all(isinstance(item, dict) for item in resources):
        raise ValueError("resources 必须是对象数组")
    if not isinstance(targets, list) or not all(isinstance(item, dict) for item in targets):
        raise ValueError("targets 必须是对象数组")
    if not isinstance(allowed, list):
        raise ValueError("allow 必须是数组")
    pairs = []
    for item in allowed:
        if isinstance(item, str):
            pairs.append(parse_pair(item))
        elif isinstance(item, dict):
            pairs.append((_text(item.get("target_role"), "目标角色 id", limit=80), _text(item.get("resource_id"), "资源 id", limit=80)))
        else:
            raise ValueError("allow 项必须是字符串或对象")
    return policy_preview(build_policy(str(payload.get("policy_id") or ""), resources, targets, pairs))


def target_with_digest(identifier: str, executable: str, hash_target: bool) -> dict[str, object]:
    row: dict[str, object] = {"id": identifier, "executable": executable, "sha256": None}
    path = Path(executable)
    if hash_target:
        if not path.is_file():
            raise ValueError(f"无法计算目标摘要，文件不存在：{executable}")
        row["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    return row
