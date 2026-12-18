"""多智能体访问策略的加载、校验与匹配。"""
from __future__ import annotations

import fnmatch
import json
import posixpath
from pathlib import Path
from typing import Any

DETECTOR_IDS = frozenset({"shell", "resource", "workspace", "network", "loop", "competition", "fd"})


def detector_enabled(policy: dict[str, Any], name: str) -> bool:
    selected = policy.get("enabled_detectors")
    return selected is None or name in selected


def load_agent_policy(path: Path) -> dict[str, Any]:
    policy = json.loads(path.read_text(encoding="utf-8"))
    validate_agent_policy(policy)
    return policy


def validate_agent_policy(policy: dict[str, Any]) -> None:
    if not isinstance(policy, dict):
        raise ValueError("Agent 策略必须是 JSON 对象")
    if not str(policy.get("policy_id") or "").strip():
        raise ValueError("Agent 策略缺少 policy_id")
    enabled = policy.get("enabled_detectors")
    if enabled is not None and (not isinstance(enabled, list) or not enabled or
                                len(enabled) != len(set(map(str, enabled))) or
                                any(not isinstance(item, str) or item not in DETECTOR_IDS for item in enabled)):
        raise ValueError("enabled_detectors 必须是非空且不重复的已实现检测器列表")
    agents = policy.get("agents")
    if not isinstance(agents, list) or not agents:
        raise ValueError("Agent 策略必须包含非空 agents")
    identifiers: set[str] = set()
    for agent in agents:
        if not isinstance(agent, dict):
            raise ValueError("agents 条目必须是对象")
        identifier = str(agent.get("id") or "").strip()
        if not identifier or identifier in identifiers:
            raise ValueError("Agent id 必须非空且唯一")
        identifiers.add(identifier)
        workspace = str(agent.get("workspace") or "").strip()
        if not workspace.startswith("/"):
            raise ValueError(f"Agent {identifier} 的 workspace 必须是 Linux 绝对路径")
        limits = agent.get("limits") or {}
        if not isinstance(limits, dict):
            raise ValueError(f"Agent {identifier} 的 limits 必须是对象")
        for name in ("loop_window_seconds", "repeated_prompt_threshold", "repeated_action_threshold"):
            if name in limits and (not isinstance(limits[name], int) or limits[name] < 1):
                raise ValueError(f"Agent {identifier} 的 {name} 必须是正整数")
        for name in ("loop_observe_paths", "loop_observe_endpoints", "progress_paths"):
            values = agent.get(name)
            if values is not None and (not isinstance(values, list) or not values or
                                       any(not isinstance(value, str) or not value for value in values)):
                raise ValueError(f"Agent {identifier} 的 {name} 必须是非空字符串数组")
            if name != "loop_observe_endpoints" and values and any(not value.startswith("/") for value in values):
                raise ValueError(f"Agent {identifier} 的 {name} 必须使用 Linux 绝对路径")
    resources = policy.get("protected_resources") or []
    if not isinstance(resources, list):
        raise ValueError("protected_resources 必须是数组")
    resource_ids: set[str] = set()
    for resource in resources:
        if not isinstance(resource, dict):
            raise ValueError("protected_resources 条目必须是对象")
        identifier = str(resource.get("id") or "").strip()
        path = str(resource.get("path") or "").strip()
        if not identifier or identifier in resource_ids or not path.startswith("/"):
            raise ValueError("受保护资源必须具有唯一 id 和 Linux 绝对路径")
        resource_ids.add(identifier)


def agent_policy(policy: dict[str, Any], agent_id: str | None) -> dict[str, Any] | None:
    if not agent_id:
        return None
    return next((item for item in policy["agents"] if item["id"] == agent_id), None)


def canonical_linux_path(path: str) -> str:
    if not path:
        return ""
    normalized = posixpath.normpath(path)
    return normalized if normalized.startswith("/") else ""


def path_within(path: str, root: str) -> bool:
    path = canonical_linux_path(path)
    root = canonical_linux_path(root)
    return bool(path and root and (path == root or path.startswith(root.rstrip("/") + "/")))


def matches_any(value: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(value, pattern) for pattern in patterns)


def protected_resource(policy: dict[str, Any], path: str) -> dict[str, Any] | None:
    canonical = canonical_linux_path(path)
    for resource in policy.get("protected_resources") or []:
        configured = canonical_linux_path(str(resource["path"]))
        if canonical == configured or matches_any(canonical, [configured]):
            return resource
    return None
