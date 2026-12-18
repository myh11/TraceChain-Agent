"""GuardRail 受控 exec 边界防护的构建、策略编译与审计读取。"""
from __future__ import annotations

from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
from typing import Any

from .analyzer import validate_policy


GUARD_SCHEMA_VERSION = "guardrail-1.0"
GUARD_ENV_NAMES = (
    "TRACECHAIN_GUARD_MODE",
    "TRACECHAIN_GUARD_ACTION",
    "TRACECHAIN_GUARD_STRICT",
    "TRACECHAIN_GUARD_RULES",
    "TRACECHAIN_GUARD_AUDIT",
    "TRACECHAIN_GUARD_POLICY_SHA256",
)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_existing_path(raw: object, label: str) -> Path:
    value = str(raw or "")
    if any(marker in value for marker in ("\0", "\n", "\r", "\t")):
        raise ValueError(f"{label}包含 GuardRail 环境协议不支持的控制字符")
    path = Path(value)
    try:
        return path.resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"{label}不存在或无法解析：{path}") from exc


def guard_policy_scope(policy: dict[str, Any]) -> dict[str, Any]:
    """把访问策略编译成精确的拒绝对，不把 allow 单元误纳入防护范围。"""
    validate_policy(policy)
    resources = {str(item["id"]): item for item in policy["protected_resources"]}
    roles = {str(item["id"]): item for item in policy["target_roles"]}
    compiled: list[dict[str, str]] = []
    for rule in policy.get("rules", []):
        if rule.get("effect") != "deny_inherited_handle" or rule.get("boundary") != "successful_exec":
            continue
        role = roles[str(rule["target_role"])]
        resource = resources[str(rule["resource_id"])]
        target = _safe_existing_path(role["executable"], f"目标角色 {role['id']}")
        resource_path = _safe_existing_path(resource["path"], f"受保护资源 {resource['id']}")
        expected_digest = str(role.get("sha256") or "")
        if expected_digest and _sha256(target) != expected_digest:
            raise ValueError(f"目标角色 {role['id']} 的 SHA-256 与策略不一致")
        rule_id = str(rule["id"])
        if any(marker in rule_id for marker in ("\0", "\n", "\r", "\t")):
            raise ValueError(f"规则 {rule_id!r} 包含 GuardRail 环境协议不支持的控制字符")
        compiled.append({
            "rule_id": rule_id, "target_role": str(role["id"]),
            "resource_id": str(resource["id"]), "target": str(target),
            "resource": str(resource_path),
        })
    if not compiled:
        raise ValueError("策略没有可执行的 successful_exec 拒绝规则")
    compiled.sort(key=lambda item: (item["target"], item["resource"], item["rule_id"]))
    return {
        "schema_version": GUARD_SCHEMA_VERSION,
        "policy_id": str(policy.get("policy_id") or ""),
        "rules": compiled,
        "target_count": len({item["target"] for item in compiled}),
        "resource_count": len({item["resource"] for item in compiled}),
    }


def build_guard_library(project_root: Path, output: Path) -> dict[str, Any]:
    """在真实 Linux 上从仓库内 C11 源码构建可审计的 LD_PRELOAD 防护层。"""
    if platform.system() != "Linux":
        raise RuntimeError("GuardRail 只能在真实 Linux 或 WSL2 Linux 中构建")
    compiler = shutil.which("gcc")
    if not compiler:
        raise RuntimeError("GuardRail 构建失败：未找到 gcc")
    source = project_root.resolve() / "prototype" / "tracechain_guard.c"
    if not source.is_file():
        raise RuntimeError(f"GuardRail 源码不存在：{source}")
    library = output.resolve()
    if library.suffix != ".so":
        library = library / "libtracechain_guard.so"
    library.parent.mkdir(parents=True, exist_ok=True)
    command = [
        compiler, "-std=c11", "-O2", "-fPIC", "-shared", "-Wall", "-Wextra", "-Werror",
        str(source), "-o", str(library), "-ldl",
    ]
    completed = subprocess.run(command, text=True, capture_output=True, check=False, timeout=30)
    if completed.returncode != 0:
        raise RuntimeError(f"GuardRail 构建失败：{completed.stderr or completed.stdout}")
    return {
        "schema_version": GUARD_SCHEMA_VERSION, "library": str(library),
        "library_sha256": _sha256(library), "source": str(source),
        "source_sha256": _sha256(source), "compiler": compiler, "command": command,
        "capabilities": [
            "execv", "execve", "execveat", "fexecve", "FD_CLOEXEC", "close",
            "kernel_fd_table_unshare", "multithread_atomic_snapshot",
            "clone_files_atomic_snapshot",
        ],
        "limitations": [
            "仅覆盖成功注入动态链接库且通过已包装 libc exec 接口进入的受控进程族",
            "不覆盖静态/setuid 程序、直接 syscall(SYS_execveat) 或主动移除 LD_PRELOAD 的程序",
            "并发快照依赖 Linux unshare(CLONE_FILES)；若目标 exec 随后失败，调用者会保留已私有化的 FD 表",
            "不阻止目标在 exec 后按路径重新打开资源或接收新的 SCM_RIGHTS",
        ],
    }


def build_guard_environment(
    policy: dict[str, Any], library: Path, audit_path: Path, mode: str,
    action: str = "cloexec", strict: bool = True,
    base_environment: dict[str, str] | None = None,
) -> dict[str, str]:
    if mode not in {"audit", "enforce"}:
        raise ValueError("GuardRail 模式必须为 audit 或 enforce")
    if action not in {"cloexec", "close"}:
        raise ValueError("GuardRail 动作必须为 cloexec 或 close")
    scope = guard_policy_scope(policy)
    library_path = _safe_existing_path(library, "GuardRail 动态库")
    audit = audit_path.resolve()
    audit.parent.mkdir(parents=True, exist_ok=True)
    encoded_rules = "\n".join(f"{item['rule_id']}\t{item['target']}\t{item['resource']}" for item in scope["rules"])
    canonical = json.dumps(policy, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    inherited_source = os.environ if base_environment is None else base_environment
    inherited = inherited_source.get("LD_PRELOAD", "")
    preload = str(library_path) + ((":" + inherited) if inherited else "")
    overrides = {
        "LD_PRELOAD": preload,
        "TRACECHAIN_GUARD_MODE": mode,
        "TRACECHAIN_GUARD_ACTION": action,
        "TRACECHAIN_GUARD_STRICT": "1" if strict else "0",
        "TRACECHAIN_GUARD_RULES": encoded_rules,
        "TRACECHAIN_GUARD_AUDIT": str(audit),
        "TRACECHAIN_GUARD_POLICY_SHA256": hashlib.sha256(canonical).hexdigest(),
    }
    if base_environment is None:
        return overrides
    merged = dict(base_environment)
    merged.update(overrides)
    return merged


def read_guard_audit(path: Path) -> dict[str, Any]:
    """读取真实 JSONL 审计，损坏或缺失记录会显式降低完整性。"""
    events: list[dict[str, Any]] = []
    errors: list[str] = []
    if not path.is_file():
        errors.append(f"GuardRail 审计文件不存在：{path}")
    else:
        for number, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            try:
                value = json.loads(raw)
                if not isinstance(value, dict):
                    raise ValueError("记录不是对象")
                events.append(value)
            except (ValueError, json.JSONDecodeError) as exc:
                errors.append(f"第 {number} 行审计无效：{exc}")
    outcomes = Counter(str(item.get("outcome") or "unknown") for item in events)
    event_types = Counter(str(item.get("event") or "unknown") for item in events)
    protected_keys = {
        (item.get("pid"), item.get("target"), item.get("fd"), item.get("resource"))
        for item in events
        if item.get("event") == "fd_action" and item.get("outcome") in {"protected", "already_protected"}
    }
    candidate_keys = {
        (item.get("pid"), item.get("target"), item.get("fd"), item.get("resource"))
        for item in events
        if item.get("event") == "fd_action" and item.get("outcome") in {"would_protect", "protected", "already_protected"}
    }
    coordination_failures = int(outcomes.get("fd_table_unshare_failed", 0))
    return {
        "schema_version": GUARD_SCHEMA_VERSION, "path": str(path.resolve()),
        "events": events, "event_count": len(events), "counts": dict(outcomes),
        "event_types": dict(event_types), "candidate_fd_count": len(candidate_keys),
        "protected_fd_count": len(protected_keys),
        "blocked_count": int(outcomes.get("boundary_blocked", 0)),
        "coordination": {
            "mechanism": "kernel_fd_table_unshare_v1",
            "fd_table_unshared_count": int(outcomes.get("fd_table_unshared", 0)),
            "audit_snapshot_count": int(outcomes.get("audit_snapshot_observed", 0)),
            "failure_count": coordination_failures,
        },
        "errors": errors, "complete": bool(events) and not errors and coordination_failures == 0,
        "capabilities": [
            "policy_scoped_exec_boundary", "inode_alias_matching", "jsonl_audit",
            "cooperative_fd_mutation_gate",
        ],
        "limitations": [
            "审计只证明已注入且经过包装入口的用户态协作边界，不代表内核级强制访问控制"
        ],
    }
