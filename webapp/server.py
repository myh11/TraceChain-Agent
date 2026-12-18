"""零第三方依赖的本地 API 与静态前端服务器。"""
from __future__ import annotations

import argparse
import hashlib
from contextlib import closing
from datetime import datetime, timezone
from functools import lru_cache
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
import os
import platform
from pathlib import Path
import shlex
import sqlite3
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs, urlparse
import uuid

from tracechain_fd.streaming import IncrementalTask
from tracechain_fd.remediation import build_remediation_plan
from tracechain_fd.ci_gate import evaluate_gate
from tracechain_fd.policy_forge import build_policy_from_payload
from tracechain_agent.policy import DETECTOR_IDS, validate_agent_policy
from .database import (
    agent_summary, connect, create_task, get_agent_run, get_run, get_task,
    list_tasks, page_agent_runs, page_runs, summary, sync_runs, update_task,
)
from .live_stream import JsonlCursor, project_alert, project_proof_event

PROJECT = Path(__file__).resolve().parents[1]
FRONTEND = PROJECT / "frontend"
RUNS = PROJECT / "runs"
DEFAULT_DB = PROJECT / "webapp" / "data" / "tracechain.db"
TASK_LOGS = PROJECT / "webapp" / "data" / "task-logs"
DEMO_SCENARIOS = {"exposed", "protected", "partial", "fixed_fcntl", "fixed_dup3", "fixed_close", "overclosed", "scm_rights", "clone_files", "execveat"}
TOPOLOGY_SCENARIOS = {
    "3x2x4": (3, 2, 4),
    "4x2x6": (4, 2, 6),
    "4x3x8": (4, 3, 8),
}
REMEDIATION_SCENARIOS = {"alias_gap"}
SOURCE_LENS_SCENARIOS = {"alias_source"}
COLLECTOR_BUDGET_SCENARIOS = {"profile_compare"}
GUARDRAIL_SCENARIOS = {"exec_boundary", "audit_enforce", "concurrency_atomicity"}
AGENT_SCENARIOS = {"normal", "all", "fd_leak"}
FINAL_TASK_STATES = {"completed", "failed"}
DETAIL_COLLECTION_LIMIT = 80
DETAIL_EVIDENCE_LIMIT = 160
DETAIL_RAW_LIMIT = 1600
AGENT_ALERT_LIMIT = 80
AGENT_EVIDENCE_LIMIT = 160
AGENT_TOPOLOGY_LIMIT = 240
READINESS_CHECK_LIMIT = 24
READINESS_DETAIL_LIMIT = 600


def _analysis_summary(results: list[dict[str, object]], in_progress: bool) -> tuple[str | None, str | None, int]:
    if not results:
        return None, "in_progress" if in_progress else None, 0
    decisions = {str(item.get("policy_decision")) for item in results}
    decision = "VIOLATION" if "VIOLATION" in decisions else "INCONCLUSIVE" if "INCONCLUSIVE" in decisions else "PASS" if "PASS" in decisions else "NOT_APPLICABLE"
    # 增长中的日志只能提前确认违规；尚未发现违规不等于任务最终安全。
    if in_progress and decision != "VIOLATION":
        decision = "INCONCLUSIVE"
    coverage = "in_progress" if in_progress else (
        "inconclusive" if any(item.get("coverage_status") != "within_declared_scope" for item in results) else "within_declared_scope"
    )
    findings = sum(len(item.get("findings") or []) for item in results)
    return decision, coverage, findings


def _latest_continuous_acceptance(root: Path) -> dict[str, object] | None:
    """Only project-owned competition runs may update the live evidence gate."""
    candidates: list[tuple[str, Path, dict[str, object]]] = []
    for summary_path in root.glob("*/summary.json"):
        directory = summary_path.parent
        if not directory.is_dir() or not summary_path.is_file() or directory.is_symlink() or summary_path.is_symlink():
            continue
        try:
            value = json.loads(summary_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            continue
        if isinstance(value, dict) and value.get("profile") == "competition" and isinstance(value.get("stages"), list):
            candidates.append((str(value.get("created_utc") or ""), directory, value))
    if not candidates:
        return None
    _, directory, value = max(candidates, key=lambda item: (item[0], item[1].name))
    stages = value["stages"]
    required = ("equivalence", "tls", "atomic", "real_agent", "performance_matrix")
    acceptance_id = value.get("acceptance_id")
    previous_link: str | None = None
    links_valid = isinstance(acceptance_id, str) and bool(acceptance_id)
    if links_valid:
        for index, stage in enumerate(stages, 1):
            if not isinstance(stage, dict):
                links_valid = False
                break
            payload = {
                "acceptance_id": acceptance_id, "index": index,
                "stage": stage.get("name"), "summary_sha256": stage.get("summary_sha256"),
                "previous_sha256": previous_link,
            }
            digest = hashlib.sha256(json.dumps(
                payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")).hexdigest()
            if stage.get("evidence_link") != {**payload, "link_sha256": digest}:
                links_valid = False
                break
            previous_link = digest
    links_valid = bool(links_valid and previous_link == value.get("evidence_chain_head"))
    stage_valid = len(stages) == len(required) and all(
        isinstance(stage, dict) and stage.get("name") == name
        and stage.get("status") == "PASS" and stage.get("passed") is True
        and isinstance(stage.get("continuity_checks"), dict)
        and all(stage["continuity_checks"].values())
        and (directory / name / "summary.json").is_file()
        and hashlib.sha256((directory / name / "summary.json").read_bytes()).hexdigest() == stage.get("summary_sha256")
        for stage, name in zip(stages, required)
    )
    attestation = value.get("initial_attestation") or {}
    manifest = root.parent / "SHA256SUMS.txt"
    source_current = False
    if isinstance(attestation, dict) and manifest.is_file():
        try:
            source_current = hashlib.sha256(manifest.read_bytes()).hexdigest() == attestation.get("source_manifest_sha256")
            for line in manifest.read_text(encoding="utf-8").splitlines():
                digest, separator, relative = line.partition("  ")
                target = (root.parent / relative).resolve()
                if not separator or root.parent.resolve() not in target.parents or not target.is_file() or hashlib.sha256(target.read_bytes()).hexdigest() != digest:
                    source_current = False
                    break
        except (OSError, ValueError):
            source_current = False
    complete = value.get("status") == "PASS" and value.get("evidence_chain_valid") is True and stage_valid and links_valid
    return {
        "run_id": directory.name, "created_utc": value.get("created_utc"),
        "kernel": (value.get("platform") or {}).get("kernel_release") if isinstance(value.get("platform"), dict) else None,
        "status": "PASS" if complete and source_current else ("STALE_SOURCE" if complete else "FAIL"),
        "passed": bool(complete and source_current), "source_current": source_current,
        "stages": [{"name": stage.get("name"), "passed": stage.get("passed") is True} for stage in stages if isinstance(stage, dict)],
        "report_available": (directory / "report.html").is_file(),
    }


def load_competition_readiness(runs_dir: Path) -> dict[str, object]:
    """读取并约束比赛门禁投影，前端不直接信任任意结果文件。"""
    root = runs_dir.resolve()
    preferred = root / "competition-readiness-proj32-final" / "summary.json"
    source = (preferred if preferred.is_file() else root / "competition-readiness-final" / "summary.json").resolve()
    if root not in source.parents:
        raise ValueError("比赛门禁路径越界")
    value = json.loads(source.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("比赛门禁摘要必须是 JSON 对象")

    def checks(name: str) -> list[dict[str, object]]:
        section = value.get(name)
        if not isinstance(section, dict):
            raise ValueError(f"比赛门禁缺少 {name}")
        projected: list[dict[str, object]] = []
        for label, item in list(section.items())[:READINESS_CHECK_LIMIT]:
            if not isinstance(item, dict) or not isinstance(item.get("passed"), bool):
                raise ValueError(f"比赛门禁检查项无效：{label}")
            projected.append({
                "label": str(label)[:120],
                "passed": item["passed"],
                "detail": str(item.get("detail") or "")[:READINESS_DETAIL_LIMIT],
            })
        return projected

    technical = checks("technical_checks")
    formal = checks("formal_checks")
    continuous = _latest_continuous_acceptance(root)
    if continuous:
        technical.append({
            "label": "最新连续 eBPF 比赛验收",
            "passed": continuous["passed"],
            "detail": f"{continuous['run_id']} · {continuous['status']} · 五阶段同次证据；源码变更后须重跑",
        })
    technical_pass = value.get("technical_pass") is True and (continuous is None or continuous["passed"] is True)
    return {
        "available": True,
        "schema_version": value.get("schema_version"),
        "created_utc": value.get("created_utc"),
        "status": value.get("status"),
        "technical_pass": technical_pass,
        "formal_pass": value.get("formal_pass") is True,
        "technical": technical,
        "formal": formal,
        "technical_passed": sum(1 for item in technical if item["passed"]),
        "formal_passed": sum(1 for item in formal if item["passed"]),
        "technical_total": len(technical),
        "formal_total": len(formal),
        "report_available": (source.parent / "report.html").is_file(),
        "continuous_acceptance": continuous,
    }


def _kernel_validation_directory(runs_dir: Path) -> Path:
    """优先使用修复 bpffs 误判后生成的严格证据，兼容旧证据目录。"""
    root = runs_dir.resolve()
    for name in (
        "ebpf-kernel-validation-strict-final",
        "ebpf-kernel-validation-bpffs-final",
        "ebpf-kernel-validation-final",
    ):
        candidate = (root / name).resolve()
        if root not in candidate.parents:
            raise ValueError("内核能力证据路径越界")
        if (candidate / "summary.json").is_file():
            return candidate
    return (root / "ebpf-kernel-validation-final").resolve()


def load_kernel_capabilities(runs_dir: Path) -> dict[str, object]:
    """投影最新eBPF/BPF LSM证据，不把源码存在误报为内核运行通过。"""
    root = runs_dir.resolve()
    source = (_kernel_validation_directory(root) / "summary.json").resolve()
    if root not in source.parents:
        raise ValueError("内核能力证据路径越界")
    value = json.loads(source.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("内核能力摘要必须是JSON对象")
    capabilities = value.get("capabilities")
    binaries = value.get("binaries")
    probes = value.get("load_probes")
    workload = value.get("workload_smoke")
    if not isinstance(capabilities, dict) or not isinstance(binaries, dict):
        raise ValueError("内核能力摘要缺少能力或构建信息")
    probes = probes if isinstance(probes, dict) else {}
    workload = workload if isinstance(workload, dict) else {}
    workload_runs = workload.get("runs") if isinstance(workload.get("runs"), list) else []
    invalid_mode = workload.get("invalid_mode") if isinstance(workload.get("invalid_mode"), dict) else {}
    model_source = (root / "kernel-index-model-final" / "summary.json").resolve()
    model_projection: dict[str, object] = {"available": False, "status": "NOT_GENERATED"}
    if root not in model_source.parents:
        raise ValueError("索引模型证据路径越界")
    if model_source.is_file():
        model_value = json.loads(model_source.read_text(encoding="utf-8"))
        if not isinstance(model_value, dict):
            raise ValueError("索引模型摘要必须是JSON对象")
        model_metrics = model_value.get("metrics") if isinstance(model_value.get("metrics"), dict) else {}
        explicit = model_value.get("explicit_scenarios") if isinstance(model_value.get("explicit_scenarios"), dict) else {}
        digest = str(model_value.get("deterministic_trace_sha256") or "")
        model_projection = {
            "available": True,
            "status": str(model_value.get("status") or "UNKNOWN")[:40],
            "scope": str(model_value.get("scope") or "")[:100],
            "operations": max(0, int(model_metrics.get("operations") or 0)),
            "exec_checks": max(0, int(model_metrics.get("exec_checks") or 0)),
            "false_negatives": max(0, int(model_metrics.get("false_negatives") or 0)),
            "false_positives": max(0, int(model_metrics.get("false_positives") or 0)),
            "index_oracle_mismatches": max(0, int(model_metrics.get("index_oracle_mismatches") or 0)),
            "fail_closed_with_exposure": max(0, int(model_metrics.get("fail_closed_with_exposure") or 0)),
            "explicit_passed": sum(value is True for value in list(explicit.values())[:16]),
            "explicit_total": min(len(explicit), 16),
            "trace_sha256": digest[:16] if len(digest) == 64 else None,
            "report_available": (model_source.parent / "report.html").is_file(),
        }
    tls_source = (root / "tls-uprobe-validation-final" / "summary.json").resolve()
    if root not in tls_source.parents:
        raise ValueError("TLS uprobe 证据路径越界")
    tls_projection: dict[str, object] = {"available": False, "status": "NOT_GENERATED"}
    if tls_source.is_file():
        tls_value = json.loads(tls_source.read_text(encoding="utf-8"))
        if not isinstance(tls_value, dict):
            raise ValueError("TLS uprobe 摘要必须是JSON对象")
        tls_artifacts = tls_value.get("artifacts") if isinstance(tls_value.get("artifacts"), dict) else {}
        tls_loader = tls_artifacts.get("loader") if isinstance(tls_artifacts.get("loader"), dict) else {}
        tls_object = tls_artifacts.get("bpf_object") if isinstance(tls_artifacts.get("bpf_object"), dict) else {}
        tls_smoke = tls_value.get("workload_smoke") if isinstance(tls_value.get("workload_smoke"), dict) else {}
        tls_probe = tls_value.get("load_probe") if isinstance(tls_value.get("load_probe"), dict) else {}
        tls_runtime = tls_value.get("runtime") if isinstance(tls_value.get("runtime"), dict) else {}
        tls_capability = tls_value.get("capabilities") if isinstance(tls_value.get("capabilities"), dict) else {}
        privacy = tls_capability.get("privacy") if isinstance(tls_capability.get("privacy"), dict) else {}
        blockers = tls_value.get("blockers") if isinstance(tls_value.get("blockers"), list) else []
        loader_digest = str(tls_loader.get("sha256") or "")
        object_digest = str(tls_object.get("sha256") or "")
        tls_projection = {
            "available": True,
            "status": str(tls_value.get("status") or "UNKNOWN")[:80],
            "built": len(loader_digest) == 64 and len(object_digest) == 64,
            "loader_sha256": loader_digest[:16] if len(loader_digest) == 64 else None,
            "bpf_object_sha256": object_digest[:16] if len(object_digest) == 64 else None,
            "function_smoke_passed": tls_smoke.get("passed") is True,
            "load_probe_passed": tls_probe.get("passed") is True,
            "probe_returncode": tls_probe.get("returncode") if isinstance(tls_probe.get("returncode"), int) else None,
            "runtime_verified": tls_value.get("status") == "PASS" and tls_runtime.get("passed") is True,
            "scope": str(tls_capability.get("scope") or "")[:80],
            "max_capture_bytes": max(0, int(privacy.get("max_capture_bytes") or 0)),
            "max_preview_bytes": max(0, int(privacy.get("max_preview_bytes") or 0)),
            "default_event_budget": max(0, int(privacy.get("default_event_budget") or 0)),
            "blockers": [str(item)[:READINESS_DETAIL_LIMIT] for item in blockers[:4]],
            "report_available": (tls_source.parent / "report.html").is_file(),
        }
    atomic_source = (root / "agent-atomic-acceptance-final" / "summary.json").resolve()
    if root not in atomic_source.parents:
        raise ValueError("双探针联合验收路径越界")
    atomic_projection: dict[str, object] = {"available": False, "status": "NOT_GENERATED"}
    if atomic_source.is_file():
        atomic_value = json.loads(atomic_source.read_text(encoding="utf-8"))
        if not isinstance(atomic_value, dict):
            raise ValueError("双探针联合验收摘要必须是JSON对象")
        atomic_checks = atomic_value.get("checks") if isinstance(atomic_value.get("checks"), dict) else {}
        atomic_monitor = atomic_value.get("monitor") if isinstance(atomic_value.get("monitor"), dict) else {}
        atomic_blockers = atomic_value.get("blockers") if isinstance(atomic_value.get("blockers"), list) else []
        bounded_checks = list(atomic_checks.items())[:24]
        atomic_projection = {
            "available": True,
            "status": str(atomic_value.get("status") or "UNKNOWN")[:80],
            "runtime_verified": (
                atomic_value.get("status") == "PASS"
                and atomic_monitor.get("complete") is True
                and atomic_monitor.get("target_released") is True
            ),
            "checks_passed": sum(value is True for _, value in bounded_checks),
            "checks_total": len(bounded_checks),
            "target_created": atomic_value.get("target_created") is True,
            "target_released": atomic_monitor.get("target_released") is True,
            "monitor_state": str(atomic_monitor.get("state") or "UNKNOWN")[:80],
            "blockers": [str(item)[:READINESS_DETAIL_LIMIT] for item in atomic_blockers[:4]],
            "report_available": (atomic_source.parent / "report.html").is_file(),
        }
    equivalence_source = (root / "agent-ebpf-equivalence-final" / "summary.json").resolve()
    if root not in equivalence_source.parents:
        raise ValueError("eBPF/strace 等价验收路径越界")
    collector_runtime_projection: dict[str, object] = {
        "available": False, "status": "NOT_GENERATED", "runtime_verified": False,
    }
    if equivalence_source.is_file():
        equivalence_value = json.loads(equivalence_source.read_text(encoding="utf-8"))
        if not isinstance(equivalence_value, dict):
            raise ValueError("eBPF/strace 等价验收摘要必须是JSON对象")
        equivalence_metrics = (
            equivalence_value.get("metrics")
            if isinstance(equivalence_value.get("metrics"), dict) else {}
        )
        runtime_probe = (
            equivalence_value.get("runtime_probe")
            if isinstance(equivalence_value.get("runtime_probe"), dict) else {}
        )
        runtime_verified = bool(
            equivalence_value.get("status") == "PASS"
            and equivalence_value.get("workloads_executed") is True
            and runtime_probe.get("available") is True
            and float(equivalence_metrics.get("semantic_equivalence_rate") or 0) == 100.0
            and int(equivalence_metrics.get("ebpf_lost_events") or 0) == 0
        )
        collector_runtime_projection = {
            "available": True,
            "status": str(equivalence_value.get("status") or "UNKNOWN")[:80],
            "runtime_verified": runtime_verified,
            "semantic_equivalence_rate": float(
                equivalence_metrics.get("semantic_equivalence_rate") or 0,
            ),
            "lost_events": max(0, int(equivalence_metrics.get("ebpf_lost_events") or 0)),
            "case_count": max(0, int(equivalence_metrics.get("case_count") or 0)),
            "scope": "minimal_capability_container",
            "report_available": (equivalence_source.parent / "report.html").is_file(),
        }
    kernel = capabilities.get("kernel") if isinstance(capabilities.get("kernel"), dict) else {}

    def backend(name: str) -> dict[str, object]:
        capability = capabilities.get(name) if isinstance(capabilities.get(name), dict) else {}
        binary = binaries.get(name) if isinstance(binaries.get(name), dict) else {}
        probe = probes.get(name) if isinstance(probes.get(name), dict) else {}
        reasons = capability.get("reasons") if isinstance(capability.get("reasons"), list) else []
        incremental_index = capability.get("incremental_index") if isinstance(capability.get("incremental_index"), dict) else {}
        digest = str(binary.get("sha256") or "")
        return {
            "implemented": capabilities.get("implemented") is True,
            "built": len(digest) == 64,
            "binary_sha256": digest[:16] if len(digest) == 64 else None,
            "runtime_available": capability.get("available") is True,
            "runtime_verified": (
                name == "collector"
                and collector_runtime_projection.get("runtime_verified") is True
            ),
            "runtime_evidence_status": (
                collector_runtime_projection.get("status") if name == "collector" else None
            ),
            "probe_returncode": probe.get("returncode") if isinstance(probe.get("returncode"), int) else None,
            "reasons": [str(item)[:READINESS_DETAIL_LIMIT] for item in reasons[:8]],
            "incremental_index": {
                "implemented": incremental_index.get("implemented") is True,
                "runtime_verified": name == "guard" and value.get("status") == "PASS",
                "resource_limit": int(incremental_index.get("resource_limit") or 0),
                "tracked_mutations": [
                    str(item)[:40] for item in incremental_index.get("tracked_mutations", [])[:12]
                ] if isinstance(incremental_index.get("tracked_mutations"), list) else [],
                "fallback": str(incremental_index.get("fallback") or "")[:80],
                "resilience": [
                    str(item)[:40] for item in incremental_index.get("resilience", [])[:8]
                ] if isinstance(incremental_index.get("resilience"), list) else [],
            },
        }

    lsm = kernel.get("lsm") if isinstance(kernel.get("lsm"), list) else []
    return {
        "available": True,
        "schema_version": value.get("schema_version"),
        "created_utc": value.get("created_utc"),
        "status": str(value.get("status") or "UNKNOWN")[:80],
        "platform": str(value.get("platform") or "")[:200],
        "kernel": {
            "release": str(kernel.get("release") or "")[:120],
            "minimum_version": kernel.get("minimum_version")
            if isinstance(kernel.get("minimum_version"), list) else [5, 15],
            "version_supported": kernel.get("version_supported") is True,
            "machine": str(kernel.get("machine") or "")[:80],
            "architecture_supported": kernel.get("architecture_supported") is True,
            "btf": kernel.get("btf") is True,
            "bpffs": kernel.get("bpffs") is True,
            "bpffs_type": str(kernel.get("bpffs_type") or "")[:40] or None,
            "bpffs_mountpoint": str(kernel.get("bpffs_mountpoint") or "/sys/fs/bpf")[:120],
            "bpf_lsm_active": "bpf" in lsm,
            "lsm": [str(item)[:80] for item in lsm[:16]],
            "effective_capabilities": str(kernel.get("effective_capabilities") or "")[:80],
            "unprivileged_bpf_disabled": str(kernel.get("unprivileged_bpf_disabled") or "")[:20],
        },
        "collector": backend("collector"),
        "collector_runtime_evidence": collector_runtime_projection,
        "guard": backend("guard"),
        "validation_workload": {
            "passed": workload.get("passed") is True,
            "passed_modes": sum(
                1 for item in workload_runs[:8]
                if isinstance(item, dict) and item.get("returncode") == 0
            ),
            "total_modes": min(len(workload_runs), 8),
            "invalid_mode_rejected": invalid_mode.get("passed") is True,
        },
        "model_verification": model_projection,
        "tls_uprobe": tls_projection,
        "atomic_acceptance": atomic_projection,
        "safe_fallback": {
            "contract": "PRE_EXEC_ONLY",
            "double_execution_prevented": True,
            "probe_first_atomic_release": True,
            "release_transport": "anonymous_pipe_single_use_token",
            "lifecycle_states": ["ATTACHED_NO_TARGET", "TARGET_HELD", "TARGET_RELEASED", "COMPLETED"],
        },
        "report_available": (source.parent / "report.html").is_file(),
    }


def _task_completion_log(
    *, success: bool, decision: str | None, coverage: str | None, findings: int,
    events: int, stream_consistent: bool, metrics: dict[str, object], error: str | None = None,
) -> str:
    """生成与子进程输出编码无关的权威任务收尾摘要。"""
    if not success:
        return f"\n[TraceChain-Agent 最终摘要]\n任务失败：{error or '没有生成有效分析结果'}\n"
    throughput = float(metrics.get("analysis_events_per_second") or 0)
    omitted = int(metrics.get("omitted_causal_event_count") or 0)
    window = int(metrics.get("max_causal_evidence_per_slot") or 0)
    checkpoint = int(metrics.get("checkpoint_bytes") or 0)
    consistency = "一致" if stream_consistent else "不一致（结果不可默认视为安全）"
    topology = ""
    if metrics.get("expected_process_count"):
        topology = (
            f"拓扑规模：{int(metrics.get('process_count') or 0)}/{int(metrics.get('expected_process_count') or 0)} 进程；"
            f"深度：{int(metrics.get('observed_depth') or 0)}；资源：{int(metrics.get('resource_count') or 0)}；"
            f"执行边界：{int(metrics.get('boundary_count') or 0)}\n"
        )
    remediation = ""
    if metrics.get("remediation_status"):
        remediation = (
            f"修复闭环：{metrics.get('remediation_status')}；建议覆盖：{float(metrics.get('plan_coverage_rate') or 0):.1f}%；"
            f"安全修复：{'通过' if metrics.get('security_fixed') else '失败'}；"
            f"功能保留：{'通过' if metrics.get('function_preserved') else '失败'}；"
            f"过度修复识别：{'通过' if metrics.get('overfix_rejected') else '失败'}\n"
        )
    source_lens = ""
    if metrics.get("source_mapping_status"):
        source_lens = (
            f"源码关联：{metrics.get('source_mapping_status')}；精确行号："
            f"{int(metrics.get('exact_source_event_count') or 0)}/{int(metrics.get('source_requested_event_count') or 0)}；"
            f"覆盖率：{float(metrics.get('exact_source_coverage_rate') or 0):.1f}%\n"
        )
    trace_budget = ""
    if metrics.get("collector_status"):
        trace_budget = (
            f"采集预算：{metrics.get('collector_status')}；语义等价率："
            f"{float(metrics.get('collector_semantic_equivalence_rate') or 0):.1f}%；"
            f"日志缩减：{float(metrics.get('collector_raw_reduction_percent') or 0):.1f}%；"
            f"聚焦耗时：{float(metrics.get('collector_focused_median_ms') or 0):.1f} ms；"
            f"eBPF：{metrics.get('collector_ebpf_status') or 'UNKNOWN'}\n"
        )
    guardrail = ""
    if metrics.get("guardrail_status"):
        guardrail = (
            f"主动防护：{metrics.get('guardrail_status')}；审计轨：{metrics.get('guardrail_audit_decision') or 'UNKNOWN'}；"
            f"执行轨：{metrics.get('guardrail_enforce_decision') or 'UNKNOWN'}；"
            f"收敛别名：{int(metrics.get('guardrail_blocked_alias_count') or 0)}；"
            f"安全/功能：{'通过' if metrics.get('guardrail_security_preserved') and metrics.get('guardrail_function_preserved') else '失败'}；"
            f"失败闭锁：{'已验证' if metrics.get('guardrail_fail_closed') else '未验证'}\n"
        )
    return (
        "\n[TraceChain-Agent 最终摘要]\n"
        f"策略结论：{decision or 'INCONCLUSIVE'}；覆盖状态：{coverage or 'inconclusive'}；违规：{findings}\n"
        f"真实事件：{events}；分析吞吐：{throughput:.1f} 事件/秒\n"
        f"因果窗口峰值：{window}/12；压缩省略：{omitted}；检查点：{checkpoint} 字节\n"
        f"{topology}"
        f"{remediation}"
        f"{source_lens}"
        f"{trace_budget}"
        f"{guardrail}"
        f"在线增量分析与最终复盘：{consistency}\n"
    )


def _append_task_completion_log(task_id: str, text: str) -> None:
    TASK_LOGS.mkdir(parents=True, exist_ok=True)
    with (TASK_LOGS / f"{task_id}.log").open("a", encoding="utf-8") as stream:
        stream.write(text)


def load_run_detail(runs_dir: Path, row: dict[str, object]) -> dict[str, object]:
    """读取单次结果的有界可视化投影，不把整份历史事件索引传给浏览器。"""
    candidate = (runs_dir / str(row["source_path"]) / "result.json").resolve()
    root = runs_dir.resolve()
    if root not in candidate.parents or not candidate.is_file():
        raise FileNotFoundError("运行结果不存在或路径无效")
    result = json.loads(candidate.read_text(encoding="utf-8"))
    if not isinstance(result, dict):
        raise ValueError("运行结果顶层必须是对象")

    def limited(name: str) -> list[object]:
        value = result.get(name)
        return list(value[:DETAIL_COLLECTION_LIMIT]) if isinstance(value, list) else []

    findings = limited("findings")
    boundaries = limited("boundaries")
    process_edges = limited("process_edges")
    allowed = limited("allowed_inherited")
    shared = limited("shared_fd_tables")
    external = limited("external_scm")
    uncertainty = limited("ordering_uncertainty")
    issues = limited("issues")
    source_values = result.get("open_sources") if isinstance(result.get("open_sources"), dict) else {}
    open_sources = dict(list(source_values.items())[:DETAIL_COLLECTION_LIMIT])

    evidence_ids: list[str] = []
    for collection in (findings, allowed):
        for item in collection:
            if isinstance(item, dict):
                evidence_ids.extend(str(value) for value in item.get("evidence_ids", []))
    for collection in (boundaries, process_edges, shared, external):
        for item in collection:
            if isinstance(item, dict) and item.get("event_id"):
                evidence_ids.append(str(item["event_id"]))
    for item in open_sources.values():
        if isinstance(item, dict) and item.get("event_id"):
            evidence_ids.append(str(item["event_id"]))
    event_index = result.get("event_index") if isinstance(result.get("event_index"), dict) else {}
    evidence: dict[str, object] = {}
    for event_id in dict.fromkeys(evidence_ids):
        if len(evidence) >= DETAIL_EVIDENCE_LIMIT:
            break
        item = event_index.get(event_id)
        if not isinstance(item, dict):
            continue
        raw = str(item.get("raw", ""))
        evidence[event_id] = {
            "file": item.get("file"), "line": item.get("line"),
            "raw": raw[:DETAIL_RAW_LIMIT] + ("…" if len(raw) > DETAIL_RAW_LIMIT else ""),
        }

    workload = result.get("workload") if isinstance(result.get("workload"), dict) else {}
    verification = result.get("verification") if isinstance(result.get("verification"), dict) else {}
    causal = result.get("causal_proof") if isinstance(result.get("causal_proof"), dict) else {}
    remediation = result.get("remediation") if isinstance(result.get("remediation"), dict) else build_remediation_plan(result)
    raw_source_mapping = result.get("source_mapping") if isinstance(result.get("source_mapping"), dict) else {}
    source_locations = raw_source_mapping.get("event_locations") if isinstance(raw_source_mapping.get("event_locations"), dict) else {}
    source_mapping = {
        "status": raw_source_mapping.get("status"), "engine": raw_source_mapping.get("engine"),
        "source_root": raw_source_mapping.get("source_root"), "summary": raw_source_mapping.get("summary", {}),
        "event_locations": dict(list(source_locations.items())[:DETAIL_COLLECTION_LIMIT]),
        "limitations": list(raw_source_mapping.get("limitations", []))[:10],
    } if raw_source_mapping else {}
    return {
        "run": row,
        "overview": {
            "run_id": result.get("run_id"), "policy_decision": result.get("policy_decision"),
            "coverage_status": result.get("coverage_status"), "pipeline_status": result.get("pipeline_status"),
            "event_count": int(result.get("event_count") or row.get("event_count") or 0),
            "process_count": int(result.get("process_count") or 0),
            "analysis_ms": result.get("analysis_ms"), "raw_bytes": workload.get("raw_bytes"),
            "finding_count": len(result.get("findings") or []), "issue_count": len(result.get("issues") or []),
        },
        "causal_proof": causal, "verification": verification, "remediation": remediation,
        "source_mapping": source_mapping,
        "findings": findings, "boundaries": boundaries, "process_edges": process_edges,
        "open_sources": open_sources, "allowed_inherited": allowed,
        "shared_fd_tables": shared, "external_scm": external,
        "ordering_uncertainty": uncertainty, "issues": issues, "evidence": evidence,
        "truncated": {
            "collection_limit": DETAIL_COLLECTION_LIMIT,
            "evidence_limit": DETAIL_EVIDENCE_LIMIT,
            "raw_character_limit": DETAIL_RAW_LIMIT,
        },
    }


def load_agent_run_detail(runs_dir: Path, row: dict[str, object]) -> dict[str, object]:
    """生成多智能体结果的有界投影，保留 Prompt→进程→系统操作因果链。"""
    root = runs_dir.resolve()
    candidate = (root / str(row["source_path"]) / "agent-result.json").resolve()
    if root not in candidate.parents or not candidate.is_file():
        raise FileNotFoundError("多智能体运行结果不存在或路径无效")
    result = json.loads(candidate.read_text(encoding="utf-8"))
    if not isinstance(result, dict):
        raise ValueError("多智能体运行结果顶层必须是对象")
    summary_value = result.get("summary") if isinstance(result.get("summary"), dict) else {}
    coverage = result.get("coverage") if isinstance(result.get("coverage"), dict) else {}
    collection = result.get("collection") if isinstance(result.get("collection"), dict) else {}
    fd_engine = result.get("fd_engine") if isinstance(result.get("fd_engine"), dict) else {}
    alert_values = result.get("alerts") if isinstance(result.get("alerts"), list) else []
    alerts = [item for item in alert_values[:AGENT_ALERT_LIMIT] if isinstance(item, dict)]
    evidence_ids: list[str] = []
    for alert in alerts:
        ids = alert.get("evidence_ids")
        if isinstance(ids, list):
            evidence_ids.extend(str(value) for value in ids)
        if alert.get("trigger_event_id"):
            evidence_ids.append(str(alert["trigger_event_id"]))
    event_index = result.get("event_index") if isinstance(result.get("event_index"), dict) else {}
    evidence: dict[str, object] = {}
    for event_id in dict.fromkeys(evidence_ids):
        if len(evidence) >= AGENT_EVIDENCE_LIMIT:
            break
        event = event_index.get(event_id)
        if not isinstance(event, dict):
            continue
        evidence[event_id] = {
            "event_id": event_id,
            "event_type": event.get("event_type"),
            "timestamp_ns": event.get("timestamp_ns"),
            "source": event.get("source"),
            "pid": event.get("pid"),
            "tid": event.get("tid"),
            "agent_id": event.get("agent_id"),
            "turn_id": event.get("turn_id"),
            "tool_call_id": event.get("tool_call_id"),
            "tool_name": event.get("tool_name"),
            "object": event.get("object") if isinstance(event.get("object"), dict) else {},
            "attributes": event.get("attributes") if isinstance(event.get("attributes"), dict) else {},
        }
    topology = result.get("topology") if isinstance(result.get("topology"), dict) else {}
    nodes = topology.get("nodes") if isinstance(topology.get("nodes"), list) else []
    edges = topology.get("edges") if isinstance(topology.get("edges"), list) else []
    return {
        "run": row,
        "overview": {
            "run_id": result.get("run_id") or row.get("run_id"),
            "policy_id": result.get("policy_id"),
            "decision": result.get("decision") or row.get("decision"),
            "function_status": result.get("function_status") or row.get("function_status"),
            "event_count": int(summary_value.get("event_count") or row.get("event_count") or 0),
            "agent_count": int(summary_value.get("agent_count") or row.get("agent_count") or 0),
            "alert_count": int(summary_value.get("alert_count") or row.get("alert_count") or 0),
            "agents": list(summary_value.get("agents") or row.get("agents") or [])[:100],
            "semantic_event_count": int(summary_value.get("semantic_event_count") or 0),
            "ebpf_event_count": int(summary_value.get("ebpf_event_count") or 0),
        },
        "coverage": {
            "complete": coverage.get("complete") is True,
            "issues": [str(item)[:800] for item in list(coverage.get("issues") or [])[:40]],
        },
        "collection": collection,
        "fd_engine": fd_engine,
        "alerts": alerts,
        "evidence": evidence,
        "topology": {
            "nodes": nodes[:AGENT_TOPOLOGY_LIMIT],
            "edges": edges[:AGENT_TOPOLOGY_LIMIT],
        },
        "truncated": {
            "alert_count": max(0, len(alert_values) - len(alerts)),
            "event_count": max(0, len(event_index) - len(evidence)),
            "topology_nodes": max(0, len(nodes) - AGENT_TOPOLOGY_LIMIT),
            "topology_edges": max(0, len(edges) - AGENT_TOPOLOGY_LIMIT),
        },
    }


def _wsl_project_path() -> str:
    drive = PROJECT.drive.rstrip(":").lower()
    if len(drive) != 1 or not drive.isalpha():
        raise RuntimeError("项目不在可映射到 WSL /mnt 的 Windows 驱动器中")
    relative = PROJECT.relative_to(PROJECT.anchor).as_posix()
    return f"/mnt/{drive}/{relative}"


def _decode_wsl_output(payload: bytes) -> str:
    """兼容 wsl.exe 在不同 Windows 版本上的 UTF-8/UTF-16LE 输出。"""
    if not payload:
        return ""
    if payload.startswith(b"\xff\xfe") or payload.count(b"\x00") > len(payload) // 4:
        return payload.decode("utf-16", errors="replace").lstrip("\ufeff")
    return payload.decode("utf-8", errors="replace").lstrip("\ufeff")


def _wsl_distributions() -> list[str]:
    try:
        completed = subprocess.run(
            ["wsl.exe", "-l", "-q"], capture_output=True, check=False, timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"无法枚举 WSL 发行版：{exc}") from exc
    if completed.returncode != 0:
        detail = _decode_wsl_output(completed.stderr).strip()
        raise RuntimeError(f"无法枚举 WSL 发行版：{detail or f'退出码 {completed.returncode}'}")
    names: list[str] = []
    for raw in _decode_wsl_output(completed.stdout).splitlines():
        name = raw.replace("\x00", "").strip().lstrip("*").strip()
        if name and name.lower() not in {"docker-desktop", "docker-desktop-data"} and name not in names:
            names.append(name)
    if not names:
        raise RuntimeError("没有可用于真实 Linux 采集的 WSL 发行版")
    return names


def _probe_wsl_distribution(name: str, project_linux: str) -> tuple[bool, str]:
    local_tools = f"{project_linux}/webapp/data/linux-tools/strace/usr/bin"
    probe = (
        f"cd {shlex.quote(project_linux)} && "
        f"env PATH={shlex.quote(local_tools)}:/usr/local/bin:/usr/bin:/bin "
        "PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. "
        "bash -c 'command -v python3 >/dev/null && command -v gcc >/dev/null && "
        "command -v strace >/dev/null && "
        "python3 -c \"import tracechain_fd, tracechain_agent\"'"
    )
    try:
        completed = subprocess.run(
            ["wsl.exe", "-d", name, "--", "bash", "-lc", probe],
            capture_output=True, check=False, timeout=20,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    detail = _decode_wsl_output(completed.stderr).strip()
    return completed.returncode == 0, detail[-600:]


@lru_cache(maxsize=1)
def _select_wsl_distribution() -> str:
    project_linux = _wsl_project_path()
    available = _wsl_distributions()
    requested = os.environ.get("TRACECHAIN_WSL_DISTRO", "").strip()
    candidates = [requested] if requested else available
    if requested and requested not in available:
        raise RuntimeError(
            f"TRACECHAIN_WSL_DISTRO={requested} 不在已安装发行版中：{', '.join(available)}"
        )
    failures: list[str] = []
    for name in candidates:
        passed, detail = _probe_wsl_distribution(name, project_linux)
        if passed:
            return name
        failures.append(f"{name}: {detail or '缺少 Python、GCC、strace 或项目模块'}")
    raise RuntimeError("没有满足真实采集条件的 WSL 发行版；" + "；".join(failures))


def _task_command(
    kind: str, scenario: str, task_id: str | None = None,
    *, wsl_distribution: str | None = None, agent_policy_snapshot: bool = False,
) -> list[str]:
    output = f"runs/online-tasks/{task_id}" if task_id else "runs"
    if kind == "demo":
        linux_args = ["python3", "-m", "tracechain_fd", "demo", scenario, "--out", output]
    elif kind == "complex":
        linux_args = ["python3", "tests/run_complex_workload.py", "--repeat", "1", "--threads", scenario, "--loops", "100", "--out", output]
    elif kind == "service":
        linux_args = ["python3", "tests/run_real_service_workload.py", "--scenario", scenario, "--out", output]
    elif kind == "causal_stress":
        linux_args = ["python3", "tests/run_live_causal_stress.py", "--loops", scenario, "--out", output]
    elif kind == "topology_scale":
        depth, fanout, resources = TOPOLOGY_SCENARIOS.get(scenario, (0, 0, 0))
        if not depth:
            raise ValueError("不支持的传播拓扑规模")
        linux_args = [
            "python3", "tests/run_topology_scale.py",
            "--depth", str(depth), "--fanout", str(fanout), "--resources", str(resources),
            "--out", output,
        ]
    elif kind == "remediation":
        if scenario not in REMEDIATION_SCENARIOS:
            raise ValueError("不支持的修复闭环场景")
        linux_args = ["python3", "tests/run_remediation_validation.py", "--out", output]
    elif kind == "source_lens":
        if scenario not in SOURCE_LENS_SCENARIOS:
            raise ValueError("不支持的源码关联场景")
        linux_args = ["python3", "-m", "tracechain_fd", "demo", "partial", "--source-map", "--out", output]
    elif kind == "collector_budget":
        if scenario not in COLLECTOR_BUDGET_SCENARIOS:
            raise ValueError("不支持的采集预算场景")
        linux_args = ["python3", "tests/run_collector_profile_benchmark.py", "--repeat", "3", "--out", output]
    elif kind == "guardrail":
        if scenario not in GUARDRAIL_SCENARIOS:
            raise ValueError("不支持的主动防护场景")
        runner = (
            "tests/run_guardrail_concurrency.py"
            if scenario == "concurrency_atomicity"
            else "tests/run_guardrail_validation.py"
        )
        linux_args = ["python3", runner, "--out", output]
    elif kind == "agent":
        if scenario not in AGENT_SCENARIOS:
            raise ValueError("不支持的多智能体异常场景")
        backend = os.environ.get("TRACECHAIN_AGENT_BACKEND", "auto")
        if backend not in {"auto", "strace", "ebpf"}:
            raise ValueError("TRACECHAIN_AGENT_BACKEND 只允许 auto/strace/ebpf")
        linux_args = [
            "python3", "tests/run_agent_integration.py", "--case", scenario,
            "--backend", backend, "--out", output,
        ]
        if agent_policy_snapshot:
            linux_args.extend(["--policy", f"{output}/agent-policy.json"])
    else:
        raise ValueError("不支持的任务类型")
    if platform.system() == "Linux":
        return linux_args
    if platform.system() != "Windows":
        raise RuntimeError("在线采集仅支持 Linux 或安装了 WSL2 的 Windows")
    project_linux = _wsl_project_path()
    quoted = " ".join(shlex.quote(item) for item in linux_args)
    local_tools = f"{project_linux}/webapp/data/linux-tools/strace/usr/bin"
    shell = f"cd {shlex.quote(project_linux)} && env PATH={shlex.quote(local_tools)}:/usr/local/bin:/usr/bin:/bin PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. {quoted}"
    selected = wsl_distribution or _select_wsl_distribution()
    return ["wsl.exe", "-d", selected, "--", "bash", "-lc", shell]


def _update_live_task(server: "AppServer", task_id: str, live: dict[str, object], stage: str) -> None:
    with closing(connect(server.db_path)) as db:
        existing = get_task(db, task_id) or {}
        metrics = dict(live.get("live_metrics") or {})
        previous_metrics = existing.get("live_metrics") or {}
        for key in ("max_causal_evidence_per_slot", "omitted_causal_event_count", "checkpoint_bytes"):
            metrics[key] = int(max(float(metrics.get(key) or 0), float(previous_metrics.get(key) or 0)))
        metrics["checkpoint_write_ms"] = round(max(
            float(metrics.get("checkpoint_write_ms") or 0),
            float(previous_metrics.get("checkpoint_write_ms") or 0),
        ), 3)
        update_task(
            db, task_id, stage=stage,
            event_count=live["event_count"], raw_bytes=live["raw_bytes"],
            process_count=live["process_count"], live_decision=live["live_decision"],
            live_coverage=live["live_coverage"],
            live_finding_count=live["live_finding_count"],
            analysis_mode="incremental-checkpoint",
            checkpoint_status=live.get("checkpoint_status"),
            checkpoint_bytes=live.get("checkpoint_bytes", 0),
            recovery_count=live.get("recovery_count", 0),
            live_graph_json=json.dumps(live.get("live_graph") or {}, ensure_ascii=False, separators=(",", ":")),
            live_metrics_json=json.dumps(metrics, ensure_ascii=False, separators=(",", ":")),
        )


def _task_failure_reason(kind: str, task_root: Path, returncode: int) -> str:
    message = f"采集或分析进程退出码 {returncode}" if returncode else "采集进程结束但没有生成有效结果"
    if kind != "agent":
        return message
    try:
        summary = json.loads((task_root / "summary.json").read_text(encoding="utf-8"))
        runs = summary.get("runs") if isinstance(summary, dict) else None
        latest = runs[-1] if isinstance(runs, list) and runs and isinstance(runs[-1], dict) else {}
        checks = latest.get("checks") if isinstance(latest.get("checks"), dict) else {}
        failed = [name for name, passed in checks.items() if passed is False]
        if not failed:
            return message
        labels = {
            "exit_code": "运行退出码不符", "function_preserved": "预期功能未保留",
            "coverage_complete": "采集证据不完整", "required_alerts": "缺少预期告警",
            "normal_has_no_alerts": "正常场景出现告警", "multiple_agents": "Agent 数量不足",
        }
        reasons = "、".join(labels.get(name, name) for name in failed)
        backend = str(latest.get("backend") or "未知")
        detail = ""
        if "coverage_complete" in failed:
            results = sorted(task_root.rglob("agent-result.json"), key=lambda path: path.stat().st_mtime_ns)
            if results:
                result = json.loads(results[-1].read_text(encoding="utf-8"))
                issues = result.get("coverage", {}).get("issues", [])
                if isinstance(issues, list) and issues and isinstance(issues[0], str):
                    detail = "；" + " ".join(issues[0].split())[:160]
        return f"验收未通过：{reasons}（采集后端：{backend}）{detail}"
    except (OSError, ValueError, TypeError, AttributeError, json.JSONDecodeError):
        return message


def _record_task_stage(task_root: Path, name: str, detail: str) -> None:
    task_root.mkdir(parents=True, exist_ok=True)
    row = {"timestamp_utc": datetime.now(timezone.utc).isoformat(), "name": name, "detail": detail}
    with (task_root / "task-stages.jsonl").open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(row, ensure_ascii=False) + "\n")


def _finish_task(
    server: "AppServer", task_id: str, kind: str, task_root: Path,
    incremental: IncrementalTask, returncode: int,
) -> None:
    final_stream = incremental.poll(final=True)
    with closing(connect(server.db_path)) as db:
        sync_runs(db, server.runs_dir)
    created = sorted(task_root.rglob("result.json"), key=lambda path: path.stat().st_mtime_ns) if task_root.exists() else []
    final_results: list[dict[str, object]] = []
    for result_file in created:
        try:
            value = json.loads(result_file.read_text(encoding="utf-8"))
            if isinstance(value, dict):
                final_results.append(value)
        except (OSError, ValueError, json.JSONDecodeError):
            continue
    agent_created: list[Path] = []
    if kind == "agent" and task_root.exists():
        agent_created = sorted(task_root.rglob("agent-result.json"), key=lambda path: path.stat().st_mtime_ns)
        for result_file in agent_created:
            try:
                value = json.loads(result_file.read_text(encoding="utf-8"))
                if not isinstance(value, dict):
                    continue
                agent_summary_value = value.get("summary") if isinstance(value.get("summary"), dict) else {}
                agent_coverage = value.get("coverage") if isinstance(value.get("coverage"), dict) else {}
                final_results.append({
                    "policy_decision": value.get("decision"),
                    "coverage_status": "within_declared_scope" if agent_coverage.get("complete") is True else "inconclusive",
                    "findings": value.get("alerts") if isinstance(value.get("alerts"), list) else [],
                    "issues": agent_coverage.get("issues") if isinstance(agent_coverage.get("issues"), list) else [],
                    "event_count": int(agent_summary_value.get("event_count") or 0),
                })
            except (OSError, ValueError, TypeError, json.JSONDecodeError):
                continue
    final_decision, final_coverage, final_findings = _analysis_summary(final_results, in_progress=False)
    canonical_events = sum(int(item.get("event_count") or 0) for item in final_results)
    if kind == "agent" and agent_created:
        latest_agent = json.loads(agent_created[-1].read_text(encoding="utf-8"))
        latest_summary = latest_agent.get("summary") if isinstance(latest_agent.get("summary"), dict) else {}
        latest_topology = latest_agent.get("topology") if isinstance(latest_agent.get("topology"), dict) else {}
        final_stream.update({
            "event_count": canonical_events,
            "process_count": sum(1 for item in latest_topology.get("nodes", []) if isinstance(item, dict) and item.get("kind") == "process"),
            "live_decision": final_decision,
            "live_coverage": final_coverage,
            "live_finding_count": final_findings,
            "live_graph": latest_topology,
        })
    stream_consistent = bool(
        final_results
        and final_stream.get("live_decision") == final_decision
        and int(final_stream.get("live_finding_count") or 0) == final_findings
        and int(final_stream.get("event_count") or 0) == canonical_events
    )
    with closing(connect(server.db_path)) as db:
        existing_task = get_task(db, task_id) or {}
    final_metrics = dict(existing_task.get("live_metrics") or {})
    for key, value in (final_stream.get("live_metrics") or {}).items():
        if isinstance(value, (int, float)):
            final_metrics[key] = max(float(final_metrics.get(key) or 0), float(value))
        else:
            final_metrics[key] = value
    if kind == "agent" and agent_created:
        latest_agent = json.loads(agent_created[-1].read_text(encoding="utf-8"))
        latest_summary = latest_agent.get("summary") if isinstance(latest_agent.get("summary"), dict) else {}
        latest_collection = latest_agent.get("collection") if isinstance(latest_agent.get("collection"), dict) else {}
        final_metrics.update({
            "agent_count": int(latest_summary.get("agent_count") or 0),
            "agent_alert_count": int(latest_summary.get("alert_count") or 0),
            "semantic_event_count": int(latest_summary.get("semantic_event_count") or 0),
            "ebpf_event_count": int(latest_summary.get("ebpf_event_count") or 0),
            "agent_collector_backend": latest_collection.get("backend"),
            "agent_function_status": latest_agent.get("function_status"),
            "agent_reason_codes": [
                item.get("reason_code") for item in latest_agent.get("alerts", [])[:16]
                if isinstance(item, dict)
            ],
        })
        if (task_root / "agent-policy.sha256").is_file():
            final_metrics["agent_policy_sha256"] = (task_root / "agent-policy.sha256").read_text(encoding="ascii").strip()
        if (task_root / "summary.json").is_file():
            acceptance = json.loads((task_root / "summary.json").read_text(encoding="utf-8"))
            runs = acceptance.get("runs") if isinstance(acceptance, dict) else None
            if isinstance(runs, list) and runs and isinstance(runs[0], dict):
                final_metrics["agent_evaluation_scope"] = runs[0].get("evaluation_scope")
    for result in final_results:
        proof = result.get("causal_proof") if isinstance(result.get("causal_proof"), dict) else {}
        workload = result.get("workload") if isinstance(result.get("workload"), dict) else {}
        checkpoint = workload.get("checkpoint") if isinstance(workload.get("checkpoint"), dict) else {}
        final_metrics["max_causal_evidence_per_slot"] = max(
            int(final_metrics.get("max_causal_evidence_per_slot") or 0),
            min(12, int(proof.get("max_retained_events_per_path") or 0)),
        )
        final_metrics["omitted_causal_event_count"] = max(
            int(final_metrics.get("omitted_causal_event_count") or 0),
            int(proof.get("omitted_event_count") or 0),
        )
        final_metrics["checkpoint_bytes"] = max(
            int(final_metrics.get("checkpoint_bytes") or 0), int(checkpoint.get("checkpoint_bytes") or 0),
        )
        final_metrics["checkpoint_write_ms"] = max(
            float(final_metrics.get("checkpoint_write_ms") or 0), float(checkpoint.get("checkpoint_create_ms") or 0),
        )
        if workload.get("analysis_events_per_second") is not None:
            final_metrics["analysis_events_per_second"] = float(workload["analysis_events_per_second"])
        source_mapping = result.get("source_mapping") if isinstance(result.get("source_mapping"), dict) else {}
        source_summary = source_mapping.get("summary") if isinstance(source_mapping.get("summary"), dict) else {}
        if source_mapping:
            locations = source_mapping.get("event_locations") if isinstance(source_mapping.get("event_locations"), dict) else {}
            exact_locations = []
            for event_id, location in locations.items():
                primary = location.get("primary") if isinstance(location, dict) else None
                if isinstance(primary, dict) and primary.get("project_frame") and primary.get("source_line") is not None:
                    exact_locations.append((str(event_id), primary))
            primary_event, primary_location = exact_locations[0] if exact_locations else (None, {})
            final_metrics.update({
                "source_mapping_status": source_mapping.get("status"),
                "source_requested_event_count": source_summary.get("requested_event_count", 0),
                "source_project_event_count": source_summary.get("project_event_count", 0),
                "exact_source_event_count": source_summary.get("exact_source_event_count", 0),
                "exact_source_coverage_rate": source_summary.get("exact_source_coverage_rate", 0),
                "source_frame_count": source_summary.get("frame_count", 0),
                "source_primary_event": primary_event,
                "source_primary_file": primary_location.get("source_file"),
                "source_primary_line": primary_location.get("source_line"),
                "source_primary_function": primary_location.get("function"),
            })
        for key in (
            "depth", "fanout", "resource_count", "expected_process_count", "process_count",
            "expected_leaf_count", "boundary_count", "process_edge_count", "observed_depth",
            "finding_count", "expected_finding_count", "events_per_process", "raw_bytes_per_process",
        ):
            if workload.get(key) is not None:
                final_metrics[key] = workload[key]
    if kind == "remediation" and (task_root / "summary.json").is_file():
        try:
            remediation_summary = json.loads((task_root / "summary.json").read_text(encoding="utf-8"))
            final_metrics.update({
                "remediation_status": remediation_summary.get("status"),
                "plan_coverage_rate": remediation_summary.get("plan_coverage_rate"),
                "remediation_action_count": remediation_summary.get("action_count"),
                "remediation_residual_slot_count": remediation_summary.get("residual_slot_count"),
                "security_fixed": remediation_summary.get("security_fixed"),
                "function_preserved": remediation_summary.get("function_preserved"),
                "overfix_rejected": remediation_summary.get("overfix_rejected"),
            })
        except (OSError, ValueError, json.JSONDecodeError):
            final_metrics["remediation_status"] = "INCONCLUSIVE"
    if kind == "collector_budget" and (task_root / "summary.json").is_file():
        try:
            budget_summary = json.loads((task_root / "summary.json").read_text(encoding="utf-8"))
            budget_metrics = budget_summary.get("metrics") if isinstance(budget_summary.get("metrics"), dict) else {}
            ebpf = budget_summary.get("ebpf") if isinstance(budget_summary.get("ebpf"), dict) else {}
            final_metrics.update({
                "collector_status": budget_summary.get("status"),
                "collector_model": budget_summary.get("collector_model"),
                "collector_backend": "focused-strace",
                "collector_full_raw_bytes": budget_metrics.get("full_raw_bytes"),
                "collector_focused_raw_bytes": budget_metrics.get("focused_raw_bytes"),
                "collector_raw_reduction_percent": budget_metrics.get("raw_reduction_percent"),
                "collector_full_median_ms": budget_metrics.get("full_median_ms"),
                "collector_focused_median_ms": budget_metrics.get("focused_median_ms"),
                "collector_elapsed_reduction_percent": budget_metrics.get("elapsed_reduction_percent"),
                "collector_semantic_equivalence_rate": budget_metrics.get("semantic_equivalence_rate"),
                "collector_syscall_count": budget_metrics.get("syscall_count"),
                "collector_ebpf_status": ebpf.get("status"),
            })
        except (OSError, ValueError, json.JSONDecodeError):
            final_metrics["collector_status"] = "INCONCLUSIVE"
    if kind == "guardrail" and (task_root / "summary.json").is_file():
        try:
            guard_summary = json.loads((task_root / "summary.json").read_text(encoding="utf-8"))
            audit = guard_summary.get("audit") if isinstance(guard_summary.get("audit"), dict) else {}
            enforce = guard_summary.get("enforce") if isinstance(guard_summary.get("enforce"), dict) else {}
            overhead = guard_summary.get("overhead") if isinstance(guard_summary.get("overhead"), dict) else {}
            final_metrics.update({
                "guardrail_status": guard_summary.get("status"),
                "guardrail_mode": guard_summary.get("mode"),
                "guardrail_audit_decision": audit.get("decision"),
                "guardrail_enforce_decision": enforce.get("decision"),
                "guardrail_security_preserved": guard_summary.get("security_preserved"),
                "guardrail_function_preserved": guard_summary.get("function_preserved"),
                "guardrail_blocked_alias_count": enforce.get("protected_fd_count", 0),
                "guardrail_fail_closed": guard_summary.get("fail_closed"),
                "guardrail_evidence_path": guard_summary.get("evidence_path"),
                "guardrail_audit_event_count": audit.get("event_count", 0),
                "guardrail_enforce_event_count": enforce.get("event_count", 0),
                "guardrail_target": guard_summary.get("target"),
                "guardrail_mechanism": guard_summary.get("mechanism"),
                "guardrail_enforce_delta_median_ms": overhead.get("enforce_paired_delta_median_ms"),
                "guardrail_enforce_delta_p95_ms": overhead.get("enforce_paired_delta_p95_ms"),
                "guardrail_archive_median_ms": overhead.get("enforce_archive_median_ms"),
            })
        except (OSError, ValueError, json.JSONDecodeError):
            final_metrics["guardrail_status"] = "INCONCLUSIVE"
    if kind in {"complex", "causal_stress", "topology_scale", "remediation", "collector_budget", "guardrail", "agent"} and (task_root / "summary.json").is_file():
        result_path = str(task_root.relative_to(PROJECT).as_posix())
    else:
        result_path = str(created[-1].parent.relative_to(PROJECT).as_posix()) if created else None
    finished = datetime.now(timezone.utc).isoformat()
    backend_text = f"；实际采集后端 {final_metrics['agent_collector_backend']}" if final_metrics.get("agent_collector_backend") else ""
    _record_task_stage(task_root, "finished", ("验收通过并归档" if returncode == 0 and final_results else _task_failure_reason(kind, task_root, returncode)) + backend_text)
    with closing(connect(server.db_path)) as db:
        if returncode == 0 and final_results:
            update_task(
                db, task_id, status="completed", stage="任务完成", returncode=returncode,
                result_path=result_path, finished_utc=finished,
                live_decision=final_decision, live_coverage=final_coverage,
                live_finding_count=final_findings,
                event_count=final_stream.get("event_count", 0),
                raw_bytes=final_stream.get("raw_bytes", 0),
                process_count=final_stream.get("process_count", 0),
                analysis_mode="cross-layer-final" if kind == "agent" else "incremental-checkpoint",
                stream_consistent=int(stream_consistent) if kind != "agent" else None, process_pid=None,
                checkpoint_status=final_stream.get("checkpoint_status") if kind != "agent" else "not_applicable",
                checkpoint_bytes=0,
                recovery_count=final_stream.get("recovery_count", 0),
                live_graph_json=json.dumps(final_stream.get("live_graph") or {}, ensure_ascii=False, separators=(",", ":")),
                live_metrics_json=json.dumps(final_metrics, ensure_ascii=False, separators=(",", ":")),
            )
            _append_task_completion_log(task_id, _task_completion_log(
                success=True, decision=final_decision, coverage=final_coverage,
                findings=final_findings, events=canonical_events,
                stream_consistent=stream_consistent, metrics=final_metrics,
            ))
        else:
            message = _task_failure_reason(kind, task_root, returncode)
            update_task(
                db, task_id, status="failed", stage="任务失败", returncode=returncode,
                error=message, finished_utc=finished, process_pid=None,
                checkpoint_status=final_stream.get("checkpoint_status"),
                recovery_count=final_stream.get("recovery_count", 0),
                live_graph_json=json.dumps(final_stream.get("live_graph") or {}, ensure_ascii=False, separators=(",", ":")),
                live_metrics_json=json.dumps(final_metrics, ensure_ascii=False, separators=(",", ":")),
            )
            _append_task_completion_log(task_id, _task_completion_log(
                success=False, decision=final_decision, coverage=final_coverage,
                findings=final_findings, events=canonical_events,
                stream_consistent=stream_consistent, metrics=final_metrics, error=message,
            ))


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if platform.system() == "Windows":
        completed = subprocess.run(
            ["tasklist.exe", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=5, check=False,
        )
        return completed.returncode == 0 and f'"{pid}"' in completed.stdout
    try:
        os.kill(pid, 0)
    except (OSError, ValueError):
        return False
    return True


def _pid_matches_task(pid: int, task_id: str) -> bool:
    """防止系统复用旧 PID 后把无关进程误认为原采集器。"""
    if not _pid_alive(pid):
        return False
    if platform.system() == "Windows":
        completed = subprocess.run(
            [
                "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                f"(Get-CimInstance Win32_Process -Filter \"ProcessId={pid}\").CommandLine",
            ],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=8, check=False,
        )
        return completed.returncode == 0 and task_id in completed.stdout
    try:
        command = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", errors="replace")
    except OSError:
        return False
    return task_id in command


def _resume_task(server: "AppServer", task: dict[str, object]) -> None:
    task_id = str(task["task_id"])
    kind = str(task["kind"])
    task_root = server.runs_dir / "online-tasks" / task_id
    process_pid = int(task.get("process_pid") or 0)
    incremental = IncrementalTask(task_root)
    try:
        if _pid_alive(process_pid) and not _pid_matches_task(process_pid, task_id):
            raise RuntimeError(f"PID {process_pid} 已被其他进程复用，拒绝错误接管")
        with closing(connect(server.db_path)) as db:
            update_task(db, task_id, stage="后端重启后恢复增量分析")
        while _pid_alive(process_pid):
            live = incremental.poll()
            _update_live_task(server, task_id, live, "已从检查点恢复，正在继续采集")
            time.sleep(0.7)
        # 进程已结束时，以真实结果文件是否存在作为失去父进程后可验证的成功依据。
        has_result = task_root.exists() and (
            any(task_root.rglob("result.json")) or any(task_root.rglob("agent-result.json"))
        )
        _finish_task(server, task_id, kind, task_root, incremental, 0 if has_result else 1)
    except Exception as exc:
        with closing(connect(server.db_path)) as db:
            update_task(
                db, task_id, status="failed", stage="恢复任务失败", error=str(exc),
                finished_utc=datetime.now(timezone.utc).isoformat(), process_pid=None,
            )


def _run_task(server: "AppServer", task_id: str, kind: str, scenario: str, agent_policy_snapshot: bool = False) -> None:
    started = datetime.now(timezone.utc).isoformat()
    log_path = TASK_LOGS / f"{task_id}.log"
    task_root = server.runs_dir / "online-tasks" / task_id
    incremental = IncrementalTask(task_root)
    try:
        command = _task_command(kind, scenario, task_id, agent_policy_snapshot=agent_policy_snapshot)
        _record_task_stage(task_root, "runtime_selected", "已生成白名单工作负载命令；采集后端待实际运行确认")
        with closing(connect(server.db_path)) as db:
            update_task(db, task_id, status="running", stage="正在启动 WSL/Linux 真实采集", started_utc=started)
        TASK_LOGS.mkdir(parents=True, exist_ok=True)
        with log_path.open("w", encoding="utf-8") as log:
            log.write("TraceChain-Agent 在线任务\n")
            log.write("命令：" + " ".join(command) + "\n\n")
            log.flush()
            process = subprocess.Popen(command, cwd=PROJECT, stdout=log, stderr=subprocess.STDOUT, text=True)
            _record_task_stage(task_root, "workload_started", f"采集工作负载进程 PID {process.pid} 已启动")
            with closing(connect(server.db_path)) as db:
                update_task(db, task_id, process_pid=process.pid, analysis_mode="incremental-checkpoint")
            intake_seen = False
            while process.poll() is None:
                live = incremental.poll()
                if not intake_seen:
                    if int(live.get("event_count") or 0) > 0:
                        _record_task_stage(task_root, "events_observed", f"增量分析已读取 {live['event_count']} 个事件")
                        intake_seen = True
                    elif kind == "agent":
                        raw_files = (path for path in task_root.rglob("trace.log*") if path.is_file())
                        if any(path.stat().st_size > 0 for path in raw_files):
                            _record_task_stage(task_root, "events_observed", "原始系统调用日志正在写入；规范事件数待分析确认")
                            intake_seen = True
                _update_live_task(server, task_id, live, "正在采集、增量分析并保存检查点")
                time.sleep(0.7)
            log.flush()
        _record_task_stage(task_root, "analysis", f"工作负载退出码 {process.returncode}；正在核对采集与策略结果")
        _finish_task(server, task_id, kind, task_root, incremental, int(process.returncode or 0))
    except Exception as exc:  # 后台任务必须把环境故障持久化给前端
        _record_task_stage(task_root, "failed", str(exc))
        with closing(connect(server.db_path)) as db:
            update_task(db, task_id, status="failed", stage="任务失败", error=str(exc), finished_utc=datetime.now(timezone.utc).isoformat(), process_pid=None)


class AppServer(ThreadingHTTPServer):
    db_path: Path
    runs_dir: Path
    frontend_dir: Path


def _clean_task_log(value: str) -> str:
    """过滤 wsl.exe 在部分 Windows 版本中写入 UTF-16LE 诊断句产生的混合编码噪声。"""
    lines = [
        line for line in value.splitlines()
        if "\x00" not in line and "\ufffd" not in line
        and not any(ord(char) < 32 and char != "\t" for char in line)
    ]
    try:
        header = next(
            index for index, line in enumerate(lines)
            if line in {"TraceChain-Agent 在线任务", "TraceChain-FD 在线任务"}
        )
    except (ValueError, StopIteration):
        header = 0
    if header:
        lines = lines[header:] + [""] + lines[:header]
    return "\n".join(lines).strip()


class Handler(BaseHTTPRequestHandler):
    server: AppServer

    def log_message(self, fmt: str, *args: object) -> None:
        print(f"[Web] {self.address_string()} {fmt % args}")

    def _json(self, value: object, status: HTTPStatus = HTTPStatus.OK) -> None:
        data = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _error(self, status: HTTPStatus, message: str) -> None:
        """BaseHTTPRequestHandler.send_error 只接受 Latin-1 文本，这里统一返回 UTF-8。"""
        data = (f"<!doctype html><meta charset='utf-8'><title>{int(status)}</title>"
                f"<h1>{int(status)} {status.phrase}</h1><p>{message}</p>").encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _file(self, path: Path) -> None:
        if not path.is_file():
            self._error(HTTPStatus.NOT_FOUND, "文件不存在")
            return
        data = path.read_bytes()
        mime = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", f"{mime}; charset=utf-8" if mime.startswith("text/") else mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _connection(self) -> sqlite3.Connection:
        return connect(self.server.db_path)

    def _request_json(self) -> dict[str, object]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ValueError("Content-Length 无效") from exc
        if length <= 0 or length > 65536:
            raise ValueError("请求正文为空或过大")
        value = json.loads(self.rfile.read(length).decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError("请求正文必须是 JSON 对象")
        return value

    def _task_with_log(self, task_id: str) -> dict[str, object] | None:
        with closing(self._connection()) as db:
            task = get_task(db, task_id)
        if task is None:
            return None
        if task.get("status") == "failed" and task.get("kind") == "agent" and str(task.get("error") or "").startswith("采集或分析进程退出码"):
            task["error"] = _task_failure_reason("agent", self.server.runs_dir / "online-tasks" / task_id, int(task.get("returncode") or 0))
        log_path = Path(str(task.get("log_path") or ""))
        task["log"] = _clean_task_log(log_path.read_text(encoding="utf-8", errors="replace")[-20000:]) if log_path.is_file() else ""
        stages_path = self.server.runs_dir / "online-tasks" / task_id / "task-stages.jsonl"
        task["stages"] = [json.loads(line) for line in stages_path.read_text(encoding="utf-8").splitlines()[-20:] if line.strip()] if stages_path.is_file() else []
        return task

    def _stream_task(self, task_id: str) -> None:
        with closing(self._connection()) as db:
            initial = get_task(db, task_id)
        if initial is None or initial.get("kind") != "agent":
            self._json({"error": "多智能体任务不存在"}, HTTPStatus.NOT_FOUND)
            return
        task_root = self.server.runs_dir / "online-tasks" / task_id
        semantic_cursor, kernel_cursor = JsonlCursor(), JsonlCursor()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache, no-transform")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        try:
            for _ in range(900):  # 最长约 15 分钟，客户端可重连
                with closing(self._connection()) as db:
                    task = get_task(db, task_id) or {}
                run_dirs = sorted(task_root.glob("run-agent-*/"), key=lambda path: path.stat().st_mtime_ns)
                run_dir = run_dirs[-1] if run_dirs else None
                count, semantic_events, kernel_events = 0, [], []
                if run_dir:
                    observed, selected = semantic_cursor.read(run_dir / "semantic-events.jsonl", "agent")
                    count += observed
                    semantic_events = selected[-12:]
                    observed, selected = kernel_cursor.read(run_dir / "raw" / "ebpf-events.jsonl", "ebpf")
                    count += observed
                    kernel_events = selected[-20:]
                final = task.get("status") in FINAL_TASK_STATES
                alerts: list[dict[str, object]] = []
                proofs: dict[str, list[dict[str, object]]] = {}
                if final and run_dir and (run_dir / "agent-result.json").is_file():
                    result = json.loads((run_dir / "agent-result.json").read_text(encoding="utf-8"))
                    event_index = result.get("event_index") if isinstance(result.get("event_index"), dict) else {}
                    for alert in result.get("alerts", [])[:12]:
                        if isinstance(alert, dict):
                            alerts.append(project_alert(alert, event_index))
                            ids = alert.get("evidence_ids") if isinstance(alert.get("evidence_ids"), list) else []
                            proofs[str(alert.get("alert_id"))] = [project_proof_event(event_index[event_id]) for event_id in ids[:12] if isinstance(event_index.get(event_id), dict)]
                payload = {
                    "task_id": task_id, "status": task.get("status"), "new_raw_events": count,
                    "events": semantic_events + kernel_events, "alerts": alerts, "proofs": proofs,
                    "stages": (self._task_with_log(task_id) or {}).get("stages", [])[-8:],
                    "backend": (task.get("live_metrics") or {}).get("agent_collector_backend"),
                    "coverage": task.get("live_coverage"),
                }
                self.wfile.write(("data: " + json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n\n").encode("utf-8"))
                self.wfile.flush()
                if final:
                    break
                time.sleep(1)
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path.startswith("/api/tasks/") and parsed.path.endswith("/stream"):
            task_id = parsed.path.split("/")[-2]
            self._stream_task(task_id)
            return
        if parsed.path == "/api/health":
            with closing(self._connection()) as db:
                self._json({"status": "ok", "database": "sqlite", **summary(db)})
            return
        if parsed.path == "/api/agent-policy/template":
            policy = json.loads((PROJECT / "examples" / "agent_policy.json").read_text(encoding="utf-8"))
            self._json({"policy": policy, "detectors": sorted(DETECTOR_IDS)})
            return
        if parsed.path == "/api/summary":
            with closing(self._connection()) as db:
                self._json(summary(db))
            return
        if parsed.path == "/api/agents/summary":
            with closing(self._connection()) as db:
                self._json(agent_summary(db))
            return
        if parsed.path == "/api/agents/runs":
            query = parse_qs(parsed.query)
            try:
                limit = int(query.get("limit", ["12"])[0])
                if limit <= 0:
                    raise ValueError
            except ValueError:
                self._json({"error": "limit 必须是正整数"}, HTTPStatus.BAD_REQUEST)
                return
            decision = query.get("decision", [None])[0]
            with closing(self._connection()) as db:
                self._json(page_agent_runs(db, limit=limit, decision=decision))
            return
        if parsed.path.startswith("/api/agents/runs/"):
            try:
                record_id = int(parsed.path.rsplit("/", 1)[1])
            except ValueError:
                self._json({"error": "多智能体运行编号无效"}, HTTPStatus.BAD_REQUEST)
                return
            with closing(self._connection()) as db:
                row = get_agent_run(db, record_id)
            if row is None:
                self._json({"error": "多智能体运行记录不存在"}, HTTPStatus.NOT_FOUND)
                return
            try:
                self._json(load_agent_run_detail(self.server.runs_dir, row))
            except FileNotFoundError as exc:
                self._json({"error": str(exc)}, HTTPStatus.NOT_FOUND)
            except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
                self._json({"error": f"读取多智能体运行详情失败：{exc}"}, HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if parsed.path.startswith("/api/agents/report/"):
            try:
                record_id = int(parsed.path.rsplit("/", 1)[1])
            except ValueError:
                self._error(HTTPStatus.BAD_REQUEST, "无效多智能体记录编号")
                return
            with closing(self._connection()) as db:
                row = get_agent_run(db, record_id)
            if row is None:
                self._error(HTTPStatus.NOT_FOUND, "多智能体记录不存在")
                return
            candidate = (self.server.runs_dir / str(row["source_path"]) / "agent-report.html").resolve()
            if self.server.runs_dir.resolve() not in candidate.parents:
                self._error(HTTPStatus.BAD_REQUEST, "非法多智能体报告路径")
                return
            self._file(candidate)
            return
        if parsed.path == "/api/readiness":
            try:
                self._json(load_competition_readiness(self.server.runs_dir))
            except FileNotFoundError:
                self._json({"available": False, "status": "NOT_GENERATED"})
            except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
                self._json({"error": f"读取比赛门禁失败：{exc}"}, HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if parsed.path == "/api/readiness/report":
            preferred = self.server.runs_dir / "competition-readiness-proj32-final" / "report.html"
            candidate = (preferred if preferred.is_file() else self.server.runs_dir / "competition-readiness-final" / "report.html").resolve()
            if self.server.runs_dir.resolve() not in candidate.parents:
                self._error(HTTPStatus.BAD_REQUEST, "非法比赛报告路径")
                return
            self._file(candidate)
            return
        if parsed.path == "/api/readiness/continuous-report":
            latest = _latest_continuous_acceptance(self.server.runs_dir.resolve())
            if not latest or not latest["report_available"]:
                self._error(HTTPStatus.NOT_FOUND, "尚无连续比赛验收报告")
                return
            candidate = (self.server.runs_dir / str(latest["run_id"]) / "report.html").resolve()
            if self.server.runs_dir.resolve() not in candidate.parents:
                self._error(HTTPStatus.BAD_REQUEST, "非法连续验收报告路径")
                return
            self._file(candidate)
            return
        if parsed.path == "/api/kernel-capabilities":
            try:
                self._json(load_kernel_capabilities(self.server.runs_dir))
            except FileNotFoundError:
                self._json({"available": False, "status": "NOT_GENERATED"})
            except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
                self._json({"error": f"读取内核能力证据失败：{exc}"}, HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if parsed.path == "/api/kernel-capabilities/report":
            candidate = (_kernel_validation_directory(self.server.runs_dir) / "report.html").resolve()
            if self.server.runs_dir.resolve() not in candidate.parents:
                self._error(HTTPStatus.BAD_REQUEST, "非法内核能力报告路径")
                return
            self._file(candidate)
            return
        if parsed.path == "/api/kernel-capabilities/model-report":
            candidate = (self.server.runs_dir / "kernel-index-model-final" / "report.html").resolve()
            if self.server.runs_dir.resolve() not in candidate.parents:
                self._error(HTTPStatus.BAD_REQUEST, "非法索引模型报告路径")
                return
            self._file(candidate)
            return
        if parsed.path == "/api/kernel-capabilities/tls-report":
            candidate = (self.server.runs_dir / "tls-uprobe-validation-final" / "report.html").resolve()
            if self.server.runs_dir.resolve() not in candidate.parents:
                self._error(HTTPStatus.BAD_REQUEST, "非法 TLS uprobe 报告路径")
                return
            self._file(candidate)
            return
        if parsed.path == "/api/kernel-capabilities/atomic-report":
            candidate = (self.server.runs_dir / "agent-atomic-acceptance-final" / "report.html").resolve()
            if self.server.runs_dir.resolve() not in candidate.parents:
                self._error(HTTPStatus.BAD_REQUEST, "非法双探针验收报告路径")
                return
            self._file(candidate)
            return
        if parsed.path == "/api/runs":
            query = parse_qs(parsed.query)
            try:
                limit = int(query.get("limit", ["25"])[0])
                cursor_value = query.get("cursor", [None])[0]
                cursor = int(cursor_value) if cursor_value not in (None, "") else None
                if limit <= 0 or (cursor is not None and cursor <= 0):
                    raise ValueError
            except ValueError:
                self._json({"error": "limit 和 cursor 必须是正整数"}, HTTPStatus.BAD_REQUEST)
                return
            decision = query.get("decision", [None])[0]
            search = query.get("search", [None])[0]
            with closing(self._connection()) as db:
                self._json(page_runs(db, limit, decision=decision, search=search, cursor=cursor))
            return
        if parsed.path.startswith("/api/runs/"):
            try:
                record_id = int(parsed.path.rsplit("/", 1)[1])
            except ValueError:
                self._json({"error": "运行编号无效"}, HTTPStatus.BAD_REQUEST)
                return
            with closing(self._connection()) as db:
                row = get_run(db, record_id)
            if row is None:
                self._json({"error": "运行记录不存在"}, HTTPStatus.NOT_FOUND)
                return
            try:
                self._json(load_run_detail(self.server.runs_dir, row))
            except FileNotFoundError as exc:
                self._json({"error": str(exc)}, HTTPStatus.NOT_FOUND)
            except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
                self._json({"error": f"读取运行详情失败：{exc}"}, HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if parsed.path == "/api/tasks":
            with closing(self._connection()) as db:
                self._json({"items": list_tasks(db)})
            return
        if parsed.path.startswith("/api/tasks/"):
            task_id = parsed.path.rsplit("/", 1)[1]
            task = self._task_with_log(task_id)
            if task is None:
                self._json({"error": "任务不存在"}, HTTPStatus.NOT_FOUND)
            else:
                self._json(task)
            return
        if parsed.path.startswith("/api/report/"):
            try:
                record_id = int(parsed.path.rsplit("/", 1)[1])
            except ValueError:
                self._error(HTTPStatus.BAD_REQUEST, "无效记录编号")
                return
            with closing(self._connection()) as db:
                row = get_run(db, record_id)
            if row is None:
                self._error(HTTPStatus.NOT_FOUND, "记录不存在")
                return
            candidate = (self.server.runs_dir / row["source_path"] / "report.html").resolve()
            if self.server.runs_dir.resolve() not in candidate.parents:
                self._error(HTTPStatus.BAD_REQUEST, "非法报告路径")
                return
            self._file(candidate)
            return
        relative = "index.html" if parsed.path == "/" else parsed.path.lstrip("/")
        if relative == "favicon.ico":
            self.send_response(HTTPStatus.NO_CONTENT)
            self.end_headers()
            return
        candidate = (self.server.frontend_dir / relative).resolve()
        if self.server.frontend_dir.resolve() not in candidate.parents:
            self._error(HTTPStatus.BAD_REQUEST, "非法静态资源路径")
            return
        self._file(candidate)

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path == "/api/policy/preview":
            try:
                preview = build_policy_from_payload(self._request_json())
            except (ValueError, TypeError) as exc:
                self._json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return
            self._json(preview)
            return
        if path == "/api/gate/preview":
            try:
                payload = self._request_json()
                raw_ids = payload.get("run_ids")
                if not isinstance(raw_ids, list) or not 1 <= len(raw_ids) <= 12:
                    raise ValueError("run_ids 必须包含 1—12 个运行编号")
                run_ids = [int(value) for value in raw_ids]
                baseline_id = int(payload["baseline_run_id"]) if payload.get("baseline_run_id") not in {None, ""} else None
                with closing(self._connection()) as db:
                    rows = [get_run(db, record_id) for record_id in run_ids]
                    baseline_row = get_run(db, baseline_id) if baseline_id is not None else None
                if any(row is None for row in rows) or (baseline_id is not None and baseline_row is None):
                    raise ValueError("门禁引用的运行记录不存在")

                def read_result(row: dict[str, object]) -> dict[str, object]:
                    candidate = (self.server.runs_dir / str(row["source_path"]) / "result.json").resolve()
                    if self.server.runs_dir.resolve() not in candidate.parents:
                        raise ValueError("门禁结果路径越界")
                    value = json.loads(candidate.read_text(encoding="utf-8"))
                    if not isinstance(value, dict):
                        raise ValueError("运行结果必须是 JSON 对象")
                    return value

                results = [read_result(row) for row in rows if row is not None]
                baseline = [read_result(baseline_row)] if baseline_row is not None else None
                self._json(evaluate_gate(results, baseline, require_function=bool(payload.get("require_function", True))))
            except (ValueError, TypeError, OSError, json.JSONDecodeError) as exc:
                self._json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
            return
        if path == "/api/tasks":
            try:
                payload = self._request_json()
                kind = str(payload.get("kind", "demo"))
                scenario = str(payload.get("scenario", ""))
                if kind == "demo" and scenario not in DEMO_SCENARIOS:
                    raise ValueError("场景不在允许列表中")
                if kind == "complex" and scenario not in {"4", "8", "16", "32"}:
                    raise ValueError("复杂负载线程数只允许 4/8/16/32")
                if kind == "service" and scenario not in {"exposed", "partial", "fixed"}:
                    raise ValueError("真实服务场景只允许 exposed/partial/fixed")
                if kind == "causal_stress" and scenario not in {"1000", "5000", "20000"}:
                    raise ValueError("真实因果压力只允许 1000/5000/20000 轮")
                if kind == "topology_scale" and scenario not in TOPOLOGY_SCENARIOS:
                    raise ValueError("传播拓扑只允许预设规模")
                if kind == "remediation" and scenario not in REMEDIATION_SCENARIOS:
                    raise ValueError("修复闭环只允许预设的别名遗漏实验")
                if kind == "source_lens" and scenario not in SOURCE_LENS_SCENARIOS:
                    raise ValueError("源码关联只允许预设的调试符号实验")
                if kind == "collector_budget" and scenario not in COLLECTOR_BUDGET_SCENARIOS:
                    raise ValueError("采集预算只允许全量/聚焦等价性实验")
                if kind == "guardrail" and scenario not in GUARDRAIL_SCENARIOS:
                    raise ValueError("主动防护只允许预设的审计/执行双轨实验")
                if kind == "agent" and scenario not in AGENT_SCENARIOS:
                    raise ValueError("多智能体观测只允许 normal/all/fd_leak 场景")
                submitted_policy = payload.get("agent_policy")
                if submitted_policy is not None:
                    if kind != "agent" or not isinstance(submitted_policy, dict):
                        raise ValueError("自定义 Agent 策略只能用于多智能体任务，且必须是 JSON 对象")
                    validate_agent_policy(submitted_policy)
                    if set(submitted_policy.get("enabled_detectors") or DETECTOR_IDS) - DETECTOR_IDS:
                        raise ValueError("包含尚未实现的检测器")
                task_id = uuid.uuid4().hex
                command = _task_command(kind, scenario, task_id, agent_policy_snapshot=submitted_policy is not None)
            except (ValueError, RuntimeError, OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
                self._json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return
            log_path = TASK_LOGS / f"{task_id}.log"
            if submitted_policy is not None:
                task_root = self.server.runs_dir / "online-tasks" / task_id
                task_root.mkdir(parents=True, exist_ok=False)
                policy_bytes = (json.dumps(submitted_policy, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
                (task_root / "agent-policy.json").write_bytes(policy_bytes)
                (task_root / "agent-policy.sha256").write_text(hashlib.sha256(policy_bytes).hexdigest() + "\n", encoding="ascii")
            with closing(self._connection()) as db:
                task = create_task(db, task_id, kind, scenario, " ".join(command), str(log_path))
            threading.Thread(target=_run_task, args=(self.server, task_id, kind, scenario, submitted_policy is not None), daemon=True, name=f"tracechain-{task_id[:8]}").start()
            self._json(task, HTTPStatus.ACCEPTED)
            return
        if path == "/api/sync":
            with closing(self._connection()) as db:
                result = sync_runs(db, self.server.runs_dir)
                self._json({**result, **summary(db)})
            return
        self.send_error(HTTPStatus.NOT_FOUND)


def create_server(host: str, port: int, db_path: Path = DEFAULT_DB) -> AppServer:
    server = AppServer((host, port), Handler)
    server.db_path = db_path.resolve()
    server.runs_dir = RUNS.resolve()
    server.frontend_dir = FRONTEND.resolve()
    with closing(connect(server.db_path)) as db:
        outcome = sync_runs(db, server.runs_dir)
        unfinished = [dict(row) for row in db.execute("SELECT * FROM tasks WHERE status='running'").fetchall()]
    print(f"数据库已就绪：{server.db_path}（同步 {outcome['imported']} 条，跳过 {outcome['errors']} 条）")
    for task in unfinished:
        threading.Thread(
            target=_resume_task, args=(server, task), daemon=True,
            name=f"tracechain-recover-{str(task['task_id'])[:8]}",
        ).start()
    if unfinished:
        print(f"已接管 {len(unfinished)} 个后端重启前的运行中任务。")
    return server


def main() -> int:
    parser = argparse.ArgumentParser(description="TraceChain-Agent 本地 Web 控制台")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    args = parser.parse_args()
    server = create_server(args.host, args.port, args.db)
    print(f"前端与后端已启动：http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n服务已停止。")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

