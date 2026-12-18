"""TraceChain-FD 的命令行入口。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import uuid

from . import __version__
from .analyzer import analyze, load_policy
from .collector import collect, collector_capabilities, raw_summary
from .ebpf import build_ebpf, ebpf_capabilities, run_kernel_guard, write_kernel_guard_report
from .ci_gate import evaluate_gate, load_result_path, write_gate_artifacts
from .comparator import compare_runs
from .guard import build_guard_environment, build_guard_library, read_guard_audit
from .policy_forge import build_policy, parse_assignment, parse_pair, policy_preview, target_with_digest
from .remediation import build_remediation_plan
from .report import write_comparison_html, write_html, write_remediation_html
from .source_mapper import build_source_map
from .trace_parser import parse_trace_directory


def _json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _collection_provenance(metadata: dict[str, object]) -> dict[str, object]:
    """从清单提取报告所需的非敏感、稳定采集溯源字段。"""
    return {
        "backend_requested": metadata.get("collector_backend_requested"),
        "backend": metadata.get("collector_backend"),
        "profile": metadata.get("collector_profile", "full"),
        "model": metadata.get("collector_model"),
        "fallback_reason": metadata.get("collector_fallback_reason"),
        "syscall_filter": metadata.get("syscall_filter"),
        "collector_ms": metadata.get("collector_ms"),
        "raw_bytes": metadata.get("raw_bytes"),
        "raw_file_count": metadata.get("raw_file_count"),
    }


def _manifest_issues(run_dir: Path) -> list[str]:
    manifest_path = run_dir / "manifest.json"
    if not manifest_path.exists():
        return []
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        observed = raw_summary(run_dir / "raw")
    except (OSError, json.JSONDecodeError) as exc:
        return [f"manifest 无法验证：{exc}"]
    issues: list[str] = []
    for key in ("raw_file_count", "raw_bytes", "raw_sha256"):
        if key in manifest and manifest[key] != observed[key]:
            issues.append(f"manifest 的 {key} 与原始日志不一致")
    if manifest.get("collector_backend") == "ebpf":
        stats = manifest.get("ebpf")
        if not isinstance(stats, dict) or stats.get("complete") is not True:
            issues.append("eBPF 采集统计不完整或存在丢失/未配对/路径读取错误")
    return issues


def doctor(_: argparse.Namespace) -> int:
    capabilities = collector_capabilities()
    status = {
        "系统": platform.system(), "内核": platform.release(), "Python": platform.python_version(),
        "gcc": shutil.which("gcc"), "strace": shutil.which("strace"),
        "是否为Linux": platform.system() == "Linux", "工具版本": __version__,
        "采集能力": capabilities,
        "内核门禁能力": ebpf_capabilities()["guard"],
        "TLS uprobe能力": ebpf_capabilities()["tls"],
    }
    print(json.dumps(status, ensure_ascii=False, indent=2))
    if not status["是否为Linux"]:
        print("失败：必须在真实 Linux 或 WSL2 Linux 中运行采集。", file=sys.stderr)
        return 2
    if not status["gcc"] or not status["strace"]:
        print("失败：缺少 gcc 或 strace；未执行采集。", file=sys.stderr)
        return 2
    return 0


def ebpf_build_cmd(_: argparse.Namespace) -> int:
    if platform.system() != "Linux":
        print("eBPF 构建必须在带 BTF 的 Linux/WSL2 中执行。", file=sys.stderr)
        return 2
    try:
        result = build_ebpf()
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"eBPF 构建失败：{exc}", file=sys.stderr)
        return 2
    print("CO-RE采集器、BPF LSM门禁与OpenSSL uprobe构建完成。")
    print(json.dumps(result["capabilities"], ensure_ascii=False, indent=2))
    return 0


def kernel_guard_cmd(ns: argparse.Namespace) -> int:
    if platform.system() != "Linux":
        print("BPF LSM内核门禁必须在真实Linux或WSL2 Linux中运行。", file=sys.stderr)
        return 2
    command = list(ns.program)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("内核门禁接入失败：缺少 `-- <程序> [参数...]`。", file=sys.stderr)
        return 2
    parent = ns.out.resolve()
    parent.mkdir(parents=True, exist_ok=True)
    run_dir = parent / f"run-kernel-guard-{ns.mode}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    run_dir.mkdir(parents=True)
    try:
        policy = load_policy(ns.policy.resolve(), {"RUN_ROOT": str(run_dir), "PROJECT_ROOT": str(ns.cwd.resolve())})
        _json(run_dir / "policy.json", policy)
        result = run_kernel_guard(
            command, policy, run_dir, ns.mode, timeout=ns.timeout,
            max_fds=ns.max_fds, working_directory=ns.cwd.resolve(),
        )
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        print(f"内核门禁接入失败：{exc}", file=sys.stderr)
        return 2
    function_ok = result.get("returncode") == ns.expect_exit
    audit = result["audit"]
    security_hit = int(audit.get("blocked_count") if ns.mode == "enforce" else audit.get("would_block_count") or 0) > 0
    passed = bool(audit.get("complete")) and security_hit
    result.update({
        "run_id": run_dir.name, "status": "PASS" if passed else "FAIL",
        "function_status": "pass" if function_ok else "fail",
        "expected_exit": ns.expect_exit, "security_boundary_hit": security_hit,
        "limitations": [
            "enforce通过拒绝不安全exec实施保护，不在BPF中修改目标任务FD表",
            f"单次只扫描0到{ns.max_fds - 1}号FD；FD表超出范围时audit标为不完整、enforce失败闭锁",
            "需要内核启用BPF LSM并授予BPF程序加载权限",
        ],
    })
    _json(run_dir / "summary.json", result)
    write_kernel_guard_report(result, run_dir / "report.html")
    print(f"内核门禁运行目录：{run_dir}")
    print(f"结论：{result['status']}；模式：{ns.mode}；阻断={audit.get('blocked_count', 0)}；仅审计={audit.get('would_block_count', 0)}；功能={result['function_status']}")
    return 0 if passed else 3


def analyze_cmd(ns: argparse.Namespace) -> int:
    run_dir = ns.run_dir.resolve()
    try:
        policy = load_policy(ns.policy.resolve(), {"RUN_ROOT": str(run_dir), "PROJECT_ROOT": str(Path.cwd().resolve())})
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"策略加载失败：{exc}", file=sys.stderr)
        return 2
    events, parse_issues = parse_trace_directory(run_dir / "raw")
    parse_issues.extend(_manifest_issues(run_dir))
    result = analyze(events, policy, parse_issues)
    result.update({"schema_version": "1.0", "run_id": run_dir.name, "analyzer_version": __version__, "event_count": len(events)})
    # 若分析的是由本工具生成的运行目录，离线重放也保留独立真值和功能结论。
    metadata: dict[str, object] = {}
    try:
        metadata = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
        result["collection"] = _collection_provenance(metadata)
        result["verification"] = _verify(result, metadata, run_dir / "truth.json")
    except (OSError, json.JSONDecodeError):
        pass
    if metadata.get("stack_trace_requested"):
        source_root = Path(str(metadata.get("source_root") or Path.cwd())).resolve()
        result["source_mapping"] = build_source_map(run_dir / "raw", result.get("event_index", {}), source_root)
    result["remediation"] = build_remediation_plan(result)
    _json(run_dir / "result.json", result)
    write_html(result, run_dir / "report.html")
    print(f"分析完成：{run_dir / 'result.json'}")
    return 0 if result["policy_decision"] in {"PASS", "VIOLATION"} else 3


def _build_fixture(project: Path, build: Path, helper_variant: str = "default", debug_symbols: bool = False) -> tuple[Path, Path]:
    source = project / "prototype" / "fd_demo.c"
    if not source.is_file():
        raise RuntimeError(f"找不到受控样例源码：{source}")
    gcc = shutil.which("gcc")
    if not gcc:
        raise RuntimeError("未找到 gcc")
    build.mkdir(parents=True, exist_ok=True)
    demo, helper = build / "fd_demo", build / "fd_helper"
    secondary_helper = build / "fd_helper_secondary"
    optimization = ["-O0", "-g", "-fno-omit-frame-pointer", "-no-pie"] if debug_symbols else ["-O2"]
    flags = [gcc, "-std=c11", *optimization, "-Wall", "-Wextra", "-Werror"]
    # 显式 build-id 让功能等价的验收变体具有可重复、可核验的不同二进制身份。
    helper_flags = flags + (["-Wl,--build-id=0x5452414345434841494e4644"] if helper_variant == "alternate" else [])
    for command in (
        flags + [str(source), "-o", str(demo)],
        helper_flags + ["-DBUILD_HELPER", str(source), "-o", str(helper)],
        helper_flags + ["-DBUILD_HELPER", str(source), "-o", str(secondary_helper)],
    ):
        proc = subprocess.run(command, text=True, capture_output=True, check=False, timeout=30)
        if proc.returncode:
            raise RuntimeError(f"编译受控样例失败：{proc.stderr}")
    return demo, helper


def _fixture_policy(run_dir: Path, helper: Path, case: str) -> Path:
    allow_inherited = case == "allowed"
    multi_target = case == "multi_target"
    secondary_helper = helper.with_name(helper.name + "_secondary")
    target_roles = [{"id": "报告辅助程序", "executable": str(helper), "sha256": _file_sha256(helper)}]
    rules = [] if allow_inherited else [{"id": "禁止继承虚构敏感文件", "boundary": "successful_exec", "target_role": "报告辅助程序", "resource_id": "演示虚构敏感文件", "effect": "deny_inherited_handle"}]
    allowed = [{"target_role": "报告辅助程序", "resource_id": "演示虚构敏感文件"}] if allow_inherited else []
    if multi_target:
        target_roles.append({"id": "第二报告辅助程序", "executable": str(secondary_helper), "sha256": _file_sha256(secondary_helper)})
        rules = [{"id": "禁止第二程序继承虚构敏感文件", "boundary": "successful_exec", "target_role": "第二报告辅助程序", "resource_id": "演示虚构敏感文件", "effect": "deny_inherited_handle"}]
        allowed = [{"target_role": "报告辅助程序", "resource_id": "演示虚构敏感文件"}]
    policy = {
        "schema_version": "1.0", "policy_id": "受控演示-禁止敏感FD传给辅助程序",
        "scope": {"mode": "controlled_single_thread", "unknown_effect": "inconclusive"},
        "protected_resources": [{"id": "演示虚构敏感文件", "kind": "regular_file", "path": str(run_dir / "data" / ("fake_<script>tracechain_marker<script>.txt" if case == "html_path" else "fake_secret.txt"))}],
        "target_roles": target_roles,
        "rules": rules,
        "allow_inherited": allowed,
        "verification": {"require_target_reached": True, "require_resource_precondition": True, "require_complete_relevant_scope": True, "require_independent_oracle": True, "require_function_assertions": True},
    }
    path = run_dir / "policy.json"
    _json(path, policy)
    return path


def _verify(result: dict[str, object], metadata: dict[str, object], truth_path: Path) -> dict[str, object]:
    truth: dict[str, object] | None = None
    error: str | None = None
    try:
        truth = json.loads(truth_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        error = f"独立真值缺失或无效：{exc}"
    expected_stdout = metadata.get("expected_stdout", "HELPER_OK\n")
    function_ok = (metadata.get("returncode") == 0 and metadata.get("stdout") == expected_stdout and truth is not None and truth.get("stdout_write_ok") is True)
    precondition = bool(result.get("open_sources"))
    target_reached = bool(result.get("boundaries"))
    decision = str(result.get("policy_decision"))
    repair = "INCONCLUSIVE"
    if decision == "VIOLATION":
        repair = "FAIL_SECURITY"
    elif decision == "PASS" and function_ok and target_reached and precondition and truth is not None:
        repair = "PASS"
    elif decision == "PASS":
        repair = "FAIL_FUNCTION_OR_EVIDENCE"
    scope_note = None
    if truth is not None and truth.get("reopened_by_path") is True:
        scope_note = "辅助程序在 exec 后按路径重新打开了资源；继承策略通过不等于整体文件访问被隔离。"
    return {"target_reached": target_reached, "resource_precondition": precondition, "oracle": truth, "oracle_error": error, "function_status": "pass" if function_ok else "fail", "repair_status": repair, "scope_note": scope_note}


def demo(ns: argparse.Namespace) -> int:
    if platform.system() != "Linux":
        print("受控演示必须在 Linux 或 WSL2 Linux 内运行。", file=sys.stderr)
        return 2
    project = Path(__file__).resolve().parents[1]
    parent = ns.out.resolve()
    parent.mkdir(parents=True, exist_ok=True)
    run_dir = parent / f"run-{ns.case}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    (run_dir / "data").mkdir(parents=True)
    secret_name = "fake_<script>tracechain_marker<script>.txt" if ns.case == "html_path" else "fake_secret.txt"
    secret = run_dir / "data" / secret_name
    if ns.case != "open_failed":
        secret_contents = {
            "default": "FAKE_EDUCATIONAL_DATA_ONLY\n",
            "alternate": "FAKE_EDUCATIONAL_DATA_VARIANT_B\n",
        }
        secret.write_text(secret_contents[ns.secret_variant], encoding="utf-8")
        os.chmod(secret, 0o600)
    try:
        executable, helper = _build_fixture(project, run_dir / "build", ns.helper_variant, ns.source_map)
        policy_path = _fixture_policy(run_dir, helper, ns.case)
        truth = run_dir / "truth.json"
        metadata = collect(
            [str(executable), ns.case, str(secret), str(helper), str(truth)],
            run_dir,
            ns.timeout,
            split_by_pid=ns.case not in {"unfinished_resumed", "vfork_order"},
            stack_traces=ns.source_map,
            profile=ns.collector_profile, backend=ns.collector_backend,
        )
        if ns.case == "multi_target":
            metadata["expected_stdout"] = "HELPER_OK\nHELPER_OK\n"
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(f"运行失败：{exc}", file=sys.stderr)
        return 2
    _json(run_dir / "manifest.json", {
        "run_id": run_dir.name,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "fixture_case": ns.case,
        "secret_variant": ns.secret_variant,
        "helper_variant": ns.helper_variant,
        "source_root": str(project) if ns.source_map else None,
        "secret_sha256": _file_sha256(secret) if secret.exists() else None,
        "fixture_source_sha256": _file_sha256(project / "prototype" / "fd_demo.c"),
        "demo_sha256": _file_sha256(executable),
        "helper_sha256": _file_sha256(helper),
        "secondary_helper_sha256": _file_sha256(helper.with_name(helper.name + "_secondary")),
        **metadata,
    })
    events, issues = parse_trace_directory(run_dir / "raw")
    issues.extend(_manifest_issues(run_dir))
    policy = load_policy(policy_path, {})
    result = analyze(events, policy, issues)
    result.update({"schema_version": "1.0", "run_id": run_dir.name, "analyzer_version": __version__, "event_count": len(events)})
    result["collection"] = _collection_provenance(metadata)
    result["verification"] = _verify(result, metadata, truth)
    if ns.source_map:
        result["source_mapping"] = build_source_map(run_dir / "raw", result.get("event_index", {}), project)
    result["remediation"] = build_remediation_plan(result)
    _json(run_dir / "result.json", result)
    write_html(result, run_dir / "report.html")
    print(f"运行目录：{run_dir}")
    print(f"策略结论：{result['policy_decision']}；修复验证：{result['verification']['repair_status']}")
    print(f"中文报告：{run_dir / 'report.html'}")
    return 0 if result["verification"]["repair_status"] in {"PASS", "FAIL_SECURITY", "FAIL_FUNCTION_OR_EVIDENCE"} else 3


def compare_cmd(ns: argparse.Namespace) -> int:
    try:
        comparison = compare_runs([path.resolve() for path in ns.run_dirs])
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"比较失败：{exc}", file=sys.stderr)
        return 2
    output = ns.out.resolve()
    output.mkdir(parents=True, exist_ok=True)
    _json(output / "comparison.json", comparison)
    write_comparison_html(comparison, output / "comparison.html")
    print(f"比较完成：{output / 'comparison.html'}")
    return 0 if comparison["compatible"] else 3


def remediate_cmd(ns: argparse.Namespace) -> int:
    """为既有真实分析结果生成结构化计划，不擅自修改业务源码。"""
    run_dir = ns.run_dir.resolve()
    try:
        result = json.loads((run_dir / "result.json").read_text(encoding="utf-8"))
        if not isinstance(result, dict):
            raise ValueError("result.json 顶层必须为对象")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"修复计划生成失败：{exc}", file=sys.stderr)
        return 2
    plan = build_remediation_plan(result)
    output = ns.out.resolve() if ns.out else run_dir
    output.mkdir(parents=True, exist_ok=True)
    _json(output / "remediation.json", plan)
    write_remediation_html(plan, output / "remediation.html")
    result["remediation"] = plan
    _json(run_dir / "result.json", result)
    write_html(result, run_dir / "report.html")
    print(f"修复计划：{output / 'remediation.json'}")
    print(f"可视化报告：{output / 'remediation.html'}")
    return 0 if plan["status"] != "BLOCKED_EVIDENCE" else 3


def run_cmd(ns: argparse.Namespace) -> int:
    """在 CLI 中接入用户明确指定的本地工程；Web API 不暴露此能力。"""
    if platform.system() != "Linux":
        print("真实项目采集必须在 Linux 或 WSL2 Linux 内运行。", file=sys.stderr)
        return 2
    command = list(ns.program)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("项目接入失败：缺少 `-- <程序> [参数...]`。", file=sys.stderr)
        return 2
    parent = ns.out.resolve()
    parent.mkdir(parents=True, exist_ok=True)
    run_dir = parent / f"run-project-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    run_dir.mkdir(parents=True)
    source_root = ns.source_root.resolve()
    working_directory = ns.cwd.resolve()
    try:
        policy = load_policy(ns.policy.resolve(), {"RUN_ROOT": str(run_dir), "PROJECT_ROOT": str(source_root)})
        _json(run_dir / "policy.json", policy)
        metadata = collect(
            command, run_dir, ns.timeout, stack_traces=not ns.no_source_map,
            working_directory=working_directory,
            profile=ns.collector_profile, backend=ns.collector_backend,
        )
        _json(run_dir / "manifest.json", {
            "run_id": run_dir.name, "created_utc": datetime.now(timezone.utc).isoformat(),
            "fixture_case": "真实项目接入", "project_command": command,
            "source_root": str(source_root), "policy_sha256": _file_sha256(ns.policy.resolve()),
            **metadata,
        })
        events, issues = parse_trace_directory(run_dir / "raw")
        issues.extend(_manifest_issues(run_dir))
        result = analyze(events, policy, issues)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        print(f"项目接入失败：{exc}", file=sys.stderr)
        return 2
    function_ok = metadata.get("returncode") == ns.expect_exit
    result.update({
        "schema_version": "1.0", "run_id": run_dir.name, "analyzer_version": __version__,
        "event_count": len(events),
        "verification": {
            "target_reached": bool(result.get("boundaries")),
            "resource_precondition": bool(result.get("open_sources")),
            "function_status": "pass" if function_ok else "fail",
            "repair_status": "FAIL_SECURITY" if result.get("policy_decision") == "VIOLATION" else "INCONCLUSIVE",
            "oracle_error": "真实项目模式未配置独立功能 oracle；退出码检查不能单独证明修复成功。",
        },
        "project_ingestion": {
            "working_directory": str(working_directory), "source_root": str(source_root),
            "expected_exit": ns.expect_exit, "actual_exit": metadata.get("returncode"),
            "source_mapping_requested": not ns.no_source_map,
        },
    })
    result["collection"] = _collection_provenance(metadata)
    if not ns.no_source_map:
        result["source_mapping"] = build_source_map(run_dir / "raw", result.get("event_index", {}), source_root)
    result["remediation"] = build_remediation_plan(result)
    _json(run_dir / "result.json", result)
    _json(run_dir / "remediation.json", result["remediation"])
    write_html(result, run_dir / "report.html")
    write_remediation_html(result["remediation"], run_dir / "remediation.html")
    print(f"项目运行目录：{run_dir}")
    print(f"策略结论：{result['policy_decision']}；功能退出码：{'符合' if function_ok else '不符合'}")
    mapping = result.get("source_mapping", {}).get("summary", {})
    print(f"源码关联：{mapping.get('project_event_count', 0)}/{mapping.get('requested_event_count', 0)} 个关键事件")
    return 0 if result["policy_decision"] in {"PASS", "VIOLATION"} else 3


def guard_run_cmd(ns: argparse.Namespace) -> int:
    """对用户明确指定的本地动态链接程序执行受控 exec 边界审计或防护。"""
    if platform.system() != "Linux":
        print("GuardRail 必须在真实 Linux 或 WSL2 Linux 内运行。", file=sys.stderr)
        return 2
    command = list(ns.program)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("GuardRail 接入失败：缺少 `-- <程序> [参数...]`。", file=sys.stderr)
        return 2
    parent = ns.out.resolve()
    parent.mkdir(parents=True, exist_ok=True)
    run_dir = parent / f"run-guard-{ns.mode}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    run_dir.mkdir(parents=True)
    source_root, working_directory = ns.source_root.resolve(), ns.cwd.resolve()
    try:
        policy = load_policy(ns.policy.resolve(), {"RUN_ROOT": str(run_dir), "PROJECT_ROOT": str(source_root)})
        _json(run_dir / "policy.json", policy)
        build = build_guard_library(Path(__file__).resolve().parents[1], run_dir / "build" / "libtracechain_guard.so")
        audit_path = run_dir / "guard-audit.jsonl"
        environment = build_guard_environment(
            policy, Path(str(build["library"])), audit_path, ns.mode,
            action=ns.action, strict=ns.strict,
        )
        metadata = collect(
            command, run_dir, ns.timeout, stack_traces=not ns.no_source_map,
            working_directory=working_directory, profile=ns.collector_profile,
            backend=ns.collector_backend, environment=environment,
        )
        audit = read_guard_audit(audit_path)
        _json(run_dir / "manifest.json", {
            "run_id": run_dir.name, "created_utc": datetime.now(timezone.utc).isoformat(),
            "fixture_case": f"GuardRail-{ns.mode}-真实项目", "project_command": command,
            "source_root": str(source_root), "policy_sha256": _file_sha256(ns.policy.resolve()),
            "guardrail_mode": ns.mode, "guardrail_action": ns.action,
            "guardrail_strict": ns.strict, "guardrail_library_sha256": build["library_sha256"],
            **metadata,
        })
        events, issues = parse_trace_directory(run_dir / "raw")
        issues.extend(_manifest_issues(run_dir))
        issues.extend(str(item) for item in audit["errors"])
        result = analyze(events, policy, issues)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        print(f"GuardRail 接入失败：{exc}", file=sys.stderr)
        return 2
    function_ok = metadata.get("returncode") == ns.expect_exit
    result.update({
        "schema_version": "1.0", "run_id": run_dir.name, "analyzer_version": __version__,
        "event_count": len(events),
        "verification": {
            "target_reached": bool(result.get("boundaries")),
            "resource_precondition": bool(result.get("open_sources")),
            "function_status": "pass" if function_ok else "fail",
            "repair_status": "FAIL_SECURITY" if result.get("policy_decision") == "VIOLATION" else "INCONCLUSIVE",
            "oracle_error": "真实项目 GuardRail 模式只有退出码断言；需接入独立功能 oracle 才能宣称联合修复通过。",
        },
        "guardrail": {
            "schema_version": "guardrail-1.0", "mode": ns.mode, "action": ns.action,
            "strict": ns.strict, "build": build,
            "audit": {key: value for key, value in audit.items() if key != "events"},
        },
        "project_ingestion": {
            "working_directory": str(working_directory), "source_root": str(source_root),
            "expected_exit": ns.expect_exit, "actual_exit": metadata.get("returncode"),
            "source_mapping_requested": not ns.no_source_map,
        },
    })
    result["collection"] = _collection_provenance(metadata)
    if not ns.no_source_map:
        result["source_mapping"] = build_source_map(run_dir / "raw", result.get("event_index", {}), source_root)
    result["remediation"] = build_remediation_plan(result)
    _json(run_dir / "result.json", result)
    _json(run_dir / "guard-audit-summary.json", {key: value for key, value in audit.items() if key != "events"})
    write_html(result, run_dir / "report.html")
    print(f"GuardRail 运行目录：{run_dir}")
    print(f"模式：{ns.mode}；策略结论：{result['policy_decision']}；功能退出码：{'符合' if function_ok else '不符合'}")
    print(f"审计记录：{audit['event_count']}；实际保护 FD：{audit['counts'].get('protected', 0)}；严格阻断：{audit['blocked_count']}")
    return 0 if audit["complete"] and result["policy_decision"] in {"PASS", "VIOLATION"} else 3


def policy_init_cmd(ns: argparse.Namespace) -> int:
    try:
        resource_pairs = [parse_assignment(value, "资源") for value in ns.resource]
        target_pairs = [parse_assignment(value, "目标") for value in ns.target]
        policy = build_policy(
            ns.id,
            [{"id": identifier, "path": path, "kind": "regular_file"} for identifier, path in resource_pairs],
            [target_with_digest(identifier, path, ns.hash_targets) for identifier, path in target_pairs],
            [parse_pair(value) for value in ns.allow],
        )
        preview = policy_preview(policy)
        output = ns.out.resolve()
        output.parent.mkdir(parents=True, exist_ok=True)
        _json(output, policy)
        if ns.preview_out:
            preview_path = ns.preview_out.resolve()
            preview_path.parent.mkdir(parents=True, exist_ok=True)
            _json(preview_path, preview)
    except (OSError, ValueError) as exc:
        print(f"策略生成失败：{exc}", file=sys.stderr)
        return 2
    summary = preview["summary"]
    print(f"策略已生成：{output}")
    print(f"策略矩阵：{summary['target_count']} 个目标 × {summary['resource_count']} 个资源；拒绝 {summary['deny_count']}，允许 {summary['allow_count']}")
    print(f"规范摘要：{preview['policy_sha256']}")
    return 0


def gate_cmd(ns: argparse.Namespace) -> int:
    try:
        results = [load_result_path(path.resolve()) for path in ns.results]
        baseline = [load_result_path(path.resolve()) for path in ns.baseline] if ns.baseline else None
        gate = evaluate_gate(results, baseline, require_function=not ns.ignore_function)
        json_path, sarif_path = write_gate_artifacts(gate, ns.out.resolve())
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"CI 门禁失败：{exc}", file=sys.stderr)
        return 2
    print(f"门禁结论：{gate['status']}；{gate['reason']}；退出码 {gate['exit_code']}")
    print(f"JSON：{json_path}")
    print(f"SARIF：{sarif_path}")
    return int(gate["exit_code"])


def main() -> int:
    parser = argparse.ArgumentParser(prog="tracechain-fd", description="TraceChain-Agent 多智能体系统级异常监测与敏感资源传播分析工具")
    sub = parser.add_subparsers(dest="command", required=True)
    p_doctor = sub.add_parser("doctor", help="检查 Linux 采集环境")
    p_doctor.set_defaults(func=doctor)
    p_ebpf_build = sub.add_parser("ebpf-build", help="构建CO-RE采集器、BPF LSM门禁和OpenSSL uprobe")
    p_ebpf_build.set_defaults(func=ebpf_build_cmd)
    p_analyze = sub.add_parser("analyze", help="离线分析已有 strace 运行目录")
    p_analyze.add_argument("run_dir", type=Path)
    p_analyze.add_argument("--policy", type=Path, required=True)
    p_analyze.set_defaults(func=analyze_cmd)
    p_demo = sub.add_parser("demo", help="运行无害受控样例并进行真实采集")
    p_demo.add_argument("case", choices=["exposed", "protected", "partial", "fixed_fcntl", "fixed_dup3", "fixed_close", "fixed_f_dupfd", "partial_f_dupfd", "clear_cloexec", "reopened", "partial_f_dupfd_busy", "dup2_same", "dup3_same_fail", "dup2_invalid_source", "dup2_replace", "exec_failed", "execveat", "execveat_absolute", "execveat_relative", "execveat_cwd_relative", "fd_reuse", "to_stdout", "helper_close_after_exec", "helper_reopen", "allowed", "parent_close", "parent_only_cloexec", "multi_hop", "multi_hop_fixed", "multi_target", "open_failed", "overclosed", "unfinished_resumed", "html_path", "vfork_order", "clone_files", "close_range_close", "close_range_cloexec", "close_range_partial", "close_range_unshare", "scm_rights"])
    p_demo.add_argument("--out", type=Path, default=Path("runs"), help="运行结果父目录")
    p_demo.add_argument("--timeout", type=int, default=30)
    p_demo.add_argument("--secret-variant", choices=["default", "alternate"], default="default", help="选择无害虚构输入变体，用于比较兼容性验收")
    p_demo.add_argument("--helper-variant", choices=["default", "alternate"], default="default", help="选择功能等价的辅助程序构建变体，用于摘要兼容性验收")
    p_demo.add_argument("--source-map", action="store_true", help="使用 strace -k 与调试符号关联关键事件到源码")
    p_demo.add_argument("--collector-profile", choices=["full", "focused"], default="full", help="全量采集，或仅采集 FD 状态机所需调用")
    p_demo.add_argument("--collector-backend", choices=["auto", "strace", "ebpf"], default="auto", help="采集后端；auto 在 eBPF 不可用时安全回退")
    p_demo.set_defaults(func=demo)
    p_compare = sub.add_parser("compare", help="比较两次或多次已完成运行")
    p_compare.add_argument("run_dirs", nargs="+", type=Path, help="包含 result.json、manifest.json 和 policy.json 的运行目录")
    p_compare.add_argument("--out", type=Path, required=True, help="比较报告目录")
    p_compare.set_defaults(func=compare_cmd)
    p_remediate = sub.add_parser("remediate", help="从真实检测证据生成别名感知修复计划")
    p_remediate.add_argument("run_dir", type=Path, help="包含 result.json 的运行目录")
    p_remediate.add_argument("--out", type=Path, help="计划输出目录，默认写入运行目录")
    p_remediate.set_defaults(func=remediate_cmd)
    p_run = sub.add_parser("run", help="接入真实本地项目并生成源码关联的安全报告")
    p_run.add_argument("--policy", type=Path, required=True, help="访问传播策略 JSON")
    p_run.add_argument("--out", type=Path, default=Path("runs"), help="运行结果父目录")
    p_run.add_argument("--cwd", type=Path, default=Path.cwd(), help="被测程序工作目录")
    p_run.add_argument("--source-root", type=Path, default=Path.cwd(), help="只标记该目录内的源码栈帧")
    p_run.add_argument("--timeout", type=int, default=60)
    p_run.add_argument("--expect-exit", type=int, default=0, help="正常功能预期退出码")
    p_run.add_argument("--no-source-map", action="store_true", help="关闭 strace -k 源码栈采集以降低开销")
    p_run.add_argument("--collector-profile", choices=["full", "focused"], default="focused", help="真实项目默认采用低开销聚焦采集")
    p_run.add_argument("--collector-backend", choices=["auto", "strace", "ebpf"], default="auto", help="采集后端；auto 在 eBPF 不可用时安全回退")
    p_run.add_argument("program", nargs=argparse.REMAINDER, help="`--` 后的本地程序和参数")
    p_run.set_defaults(func=run_cmd)
    p_guard = sub.add_parser("guard-run", help="在 exec 边界审计或净化策略禁止继承的敏感 FD")
    p_guard.add_argument("--policy", type=Path, required=True, help="访问传播策略 JSON")
    p_guard.add_argument("--mode", choices=["audit", "enforce"], default="audit", help="默认只审计；enforce 才执行防护")
    p_guard.add_argument("--action", choices=["cloexec", "close"], default="cloexec", help="默认设置 FD_CLOEXEC，避免提前破坏当前程序")
    p_guard.add_argument("--strict", action=argparse.BooleanOptionalAction, default=True, help="身份确认或动作失败时阻断目标 exec")
    p_guard.add_argument("--out", type=Path, default=Path("runs"), help="运行结果父目录")
    p_guard.add_argument("--cwd", type=Path, default=Path.cwd(), help="被测程序工作目录")
    p_guard.add_argument("--source-root", type=Path, default=Path.cwd(), help="只标记该目录内的源码栈帧")
    p_guard.add_argument("--timeout", type=int, default=60)
    p_guard.add_argument("--expect-exit", type=int, default=0, help="正常功能预期退出码")
    p_guard.add_argument("--no-source-map", action="store_true", help="关闭 strace -k 源码栈采集以降低开销")
    p_guard.add_argument("--collector-profile", choices=["full", "focused"], default="focused")
    p_guard.add_argument("--collector-backend", choices=["auto", "strace", "ebpf"], default="auto")
    p_guard.add_argument("program", nargs=argparse.REMAINDER, help="`--` 后的本地动态链接程序和参数")
    p_guard.set_defaults(func=guard_run_cmd)
    p_kernel_guard = sub.add_parser("kernel-guard", help="使用BPF LSM审计或阻断携带敏感FD的exec")
    p_kernel_guard.add_argument("--policy", type=Path, required=True, help="访问传播策略JSON")
    p_kernel_guard.add_argument("--mode", choices=["audit", "enforce"], default="audit")
    p_kernel_guard.add_argument("--max-fds", type=int, default=256, help="内核有界扫描上限，1到256")
    p_kernel_guard.add_argument("--out", type=Path, default=Path("runs"))
    p_kernel_guard.add_argument("--cwd", type=Path, default=Path.cwd())
    p_kernel_guard.add_argument("--timeout", type=int, default=60)
    p_kernel_guard.add_argument("--expect-exit", type=int, default=0)
    p_kernel_guard.add_argument("program", nargs=argparse.REMAINDER)
    p_kernel_guard.set_defaults(func=kernel_guard_cmd)
    p_policy = sub.add_parser("policy-init", help="从资源/目标矩阵生成可审计策略")
    p_policy.add_argument("--id", required=True, help="策略标识")
    p_policy.add_argument("--resource", action="append", required=True, metavar="ID=PATH", help="受保护资源，可重复")
    p_policy.add_argument("--target", action="append", required=True, metavar="ID=EXECUTABLE", help="目标子程序，可重复")
    p_policy.add_argument("--allow", action="append", default=[], metavar="TARGET:RESOURCE", help="显式允许的矩阵单元，可重复")
    p_policy.add_argument("--hash-targets", action="store_true", help="读取目标程序并写入 SHA-256 身份")
    p_policy.add_argument("--out", type=Path, default=Path("policy.json"), help="策略 JSON 输出路径")
    p_policy.add_argument("--preview-out", type=Path, help="可选的矩阵预览 JSON")
    p_policy.set_defaults(func=policy_init_cmd)
    p_gate = sub.add_parser("gate", help="执行严格或基线差异 CI 安全门禁")
    p_gate.add_argument("results", nargs="+", type=Path, help="result.json 或包含它的运行目录")
    p_gate.add_argument("--baseline", action="append", type=Path, default=[], help="基线结果；提供后只阻断新增或增长的暴露")
    p_gate.add_argument("--out", type=Path, default=Path("tracechain-gate"), help="gate.json 与 SARIF 输出目录")
    p_gate.add_argument("--ignore-function", action="store_true", help="仅在流水线已另行验证功能时忽略 function_status=fail")
    p_gate.set_defaults(func=gate_cmd)
    from tracechain_agent.cli import add_cli_commands
    add_cli_commands(sub)
    ns = parser.parse_args()
    return ns.func(ns)


if __name__ == "__main__":
    raise SystemExit(main())
