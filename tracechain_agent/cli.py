"""TraceChain-Agent 命令行集成。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import sys
import time
import uuid

from tracechain_fd.collector import collect
from tracechain_fd.analyzer import analyze as analyze_fd, load_policy as load_fd_policy
from tracechain_fd.trace_parser import parse_trace_directory

from .atomic_monitor import atomic_monitor_run
from .adapters import fd_findings_to_events, load_run_events
from .analyzer import analyze_agent_events, load_agent_events
from .policy import load_agent_policy
from .report import write_agent_html
from .semantic_import import import_semantic_jsonl
from .tls_observer import observe_tls


def _write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def agent_analyze_cmd(ns: argparse.Namespace) -> int:
    try:
        policy = load_agent_policy(ns.policy.resolve())
        if ns.events:
            events, issues = load_agent_events(ns.events.resolve())
        else:
            events, issues = load_run_events(ns.run_dir.resolve(), ns.semantic.resolve() if ns.semantic else None)
        if ns.fd_result:
            fd_result = json.loads(ns.fd_result.resolve().read_text(encoding="utf-8"))
            converted, fd_issues = fd_findings_to_events(fd_result, events)
            events.extend(converted); issues.extend(fd_issues)
        result = analyze_agent_events(events, policy, issues)
        output = ns.out.resolve() if ns.out else (ns.run_dir.resolve() if ns.run_dir else Path.cwd() / "tracechain-agent-result")
        output.mkdir(parents=True, exist_ok=True)
        _write_json(output / "agent-result.json", result)
        write_agent_html(result, output / "agent-report.html")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"多智能体分析失败：{exc}", file=sys.stderr)
        return 2
    print(f"TraceChain-Agent 结论：{result['decision']}；Agent={result['summary']['agent_count']}；告警={result['summary']['alert_count']}")
    print(f"报告：{output / 'agent-report.html'}")
    return 10 if result["decision"] == "VIOLATION" else (11 if result["decision"] == "INCONCLUSIVE" else 0)


def agent_run_cmd(ns: argparse.Namespace) -> int:
    if platform.system() != "Linux":
        print("多智能体内核观测必须在真实 Linux 或 WSL2 Linux 中运行。", file=sys.stderr)
        return 2
    command = list(ns.program)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("缺少 `-- <Agent程序> [参数...]`", file=sys.stderr)
        return 2
    parent = ns.out.resolve()
    parent.mkdir(parents=True, exist_ok=True)
    run_id = f"run-agent-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    run_dir = parent / run_id
    run_dir.mkdir(parents=True)
    semantic = run_dir / "semantic-events.jsonl"
    workspace = ns.workspace.resolve()
    runtime_tmp = workspace / ".tracechain-tmp"
    runtime_tmp.mkdir(parents=True, exist_ok=True)
    environment = {
        "TRACECHAIN_AGENT_LOG": str(semantic),
        "TRACECHAIN_AGENT_ID": ns.agent_id,
        "TRACECHAIN_SESSION_ID": ns.session_id or run_id,
        "TRACECHAIN_WORKSPACE": str(workspace),
        # Keep interpreter/runtime scratch files inside the declared Agent
        # workspace so OS-version-specific tempfile behavior does not create
        # false workspace-escape alerts.
        "TMPDIR": str(runtime_tmp),
        "TMP": str(runtime_tmp),
        "TEMP": str(runtime_tmp),
    }
    wrapped = [sys.executable, "-m", "tracechain_agent.launcher", "--", *command]
    wall_start_ns, monotonic_start_ns = time.time_ns(), time.monotonic_ns()
    try:
        policy = load_agent_policy(ns.policy.resolve())
        metadata = collect(
            wrapped, run_dir, timeout=ns.timeout, split_by_pid=True, stack_traces=False,
            working_directory=ns.cwd.resolve(), profile="agent", backend=ns.collector_backend,
            environment=environment,
        )
        manifest = {
            "schema_version": "tracechain-agent-run-1.0", "run_id": run_id,
            "agent_id": ns.agent_id, "session_id": environment["TRACECHAIN_SESSION_ID"],
            "workspace": environment["TRACECHAIN_WORKSPACE"], "command": command,
            "collector_backend_requested": ns.collector_backend,
            "collector_backend": metadata.get("collector_backend"),
            "collector_profile": metadata.get("collector_profile"),
            "collector_model": metadata.get("collector_model"),
            "collector_fallback_reason": metadata.get("collector_fallback_reason"),
            "returncode": metadata.get("returncode"),
            "clock_alignment": {"wall_start_ns": wall_start_ns, "monotonic_start_ns": monotonic_start_ns},
        }
        _write_json(run_dir / "agent-manifest.json", manifest)
        _write_json(run_dir / "policy-agent.json", policy)
        events, issues = load_run_events(run_dir)
        fd_result = None
        if ns.fd_policy:
            trace_events, fd_parse_issues = parse_trace_directory(run_dir / "raw")
            fd_policy = load_fd_policy(ns.fd_policy.resolve(), {
                "RUN_ROOT": str(run_dir), "PROJECT_ROOT": str(ns.cwd.resolve()),
            })
            fd_result = analyze_fd(trace_events, fd_policy, fd_parse_issues)
            fd_result.update({
                "schema_version": "1.0", "run_id": run_id,
                "event_count": len(trace_events), "integration": "TraceChain-Agent",
            })
            _write_json(run_dir / "fd-result.json", fd_result)
            converted, fd_issues = fd_findings_to_events(fd_result, events)
            events.extend(converted); issues.extend(fd_issues)
        result = analyze_agent_events(events, policy, issues)
        result["run_id"] = run_id
        result["collection"] = {
            "backend": metadata.get("collector_backend"),
            "requested": ns.collector_backend,
            "fallback_reason": metadata.get("collector_fallback_reason"),
            "collector_ms": metadata.get("collector_ms"),
            "raw_bytes": metadata.get("raw_bytes"),
        }
        result["function_status"] = "pass" if metadata.get("returncode") == ns.expect_exit else "fail"
        if fd_result is not None:
            result["fd_engine"] = {
                "decision": fd_result.get("policy_decision"),
                "coverage": fd_result.get("coverage_status"),
                "finding_count": len(fd_result.get("findings") or []),
            }
        _write_json(run_dir / "agent-result.json", result)
        write_agent_html(result, run_dir / "agent-report.html")
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"多智能体运行失败：{exc}", file=sys.stderr)
        return 2
    print(f"运行目录：{run_dir}")
    print(f"TraceChain-Agent 结论：{result['decision']}；采集后端={metadata.get('collector_backend')}；告警={result['summary']['alert_count']}")
    if result["function_status"] != "pass":
        return 12
    return 10 if result["decision"] == "VIOLATION" else (11 if result["decision"] == "INCONCLUSIVE" else 0)


def agent_tls_observe_cmd(ns: argparse.Namespace) -> int:
    session_id = ns.session_id or f"tls-observe-{uuid.uuid4().hex[:12]}"
    try:
        policy = load_agent_policy(ns.policy.resolve())
        result = observe_tls(
            run_dir=ns.run_dir, library=ns.library,
            target_values=list(ns.target), policy=policy, policy_path=ns.policy,
            session_id=session_id, max_bytes=ns.max_bytes,
            preview_bytes=ns.preview_bytes, max_events=ns.max_events,
            duration=ns.duration, allow_tls_only=ns.allow_tls_only,
        )
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"TLS uprobe 观察失败：{exc}", file=sys.stderr)
        return 2
    print(f"TLS 观察状态：{result['state']}；完整={result['complete']}；会话={session_id}")
    print(f"证据：{ns.run_dir.resolve() / 'tls-observation.json'}")
    if result["complete"]:
        print("运行 agent-analyze 可把 TLS Prompt/Response 与同目录系统事件合并归因。")
        return 0
    detail = str(result.get("stderr") or "TLS 统计不完整").strip().splitlines()[-1]
    print(f"失败关闭：{detail}", file=sys.stderr)
    return 3


def agent_semantic_import_cmd(ns: argparse.Namespace) -> int:
    try:
        receipt = import_semantic_jsonl(
            run_dir=ns.run_dir,
            input_path=ns.input,
            mapping_path=ns.mapping,
            default_agent_id=ns.default_agent_id,
            default_session_id=ns.default_session_id,
            preview_bytes=ns.preview_bytes,
            allow_unregistered=ns.allow_unregistered,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"第三方 Agent 语义导入失败：{exc}", file=sys.stderr)
        return 2
    print(
        f"语义导入完成：{receipt['imported_events']} 个事件；"
        f"覆盖完整={receipt['coverage_complete']}；提供方={receipt['provider']}"
    )
    print(f"证据：{receipt['semantic_output']}")
    return 0 if receipt["coverage_complete"] else 11


def agent_atomic_run_cmd(ns: argparse.Namespace) -> int:
    if platform.system() != "Linux":
        print("原子 eBPF/TLS 监测必须在真实 Linux 或 WSL2 Linux 中运行。", file=sys.stderr)
        return 2
    command = list(ns.program)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("缺少 `-- <Agent程序> [参数...]`", file=sys.stderr)
        return 2
    parent = ns.out.resolve()
    parent.mkdir(parents=True, exist_ok=True)
    run_id = f"run-agent-atomic-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    run_dir = parent / run_id
    session_id = ns.session_id or run_id
    try:
        policy = load_agent_policy(ns.policy.resolve())
        result = atomic_monitor_run(
            run_dir=run_dir, command=command, policy=policy, policy_path=ns.policy,
            agent_id=ns.agent_id, session_id=session_id, workspace=ns.workspace,
            library=ns.library, working_directory=ns.cwd, timeout=ns.timeout,
            expect_exit=ns.expect_exit, max_bytes=ns.max_bytes,
            preview_bytes=ns.preview_bytes, max_events=ns.max_events,
            require_tls_semantic=ns.require_tls_semantic,
        )
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"原子 Agent 监测失败：{exc}", file=sys.stderr)
        return 2
    print(f"运行目录：{run_dir}")
    print(
        f"原子监测状态：{result['state']}；目标已释放={result['target_released']}；"
        f"完整={result['complete']}"
    )
    for blocker in result.get("blockers", []):
        print(f"阻断：{blocker}", file=sys.stderr)
    return int(result["exit_code"])


def add_cli_commands(sub: argparse._SubParsersAction) -> None:
    analyze = sub.add_parser("agent-analyze", help="关联 Prompt、Agent 与内核事件并检测系统级异常")
    source = analyze.add_mutually_exclusive_group(required=True)
    source.add_argument("--run-dir", type=Path, help="包含 raw/ 和语义日志的运行目录")
    source.add_argument("--events", type=Path, help="统一事件 JSONL")
    analyze.add_argument("--semantic", type=Path, help="覆盖运行目录中的语义日志路径")
    analyze.add_argument("--policy", type=Path, required=True, help="多智能体策略 JSON")
    analyze.add_argument("--fd-result", type=Path, help="可选的 TraceChain-FD result.json，用于接入传播发现")
    analyze.add_argument("--out", type=Path, help="输出目录；默认写入运行目录")
    analyze.set_defaults(func=agent_analyze_cmd)

    run = sub.add_parser("agent-run", help="以 Agent 身份运行程序并采集跨层因果证据")
    run.add_argument("--agent-id", required=True)
    run.add_argument("--session-id")
    run.add_argument("--workspace", type=Path, required=True)
    run.add_argument("--policy", type=Path, required=True)
    run.add_argument("--fd-policy", type=Path, help="可选的敏感 FD 传播策略；启用别名/继承分析")
    run.add_argument("--out", type=Path, default=Path("runs"))
    run.add_argument("--cwd", type=Path, default=Path.cwd())
    run.add_argument("--timeout", type=int, default=60)
    run.add_argument("--expect-exit", type=int, default=0)
    run.add_argument("--collector-backend", choices=["auto", "strace", "ebpf"], default="auto")
    run.add_argument("program", nargs=argparse.REMAINDER)
    run.set_defaults(func=agent_run_cmd)

    tls = sub.add_parser("agent-tls-observe", help="把显式 PID 的 SSL 明文摘要接入 Agent 运行目录")
    tls.add_argument("--run-dir", type=Path, required=True, help="已有 TraceChain-Agent 运行目录")
    tls.add_argument("--policy", type=Path, required=True, help="用于校验 Agent ID 与工作区的策略")
    tls.add_argument("--library", type=Path, default=Path("auto"), help="目标进程实际映射的 SSL 兼容库绝对路径；默认 auto 按进程映射和导出符号发现")
    tls.add_argument("--target", action="append", required=True, metavar="AGENT_ID=PID", help="显式 Agent/PID 绑定，可重复")
    tls.add_argument("--session-id")
    tls.add_argument("--duration", type=int, default=30, help="观察秒数，1 到 86400")
    tls.add_argument("--max-bytes", type=int, default=512, help="单事件捕获上限，1 到 512")
    tls.add_argument("--preview-bytes", type=int, default=0, help="明文可打印预览，默认 0，最大 128")
    tls.add_argument("--max-events", type=int, default=10000, help="总事件预算，1 到 1000000")
    tls.add_argument("--allow-tls-only", action="store_true", help="允许没有系统调用证据；后续分析将保持证据不足")
    tls.set_defaults(func=agent_tls_observe_cmd)

    semantic_import = sub.add_parser(
        "agent-semantic-import",
        help="按版本化映射把第三方 Agent JSONL 日志接入统一语义事件",
    )
    semantic_import.add_argument("--run-dir", type=Path, required=True, help="已有 TraceChain-Agent 运行目录")
    semantic_import.add_argument("--input", type=Path, required=True, help="第三方 Agent JSONL 日志")
    semantic_import.add_argument("--mapping", type=Path, required=True, help="字段与事件类型映射 JSON")
    semantic_import.add_argument("--default-agent-id", help="来源记录缺少 Agent ID 时使用；必须已有可信注册")
    semantic_import.add_argument("--default-session-id", help="来源记录缺少会话 ID 时使用")
    semantic_import.add_argument("--preview-bytes", type=int, default=0, help="正文预览字节数，默认 0，最大 128")
    semantic_import.add_argument(
        "--allow-unregistered", action="store_true",
        help="允许导入无可信注册的 Agent；事件会标为证据不完整，分析不能得到安全 PASS",
    )
    semantic_import.set_defaults(func=agent_semantic_import_cmd)

    atomic = sub.add_parser("agent-atomic-run", help="系统调用与 TLS 探针均就绪后才释放 Agent 执行")
    atomic.add_argument("--agent-id", required=True)
    atomic.add_argument("--session-id")
    atomic.add_argument("--workspace", type=Path, required=True)
    atomic.add_argument("--policy", type=Path, required=True)
    atomic.add_argument("--library", type=Path, required=True, help="目标将使用的 libssl 绝对路径")
    atomic.add_argument("--out", type=Path, default=Path("runs"))
    atomic.add_argument("--cwd", type=Path, default=Path.cwd())
    atomic.add_argument("--timeout", type=int, default=60)
    atomic.add_argument("--expect-exit", type=int, default=0)
    atomic.add_argument("--max-bytes", type=int, default=512)
    atomic.add_argument("--preview-bytes", type=int, default=0)
    atomic.add_argument("--max-events", type=int, default=10000)
    atomic.add_argument("--require-tls-semantic", action="store_true", help="要求同时观测到 Prompt 与 Response")
    atomic.add_argument("program", nargs=argparse.REMAINDER)
    atomic.set_defaults(func=agent_atomic_run_cmd)
