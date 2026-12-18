"""以 exec 前启动屏障原子编排系统调用 eBPF 与 OpenSSL uprobe。"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import signal
import subprocess
import sys
import time
from typing import Any

from tracechain_fd.ebpf import collect_ebpf, ebpf_capabilities

from .adapters import load_run_events
from .analyzer import analyze_agent_events
from .report import write_agent_html


def _write_json(path: Path, value: object) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def _read_object(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _wait_ready(process: subprocess.Popen[str], path: Path, timeout: float) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = _read_object(path)
        if value.get("schema_version") == "tracechain-tls-lifecycle-1.0" and value.get("state") == "ATTACHED":
            return value
        if process.poll() is not None:
            stdout, stderr = process.communicate()
            raise RuntimeError("TLS uprobe 在就绪前退出：" + (stderr or stdout or str(process.returncode))[-1200:])
        time.sleep(0.02)
    raise TimeoutError("等待 TLS uprobe 附加就绪超时")


def _finish_process(process: subprocess.Popen[str], timeout: float = 10.0) -> tuple[int | None, str, str, bool]:
    timed_out = False
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (OSError, ProcessLookupError):
            process.kill()
        stdout, stderr = process.communicate()
    return process.returncode, stdout or "", stderr or "", timed_out


def _tls_proof(
    events_path: Path, stats_path: Path, ready_path: Path,
    returncode: int | None, timed_out: bool,
) -> dict[str, Any]:
    stats = _read_object(stats_path)
    lifecycle = _read_object(ready_path)
    event_count = 0
    if events_path.is_file():
        with events_path.open("r", encoding="utf-8", errors="replace") as stream:
            event_count = sum(1 for line in stream if line.strip())
    complete = bool(
        not timed_out and returncode == 0
        and stats.get("schema_version") == "tracechain-tls-stats-1.0"
        and stats.get("complete") is True
        and lifecycle.get("schema_version") == "tracechain-tls-lifecycle-1.0"
        and lifecycle.get("state") == "ATTACHED"
        and events_path.is_file()
        and int(stats.get("emitted") or 0) == event_count
    )
    return {
        "complete": complete, "returncode": returncode, "timed_out": timed_out,
        "stats": stats, "lifecycle": lifecycle, "event_count": event_count,
        "events_bytes": events_path.stat().st_size if events_path.is_file() else 0,
    }


def _configured_workspace(policy: dict[str, Any], agent_id: str) -> str:
    for item in policy.get("agents", []):
        if isinstance(item, dict) and str(item.get("id") or "") == agent_id:
            workspace = str(item.get("workspace") or "").strip()
            if workspace:
                return workspace
    raise ValueError(f"Agent 不在策略中或没有工作区：{agent_id}")


def atomic_monitor_run(
    *, run_dir: Path, command: list[str], policy: dict[str, Any], policy_path: Path,
    agent_id: str, session_id: str, workspace: Path, library: Path,
    working_directory: Path, timeout: int, expect_exit: int,
    max_bytes: int, preview_bytes: int, max_events: int,
    require_tls_semantic: bool = False,
) -> dict[str, Any]:
    """只有系统调用探针与 TLS 探针均就绪后才释放目标执行。"""
    if platform.system() != "Linux":
        raise RuntimeError("原子 eBPF/TLS 监测只支持真实 Linux/WSL2 Linux")
    if not command:
        raise ValueError("缺少 Agent 目标程序")
    if timeout < 1 or timeout > 86400:
        raise ValueError("timeout 必须在 1 到 86400 秒之间")
    if not 1 <= max_bytes <= 512 or not 0 <= preview_bytes <= 128:
        raise ValueError("TLS 捕获/预览预算越界")
    if not 1 <= max_events <= 1_000_000:
        raise ValueError("TLS max_events 必须在 1 到 1000000 之间")
    output = run_dir.resolve()
    if output.exists() and any(output.iterdir()):
        raise ValueError(f"拒绝复用非空原子监测目录：{output}")
    output.mkdir(parents=True, exist_ok=True)
    cwd = working_directory.resolve(strict=True)
    if not cwd.is_dir():
        raise ValueError("工作目录必须是存在的目录")
    ssl_library = library.resolve(strict=True)
    if not ssl_library.is_file():
        raise ValueError("libssl 必须是存在的普通文件")
    configured_workspace = Path(_configured_workspace(policy, agent_id)).resolve()
    requested_workspace = workspace.resolve()
    if configured_workspace != requested_workspace:
        raise ValueError(
            f"Agent 工作区与策略不一致：策略={configured_workspace}，请求={requested_workspace}"
        )
    _write_json(output / "policy-agent.json", policy)
    capability = ebpf_capabilities()
    collector_capability = capability.get("collector") if isinstance(capability.get("collector"), dict) else {}
    tls_capability = capability.get("tls") if isinstance(capability.get("tls"), dict) else {}
    blockers = [
        *(str(item) for item in collector_capability.get("reasons", [])),
        *(str(item) for item in tls_capability.get("reasons", [])),
    ]
    blockers = list(dict.fromkeys(blockers))
    monitor_path = output / "atomic-monitor.json"
    base: dict[str, Any] = {
        "schema_version": "tracechain-agent-atomic-monitor-1.0",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "state": "PRECHECK", "complete": False, "target_released": False,
        "agent_id": agent_id, "session_id": session_id,
        "workspace": str(requested_workspace), "working_directory": str(cwd),
        "command": command, "policy_path": str(policy_path.resolve()),
        "library": str(ssl_library), "require_tls_semantic": require_tls_semantic,
        "privacy": {
            "max_capture_bytes": max_bytes, "preview_bytes": preview_bytes,
            "max_events": max_events, "raw_payload_persisted": False,
        },
        "capabilities": {
            "collector_available": bool(collector_capability.get("available")),
            "tls_available": bool(tls_capability.get("available")),
        },
    }
    if not collector_capability.get("available") or not tls_capability.get("available"):
        base.update({
            "state": "BLOCKED_PRE_EXEC", "blockers": blockers or ["eBPF/TLS 能力不可用"],
            "exit_code": 3,
        })
        _write_json(monitor_path, base)
        return base

    raw = output / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    events_path = raw / "tls-events.jsonl"
    stats_path = raw / "tls-stats.json"
    ready_path = raw / "tls-ready.json"
    tls_binary = Path(str(tls_capability.get("binary") or ""))
    if not tls_binary.is_file():
        raise RuntimeError("能力探测声称 TLS 可用，但加载器不存在")
    environment = {
        "TRACECHAIN_AGENT_LOG": str(output / "semantic-events.jsonl"),
        "TRACECHAIN_AGENT_ID": agent_id,
        "TRACECHAIN_SESSION_ID": session_id,
        "TRACECHAIN_WORKSPACE": str(requested_workspace),
    }
    wrapped = [sys.executable, "-m", "tracechain_agent.launcher", "--", *command]
    tls_holder: dict[str, Any] = {}

    def attach_tls_before_release(child_pid: int) -> dict[str, Any]:
        tls_command = [
            str(tls_binary), "--library", str(ssl_library), "--pid", str(child_pid),
            "--out", str(events_path), "--stats", str(stats_path),
            "--max-bytes", str(max_bytes), "--preview-bytes", str(preview_bytes),
            "--max-events", str(max_events), "--duration", str(timeout + 15),
            "--ready", str(ready_path),
        ]
        process = subprocess.Popen(
            tls_command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            close_fds=True, start_new_session=True,
        )
        tls_holder.update({"process": process, "command": tls_command, "target_pid": child_pid})
        lifecycle = _wait_ready(process, ready_path, min(15.0, max(2.0, timeout / 3)))
        return {"tls_attached": True, "target_pid": child_pid, "lifecycle": lifecycle}

    collection: dict[str, Any]
    try:
        collection = collect_ebpf(
            wrapped, output, timeout, cwd, environment, "agent",
            before_target_release=attach_tls_before_release,
        )
    except Exception as exc:
        collection = {
            "collector_failure": True, "target_released": False,
            "release_barrier": {"requested": True, "held": False, "target_released": False},
            "release_callback_error": str(exc), "stderr": str(exc),
        }
    tls_stdout = tls_stderr = ""
    tls_returncode: int | None = None
    tls_timed_out = False
    tls_process = tls_holder.get("process")
    if tls_process is not None:
        tls_returncode, tls_stdout, tls_stderr, tls_timed_out = _finish_process(tls_process)
    tls = _tls_proof(events_path, stats_path, ready_path, tls_returncode, tls_timed_out)
    collector_complete = bool(
        collection.get("collector_failure") is False
        and isinstance(collection.get("ebpf"), dict)
        and collection["ebpf"].get("complete") is True
    )
    target_released = collection.get("target_released") is True
    function_ok = target_released and collection.get("returncode") == expect_exit
    tls_observation = {
        "schema_version": "tracechain-tls-observation-1.0",
        "state": "COMPLETED" if tls["complete"] else "FAILED_CLOSED",
        "complete": tls["complete"], "returncode": tls_returncode,
        "session_id": session_id, "target_pid": tls_holder.get("target_pid"),
        "command": tls_holder.get("command", []), "stats": tls["stats"],
        "lifecycle": tls["lifecycle"], "event_count": tls["event_count"],
        "events_bytes": tls["events_bytes"], "stdout": tls_stdout[-2000:],
        "stderr": tls_stderr[-4000:] or str(collection.get("release_callback_error") or ""),
    }
    _write_json(output / "tls-observation.json", tls_observation)
    manifest = {
        "schema_version": "tracechain-agent-run-1.0",
        "run_id": output.name, "agent_id": agent_id, "session_id": session_id,
        "workspace": str(requested_workspace), "command": command,
        "collector_backend_requested": "ebpf", "collector_backend": "ebpf",
        "collector_profile": "agent", "returncode": collection.get("returncode"),
        "atomic_release_barrier": collection.get("release_barrier"),
    }
    _write_json(output / "agent-manifest.json", manifest)

    events, issues = load_run_events(output)
    result = analyze_agent_events(events, policy, issues)
    result["run_id"] = output.name
    result["function_status"] = "pass" if function_ok else "fail"
    result["collection"] = {
        "backend": "ebpf", "collector_complete": collector_complete,
        "tls_complete": tls["complete"], "atomic_barrier": collection.get("release_barrier"),
    }
    _write_json(output / "agent-result.json", result)
    write_agent_html(result, output / "agent-report.html")
    event_types = {event.event_type for event in events}
    semantic_ok = not require_tls_semantic or {"prompt", "response"} <= event_types
    coverage_ok = bool((result.get("coverage") or {}).get("complete"))
    complete = collector_complete and bool(tls["complete"]) and function_ok and semantic_ok and coverage_ok
    final_blockers: list[str] = []
    if not target_released:
        final_blockers.append(str(collection.get("release_callback_error") or "系统/TLS 探针未同时就绪，目标未释放"))
    if target_released and not collector_complete:
        final_blockers.append("系统调用 eBPF 证据不完整")
    if target_released and not tls["complete"]:
        final_blockers.append("TLS uprobe 证据不完整")
    if target_released and not function_ok:
        final_blockers.append(f"Agent 功能退出码不符：实际={collection.get('returncode')}，期望={expect_exit}")
    if not semantic_ok:
        final_blockers.append("未同时观测到 Prompt 与 Response")
    if not coverage_ok:
        final_blockers.append("跨层分析覆盖不完整：" + "；".join(
            str(item) for item in (result.get("coverage") or {}).get("issues", [])[:3]
        ))
    if not complete:
        state = "FAILED_CLOSED_POST_RELEASE" if target_released else "FAILED_CLOSED_PRE_EXEC"
        exit_code = 11 if target_released else 3
    elif result["decision"] == "VIOLATION":
        state, exit_code = "COMPLETED", 10
    elif result["decision"] == "INCONCLUSIVE":
        state, exit_code = "COMPLETED_INCONCLUSIVE", 11
    else:
        state, exit_code = "COMPLETED", 0
    base.update({
        "state": state, "complete": complete, "target_released": target_released,
        "target_pid": tls_holder.get("target_pid"), "collector": {
            "complete": collector_complete, "returncode": collection.get("returncode"),
            "release_barrier": collection.get("release_barrier"),
            "callback_error": collection.get("release_callback_error"),
        },
        "tls": tls, "function_preserved": function_ok,
        "semantic_required_satisfied": semantic_ok, "analysis_coverage_complete": coverage_ok,
        "analysis_decision": result["decision"], "blockers": final_blockers,
        "exit_code": exit_code,
    })
    _write_json(monitor_path, base)
    return base
