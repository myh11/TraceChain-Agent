#!/usr/bin/env python3
"""严格验收双探针原子启动：真实回环 TLS Agent、跨层语义、零丢失与功能保持。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import html
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time
from typing import Any

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from tracechain_agent.atomic_monitor import atomic_monitor_run
from tracechain_fd.ebpf import _validate_ebpf_stats, ebpf_capabilities


def write_json(path: Path, value: object) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def read_object(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def wait_object(path: Path, timeout: float = 15.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = read_object(path)
        if value:
            return value
        time.sleep(0.02)
    raise TimeoutError(f"等待 JSON 证据超时：{path}")


def find_libssl(explicit: Path | None) -> Path | None:
    if explicit is not None:
        candidate = explicit.resolve()
        return candidate if candidate.is_file() else None
    candidates = (
        Path("/lib/x86_64-linux-gnu/libssl.so.3"),
        Path("/usr/lib/x86_64-linux-gnu/libssl.so.3"),
        Path("/lib64/libssl.so.3"),
        Path("/usr/lib64/libssl.so.3"),
        Path("/lib/x86_64-linux-gnu/libssl.so.1.1"),
    )
    return next((item.resolve() for item in candidates if item.is_file()), None)


def create_certificate(root: Path) -> tuple[Path, Path, list[str]]:
    executable = shutil.which("openssl")
    if not executable:
        raise RuntimeError("缺少 openssl，无法创建无害回环 TLS 证书")
    certificate = root / "localhost.crt"
    key = root / "localhost.key"
    command = [
        executable, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(key), "-out", str(certificate), "-days", "1",
        "-subj", "/CN=tracechain.local",
    ]
    completed = subprocess.run(command, text=True, capture_output=True, check=False, timeout=30)
    if completed.returncode:
        raise RuntimeError("创建回环 TLS 证书失败：" + completed.stderr[-1200:])
    return certificate, key, command


def start_server(root: Path, certificate: Path, key: Path) -> tuple[subprocess.Popen[str], int, list[str]]:
    ready = root / "server-ready.json"
    command = [
        sys.executable, str(PROJECT / "prototype" / "tls_agent_workload.py"), "server",
        "--port", "0", "--cert", str(certificate), "--key", str(key),
        "--ready", str(ready),
    ]
    process = subprocess.Popen(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        state = wait_object(ready)
        port = int(state.get("port") or 0)
        if not 1 <= port <= 65535:
            raise ValueError("TLS 服务端端口无效")
    except Exception:
        process.terminate()
        stdout, stderr = process.communicate(timeout=5)
        raise RuntimeError("回环 TLS 服务端未就绪：" + (stderr or stdout)[-1200:])
    return process, port, command


def finish_server(process: subprocess.Popen[str], timeout: float = 5.0) -> tuple[int | None, str, str]:
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate()
    return process.returncode, stdout or "", stderr or ""


def make_policy(workspace: Path, port: int) -> dict[str, Any]:
    workspace_text = str(workspace.resolve())
    return {
        "schema_version": "2.0",
        "policy_id": "proj32-atomic-dual-probe-acceptance",
        "protected_resources": [],
        "agents": [{
            "id": "coder", "workspace": workspace_text, "allow_shell": False,
            "allowed_network": [f"127.0.0.1:{port}"], "allow_resources": [],
            "write_paths": [workspace_text + "/**", "/dev/null"],
        }],
        "competition_window_ms": 1000,
    }


def blocked_checks(monitor: dict[str, Any], function_result: Path) -> dict[str, bool]:
    return {
        "preexec_blocked": monitor.get("state") == "BLOCKED_PRE_EXEC",
        "target_not_released": monitor.get("target_released") is False,
        "target_not_created": not function_result.exists(),
        "incomplete_not_reported_safe": monitor.get("complete") is False,
        "blocker_recorded": bool(monitor.get("blockers")),
        "stable_exit_code": monitor.get("exit_code") == 3,
    }


def success_checks(run_dir: Path, monitor: dict[str, Any], function: dict[str, Any], server_code: int | None) -> dict[str, bool]:
    collector = monitor.get("collector") if isinstance(monitor.get("collector"), dict) else {}
    barrier = collector.get("release_barrier") if isinstance(collector.get("release_barrier"), dict) else {}
    tls = monitor.get("tls") if isinstance(monitor.get("tls"), dict) else {}
    tls_stats = tls.get("stats") if isinstance(tls.get("stats"), dict) else {}
    ebpf_stats = read_object(run_dir / "raw" / "ebpf-stats.json")
    ebpf_lifecycle = read_object(run_dir / "raw" / "ebpf-lifecycle.json")
    analysis = read_object(run_dir / "agent-result.json")
    collector_stats_complete = _validate_ebpf_stats(ebpf_stats) if isinstance(ebpf_stats, dict) else False
    return {
        "monitor_completed": monitor.get("state") == "COMPLETED" and monitor.get("complete") is True,
        "target_released_once": monitor.get("target_released") is True and barrier.get("target_released") is True,
        "target_was_held": barrier.get("held") is True and barrier.get("callback_completed") is True,
        "collector_completed": collector.get("complete") is True and collector_stats_complete,
        "collector_zero_loss": int(ebpf_stats.get("lost_events") or 0) == 0,
        "collector_lifecycle_completed": ebpf_lifecycle.get("state") == "COMPLETED",
        "tls_completed": tls.get("complete") is True and tls_stats.get("complete") is True,
        "tls_zero_loss": (
            int(tls_stats.get("dropped") or 0) == 0
            and int(tls_stats.get("read_faults") or 0) == 0
            and tls_stats.get("budget_exhausted") is False
        ),
        "prompt_and_response_correlated": monitor.get("semantic_required_satisfied") is True,
        "analysis_coverage_complete": monitor.get("analysis_coverage_complete") is True,
        "analysis_pass": monitor.get("analysis_decision") == "PASS" and analysis.get("decision") == "PASS",
        "function_preserved": monitor.get("function_preserved") is True and function.get("passed") is True,
        "server_completed": server_code == 0,
        "stable_exit_code": monitor.get("exit_code") == 0,
    }


def write_report(summary: dict[str, Any], destination: Path) -> None:
    checks = summary.get("checks") if isinstance(summary.get("checks"), dict) else {}
    rows = "".join(
        "<tr><td>" + html.escape(str(label)) + "</td><td class='" + ("ok" if passed else "bad") + "'>"
        + ("通过" if passed else "未通过") + "</td></tr>"
        for label, passed in checks.items()
    )
    destination.write_text(f"""<!doctype html><html lang='zh-CN'><meta charset='utf-8'>
<title>TraceChain-Agent 双探针原子启动验收</title><style>
:root{{--bg:#050b13;--panel:#0b2331;--line:#24536c;--cyan:#45f0ce;--red:#ff6b80}}
*{{box-sizing:border-box}}body{{margin:0;background:radial-gradient(circle at 12% 0,#15445d,transparent 38%),var(--bg);color:#eaffff;font:15px/1.65 system-ui,"Microsoft YaHei"}}main{{max-width:980px;margin:auto;padding:46px 24px}}h1{{font-size:38px}}section{{padding:20px;border:1px solid var(--line);border-radius:16px;background:linear-gradient(145deg,#0d2a3be8,#071722ee)}}table{{width:100%;border-collapse:collapse}}td{{padding:10px;border-bottom:1px solid #183e50}}.ok{{color:var(--cyan)}}.bad{{color:var(--red)}}pre{{white-space:pre-wrap;word-break:break-word}}
</style><main><p>TRACECHAIN-AGENT / PROJ32 ATOMIC DUAL PROBE</p><h1>双探针原子启动严格验收</h1><h2>{html.escape(str(summary.get('status')))}</h2>
<p>只有系统调用 eBPF 与 OpenSSL uprobe 都已附加，目标才可从 exec 前屏障释放。成功还必须同时满足 Prompt/Response、零丢失、完整覆盖和业务功能保持。</p>
<section><table>{rows or '<tr><td>没有可用检查</td></tr>'}</table><pre>{html.escape(json.dumps(summary.get('blockers', []), ensure_ascii=False, indent=2))}</pre></section></main></html>""", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("runs/agent-atomic-acceptance"))
    parser.add_argument("--library", type=Path, help="目标进程实际使用的 libssl；默认探测系统 OpenSSL")
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    output = args.out.resolve()
    if output.exists() and any(output.iterdir()):
        print(f"双探针验收拒绝复用非空目录：{output}", file=sys.stderr)
        return 2
    output.mkdir(parents=True, exist_ok=True)
    workspace = output / "workspace"
    workspace.mkdir()
    # Files written/read by the monitored client belong to its declared
    # workspace; placing them beside the workspace would correctly trigger a
    # workspace-escape alert and invalidate the nominal success scenario.
    function_result = workspace / "client-result.json"
    gate = workspace / "client-gate.json"
    run_dir = output / "monitored-run"
    library = find_libssl(args.library)
    capability = ebpf_capabilities(PROJECT)
    collector_capability = capability.get("collector") if isinstance(capability.get("collector"), dict) else {}
    tls_capability = capability.get("tls") if isinstance(capability.get("tls"), dict) else {}
    summary: dict[str, Any] = {
        "schema_version": "tracechain-agent-atomic-acceptance-1.0",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "platform": platform.platform(), "library": str(library) if library else None,
        "run_dir": str(run_dir), "capabilities": capability,
    }
    if platform.system() != "Linux" or library is None:
        blockers = []
        if platform.system() != "Linux":
            blockers.append("仅真实 Linux/WSL2 Linux 支持 eBPF/uprobe 原子验收")
        if library is None:
            blockers.append("未找到受支持的 OpenSSL libssl")
        summary.update({"status": "BLOCKED_PREREQUISITE", "checks": {}, "blockers": blockers})
        write_json(output / "summary.json", summary)
        write_report(summary, output / "report.html")
        return 77

    # 能力不足时仍调用产品原子编排，验证其在创建目标前失败闭锁。
    if not collector_capability.get("available") or not tls_capability.get("available"):
        policy = make_policy(workspace, 1)
        policy_path = output / "policy.json"
        write_json(policy_path, policy)
        command = [
            sys.executable, str(PROJECT / "prototype" / "tls_agent_workload.py"), "client",
            "--port", "1", "--gate", str(gate), "--result", str(function_result),
        ]
        monitor = atomic_monitor_run(
            run_dir=run_dir, command=command, policy=policy, policy_path=policy_path,
            agent_id="coder", session_id="atomic-acceptance-blocked", workspace=workspace,
            library=library, working_directory=PROJECT, timeout=args.timeout, expect_exit=0,
            max_bytes=512, preview_bytes=128, max_events=128, require_tls_semantic=True,
        )
        checks = blocked_checks(monitor, function_result)
        blockers = list(dict.fromkeys(
            [*(str(item) for item in monitor.get("blockers", []))]
        ))
        summary.update({
            "status": "BLOCKED_RUNTIME_CAPABILITY" if all(checks.values()) else "FAIL",
            "checks": checks, "blockers": blockers, "monitor": monitor,
            "target_created": function_result.exists(),
        })
        write_json(output / "summary.json", summary)
        write_report(summary, output / "report.html")
        print(f"双探针原子验收={summary['status']}；目标已释放={monitor.get('target_released')}")
        return 77 if summary["status"] == "BLOCKED_RUNTIME_CAPABILITY" else 1

    server: subprocess.Popen[str] | None = None
    server_command: list[str] = []
    server_code: int | None = None
    server_stdout = server_stderr = ""
    monitor: dict[str, Any] = {}
    try:
        certificate, key, certificate_command = create_certificate(output)
        server, port, server_command = start_server(output, certificate, key)
        policy = make_policy(workspace, port)
        policy_path = output / "policy.json"
        write_json(policy_path, policy)
        write_json(gate, {"state": "ATOMIC_MONITOR_RELEASED", "created_utc": datetime.now(timezone.utc).isoformat()})
        command = [
            sys.executable, str(PROJECT / "prototype" / "tls_agent_workload.py"), "client",
            "--port", str(port), "--gate", str(gate), "--result", str(function_result),
        ]
        monitor = atomic_monitor_run(
            run_dir=run_dir, command=command, policy=policy, policy_path=policy_path,
            agent_id="coder", session_id="atomic-acceptance-runtime", workspace=workspace,
            library=library, working_directory=PROJECT, timeout=args.timeout, expect_exit=0,
            max_bytes=512, preview_bytes=128, max_events=128, require_tls_semantic=True,
        )
        summary["certificate_command"] = certificate_command
    except (OSError, RuntimeError, ValueError, TimeoutError, subprocess.SubprocessError) as exc:
        summary["runtime_error"] = str(exc)
    finally:
        if server is not None:
            server_code, server_stdout, server_stderr = finish_server(server)

    function = read_object(function_result)
    checks = success_checks(run_dir, monitor, function, server_code) if monitor else {}
    blockers = [str(item) for item in monitor.get("blockers", [])] if monitor else []
    if summary.get("runtime_error"):
        blockers.append(str(summary["runtime_error"]))
    status = "PASS" if checks and all(checks.values()) else "FAIL"
    summary.update({
        "status": status, "checks": checks, "blockers": blockers,
        "monitor": monitor, "function_result": function,
        "server": {
            "command": server_command, "returncode": server_code,
            "stdout": server_stdout[-2000:], "stderr": server_stderr[-4000:],
        },
    })
    write_json(output / "summary.json", summary)
    write_report(summary, output / "report.html")
    print(f"双探针原子验收={status}；报告={output / 'report.html'}")
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
