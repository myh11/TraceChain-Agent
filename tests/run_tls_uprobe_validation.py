#!/usr/bin/env python3
"""严格验证 OpenSSL uprobe：构建、真实加载、受限明文与 Prompt/Response 关联。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import html
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from tracechain_agent.tls_adapter import load_tls_events
from tracechain_fd.ebpf import ebpf_capabilities


def digest(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def find_libssl() -> Path | None:
    candidates = (
        Path("/lib/x86_64-linux-gnu/libssl.so.3"),
        Path("/usr/lib/x86_64-linux-gnu/libssl.so.3"),
        Path("/lib64/libssl.so.3"), Path("/usr/lib64/libssl.so.3"),
        Path("/lib/x86_64-linux-gnu/libssl.so.1.1"),
    )
    return next((candidate.resolve() for candidate in candidates if candidate.is_file()), None)


def wait_json(path: Path, timeout: float = 15.0) -> dict[str, object]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(value, dict):
                return value
        except (OSError, json.JSONDecodeError):
            pass
        time.sleep(0.03)
    raise TimeoutError(f"等待 JSON 证据超时：{path}")


def certificate(root: Path) -> tuple[Path, Path, list[str]]:
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("缺少 openssl，无法构建本地 TLS 无害负载")
    cert, key = root / "localhost.crt", root / "localhost.key"
    command = [
        openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(key), "-out", str(cert), "-days", "1",
        "-subj", "/CN=tracechain.local",
    ]
    completed = subprocess.run(command, text=True, capture_output=True, check=False, timeout=30)
    if completed.returncode:
        raise RuntimeError("生成本地 TLS 证书失败：" + completed.stderr[-1000:])
    return cert, key, command


def start_server(root: Path, cert: Path, key: Path, suffix: str) -> tuple[subprocess.Popen[str], int, Path]:
    ready = root / f"server-{suffix}.json"
    command = [
        sys.executable, str(PROJECT / "prototype" / "tls_agent_workload.py"), "server",
        "--port", "0", "--cert", str(cert), "--key", str(key), "--ready", str(ready),
    ]
    process = subprocess.Popen(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        state = wait_json(ready)
    except Exception:
        process.terminate()
        stdout, stderr = process.communicate(timeout=5)
        raise RuntimeError(f"TLS 服务端未就绪：{stdout}{stderr}")
    return process, int(state["port"]), ready


def workload_smoke(root: Path, cert: Path, key: Path) -> dict[str, object]:
    server, port, ready = start_server(root, cert, key, "smoke")
    gate = root / "smoke-gate.json"
    write_json(gate, {"state": "SMOKE_RELEASE"})
    result_path = root / "smoke-result.json"
    command = [
        sys.executable, str(PROJECT / "prototype" / "tls_agent_workload.py"), "client",
        "--port", str(port), "--gate", str(gate), "--result", str(result_path),
    ]
    client = subprocess.run(command, text=True, capture_output=True, check=False, timeout=25)
    server_stdout, server_stderr = server.communicate(timeout=25)
    result = json.loads(result_path.read_text(encoding="utf-8")) if result_path.is_file() else {}
    return {
        "passed": client.returncode == 0 and server.returncode == 0 and result.get("passed") is True,
        "client_command": command, "client_returncode": client.returncode,
        "client_stdout": client.stdout, "client_stderr": client.stderr,
        "server_ready": str(ready), "server_stdout": server_stdout, "server_stderr": server_stderr,
        "function_result": result,
    }


def load_probe(binary: Path, library: Path, root: Path) -> dict[str, object]:
    command = [str(binary), "--library", str(library), "--pid", str(os.getpid()), "--probe"]
    completed = subprocess.run(command, text=True, capture_output=True, check=False, timeout=20)
    (root / "probe-stdout.txt").write_text(completed.stdout, encoding="utf-8")
    (root / "probe-stderr.txt").write_text(completed.stderr, encoding="utf-8")
    payload: dict[str, object] = {}
    for line in reversed(completed.stdout.splitlines()):
        try:
            candidate = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(candidate, dict):
            payload = candidate
            break
    return {
        "command": command, "returncode": completed.returncode,
        "stdout": completed.stdout, "stderr": completed.stderr,
        "passed": completed.returncode == 0 and payload.get("load") is True and payload.get("attach") is True,
        "payload": payload,
    }


def runtime_validation(root: Path, binary: Path, library: Path, cert: Path, key: Path) -> dict[str, object]:
    server, port, _ = start_server(root, cert, key, "runtime")
    gate = root / "observer-ready.json"
    function_result = root / "runtime-function.json"
    events_path, stats_path = root / "tls-events.jsonl", root / "tls-stats.json"
    client_command = [
        sys.executable, str(PROJECT / "prototype" / "tls_agent_workload.py"), "client",
        "--port", str(port), "--gate", str(gate), "--result", str(function_result),
    ]
    client = subprocess.Popen(client_command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    observer_command = [
        str(binary), "--library", str(library), "--pid", str(client.pid),
        "--out", str(events_path), "--stats", str(stats_path),
        "--max-bytes", "512", "--preview-bytes", "0", "--max-events", "128", "--duration", "25",
        "--ready", str(gate),
    ]
    observer = subprocess.Popen(observer_command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        observer_stdout, observer_stderr = observer.communicate(timeout=35)
        client_stdout, client_stderr = client.communicate(timeout=10)
        server_stdout, server_stderr = server.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        for process in (observer, client, server):
            process.kill()
        observer_stdout, observer_stderr = observer.communicate()
        client_stdout, client_stderr = client.communicate()
        server_stdout, server_stderr = server.communicate()
    function = json.loads(function_result.read_text(encoding="utf-8")) if function_result.is_file() else {}
    stats = json.loads(stats_path.read_text(encoding="utf-8")) if stats_path.is_file() else {}
    events, issues = load_tls_events(events_path) if events_path.is_file() else ([], ["缺少 TLS 事件文件"])
    event_types = [event.event_type for event in events]
    checks = {
        "observer_exit_zero": observer.returncode == 0,
        "function_preserved": client.returncode == 0 and server.returncode == 0 and function.get("passed") is True,
        "collector_complete": stats.get("complete") is True,
        "zero_dropped": stats.get("dropped") == 0 and stats.get("read_faults") == 0,
        "prompt_correlated": "prompt" in event_types,
        "response_correlated": "response" in event_types,
        "no_raw_payload_persisted": (stats.get("privacy") or {}).get("raw_payload_persisted") is False,
        "zero_plaintext_preview": int((stats.get("privacy") or {}).get("preview_bytes", -1)) == 0
        and all(event.attributes.get("payload_preview") == "" for event in events),
        "bounded_total_events": int((stats.get("privacy") or {}).get("max_events") or 0) == 128 and stats.get("budget_exhausted") is False,
    }
    return {
        "passed": all(checks.values()) and not issues,
        "checks": checks, "observer_command": observer_command,
        "observer_returncode": observer.returncode, "observer_stdout": observer_stdout,
        "observer_stderr": observer_stderr, "client_command": client_command,
        "client_returncode": client.returncode, "client_stdout": client_stdout, "client_stderr": client_stderr,
        "server_returncode": server.returncode, "server_stdout": server_stdout, "server_stderr": server_stderr,
        "function_result": function, "stats": stats, "event_types": event_types,
        "event_count": len(events), "adapter_issues": issues,
    }


def write_report(summary: dict[str, object], destination: Path) -> None:
    checks = summary.get("runtime", {}).get("checks", {}) if isinstance(summary.get("runtime"), dict) else {}
    rows = "".join(
        f"<tr><td>{html.escape(str(name))}</td><td class='{'ok' if passed else 'bad'}'>{'通过' if passed else '未通过'}</td></tr>"
        for name, passed in checks.items()
    )
    destination.write_text(f"""<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>TLS uprobe 验收</title>
<style>body{{margin:0;background:#061019;color:#eaffff;font:15px/1.65 system-ui,"Microsoft YaHei"}}main{{max-width:980px;margin:auto;padding:44px 24px}}section{{padding:20px;margin:18px 0;border:1px solid #245064;border-radius:15px;background:#0a2130}}h1{{font-size:38px}}table{{width:100%;border-collapse:collapse}}td{{padding:9px;border-bottom:1px solid #183c4d}}.ok{{color:#55e6bd}}.bad{{color:#ff6b80}}pre{{white-space:pre-wrap;word-break:break-all;color:#a9d8df}}</style>
<main><p>TRACECHAIN-AGENT / OPENSSL UPROBE</p><h1>受限 TLS 明文跨层关联验收</h1><h2>{html.escape(str(summary['status']))}</h2>
<section><h2>运行检查</h2><table>{rows or '<tr><td>当前环境未进入运行验收</td></tr>'}</table></section>
<section><h2>能力边界</h2><p>仅附加显式 PID；单事件最多 512 字节，默认零明文预览，验收显式启用的预览最多 128 字节且总事件预算 128；持久化 SHA-256，不保存完整原文。</p><pre>{html.escape(json.dumps(summary.get('blockers', []), ensure_ascii=False, indent=2))}</pre></section></main></html>""", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("runs/tls-uprobe-validation"))
    args = parser.parse_args()
    output = args.out.resolve()
    if output.exists() and any(output.iterdir()):
        print(f"TLS uprobe 验收拒绝复用非空目录：{output}", file=sys.stderr)
        return 2
    output.mkdir(parents=True, exist_ok=True)
    capability = ebpf_capabilities(PROJECT)
    binary = Path(str(capability["tls"]["binary"]))
    bpf_object = PROJECT / "ebpf" / "build" / "tracechain_tls.bpf.o"
    library = find_libssl() if platform.system() == "Linux" else None
    summary: dict[str, object] = {
        "schema_version": "tracechain-tls-uprobe-validation-1.0",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "platform": platform.platform(), "capabilities": capability["tls"],
        "artifacts": {
            "loader": {"path": str(binary), "sha256": digest(binary)},
            "bpf_object": {"path": str(bpf_object), "sha256": digest(bpf_object)},
        },
        "library": str(library) if library else None,
    }
    if platform.system() != "Linux" or not binary.is_file() or not bpf_object.is_file() or library is None:
        blockers = []
        if platform.system() != "Linux": blockers.append("仅 Linux 支持 uprobe 运行")
        if not binary.is_file() or not bpf_object.is_file(): blockers.append("TLS uprobe 构建产物缺失")
        if library is None: blockers.append("未找到受支持的 OpenSSL libssl")
        summary.update({"status": "SOURCE_ONLY_UNBUILT", "blockers": blockers})
        write_json(output / "summary.json", summary); write_report(summary, output / "report.html")
        return 77
    try:
        cert, key, cert_command = certificate(output)
        smoke = workload_smoke(output, cert, key)
        probe = load_probe(binary, library, output)
        summary.update({"certificate_command": cert_command, "workload_smoke": smoke, "load_probe": probe})
        if not smoke["passed"]:
            summary.update({"status": "FAIL", "blockers": ["本地 TLS 功能负载失败"]})
            result = 1
        elif not probe["passed"]:
            summary.update({
                "status": "COMPILED_RUNTIME_BLOCKED",
                "blockers": ["TLS eBPF 程序未能在当前内核真实加载/附加", probe["stderr"][-1000:]],
            })
            result = 77
        else:
            runtime = runtime_validation(output, binary, library, cert, key)
            summary["runtime"] = runtime
            summary["status"] = "PASS" if runtime["passed"] else "FAIL"
            summary["blockers"] = [] if runtime["passed"] else runtime["adapter_issues"]
            result = 0 if runtime["passed"] else 1
    except (OSError, RuntimeError, TimeoutError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        summary.update({"status": "FAIL", "blockers": [str(exc)]})
        result = 1
    write_json(output / "summary.json", summary)
    write_report(summary, output / "report.html")
    print(f"TLS uprobe 验收={summary['status']}；报告={output / 'report.html'}")
    return result


if __name__ == "__main__":
    raise SystemExit(main())
