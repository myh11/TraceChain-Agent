"""把受限 OpenSSL uprobe 作为可审计的 TraceChain-Agent 产品能力接入运行目录。"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import time
from typing import Any
import uuid

from tracechain_fd.ebpf import ebpf_capabilities
from .tls_library import discover_ssl_library


_AGENT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


@dataclass(frozen=True)
class TlsTarget:
    agent_id: str
    pid: int
    workspace: str
    proc_start_ticks: int
    executable: str
    cmdline_sha256: str


def parse_target(value: str) -> tuple[str, int]:
    identifier, separator, raw_pid = value.partition("=")
    identifier = identifier.strip()
    if not separator or not _AGENT_ID.fullmatch(identifier):
        raise ValueError("TLS 目标必须使用 AGENT_ID=PID，Agent ID 只允许字母、数字、点、下划线和连字符")
    try:
        pid = int(raw_pid)
    except ValueError as exc:
        raise ValueError("TLS 目标 PID 必须是正整数") from exc
    if pid <= 0:
        raise ValueError("TLS 目标 PID 必须是正整数")
    return identifier, pid


def _process_identity(pid: int) -> tuple[int, str, str]:
    root = Path("/proc") / str(pid)
    try:
        stat = (root / "stat").read_text(encoding="utf-8")
        close = stat.rfind(")")
        if close < 0:
            raise ValueError("stat 格式无效")
        fields = stat[close + 2:].split()
        start_ticks = int(fields[19])
        executable = str((root / "exe").resolve(strict=True))
        cmdline = (root / "cmdline").read_bytes()
    except (OSError, ValueError, IndexError) as exc:
        raise ValueError(f"无法确认 PID {pid} 的稳定进程身份：{exc}") from exc
    return start_ticks, executable, hashlib.sha256(cmdline).hexdigest()


def resolve_targets(values: list[str], policy: dict[str, Any]) -> list[TlsTarget]:
    configured = {
        str(item["id"]): str(item["workspace"])
        for item in policy.get("agents", []) if isinstance(item, dict)
    }
    targets: list[TlsTarget] = []
    seen_agents: set[str] = set()
    seen_pids: set[int] = set()
    for value in values:
        agent_id, pid = parse_target(value)
        if agent_id not in configured:
            raise ValueError(f"TLS 目标 Agent 不在策略中：{agent_id}")
        if agent_id in seen_agents:
            raise ValueError(f"TLS 目标 Agent 重复：{agent_id}")
        if pid in seen_pids:
            raise ValueError(f"同一 PID 不能绑定多个 Agent：{pid}")
        start_ticks, executable, cmdline_sha256 = _process_identity(pid)
        targets.append(TlsTarget(
            agent_id, pid, configured[agent_id], start_ticks,
            executable, cmdline_sha256,
        ))
        seen_agents.add(agent_id); seen_pids.add(pid)
    if not targets:
        raise ValueError("至少需要一个 TLS 目标")
    return targets


def _atomic_json(path: Path, value: object) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def _append_bindings(path: Path, targets: list[TlsTarget], session_id: str) -> list[str]:
    event_ids: list[str] = []
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        base = time.monotonic_ns()
        for sequence, target in enumerate(targets, 1):
            event_id = "tls-binding:" + uuid.uuid4().hex
            row = {
                "schema_version": "tracechain-agent-event-1.0",
                "event_id": event_id, "event_type": "agent_register",
                "timestamp_ns": base + sequence, "source": "agent",
                "sequence": sequence, "pid": target.pid, "tid": target.pid,
                "agent_id": target.agent_id, "session_id": session_id,
                "object": {"workspace": target.workspace, "executable": target.executable},
                "attributes": {
                    "binding_method": "operator_declared_pid",
                    "identity_strength": "pid_plus_proc_start_ticks",
                    "proc_start_ticks": target.proc_start_ticks,
                    "cmdline_sha256": target.cmdline_sha256,
                    "tls_observer_binding": True,
                },
            }
            payload = (json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
            if os.write(descriptor, payload) != len(payload):
                raise OSError("TLS Agent 身份绑定事件未完整写入")
            event_ids.append(event_id)
    finally:
        os.close(descriptor)
    return event_ids


def _has_system_evidence(run_dir: Path) -> bool:
    raw = run_dir / "raw"
    return bool(
        any(raw.glob("trace.log*"))
        or (raw / "ebpf-events.jsonl").is_file()
    )


def observe_tls(
    *, run_dir: Path, library: Path, target_values: list[str], policy: dict[str, Any],
    policy_path: Path, session_id: str, max_bytes: int, preview_bytes: int,
    max_events: int, duration: int, allow_tls_only: bool = False,
) -> dict[str, Any]:
    if platform.system() != "Linux":
        raise RuntimeError("OpenSSL uprobe 观察只支持真实 Linux/WSL2 Linux")
    output = run_dir.resolve()
    if not output.is_dir():
        raise ValueError(f"运行目录不存在：{output}")
    if not allow_tls_only and not _has_system_evidence(output):
        raise ValueError("运行目录没有 strace/eBPF 系统事件；如只采集 TLS 语义必须显式使用 --allow-tls-only")
    if not 1 <= max_bytes <= 512:
        raise ValueError("TLS max_bytes 必须在 1 到 512 之间")
    if not 0 <= preview_bytes <= 128:
        raise ValueError("TLS preview_bytes 必须在 0 到 128 之间")
    if not 1 <= max_events <= 1_000_000:
        raise ValueError("TLS max_events 必须在 1 到 1000000 之间")
    if not 1 <= duration <= 86400:
        raise ValueError("TLS duration 必须在 1 到 86400 秒之间")
    targets = resolve_targets(target_values, policy)
    automatic_library = str(library) == "auto"
    ssl_library = (
        discover_ssl_library([target.pid for target in targets])
        if automatic_library else library.resolve(strict=True)
    )
    if not ssl_library.is_file() or not ssl_library.is_absolute():
        raise ValueError("TLS library 必须是存在的绝对普通文件")
    raw = output / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    events_path = raw / "tls-events.jsonl"
    stats_path = raw / "tls-stats.json"
    ready_path = raw / "tls-ready.json"
    observation_path = output / "tls-observation.json"
    conflicts = [path for path in (events_path, stats_path, ready_path, observation_path) if path.exists()]
    if conflicts:
        raise ValueError("拒绝覆盖已有 TLS 证据：" + "、".join(str(path) for path in conflicts))
    capability = ebpf_capabilities()["tls"]
    binary = Path(str(capability.get("binary") or ""))
    if not binary.is_file():
        raise RuntimeError(f"TLS uprobe 加载器不存在：{binary}")
    stored_policy = output / "policy-agent.json"
    if stored_policy.is_file():
        existing = json.loads(stored_policy.read_text(encoding="utf-8"))
        if existing != policy:
            raise ValueError("运行目录已有 Agent 策略与本次 TLS 绑定策略不一致")
    else:
        _atomic_json(stored_policy, policy)
    binding_ids = _append_bindings(output / "semantic-events.jsonl", targets, session_id)
    command = [
        str(binary), "--library", str(ssl_library),
        "--out", str(events_path), "--stats", str(stats_path),
        "--max-bytes", str(max_bytes), "--preview-bytes", str(preview_bytes),
        "--max-events", str(max_events), "--duration", str(duration),
        "--ready", str(ready_path),
    ]
    for target in targets:
        command.extend(("--pid", str(target.pid)))
    started = time.perf_counter()
    observation: dict[str, Any] = {
        "schema_version": "tracechain-tls-observation-1.0",
        "state": "ATTACHING", "created_utc": datetime.now(timezone.utc).isoformat(),
        "session_id": session_id, "run_dir": str(output),
        "policy_path": str(policy_path.resolve()),
        "system_evidence_present": _has_system_evidence(output),
        "tls_only_explicit": allow_tls_only,
        "library": str(ssl_library),
        "library_selection": "verified_process_maps_and_symbols" if automatic_library else "operator_declared",
        "targets": [
            {
                "agent_id": target.agent_id, "pid": target.pid,
                "workspace": target.workspace, "proc_start_ticks": target.proc_start_ticks,
                "executable": target.executable, "cmdline_sha256": target.cmdline_sha256,
            }
            for target in targets
        ],
        "binding_event_ids": binding_ids,
        "privacy": {
            "max_capture_bytes": max_bytes, "preview_bytes": preview_bytes,
            "max_events": max_events, "raw_payload_persisted": False,
        },
        "command": command,
    }
    _atomic_json(observation_path, observation)
    try:
        completed = subprocess.run(
            command, text=True, capture_output=True, check=False,
            timeout=duration + 15, close_fds=True,
        )
        returncode = completed.returncode
        stdout, stderr = completed.stdout, completed.stderr
    except subprocess.TimeoutExpired as exc:
        returncode = None
        stdout = exc.stdout or ""
        stderr = (exc.stderr or "") + "\nTLS uprobe 加载器超过外层超时"
    stats: dict[str, Any] = {}
    try:
        candidate = json.loads(stats_path.read_text(encoding="utf-8"))
        if isinstance(candidate, dict):
            stats = candidate
    except (OSError, json.JSONDecodeError):
        pass
    ready: dict[str, Any] = {}
    try:
        candidate = json.loads(ready_path.read_text(encoding="utf-8"))
        if isinstance(candidate, dict):
            ready = candidate
    except (OSError, json.JSONDecodeError):
        pass
    event_count = 0
    if events_path.is_file():
        with events_path.open("r", encoding="utf-8", errors="replace") as stream:
            event_count = sum(1 for line in stream if line.strip())
    complete = bool(
        returncode == 0
        and stats.get("schema_version") == "tracechain-tls-stats-1.0"
        and stats.get("complete") is True
        and ready.get("schema_version") == "tracechain-tls-lifecycle-1.0"
        and ready.get("state") == "ATTACHED"
        and events_path.is_file()
        and int(stats.get("emitted") or 0) == event_count
    )
    observation.update({
        "state": "COMPLETED" if complete else "FAILED_CLOSED",
        "returncode": returncode,
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
        "stdout": str(stdout)[-2000:], "stderr": str(stderr)[-4000:],
        "stats": stats, "lifecycle": ready,
        "event_count": event_count,
        "events_bytes": events_path.stat().st_size if events_path.is_file() else 0,
        "complete": complete,
    })
    _atomic_json(observation_path, observation)
    return observation
