from __future__ import annotations

from pathlib import Path
import hashlib
import json
import os
import platform
import shutil
import subprocess
import time
from typing import Any

from .ebpf import EBPF_MODEL_VERSION, collect_ebpf, ebpf_capabilities, probe_ebpf_collector
from .model import FD_STATE_SYSCALLS


# 与当前 FD 状态机语义对应的最小采集面。新增状态转换时必须同步扩展此表，
# 并由全量/聚焦等价性实验验证，避免为了降低日志量而静默漏掉证据。
MODELED_FD_SYSCALLS = FD_STATE_SYSCALLS
COLLECTOR_MODEL_VERSION = "fd-state-v1"
AGENT_SECURITY_SYSCALLS = tuple(dict.fromkeys((
    *FD_STATE_SYSCALLS, "unlink", "unlinkat", "socket", "connect",
)))
AGENT_COLLECTOR_MODEL_VERSION = "agent-security-v1"


def collector_capabilities() -> dict[str, Any]:
    """返回可审计的采集后端能力；源码完成不等于当前会话有加载权限。"""
    ebpf = ebpf_capabilities()
    return {
        "platform": platform.system(),
        "strace": {"available": shutil.which("strace") is not None, "path": shutil.which("strace")},
        "ebpf": {
            "available": ebpf["collector"]["available"], "implemented": ebpf["implemented"],
            "btf": ebpf["kernel"]["btf"], "bpffs": ebpf["kernel"]["bpffs"],
            "unprivileged_bpf_disabled": ebpf["kernel"]["unprivileged_bpf_disabled"],
            "bpftool": ebpf["toolchain"]["bpftool"], "clang": ebpf["toolchain"]["clang"],
            "libbpf_devel": ebpf["toolchain"]["libbpf_devel"],
            "binary": ebpf["collector"]["binary"], "reasons": ebpf["collector"]["reasons"],
        },
        "profiles": {
            "full": {"backend": "strace", "syscall_filter": None},
            "focused": {"backend": "strace|ebpf", "model": COLLECTOR_MODEL_VERSION,
                        "syscall_filter": list(MODELED_FD_SYSCALLS)},
            "agent": {"backend": "strace|ebpf", "model": AGENT_COLLECTOR_MODEL_VERSION,
                      "syscall_filter": list(AGENT_SECURITY_SYSCALLS)},
        },
    }


def resolve_collector_backend(requested: str = "auto") -> dict[str, Any]:
    if requested not in {"auto", "strace", "ebpf"}:
        raise ValueError(f"未知采集后端：{requested}")
    capabilities = collector_capabilities()
    if requested == "strace":
        return {"requested": requested, "selected": "strace", "fallback_reason": None,
                "capabilities": capabilities}
    if capabilities["ebpf"]["available"]:
        if requested == "ebpf":
            # The collector itself loads and attaches before forking the held
            # target.  A separate --probe here duplicates that expensive load
            # without improving the explicit backend's fail-closed contract.
            return {"requested": requested, "selected": "ebpf", "fallback_reason": None,
                    "capabilities": capabilities}
        probe = probe_ebpf_collector()
        capabilities["ebpf"]["runtime_probe"] = probe
        if probe["available"]:
            return {"requested": requested, "selected": "ebpf", "fallback_reason": None,
                    "capabilities": capabilities}
        reason = "；".join(probe["reasons"])
        if requested == "ebpf":
            raise RuntimeError(f"eBPF 采集后端加载探针失败：{reason}")
        return {
            "requested": requested, "selected": "strace",
            "fallback_reason": "eBPF加载探针未通过，工作负载尚未启动，已安全回退到strace：" + reason,
            "capabilities": capabilities,
        }
    if requested == "ebpf":
        reason = "；".join(capabilities["ebpf"]["reasons"])
        raise RuntimeError(f"eBPF 采集后端当前不可用：{reason}")
    fallback = None
    if requested == "auto" and not capabilities["ebpf"]["available"]:
        fallback = "eBPF 不可用，已安全回退到 strace：" + "；".join(capabilities["ebpf"]["reasons"])
    return {"requested": requested, "selected": "strace", "fallback_reason": fallback,
            "capabilities": capabilities}


def raw_summary(raw: Path) -> dict[str, Any]:
    files = sorted(raw.glob("trace.log*"))
    digest = hashlib.sha256()
    total = 0
    for file in files:
        data = file.read_bytes()
        digest.update(data)
        total += len(data)
    return {"raw_file_count": len(files), "raw_bytes": total, "raw_sha256": digest.hexdigest()}


def _preserve_and_clear_ebpf_failure(run_dir: Path, metadata: dict[str, Any]) -> dict[str, Any]:
    """保留失败证据，只删除会与strace日志重名的eBPF临时输出。"""
    evidence = {
        "schema_version": "tracechain-ebpf-fallback-1.0",
        "returncode": metadata.get("returncode"),
        "end_reason": metadata.get("end_reason"),
        "safe_to_retry": metadata.get("safe_to_retry") is True,
        "target_released": metadata.get("target_released") is True,
        "lifecycle": metadata.get("ebpf_lifecycle"),
        "stderr": str(metadata.get("stderr") or "")[-2000:],
    }
    (run_dir / "ebpf-fallback.json").write_text(
        json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8",
    )
    raw = run_dir / "raw"
    for name in ("trace.log", "ebpf-events.jsonl", "ebpf-stats.json", "ebpf-lifecycle.json"):
        candidate = raw / name
        try:
            candidate.unlink()
        except FileNotFoundError:
            pass
    return evidence


def collect(
    command: list[str], run_dir: Path, timeout: int = 30, split_by_pid: bool = True,
    stack_traces: bool = False, working_directory: Path | None = None,
    profile: str = "full", backend: str = "auto",
    environment: dict[str, str] | None = None,
) -> dict[str, Any]:
    if profile not in {"full", "focused", "agent"}:
        raise ValueError(f"未知采集配置：{profile}")
    negotiation = resolve_collector_backend(backend)
    if negotiation["selected"] == "ebpf":
        if profile not in {"focused", "agent"}:
            if backend == "ebpf":
                raise RuntimeError("eBPF 后端只实现 fd-state-v1 聚焦语义；full 必须使用 strace")
            negotiation = {**negotiation, "selected": "strace", "fallback_reason": "full 配置需要 strace 全量审计"}
        elif stack_traces:
            if backend == "ebpf":
                raise RuntimeError("eBPF 后端尚不提供 SourceLens 用户态调用栈；请关闭源码映射或使用 strace")
            negotiation = {**negotiation, "selected": "strace", "fallback_reason": "SourceLens 调用栈需要 strace -k"}
    if negotiation["selected"] == "ebpf":
        run_dir = run_dir.absolute()
        # 保持既有 fd-state-v1 调用形状，避免破坏第三方后端适配器；仅 Agent
        # 扩展配置显式传递第六参数。
        metadata = (
            collect_ebpf(command, run_dir, timeout, working_directory, environment, profile)
            if profile == "agent"
            else collect_ebpf(command, run_dir, timeout, working_directory, environment)
        )
        if metadata.get("collector_failure"):
            if backend != "auto" or metadata.get("safe_to_retry") is not True:
                safety = "目标程序可能已经启动，禁止自动重试" if metadata.get("target_released") else "显式eBPF请求不允许静默降级"
                raise RuntimeError(f"eBPF采集器失败：{safety}；{metadata.get('stderr') or metadata.get('end_reason')}")
            fallback_evidence = _preserve_and_clear_ebpf_failure(run_dir, metadata)
            negotiation = {
                **negotiation, "selected": "strace",
                "fallback_reason": "eBPF在目标启动前失败，已确认不会重复执行工作负载并安全回退strace",
            }
        else:
            summary = raw_summary(run_dir / "raw")
            return {
                **metadata, "stack_trace_requested": False,
                "collector_profile": profile,
                "collector_model": AGENT_COLLECTOR_MODEL_VERSION if profile == "agent" else EBPF_MODEL_VERSION,
                "collector_backend_requested": backend, "collector_backend": "ebpf",
                "collector_fallback_reason": negotiation["fallback_reason"],
                "syscall_filter": list(AGENT_SECURITY_SYSCALLS if profile == "agent" else MODELED_FD_SYSCALLS),
                "environment_override_names": sorted(environment) if environment is not None else [],
                "working_directory": str(working_directory.resolve() if working_directory else run_dir),
                **summary,
            }
    else:
        fallback_evidence = None
    strace = shutil.which("strace")
    if strace is None:
        raise RuntimeError("未找到 strace；请在 Linux/WSL 中安装后重试。工具不会自动安装软件或修改安全设置。")
    # strace 的 -o 路径和 cwd 同时使用相对 run_dir 会形成重复嵌套路径。
    # 在核心入口统一绝对化，保证 CLI、Web 和实验脚本行为一致。
    # Python 3.9/Windows 对尚不存在的路径执行 resolve() 可能仍返回相对路径；
    # absolute() 在创建目录前即可稳定给出绝对路径。
    run_dir = run_dir.absolute()
    raw = run_dir / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    prefix = raw / "trace.log"
    process_mode = "-ff" if split_by_pid else "-f"
    cmd = [strace, process_mode, "-ttt", "-T", "-v", "-s", "4096", "-yy"]
    if stack_traces:
        cmd.append("-k")
    syscall_filter = list(MODELED_FD_SYSCALLS) if profile == "focused" else (
        list(AGENT_SECURITY_SYSCALLS) if profile == "agent" else None
    )
    if syscall_filter:
        cmd.extend(["-e", "trace=" + ",".join(syscall_filter)])
    cmd.extend(["-o", str(prefix), "--", *command])
    started = time.perf_counter()
    try:
        effective_cwd = working_directory.resolve() if working_directory else run_dir
        child_environment = None
        if environment is not None:
            child_environment = os.environ.copy()
            child_environment.update(environment)
        proc = subprocess.run(
            cmd, cwd=effective_cwd, text=True, capture_output=True, timeout=timeout,
            check=False, close_fds=True, env=child_environment,
        )
        end_reason = "normal_exit" if proc.returncode == 0 else "program_or_collector_failed"
    except subprocess.TimeoutExpired as exc:
        proc = exc
        end_reason = "timeout"
    collector_ms = round((time.perf_counter() - started) * 1000, 3)
    summary = raw_summary(raw)
    return {
        "collector_command": cmd, "returncode": getattr(proc, "returncode", None),
        "stdout": getattr(proc, "stdout", "") or "", "stderr": getattr(proc, "stderr", "") or "",
        "end_reason": end_reason, "stack_trace_requested": stack_traces,
        "collector_profile": profile,
        "collector_model": AGENT_COLLECTOR_MODEL_VERSION if profile == "agent" else COLLECTOR_MODEL_VERSION,
        "collector_backend_requested": backend, "collector_backend": negotiation["selected"],
        "collector_fallback_reason": negotiation["fallback_reason"],
        "syscall_filter": syscall_filter, "collector_ms": collector_ms,
        # 只记录覆盖项名称，避免把策略路径或未来可能出现的敏感值写入清单。
        "environment_override_names": sorted(environment) if environment is not None else [],
        "working_directory": str(working_directory.resolve() if working_directory else run_dir), **summary,
        "ebpf_fallback": fallback_evidence,
    }
