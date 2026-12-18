"""CO-RE eBPF 采集器与 BPF LSM 门禁的能力探测和用户态编排。"""
from __future__ import annotations

from collections import Counter
from html import escape
import json
import os
from pathlib import Path
import platform
import re
import signal
import shutil
import subprocess
import time
from typing import Any, Callable


EBPF_SCHEMA_VERSION = "tracechain-ebpf-1.0"
EBPF_MODEL_VERSION = "fd-state-ebpf-v1"
CAP_SYS_ADMIN = 21
CAP_PERFMON = 38
CAP_BPF = 39
MINIMUM_KERNEL_VERSION = (5, 15)
SUPPORTED_ARCHITECTURES = {"x86_64", "amd64"}


def _parse_kernel_version(release: str) -> tuple[int, int, int] | None:
    """从 uname release 前缀提取版本；无法证明时返回 None 并由调用方失败关闭。"""
    match = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?", release.strip())
    if not match:
        return None
    return tuple(int(part or 0) for part in match.groups())


def _kernel_version_supported(release: str) -> bool:
    version = _parse_kernel_version(release)
    return bool(version and version[:2] >= MINIMUM_KERNEL_VERSION)


def _project_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _effective_capabilities() -> int:
    if platform.system() != "Linux":
        return 0
    try:
        for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("CapEff:"):
                return int(line.split(":", 1)[1].strip(), 16)
    except (OSError, ValueError):
        pass
    return 0


def _has_capability(number: int, mask: int) -> bool:
    return bool(mask & (1 << number))


def _lsm_names() -> list[str]:
    try:
        return [item.strip() for item in Path("/sys/kernel/security/lsm").read_text(encoding="utf-8").split(",") if item.strip()]
    except OSError:
        return []


def _decode_mountinfo_path(value: str) -> str:
    """解码 procfs mountinfo 对空格、制表符、换行与反斜杠的八进制转义。"""
    return (
        value.replace(r"\040", " ")
        .replace(r"\011", "\t")
        .replace(r"\012", "\n")
        .replace(r"\134", "\\")
    )


def _bpffs_mount_status(
    mountinfo_path: Path = Path("/proc/self/mountinfo"),
    mountpoint: Path = Path("/sys/fs/bpf"),
) -> tuple[bool, str | None]:
    """确认目标路径本身是 bpffs 挂载点，不能只因目录存在就宣称可用。"""
    try:
        lines = mountinfo_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return False, None
    wanted = mountpoint.as_posix()
    for line in lines:
        try:
            left, right = line.split(" - ", 1)
            fields = left.split()
            filesystem = right.split()[0]
            mounted_at = _decode_mountinfo_path(fields[4])
        except (IndexError, ValueError):
            continue
        if mounted_at == wanted:
            return filesystem == "bpf", filesystem
    return False, None


def _device_identity(device: int) -> int:
    """与内核端major/minor打包一致；非POSIX平台仅用于确定性单元测试。"""
    if hasattr(os, "major") and hasattr(os, "minor"):
        return (int(os.major(device)) << 32) | int(os.minor(device))
    return int(device)


def ebpf_capabilities(project_root: Path | None = None) -> dict[str, Any]:
    """区分“已实现源码”“可构建”和“当前会话可加载”，避免能力夸大。"""
    root = (project_root or _project_root()).resolve()
    linux = platform.system() == "Linux"
    kernel_release = platform.release() if linux else ""
    kernel_version = _parse_kernel_version(kernel_release)
    kernel_supported = linux and _kernel_version_supported(kernel_release)
    machine = platform.machine().lower() if linux else ""
    architecture_supported = linux and machine in SUPPORTED_ARCHITECTURES
    source = root / "ebpf"
    build = source / "build"
    collector_binary = build / "tracechain-ebpf-collect"
    guard_binary = build / "tracechain-ebpf-guard"
    tls_binary = build / "tracechain-ebpf-tls"
    btf_path = Path("/sys/kernel/btf/vmlinux")
    btf = linux and btf_path.is_file() and os.access(btf_path, os.R_OK)
    bpffs, bpffs_type = _bpffs_mount_status() if linux else (False, None)
    unprivileged: str | None = None
    if linux:
        try:
            unprivileged = Path("/proc/sys/kernel/unprivileged_bpf_disabled").read_text(encoding="utf-8").strip()
        except OSError:
            pass
    tools = {name: shutil.which(name) for name in ("clang", "bpftool", "gcc", "make", "pkg-config")}
    libbpf_devel = False
    if tools["pkg-config"]:
        checked = subprocess.run(
            [tools["pkg-config"], "--exists", "libbpf"], check=False,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        libbpf_devel = checked.returncode == 0
    cap_mask = _effective_capabilities()
    privileged = bool(
        linux and (
            (hasattr(os, "geteuid") and os.geteuid() == 0)
            or (_has_capability(CAP_BPF, cap_mask) and _has_capability(CAP_PERFMON, cap_mask))
            or _has_capability(CAP_SYS_ADMIN, cap_mask)
        )
    )
    lsm_names = _lsm_names()
    sources = {
        "collector_bpf": (source / "tracechain_collect.bpf.c").is_file(),
        "collector_loader": (source / "tracechain_collect.c").is_file(),
        "guard_bpf": (source / "tracechain_guard.bpf.c").is_file(),
        "guard_loader": (source / "tracechain_guard.c").is_file(),
        "tls_bpf": (source / "tracechain_tls.bpf.c").is_file(),
        "tls_loader": (source / "tracechain_tls.c").is_file(),
        "makefile": (source / "Makefile").is_file(),
    }
    try:
        guard_source = (source / "tracechain_guard.bpf.c").read_text(encoding="utf-8")
    except OSError:
        guard_source = ""
    incremental_index_markers = (
        "guard_fd_states", "guard_resource_counts", "target_denied_masks",
        "TC_GUARD_PATH_INCREMENTAL_INDEX", "TC_GUARD_COVERAGE_SHARED_FILES",
        "TC_GUARD_COVERAGE_MAP_PRESSURE", "guard_runtime_stats",
        "tracechain_guard_sys_enter", "tracechain_guard_sys_exit",
        "tracechain_guard_process_exit", "has_tracked_ancestor",
    )
    incremental_index_implemented = all(marker in guard_source for marker in incremental_index_markers)
    implemented = all(sources.values())
    build_ready = (
        implemented and all(tools.values()) and libbpf_devel and btf
        and kernel_supported and architecture_supported
    )
    collector_reasons: list[str] = []
    guard_reasons: list[str] = []
    if not linux:
        collector_reasons.append("仅 Linux 可加载 eBPF")
    if not implemented:
        collector_reasons.append("CO-RE 源码不完整")
    if linux and not kernel_supported:
        collector_reasons.append(
            f"内核版本不满足 Linux 5.15+（当前={kernel_release or '未知'}）"
        )
    if linux and not architecture_supported:
        collector_reasons.append(
            f"当前 eBPF 用户态 ABI 仅完成 x86-64 验收（当前={machine or '未知'}）"
        )
    if not btf:
        collector_reasons.append("内核 BTF 不可读")
    if not bpffs:
        collector_reasons.append(
            "bpffs 未挂载为 bpf 文件系统"
            + (f"（当前类型={bpffs_type}）" if bpffs_type else "")
        )
    if not collector_binary.is_file():
        collector_reasons.append("采集器尚未构建")
    if not privileged:
        collector_reasons.append("当前会话缺少 CAP_BPF/CAP_PERFMON 或 CAP_SYS_ADMIN")
    if unprivileged not in {None, "0"} and not privileged:
        collector_reasons.append(f"非特权 BPF 已禁用（kernel.unprivileged_bpf_disabled={unprivileged}）")
    guard_reasons.extend(collector_reasons)
    if "bpf" not in lsm_names:
        guard_reasons.append("当前启动的 LSM 列表未启用 bpf")
    if not guard_binary.is_file():
        guard_reasons.append("BPF LSM 门禁尚未构建")
    tls_reasons = [
        reason for reason in collector_reasons
        if reason != "采集器尚未构建"
    ]
    if not tls_binary.is_file():
        tls_reasons.append("TLS uprobe 加载器尚未构建")
    return {
        "schema_version": EBPF_SCHEMA_VERSION,
        "platform": platform.system(),
        "implemented": implemented,
        "sources": sources,
        "kernel": {
            "release": kernel_release,
            "version": list(kernel_version) if kernel_version else None,
            "minimum_version": list(MINIMUM_KERNEL_VERSION),
            "version_supported": kernel_supported,
            "machine": machine,
            "architecture_supported": architecture_supported,
            "supported_architectures": sorted(SUPPORTED_ARCHITECTURES),
            "btf_path": str(btf_path),
            "btf": btf, "bpffs": bpffs, "bpffs_type": bpffs_type,
            "bpffs_mountpoint": "/sys/fs/bpf", "unprivileged_bpf_disabled": unprivileged,
            "lsm": lsm_names, "effective_capabilities": f"0x{cap_mask:x}",
        },
        "toolchain": {**tools, "libbpf_devel": libbpf_devel, "build_ready": build_ready},
        "collector": {
            "available": not collector_reasons, "binary": str(collector_binary),
            "reasons": collector_reasons,
        },
        "guard": {
            "available": not guard_reasons, "binary": str(guard_binary),
            "reasons": guard_reasons,
            "incremental_index": {
                "implemented": incremental_index_implemented,
                "runtime_verified": False,
                "resource_limit": 64,
                "tracked_mutations": ["open", "dup", "close", "close_range", "fcntl", "ioctl", "SCM_RIGHTS"],
                "fallback": "bounded_fd_scan_fail_closed",
                "resilience": ["map_pressure_metrics", "backup_witness", "ancestry_recovery", "exit_cleanup"],
            },
        },
        "tls": {
            "available": not tls_reasons,
            "binary": str(tls_binary),
            "reasons": tls_reasons,
            "libraries": ["OpenSSL libssl.so"],
            "symbols": ["SSL_write", "SSL_read", "SSL_write_ex", "SSL_read_ex"],
            "scope": "explicit_pid_allowlist",
            "privacy": {
                "max_capture_bytes": 512,
                "default_preview_bytes": 0,
                "max_preview_bytes": 128,
                "default_event_budget": 10000,
                "maximum_event_budget": 1000000,
                "raw_payload_persisted": False,
                "digest": "sha256_of_captured_prefix",
            },
            "runtime_verified": False,
        },
    }


def probe_ebpf_collector(
    project_root: Path | None = None, timeout: int = 30,
    capability: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """在不启动工作负载的前提下真实加载并附加采集程序。"""
    current = capability or ebpf_capabilities(project_root)
    collector = current.get("collector") if isinstance(current.get("collector"), dict) else {}
    reasons = [str(item) for item in collector.get("reasons", [])]
    binary = Path(str(collector.get("binary") or ""))
    if reasons or not binary.is_file():
        if not binary.is_file() and "采集器尚未构建" not in reasons:
            reasons.append("采集器尚未构建")
        return {
            "schema_version": "tracechain-ebpf-probe-1.0", "attempted": False,
            "available": False, "command": [str(binary), "--probe"],
            "returncode": None, "reasons": reasons, "stdout": "", "stderr": "",
        }
    command = [str(binary), "--probe"]
    try:
        completed = subprocess.run(
            command, text=True, capture_output=True, check=False,
            timeout=timeout, close_fds=True,
        )
    except subprocess.TimeoutExpired as exc:
        return {
            "schema_version": "tracechain-ebpf-probe-1.0", "attempted": True,
            "available": False, "command": command, "returncode": None,
            "reasons": ["eBPF无工作负载加载探针超时"],
            "stdout": exc.stdout or "", "stderr": exc.stderr or "",
        }
    payload: dict[str, Any] = {}
    for line in reversed(completed.stdout.splitlines()):
        try:
            candidate = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(candidate, dict):
            payload = candidate
            break
    verified = bool(
        completed.returncode == 0 and payload.get("load") is True
        and payload.get("attach") is True
    )
    probe_reasons = [] if verified else [
        "eBPF程序真实加载/附加探针失败：" +
        ((completed.stderr or completed.stdout).strip()[-800:] or f"退出码{completed.returncode}")
    ]
    return {
        "schema_version": "tracechain-ebpf-probe-1.0", "attempted": True,
        "available": verified, "command": command, "returncode": completed.returncode,
        "reasons": probe_reasons, "stdout": completed.stdout[-2000:],
        "stderr": completed.stderr[-2000:], "payload": payload,
    }
def build_ebpf(project_root: Path | None = None, timeout: int = 120) -> dict[str, Any]:
    root = (project_root or _project_root()).resolve()
    capability = ebpf_capabilities(root)
    if not capability["toolchain"]["build_ready"]:
        missing = [name for name, value in capability["toolchain"].items() if not value]
        raise RuntimeError("eBPF 构建环境不完整：" + "、".join(missing))
    command = [str(capability["toolchain"]["make"]), "-C", str(root / "ebpf"), "all"]
    completed = subprocess.run(command, text=True, capture_output=True, check=False, timeout=timeout)
    if completed.returncode:
        raise RuntimeError("eBPF 构建失败：" + (completed.stderr or completed.stdout).strip())
    refreshed = ebpf_capabilities(root)
    if (
        not Path(refreshed["collector"]["binary"]).is_file()
        or not Path(refreshed["guard"]["binary"]).is_file()
        or not Path(refreshed["tls"]["binary"]).is_file()
    ):
        raise RuntimeError("eBPF 构建命令成功，但预期二进制不存在")
    return {"command": command, "stdout": completed.stdout, "stderr": completed.stderr, "capabilities": refreshed}


def _wait_for_target_hold(
    process: subprocess.Popen[str], lifecycle_path: Path, deadline: float,
) -> dict[str, Any] | None:
    """等待加载器把尚未 exec 的子进程置于屏障；进程提前退出则返回 None。"""
    while time.monotonic() < deadline:
        try:
            value = json.loads(lifecycle_path.read_text(encoding="utf-8"))
            if isinstance(value, dict):
                state = str(value.get("state") or "")
                if state == "TARGET_HELD" and int(value.get("child_pid") or 0) > 0:
                    return value
                if state in {"TARGET_RELEASED", "COMPLETED"}:
                    raise RuntimeError("eBPF 加载器绕过启动屏障释放了目标")
        except (OSError, json.JSONDecodeError, ValueError):
            pass
        if process.poll() is not None:
            return None
        time.sleep(0.02)
    raise TimeoutError("等待 eBPF 目标进入启动屏障超时")


_EBPF_INCOMPLETE_COUNTERS = (
    "lost_events",
    "unmatched_exit",
    "path_faults",
    "argument_faults",
    "map_update_failures",
    "tracking_failures",
)


def _validate_ebpf_stats(stats: dict[str, Any]) -> bool:
    """严格校验采集统计，不信任单个 complete 布尔值。"""
    counter_failure = False
    for name in _EBPF_INCOMPLETE_COUNTERS:
        try:
            counter_failure = counter_failure or int(stats.get(name) or 0) > 0
        except (TypeError, ValueError):
            counter_failure = True
    if counter_failure:
        stats["complete"] = False
    try:
        accounting_complete = (
            int(stats["entered"])
            == int(stats["events"]) + int(stats.get("lost_events") or 0)
            and int(stats["events"]) == int(stats["consumed_events"])
        )
    except (KeyError, TypeError, ValueError):
        accounting_complete = False
    if not accounting_complete:
        stats["complete"] = False
    return bool(
        stats.get("schema_version") == "tracechain-ebpf-stats-1.0"
        and stats.get("lifecycle_state") == "COMPLETED"
        and stats.get("complete") is True
        and not counter_failure
        and accounting_complete
    )


def collect_ebpf(
    command: list[str], run_dir: Path, timeout: int,
    working_directory: Path | None = None, environment: dict[str, str] | None = None,
    profile: str = "focused",
    before_target_release: Callable[[int], Any] | None = None,
) -> dict[str, Any]:
    capability = ebpf_capabilities()
    if not capability["collector"]["available"]:
        raise RuntimeError("eBPF 采集后端当前不可用：" + "；".join(capability["collector"]["reasons"]))
    raw = run_dir.absolute() / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    stats_path = raw / "ebpf-stats.json"
    lifecycle_path = raw / "ebpf-lifecycle.json"
    loader = str(capability["collector"]["binary"])
    loader_command = [
        loader, "--raw", str(raw), "--stats", str(stats_path),
        "--lifecycle", str(lifecycle_path),
        "--profile", "agent" if profile == "agent" else "fd",
    ]
    release_read = release_write = -1
    if before_target_release is not None:
        release_read, release_write = os.pipe()
        loader_command.extend(("--release-fd", str(release_read)))
    loader_command.extend(("--", *command))
    child_environment = None
    if environment is not None:
        child_environment = os.environ.copy()
        child_environment.update(environment)
    started = time.perf_counter()
    popen_options: dict[str, Any] = {
        "cwd": (working_directory or run_dir).resolve(), "env": child_environment,
        "text": True, "stdout": subprocess.PIPE, "stderr": subprocess.PIPE,
        "close_fds": True, "start_new_session": True,
    }
    if release_read >= 0:
        popen_options["pass_fds"] = (release_read,)
    try:
        process = subprocess.Popen(loader_command, **popen_options)
    except Exception:
        if release_write >= 0:
            os.close(release_write)
            release_write = -1
        raise
    finally:
        if release_read >= 0:
            os.close(release_read)
    timed_out = False
    barrier: dict[str, Any] = {
        "requested": before_target_release is not None,
        "held": False, "child_pid": None, "callback_completed": False,
        "target_released": False,
    }
    callback_result: Any = None
    callback_error: str | None = None
    deadline = time.monotonic() + timeout
    if before_target_release is not None:
        try:
            held = _wait_for_target_hold(process, lifecycle_path, deadline)
            if held is not None:
                child_pid = int(held["child_pid"])
                barrier.update({"held": True, "child_pid": child_pid})
                callback_result = before_target_release(child_pid)
                barrier["callback_completed"] = True
                if os.write(release_write, b"R") != 1:
                    raise OSError("启动屏障释放令牌未完整写入")
        except Exception as exc:
            callback_error = str(exc)
        finally:
            if release_write >= 0:
                os.close(release_write)
                release_write = -1
    try:
        stdout, stderr = process.communicate(timeout=max(0.1, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (OSError, ProcessLookupError):
            process.kill()
        stdout, stderr = process.communicate()
    returncode = None if timed_out else process.returncode
    end_reason = "timeout" if timed_out else (
        "normal_exit" if returncode == 0 else "program_or_collector_failed"
    )
    elapsed = round((time.perf_counter() - started) * 1000, 3)
    stats: dict[str, Any] = {}
    stats_valid = False
    try:
        stats = json.loads(stats_path.read_text(encoding="utf-8"))
        stats_valid = isinstance(stats, dict) and _validate_ebpf_stats(stats)
    except (OSError, json.JSONDecodeError):
        stats = {"complete": False, "error": "缺少或损坏的 eBPF 统计文件"}
    lifecycle: dict[str, Any] = {}
    try:
        value = json.loads(lifecycle_path.read_text(encoding="utf-8"))
        if isinstance(value, dict):
            lifecycle = value
    except (OSError, json.JSONDecodeError):
        pass
    lifecycle_state = str(lifecycle.get("state") or "NOT_CREATED")
    target_released = lifecycle_state in {"TARGET_RELEASED", "COMPLETED"} or stats_valid
    barrier["target_released"] = target_released
    collector_failure = not stats_valid
    return {
        "collector_command": loader_command,
        "returncode": returncode,
        "stdout": stdout or "",
        "stderr": stderr or "",
        "end_reason": end_reason,
        "collector_ms": elapsed,
        "ebpf": stats,
        "ebpf_lifecycle": lifecycle,
        "collector_failure": collector_failure,
        "safe_to_retry": collector_failure and not target_released,
        "target_released": target_released,
        "release_barrier": barrier,
        "release_callback_result": callback_result,
        "release_callback_error": callback_error,
    }


def compile_kernel_guard_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """把现有策略编译成BPF map所需的设备号/inode身份，不使用路径字符串判定。"""
    from .guard import guard_policy_scope

    scope = guard_policy_scope(policy)
    targets: dict[tuple[int, int], dict[str, Any]] = {}
    resources: dict[tuple[int, int], dict[str, Any]] = {}
    pairs: list[dict[str, Any]] = []
    for rule in scope["rules"]:
        target_stat = Path(rule["target"]).stat()
        resource_stat = Path(rule["resource"]).stat()
        target_key = (_device_identity(target_stat.st_dev), int(target_stat.st_ino))
        resource_key = (_device_identity(resource_stat.st_dev), int(resource_stat.st_ino))
        targets[target_key] = {"dev": target_key[0], "ino": target_key[1], "path": rule["target"]}
        resources[resource_key] = {"dev": resource_key[0], "ino": resource_key[1], "path": rule["resource"]}
        pairs.append({
            "rule_id": rule["rule_id"], "target_dev": target_key[0], "target_ino": target_key[1],
            "resource_dev": resource_key[0], "resource_ino": resource_key[1],
        })
    target_rows = sorted(targets.values(), key=lambda item: (int(item["dev"]), int(item["ino"])))
    resource_rows = sorted(resources.values(), key=lambda item: (int(item["dev"]), int(item["ino"])))
    if len(resource_rows) > 64:
        raise ValueError("内核增量索引最多支持64个受保护资源")
    resource_slots: dict[tuple[int, int], int] = {}
    for slot, resource in enumerate(resource_rows):
        resource["slot"] = slot
        resource_slots[(int(resource["dev"]), int(resource["ino"]))] = slot
    for pair in pairs:
        pair["resource_slot"] = resource_slots[(int(pair["resource_dev"]), int(pair["resource_ino"]))]
    return {
        "schema_version": "tracechain-kernel-guard-policy-1.0",
        "policy_id": scope["policy_id"], "targets": target_rows,
        "resources": resource_rows, "pairs": pairs,
    }


def write_kernel_guard_policy_map(compiled: dict[str, Any], path: Path) -> Path:
    """写入极小、无第三方JSON解析依赖的只读map装载格式。"""
    lines = ["# TraceChain-FD kernel guard map v1"]
    for target in compiled.get("targets", []):
        lines.append(f"T {int(target['dev'])} {int(target['ino'])} 0 0")
    for resource in compiled.get("resources", []):
        slot = int(resource["slot"])
        if not 0 <= slot < 64:
            raise ValueError("内核增量索引资源槽位必须在0到63之间")
        lines.append(f"R {int(resource['dev'])} {int(resource['ino'])} {slot} 0")
    for pair in compiled.get("pairs", []):
        lines.append(
            f"P {int(pair['target_dev'])} {int(pair['target_ino'])} "
            f"{int(pair['resource_dev'])} {int(pair['resource_ino'])}"
        )
    if len(lines) == 1:
        raise ValueError("内核门禁策略没有可装载的拒绝对")
    destination = path.resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text("\n".join(lines) + "\n", encoding="ascii")
    return destination


def run_kernel_guard(
    command: list[str], policy: dict[str, Any], run_dir: Path, mode: str,
    timeout: int = 60, max_fds: int = 256, working_directory: Path | None = None,
    environment: dict[str, str] | None = None,
) -> dict[str, Any]:
    if mode not in {"audit", "enforce"}:
        raise ValueError("内核门禁模式必须为 audit 或 enforce")
    if not 1 <= max_fds <= 256:
        raise ValueError("内核门禁 max_fds 必须在 1 到 256 之间")
    capability = ebpf_capabilities()
    if not capability["guard"]["available"]:
        raise RuntimeError("BPF LSM 门禁当前不可用：" + "；".join(capability["guard"]["reasons"]))
    output = run_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    compiled = compile_kernel_guard_policy(policy)
    policy_json = output / "kernel-guard-policy.json"
    policy_json.write_text(json.dumps(compiled, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    map_path = write_kernel_guard_policy_map(compiled, output / "kernel-guard-policy.map")
    audit_path = output / "kernel-guard-audit.jsonl"
    loader_command = [
        str(capability["guard"]["binary"]), "--policy-map", str(map_path),
        "--audit", str(audit_path), "--mode", mode, "--max-fds", str(max_fds),
        "--", *command,
    ]
    child_environment = None
    if environment is not None:
        child_environment = os.environ.copy()
        child_environment.update(environment)
    started = time.perf_counter()
    try:
        completed = subprocess.run(
            loader_command, cwd=(working_directory or output).resolve(), env=child_environment,
            text=True, capture_output=True, check=False, timeout=timeout, close_fds=True,
        )
        end_reason = "normal_exit" if completed.returncode == 0 else "program_or_guard_failed"
    except subprocess.TimeoutExpired as exc:
        completed = exc
        end_reason = "timeout"
    audit = read_kernel_guard_audit(audit_path)
    return {
        "schema_version": "tracechain-kernel-guard-run-1.0", "mode": mode,
        "mechanism": "bpf_lsm_incremental_sensitive_fd_index_with_bounded_scan_fallback",
        "command": loader_command, "returncode": getattr(completed, "returncode", None),
        "stdout": getattr(completed, "stdout", "") or "",
        "stderr": getattr(completed, "stderr", "") or "", "end_reason": end_reason,
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
        "max_fds": max_fds, "policy": compiled, "audit": audit,
        "capabilities": capability,
    }


def read_kernel_guard_audit(path: Path) -> dict[str, Any]:
    events: list[dict[str, Any]] = []
    errors: list[str] = []
    if not path.is_file():
        errors.append(f"内核门禁审计不存在：{path}")
    else:
        for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            try:
                row = json.loads(line)
                if not isinstance(row, dict):
                    raise ValueError("记录不是对象")
                events.append(row)
            except (json.JSONDecodeError, ValueError) as exc:
                errors.append(f"第 {number} 行无效：{exc}")
    outcomes = Counter(str(item.get("outcome") or "unknown") for item in events)
    boundary_events = [item for item in events if item.get("event") == "exec_boundary"]
    decision_paths = Counter(str(item.get("decision_path") or "legacy_unknown") for item in boundary_events)
    coverage_reasons = Counter(str(item.get("coverage_reason") or "legacy_unknown") for item in boundary_events)
    status_events = [item for item in events if item.get("event") == "collector_status"]
    lost = sum(int(item.get("lost_events") or 0) for item in status_events)
    runtime_stats = {
        name: sum(int(item.get(name) or 0) for item in status_events)
        for name in (
            "fd_state_updates", "fd_state_deletes", "resource_count_creates",
            "resource_count_deletes", "map_update_failures", "tracking_failures",
            "witness_fallbacks", "ancestry_recoveries", "exit_cleanups",
        )
    }
    incomplete = outcomes.get("incomplete", 0)
    return {
        "schema_version": "tracechain-kernel-guard-audit-1.0", "path": str(path.resolve()),
        "event_count": len(events), "counts": dict(outcomes), "blocked_count": outcomes.get("blocked", 0),
        "would_block_count": outcomes.get("would_block", 0), "lost_events": lost,
        "incomplete_count": incomplete,
        "decision_paths": dict(decision_paths), "coverage_reasons": dict(coverage_reasons),
        "runtime_stats": runtime_stats,
        "incremental_index_hits": decision_paths.get("incremental_index", 0),
        "bounded_scan_hits": decision_paths.get("bounded_scan", 0),
        "coverage_fallbacks": sum(
            count for reason, count in coverage_reasons.items()
            if reason not in {"complete", "legacy_unknown"}
        ),
        "complete": bool(events) and not errors and lost == 0 and incomplete == 0, "errors": errors,
    }


def write_kernel_guard_report(result: dict[str, Any], destination: Path) -> None:
    audit = result.get("audit") if isinstance(result.get("audit"), dict) else {}
    status = str(result.get("status") or "UNKNOWN")
    rows = "".join(
        f"<tr><th>{escape(str(label))}</th><td>{escape(str(value))}</td></tr>"
        for label, value in (
            ("运行模式", result.get("mode")), ("门禁结论", status),
            ("完整审计", audit.get("complete")), ("实际阻断", audit.get("blocked_count", 0)),
            ("仅审计命中", audit.get("would_block_count", 0)), ("丢失事件", audit.get("lost_events", 0)),
            ("不完整扫描", audit.get("incomplete_count", 0)),
            ("增量索引命中", audit.get("incremental_index_hits", 0)),
            ("有界扫描命中", audit.get("bounded_scan_hits", 0)),
            ("覆盖降级次数", audit.get("coverage_fallbacks", 0)),
            ("索引更新/回收", f"{(audit.get('runtime_stats') or {}).get('fd_state_updates', 0)} / {(audit.get('runtime_stats') or {}).get('fd_state_deletes', 0)}"),
            ("Map写入失败", (audit.get("runtime_stats") or {}).get("map_update_failures", 0)),
            ("跟踪注册失败", (audit.get("runtime_stats") or {}).get("tracking_failures", 0)),
            ("祖先链恢复", (audit.get("runtime_stats") or {}).get("ancestry_recoveries", 0)),
            ("退出回收", (audit.get("runtime_stats") or {}).get("exit_cleanups", 0)),
            ("程序退出码", result.get("returncode")), ("功能状态", result.get("function_status")),
            ("扫描上限", result.get("max_fds")), ("耗时毫秒", result.get("elapsed_ms")),
        )
    )
    destination.write_text(f"""<!doctype html><html lang='zh-CN'><meta charset='utf-8'>
<title>TraceChain-FD 内核执行门禁</title><style>
:root{{--bg:#050b13;--panel:#0b2230;--line:#24516a;--cyan:#41eed0;--red:#ff6d82;--gold:#ffc66d}}
*{{box-sizing:border-box}}body{{margin:0;background:radial-gradient(circle at 10% 0,#17445d,transparent 40%),var(--bg);color:#e9fbff;font:15px/1.65 system-ui,"Microsoft YaHei"}}main{{max-width:980px;margin:auto;padding:48px 24px}}h1{{font-size:38px;margin:.2em 0}}.eyebrow{{color:var(--cyan);letter-spacing:.16em}}.status{{display:inline-block;color:{'var(--cyan)' if status == 'PASS' else 'var(--red)'};border:1px solid currentColor;border-radius:99px;padding:7px 13px}}section{{margin-top:24px;padding:22px;border:1px solid var(--line);border-radius:16px;background:linear-gradient(145deg,#0d2a3be8,#071722ee)}}table{{width:100%;border-collapse:collapse}}th,td{{padding:10px 12px;border-bottom:1px solid #173d50;text-align:left}}th{{width:180px;color:#89acba}}code{{color:var(--gold)}}
</style><main><p class='eyebrow'>TRACECHAIN-FD / BPF LSM EXEC GATE</p><h1>内核执行边界门禁报告</h1><p class='status'>{escape(status)}</p>
<section><h2>真实运行摘要</h2><table>{rows}</table></section>
<section><h2>作用机制</h2><p>门禁附加到 <code>bprm_check_security</code>。内核数据面在 open、dup、close、fcntl、ioctl 与 SCM_RIGHTS 接收后增量维护“进程—资源—暴露入口”索引；覆盖状态完整时，exec 边界按目标策略位图直接判定。audit 只记录；enforce 返回 <code>-EACCES</code> 拒绝不安全 exec。它覆盖静态程序与直接 syscall，但不会在 BPF 中修改或关闭 FD。</p></section>
<section><h2>安全边界</h2><p>共享 files_struct、多线程并发、截断或复杂 SCM 控制消息、io_uring、未建模 ioctl 等情况会撤销快速路径资格，并回退到最多 {escape(str(result.get('max_fds', 256)))} 个槽位的保守扫描。扫描仍不完整时 enforce 拒绝、audit 标记不完整；ring buffer 丢失、策略 map 缺失或审计损坏同样不能默认安全。</p></section>
</main></html>""", encoding="utf-8")
