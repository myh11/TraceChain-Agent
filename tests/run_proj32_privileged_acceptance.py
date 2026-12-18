#!/usr/bin/env python3
"""一条命令串行执行 proj32 全部特权 eBPF/TLS/原子/性能硬验收。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import html
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from typing import Any
import uuid

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from tracechain_fd.ebpf import ebpf_capabilities
from tracechain_agent.real_agent import live_agent_preflight


MONITORING_STAGES = (
    ("equivalence", "tests/run_agent_ebpf_equivalence.py", "tracechain-agent-ebpf-equivalence-1.0"),
    ("tls", "tests/run_tls_uprobe_validation.py", "tracechain-tls-uprobe-validation-1.0"),
    ("atomic", "tests/run_agent_atomic_acceptance.py", "tracechain-agent-atomic-acceptance-1.0"),
    ("overhead", "tests/run_agent_ebpf_overhead.py", "tracechain-agent-ebpf-overhead-1.0"),
)
COMPETITION_STAGES = (
    ("equivalence", "tests/run_agent_ebpf_equivalence.py", "tracechain-agent-ebpf-equivalence-1.0"),
    ("tls", "tests/run_tls_uprobe_validation.py", "tracechain-tls-uprobe-validation-1.0"),
    ("atomic", "tests/run_agent_atomic_acceptance.py", "tracechain-agent-atomic-acceptance-1.0"),
    ("real_agent", "tests/run_real_agent_acceptance.py", "tracechain-real-agent-acceptance-1.0"),
    ("performance_matrix", "tests/run_agent_performance_matrix.py", "tracechain-agent-performance-matrix-1.0"),
)
FULL_STAGES = (
    ("kernel", "tests/run_ebpf_kernel_validation.py", "ebpf-kernel-validation-1.0"),
    *COMPETITION_STAGES,
)


def file_sha256(path: Path) -> str | None:
    try:
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def verify_source_manifest(manifest_path: Path) -> tuple[bool, int, list[str]]:
    root = manifest_path.parent.resolve()
    errors: list[str] = []
    count = 0
    try:
        lines = manifest_path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return False, 0, [str(exc)]
    for number, line in enumerate(lines, 1):
        digest, separator, relative = line.partition("  ")
        if not separator or len(digest) != 64 or not relative:
            errors.append(f"第 {number} 行格式无效")
            continue
        target = (root / relative).resolve()
        try:
            target.relative_to(root)
        except ValueError:
            errors.append(f"路径越界：{relative}")
            continue
        actual = file_sha256(target)
        if actual is None:
            errors.append(f"文件缺失：{relative}")
        elif actual != digest.lower():
            errors.append(f"摘要不匹配：{relative}")
        count += 1
    if count == 0:
        errors.append("源码清单没有有效条目")
    return not errors, count, errors[:16]


def runtime_attestation(
    capability: dict[str, Any], *,
    boot_id_path: Path = Path("/proc/sys/kernel/random/boot_id"),
    manifest_path: Path = PROJECT / "SHA256SUMS.txt",
) -> dict[str, Any]:
    """绑定当前内核启动、BTF、源码清单与实际加载器，避免跨环境拼接证据。"""
    kernel = capability.get("kernel") if isinstance(capability.get("kernel"), dict) else {}
    try:
        boot_id = boot_id_path.read_text(encoding="ascii").strip()
        uuid.UUID(boot_id)
    except (OSError, ValueError, AttributeError):
        boot_id = None
    btf_path = Path(str(kernel.get("btf_path") or "/sys/kernel/btf/vmlinux"))
    manifest_valid, manifest_entries, manifest_errors = verify_source_manifest(manifest_path)
    binaries: dict[str, dict[str, str | None]] = {}
    for name in ("collector", "guard", "tls"):
        section = capability.get(name) if isinstance(capability.get(name), dict) else {}
        binary = Path(str(section.get("binary") or ""))
        binaries[name] = {
            "path": str(binary),
            "sha256": file_sha256(binary) if binary.is_file() else None,
        }
    value = {
        "schema_version": "tracechain-runtime-attestation-1.0",
        "boot_id": boot_id,
        "kernel_release": str(kernel.get("release") or ""),
        "machine": str(kernel.get("machine") or ""),
        "btf_path": str(btf_path),
        "btf_sha256": file_sha256(btf_path) if kernel.get("btf") is True else None,
        "source_manifest_path": str(manifest_path),
        "source_manifest_sha256": file_sha256(manifest_path),
        "source_manifest_valid": manifest_valid,
        "source_manifest_entries": manifest_entries,
        "source_manifest_errors": manifest_errors,
        "binaries": binaries,
    }
    value["complete"] = bool(
        value["boot_id"]
        and value["kernel_release"]
        and value["machine"]
        and isinstance(value["btf_sha256"], str) and len(value["btf_sha256"]) == 64
        and isinstance(value["source_manifest_sha256"], str)
        and len(value["source_manifest_sha256"]) == 64
        and value["source_manifest_valid"] is True
        and all(
            isinstance(item.get("sha256"), str) and len(str(item["sha256"])) == 64
            for item in binaries.values()
        )
    )
    return value


def attestation_continuity(
    expected: dict[str, Any], current: dict[str, Any], *, include_binaries: bool,
) -> dict[str, bool]:
    """证明阶段未跨内核启动、BTF或源码；首阶段重建后再锁定加载器摘要。"""
    checks = {
        "attestation_complete": expected.get("complete") is True and current.get("complete") is True,
        "same_boot_id": bool(expected.get("boot_id")) and expected.get("boot_id") == current.get("boot_id"),
        "same_kernel_release": bool(expected.get("kernel_release")) and expected.get("kernel_release") == current.get("kernel_release"),
        "same_machine": bool(expected.get("machine")) and expected.get("machine") == current.get("machine"),
        "same_btf": bool(expected.get("btf_sha256")) and expected.get("btf_sha256") == current.get("btf_sha256"),
        "same_source_manifest": bool(expected.get("source_manifest_sha256")) and expected.get("source_manifest_sha256") == current.get("source_manifest_sha256"),
    }
    if include_binaries:
        checks["same_loader_binaries"] = (
            expected.get("binaries") == current.get("binaries")
        )
    return checks


def write_json(path: Path, value: object) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def read_object(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"不是 JSON 对象：{path}")
    return value


def preflight(
    capability: dict[str, Any], attestation: dict[str, Any] | None = None,
    *, require_guard: bool = True,
) -> tuple[dict[str, bool], list[str]]:
    kernel = capability.get("kernel") if isinstance(capability.get("kernel"), dict) else {}
    collector = capability.get("collector") if isinstance(capability.get("collector"), dict) else {}
    guard = capability.get("guard") if isinstance(capability.get("guard"), dict) else {}
    tls = capability.get("tls") if isinstance(capability.get("tls"), dict) else {}
    checks = {
        "linux_runtime": platform.system() == "Linux",
        "kernel_5_15_or_newer": kernel.get("version_supported") is True,
        "x86_64_abi": kernel.get("architecture_supported") is True,
        "kernel_btf": kernel.get("btf") is True,
        "bpffs": kernel.get("bpffs") is True,
        "collector_runtime_available": collector.get("available") is True,
        "tls_uprobe_runtime_available": tls.get("available") is True,
        "runtime_attestation_complete": bool(attestation and attestation.get("complete") is True),
    }
    if require_guard:
        checks.update({
            "bpf_lsm_runtime_available": guard.get("available") is True,
            "bpf_lsm_active": "bpf" in (
                kernel.get("lsm") if isinstance(kernel.get("lsm"), list) else []
            ),
        })
    blockers: list[str] = []
    if not checks["linux_runtime"]:
        blockers.append("必须在真实 Linux/WSL2 Linux 运行")
    if not checks["kernel_5_15_or_newer"]:
        blockers.append("赛题运行环境要求 Linux Kernel 5.15 或更高版本")
    if not checks["x86_64_abi"]:
        blockers.append("当前 eBPF 加载器和用户态消息 ABI 仅完成 x86-64 验收")
    if not checks["runtime_attestation_complete"]:
        blockers.append("无法完整绑定 boot_id、BTF、源码清单和三个 eBPF 加载器摘要")
    for section in ((collector, tls, guard) if require_guard else (collector, tls)):
        reasons = section.get("reasons") if isinstance(section.get("reasons"), list) else []
        blockers.extend(str(item) for item in reasons)
    if require_guard and not checks["bpf_lsm_active"]:
        blockers.append("最终主动防护验收要求启动 LSM 列表包含 bpf")
    return checks, list(dict.fromkeys(blockers))


def stage_command(
    name: str, script: str, destination: Path, repeat: int, *,
    provider: str = "codex", executable: str | None = None,
    consent_live_agent: bool = False,
) -> list[str]:
    command = [sys.executable, str(PROJECT / script)]
    if name in {"overhead", "performance_matrix"}:
        command.extend(("--repeat", str(repeat)))
    if name == "real_agent":
        command.extend(("--provider", provider))
        if executable:
            command.extend(("--executable", executable))
        if consent_live_agent:
            command.append("--consent-live-agent")
    command.extend(("--out", str(destination)))
    return command


def evidence_link(
    *, acceptance_id: str, index: int, name: str,
    summary_sha256: str | None, previous_sha256: str | None,
) -> dict[str, Any]:
    """把阶段摘要与前一阶段绑定，防止从其他运行复制独立 PASS。"""
    payload = {
        "acceptance_id": acceptance_id, "index": index, "stage": name,
        "summary_sha256": summary_sha256, "previous_sha256": previous_sha256,
    }
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {**payload, "link_sha256": hashlib.sha256(encoded).hexdigest()}


def verify_evidence_chain(stages: list[dict[str, Any]], acceptance_id: str) -> bool:
    previous: str | None = None
    for index, stage in enumerate(stages, 1):
        link = stage.get("evidence_link") if isinstance(stage.get("evidence_link"), dict) else {}
        expected = evidence_link(
            acceptance_id=acceptance_id, index=index, name=str(stage.get("name") or ""),
            summary_sha256=stage.get("summary_sha256"), previous_sha256=previous,
        )
        if link != expected:
            return False
        summary_path = stage.get("summary_path")
        if summary_path:
            path = Path(str(summary_path))
            if not path.is_file() or file_sha256(path) != stage.get("summary_sha256"):
                return False
        previous = expected["link_sha256"]
    return True


def validate_stage(
    name: str, expected_schema: str, returncode: int,
    stage_summary: dict[str, Any], summary_path: Path,
) -> dict[str, Any]:
    checks = {
        "exit_zero": returncode == 0,
        "schema_valid": stage_summary.get("schema_version") == expected_schema,
        "status_pass": stage_summary.get("status") == "PASS",
        "summary_present": summary_path.is_file(),
    }
    if name == "equivalence":
        metrics = stage_summary.get("metrics") if isinstance(stage_summary.get("metrics"), dict) else {}
        checks.update({
            "workloads_executed": stage_summary.get("workloads_executed") is True,
            "semantic_equivalence_100": float(metrics.get("semantic_equivalence_rate") or 0.0) == 100.0,
            "zero_lost_events": int(metrics.get("ebpf_lost_events") or 0) == 0,
        })
    elif name == "tls":
        runtime = stage_summary.get("runtime") if isinstance(stage_summary.get("runtime"), dict) else {}
        checks["runtime_verified"] = runtime.get("passed") is True
    elif name == "atomic":
        monitor = stage_summary.get("monitor") if isinstance(stage_summary.get("monitor"), dict) else {}
        checks.update({
            "target_released": monitor.get("target_released") is True,
            "monitor_complete": monitor.get("complete") is True,
        })
    elif name == "overhead":
        metrics = stage_summary.get("metrics") if isinstance(stage_summary.get("metrics"), dict) else {}
        checks.update({
            "overhead_at_most_5": float(metrics.get("median_overhead_percent") or 100.0) <= 5.0,
            "zero_lost_events": int(metrics.get("lost_events") or 0) == 0,
            "samples_present": len(stage_summary.get("samples") or []) >= 7,
        })
    elif name == "real_agent":
        stage_checks = stage_summary.get("checks") if isinstance(stage_summary.get("checks"), dict) else {}
        checks.update({
            "live_agent_started": stage_summary.get("live_agent_started") is True,
            "all_real_agent_checks_pass": bool(stage_checks) and all(value is True for value in stage_checks.values()),
        })
    elif name == "performance_matrix":
        metrics = stage_summary.get("metrics") if isinstance(stage_summary.get("metrics"), dict) else {}
        overheads = stage_summary.get("paired_target_runtime_overhead_percent") if isinstance(stage_summary.get("paired_target_runtime_overhead_percent"), dict) else {}
        ebpf_overhead = overheads.get("ebpf") if isinstance(overheads.get("ebpf"), dict) else {}
        checks.update({
            "all_samples_present": int(metrics.get("valid_samples") or 0) == int(metrics.get("expected_samples") or -1),
            "at_least_15_per_mode": int(stage_summary.get("required_samples_per_mode") or 0) >= 15,
            "zero_lost_events": int(metrics.get("lost_events") or 0) == 0,
            "ebpf_overhead_at_most_5": float(ebpf_overhead.get("median") or 100.0) <= 5.0,
        })
    elif name == "kernel":
        stage_checks = stage_summary.get("checks") if isinstance(stage_summary.get("checks"), dict) else {}
        checks["all_kernel_checks_pass"] = bool(stage_checks) and all(value is True for value in stage_checks.values())
    digest = hashlib.sha256(summary_path.read_bytes()).hexdigest() if summary_path.is_file() else None
    return {
        "name": name, "passed": all(checks.values()), "checks": checks,
        "returncode": returncode, "status": stage_summary.get("status"),
        "summary_path": str(summary_path), "summary_sha256": digest,
    }


def write_report(summary: dict[str, Any], destination: Path) -> None:
    rows = "".join(
        "<tr><td>" + html.escape(str(stage.get("name"))) + "</td><td class='"
        + ("ok" if stage.get("passed") else "bad") + "'>"
        + ("通过" if stage.get("passed") else "未通过") + "</td><td>"
        + html.escape(str(stage.get("status") or "未执行")) + "</td><td>"
        + html.escape(str(stage.get("returncode"))) + "</td></tr>"
        for stage in summary.get("stages", []) if isinstance(stage, dict)
    )
    destination.write_text(f"""<!doctype html><html lang='zh-CN'><meta charset='utf-8'>
<title>TraceChain-Agent proj32 特权总验收</title><style>
body{{margin:0;background:#050d15;color:#eaffff;font:15px/1.65 system-ui,"Microsoft YaHei"}}main{{max-width:1040px;margin:auto;padding:46px 24px}}section{{padding:20px;border:1px solid #24536b;border-radius:16px;background:#0a2130}}h1{{font-size:38px}}table{{width:100%;border-collapse:collapse}}th,td{{padding:10px;border-bottom:1px solid #173e51;text-align:left}}.ok{{color:#4debc4}}.bad{{color:#ff6b80}}pre{{white-space:pre-wrap;word-break:break-word}}
</style><main><p>TRACECHAIN-AGENT / PROJ32 PRIVILEGED RELEASE GATE</p><h1>特权 Linux 一键总验收</h1><h2>{html.escape(str(summary.get('status')))}</h2>
<p>competition 模式连续执行 eBPF/strace 等价、TLS uprobe、双探针原子启动、真实 Agent 和四组性能矩阵，并用同一 acceptance_id 与摘要哈希链防止拼接；full 模式额外验收 BPF LSM。任一阶段失败立即停止。</p><section><table><thead><tr><th>阶段</th><th>门禁</th><th>状态</th><th>退出码</th></tr></thead><tbody>{rows or '<tr><td colspan="4">前置能力不足，未执行任何阶段</td></tr>'}</tbody></table><pre>{html.escape(json.dumps(summary.get('blockers', []), ensure_ascii=False, indent=2))}</pre></section></main></html>""", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("runs/proj32-privileged-acceptance"))
    parser.add_argument("--repeat", type=int, default=30, help="性能门禁配对轮数，至少 7")
    parser.add_argument("--stage-timeout", type=int, default=1800)
    parser.add_argument(
        "--profile", choices=("monitoring", "competition", "full"), default="monitoring",
        help="monitoring=旧版四项门禁；competition=真实Agent与四组性能连续门禁；full=competition再加BPF LSM",
    )
    parser.add_argument("--real-agent-provider", choices=("codex", "claude"), default="codex")
    parser.add_argument("--real-agent-executable")
    parser.add_argument("--consent-live-agent", action="store_true", help="明确同意总验收发起真实模型调用")
    args = parser.parse_args()
    minimum_repeat = 15 if args.profile in {"competition", "full"} else 7
    if args.repeat < minimum_repeat or args.stage_timeout < 60:
        print(f"当前 profile 的 repeat 至少为 {minimum_repeat}，stage-timeout 至少为 60 秒", file=sys.stderr)
        return 2
    output = args.out.resolve()
    if output.exists() and any(output.iterdir()):
        print(f"特权总验收拒绝复用非空目录：{output}", file=sys.stderr)
        return 2
    output.mkdir(parents=True, exist_ok=True)
    capability = ebpf_capabilities(PROJECT)
    initial_attestation = runtime_attestation(capability)
    require_guard = args.profile == "full"
    acceptance_id = "proj32-" + uuid.uuid4().hex
    checks, blockers = preflight(
        capability, initial_attestation, require_guard=require_guard,
    )
    if args.profile in {"competition", "full"}:
        agent_checks, agent_blockers, _ = live_agent_preflight(
            provider=args.real_agent_provider,
            executable=args.real_agent_executable,
            workspace=output,
            consent_live_agent=args.consent_live_agent,
        )
        checks.update({f"real_agent_{name}": value for name, value in agent_checks.items()})
        checks.update({
            "performance_strace_available": shutil.which("strace") is not None,
            "performance_gnu_time_available": shutil.which("time") is not None,
        })
        blockers.extend(agent_blockers)
        if not checks["performance_strace_available"]:
            blockers.append("四组性能实验缺少 strace")
        if not checks["performance_gnu_time_available"]:
            blockers.append("四组性能实验缺少 GNU time")
        blockers = list(dict.fromkeys(blockers))
    summary: dict[str, Any] = {
        "schema_version": "tracechain-agent-proj32-privileged-acceptance-1.0",
        "acceptance_id": acceptance_id,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "started_monotonic_ns": __import__("time").monotonic_ns(),
        "platform": platform.platform(), "status": "PRECHECK",
        "profile": args.profile,
        "preflight_checks": checks, "capabilities": capability,
        "initial_attestation": initial_attestation,
        "stages": [], "stopped_after": None, "blockers": blockers,
    }
    summary_path = output / "summary.json"
    report_path = output / "report.html"
    if not all(checks.values()):
        summary["status"] = "BLOCKED_PREREQUISITE"
        summary["evidence_chain_valid"] = True
        summary["evidence_chain_head"] = None
        summary["finished_monotonic_ns"] = __import__("time").monotonic_ns()
        write_json(summary_path, summary); write_report(summary, report_path)
        print("proj32 特权总验收=BLOCKED_PREREQUISITE；未执行任何工作负载")
        return 77
    summary["blockers"] = []
    reference_attestation = initial_attestation
    stages = FULL_STAGES if require_guard else (COMPETITION_STAGES if args.profile == "competition" else MONITORING_STAGES)
    previous_link_sha256: str | None = None
    for stage_index, (name, script, expected_schema) in enumerate(stages, 1):
        stage_dir = output / name
        stage_dir.mkdir(parents=True, exist_ok=True)
        command = stage_command(
            name, script, stage_dir, args.repeat,
            provider=args.real_agent_provider, executable=args.real_agent_executable,
            consent_live_agent=args.consent_live_agent,
        )
        try:
            completed = subprocess.run(
                command, cwd=PROJECT, text=True, capture_output=True,
                check=False, timeout=args.stage_timeout,
            )
            stage_summary_path = stage_dir / "summary.json"
            stage_summary = read_object(stage_summary_path) if stage_summary_path.is_file() else {}
            stage = validate_stage(name, expected_schema, completed.returncode, stage_summary, stage_summary_path)
            current_attestation = runtime_attestation(ebpf_capabilities(PROJECT))
            continuity = attestation_continuity(
                reference_attestation, current_attestation,
                include_binaries=name != "kernel",
            )
            stage["continuity_checks"] = continuity
            stage["passed"] = bool(stage["passed"] and all(continuity.values()))
            stage["attestation_after"] = current_attestation
            if name == "kernel" and all(continuity.values()):
                reference_attestation = current_attestation
            stage.update({
                "command": command, "stdout": completed.stdout[-4000:],
                "stderr": completed.stderr[-4000:],
            })
        except (OSError, ValueError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
            stage = {
                "name": name, "passed": False, "checks": {}, "returncode": None,
                "status": "DRIVER_ERROR", "command": command, "error": str(exc),
            }
        stage["evidence_link"] = evidence_link(
            acceptance_id=acceptance_id, index=stage_index, name=name,
            summary_sha256=stage.get("summary_sha256"), previous_sha256=previous_link_sha256,
        )
        previous_link_sha256 = stage["evidence_link"]["link_sha256"]
        write_json(stage_dir / "parent-evidence-link.json", stage["evidence_link"])
        summary["stages"].append(stage)
        if not stage["passed"]:
            summary.update({
                "status": "FAIL", "stopped_after": name,
                "blockers": [f"阶段 {name} 未通过，后续阶段未执行"],
                "evidence_chain_valid": verify_evidence_chain(summary["stages"], acceptance_id),
                "evidence_chain_head": previous_link_sha256,
                "finished_monotonic_ns": __import__("time").monotonic_ns(),
            })
            write_json(summary_path, summary); write_report(summary, report_path)
            print(f"proj32 特权总验收=FAIL；停止于 {name}")
            return 1
        write_json(summary_path, summary)
    summary.update({
        "status": "PASS", "stopped_after": None, "blockers": [],
        "final_attestation": summary["stages"][-1].get("attestation_after", reference_attestation),
        "evidence_chain_valid": verify_evidence_chain(summary["stages"], acceptance_id),
        "evidence_chain_head": previous_link_sha256,
        "finished_monotonic_ns": __import__("time").monotonic_ns(),
    })
    if not summary["evidence_chain_valid"]:
        summary["status"] = "FAIL"
        summary["blockers"] = ["阶段证据哈希链校验失败"]
    write_json(summary_path, summary); write_report(summary, report_path)
    print(f"proj32 特权总验收={summary['status']}；报告={report_path}")
    return 0 if summary["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
