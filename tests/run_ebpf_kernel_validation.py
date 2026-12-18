#!/usr/bin/env python3
"""构建并验证CO-RE采集器/BPF LSM；权限不足时输出可审计阻断而非伪PASS。"""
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

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from tracechain_fd.ebpf import ebpf_capabilities, run_kernel_guard


def digest(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def probe(binary: Path, kind: str, root: Path) -> dict[str, object]:
    directory = root / f"{kind}-load-probe"
    directory.mkdir(parents=True)
    if kind == "collector":
        command = [str(binary), "--probe"]
    else:
        command = [str(binary), "--probe"]
    completed = subprocess.run(command, text=True, capture_output=True, check=False, timeout=20)
    (directory / "stdout.txt").write_text(completed.stdout, encoding="utf-8")
    (directory / "stderr.txt").write_text(completed.stderr, encoding="utf-8")
    return {"command": command, "returncode": completed.returncode, "stdout": completed.stdout, "stderr": completed.stderr}


def semantic_signature(result: dict[str, object]) -> dict[str, object]:
    verification = result.get("verification") if isinstance(result.get("verification"), dict) else {}
    return {
        "decision": result.get("policy_decision"), "coverage": result.get("coverage_status"),
        "reasons": sorted(str(item.get("reason_code")) for item in result.get("findings", []) if isinstance(item, dict)),
        "repair": verification.get("repair_status"), "function": verification.get("function_status"),
    }


def run_demo(case: str, backend: str, root: Path) -> tuple[Path, dict[str, object]]:
    before = set(root.glob("run-*"))
    command = [
        sys.executable, "-m", "tracechain_fd", "demo", case, "--out", str(root),
        "--collector-profile", "focused", "--collector-backend", backend,
    ]
    completed = subprocess.run(command, cwd=PROJECT, text=True, capture_output=True, check=False, timeout=90)
    if completed.returncode != 0:
        raise RuntimeError(f"{backend}/{case}运行失败：{completed.stderr or completed.stdout}")
    created = sorted(set(root.glob("run-*")) - before)
    if len(created) != 1:
        raise RuntimeError(f"{backend}/{case}没有产生唯一运行目录")
    return created[0], json.loads((created[0] / "result.json").read_text(encoding="utf-8"))


def collector_equivalence(root: Path) -> dict[str, object]:
    rows = []
    for case in ("exposed", "partial", "fixed_fcntl"):
        strace_dir, strace_result = run_demo(case, "strace", root / "strace")
        ebpf_dir, ebpf_result = run_demo(case, "ebpf", root / "ebpf")
        left, right = semantic_signature(strace_result), semantic_signature(ebpf_result)
        manifest = json.loads((ebpf_dir / "manifest.json").read_text(encoding="utf-8"))
        rows.append({
            "case": case, "equivalent": left == right, "strace": left, "ebpf": right,
            "strace_run": str(strace_dir), "ebpf_run": str(ebpf_dir),
            "ebpf_stats": manifest.get("ebpf"),
        })
    return {"passed": all(row["equivalent"] and (row["ebpf_stats"] or {}).get("complete") is True for row in rows), "rows": rows}


def build_kernel_workload(build: Path) -> tuple[Path, list[str]]:
    gcc = shutil.which("gcc")
    if not gcc:
        raise RuntimeError("缺少gcc，无法构建直接syscall门禁工作负载")
    build.mkdir(parents=True)
    workload = build / "kernel_guard_workload"
    command = [
        gcc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
        str(PROJECT / "prototype" / "kernel_guard_workload.c"), "-o", str(workload),
    ]
    compiled = subprocess.run(command, text=True, capture_output=True, check=False, timeout=30)
    if compiled.returncode:
        raise RuntimeError("内核门禁工作负载构建失败：" + compiled.stderr)
    return workload, command


def kernel_workload_smoke(root: Path) -> dict[str, object]:
    """在无BPF权限时也验证工作负载本身，不能冒充内核门禁运行通过。"""
    workload, compile_command = build_kernel_workload(root)
    target = Path("/bin/true").resolve()
    resource = root / "fake-secret.txt"
    resource.write_text("FAKE_EBPF_GUARD_DATA_ONLY\n", encoding="utf-8")
    rows = []
    for mode in (None, "cloexec", "highfd", "scm", "shared", "witness"):
        command = [str(workload), str(target), str(resource)] + ([mode] if mode else [])
        completed = subprocess.run(command, text=True, capture_output=True, check=False, timeout=20)
        rows.append({
            "mode": mode or "open", "command": command, "returncode": completed.returncode,
            "stdout": completed.stdout, "stderr": completed.stderr,
        })
    invalid_command = [str(workload), str(target), str(resource), "invalid"]
    invalid = subprocess.run(invalid_command, text=True, capture_output=True, check=False, timeout=20)
    invalid_ok = invalid.returncode == 2 and "不支持的验证模式" in invalid.stderr
    return {
        "passed": all(row["returncode"] == 0 for row in rows) and invalid_ok,
        "compile_command": compile_command, "binary_sha256": digest(workload), "runs": rows,
        "invalid_mode": {
            "command": invalid_command, "returncode": invalid.returncode,
            "stdout": invalid.stdout, "stderr": invalid.stderr, "passed": invalid_ok,
        },
    }


def kernel_guard_validation(root: Path) -> dict[str, object]:
    build = root / "kernel-workload"
    workload, _ = build_kernel_workload(build)
    target = Path("/bin/true").resolve()
    resource = build / "fake-secret.txt"
    resource.write_text("FAKE_EBPF_GUARD_DATA_ONLY\n", encoding="utf-8")
    policy = {
        "schema_version": "1.0", "policy_id": "BPF-LSM直接系统调用门禁",
        "protected_resources": [{"id": "虚构资源", "kind": "regular_file", "path": str(resource)}],
        "target_roles": [{"id": "静态目标", "executable": str(target)}],
        "rules": [{"id": "拒绝继承", "boundary": "successful_exec", "target_role": "静态目标", "resource_id": "虚构资源", "effect": "deny_inherited_handle"}],
        "allow_inherited": [],
    }
    audit = run_kernel_guard([str(workload), str(target), str(resource)], policy, root / "audit", "audit", working_directory=build)
    enforce = run_kernel_guard([str(workload), str(target), str(resource)], policy, root / "enforce", "enforce", working_directory=build)
    fixed = run_kernel_guard(
        [str(workload), str(target), str(resource), "cloexec"], policy,
        root / "fixed-cloexec", "enforce", working_directory=build,
    )
    high_fd = run_kernel_guard(
        [str(workload), str(target), str(resource), "highfd"], policy,
        root / "high-fd-index", "audit", working_directory=build,
    )
    external_scm = run_kernel_guard(
        [str(workload), str(target), str(resource), "scm"], policy,
        root / "external-scm-index", "audit", working_directory=build,
    )
    shared_files = run_kernel_guard(
        [str(workload), str(target), str(resource), "shared"], policy,
        root / "shared-files-fallback", "audit", working_directory=build,
    )
    witness_loss = run_kernel_guard(
        [str(workload), str(target), str(resource), "witness"], policy,
        root / "witness-loss-fallback", "audit", working_directory=build,
    )
    guarded_runs = (audit, enforce, fixed, high_fd, external_scm, shared_files, witness_loss)
    checks = {
        "audit_observed": audit["audit"]["would_block_count"] >= 1,
        "audit_function_preserved": audit["returncode"] == 0,
        "enforce_blocked": enforce["audit"]["blocked_count"] >= 1,
        "direct_syscall_received_eacces": enforce["returncode"] == 42 and "EXEC_BLOCKED errno=13" in enforce["stderr"],
        "cloexec_fix_allowed": fixed["returncode"] == 0 and fixed["audit"]["blocked_count"] == 0,
        "incremental_index_used": audit["audit"]["incremental_index_hits"] >= 1,
        "high_fd_beyond_scan_limit_detected_by_index": (
            high_fd["returncode"] == 0 and high_fd["audit"]["incremental_index_hits"] >= 1
            and high_fd["audit"]["would_block_count"] >= 1
        ),
        "external_scm_rights_detected_by_index": (
            external_scm["returncode"] == 0 and external_scm["audit"]["incremental_index_hits"] >= 1
            and external_scm["audit"]["would_block_count"] >= 1
        ),
        "shared_files_forces_bounded_fallback": (
            shared_files["returncode"] == 0 and shared_files["audit"]["bounded_scan_hits"] >= 1
            and shared_files["audit"]["coverage_fallbacks"] >= 1
        ),
        "witness_loss_preserves_detection_via_fallback": (
            witness_loss["returncode"] == 0
            and witness_loss["audit"]["would_block_count"] >= 1
            and witness_loss["audit"]["bounded_scan_hits"] >= 1
            and witness_loss["audit"]["coverage_reasons"].get("witness_lost", 0) >= 1
        ),
        "audit_complete": all(
            run["audit"]["complete"] is True
            for run in guarded_runs
        ),
        "capacity_metrics_clean": all(
            run["audit"]["runtime_stats"]["map_update_failures"] == 0
            and run["audit"]["runtime_stats"]["tracking_failures"] == 0
            for run in guarded_runs
        ),
        "process_exit_cleanup_observed": all(
            run["audit"]["runtime_stats"]["exit_cleanups"] >= 1
            for run in guarded_runs
        ),
    }
    return {
        "passed": all(checks.values()), "checks": checks, "audit": audit,
        "enforce": enforce, "fixed": fixed, "high_fd": high_fd,
        "external_scm": external_scm, "shared_files": shared_files,
        "witness_loss": witness_loss,
    }


def write_report(summary: dict[str, object], destination: Path) -> None:
    capability = summary["capabilities"]
    guard_capability = capability.get("guard") if isinstance(capability.get("guard"), dict) else {}
    index = guard_capability.get("incremental_index") if isinstance(guard_capability.get("incremental_index"), dict) else {}
    checks = summary.get("checks", {})
    rows = "".join(f"<tr><td>{html.escape(str(key))}</td><td class='{'ok' if value else 'bad'}'>{'通过' if value else '未通过'}</td></tr>" for key, value in checks.items())
    destination.write_text(f"""<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>eBPF/内核门禁验证</title><style>
body{{margin:0;background:#061019;color:#ecfcff;font:15px/1.65 system-ui,"Microsoft YaHei"}}main{{max-width:980px;margin:auto;padding:46px 24px}}section{{margin:20px 0;padding:22px;border:1px solid #245064;border-radius:15px;background:#0a2130}}h1{{font-size:38px}}.status{{color:#42ecd0}}table{{width:100%;border-collapse:collapse}}td{{padding:9px;border-bottom:1px solid #183c4d}}.ok{{color:#5ee39b}}.bad{{color:#ff6b80}}pre{{white-space:pre-wrap;word-break:break-all;color:#a9d8df}}
</style><main><p>TRACECHAIN-FD / CO-RE + BPF LSM</p><h1>eBPF采集与内核执行门禁验证</h1><h2 class='status'>{html.escape(str(summary['status']))}</h2>
<section><h2>验收项</h2><table>{rows or '<tr><td>当前环境未进入运行验收</td></tr>'}</table></section>
<section><h2>内核敏感FD索引</h2><pre>{html.escape(json.dumps(index, ensure_ascii=False, indent=2))}</pre><p>通过环境将额外验证普通索引命中、FD 400高编号入口、外部SCM_RIGHTS注入、共享FD表保守回退、map压力零异常和进程退出回收；当前报告只按真实执行结果给出状态。</p></section>
<section><h2>当前阻断</h2><pre>{html.escape(json.dumps({'collector': capability['collector'], 'guard': capability['guard']}, ensure_ascii=False, indent=2))}</pre></section>
</main></html>""", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("runs/ebpf-kernel-validation"))
    args = parser.parse_args()
    output = args.out.resolve()
    if output.exists() and any(output.iterdir()):
        print(f"eBPF验收拒绝复用非空目录：{output}", file=sys.stderr)
        return 2
    output.mkdir(parents=True, exist_ok=True)
    capability = ebpf_capabilities(PROJECT)
    binaries = {
        "collector": {"path": capability["collector"]["binary"], "sha256": digest(Path(capability["collector"]["binary"]))},
        "guard": {"path": capability["guard"]["binary"], "sha256": digest(Path(capability["guard"]["binary"]))},
    }
    summary: dict[str, object] = {
        "schema_version": "ebpf-kernel-validation-1.0", "created_utc": datetime.now(timezone.utc).isoformat(),
        "platform": platform.platform(), "capabilities": capability, "binaries": binaries, "checks": {},
    }
    workload_smoke = None
    if platform.system() == "Linux":
        try:
            workload_smoke = kernel_workload_smoke(output / "workload-smoke")
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            summary.update({"status": "FAIL", "error": str(exc)})
            write_json(output / "summary.json", summary)
            write_report(summary, output / "report.html")
            print(f"内核验证工作负载自检失败：{exc}", file=sys.stderr)
            return 1
        summary["workload_smoke"] = workload_smoke
        summary["checks"] = {"kernel_workload_smoke": workload_smoke["passed"]}
    if platform.system() != "Linux" or not capability["collector"]["available"] or not capability["guard"]["available"]:
        probes = {}
        if platform.system() == "Linux":
            for kind in ("collector", "guard"):
                binary = Path(capability[kind]["binary"])
                if binary.is_file():
                    probes[kind] = probe(binary, kind, output)
        summary.update({"status": "COMPILED_RUNTIME_BLOCKED" if all(item["sha256"] for item in binaries.values()) else "SOURCE_ONLY_UNBUILT", "load_probes": probes})
        write_json(output / "summary.json", summary)
        write_report(summary, output / "report.html")
        print(f"eBPF/内核门禁={summary['status']}；报告={output / 'report.html'}")
        return 77
    try:
        collector = collector_equivalence(output / "collector-equivalence")
        guard = kernel_guard_validation(output / "kernel-guard")
    except (OSError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        summary.update({"status": "FAIL", "error": str(exc)})
        write_json(output / "summary.json", summary)
        write_report(summary, output / "report.html")
        print(f"eBPF验收失败：{exc}", file=sys.stderr)
        return 1
    summary["checks"] = {
        "kernel_workload_smoke": bool(workload_smoke and workload_smoke["passed"]),
        "collector_semantic_equivalence": collector["passed"],
        "kernel_guard_direct_syscall": guard["passed"],
    }
    summary.update({"status": "PASS" if all(summary["checks"].values()) else "FAIL", "collector": collector, "guard": guard})
    write_json(output / "summary.json", summary)
    write_report(summary, output / "report.html")
    print(f"eBPF/内核门禁={summary['status']}；报告={output / 'report.html'}")
    return 0 if summary["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
