#!/usr/bin/env python3
"""在真实 Linux/strace 上验证 GuardRail 审计→执行→安全/功能联合闭环。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import html
import json
import os
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import sys
import time
import tempfile
import uuid

from tracechain_fd.analyzer import analyze, load_policy
from tracechain_fd.cli import _build_fixture, _collection_provenance, _fixture_policy, _verify
from tracechain_fd.collector import collect
from tracechain_fd.guard import build_guard_environment, build_guard_library, read_guard_audit
from tracechain_fd.remediation import build_remediation_plan
from tracechain_fd.report import write_html
from tracechain_fd.trace_parser import parse_trace_directory


def dump(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def percentile95(samples: list[float]) -> float:
    ordered = sorted(samples)
    index = max(0, min(len(ordered) - 1, int(len(ordered) * 0.95 + 0.999999) - 1))
    return round(ordered[index], 3)


def audit_spool(prefix: str) -> Path:
    """把边界热路径写到 Linux 本地临时文件，结束后再归档到项目目录。"""
    descriptor, raw = tempfile.mkstemp(prefix=f"tracechain-{prefix}-", suffix=".jsonl")
    os.close(descriptor)
    os.chmod(raw, 0o600)
    return Path(raw)


def archive_audit(spool: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        shutil.copyfile(spool, destination)
        os.chmod(destination, 0o600)
    finally:
        try:
            spool.unlink()
        except FileNotFoundError:
            pass


def traced_run(
    root: Path, executable: Path, helper: Path, library: Path, build: dict[str, object], mode: str,
) -> tuple[Path, dict[str, object], dict[str, object]]:
    run_dir = root / f"guard-{mode}-{uuid.uuid4().hex[:8]}"
    (run_dir / "data").mkdir(parents=True)
    secret = run_dir / "data" / "fake_secret.txt"
    secret.write_text("FAKE_GUARDRAIL_EDUCATIONAL_DATA_ONLY\n", encoding="utf-8")
    truth = run_dir / "truth.json"
    policy_path = _fixture_policy(run_dir, helper, "partial")
    policy = load_policy(policy_path, {})
    audit_path = run_dir / "guard-audit.jsonl"
    spool = audit_spool(mode)
    environment = build_guard_environment(
        policy, library, spool, mode, action="cloexec", strict=True,
    )
    try:
        metadata = collect(
            [str(executable), "partial", str(secret), str(helper), str(truth)],
            run_dir, timeout=30, profile="focused", backend="auto", environment=environment,
        )
    finally:
        archive_audit(spool, audit_path)
    audit = read_guard_audit(audit_path)
    manifest = {
        "run_id": run_dir.name, "created_utc": datetime.now(timezone.utc).isoformat(),
        "fixture_case": f"GuardRail-{mode}", "guardrail_mode": mode,
        "guardrail_action": "cloexec", "guardrail_strict": True,
        "guardrail_library_sha256": build["library_sha256"], **metadata,
    }
    dump(run_dir / "manifest.json", manifest)
    events, issues = parse_trace_directory(run_dir / "raw")
    if audit["errors"]:
        issues.extend(str(item) for item in audit["errors"])
    result = analyze(events, policy, issues)
    result.update({
        "schema_version": "1.0", "run_id": run_dir.name,
        "event_count": len(events), "guardrail": {
            "schema_version": "guardrail-1.0", "mode": mode, "action": "cloexec",
            "strict": True, "audit_path": str(audit_path),
            "audit": {key: value for key, value in audit.items() if key != "events"},
            "build": build,
        },
        "workload": {
            "kind": "guardrail", "mode": mode, "raw_bytes": metadata["raw_bytes"],
            "collector_ms": metadata["collector_ms"],
        },
    })
    result["collection"] = _collection_provenance(metadata)
    result["verification"] = _verify(result, metadata, truth)
    result["remediation"] = build_remediation_plan(result)
    dump(run_dir / "result.json", result)
    write_html(result, run_dir / "report.html")
    return run_dir, result, audit


def direct_sample(
    executable: Path, helper: Path, library: Path, root: Path, mode: str, sequence: int,
) -> dict[str, object]:
    sample = root / f"{mode}-{sequence}"
    (sample / "data").mkdir(parents=True)
    secret, truth = sample / "data" / "fake_secret.txt", sample / "truth.json"
    secret.write_text("FAKE_GUARDRAIL_BENCHMARK_DATA_ONLY\n", encoding="utf-8")
    policy_path = _fixture_policy(sample, helper, "partial")
    policy = load_policy(policy_path, {})
    environment = None
    spool = None
    if mode != "baseline":
        spool = audit_spool(f"bench-{mode}")
        environment = build_guard_environment(
            policy, library, spool, mode, action="cloexec", strict=True,
        )
        merged = os.environ.copy()
        merged.update(environment)
    else:
        merged = None
    started = time.perf_counter()
    archive_ms = 0.0
    try:
        completed = subprocess.run(
            [str(executable), "partial", str(secret), str(helper), str(truth)],
            text=True, capture_output=True, check=False, timeout=20, env=merged,
        )
        elapsed = round((time.perf_counter() - started) * 1000, 3)
    finally:
        if spool is not None:
            archive_started = time.perf_counter()
            archive_audit(spool, sample / "guard-audit.jsonl")
            archive_ms = round((time.perf_counter() - archive_started) * 1000, 3)
    oracle = json.loads(truth.read_text(encoding="utf-8")) if truth.is_file() else None
    expected_count = 0 if mode == "enforce" else 1
    return {
        "mode": mode, "sequence": sequence, "elapsed_ms": elapsed,
        "archive_ms": archive_ms,
        "returncode": completed.returncode, "stdout": completed.stdout,
        "observed_sensitive_fd_count": oracle.get("observed_sensitive_fd_count") if oracle else None,
        "functional": completed.returncode == 0 and completed.stdout == "HELPER_OK\n" and oracle is not None and oracle.get("stdout_write_ok") is True,
        "security_expected": oracle is not None and oracle.get("observed_sensitive_fd_count") == expected_count,
    }


def fail_closed_probe(
    project: Path, root: Path, helper: Path, library: Path,
) -> dict[str, object]:
    probe = root / f"fail-closed-{uuid.uuid4().hex[:8]}"
    (probe / "data").mkdir(parents=True)
    secret = probe / "data" / "fake_secret.txt"
    secret.write_text("FAKE_GUARDRAIL_FAIL_CLOSED_ONLY\n", encoding="utf-8")
    policy_path = _fixture_policy(probe, helper, "partial")
    policy = load_policy(policy_path, {})
    source, executable = project / "prototype" / "guard_fault_demo.c", root / "build" / "guard_fault_demo"
    compiler = subprocess.run(
        ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", str(source), "-o", str(executable)],
        text=True, capture_output=True, check=False, timeout=30,
    )
    if compiler.returncode != 0:
        raise RuntimeError(f"严格模式探针编译失败：{compiler.stderr or compiler.stdout}")
    audit_path = probe / "guard-audit.jsonl"
    spool = audit_spool("fail-closed")
    environment = build_guard_environment(policy, library, spool, "enforce", strict=True)
    try:
        metadata = collect(
            [str(executable), str(secret), str(helper)], probe, timeout=20,
            profile="full", backend="auto", environment=environment,
        )
    finally:
        archive_audit(spool, audit_path)
    audit = read_guard_audit(audit_path)
    evidence = {
        "run": probe.name, "returncode": metadata.get("returncode"), "stdout": metadata.get("stdout"),
        "raw_bytes": metadata.get("raw_bytes"), "audit_record_count": audit["event_count"],
        "resource_unresolved_count": int(audit["counts"].get("resource_unresolved", 0)),
        "boundary_blocked_count": int(audit["counts"].get("boundary_blocked", 0)),
        "passed": metadata.get("returncode") == 77 and metadata.get("stdout") == "GUARD_BLOCKED\n"
        and audit["counts"].get("resource_unresolved", 0) >= 1
        and audit["counts"].get("boundary_blocked", 0) >= 1,
    }
    events, issues = parse_trace_directory(probe / "raw")
    probe_result = analyze(events, policy, issues)
    probe_result.update({
        "schema_version": "1.0", "run_id": probe.name, "event_count": len(events),
        "guardrail": {
            "schema_version": "guardrail-1.0", "mode": "enforce", "action": "cloexec",
            "strict": True, "boundary_blocked": evidence["passed"],
            "audit": {key: value for key, value in audit.items() if key != "events"},
        },
        "verification": {
            "target_reached": False, "resource_precondition": True,
            "function_status": "pass" if evidence["passed"] else "fail",
            "repair_status": "INCONCLUSIVE",
            "oracle_error": "严格模式探针预期在成功 exec 前被拒绝；不用于宣称业务修复通过。",
        },
        "workload": {"kind": "guardrail_fail_closed", "raw_bytes": metadata.get("raw_bytes")},
        "collection": _collection_provenance(metadata),
    })
    dump(probe / "result.json", probe_result)
    write_html(probe_result, probe / "report.html")
    dump(probe / "probe.json", evidence)
    dump(probe / "manifest.json", {
        "run_id": probe.name, "created_utc": datetime.now(timezone.utc).isoformat(),
        "fixture_case": "GuardRail-严格失败闭锁探针", **metadata,
    })
    return evidence


def write_guardrail_html(summary: dict[str, object], destination: Path) -> None:
    audit = summary["audit"]
    enforce = summary["enforce"]
    overhead = summary["overhead"]
    checks = "".join(
        f"<li class='{'ok' if value else 'bad'}'><b>{'通过' if value else '失败'}</b>{html.escape(key)}</li>"
        for key, value in summary["checks"].items()
    )
    samples = "".join(
        f"<tr><td>{html.escape(str(item['mode']))}</td><td>{item['sequence']}</td><td>{item['elapsed_ms']:.3f}</td><td>{item['archive_ms']:.3f}</td>"
        f"<td>{item['observed_sensitive_fd_count']}</td><td>{'通过' if item['functional'] else '失败'}</td></tr>"
        for item in summary["samples"]
    )
    destination.write_text(f"""<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>GuardRail 主动防护报告</title>
<style>:root{{--bg:#061019;--panel:#0a1e28;--line:#1f5260;--cyan:#49f5d2;--blue:#62bfff;--red:#ff667d;--muted:#88aab6}}*{{box-sizing:border-box}}body{{margin:0;background:radial-gradient(circle at 85% 0,#123e55 0,transparent 38%),var(--bg);color:#eaffff;font:15px/1.6 system-ui,"Microsoft YaHei"}}main{{max-width:1180px;margin:auto;padding:48px 24px}}.eyebrow{{color:var(--cyan);letter-spacing:.2em}}h1{{font-size:42px;margin:.2em 0}}.flow,.metrics{{display:grid;grid-template-columns:1fr 80px 1fr;gap:16px;align-items:center;margin:30px 0}}.lane,.metric,table,.checks{{background:linear-gradient(145deg,#0d2935dd,#071720ee);border:1px solid var(--line);border-radius:16px;box-shadow:0 24px 70px #0006}}.lane{{padding:25px}}.lane h2{{margin:0}}.lane strong{{font-size:32px}}.violation{{color:var(--red)}}.pass,.ok{{color:var(--cyan)}}.arrow{{text-align:center;color:var(--blue);font-size:40px}}.metrics{{grid-template-columns:repeat(4,1fr)}}.metric{{padding:18px}}.metric b{{display:block;font-size:25px;color:var(--cyan)}}.checks{{padding:20px;display:flex;flex-wrap:wrap;gap:12px;list-style:none}}.checks li{{padding:8px 12px;background:#102a34;border-radius:99px}}.checks b{{margin-right:7px}}.bad{{color:var(--red)}}table{{width:100%;border-collapse:collapse;overflow:hidden}}th,td{{padding:11px 14px;border-bottom:1px solid #173d49;text-align:left}}th{{color:var(--muted)}}.limit{{color:#ffc17a}}@media(max-width:760px){{h1{{font-size:31px}}.flow,.metrics{{grid-template-columns:1fr}}.arrow{{transform:rotate(90deg)}}}}</style>
<main><p class='eyebrow'>TRACECHAIN-FD / RUNTIME GUARDRAIL</p><h1>受策略约束的 exec 边界主动防护</h1><p>同一份未修复二进制、同一条拒绝规则：先只审计，再真实设置 FD_CLOEXEC，并由目标程序独立检查继承结果。</p>
<section class='flow'><article class='lane'><small>AUDIT / 只观察</small><h2>审计轨</h2><strong class='violation'>{html.escape(str(audit['decision']))}</strong><p>预测 {audit['candidate_fd_count']} 个敏感 FD 入口；不改变目标状态。</p></article><div class='arrow'>→</div><article class='lane'><small>ENFORCE / 严格执行</small><h2>防护轨</h2><strong class='pass'>{html.escape(str(enforce['decision']))}</strong><p>实际保护 {enforce['protected_fd_count']} 个入口；helper 观察暴露为 0。</p></article></section>
<section class='metrics'><div class='metric'>基线中位耗时<b>{overhead['baseline_median_ms']:.3f} ms</b></div><div class='metric'>审计增量<b>{overhead['audit_median_delta_ms']:+.3f} ms</b></div><div class='metric'>执行增量<b>{overhead['enforce_median_delta_ms']:+.3f} ms</b></div><div class='metric'>执行 P95<b>{overhead['enforce_p95_ms']:.3f} ms</b></div></section>
<p>运行时热路径与证据归档分开计时：执行模式配对增量中位数 <b>{overhead['enforce_paired_delta_median_ms']:+.3f} ms</b>、P95 <b>{overhead['enforce_paired_delta_p95_ms']:+.3f} ms</b>；结束后把 Linux 临时留证复制到 Windows 项目目录的中位耗时为 <b>{overhead['enforce_archive_median_ms']:.3f} ms</b>，不计入目标 exec 热路径。</p>
<ul class='checks'>{checks}</ul><h2>原始重复样本</h2><table><thead><tr><th>模式</th><th>轮次</th><th>运行耗时 ms</th><th>归档 ms</th><th>目标观察 FD</th><th>功能</th></tr></thead><tbody>{samples}</tbody></table>
<p class='limit'>能力边界：这是受控动态链接进程族的 exec 边界净化器，不是 LSM/MAC 或通用沙箱；命中的执行轨会先以 <code>unshare(CLONE_FILES)</code> 创建内核私有 FD 表，再净化敏感别名。静态/setuid、直接 syscall 绕过、exec 后路径重开或重新接收 FD 仍不在保证范围，exec 失败后的私有化也无法回滚。</p></main></html>""", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("runs/guardrail-validation"))
    parser.add_argument("--repeat", type=int, default=7, help="direct/audit/enforce 各模式重复次数")
    args = parser.parse_args()
    if platform.system() != "Linux":
        print("GuardRail 必须在真实 Linux 或 WSL2 Linux 中运行。", file=sys.stderr)
        return 2
    if args.repeat < 3 or args.repeat > 50:
        parser.error("--repeat 必须在 3 到 50 之间")
    root = args.out.resolve()
    root.mkdir(parents=True, exist_ok=True)
    project = Path(__file__).resolve().parents[1]
    started = time.perf_counter()
    try:
        executable, helper = _build_fixture(project, root / "build")
        build = build_guard_library(project, root / "build" / "libtracechain_guard.so")
        library = Path(str(build["library"]))
        audit_dir, audit_result, audit_log = traced_run(root, executable, helper, library, build, "audit")
        enforce_dir, enforce_result, enforce_log = traced_run(root, executable, helper, library, build, "enforce")
        fail_closed = fail_closed_probe(project, root, helper, library)
        # WSL 的 /mnt/<drive> 由 DrvFS 提供，短进程尾延迟会被 Windows 文件系统
        # 调度放大。性能微基准在 Linux 原生临时目录重新构建相同源码；完整
        # strace/JSONL 功能证据仍保存在用户指定的项目运行目录。
        with tempfile.TemporaryDirectory(prefix="tracechain-guard-benchmark-", dir="/tmp") as raw_benchmark:
            benchmark_root = Path(raw_benchmark)
            benchmark_executable, benchmark_helper = _build_fixture(project, benchmark_root / "build")
            benchmark_build = build_guard_library(project, benchmark_root / "build" / "libtracechain_guard.so")
            benchmark_library = Path(str(benchmark_build["library"]))
            samples = [
                direct_sample(benchmark_executable, benchmark_helper, benchmark_library, benchmark_root / "samples", mode, sequence)
                for sequence in range(1, args.repeat + 1)
                for mode in ("baseline", "audit", "enforce")
            ]
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        print(f"GuardRail 验证失败：{exc}", file=sys.stderr)
        return 2

    by_mode = {mode: [float(item["elapsed_ms"]) for item in samples if item["mode"] == mode] for mode in ("baseline", "audit", "enforce")}
    archive_by_mode = {mode: [float(item["archive_ms"]) for item in samples if item["mode"] == mode] for mode in ("audit", "enforce")}
    sequence_rows = {
        sequence: {str(item["mode"]): float(item["elapsed_ms"]) for item in samples if int(item["sequence"]) == sequence}
        for sequence in range(1, args.repeat + 1)
    }
    paired_audit_delta = [row["audit"] - row["baseline"] for row in sequence_rows.values()]
    paired_enforce_delta = [row["enforce"] - row["baseline"] for row in sequence_rows.values()]
    medians = {mode: round(statistics.median(values), 3) for mode, values in by_mode.items()}
    audit_truth = audit_result.get("verification", {}).get("oracle") or {}
    enforce_truth = enforce_result.get("verification", {}).get("oracle") or {}
    changed = int(enforce_log["counts"].get("protected", 0))
    checks = {
        "审计轨真实检出未修复暴露": audit_result.get("policy_decision") == "VIOLATION",
        "审计预测至少一个需保护入口": audit_log["candidate_fd_count"] >= 1 and audit_log["counts"].get("target_matched", 0) >= 1,
        "执行轨策略结论通过": enforce_result.get("policy_decision") == "PASS",
        "目标独立观察敏感 FD 为零": enforce_truth.get("observed_sensitive_fd_count") == 0,
        "执行轨确实修改至少一个别名": changed >= 1,
        "审计记录完整且动作无失败": audit_log["complete"] and enforce_log["complete"] and enforce_log["counts"].get("action_failed", 0) == 0,
        "安全修复后功能输出保持": enforce_result.get("verification", {}).get("function_status") == "pass",
        "三模式重复样本全部符合预期": all(item["functional"] and item["security_expected"] for item in samples),
        "身份确认失败时严格阻断 exec": fail_closed["passed"],
    }
    summary = {
        "schema_version": "guardrail-validation-1.0", "kind": "guardrail_validation",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "status": "PASS" if all(checks.values()) else "FAIL", "mode": "audit-enforce",
        "mechanism": "LD_PRELOAD exec 边界 + unshare(CLONE_FILES) 内核私有快照 + inode 别名 + FD_CLOEXEC",
        "target": str(helper), "fail_closed": fail_closed["passed"],
        "security_preserved": checks["执行轨策略结论通过"] and checks["目标独立观察敏感 FD 为零"],
        "function_preserved": checks["安全修复后功能输出保持"],
        "evidence_path": f"{audit_dir.name}/guard-audit.jsonl ; {enforce_dir.name}/guard-audit.jsonl",
        "audit": {
            "run": audit_dir.name, "decision": audit_result.get("policy_decision"),
            "event_count": audit_result.get("event_count", 0),
            "candidate_fd_count": audit_log["candidate_fd_count"],
            "observed_sensitive_fd_count": audit_truth.get("observed_sensitive_fd_count"),
            "audit_record_count": audit_log["event_count"],
        },
        "enforce": {
            "run": enforce_dir.name, "decision": enforce_result.get("policy_decision"),
            "event_count": enforce_result.get("event_count", 0),
            "candidate_fd_count": enforce_log["candidate_fd_count"],
            "protected_fd_count": changed,
            "already_protected_fd_count": int(enforce_log["counts"].get("already_protected", 0)),
            "observed_sensitive_fd_count": enforce_truth.get("observed_sensitive_fd_count"),
            "audit_record_count": enforce_log["event_count"],
        },
        "overhead": {
            "repeat_per_mode": args.repeat,
            "benchmark_storage": "WSL/Linux 原生 /tmp；不含 DrvFS 项目目录抖动",
            "baseline_median_ms": medians["baseline"], "audit_median_ms": medians["audit"],
            "enforce_median_ms": medians["enforce"],
            "audit_median_delta_ms": round(medians["audit"] - medians["baseline"], 3),
            "enforce_median_delta_ms": round(medians["enforce"] - medians["baseline"], 3),
            "baseline_p95_ms": percentile95(by_mode["baseline"]),
            "audit_p95_ms": percentile95(by_mode["audit"]),
            "enforce_p95_ms": percentile95(by_mode["enforce"]),
            "audit_paired_delta_median_ms": round(statistics.median(paired_audit_delta), 3),
            "enforce_paired_delta_median_ms": round(statistics.median(paired_enforce_delta), 3),
            "audit_paired_delta_p95_ms": percentile95(paired_audit_delta),
            "enforce_paired_delta_p95_ms": percentile95(paired_enforce_delta),
            "audit_archive_median_ms": round(statistics.median(archive_by_mode["audit"]), 3),
            "enforce_archive_median_ms": round(statistics.median(archive_by_mode["enforce"]), 3),
            "audit_archive_p95_ms": percentile95(archive_by_mode["audit"]),
            "enforce_archive_p95_ms": percentile95(archive_by_mode["enforce"]),
        },
        "checks": checks, "samples": samples, "build": build, "fail_closed_probe": fail_closed,
        "duration_ms": round((time.perf_counter() - started) * 1000, 3),
        "limitations": build["limitations"],
    }
    dump(root / "summary.json", summary)
    write_guardrail_html(summary, root / "report.html")
    print(f"GuardRail={summary['status']}；审计={summary['audit']['decision']}；执行={summary['enforce']['decision']}")
    print(f"实际修改别名={changed}；功能保持={'是' if summary['function_preserved'] else '否'}")
    print(f"中文报告：{root / 'report.html'}")
    return 0 if summary["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
