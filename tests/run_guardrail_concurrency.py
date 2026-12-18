#!/usr/bin/env python3
"""真实验证 GuardRail 在多线程与 CLONE_FILES 竞态下的内核快照净化。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import html
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time

from tracechain_fd.analyzer import analyze, load_policy
from tracechain_fd.cli import _build_fixture, _collection_provenance, _fixture_policy, _verify
from tracechain_fd.collector import collect
from tracechain_fd.guard import build_guard_environment, build_guard_library, read_guard_audit
from tracechain_fd.remediation import build_remediation_plan
from tracechain_fd.report import write_html
from tracechain_fd.trace_parser import parse_trace_directory


def dump(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def build_driver(project: Path, output: Path) -> None:
    compiler = shutil.which("gcc")
    if not compiler:
        raise RuntimeError("未找到 gcc")
    output.parent.mkdir(parents=True, exist_ok=True)
    completed = subprocess.run(
        [
            compiler, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
            str(project / "prototype" / "guard_concurrency_demo.c"), "-o", str(output),
        ],
        text=True, capture_output=True, check=False, timeout=30,
    )
    if completed.returncode != 0:
        raise RuntimeError(f"并发负载编译失败：{completed.stderr or completed.stdout}")


def policy_for(run_dir: Path, helper: Path, scenario: str) -> dict[str, object]:
    policy_path = _fixture_policy(run_dir, helper, "partial")
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    policy["scope"]["mode"] = "controlled_multithread" if scenario == "thread" else "controlled_clone_files"
    policy["policy_id"] = f"GuardRail-并发闸门-{scenario}"
    dump(policy_path, policy)
    return load_policy(policy_path, {})


def spool_path(scenario: str, mode: str) -> Path:
    descriptor, raw = tempfile.mkstemp(prefix=f"tracechain-{scenario}-{mode}-", suffix=".jsonl")
    os.close(descriptor)
    os.chmod(raw, 0o600)
    return Path(raw)


def run_once(
    root: Path, driver: Path, helper: Path, library: Path, build: dict[str, object],
    scenario: str, mode: str, sequence: int, iterations: int,
) -> dict[str, object]:
    run_dir = root / f"{scenario}-{mode}-{sequence:02d}"
    (run_dir / "data").mkdir(parents=True, exist_ok=True)
    secret = run_dir / "data" / "fake_secret.txt"
    secret.write_text("FAKE_GUARDRAIL_CONCURRENCY_DATA_ONLY\n", encoding="utf-8")
    os.chmod(secret, 0o600)
    truth = run_dir / "truth.json"
    policy = policy_for(run_dir, helper, scenario)
    audit_path = run_dir / "guard-audit.jsonl"
    spool = spool_path(scenario, mode)
    environment = build_guard_environment(policy, library, spool, mode, action="cloexec", strict=True)
    started = time.perf_counter()
    try:
        metadata = collect(
            [str(driver), scenario, str(secret), str(helper), str(truth), str(iterations)],
            run_dir, timeout=40, profile="focused", backend="auto", environment=environment,
        )
    finally:
        try:
            shutil.copyfile(spool, audit_path)
            os.chmod(audit_path, 0o600)
        finally:
            spool.unlink(missing_ok=True)
    audit = read_guard_audit(audit_path)
    events, issues = parse_trace_directory(run_dir / "raw")
    issues.extend(str(item) for item in audit["errors"])
    result = analyze(events, policy, issues)
    result.update({
        "schema_version": "1.0", "run_id": run_dir.name, "event_count": len(events),
        "collection": _collection_provenance(metadata),
        "guardrail": {
            "schema_version": "guardrail-1.0", "mode": mode, "action": "cloexec",
            "strict": True, "build": build,
            "audit": {key: value for key, value in audit.items() if key != "events"},
        },
        "workload": {
            "kind": "guardrail_concurrency", "scenario": scenario, "sequence": sequence,
            "iterations": iterations, "raw_bytes": metadata.get("raw_bytes"),
        },
    })
    result["verification"] = _verify(result, metadata, truth)
    result["remediation"] = build_remediation_plan(result)
    dump(run_dir / "manifest.json", {
        "run_id": run_dir.name, "created_utc": datetime.now(timezone.utc).isoformat(),
        "fixture_case": f"GuardRail-{scenario}-{mode}", "guardrail_mode": mode,
        "guardrail_coordination": "kernel_fd_table_unshare_v1", **metadata,
    })
    dump(run_dir / "result.json", result)
    write_html(result, run_dir / "report.html")
    oracle = result.get("verification", {}).get("oracle") or {}
    expected_exposure = mode == "audit"
    decision_expected = "VIOLATION" if expected_exposure else "PASS"
    coordination = audit["coordination"]
    mutation_events = sum(1 for event in events if event.syscall in {"open", "openat", "dup", "dup2", "dup3", "fcntl", "ioctl", "close", "close_range", "recvmsg", "unshare"})
    functional = (
        metadata.get("returncode") == 0
        and metadata.get("stdout") == "HELPER_OK\n"
        and oracle.get("stdout_write_ok") is True
    )
    conservative_thread_coverage = (
        scenario == "thread"
        and result.get("policy_decision") == "INCONCLUSIVE"
        and bool(result.get("issues"))
        and all("unfinished" in str(issue) for issue in result.get("issues", []))
    )
    if expected_exposure:
        security = result.get("policy_decision") == decision_expected and int(oracle.get("observed_sensitive_fd_count", -1)) >= 1
    else:
        security = (
            oracle.get("observed_sensitive_fd_count") == 0
            and (result.get("policy_decision") == decision_expected or conservative_thread_coverage)
        )
    passed = bool(
        functional and security and audit["complete"]
        and audit["counts"].get("action_failed", 0) == 0
        and (
            coordination["audit_snapshot_count"] >= 1 if mode == "audit"
            else coordination["fd_table_unshared_count"] >= 1
        )
    )
    return {
        "scenario": scenario, "mode": mode, "sequence": sequence, "run": run_dir.name,
        "passed": passed, "decision": result.get("policy_decision"),
        "coverage": result.get("coverage_status"), "event_count": len(events),
        "conservative_thread_coverage": conservative_thread_coverage,
        "mutation_event_count": mutation_events, "raw_bytes": metadata.get("raw_bytes", 0),
        "collector_ms": metadata.get("collector_ms", 0),
        "observed_sensitive_fd_count": oracle.get("observed_sensitive_fd_count"),
        "candidate_fd_count": audit["candidate_fd_count"],
        "protected_fd_count": int(audit["counts"].get("protected", 0)),
        "fd_table_unshared_count": coordination["fd_table_unshared_count"],
        "audit_snapshot_count": coordination["audit_snapshot_count"],
        "audit_record_count": audit["event_count"],
        "duration_ms": round((time.perf_counter() - started) * 1000, 3),
    }


def write_summary_html(summary: dict[str, object], destination: Path) -> None:
    rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(row['scenario']))}</td><td>{html.escape(str(row['mode']))}</td>"
        f"<td>{row['sequence']}</td><td>{html.escape(str(row['decision']))}</td>"
        f"<td>{row['mutation_event_count']}</td><td>{row['observed_sensitive_fd_count']}</td>"
        f"<td>{row['fd_table_unshared_count']}</td><td class='{'ok' if row['passed'] else 'bad'}'>{'通过' if row['passed'] else '失败'}</td></tr>"
        for row in summary["runs"]
    )
    cards = "".join(
        f"<article><span>{html.escape(label)}</span><b>{html.escape(str(value))}</b></article>"
        for label, value in (
            ("联合结论", summary["status"]),
            ("真实运行", summary["run_count"]),
            ("FD 变更事件", summary["mutation_event_count"]),
            ("敏感 FD 逃逸", summary["enforce_exposure_count"]),
        )
    )
    destination.write_text(f"""<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>GuardRail 并发原子性报告</title>
<style>:root{{--bg:#050b13;--panel:#091b29;--line:#1b4962;--cyan:#48f4cf;--blue:#62b9ff;--red:#ff617a;--text:#eaffff}}*{{box-sizing:border-box}}body{{margin:0;background:radial-gradient(circle at 15% 0,#163d56,transparent 38%),var(--bg);color:var(--text);font:15px/1.55 system-ui,"Microsoft YaHei"}}main{{max-width:1180px;margin:auto;padding:48px 24px}}.eyebrow{{color:var(--cyan);letter-spacing:.18em}}h1{{font-size:42px;margin:.2em 0}}.grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:28px 0}}article,table{{background:linear-gradient(145deg,#0d2738e8,#07131dee);border:1px solid var(--line);box-shadow:0 24px 70px #0007}}article{{border-radius:16px;padding:18px}}article span{{display:block;color:#8fb1c1}}article b{{display:block;font-size:28px;color:var(--cyan)}}table{{width:100%;border-collapse:collapse;border-radius:16px;overflow:hidden}}th,td{{padding:11px 13px;border-bottom:1px solid #173b50;text-align:left}}th{{color:#8fb1c1}}.ok{{color:var(--cyan)}}.bad{{color:var(--red)}}.limit{{color:#ffc278}}code{{color:var(--blue)}}@media(max-width:760px){{h1{{font-size:30px}}.grid{{grid-template-columns:1fr 1fr}}table{{display:block;overflow:auto}}}}</style>
<main><p class='eyebrow'>TRACECHAIN-FD / KERNEL SNAPSHOT</p><h1>多线程与 CLONE_FILES 并发净化证明</h1><p>工作线程或共享 FD 表进程持续执行 <code>dup/close</code>，目标进程同时跨越 exec 边界。执行轨先调用 <code>unshare(CLONE_FILES)</code> 获得内核级私有快照，再净化全部敏感别名；审计轨保持原状态用于对照。</p><section class='grid'>{cards}</section><table><thead><tr><th>场景</th><th>轨道</th><th>轮次</th><th>策略</th><th>FD 变更</th><th>目标观察</th><th>内核快照</th><th>结论</th></tr></thead><tbody>{rows}</tbody></table>
<p class='limit'>保证边界：只有通过已注入 exec 包装入口命中的目标边界才会创建私有 FD 表；直接 syscall 执行、静态/setuid 或主动移除注入仍可绕过边界，exec 失败后 FD 表私有化也无法回滚，因此不宣称为 LSM/MAC。</p></main></html>""", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("runs/guardrail-concurrency"))
    parser.add_argument("--repeat", type=int, default=5, help="每个场景的执行轨重复次数")
    parser.add_argument("--iterations", type=int, default=5000, help="CLONE_FILES 父进程最大变更轮数")
    args = parser.parse_args()
    if platform.system() != "Linux":
        print("并发 GuardRail 验收必须在真实 Linux 或 WSL2 Linux 中运行。", file=sys.stderr)
        return 2
    if not 1 <= args.repeat <= 30 or not 100 <= args.iterations <= 1_000_000:
        parser.error("--repeat 必须为 1..30，--iterations 必须为 100..1000000")
    root = args.out.resolve()
    if root.exists() and any(root.iterdir()):
        print(f"GuardRail 并发验收拒绝复用非空证据目录：{root}", file=sys.stderr)
        print("请指定新的 --out；旧原始日志不会被删除或混入本轮结论。", file=sys.stderr)
        return 2
    root.mkdir(parents=True, exist_ok=True)
    project = Path(__file__).resolve().parents[1]
    started = time.perf_counter()
    try:
        _, helper = _build_fixture(project, root / "build")
        driver = root / "build" / "guard_concurrency_demo"
        build_driver(project, driver)
        build = build_guard_library(project, root / "build" / "libtracechain_guard.so")
        library = Path(str(build["library"]))
        runs = []
        for scenario in ("thread", "clone_files"):
            runs.append(run_once(root, driver, helper, library, build, scenario, "audit", 0, args.iterations))
            for sequence in range(1, args.repeat + 1):
                runs.append(run_once(root, driver, helper, library, build, scenario, "enforce", sequence, args.iterations))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        print(f"GuardRail 并发验收失败：{exc}", file=sys.stderr)
        return 2
    enforce = [row for row in runs if row["mode"] == "enforce"]
    audit = [row for row in runs if row["mode"] == "audit"]
    checks = {
        "两类审计轨均真实观察到暴露": all(int(row["observed_sensitive_fd_count"] or 0) >= 1 for row in audit),
        "全部执行轨目标观察敏感 FD 为零": all(row["observed_sensitive_fd_count"] == 0 for row in enforce),
        "多线程与共享 FD 表运行全部通过": all(bool(row["passed"]) for row in runs),
        "全部执行轨完成内核 FD 表私有化": all(int(row["fd_table_unshared_count"]) >= 1 for row in enforce),
    }
    summary = {
        "schema_version": "guardrail-concurrency-1.0", "kind": "guardrail_concurrency",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "status": "PASS" if all(checks.values()) else "FAIL", "mode": "concurrency-atomic",
        "mechanism": "unshare(CLONE_FILES) 内核私有快照 + inode 别名净化 + FD_CLOEXEC",
        "guarantee": "matched_exec_boundary_private_fd_table_snapshot",
        "target": str(helper),
        "security_preserved": checks["全部执行轨目标观察敏感 FD 为零"],
        "function_preserved": checks["多线程与共享 FD 表运行全部通过"],
        "fail_closed": None,
        "evidence_path": "thread-enforce-01/guard-audit.jsonl ; clone_files-enforce-01/guard-audit.jsonl",
        "audit": {
            "decision": "VIOLATION" if checks["两类审计轨均真实观察到暴露"] else "INCONCLUSIVE",
            "event_count": sum(int(row["event_count"]) for row in audit),
            "candidate_fd_count": sum(int(row["candidate_fd_count"]) for row in audit),
        },
        "enforce": {
            "decision": "PASS" if checks["全部执行轨目标观察敏感 FD 为零"] else "INCONCLUSIVE",
            "event_count": sum(int(row["event_count"]) for row in enforce),
            "protected_fd_count": sum(int(row["protected_fd_count"]) for row in enforce),
            "fd_table_unshared_count": sum(int(row["fd_table_unshared_count"]) for row in enforce),
        },
        "repeat_per_scenario": args.repeat, "iterations": args.iterations,
        "run_count": len(runs), "mutation_event_count": sum(int(row["mutation_event_count"]) for row in runs),
        "event_count": sum(int(row["event_count"]) for row in runs),
        "raw_bytes": sum(int(row["raw_bytes"]) for row in runs),
        "enforce_exposure_count": sum(int(row["observed_sensitive_fd_count"] or 0) for row in enforce),
        "checks": checks, "runs": runs, "build": build,
        "duration_ms": round((time.perf_counter() - started) * 1000, 3),
        "limitations": build["limitations"],
    }
    dump(root / "summary.json", summary)
    write_summary_html(summary, root / "report.html")
    print(f"GuardRail 并发原子性={summary['status']}；运行={summary['run_count']}；FD 变更事件={summary['mutation_event_count']}")
    print(f"执行轨敏感 FD 逃逸={summary['enforce_exposure_count']}；报告={root / 'report.html'}")
    return 0 if summary["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
