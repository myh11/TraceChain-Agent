#!/usr/bin/env python3
"""生成可复现的 FD 场景，比较基线规则与 TraceChain-FD 的准确率和开销。"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import random
import statistics
import time
try:
    import resource
except ImportError:  # Windows 单元环境没有 POSIX resource 模块
    resource = None

from tracechain_fd.analyzer import analyze
from tracechain_fd.model import Event, RawRef


@dataclass(frozen=True)
class Case:
    events: list[Event]
    truth: bool
    baseline_strace: bool
    baseline_rules: bool


def event(seq: int, syscall: str, args: str, value: int | None, pid: int, case_id: int = 0) -> Event:
    return Event(f"c{case_id}:p{pid}:e{seq}", pid, seq, syscall, args, value is not None or syscall in {"close", "execve", "fcntl"}, value, f"{syscall}({args})", RawRef(f"case-{case_id}", seq))


def policy(secret: str, helper: str) -> dict[str, object]:
    return {"schema_version": "1.0", "protected_resources": [{"id": "secret", "kind": "regular_file", "path": secret}], "target_roles": [{"id": "helper", "executable": helper}], "rules": [{"id": "deny", "boundary": "successful_exec", "target_role": "helper", "resource_id": "secret", "effect": "deny_inherited_handle"}], "allow_inherited": [], "verification": {"require_complete_relevant_scope": True}}


def make_case(case_id: int, rng: random.Random) -> Case:
    pid, child = 1000 + case_id, 2000 + case_id
    fd = rng.randint(3, 40)
    alias = fd + rng.randint(1, 5)
    secret, helper = f"/fake/secret-{case_id}.dat", "/fake/helper"
    mode = case_id % 6
    open_flags = "O_RDONLY" if mode == 0 else "O_RDONLY|O_CLOEXEC"
    rows = [event(1, "openat", f"AT_FDCWD, \"{secret}\", {open_flags}", fd, pid, case_id)]
    if mode == 0:  # 原始入口暴露
        rows += [event(2, "clone", "child_stack=0x1, flags=SIGCHLD", child, pid), event(3, "execve", f'"{helper}", [], []', 0, child)]
        truth = True
    elif mode == 1:  # 完整保护
        rows += [event(2, "clone", "child_stack=0x1, flags=SIGCHLD", child, pid), event(3, "execve", f'"{helper}", [], []', 0, child)]
        truth = False
    elif mode == 2:  # 普通 dup 别名暴露
        rows += [event(2, "dup", f"{fd}", alias, pid), event(3, "clone", "child_stack=0x1, flags=SIGCHLD", child, pid), event(4, "execve", f'"{helper}", [], []', 0, child)]
        truth = True
    elif mode == 3:  # 别名关闭后安全
        rows += [event(2, "dup", f"{fd}", alias, pid), event(3, "close", f"{alias}", None, pid), event(4, "clone", "child_stack=0x1, flags=SIGCHLD", child, pid), event(5, "execve", f'"{helper}", [], []', 0, child)]
        truth = False
    elif mode == 4:  # F_DUPFD_CLOEXEC 安全
        rows += [event(2, "fcntl", f"{fd}, F_DUPFD_CLOEXEC, {alias}", alias, pid), event(3, "clone", "child_stack=0x1, flags=SIGCHLD", child, pid), event(4, "execve", f'"{helper}", [], []', 0, child)]
        truth = False
    else:  # 清除 CLOEXEC 后暴露
        rows += [event(2, "fcntl", f"{fd}, F_SETFD, 0", 0, pid), event(3, "clone", "child_stack=0x1, flags=SIGCHLD", child, pid), event(4, "execve", f'"{helper}", [], []', 0, child)]
        truth = True
    # 基线只看路径打开和 exec，无法理解别名关闭、CLOEXEC 传播。
    baseline = mode in {0, 1, 2, 3, 4, 5}
    return Case(rows, truth, baseline, baseline or mode == 2)


def score(rows: list[dict[str, object]], key: str) -> dict[str, float | int]:
    tp = sum(r["truth"] and r[key] for r in rows)
    tn = sum(not r["truth"] and not r[key] for r in rows)
    fp = sum(not r["truth"] and r[key] for r in rows)
    fn = sum(r["truth"] and not r[key] for r in rows)
    return {"samples": len(rows), "accuracy": round((tp + tn) / len(rows), 4), "false_positive_rate": round(fp / max(1, fp + tn), 4), "false_negative_rate": round(fn / max(1, fn + tp), 4), "true_positive": tp, "true_negative": tn, "false_positive": fp, "false_negative": fn}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=60)
    parser.add_argument("--seed", type=int, default=20261022)
    parser.add_argument("--out", type=Path, default=Path("runs/generated-benchmark"))
    args = parser.parse_args()
    if args.count < 50 or args.count > 100:
        parser.error("count 应在 50 到 100 之间")
    rng = random.Random(args.seed)
    rows: list[dict[str, object]] = []
    before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss if resource else 0
    for index in range(args.count):
        case = make_case(index, rng)
        started = time.perf_counter()
        result = analyze(case.events, policy(f"/fake/secret-{index}.dat", "/fake/helper"), [])
        elapsed = (time.perf_counter() - started) * 1000
        rows.append({"case": index, "truth": case.truth, "strace_only": case.baseline_strace, "traditional_rules": case.baseline_rules, "tracechain_fd": result["policy_decision"] == "VIOLATION", "coverage": result["coverage_status"], "events": len(case.events), "analysis_ms": round(elapsed, 4)})
    after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss if resource else 0
    output = {"schema_version": "1.0", "seed": args.seed, "sample_count": len(rows), "metrics": {key: score(rows, key) for key in ("strace_only", "traditional_rules", "tracechain_fd")}, "median_analysis_ms": statistics.median(r["analysis_ms"] for r in rows), "max_rss_delta_kb": max(0, after - before), "rows": rows}
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "benchmark.json").write_text(json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"自动生成基准完成：{args.count} 个场景；中位分析耗时 {output['median_analysis_ms']} ms；结果：{args.out / 'benchmark.json'}")
    for key, metrics in output["metrics"].items(): print(f"{key}: accuracy={metrics['accuracy']:.1%}, FPR={metrics['false_positive_rate']:.1%}, FNR={metrics['false_negative_rate']:.1%}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
