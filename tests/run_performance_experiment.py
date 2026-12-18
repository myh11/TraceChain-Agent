#!/usr/bin/env python3
"""测量受控程序直接运行与 TraceChain-FD strace 采集的真实耗时差异。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from html import escape
import hashlib
import json
import math
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import uuid

from tracechain_fd.cli import _build_fixture
from tracechain_fd.collector import collect


PROJECT = Path(__file__).resolve().parents[1]


def tool_version(command: list[str]) -> str:
    proc = subprocess.run(command, text=True, capture_output=True, timeout=10, check=False)
    return (proc.stdout or proc.stderr).splitlines()[0] if proc.returncode == 0 and (proc.stdout or proc.stderr) else "未知"


def stats(samples: list[float]) -> dict[str, float]:
    ordered = sorted(samples)
    p95_index = max(0, math.ceil(len(ordered) * 0.95) - 1)
    return {
        "minimum_ms": round(ordered[0], 3),
        "median_ms": round(statistics.median(ordered), 3),
        "p95_ms": round(ordered[p95_index], 3),
        "maximum_ms": round(ordered[-1], 3),
    }


def timed_direct(command: list[str], cwd: Path) -> tuple[float, subprocess.CompletedProcess[str]]:
    start = time.perf_counter_ns()
    proc = subprocess.run(command, cwd=cwd, text=True, capture_output=True, timeout=30, check=False, close_fds=True)
    return (time.perf_counter_ns() - start) / 1_000_000, proc


def write_html(payload: dict[str, object], destination: Path) -> None:
    direct = payload["direct"]
    traced = payload["traced"]
    assert isinstance(direct, dict) and isinstance(traced, dict)
    rows = "".join(
        f"<tr><td>{label}</td><td>{direct[key]:.3f}</td><td>{traced[key]:.3f}</td></tr>"
        for key, label in (("minimum_ms", "最小值"), ("median_ms", "中位数"), ("p95_ms", "P95"), ("maximum_ms", "最大值"))
    )
    html = f"""<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>TraceChain-FD 性能实验</title>
<style>body{{font:16px system-ui;margin:2rem;color:#172033;max-width:960px}}table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #b9c5d6;padding:.55rem;text-align:left}}th{{background:#eaf2ff}}strong{{color:#174f8a}}</style>
<h1>TraceChain-FD 采集开销实验</h1>
<p>重复次数：{payload['repeat']}。同一已编译受控程序分别直接执行和通过 strace 跟踪；不含编译、离线分析及报告生成时间。</p>
<table><tr><th>统计量</th><th>直接运行（ms）</th><th>strace 采集（ms）</th></tr>{rows}</table>
<p>中位数额外耗时：<strong>{payload['median_added_ms']:.3f} ms</strong>；中位数倍率：<strong>{payload['median_ratio']:.3f}×</strong>。</p>
<h2>环境</h2><pre>{escape(json.dumps(payload['environment'], ensure_ascii=False, indent=2))}</pre>
<p>限制：结果仅代表本机 WSL2、该无害短生命周期样例和本次运行，不能外推到通用工作负载。</p></html>"""
    destination.write_text(html, encoding="utf-8")


def execute(output: Path, repeat: int) -> None:
    output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="tracechain-fd-performance-") as temporary:
        work = Path(temporary)
        executable, helper = _build_fixture(PROJECT, work / "build")
        secret = work / "fake_secret.txt"
        secret.write_text("FAKE_EDUCATIONAL_DATA_ONLY\n", encoding="utf-8")
        secret.chmod(0o600)

        warmup_truth = work / "warmup.truth.json"
        _, warmup = timed_direct([str(executable), "protected", str(secret), str(helper), str(warmup_truth)], work)
        if warmup.returncode != 0 or warmup.stdout != "HELPER_OK\n":
            raise RuntimeError("预热运行失败")

        direct_samples: list[float] = []
        for index in range(repeat):
            truth = work / f"direct-{index}.truth.json"
            elapsed, proc = timed_direct([str(executable), "protected", str(secret), str(helper), str(truth)], work)
            if proc.returncode != 0 or proc.stdout != "HELPER_OK\n" or not truth.is_file():
                raise RuntimeError(f"第 {index + 1} 次直接运行失败")
            direct_samples.append(elapsed)

        traced_samples: list[float] = []
        raw_bytes: list[int] = []
        for index in range(repeat):
            truth = work / f"traced-{index}.truth.json"
            run_dir = work / f"trace-{index}"
            start = time.perf_counter_ns()
            metadata = collect([str(executable), "protected", str(secret), str(helper), str(truth)], run_dir, 30)
            elapsed = (time.perf_counter_ns() - start) / 1_000_000
            if metadata.get("returncode") != 0 or metadata.get("stdout") != "HELPER_OK\n" or not truth.is_file():
                raise RuntimeError(f"第 {index + 1} 次 strace 采集失败")
            traced_samples.append(elapsed)
            raw_bytes.append(int(metadata["raw_bytes"]))

    direct_summary = stats(direct_samples)
    traced_summary = stats(traced_samples)
    direct_median = direct_summary["median_ms"]
    traced_median = traced_summary["median_ms"]
    payload: dict[str, object] = {
        "schema_version": "1.0",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "repeat": repeat,
        "scope": "仅测量已编译 protected 受控样例的直接执行与 strace -ff 采集；不含编译、分析和报告生成",
        "direct": direct_summary,
        "traced": traced_summary,
        "median_added_ms": round(traced_median - direct_median, 3),
        "median_ratio": round(traced_median / direct_median, 3),
        "mean_raw_bytes": round(statistics.mean(raw_bytes), 1),
        "samples_ms": {
            "direct": [round(value, 3) for value in direct_samples],
            "traced": [round(value, 3) for value in traced_samples],
        },
        "environment": {
            "system": platform.system(),
            "kernel": platform.release(),
            "python": platform.python_version(),
            "gcc": tool_version([shutil.which("gcc") or "gcc", "--version"]),
            "strace": tool_version([shutil.which("strace") or "strace", "--version"]),
            "fixture_source_sha256": hashlib.sha256((PROJECT / "prototype" / "fd_demo.c").read_bytes()).hexdigest(),
        },
    }
    (output / "performance.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    write_html(payload, output / "performance.html")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeat", type=int, default=10)
    parser.add_argument("--out", type=Path, help="持久化结果的父目录；省略时使用临时目录")
    ns = parser.parse_args()
    if not 3 <= ns.repeat <= 100:
        parser.error("--repeat 必须在 3 到 100 之间")
    if platform.system() != "Linux" or shutil.which("strace") is None or shutil.which("gcc") is None:
        print("跳过性能实验：需要 Linux、gcc 和 PATH 中的 strace。")
        return 77
    try:
        if ns.out is None:
            with tempfile.TemporaryDirectory(prefix="tracechain-fd-performance-result-") as temporary:
                execute(Path(temporary) / "performance", ns.repeat)
        else:
            parent = ns.out.resolve()
            parent.mkdir(parents=True, exist_ok=True)
            output = parent / f"performance-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
            execute(output, ns.repeat)
            print(f"性能实验目录：{output}")
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as exc:
        print(f"性能实验失败：{exc}", file=sys.stderr)
        return 1
    print(f"性能实验完成：直接运行与 strace 采集各 {ns.repeat} 次。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
