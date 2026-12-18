#!/usr/bin/env python3
"""比较完整重放与持久化增量引擎空轮询的真实开销。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import statistics
import sys
import time

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from tracechain_fd.analyzer import analyze, load_policy
from tracechain_fd.streaming import IncrementalRun
from tracechain_fd.trace_parser import parse_trace_directory


def elapsed_ms(callable_object) -> float:
    started = time.perf_counter()
    callable_object()
    return (time.perf_counter() - started) * 1000


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True, help="包含 raw、policy.json 和 result.json 的完成运行目录")
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--idle-polls", type=int, default=100)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    run = args.run.resolve()
    if args.repeat < 1 or args.idle_polls < 1:
        parser.error("repeat 和 idle-polls 必须大于零")
    for required in (run / "raw", run / "policy.json", run / "result.json"):
        if not required.exists():
            parser.error(f"缺少运行证据：{required}")

    expected = json.loads((run / "result.json").read_text(encoding="utf-8"))
    policy = load_policy(run / "policy.json", {})
    replay_samples = []
    for _ in range(args.repeat):
        def replay() -> None:
            events, issues = parse_trace_directory(run / "raw")
            analyze(events, policy, issues)
        replay_samples.append(elapsed_ms(replay))

    stream = IncrementalRun(run)
    initial_ms = elapsed_ms(lambda: stream.poll(final=True))
    stream_result = stream.analyzer.snapshot(in_progress=False)
    bytes_before_idle = stream.reader.total_bytes_read
    idle_samples = [elapsed_ms(lambda: stream.poll(final=True)) for _ in range(args.idle_polls)]
    idle_bytes = stream.reader.total_bytes_read - bytes_before_idle
    consistent = (
        stream_result["policy_decision"] == expected.get("policy_decision")
        and stream_result["finding_count"] == len(expected.get("findings") or [])
        and stream.reader.total_events == int(expected.get("event_count") or 0)
    )
    replay_median = statistics.median(replay_samples)
    idle_median = statistics.median(idle_samples)

    checkpoint_stream = IncrementalRun(run, restore_checkpoint=False)
    checkpoint_create_ms = elapsed_ms(checkpoint_stream.poll)
    checkpoint_bytes = checkpoint_stream.checkpoint_path.stat().st_size
    restored_holder: dict[str, IncrementalRun] = {}

    def restore() -> None:
        restored_holder["stream"] = IncrementalRun(run)

    checkpoint_restore_ms = elapsed_ms(restore)
    restored_poll = restored_holder["stream"].poll()
    checkpoint_stream.checkpoint_path.unlink(missing_ok=True)
    restore_consistent = (
        restored_poll["bytes_this_poll"] == 0
        and restored_poll["event_count"] == int(expected.get("event_count") or 0)
        and restored_poll["recovery_count"] == 1
    )
    result = {
        "schema_version": "1.0",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "run": str(run),
        "event_count": stream.reader.total_events,
        "raw_bytes": stream.reader.total_bytes_read,
        "repeat": args.repeat,
        "idle_polls": args.idle_polls,
        "full_replay_ms": {"samples": replay_samples, "median": replay_median},
        "incremental_initial_ms": initial_ms,
        "incremental_idle_poll_ms": {"samples": idle_samples, "median": idle_median},
        "avoided_replay_ratio": replay_median / idle_median if idle_median else None,
        "bytes_read_during_idle_polls": idle_bytes,
        "checkpoint": {
            "bytes": checkpoint_bytes,
            "create_ms": checkpoint_create_ms,
            "restore_ms": checkpoint_restore_ms,
            "post_restore_bytes_read": restored_poll["bytes_this_poll"],
            "consistent": restore_consistent,
        },
        "stream_consistent": consistent,
    }
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if consistent and restore_consistent else 1


if __name__ == "__main__":
    raise SystemExit(main())
