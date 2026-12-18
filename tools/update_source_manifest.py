#!/usr/bin/env python3
"""Rehash the existing release manifest and include newly added source files."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path


PROJECT = Path(__file__).resolve().parents[1]
MANIFEST = PROJECT / "SHA256SUMS.txt"
SOURCE_DIRS = ("docs", "ebpf", "examples", "frontend", "prototype", "tests", "tools", "tracechain_agent", "tracechain_fd", "webapp")
SOURCE_SUFFIXES = {".py", ".c", ".h", ".sh", ".ps1", ".bat", ".js", ".mjs", ".css", ".html", ".json", ".md", ".png"}
# This append-only operational log is updated after acceptance.  Runtime
# source, tests, policies and fixed documentation remain manifest-bound.
MUTABLE_STATUS_FILES = {"docs/DEVELOPMENT_STATUS.md"}


def main() -> int:
    existing = {
        relative for line in MANIFEST.read_text(encoding="utf-8").splitlines()
        for digest, separator, relative in [line.partition("  ")]
        if separator and len(digest) == 64 and relative not in MUTABLE_STATUS_FILES
    }
    added: set[str] = set()
    for directory in SOURCE_DIRS:
        for current, folders, files in os.walk(PROJECT / directory):
            folders[:] = [name for name in folders if name not in {"__pycache__", "data", "build", ".git"}]
            for name in files:
                path = Path(current) / name
                if path.suffix in SOURCE_SUFFIXES and path.is_file():
                    relative = path.relative_to(PROJECT).as_posix()
                    if relative not in MUTABLE_STATUS_FILES:
                        added.add(relative)
    paths = sorted(existing | added)
    lines: list[str] = []
    for relative in paths:
        target = (PROJECT / relative).resolve()
        if PROJECT not in target.parents or not target.is_file():
            raise ValueError(f"清单路径无效：{relative}")
        lines.append(f"{hashlib.sha256(target.read_bytes()).hexdigest()}  {relative}")
    MANIFEST.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"源码清单已更新：{len(lines)} 项")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
