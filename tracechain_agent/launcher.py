"""通用 Agent 启动包装器：注册身份后以同一 PID exec 目标程序。"""
from __future__ import annotations

import os
import sys

from .runtime import register_agent


def main() -> int:
    command = sys.argv[1:]
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("缺少 Agent 目标程序", file=sys.stderr)
        return 2
    register_agent()
    os.execvpe(command[0], command, os.environ.copy())
    return 127


if __name__ == "__main__":
    raise SystemExit(main())
