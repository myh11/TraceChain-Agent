"""面向 strace 文本的保守解析器。无法安全解释的记录会显式报告。"""
from __future__ import annotations

from pathlib import Path
import re

from .model import Event, RawRef

_CALL_RE = re.compile(r"^(?:(?:\d+\.\d+)\s+)?([a-zA-Z_][\w]*)\((.*)\)\s+=\s+(.+?)(?:\s+<[^>]+>)?$")
_RESUMED_RE = re.compile(r"^(?:(?:\d+\.\d+)\s+)?<\.\.\.\s+(\w+)\s+resumed>(.*)$")
_UNFINISHED_RE = re.compile(r"^(?:(?:\d+\.\d+)\s+)?(\w+)\((.*)\s+<unfinished \.\.\.>$")
_PID_PREFIX_RE = re.compile(r"^(\d+)\s+(.*)$")
_TIMESTAMP_RE = re.compile(r"^(\d+\.\d+)\s+")


def _parse_result(text: str) -> tuple[bool, int | None]:
    text = text.strip()
    if text.startswith("-1 ") or text == "-1":
        return False, None
    # -yy 会将返回 FD 标为 `3</path>`；数值仍是第一个有符号整数字段。
    number = re.match(r"[-+]?\d+", text)
    if not number:
        return True, None
    token = number.group(0)
    try:
        return True, int(token, 0)
    except ValueError:
        return True, None


def parse_trace_directory(raw_dir: Path) -> tuple[list[Event], list[str]]:
    """读取 collector 的 trace.log.<pid> 文件，保留每条原始行索引。"""
    events: list[Event] = []
    issues: list[str] = []
    files = sorted(raw_dir.glob("trace.log*"))
    if not files:
        return [], ["未找到 strace 原始日志文件"]
    for file in files:
        suffix = file.name.removeprefix("trace.log")
        pid_match = re.search(r"\.(\d+)$", suffix)
        fixed_pid = int(pid_match.group(1)) if pid_match else None
        combined = file.name == "trace.log"
        if fixed_pid is None and not combined:
            issues.append(f"无法从文件名确定 PID：{file.name}")
            continue
        pending: dict[int, tuple[str, str, int, str]] = {}
        sequences: dict[int, int] = {}
        for line_no, line in enumerate(file.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("strace:"):
                continue
            # `strace -k` 在系统调用后输出 ` > module(symbol) [address]`；
            # 栈帧由 source_mapper 单独关联，不能当成损坏的系统调用记录。
            if not combined and stripped.startswith("> "):
                continue
            if combined:
                pid_prefix = _PID_PREFIX_RE.match(stripped)
                if not pid_prefix:
                    issues.append(f"{file.name}:{line_no} 的合并日志缺少 PID 前缀")
                    continue
                pid = int(pid_prefix.group(1))
                stripped = pid_prefix.group(2)
                if stripped.lstrip().startswith("> "):
                    continue
            else:
                assert fixed_pid is not None
                pid = fixed_pid
            timestamp_match = _TIMESTAMP_RE.match(stripped)
            timestamp = float(timestamp_match.group(1)) if timestamp_match else None
            unfinished = _UNFINISHED_RE.match(stripped)
            if unfinished:
                if pid in pending:
                    issues.append(f"{file.name}:{line_no} 的 PID {pid} 存在嵌套 unfinished 调用")
                pending[pid] = (unfinished.group(1), unfinished.group(2), line_no, line)
                continue
            resumed = _RESUMED_RE.match(stripped)
            if resumed:
                saved = pending.get(pid)
                if saved is None or saved[0] != resumed.group(1):
                    issues.append(f"{file.name}:{line_no} 存在未匹配的 resumed 调用")
                    continue
                name, prefix, start_line, start_raw = saved
                del pending[pid]
                stripped = f"{name}({prefix}{resumed.group(2)}"
                line_no = start_line
                raw = f"{start_raw}\n{line}"
            else:
                raw = line
            if "+++ exited" in stripped or "--- SIG" in stripped or stripped.startswith("strace:"):
                continue
            match = _CALL_RE.match(stripped)
            if not match:
                issues.append(f"{file.name}:{line_no} 无法解析的记录")
                continue
            sequences[pid] = sequences.get(pid, 0) + 1
            seq = sequences[pid]
            ok, value = _parse_result(match.group(3))
            events.append(Event(
                event_id=f"p{pid}:e{seq}", pid=pid, seq=seq, syscall=match.group(1),
                args=match.group(2), ok=ok, value=value, raw=raw,
                ref=RawRef(str(file.relative_to(raw_dir.parent)).replace('\\', '/'), line_no),
                timestamp=timestamp,
            ))
        for pid, saved in sorted(pending.items()):
            issues.append(f"{file.name}:{saved[2]} 的 PID {pid} unfinished 调用缺少 resumed 记录")
    return events, issues


def split_args(text: str) -> list[str]:
    """仅在最外层逗号处分割，兼顾括号和 C 风格字符串。"""
    parts: list[str] = []
    start = depth = 0
    quote = False
    escape = False
    for index, char in enumerate(text):
        if quote:
            if escape:
                escape = False
            elif char == "\\":
                escape = True
            elif char == '"':
                quote = False
        elif char == '"':
            quote = True
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth = max(0, depth - 1)
        elif char == "," and depth == 0:
            parts.append(text[start:index].strip())
            start = index + 1
    parts.append(text[start:].strip())
    return parts


def quoted_first(text: str) -> str | None:
    match = re.search(r'"((?:\\.|[^"\\])*)"', text)
    if not match:
        return None
    # strace 用八进制字节（例如 \345）转义非 ASCII 路径；不能直接按 Unicode
    # 字符解释，否则中文路径无法与策略中的真实 UTF-8 路径匹配。
    source = match.group(1)
    data = bytearray()
    index = 0
    escapes = {"n": b"\n", "r": b"\r", "t": b"\t", "\\": b"\\", '"': b'"'}
    while index < len(source):
        char = source[index]
        if char != "\\":
            data.extend(char.encode("utf-8"))
            index += 1
            continue
        if index + 1 >= len(source):
            data.append(ord("\\"))
            break
        marker = source[index + 1]
        if marker in "01234567":
            digits = marker
            cursor = index + 2
            while cursor < len(source) and cursor < index + 4 and source[cursor] in "01234567":
                digits += source[cursor]
                cursor += 1
            data.append(int(digits, 8))
            index = cursor
        elif marker == "x" and index + 3 < len(source) and all(c in "0123456789abcdefABCDEF" for c in source[index + 2:index + 4]):
            data.append(int(source[index + 2:index + 4], 16))
            index += 4
        else:
            data.extend(escapes.get(marker, marker.encode("utf-8")))
            index += 2
    return data.decode("utf-8", errors="surrogateescape")


def int_arg(value: str) -> int | None:
    value = value.strip()
    # -yy 在 FD 参数后附加 <路径>，例如 3</tmp/file>。
    match = re.match(r"[-+]?(?:0[xX][0-9a-fA-F]+|\d+)", value)
    if not match:
        return None
    try:
        return int(match.group(0), 0)
    except ValueError:
        return None
