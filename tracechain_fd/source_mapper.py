"""把 strace -k 的用户态栈帧关联到分析证据，并用 addr2line 恢复源码位置。"""
from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
from typing import Any


_FRAME_RE = re.compile(r"^(?:\d+\s+)?\s*>\s+(.+?)\((.*?)\)\s+\[(0x[0-9a-fA-F]+)\]\s*$")
_ELF_TYPE_RE = re.compile(r"^\s*Type:\s+(\S+)", re.MULTILINE)
_LOAD_RE = re.compile(r"^\s*LOAD\s+0x[0-9a-fA-F]+\s+(0x[0-9a-fA-F]+)", re.MULTILINE)


def _inside(path: str, root: Path | None) -> bool:
    if root is None or path in {"??", "?"}:
        return False
    try:
        return Path(path).resolve().is_relative_to(root.resolve())
    except (OSError, ValueError):
        return False


def _module_base(module: str, cache: dict[str, int | None]) -> int | None:
    if module in cache:
        return cache[module]
    readelf = shutil.which("readelf")
    if not readelf or not Path(module).is_file():
        cache[module] = None
        return None
    try:
        header = subprocess.run([readelf, "-W", "-h", module], capture_output=True, text=True, timeout=4, check=False)
        program = subprocess.run([readelf, "-W", "-l", module], capture_output=True, text=True, timeout=4, check=False)
    except (OSError, subprocess.SubprocessError):
        cache[module] = None
        return None
    elf_type = _ELF_TYPE_RE.search(header.stdout)
    loads = [int(value, 16) for value in _LOAD_RE.findall(program.stdout)]
    # strace 栈地址是模块相对偏移。ET_EXEC 需要加最低 LOAD 虚拟地址；PIE/共享库从 0 解析。
    base = min(loads) if elf_type and elf_type.group(1) == "EXEC" and loads else 0
    cache[module] = base
    return base


def _resolve_address(
    module: str, address: str, source_root: Path | None,
    base_cache: dict[str, int | None], location_cache: dict[tuple[str, str], dict[str, object]],
) -> dict[str, object]:
    marker = (module, address)
    if marker in location_cache:
        return dict(location_cache[marker])
    result: dict[str, object] = {"resolved": False, "function": None, "source_file": None, "source_line": None, "project_frame": False}
    addr2line = shutil.which("addr2line")
    base = _module_base(module, base_cache)
    if not addr2line or base is None:
        location_cache[marker] = result
        return dict(result)
    try:
        absolute_address = hex(int(address, 16) + base)
        completed = subprocess.run(
            [addr2line, "-f", "-C", "-e", module, absolute_address],
            capture_output=True, text=True, timeout=4, check=False,
        )
        lines = completed.stdout.splitlines()
    except (OSError, ValueError, subprocess.SubprocessError):
        lines = []
    if len(lines) >= 2 and lines[1] not in {"??:0", "??:?", "?:0"}:
        file_text, line_text = lines[1].rsplit(":", 1) if ":" in lines[1] else (lines[1], "")
        line_number = int(line_text) if line_text.isdigit() else None
        result.update({
            "resolved": True, "function": lines[0] if lines[0] != "??" else None,
            "source_file": file_text, "source_line": line_number,
            "project_frame": _inside(file_text, source_root),
        })
    location_cache[marker] = result
    return dict(result)


def build_source_map(
    raw_dir: Path, event_index: dict[str, Any], source_root: Path | None = None,
    *, max_frames_per_event: int = 12,
) -> dict[str, Any]:
    """只映射报告引用的有界事件集合，完整栈原文仍保存在 raw/。"""
    ref_to_event: dict[tuple[str, int], str] = {}
    for event_id, item in event_index.items():
        if isinstance(item, dict) and item.get("file") and item.get("line"):
            ref_to_event[(str(item["file"]), int(item["line"]))] = str(event_id)
    frames_by_event: dict[str, list[dict[str, object]]] = {}
    base_cache: dict[str, int | None] = {}
    location_cache: dict[tuple[str, str], dict[str, object]] = {}
    frame_count = 0
    for raw_file in sorted(raw_dir.glob("trace.log*")):
        relative = str(raw_file.relative_to(raw_dir.parent)).replace("\\", "/")
        current_event: str | None = None
        for line_no, raw_line in enumerate(raw_file.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            referenced = ref_to_event.get((relative, line_no))
            if referenced:
                current_event = referenced
                continue
            match = _FRAME_RE.match(raw_line)
            if not match:
                # 栈帧只属于它前面的那一条系统调用。遇到任何其他 strace
                # 记录就立即切断关联，避免把未被报告引用的并发调用栈误接到
                # 上一个关键事件上。
                if raw_line.strip():
                    current_event = None
                continue
            if current_event is None:
                continue
            bucket = frames_by_event.setdefault(current_event, [])
            if len(bucket) >= max_frames_per_event:
                continue
            module, symbol, address = match.groups()
            resolved = _resolve_address(module, address, source_root, base_cache, location_cache)
            bucket.append({"module": module, "symbol": symbol, "address": address, **resolved})
            frame_count += 1

    event_locations: dict[str, dict[str, object]] = {}
    resolved_events = project_events = exact_source_events = 0
    for event_id, frames in frames_by_event.items():
        project_frames = [frame for frame in frames if frame.get("project_frame")]
        exact_project_frames = [frame for frame in project_frames if frame.get("source_line") is not None]
        resolved_frames = [frame for frame in frames if frame.get("resolved")]
        primary = (exact_project_frames or project_frames or resolved_frames or frames)[0]
        resolved_events += bool(resolved_frames)
        project_events += bool(project_frames)
        exact_source_events += bool(exact_project_frames)
        event_locations[event_id] = {"primary": primary, "frames": frames}
    requested = len(ref_to_event)
    status = "COMPLETE" if requested and exact_source_events == requested else "PARTIAL" if frames_by_event else "UNAVAILABLE"
    return {
        "schema_version": "1.0", "engine": "strace-k+addr2line", "status": status,
        "source_root": str(source_root.resolve()) if source_root else None,
        "summary": {
            "requested_event_count": requested, "stacked_event_count": len(frames_by_event),
            "resolved_event_count": resolved_events, "project_event_count": project_events,
            "exact_source_event_count": exact_source_events,
            "frame_count": frame_count,
            "project_coverage_rate": round(project_events / requested * 100, 2) if requested else 0.0,
            "exact_source_coverage_rate": round(exact_source_events / requested * 100, 2) if requested else 0.0,
        },
        "event_locations": event_locations,
        "limitations": [
            "仅映射 strace -k 实际捕获且仍被报告引用的用户态栈帧。",
            "缺少调试符号、内联优化、静态剥离或直接系统调用可能只能恢复模块与符号。",
            "源码位置是诊断线索，应用补丁前仍需开发者确认。",
        ],
    }
