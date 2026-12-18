"""从目标进程的实际内存映射定位可附加的 SSL 明文函数。

自动发现只覆盖导出 OpenSSL 兼容 SSL_read/SSL_write ABI 的 ELF；
静态且剥离符号的 TLS 实现必须显式报告为不支持。
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess


_SYMBOL = re.compile(r"\b(SSL_(?:read|write)(?:_ex)?)\b")
_SEND = {"SSL_write", "SSL_write_ex"}
_RECEIVE = {"SSL_read", "SSL_read_ex"}


def _mapped_candidates(pid: int) -> set[Path]:
    """仅接受仍可按设备号和 inode 验证的目标进程映射。"""
    try:
        lines = (Path("/proc") / str(pid) / "maps").read_text(
            encoding="utf-8", errors="replace"
        ).splitlines()
    except OSError as exc:
        raise ValueError(f"无法读取目标 PID {pid} 的内存映射：{exc}") from exc
    candidates: set[Path] = set()
    for line in lines:
        fields = line.split(maxsplit=5)
        if len(fields) < 6 or "x" not in fields[1]:
            continue
        raw_path = fields[5]
        if not raw_path.startswith("/") or raw_path.endswith(" (deleted)"):
            continue
        name = Path(raw_path).name.lower()
        if "ssl" not in name and "boring" not in name:
            continue
        try:
            major_hex, minor_hex = fields[3].split(":", 1)
            inode = int(fields[4])
            resolved = Path(raw_path).resolve(strict=True)
            stat = resolved.stat()
            if (
                resolved.is_file() and inode == stat.st_ino
                and int(major_hex, 16) == os.major(stat.st_dev)
                and int(minor_hex, 16) == os.minor(stat.st_dev)
            ):
                candidates.add(resolved)
        except (OSError, ValueError):
            continue
    return candidates


def _ssl_symbols(library: Path, nm_binary: str) -> set[str]:
    try:
        result = subprocess.run(
            [nm_binary, "-D", "--defined-only", str(library)],
            text=True, capture_output=True, check=False, timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"无法检查 TLS 库的导出符号 {library}: {exc}") from exc
    if result.returncode:
        return set()
    return {match.group(1) for match in _SYMBOL.finditer(result.stdout)}


def discover_ssl_library(pids: list[int]) -> Path:
    """为一组目标进程选择同一个已映射、可双向附加的共享库。"""
    if not pids or any(pid <= 0 for pid in pids):
        raise ValueError("自动发现 TLS 库需要至少一个有效 PID")
    nm_binary = shutil.which("nm")
    if not nm_binary:
        raise ValueError("自动发现 TLS 库需要 nm；可显式传入 --library 绝对路径")
    common: set[Path] | None = None
    for pid in pids:
        mapped = _mapped_candidates(pid)
        common = mapped if common is None else common & mapped
    compatible = []
    for library in sorted(common or set()):
        symbols = _ssl_symbols(library, nm_binary)
        if symbols & _SEND and symbols & _RECEIVE:
            compatible.append(library)
    if len(compatible) != 1:
        detail = "没有" if not compatible else "多个：" + "、".join(map(str, compatible))
        raise ValueError(
            f"目标进程中{detail}可验证的 SSL_read/SSL_write 兼容库；"
            "请检查实际 TLS 实现，不能把无采集结果当成安全通过"
        )
    return compatible[0]
