#!/usr/bin/env python3
"""真实 Linux 进程映射验收：发现共享 SSL 库并拒绝未加载 SSL 的进程。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import subprocess
import sys

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from tracechain_agent.tls_library import discover_ssl_library


def _worker(load_ssl: bool) -> subprocess.Popen[str]:
    source = (
        "import ssl,sys; ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); "
        "print('READY', flush=True); sys.stdin.read()"
        if load_ssl else
        "import sys; print('READY', flush=True); sys.stdin.read()"
    )
    process = subprocess.Popen(
        [sys.executable, "-B", "-c", source],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True,
    )
    if process.stdout is None or process.stdout.readline().strip() != "READY":
        process.kill()
        raise RuntimeError("受控 TLS 进程未就绪")
    return process


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    output = args.out.resolve()
    if output.exists() and any(output.iterdir()):
        parser.error("拒绝覆盖非空验收目录")
    output.mkdir(parents=True, exist_ok=True)
    summary: dict[str, object] = {
        "schema_version": "tracechain-tls-library-discovery-validation-1.0",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "platform": platform.platform(), "kernel": platform.release(),
        "scope": "process_maps_and_exported_SSL_symbols_only; no_ebpf_probe_loaded",
        "status": "BLOCKED" if platform.system() != "Linux" else "FAIL",
        "checks": {},
    }
    processes: list[subprocess.Popen[str]] = []
    if platform.system() == "Linux":
        try:
            first = _worker(True); processes.append(first)
            second = _worker(True); processes.append(second)
            plain = _worker(False); processes.append(plain)
            library = discover_ssl_library([first.pid, second.pid])
            try:
                discover_ssl_library([plain.pid])
                rejected_plain = False
            except ValueError:
                rejected_plain = True
            summary.update({
                "library": str(library),
                "tracked_process_count": 2,
                "checks": {
                    "two_live_processes_share_verified_library": library.is_file(),
                    "non_ssl_process_rejected": rejected_plain,
                },
            })
            summary["status"] = "PASS" if all(summary["checks"].values()) else "FAIL"
        except (OSError, RuntimeError, ValueError) as exc:
            summary["error"] = str(exc)
        finally:
            for process in processes:
                if process.stdin:
                    process.stdin.close()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
    (output / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"TLS 库发现验收={summary['status']}；证据={output / 'summary.json'}")
    return 0 if summary["status"] == "PASS" else (77 if summary["status"] == "BLOCKED" else 1)


if __name__ == "__main__":
    raise SystemExit(main())
