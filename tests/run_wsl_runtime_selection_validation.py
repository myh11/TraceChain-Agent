from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import subprocess
import sys
import uuid


PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from webapp.server import (
    _clean_task_log, _probe_wsl_distribution, _select_wsl_distribution,
    _task_command, _wsl_distributions, _wsl_project_path,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="多 WSL 发行版能力选择与真实 Web 任务验收")
    parser.add_argument("--out", type=Path, default=Path("runs/wsl-runtime-selection-final"))
    args = parser.parse_args()
    if platform.system() != "Windows":
        print("该验收只适用于 Windows 多 WSL 发行版调度", file=sys.stderr)
        return 77
    output = args.out.resolve()
    if output.exists() and any(output.iterdir()):
        print(f"拒绝复用非空证据目录：{output}", file=sys.stderr)
        return 2
    output.mkdir(parents=True, exist_ok=True)
    project_linux = _wsl_project_path()
    candidates = _wsl_distributions()
    probes: dict[str, dict[str, object]] = {}
    for name in candidates:
        passed, detail = _probe_wsl_distribution(name, project_linux)
        probes[name] = {"passed": passed, "detail": detail}
    _select_wsl_distribution.cache_clear()
    selected = _select_wsl_distribution()
    task_id = "wsl-selection-" + uuid.uuid4().hex[:12]
    command = _task_command("agent", "normal", task_id)
    completed = subprocess.run(command, cwd=PROJECT, capture_output=True, check=False)
    stdout = _clean_task_log(completed.stdout.decode("utf-8", errors="replace"))
    stderr = _clean_task_log(completed.stderr.decode("utf-8", errors="replace"))
    task_root = PROJECT / "runs" / "online-tasks" / task_id
    result_path = task_root / "summary.json"
    result: dict[str, object] = {}
    if result_path.is_file():
        candidate = json.loads(result_path.read_text(encoding="utf-8"))
        if isinstance(candidate, dict):
            result = candidate
    runs = result.get("runs") if isinstance(result.get("runs"), list) else []
    normal = runs[0] if len(runs) == 1 and isinstance(runs[0], dict) else {}
    checks = {
        "multiple_distributions_discovered": len(candidates) >= 2,
        "selected_distribution_passed_probe": probes.get(selected, {}).get("passed") is True,
        "command_records_selected_distribution": len(command) >= 3 and command[:3] == ["wsl.exe", "-d", selected],
        "real_task_exit_zero": completed.returncode == 0,
        "normal_workload_passed": result.get("status") == "PASS" and normal.get("passed") is True,
        "real_strace_backend": normal.get("backend") == "strace",
        "coverage_complete": (normal.get("checks") or {}).get("coverage_complete") is True,
        "function_preserved": (normal.get("checks") or {}).get("function_preserved") is True,
    }
    summary = {
        "schema_version": "tracechain-wsl-runtime-selection-1.0",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "status": "PASS" if all(checks.values()) else "FAIL",
        "project_linux_path": project_linux,
        "candidates": candidates,
        "probes": probes,
        "selected_distribution": selected,
        "command": command,
        "task_id": task_id,
        "task_summary": str(result_path),
        "returncode": completed.returncode,
        "checks": checks,
        "stdout_tail": stdout[-4000:],
        "stderr_tail": stderr[-4000:],
    }
    (output / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8",
    )
    print(json.dumps({"status": summary["status"], "selected": selected, "checks": checks}, ensure_ascii=False))
    return 0 if summary["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
