"""将 runs/ 中的真实结果同步到本地 SQLite 索引。"""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any


SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_path TEXT NOT NULL UNIQUE,
    run_id TEXT NOT NULL,
    fixture_case TEXT,
    created_utc TEXT,
    policy_decision TEXT NOT NULL,
    repair_status TEXT,
    function_status TEXT,
    coverage_status TEXT,
    pipeline_status TEXT,
    finding_count INTEGER NOT NULL,
    issue_count INTEGER NOT NULL,
    event_count INTEGER NOT NULL,
    report_exists INTEGER NOT NULL,
    source_mtime_ns INTEGER,
    updated_utc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_runs_created ON runs(created_utc DESC);
CREATE INDEX IF NOT EXISTS idx_runs_decision ON runs(policy_decision);
CREATE TABLE IF NOT EXISTS agent_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_path TEXT NOT NULL UNIQUE,
    run_id TEXT NOT NULL,
    created_utc TEXT,
    decision TEXT NOT NULL,
    coverage_complete INTEGER NOT NULL,
    function_status TEXT,
    event_count INTEGER NOT NULL,
    agent_count INTEGER NOT NULL,
    alert_count INTEGER NOT NULL,
    agents_json TEXT NOT NULL,
    collector_backend TEXT,
    report_exists INTEGER NOT NULL,
    source_mtime_ns INTEGER,
    updated_utc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent_runs_created ON agent_runs(created_utc DESC);
CREATE INDEX IF NOT EXISTS idx_agent_runs_decision ON agent_runs(decision);
CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    scenario TEXT NOT NULL,
    status TEXT NOT NULL,
    stage TEXT NOT NULL,
    command_preview TEXT NOT NULL,
    log_path TEXT,
    result_path TEXT,
    event_count INTEGER NOT NULL DEFAULT 0,
    raw_bytes INTEGER NOT NULL DEFAULT 0,
    process_count INTEGER NOT NULL DEFAULT 0,
    live_decision TEXT,
    live_coverage TEXT,
    live_finding_count INTEGER NOT NULL DEFAULT 0,
    analysis_mode TEXT NOT NULL DEFAULT 'incremental',
    stream_consistent INTEGER,
    process_pid INTEGER,
    checkpoint_status TEXT,
    checkpoint_bytes INTEGER NOT NULL DEFAULT 0,
    recovery_count INTEGER NOT NULL DEFAULT 0,
    live_graph_json TEXT,
    live_metrics_json TEXT,
    returncode INTEGER,
    error TEXT,
    created_utc TEXT NOT NULL,
    started_utc TEXT,
    finished_utc TEXT,
    updated_utc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tasks_created ON tasks(created_utc DESC);
"""


def connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row
    connection.executescript(SCHEMA)
    existing = {row[1] for row in connection.execute("PRAGMA table_info(tasks)")}
    for name in ("event_count", "raw_bytes", "process_count", "live_finding_count", "checkpoint_bytes", "recovery_count"):
        if name not in existing:
            connection.execute(f"ALTER TABLE tasks ADD COLUMN {name} INTEGER NOT NULL DEFAULT 0")
    for name in ("live_decision", "live_coverage", "checkpoint_status", "live_graph_json", "live_metrics_json"):
        if name not in existing:
            connection.execute(f"ALTER TABLE tasks ADD COLUMN {name} TEXT")
    if "analysis_mode" not in existing:
        connection.execute("ALTER TABLE tasks ADD COLUMN analysis_mode TEXT NOT NULL DEFAULT 'incremental'")
    if "stream_consistent" not in existing:
        connection.execute("ALTER TABLE tasks ADD COLUMN stream_consistent INTEGER")
    if "process_pid" not in existing:
        connection.execute("ALTER TABLE tasks ADD COLUMN process_pid INTEGER")
    for table in ("runs", "agent_runs"):
        columns = {row[1] for row in connection.execute(f"PRAGMA table_info({table})")}
        if "source_mtime_ns" not in columns:
            connection.execute(f"ALTER TABLE {table} ADD COLUMN source_mtime_ns INTEGER")
    connection.commit()
    return connection


def _read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path} 的顶层必须是对象")
    return value


def sync_agent_runs(connection: sqlite3.Connection, runs_dir: Path) -> dict[str, int]:
    """把多智能体跨层分析结果同步到独立索引，避免与 FD 结果混淆。"""
    seen: set[str] = set()
    imported = errors = 0
    now = datetime.now(timezone.utc).isoformat()
    cached = {
        str(row["source_path"]): int(row["source_mtime_ns"] or 0)
        for row in connection.execute("SELECT source_path, source_mtime_ns FROM agent_runs")
    }
    for result_path in sorted(runs_dir.rglob("agent-result.json")) if runs_dir.exists() else []:
        run_dir = result_path.parent
        source_path = run_dir.relative_to(runs_dir).as_posix()
        try:
            signature = max(
                path.stat().st_mtime_ns for path in (
                    result_path, run_dir / "agent-manifest.json", run_dir / "agent-report.html"
                ) if path.exists()
            )
            if cached.get(source_path) == signature:
                seen.add(source_path); imported += 1
                continue
            result = _read_json(result_path)
            manifest_path = run_dir / "agent-manifest.json"
            manifest = _read_json(manifest_path) if manifest_path.is_file() else {}
            summary_value = result.get("summary")
            coverage_value = result.get("coverage")
            collection_value = result.get("collection")
            summary_value = summary_value if isinstance(summary_value, dict) else {}
            coverage_value = coverage_value if isinstance(coverage_value, dict) else {}
            collection_value = collection_value if isinstance(collection_value, dict) else {}
            agents = summary_value.get("agents")
            if not isinstance(agents, list):
                agents = []
            backend = collection_value.get("backend") or manifest.get("collector_backend")
            created = manifest.get("created_utc")
            if not created:
                created = datetime.fromtimestamp(result_path.stat().st_mtime, timezone.utc).isoformat()
            values = (
                source_path,
                str(result.get("run_id") or manifest.get("run_id") or run_dir.name),
                created,
                str(result.get("decision") or "INCONCLUSIVE"),
                int(coverage_value.get("complete") is True),
                result.get("function_status"),
                int(summary_value.get("event_count") or 0),
                int(summary_value.get("agent_count") or 0),
                int(summary_value.get("alert_count") or 0),
                json.dumps([str(item) for item in agents[:100]], ensure_ascii=False),
                str(backend) if backend else None,
                int((run_dir / "agent-report.html").is_file()),
                signature,
                now,
            )
            connection.execute(
                """INSERT INTO agent_runs (
                    source_path, run_id, created_utc, decision, coverage_complete,
                    function_status, event_count, agent_count, alert_count, agents_json,
                    collector_backend, report_exists, source_mtime_ns, updated_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(source_path) DO UPDATE SET
                    run_id=excluded.run_id, created_utc=excluded.created_utc,
                    decision=excluded.decision, coverage_complete=excluded.coverage_complete,
                    function_status=excluded.function_status, event_count=excluded.event_count,
                    agent_count=excluded.agent_count, alert_count=excluded.alert_count,
                    agents_json=excluded.agents_json, collector_backend=excluded.collector_backend,
                    report_exists=excluded.report_exists, source_mtime_ns=excluded.source_mtime_ns,
                    updated_utc=excluded.updated_utc""",
                values,
            )
            seen.add(source_path)
            imported += 1
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            errors += 1
    if seen:
        placeholders = ",".join("?" for _ in seen)
        connection.execute(
            f"DELETE FROM agent_runs WHERE source_path NOT IN ({placeholders})",
            tuple(sorted(seen)),
        )
    else:
        connection.execute("DELETE FROM agent_runs")
    connection.commit()
    return {"agent_imported": imported, "agent_errors": errors}


def sync_runs(connection: sqlite3.Connection, runs_dir: Path) -> dict[str, int]:
    """重建派生索引；损坏结果会被跳过并计入 errors。"""
    seen: set[str] = set()
    imported = errors = 0
    now = datetime.now(timezone.utc).isoformat()
    cached = {
        str(row["source_path"]): int(row["source_mtime_ns"] or 0)
        for row in connection.execute("SELECT source_path, source_mtime_ns FROM runs")
    }
    for result_path in sorted(runs_dir.rglob("result.json")) if runs_dir.exists() else []:
        run_dir = result_path.parent
        source_path = run_dir.relative_to(runs_dir).as_posix()
        try:
            signature = max(
                path.stat().st_mtime_ns for path in (
                    result_path, run_dir / "manifest.json", run_dir / "report.html"
                ) if path.exists()
            )
            if cached.get(source_path) == signature:
                seen.add(source_path); imported += 1
                continue
            result = _read_json(result_path)
            manifest_path = run_dir / "manifest.json"
            manifest = _read_json(manifest_path) if manifest_path.is_file() else {}
            verification = result.get("verification") if isinstance(result.get("verification"), dict) else {}
            values = (
                source_path,
                str(result.get("run_id") or run_dir.name),
                manifest.get("fixture_case"),
                manifest.get("created_utc"),
                str(result.get("policy_decision") or "INCONCLUSIVE"),
                verification.get("repair_status"),
                verification.get("function_status"),
                result.get("coverage_status"),
                result.get("pipeline_status"),
                len(result.get("findings") or []),
                len(result.get("issues") or []),
                int(result.get("event_count") or 0),
                int((run_dir / "report.html").is_file()),
                signature,
                now,
            )
            connection.execute(
                """INSERT INTO runs (
                    source_path, run_id, fixture_case, created_utc, policy_decision,
                    repair_status, function_status, coverage_status, pipeline_status,
                    finding_count, issue_count, event_count, report_exists, source_mtime_ns, updated_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(source_path) DO UPDATE SET
                    run_id=excluded.run_id, fixture_case=excluded.fixture_case,
                    created_utc=excluded.created_utc, policy_decision=excluded.policy_decision,
                    repair_status=excluded.repair_status, function_status=excluded.function_status,
                    coverage_status=excluded.coverage_status, pipeline_status=excluded.pipeline_status,
                    finding_count=excluded.finding_count, issue_count=excluded.issue_count,
                    event_count=excluded.event_count, report_exists=excluded.report_exists,
                    source_mtime_ns=excluded.source_mtime_ns, updated_utc=excluded.updated_utc""",
                values,
            )
            seen.add(source_path)
            imported += 1
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            errors += 1
    if seen:
        placeholders = ",".join("?" for _ in seen)
        connection.execute(f"DELETE FROM runs WHERE source_path NOT IN ({placeholders})", tuple(sorted(seen)))
    else:
        connection.execute("DELETE FROM runs")
    connection.commit()
    # 维持既有 API 契约；多智能体结果同时同步到独立表，但不改变旧调用方返回值。
    sync_agent_runs(connection, runs_dir)
    return {"imported": imported, "errors": errors}


def page_runs(
    connection: sqlite3.Connection,
    limit: int = 25,
    decision: str | None = None,
    search: str | None = None,
    cursor: int | None = None,
) -> dict[str, Any]:
    """使用稳定的主键游标返回运行档案，不把整个证据库载入内存。"""
    limit = max(1, min(limit, 200))
    filters: list[str] = []
    parameters: list[Any] = []
    if decision:
        filters.append("policy_decision=?")
        parameters.append(decision)
    normalized_search = (search or "").strip()[:200]
    if normalized_search:
        filters.append("(fixture_case LIKE ? ESCAPE '\\' OR run_id LIKE ? ESCAPE '\\')")
        escaped = normalized_search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{escaped}%"
        parameters.extend((pattern, pattern))

    where = f" WHERE {' AND '.join(filters)}" if filters else ""
    total = int(connection.execute(f"SELECT COUNT(*) FROM runs{where}", parameters).fetchone()[0])
    current_cursor = int(cursor) if cursor is not None else None
    page_filters = list(filters)
    page_parameters = list(parameters)
    if current_cursor is not None:
        page_filters.append("id < ?")
        page_parameters.append(current_cursor)
    page_where = f" WHERE {' AND '.join(page_filters)}" if page_filters else ""
    rows = connection.execute(
        f"SELECT * FROM runs{page_where} ORDER BY id DESC LIMIT ?",
        (*page_parameters, limit + 1),
    ).fetchall()
    has_more = len(rows) > limit
    items = [dict(row) for row in rows[:limit]]
    next_cursor = int(items[-1]["id"]) if has_more and items else None

    previous_cursor = None
    page = 1
    if current_cursor is not None:
        before_filters = [*filters, "id >= ?"]
        before_where = f" WHERE {' AND '.join(before_filters)}"
        before_count = int(connection.execute(
            f"SELECT COUNT(*) FROM runs{before_where}", (*parameters, current_cursor)
        ).fetchone()[0])
        page = before_count // limit + 1
        previous_filters = [*filters, "id > ?"]
        previous_where = f" WHERE {' AND '.join(previous_filters)}"
        previous = connection.execute(
            f"SELECT id FROM runs{previous_where} ORDER BY id ASC LIMIT 1 OFFSET ?",
            (*parameters, current_cursor, limit - 1),
        ).fetchone()
        previous_cursor = int(previous[0]) if previous else None

    page_count = max(1, (total + limit - 1) // limit)
    return {
        "items": items,
        "total": total,
        "limit": limit,
        "page": min(page, page_count),
        "page_count": page_count,
        "cursor": current_cursor,
        "previous_cursor": previous_cursor,
        "next_cursor": next_cursor,
        "has_more": has_more,
    }


def list_runs(connection: sqlite3.Connection, limit: int = 200, decision: str | None = None) -> list[dict[str, Any]]:
    """兼容原有调用；新接口应使用 page_runs 获取分页元数据。"""
    remaining = max(1, min(limit, 1000))
    items: list[dict[str, Any]] = []
    cursor: int | None = None
    while remaining > 0:
        page = page_runs(connection, min(remaining, 200), decision=decision, cursor=cursor)
        batch = page["items"]
        items.extend(batch)
        remaining -= len(batch)
        cursor = page["next_cursor"]
        if not batch or cursor is None:
            break
    return items


def summary(connection: sqlite3.Connection) -> dict[str, Any]:
    counts = {row["policy_decision"]: row["count"] for row in connection.execute(
        "SELECT policy_decision, COUNT(*) AS count FROM runs GROUP BY policy_decision"
    )}
    total = connection.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
    latest = connection.execute("SELECT MAX(updated_utc) FROM runs").fetchone()[0]
    totals = connection.execute(
        "SELECT COALESCE(SUM(event_count), 0), COALESCE(SUM(finding_count), 0), "
        "COALESCE(SUM(issue_count), 0), "
        "COALESCE(SUM(CASE WHEN coverage_status='within_declared_scope' THEN 1 ELSE 0 END), 0) "
        "FROM runs"
    ).fetchone()
    return {
        "total": total, "decisions": counts, "last_sync_utc": latest,
        "event_total": int(totals[0]), "finding_total": int(totals[1]),
        "issue_total": int(totals[2]), "complete_coverage_total": int(totals[3]),
    }


def get_run(connection: sqlite3.Connection, record_id: int) -> dict[str, Any] | None:
    row = connection.execute("SELECT * FROM runs WHERE id=?", (record_id,)).fetchone()
    return dict(row) if row else None


def page_agent_runs(
    connection: sqlite3.Connection,
    limit: int = 20,
    decision: str | None = None,
) -> dict[str, Any]:
    """返回有界的多智能体运行摘要；完整事件仍保留在 runs/。"""
    limit = max(1, min(int(limit), 100))
    parameters: list[Any] = []
    where = ""
    if decision:
        where = " WHERE decision=?"
        parameters.append(decision)
    total = int(connection.execute(f"SELECT COUNT(*) FROM agent_runs{where}", parameters).fetchone()[0])
    rows = connection.execute(
        f"SELECT * FROM agent_runs{where} ORDER BY id DESC LIMIT ?",
        (*parameters, limit),
    ).fetchall()
    items: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        try:
            item["agents"] = json.loads(str(item.pop("agents_json")))
        except (ValueError, TypeError, json.JSONDecodeError):
            item["agents"] = []
        item["coverage_complete"] = bool(item["coverage_complete"])
        item["report_exists"] = bool(item["report_exists"])
        items.append(item)
    return {"items": items, "total": total, "limit": limit}


def agent_summary(connection: sqlite3.Connection) -> dict[str, Any]:
    counts = {
        row["decision"]: int(row["count"])
        for row in connection.execute(
            "SELECT decision, COUNT(*) AS count FROM agent_runs GROUP BY decision"
        )
    }
    totals = connection.execute(
        "SELECT COUNT(*), COALESCE(SUM(event_count), 0), COALESCE(SUM(agent_count), 0), "
        "COALESCE(SUM(alert_count), 0), "
        "COALESCE(SUM(CASE WHEN coverage_complete=1 THEN 1 ELSE 0 END), 0), "
        "MAX(updated_utc) FROM agent_runs"
    ).fetchone()
    return {
        "total": int(totals[0]),
        "decisions": counts,
        "event_total": int(totals[1]),
        "agent_total": int(totals[2]),
        "alert_total": int(totals[3]),
        "complete_coverage_total": int(totals[4]),
        "last_sync_utc": totals[5],
    }


def get_agent_run(connection: sqlite3.Connection, record_id: int) -> dict[str, Any] | None:
    row = connection.execute("SELECT * FROM agent_runs WHERE id=?", (record_id,)).fetchone()
    if row is None:
        return None
    item = dict(row)
    try:
        item["agents"] = json.loads(str(item.pop("agents_json")))
    except (ValueError, TypeError, json.JSONDecodeError):
        item["agents"] = []
    item["coverage_complete"] = bool(item["coverage_complete"])
    item["report_exists"] = bool(item["report_exists"])
    return item


def create_task(connection: sqlite3.Connection, task_id: str, kind: str, scenario: str, command_preview: str, log_path: str) -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    connection.execute(
        "INSERT INTO tasks (task_id, kind, scenario, status, stage, command_preview, log_path, created_utc, updated_utc) VALUES (?, ?, ?, 'queued', '等待执行', ?, ?, ?, ?)",
        (task_id, kind, scenario, command_preview, log_path, now, now),
    )
    connection.commit()
    return get_task(connection, task_id) or {}


def update_task(connection: sqlite3.Connection, task_id: str, **changes: object) -> None:
    allowed = {"status", "stage", "result_path", "returncode", "error", "started_utc", "finished_utc", "event_count", "raw_bytes", "process_count", "live_decision", "live_coverage", "live_finding_count", "analysis_mode", "stream_consistent", "process_pid", "checkpoint_status", "checkpoint_bytes", "recovery_count", "live_graph_json", "live_metrics_json"}
    fields = [(name, value) for name, value in changes.items() if name in allowed]
    if not fields:
        return
    fields.append(("updated_utc", datetime.now(timezone.utc).isoformat()))
    connection.execute(f"UPDATE tasks SET {', '.join(name + '=?' for name, _ in fields)} WHERE task_id=?", tuple(value for _, value in fields) + (task_id,))
    connection.commit()


def _decode_task(row: sqlite3.Row) -> dict[str, Any]:
    value = dict(row)
    raw = value.pop("live_graph_json", None)
    raw_metrics = value.pop("live_metrics_json", None)
    empty = {"nodes": [], "edges": [], "recent_events": [], "truncated": {"nodes": 0, "edges": 0}}
    try:
        graph = json.loads(raw) if raw else empty
        value["live_graph"] = graph if isinstance(graph, dict) else empty
    except (TypeError, ValueError, json.JSONDecodeError):
        value["live_graph"] = empty
    try:
        metrics = json.loads(raw_metrics) if raw_metrics else {}
        value["live_metrics"] = metrics if isinstance(metrics, dict) else {}
    except (TypeError, ValueError, json.JSONDecodeError):
        value["live_metrics"] = {}
    return value


def get_task(connection: sqlite3.Connection, task_id: str) -> dict[str, Any] | None:
    row = connection.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    return _decode_task(row) if row else None


def list_tasks(connection: sqlite3.Connection, limit: int = 50) -> list[dict[str, Any]]:
    rows = connection.execute("SELECT * FROM tasks ORDER BY created_utc DESC LIMIT ?", (max(1, min(limit, 200)),)).fetchall()
    return [_decode_task(row) for row in rows]

