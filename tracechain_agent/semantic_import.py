"""把第三方 Agent JSONL 日志安全导入 TraceChain-Agent 统一语义事件。

导入器只接受显式、版本化的字段映射。外部日志中的正文默认只保存摘要，
墙钟时间必须通过运行清单转换到采集器使用的单调时钟域。导入器不会把外部
日志中的 ``agent_register`` 当成可信进程绑定；身份必须已由启动包装器或
显式 PID 绑定写入运行目录。
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from .contracts import SEMANTIC_EVENTS, parse_event
from .runtime import digest_text


MAPPING_SCHEMA = "tracechain-semantic-mapping-1.0"
RECEIPT_SCHEMA = "tracechain-semantic-import-1.0"
IMPORTABLE_EVENTS = SEMANTIC_EVENTS - {"agent_register", "agent_unregister"}
_TRUSTED_BINDINGS = {"in_process_registration", "operator_declared_pid"}
_UNITS = {"ns": 1, "us": 1_000, "ms": 1_000_000, "s": 1_000_000_000}


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _write_all(descriptor: int, payload: bytes) -> None:
    view = memoryview(payload)
    offset = 0
    while offset < len(view):
        written = os.write(descriptor, view[offset:])
        if written <= 0:
            raise OSError("语义导入文件未完整写入")
        offset += written


def _read_json_object(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"无法读取{label}：{exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{label}必须是 JSON 对象")
    return value


def _path_get(row: Any, path: str | None) -> Any:
    if not path:
        return None
    current = row
    for part in path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
            continue
        if isinstance(current, list) and part.isdigit():
            index = int(part)
            if 0 <= index < len(current):
                current = current[index]
                continue
        return None
    return current


def _optional_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, (dict, list)):
        raise ValueError("映射字段必须是标量")
    text = str(value).strip()
    return text or None


def _optional_positive_int(value: Any, label: str) -> int | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise ValueError(f"{label}必须是正整数")
    try:
        converted = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label}必须是正整数") from exc
    if converted <= 0:
        raise ValueError(f"{label}必须是正整数")
    return converted


def _timestamp_ns(value: Any, unit: str) -> int:
    if unit == "iso8601":
        text = _optional_text(value)
        if not text:
            raise ValueError("时间戳不能为空")
        normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError as exc:
            raise ValueError("时间戳不是有效 ISO-8601") from exc
        if parsed.tzinfo is None:
            raise ValueError("ISO-8601 时间戳必须包含时区")
        return int(parsed.timestamp() * 1_000_000_000)
    if unit not in _UNITS:
        raise ValueError(f"不支持的时间单位：{unit}")
    if isinstance(value, bool):
        raise ValueError("时间戳必须是数字")
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("时间戳必须是数字") from exc
    result = int(number * _UNITS[unit])
    if result < 0:
        raise ValueError("时间戳不能为负数")
    return result


def _validate_mapping(mapping: dict[str, Any]) -> None:
    if mapping.get("schema_version") != MAPPING_SCHEMA:
        raise ValueError(f"语义映射 schema_version 必须是 {MAPPING_SCHEMA}")
    provider = mapping.get("provider")
    if not isinstance(provider, str) or not provider.strip():
        raise ValueError("语义映射缺少 provider")
    clock = mapping.get("clock")
    fields = mapping.get("fields")
    event_types = mapping.get("event_types")
    if not isinstance(clock, dict) or not isinstance(fields, dict) or not isinstance(event_types, dict):
        raise ValueError("语义映射必须包含 clock、fields 和 event_types 对象")
    if clock.get("domain") not in {"wall", "monotonic"}:
        raise ValueError("clock.domain 只能是 wall 或 monotonic")
    if clock.get("unit") not in {*_UNITS, "iso8601"}:
        raise ValueError("clock.unit 只能是 ns/us/ms/s/iso8601")
    if not isinstance(clock.get("field"), str) or not clock["field"].strip():
        raise ValueError("clock.field 必须是非空字段路径")
    if not isinstance(fields.get("event_type"), str) or not fields["event_type"].strip():
        raise ValueError("fields.event_type 必须是非空字段路径")
    if not event_types:
        raise ValueError("event_types 不能为空")
    for source_type, target_type in event_types.items():
        if not isinstance(source_type, str) or not source_type:
            raise ValueError("event_types 的来源类型必须是非空字符串")
        if target_type not in IMPORTABLE_EVENTS:
            raise ValueError(
                f"外部语义日志不能导入事件类型 {target_type!r}；"
                "进程身份必须由可信启动或 PID 绑定建立"
            )


def _clock_alignment(run_dir: Path, mapping: dict[str, Any]) -> tuple[int, int] | None:
    if mapping["clock"]["domain"] == "monotonic":
        return None
    manifest = _read_json_object(run_dir / "agent-manifest.json", "Agent 运行清单")
    alignment = manifest.get("clock_alignment")
    if not isinstance(alignment, dict):
        raise ValueError("墙钟语义日志要求 agent-manifest.json 提供 clock_alignment")
    try:
        wall = int(alignment["wall_start_ns"])
        monotonic = int(alignment["monotonic_start_ns"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("clock_alignment 缺少有效 wall_start_ns/monotonic_start_ns") from exc
    if wall < 0 or monotonic < 0:
        raise ValueError("clock_alignment 不能为负数")
    return wall, monotonic


def _trusted_bindings(semantic_path: Path) -> dict[str, set[tuple[int, str | None]]]:
    if not semantic_path.is_file():
        return {}
    trusted: dict[str, set[tuple[int, str | None]]] = {}
    for line in semantic_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            event = parse_event(row)
        except (json.JSONDecodeError, ValueError):
            continue
        if event.event_type != "agent_register" or not event.agent_id or event.pid is None:
            continue
        method = str(event.attributes.get("binding_method") or "")
        if method in _TRUSTED_BINDINGS:
            trusted.setdefault(event.agent_id, set()).add((event.pid, event.session_id))
    return trusted


def _mapped_event(
    *, row: dict[str, Any], line_number: int, mapping: dict[str, Any],
    input_digest: str, alignment: tuple[int, int] | None,
    trusted_bindings: dict[str, set[tuple[int, str | None]]], default_agent_id: str | None,
    default_session_id: str | None, preview_bytes: int,
    allow_unregistered: bool,
) -> dict[str, Any] | None:
    fields = mapping["fields"]
    raw_type = _optional_text(_path_get(row, fields["event_type"]))
    if raw_type is None:
        raise ValueError("缺少外部事件类型")
    target_type = mapping["event_types"].get(raw_type)
    if target_type is None:
        return None
    clock = mapping["clock"]
    observed_ns = _timestamp_ns(_path_get(row, clock["field"]), clock["unit"])
    timestamp_ns = observed_ns
    if alignment is not None:
        wall_start, monotonic_start = alignment
        timestamp_ns = monotonic_start + observed_ns - wall_start
        if timestamp_ns < 0:
            raise ValueError("墙钟转换后的单调时间为负数")
    agent_id = _optional_text(_path_get(row, fields.get("agent_id"))) or default_agent_id
    session_id = _optional_text(_path_get(row, fields.get("session_id"))) or default_session_id
    if not agent_id:
        raise ValueError("缺少 agent_id，且未提供 --default-agent-id")
    pid = _optional_positive_int(_path_get(row, fields.get("pid")), "pid")
    registered = any(
        bound_pid == pid and (session_id is None or bound_session in {None, session_id})
        for bound_pid, bound_session in trusted_bindings.get(agent_id, set())
    )
    if not registered and not allow_unregistered:
        raise ValueError(
            f"Agent {agent_id} 的 PID/session 与可信进程注册不匹配；"
            "拒绝导入外部身份声明"
        )
    external_id = _optional_text(_path_get(row, fields.get("event_id")))
    stable = f"{input_digest}:{line_number}:{external_id or ''}:{target_type}".encode("utf-8")
    event_id = "semantic-import:" + hashlib.sha256(stable).hexdigest()
    event: dict[str, Any] = {
        "schema_version": "tracechain-agent-event-1.0",
        "event_id": event_id,
        "event_type": target_type,
        "timestamp_ns": timestamp_ns,
        "source": "agent",
        "sequence": line_number,
        "pid": pid,
        "tid": _optional_positive_int(_path_get(row, fields.get("tid")), "tid"),
        "agent_id": agent_id,
        "session_id": session_id,
        "turn_id": _optional_text(_path_get(row, fields.get("turn_id"))),
        "tool_call_id": _optional_text(_path_get(row, fields.get("tool_call_id"))),
        "tool_name": _optional_text(_path_get(row, fields.get("tool_name"))),
        "object": {},
        "attributes": {
            "semantic_provider": mapping["provider"],
            "semantic_import_line": line_number,
            "semantic_external_event_id": external_id,
            "identity_strength": "matched_trusted_pid_registration" if registered else "unregistered_external_claim",
            "clock_domain_original": clock["domain"],
            "clock_unit_original": clock["unit"],
        },
        "coverage": {
            "complete": registered,
            "issues": [] if registered else [f"Agent {agent_id} 的 PID/session 与可信进程注册不匹配"],
        },
    }
    if target_type in {"prompt", "response"}:
        text = _path_get(row, fields.get("text"))
        if not isinstance(text, str):
            raise ValueError(f"{target_type} 事件缺少字符串正文")
        digest_field = "prompt_digest" if target_type == "prompt" else "response_digest"
        preview_field = "prompt_preview" if target_type == "prompt" else "response_preview"
        digest = digest_text(text)
        if target_type == "prompt":
            event[digest_field] = digest
        else:
            event["attributes"][digest_field] = digest
        if preview_bytes:
            preview = text.encode("utf-8")[:preview_bytes].decode("utf-8", errors="ignore")
            event[preview_field] = preview
        event["attributes"].update({
            "content_sha256": digest,
            "content_bytes": len(text.encode("utf-8")),
            "preview_bytes": preview_bytes,
            "raw_content_persisted": False,
        })
    status = _optional_text(_path_get(row, fields.get("status")))
    if status is not None:
        event["attributes"]["status"] = status
    # 复用统一契约作最后一道类型校验，同时确保返回值不包含原始日志正文。
    parse_event(event, line_number)
    return event


def import_semantic_jsonl(
    *, run_dir: Path, input_path: Path, mapping_path: Path,
    default_agent_id: str | None = None, default_session_id: str | None = None,
    preview_bytes: int = 0, allow_unregistered: bool = False,
) -> dict[str, Any]:
    """把一个外部 JSONL 文件原子追加到运行目录并写入可审计回执。"""
    if not 0 <= preview_bytes <= 128:
        raise ValueError("preview_bytes 必须在 0 到 128 之间")
    output = run_dir.resolve()
    if not output.is_dir():
        raise ValueError(f"运行目录不存在：{output}")
    source = input_path.resolve(strict=True)
    mapping_file = mapping_path.resolve(strict=True)
    if not source.is_file() or not mapping_file.is_file():
        raise ValueError("输入与映射必须是普通文件")
    source_bytes = source.read_bytes()
    mapping_bytes = mapping_file.read_bytes()
    input_digest = _sha256_bytes(source_bytes)
    mapping_digest = _sha256_bytes(mapping_bytes)
    mapping = _read_json_object(mapping_file, "语义映射")
    _validate_mapping(mapping)
    receipt_path = output / f"semantic-import-{input_digest[:16]}.json"
    if receipt_path.exists():
        raise ValueError(f"同一外部语义日志已经导入：{receipt_path.name}")
    semantic_path = output / "semantic-events.jsonl"
    trusted = _trusted_bindings(semantic_path)
    alignment = _clock_alignment(output, mapping)
    imported: list[dict[str, Any]] = []
    skipped_unknown = 0
    issues: list[str] = []
    try:
        lines = source_bytes.decode("utf-8").splitlines()
    except UnicodeDecodeError as exc:
        raise ValueError("外部语义日志必须是 UTF-8") from exc
    for line_number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError("记录不是 JSON 对象")
            event = _mapped_event(
                row=row, line_number=line_number, mapping=mapping,
                input_digest=input_digest, alignment=alignment,
                trusted_bindings=trusted, default_agent_id=default_agent_id,
                default_session_id=default_session_id, preview_bytes=preview_bytes,
                allow_unregistered=allow_unregistered,
            )
            if event is None:
                skipped_unknown += 1
            else:
                imported.append(event)
        except (json.JSONDecodeError, ValueError) as exc:
            issues.append(f"第 {line_number} 行：{exc}")
    if issues:
        raise ValueError("外部语义日志导入失败：" + "；".join(issues[:8]))
    if not imported:
        raise ValueError("外部语义日志没有可导入事件")
    existing = semantic_path.read_bytes() if semantic_path.exists() else b""
    if existing and not existing.endswith(b"\n"):
        raise ValueError("现有 semantic-events.jsonl 不是完整换行结尾，拒绝追加")
    existing_ids: set[str] = set()
    for line_number, line in enumerate(existing.decode("utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"现有 semantic-events.jsonl 第 {line_number} 行损坏") from exc
        if not isinstance(row, dict) or not isinstance(row.get("event_id"), str):
            raise ValueError(f"现有 semantic-events.jsonl 第 {line_number} 行缺少 event_id")
        existing_ids.add(row["event_id"])
    duplicates = sorted(existing_ids & {item["event_id"] for item in imported})
    if duplicates:
        raise ValueError("外部语义事件已经存在，拒绝重复追加")
    payload = b"".join(
        (json.dumps(item, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        for item in imported
    )
    temporary = semantic_path.with_name(semantic_path.name + ".import.tmp")
    descriptor = os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        combined = existing + payload
        _write_all(descriptor, combined)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    temporary.replace(semantic_path)
    receipt = {
        "schema_version": RECEIPT_SCHEMA,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "provider": mapping["provider"],
        "input_path": str(source),
        "input_sha256": input_digest,
        "mapping_path": str(mapping_file),
        "mapping_sha256": mapping_digest,
        "semantic_output": str(semantic_path),
        "semantic_output_sha256": _sha256_bytes(existing + payload),
        "imported_events": len(imported),
        "skipped_unknown_events": skipped_unknown,
        "registered_agents": sorted(trusted),
        "allow_unregistered": allow_unregistered,
        "coverage_complete": all(item["coverage"]["complete"] for item in imported),
        "privacy": {
            "preview_bytes": preview_bytes,
            "raw_content_persisted": False,
        },
    }
    receipt_tmp = receipt_path.with_name(receipt_path.name + ".tmp")
    receipt_tmp.write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    receipt_tmp.replace(receipt_path)
    return receipt
