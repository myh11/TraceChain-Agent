"""把受限 OpenSSL uprobe 输出转换为跨层统一事件。"""
from __future__ import annotations

from collections import OrderedDict
import json
from pathlib import Path
from typing import Any

from .contracts import UnifiedEvent, parse_event


_REQUEST_MARKERS = (
    '"messages"', '"prompt"', '"input"', "/v1/chat/completions",
    "/v1/responses", "/v1/messages",
)
_RESPONSE_MARKERS = ('"choices"', '"output_text"', '"response"', '"assistant"')
_MAX_STREAMS = 1024
_MAX_WINDOW_BYTES = 512
_MAX_WINDOW_SEGMENTS = 8


def _bounded_segments(previous: tuple[str, ...], preview: str) -> tuple[str, ...]:
    segments = (*previous, preview)[-_MAX_WINDOW_SEGMENTS:]
    total = sum(len(item) for item in segments)
    while segments and total > _MAX_WINDOW_BYTES:
        excess = total - _MAX_WINDOW_BYTES
        if len(segments[0]) <= excess:
            total -= len(segments[0])
            segments = segments[1:]
        else:
            segments = (segments[0][excess:], *segments[1:])
            total = _MAX_WINDOW_BYTES
    return segments


def _semantic_type(direction: str, preview: str, prefix: str = "") -> tuple[str | None, str | None, bool]:
    """识别当前片段新完成的协议标记；不会因旧窗口残留而重复产生命中。"""
    lowered_prefix = prefix.lower()
    lowered = lowered_prefix + preview.lower()
    boundary = len(lowered_prefix)
    markers = _REQUEST_MARKERS if direction == "send" else _RESPONSE_MARKERS
    for marker in markers:
        start = lowered.find(marker)
        while start >= 0:
            end = start + len(marker)
            if end > boundary:
                return ("prompt" if direction == "send" else "response"), marker, start < boundary
            start = lowered.find(marker, start + 1)
    return None, None, False


def _convert(
    row: dict[str, Any], line_number: int, *, prefix: str = "", context_segments: int = 1,
) -> UnifiedEvent:
    direction = str(row.get("direction") or "")
    if direction not in {"send", "receive"}:
        raise ValueError("direction 必须为 send/receive")
    digest = str(row.get("payload_sha256") or "")
    if len(digest) != 64 or any(character not in "0123456789abcdef" for character in digest.lower()):
        raise ValueError("payload_sha256 必须是 64 位十六进制摘要")
    preview = str(row.get("preview") or "")
    semantic, marker, crossed_boundary = _semantic_type(direction, preview, prefix)
    from_loader_hint = False
    hint = row.get("semantic_hint")
    hinted_marker = row.get("semantic_marker")
    if hint is not None or hinted_marker is not None:
        expected_type = "prompt" if direction == "send" else "response"
        allowed = _REQUEST_MARKERS if direction == "send" else _RESPONSE_MARKERS
        if hint != expected_type or hinted_marker not in allowed:
            raise ValueError("TLS 采集器的语义标记与方向或允许的协议标记不一致")
        if semantic is not None and semantic != hint:
            raise ValueError("TLS 采集器语义标记与预览内容冲突")
        if semantic is None:
            semantic, marker = hint, hinted_marker
            from_loader_hint = True
    event_type = semantic or ("network_send" if direction == "send" else "network_receive")
    returned = int(row.get("returned_bytes") or 0)
    captured = int(row.get("captured_bytes") or 0)
    truncated = bool(row.get("truncated")) or captured < returned
    event = {
        "event_id": f"tls:{int(row.get('sequence') or line_number)}",
        "event_type": event_type,
        "timestamp_ns": int(row.get("ktime_ns") or 0),
        "source": "ebpf",
        "sequence": int(row.get("sequence") or line_number),
        "pid": int(row.get("pid") or 0),
        "tid": int(row.get("tid") or row.get("pid") or 0),
        "prompt_digest": f"sha256:{digest.lower()}" if event_type == "prompt" else None,
        "object": {
            "transport": "tls",
            "direction": direction,
            "api": str(row.get("api") or ""),
            "ssl_pointer": str(row.get("ssl_pointer") or ""),
        },
        "attributes": {
            "payload_digest": f"sha256:{digest.lower()}",
            "payload_preview": preview,
            "preview_bytes": int(row.get("preview_bytes") or 0),
            "returned_bytes": returned,
            "captured_bytes": captured,
            "digest_scope": str(row.get("digest_scope") or "captured_prefix"),
            "tls_plaintext": True,
            "semantic_classifier": (
                "bounded_stream_marker" if crossed_boundary else
                "bounded_payload_marker_no_preview" if from_loader_hint and not preview else
                "bounded_payload_marker" if from_loader_hint else
                "strict_protocol_marker" if semantic else "not_semantic"
            ),
            "semantic_marker": marker,
            "semantic_reassembly_segments": context_segments if crossed_boundary else 1,
            "semantic_reassembly_window_bytes": len(prefix) + len(preview) if crossed_boundary else len(preview),
            "raw_payload_persisted": False,
        },
        "coverage": {"complete": not truncated and captured == returned},
    }
    return parse_event(event, line_number)


def load_tls_events(path: Path) -> tuple[list[UnifiedEvent], list[str]]:
    """读取 TLS uprobe JSONL；坏行显式报错，绝不默认完整。"""
    events: list[UnifiedEvent] = []
    issues: list[str] = []
    preview_enabled = False
    windows: OrderedDict[tuple[int, str, str], tuple[str, ...]] = OrderedDict()
    evicted = False
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError("记录不是 JSON 对象")
            if row.get("schema_version") != "tracechain-tls-event-1.0":
                raise ValueError("TLS 事件 schema_version 不受支持")
            direction = str(row.get("direction") or "")
            key = (int(row.get("pid") or 0), str(row.get("ssl_pointer") or ""), direction)
            prior_segments = windows.get(key, ())
            prefix = "".join(prior_segments)
            event = _convert(
                row, line_number, prefix=prefix,
                context_segments=min(len(prior_segments) + 1, _MAX_WINDOW_SEGMENTS),
            )
            events.append(event)
            preview_enabled = preview_enabled or bool(event.attributes["preview_bytes"])
            preview = str(row.get("preview") or "")
            if preview:
                windows[key] = _bounded_segments(prior_segments, preview)
                windows.move_to_end(key)
                if len(windows) > _MAX_STREAMS:
                    windows.popitem(last=False)
                    evicted = True
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            issues.append(f"{path.name}:{line_number} 无法适配 TLS 明文事件：{exc}")
    if evicted:
        issues.append(
            f"TLS 语义重组状态超过 {_MAX_STREAMS} 条并发生有界淘汰：跨调用 Prompt/Response 覆盖不完整"
        )
    semantic_observed = any(event.event_type in {"prompt", "response"} for event in events)
    if events and not preview_enabled and not semantic_observed:
        issues.append("TLS 隐私模式未保留预览：只能关联网络明文摘要，无法恢复 Prompt/Response 语义")
    if events and not semantic_observed:
        issues.append("TLS 明文事件中没有满足严格协议标记的 Prompt/Response")
    return events, issues
