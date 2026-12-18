"""TraceChain-Agent 中文静态报告。"""
from __future__ import annotations

from html import escape
import json
from pathlib import Path
from typing import Any


EVENT_LABELS = {
    "prompt": "Prompt", "tool_call_start": "工具调用", "process_fork": "派生进程",
    "process_exec": "执行边界", "file_open": "文件访问", "file_unlink": "文件删除",
    "network_connect": "网络连接", "fd_exposure": "敏感 FD 暴露",
}


def _object_text(event: dict[str, Any]) -> str:
    value = event.get("object") if isinstance(event.get("object"), dict) else {}
    for key in ("path", "executable", "endpoint", "resource_id", "boundary_id"):
        if value.get(key):
            return str(value[key])
    return str(event.get("tool_name") or "—")


def _causal_sections(result: dict[str, Any], alerts: list[dict[str, Any]]) -> str:
    event_index = result.get("event_index") if isinstance(result.get("event_index"), dict) else {}
    sections: list[str] = []
    for alert in alerts:
        nodes: list[str] = []
        evidence_ids = alert.get("evidence_ids") if isinstance(alert.get("evidence_ids"), list) else []
        for event_id in evidence_ids[:12]:
            event = event_index.get(str(event_id))
            if not isinstance(event, dict):
                continue
            event_type = str(event.get("event_type") or "事件")
            css = "danger" if str(event_id) == str(alert.get("trigger_event_id")) else (
                "semantic" if event_type in {"prompt", "tool_call_start"} else "kernel"
            )
            nodes.append(
                f"<div class='node {css}'><i></i><b>{escape(EVENT_LABELS.get(event_type, event_type))}</b>"
                f"<span>{escape(_object_text(event))}</span>"
                f"<small>{escape(str(event.get('agent_id') or '未归属'))} · PID {escape(str(event.get('pid') or '—'))}</small></div>"
            )
        sections.append(
            "<article class='proof'>"
            f"<header><div><span>{escape(str(alert.get('severity') or 'high'))} · {escape(str(alert.get('reason_code') or ''))}</span>"
            f"<h3>{escape(str(alert.get('message') or '检测到异常'))}</h3></div>"
            f"<em>{escape(str(alert.get('agent_id') or '未知 Agent'))} · PID/TID {escape(str(alert.get('pid') or '—'))}/{escape(str(alert.get('tid') or '—'))}</em></header>"
            f"<div class='corridor'>{''.join(nodes) or '<p>缺少可投影因果事件</p>'}</div></article>"
        )
    return "".join(sections) or "<p class='empty'>本次运行未发现策略违规。</p>"


def write_agent_html(result: dict[str, Any], destination: Path) -> None:
    alert_values = result.get("alerts") if isinstance(result.get("alerts"), list) else []
    alerts = [item for item in alert_values[:100] if isinstance(item, dict)]
    rows = "".join(
        "<tr>"
        f"<td>{escape(str(item.get('alert_id') or ''))}</td>"
        f"<td><b>{escape(str(item.get('reason_code') or item.get('type') or ''))}</b><small>{escape(str(item.get('severity') or ''))}</small></td>"
        f"<td>{escape(str(item.get('agent_id') or '未知'))}</td>"
        f"<td>{escape(str(item.get('pid') or '-'))}/{escape(str(item.get('tid') or '-'))}</td>"
        f"<td>{escape(json.dumps(item.get('object') or {}, ensure_ascii=False))}</td>"
        "</tr>" for item in alerts
    ) or '<tr><td colspan="5">未发现违规</td></tr>'
    coverage = result.get("coverage") if isinstance(result.get("coverage"), dict) else {}
    issues = "".join(f"<li>{escape(str(issue))}</li>" for issue in coverage.get("issues") or []) or "<li>证据完整</li>"
    summary = result.get("summary") if isinstance(result.get("summary"), dict) else {}
    collection = result.get("collection") if isinstance(result.get("collection"), dict) else {}
    topology = result.get("topology") if isinstance(result.get("topology"), dict) else {}
    nodes = topology.get("nodes") if isinstance(topology.get("nodes"), list) else []
    edges = topology.get("edges") if isinstance(topology.get("edges"), list) else []
    decision = str(result.get("decision") or "INCONCLUSIVE")
    html = f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>TraceChain-Agent 多智能体异常分析报告</title>
<style>
:root{{--bg:#06101b;--panel:#0c1d2d;--line:#1d3f5a;--cyan:#3ce7d3;--blue:#4aa7ff;--red:#ff667d;--muted:#7895a7}}
*{{box-sizing:border-box}}body{{font-family:system-ui,-apple-system,"Microsoft YaHei",sans-serif;margin:0;background:radial-gradient(circle at 12% 0,#123a52,transparent 34%),var(--bg);color:#dcecff}}main{{max-width:1240px;margin:auto;padding:38px 24px}}h1{{font-size:38px;margin:5px 0}}.eyebrow{{color:var(--cyan);font:12px Consolas;letter-spacing:.14em}}.sub{{color:var(--muted)}}
.grid{{display:grid;grid-template-columns:repeat(6,1fr);gap:10px;margin:24px 0}}.card{{background:rgba(12,29,45,.92);border:1px solid var(--line);border-radius:12px;padding:14px}}.card span,.card small{{display:block;color:var(--muted);font-size:11px}}.value{{margin:4px 0;font:800 25px Consolas}}.VIOLATION{{color:var(--red)}}.PASS{{color:#57e3a1}}.INCONCLUSIVE{{color:#ffd166}}
section{{margin-top:24px}}table{{width:100%;border-collapse:collapse;background:var(--panel)}}th,td{{border:1px solid var(--line);padding:10px;text-align:left;vertical-align:top}}th{{background:#122b42;color:#93bdcc}}td small{{display:block;color:var(--muted)}}td:nth-child(5){{max-width:430px;word-break:break-all}}
.proof{{margin:12px 0;border:1px solid var(--line);border-radius:13px;background:rgba(7,23,35,.88);overflow:hidden}}.proof header{{display:flex;justify-content:space-between;gap:20px;padding:14px 16px;border-bottom:1px solid var(--line)}}.proof header span{{color:var(--red);font:10px Consolas}}.proof h3{{margin:3px 0;font-size:15px}}.proof header em{{color:var(--muted);font:10px Consolas;font-style:normal}}.corridor{{display:flex;gap:7px;padding:15px;overflow:auto;background-image:linear-gradient(rgba(80,150,180,.035) 1px,transparent 1px),linear-gradient(90deg,rgba(80,150,180,.035) 1px,transparent 1px);background-size:24px 24px}}.node{{position:relative;flex:0 0 135px;min-height:105px;padding:10px;border:1px solid var(--line);border-radius:8px;background:#091b29}}.node:not(:last-child):after{{content:'›';position:absolute;right:-9px;top:42%;z-index:2;color:var(--cyan);font-size:18px}}.node i{{display:block;width:7px;height:7px;margin-bottom:8px;border-radius:50%;background:var(--blue);box-shadow:0 0 8px var(--blue)}}.node.semantic i{{background:#c17bff;box-shadow:0 0 8px #c17bff}}.node.danger i{{background:var(--red);box-shadow:0 0 8px var(--red)}}.node b,.node span,.node small{{display:block}}.node b{{font:10px Consolas}}.node span{{margin:6px 0;color:#91aeba;font-size:9px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}}.node small{{color:#557685;font-size:8px}}.empty{{padding:25px;color:var(--muted);text-align:center}}code{{color:#74d7ff}}@media(max-width:850px){{main{{padding:22px 14px}}.grid{{grid-template-columns:repeat(2,1fr)}}.proof header{{display:block}}table{{display:block;overflow:auto}}}}
</style></head><body><main>
<p class="eyebrow">TRACECHAIN-AGENT / PROMPT-TO-KERNEL CAUSALITY</p><h1>多智能体系统级异常分析报告</h1><div class="sub">运行：{escape(str(result.get('run_id') or '离线分析'))} · 策略：{escape(str(result.get('policy_id') or '—'))}</div>
<div class="grid">
<div class="card"><span>综合结论</span><div class="value {escape(decision)}">{escape(decision)}</div><small>证据不足不会默认安全</small></div>
<div class="card"><span>Agent 数量</span><div class="value">{int(summary.get('agent_count') or 0)}</div><small>{escape(' / '.join(str(item) for item in summary.get('agents') or []))}</small></div>
<div class="card"><span>跨层事件</span><div class="value">{int(summary.get('event_count') or 0)}</div><small>semantic + kernel</small></div>
<div class="card"><span>异常告警</span><div class="value">{int(summary.get('alert_count') or 0)}</div><small>稳定原因码</small></div>
<div class="card"><span>采集后端</span><div class="value">{escape(str(collection.get('backend') or '离线'))}</div><small>{escape(str(collection.get('fallback_reason') or '无回退说明'))}</small></div>
<div class="card"><span>因果拓扑</span><div class="value">{len(nodes)} / {len(edges)}</div><small>nodes / edges</small></div>
</div>
<section><h2>告警摘要</h2><table><thead><tr><th>告警</th><th>原因码</th><th>Agent</th><th>PID/TID</th><th>操作对象</th></tr></thead><tbody>{rows}</tbody></table></section>
<section><h2>Prompt 到系统异常因果走廊</h2>{_causal_sections(result, alerts)}</section>
<section><h2>证据完整性</h2><ul>{issues}</ul><p>每条走廊最多保留 12 个关键节点；完整机器可读事件与原始系统调用保存在同一运行目录。</p></section>
</main></body></html>"""
    destination.write_text(html, encoding="utf-8")
