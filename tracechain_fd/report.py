from __future__ import annotations

from html import escape
from pathlib import Path
from typing import Any


DECISION_TEXT = {
    "PASS": "通过",
    "VIOLATION": "发现违规",
    "INCONCLUSIVE": "证据不足",
    "NOT_APPLICABLE": "不适用",
}
REPAIR_TEXT = {
    "PASS": "修复通过",
    "FAIL_SECURITY": "安全目标失败",
    "FAIL_FUNCTION_OR_EVIDENCE": "功能或证据失败",
    "INCONCLUSIVE": "无法确认",
}
FUNCTION_TEXT = {"pass": "正常", "fail": "失败"}
REASON_TEXT = {
    "LIVE_ALIAS_AT_EXEC": "执行边界仍有存活入口",
    "DUP_CLEARED_CLOEXEC": "复制产生未受执行时关闭保护的别名",
    "F_SETFD_CLEARED": "关闭标志被 F_SETFD 清除",
    "FIONCLEX_CLEARED": "关闭标志被 FIONCLEX 清除",
    "SCM_RIGHTS_WITHOUT_CLOEXEC": "SCM_RIGHTS 接收入口未设置执行时关闭",
}


def _display(value: object, mapping: dict[str, str]) -> str:
    code = str(value)
    label = mapping.get(code, "未知")
    return f"{label}（{code}）"


def _boolean(value: object) -> str:
    return "是" if value is True else "否" if value is False else "未知"


def _proof_path(item: dict[str, Any]) -> tuple[list[str], str]:
    identifiers = [str(value) for value in item.get("evidence_ids", [])]
    omitted = int(item.get("evidence_omitted_count", 0) or 0)
    parts = [escape(value) for value in identifiers]
    if omitted > 0 and len(parts) >= 2:
        parts.insert(1, f"<span class='compact'>… 已压缩省略 {omitted} 个中间事件 …</span>")
    return identifiers, " → ".join(parts) or "无"


def write_html(result: dict[str, Any], destination: Path) -> None:
    event_index = result.get("event_index", {})
    rows: list[str] = []
    evidence_ids: list[str] = []
    for item in result.get("findings", []):
        item_evidence, evidence = _proof_path(item)
        evidence_ids.extend(item_evidence)
        slots = "、".join(f"FD {escape(str(s['fd']))}（{escape(s['open_id'])}）" for s in item["residual_slots"])
        reason_code = str(item.get("reason_code", "未知"))
        reason = f"{REASON_TEXT.get(reason_code, '未知原因')}（{reason_code}）"
        rows.append(
            f"<tr><td>{escape(str(item.get('finding_id', '未知')))}</td>"
            f"<td>{escape(str(item.get('resource_id', '未知')))}</td>"
            f"<td>{escape(str(item.get('boundary_id', '未知')))}</td>"
            f"<td>{escape(reason)}</td><td>{slots}</td><td class='path'>{evidence}</td></tr>"
        )
    if not rows:
        rows.append("<tr><td colspan='6'>未发现违规记录。</td></tr>")

    process_rows: list[str] = []
    for edge in result.get("process_edges", []):
        evidence_ids.append(str(edge.get("event_id", "")))
        process_rows.append(
            f"<tr><td>{escape(str(edge.get('parent_pid', '未知')))}</td>"
            f"<td>{escape(str(edge.get('child_pid', '未知')))}</td>"
            f"<td>{escape(str(edge.get('syscall', '未知')))}</td>"
            f"<td>{escape(str(edge.get('event_id', '未知')))}</td></tr>"
        )
    if not process_rows:
        process_rows.append("<tr><td colspan='4'>未记录到进程创建关系。</td></tr>")

    boundary_rows: list[str] = []
    for boundary in result.get("boundaries", []):
        evidence_ids.append(str(boundary.get("event_id", "")))
        boundary_rows.append(
            f"<tr><td>{escape(str(boundary.get('boundary_id', '未知')))}</td>"
            f"<td>{escape(str(boundary.get('pid', '未知')))}</td>"
            f"<td>{escape(str(boundary.get('role_id', '未知')))}</td>"
            f"<td class='path'>{escape(str(boundary.get('target_path', '未记录')))}</td>"
            f"<td>{escape(str(boundary.get('event_id', '未知')))}</td></tr>"
        )
    if not boundary_rows:
        boundary_rows.append("<tr><td colspan='5'>没有到达声明的目标执行边界。</td></tr>")

    allowed_rows: list[str] = []
    for item in result.get("allowed_inherited", []):
        allowed_evidence, allowed_path = _proof_path(item)
        evidence_ids.extend(allowed_evidence)
        allowed_rows.append(
            f"<tr><td>{escape(str(item.get('boundary_id', '未知')))}</td>"
            f"<td>{escape(str(item.get('resource_id', '未知')))}</td>"
            f"<td>{escape(str(item.get('fd', '未知')))}</td>"
            f"<td>{escape(str(item.get('open_id', '未知')))}</td>"
            f"<td class='path'>{allowed_path}</td></tr>"
        )
    if not allowed_rows:
        allowed_rows.append("<tr><td colspan='5'>没有显式允许的继承入口。</td></tr>")

    shared_rows = []
    for table in result.get("shared_fd_tables", []):
        shared_rows.append(
            f"<tr><td>{escape(str(table.get('leader_pid', '未知')))}</td><td>{escape(str(table.get('member_pid', '未知')))}</td>"
            f"<td>{'线程组' if table.get('thread_group') else '共享进程'}</td><td>{escape(str(table.get('event_id', '未知')))}</td></tr>"
        )
    if not shared_rows:
        shared_rows.append("<tr><td colspan='4'>未发现共享 FD 表。</td></tr>")
    external_rows = []
    for item in result.get("external_scm", []):
        external_rows.append(
            f"<tr><td>{escape(str(item.get('event_id', '未知')))}</td><td>{escape(str(item.get('pid', '未知')))}</td>"
            f"<td>{escape(str(item.get('socket_key', '未知')))}</td><td>{escape(str(item.get('received_fds', '未知')))}</td><td>{escape(str(item.get('source', '未知')))}</td></tr>"
        )
    if not external_rows:
        external_rows.append("<tr><td colspan='5'>未发现外部 SCM_RIGHTS 来源记录。</td></tr>")
    uncertainty_rows = []
    for item in result.get("ordering_uncertainty", []):
        uncertainty_rows.append(
            f"<tr><td>{escape(str(item.get('left_event_id', '未知')))}</td><td>{escape(str(item.get('right_event_id', '未知')))}</td>"
            f"<td>{escape(str(item.get('timestamp', '未知')))}</td><td>{escape(str(item.get('pids', '未知')))}</td></tr>"
        )
    if not uncertainty_rows:
        uncertainty_rows.append("<tr><td colspan='4'>未发现同时间戳竞态。</td></tr>")

    for source in result.get("open_sources", {}).values():
        evidence_ids.append(str(source.get("event_id", "")))
    unique_evidence = list(dict.fromkeys(item for item in evidence_ids if item))
    evidence_rows: list[str] = []
    for event_id in unique_evidence:
        event = event_index.get(event_id, {})
        evidence_rows.append(
            f"<tr><td>{escape(event_id)}</td><td>{escape(str(event.get('file', '未知')))}</td>"
            f"<td>{escape(str(event.get('line', '未知')))}</td>"
            f"<td><code>{escape(str(event.get('raw', '缺少原始记录')))}</code></td></tr>"
        )
    if not evidence_rows:
        evidence_rows.append("<tr><td colspan='4'>没有可展示的关键事件。</td></tr>")

    issues = "".join(f"<li>{escape(str(issue))}</li>" for issue in result.get("issues", [])) or "<li>无</li>"
    verification = result.get("verification", {})
    oracle = verification.get("oracle") if isinstance(verification, dict) else None
    oracle_summary = "无"
    if isinstance(oracle, dict):
        oracle_summary = (
            f"观察到敏感入口 {escape(str(oracle.get('observed_sensitive_fd_count', '未知')))} 个；"
            f"可读取入口 {escape(str(oracle.get('readable_sensitive_fd_count', '未知')))} 个；"
            f"标准输出写入正常：{_boolean(oracle.get('stdout_write_ok'))}"
        )
    verification_rows = "<tr><td colspan='2'>本次结果没有功能验证数据。</td></tr>"
    if verification:
        verification_rows = (
            f"<tr><th>到达目标边界</th><td>{_boolean(verification.get('target_reached'))}</td></tr>"
            f"<tr><th>满足资源前提</th><td>{_boolean(verification.get('resource_precondition'))}</td></tr>"
            f"<tr><th>正常功能</th><td>{escape(_display(verification.get('function_status'), FUNCTION_TEXT))}</td></tr>"
            f"<tr><th>修复结论</th><td>{escape(_display(verification.get('repair_status'), REPAIR_TEXT))}</td></tr>"
            f"<tr><th>独立观察</th><td>{oracle_summary}</td></tr>"
        )
        if verification.get("oracle_error"):
            verification_rows += f"<tr><th>观察问题</th><td>{escape(str(verification['oracle_error']))}</td></tr>"
        if verification.get("scope_note"):
            verification_rows += f"<tr><th>范围说明</th><td>{escape(str(verification['scope_note']))}</td></tr>"
    remediation = result.get("remediation") if isinstance(result.get("remediation"), dict) else {}
    remediation_rows: list[str] = []
    for action in remediation.get("actions", []):
        slots = "、".join(f"FD {escape(str(slot.get('fd')))} / {escape(str(slot.get('open_id')))}" for slot in action.get("residual_slots", []))
        remediation_rows.append(
            f"<tr><td>{escape(str(action.get('priority', 'P0')))}</td><td>{escape(str(action.get('title', '未知')))}</td>"
            f"<td>{escape(str(action.get('reason_code', '未知')))}</td><td>{slots or '无'}</td>"
            f"<td>{escape(str(action.get('primary_fix', '无建议')))}</td></tr>"
        )
    remediation_section = ""
    if remediation:
        coverage = remediation.get("coverage", {})
        remediation_section = (
            "<h2>证据驱动的自动修复顾问</h2>"
            f"<div class='summary'><div class='card'>计划状态<br><strong>{escape(str(remediation.get('status', '未知')))}</strong></div>"
            f"<div class='card'>建议覆盖率<br><strong>{float(coverage.get('coverage_rate', 0) or 0):.1f}%</strong></div>"
            f"<div class='card'>残留入口 / 打开实例<br><strong>{int(coverage.get('residual_slot_count', 0) or 0)} / {int(coverage.get('distinct_open_id_count', 0) or 0)}</strong></div></div>"
            "<table><tr><th>优先级</th><th>修复动作</th><th>根因</th><th>覆盖入口</th><th>最小修复策略</th></tr>"
            + ("".join(remediation_rows) or "<tr><td colspan='5'>当前完整证据下无需生成修复动作。</td></tr>") + "</table>"
            "<p class='warn'>有调试符号时优先显示真实源码位置；否则只定位到系统调用事件。必须重新采集并通过安全与功能联合验收。</p>"
        )
    source_mapping = result.get("source_mapping") if isinstance(result.get("source_mapping"), dict) else {}
    source_section = ""
    if source_mapping:
        source_summary = source_mapping.get("summary", {})
        source_rows: list[str] = []
        locations = source_mapping.get("event_locations") if isinstance(source_mapping.get("event_locations"), dict) else {}
        for event_id, location in locations.items():
            primary = location.get("primary") if isinstance(location, dict) else None
            if not isinstance(primary, dict):
                continue
            source_rows.append(
                f"<tr><td>{escape(str(event_id))}</td><td>{escape(str(primary.get('function') or primary.get('symbol') or '未知'))}</td>"
                f"<td class='path'>{escape(str(primary.get('source_file') or primary.get('module') or '未知'))}</td>"
                f"<td>{escape(str(primary.get('source_line') or '—'))}</td>"
                f"<td>{'工程源码' if primary.get('project_frame') else '依赖/模块'}</td></tr>"
            )
        source_section = (
            "<h2>SourceLens 源码调用点关联</h2>"
            f"<div class='summary'><div class='card'>关联状态<br><strong>{escape(str(source_mapping.get('status', '未知')))}</strong></div>"
            f"<div class='card'>工程源码事件<br><strong>{int(source_summary.get('project_event_count', 0) or 0)} / {int(source_summary.get('requested_event_count', 0) or 0)}</strong></div>"
            f"<div class='card'>精确行号覆盖率<br><strong>{float(source_summary.get('exact_source_coverage_rate', source_summary.get('project_coverage_rate', 0)) or 0):.1f}%</strong></div>"
            f"<div class='card'>保留栈帧<br><strong>{int(source_summary.get('frame_count', 0) or 0)}</strong></div></div>"
            "<table><tr><th>事件</th><th>函数</th><th>源码/模块</th><th>行号</th><th>归属</th></tr>"
            + ("".join(source_rows) or "<tr><td colspan='5'>没有可解析的调试符号。</td></tr>") + "</table>"
        )
    guardrail = result.get("guardrail") if isinstance(result.get("guardrail"), dict) else {}
    guardrail_section = ""
    if guardrail:
        guard_audit = guardrail.get("audit") if isinstance(guardrail.get("audit"), dict) else {}
        guard_counts = guard_audit.get("counts") if isinstance(guard_audit.get("counts"), dict) else {}
        guard_errors = guard_audit.get("errors") if isinstance(guard_audit.get("errors"), list) else []
        guardrail_section = (
            "<h2>GuardRail 执行边界动作审计</h2>"
            f"<div class='summary'><div class='card'>模式 / 动作<br><strong>{escape(str(guardrail.get('mode', '未知')))} / {escape(str(guardrail.get('action', '未知')))}</strong></div>"
            f"<div class='card'>匹配 / 实际保护入口<br><strong>{int(guard_audit.get('candidate_fd_count', 0) or 0)} / {int(guard_audit.get('protected_fd_count', 0) or 0)}</strong></div>"
            f"<div class='card'>动作记录 / 严格阻断<br><strong>{int(guard_audit.get('event_count', 0) or 0)} / {int(guard_audit.get('blocked_count', 0) or 0)}</strong></div>"
            f"<div class='card'>审计完整 / 严格模式<br><strong>{_boolean(guard_audit.get('complete'))} / {_boolean(guardrail.get('strict'))}</strong></div></div>"
            f"<p class='path'>JSONL：{escape(str(guardrail.get('audit_path') or guard_audit.get('path') or '未记录'))}</p>"
            + ("<ul>" + "".join(f"<li>{escape(str(item))}</li>" for item in guard_errors) + "</ul>" if guard_errors else "")
            + f"<p>结果计数：{escape(str(guard_counts))}</p>"
            + "<p class='warn'>该记录只证明已注入动态链接进程的受控 exec 边界；不等同于内核 LSM/MAC 或通用沙箱。</p>"
        )
    decision = str(result.get("policy_decision", "未知"))
    coverage = str(result.get("coverage_status", "未知"))
    causal_proof = result.get("causal_proof") or {}
    workload = result.get("workload") if isinstance(result.get("workload"), dict) else {}
    collection = result.get("collection") if isinstance(result.get("collection"), dict) else {}
    collection_cards = ""
    if collection:
        profile = str(collection.get("profile") or "full")
        syscall_filter = collection.get("syscall_filter") if isinstance(collection.get("syscall_filter"), list) else []
        fallback = str(collection.get("fallback_reason") or "无需回退")
        collection_cards = (
            f"<div class='card'>采集后端<br><strong>{escape(str(collection.get('backend') or '未知'))}</strong><br>"
            f"请求 {escape(str(collection.get('backend_requested') or '未知'))} · {escape(profile)}</div>"
            f"<div class='card'>TraceBudget 采集面<br><strong>{len(syscall_filter) if profile == 'focused' else '全量'}"
            f"{' 类调用' if profile == 'focused' else ''}</strong><br>{escape(str(collection.get('model') or '未声明模型'))}</div>"
            f"<div class='card'>采集耗时 / 原始日志<br><strong>{float(collection.get('collector_ms') or 0):,.1f} ms</strong><br>"
            f"{int(collection.get('raw_bytes') or 0):,} 字节</div>"
            f"<div class='card'>后端协商<br><strong>{'已安全回退' if collection.get('fallback_reason') else '直接使用'}</strong><br>"
            f"<span title='{escape(fallback)}'>{escape(fallback[:72])}</span></div>"
        )
    workload_cards = ""
    if workload.get("kind") == "live_causal_chain":
        checkpoint = workload.get("checkpoint") if isinstance(workload.get("checkpoint"), dict) else {}
        workload_cards = (
            f"<div class='card'>真实内核状态变更<br><strong>{int(workload.get('expected_fd_mutations', 0) or 0):,}</strong><br>"
            f"{int(workload.get('loops', 0) or 0):,} 轮 F_SETFD / ioctl / dup2 / close</div>"
            f"<div class='card'>分析吞吐<br><strong>{float(workload.get('analysis_events_per_second', 0) or 0):,.1f} 事件/秒</strong><br>"
            f"耗时 {float(workload.get('analysis_ms', 0) or 0):,.1f} ms</div>"
            f"<div class='card'>原始证据规模<br><strong>{int(workload.get('raw_bytes', 0) or 0):,} 字节</strong><br>"
            f"采集 {float(workload.get('collection_ms', 0) or 0):,.1f} ms</div>"
            f"<div class='card'>可恢复检查点<br><strong>{int(checkpoint.get('checkpoint_bytes', 0) or 0):,} 字节</strong><br>"
            f"恢复 {float(checkpoint.get('checkpoint_restore_ms', 0) or 0):,.1f} ms</div>"
        )
    elif workload.get("kind") == "topology_scale":
        checkpoint = workload.get("checkpoint") if isinstance(workload.get("checkpoint"), dict) else {}
        workload_cards = (
            f"<div class='card'>真实传播树<br><strong>{int(workload.get('process_count', 0) or 0):,} / "
            f"{int(workload.get('expected_process_count', 0) or 0):,} 进程</strong><br>"
            f"深度 {int(workload.get('observed_depth', 0) or 0)} · 分支 {int(workload.get('fanout', 0) or 0)}</div>"
            f"<div class='card'>多资源边界矩阵<br><strong>{int(workload.get('finding_count', 0) or 0):,} / "
            f"{int(workload.get('expected_finding_count', 0) or 0):,}</strong><br>"
            f"{int(workload.get('resource_count', 0) or 0)} 资源 · {int(workload.get('boundary_count', 0) or 0)} 执行边界</div>"
            f"<div class='card'>分析吞吐<br><strong>{float(workload.get('analysis_events_per_second', 0) or 0):,.1f} 事件/秒</strong><br>"
            f"平均 {float(workload.get('events_per_process', 0) or 0):,.1f} 事件/进程</div>"
            f"<div class='card'>可恢复检查点<br><strong>{int(checkpoint.get('checkpoint_bytes', 0) or 0):,} 字节</strong><br>"
            f"恢复 {float(checkpoint.get('checkpoint_restore_ms', 0) or 0):,.1f} ms</div>"
        )
    decision_class = "bad" if decision == "VIOLATION" else "warn" if decision in {"INCONCLUSIVE", "NOT_APPLICABLE"} else "good"
    html = f"""<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>TraceChain-FD 分析报告</title>
<style>
body{{font:15px system-ui,"Microsoft YaHei",sans-serif;margin:0;background:#f4f7fb;color:#172033}}main{{max-width:1280px;margin:auto;padding:2rem}}h1{{color:#123b70;margin-bottom:.25rem}}h2{{margin-top:2rem;color:#23466f}}.summary{{display:flex;gap:1rem;flex-wrap:wrap;margin:1.2rem 0}}.card{{background:white;border:1px solid #d5dfeb;border-radius:10px;padding:1rem 1.2rem;min-width:220px;box-shadow:0 2px 7px #18324c12}}table{{border-collapse:collapse;width:100%;background:white}}th,td{{border:1px solid #c8d3e1;padding:.58rem;text-align:left;vertical-align:top}}th{{background:#eaf2ff}}code{{white-space:pre-wrap;word-break:break-all}}.path{{word-break:break-all}}.compact{{color:#8a5700;font-weight:700}}.bad{{color:#a11;font-weight:700}}.good{{color:#176b35;font-weight:700}}.warn{{color:#9a5a00;font-weight:700}}ul{{background:white;border:1px solid #d5dfeb;padding:1rem 2rem}}
</style><main>
<h1>TraceChain-FD 敏感文件描述符分析报告</h1><p>运行编号：{escape(str(result.get('run_id','未知')))}</p>
<div class='summary'><div class='card'>策略结论<br><strong class='{decision_class}'>{escape(_display(decision, DECISION_TEXT))}</strong></div>
<div class='card'>覆盖状态<br><strong>{'声明范围内完整' if coverage == 'within_declared_scope' else '证据不完整'}（{escape(coverage)}）</strong></div>
<div class='card'>违规数量<br><strong>{len(result.get('findings', []))}</strong></div>
<div class='card'>紧凑因果证明<br><strong>压缩 {int(causal_proof.get('omitted_event_count', 0) or 0)} 个事件</strong><br>单路径最多保留 {int(causal_proof.get('max_retained_events_per_path', 0) or 0)} 个</div>{collection_cards}{workload_cards}</div>
<h2>修复与功能联合验证</h2><table>{verification_rows}</table>
{guardrail_section}
{remediation_section}
{source_section}
<h2>进程创建关系</h2><table><tr><th>父进程 PID</th><th>子进程 PID</th><th>创建调用</th><th>事件编号</th></tr>{''.join(process_rows)}</table>
<h2>共享 FD 表</h2><table><tr><th>主进程 PID</th><th>成员 PID</th><th>类型</th><th>创建事件</th></tr>{''.join(shared_rows)}</table>
<h2>外部 SCM_RIGHTS 来源</h2><table><tr><th>接收事件</th><th>接收进程</th><th>socket 端点</th><th>接收 FD</th><th>来源状态</th></tr>{''.join(external_rows)}</table>
<h2>并发顺序不确定区间</h2><table><tr><th>事件 A</th><th>事件 B</th><th>时间戳</th><th>进程</th></tr>{''.join(uncertainty_rows)}</table>
<h2>目标执行边界</h2><table><tr><th>边界编号</th><th>进程 PID</th><th>目标角色</th><th>恢复目标路径</th><th>事件编号</th></tr>{''.join(boundary_rows)}</table>
<h2>描述符违规与传播路径</h2><table><tr><th>编号</th><th>资源</th><th>执行边界</th><th>原因</th><th>残留入口</th><th>传播证据链</th></tr>{''.join(rows)}</table>
<h2>策略明确允许的传播</h2><table><tr><th>执行边界</th><th>资源</th><th>文件描述符</th><th>打开实例</th><th>传播证据链</th></tr>{''.join(allowed_rows)}</table>
<h2>关键原始事件证据</h2><table><tr><th>事件编号</th><th>原始文件</th><th>行号</th><th>原始记录</th></tr>{''.join(evidence_rows)}</table>
<h2>数据质量与范围限制</h2><ul>{issues}</ul></main></html>"""
    destination.write_text(html, encoding="utf-8")


def write_remediation_html(plan: dict[str, Any], destination: Path, validation: dict[str, Any] | None = None) -> None:
    """输出可独立归档的中文修复决策报告。"""
    coverage = plan.get("coverage", {})
    action_cards: list[str] = []
    for index, action in enumerate(plan.get("actions", []), start=1):
        slots = "、".join(f"FD {escape(str(slot.get('fd')))}（{escape(str(slot.get('open_id')))}）" for slot in action.get("residual_slots", [])) or "无"
        events = " → ".join(escape(str(value)) for value in action.get("evidence_ids", [])) or "无"
        alternatives = "".join(f"<li>{escape(str(value))}</li>" for value in action.get("alternatives", []))
        checks = "".join(f"<li>{escape(str(value))}</li>" for value in action.get("verification_checks", []))
        snippets = action.get("snippets", {})
        action_cards.append(f"""
        <article class='action'><div class='action-no'>A{index:02d}</div><div><p><b>{escape(str(action.get('priority', 'P0')))}</b> · {escape(str(action.get('reason_code', '未知')))}</p>
        <h2>{escape(str(action.get('title', '未知动作')))}</h2><p>{escape(str(action.get('primary_fix', '')))}</p>
        <dl><dt>执行边界</dt><dd>{escape(str(action.get('boundary_id', '未知')))}</dd><dt>敏感资源</dt><dd>{escape(str(action.get('resource_id', '未知')))}</dd><dt>覆盖入口</dt><dd>{slots}</dd><dt>定位说明</dt><dd>{escape(str(action.get('location_hint', '')))}</dd></dl>
        <details><summary>修复模板与替代方案</summary><h3>C / C11</h3><pre>{escape(str(snippets.get('c', '')))}</pre><h3>Python</h3><pre>{escape(str(snippets.get('python', '')))}</pre><ul>{alternatives}</ul></details>
        <details><summary>验收门槛与证据链</summary><ul>{checks}</ul><code class='events'>{events}</code></details></div></article>""")
    if not action_cards:
        action_cards.append("<div class='empty'>当前完整证据中没有需要修复的违规入口。</div>")
    validation_html = ""
    if validation:
        check_rows = "".join(
            f"<span class='check {'ok' if passed else 'fail'}'>{'✓' if passed else '×'} {escape(str(name))}</span>"
            for name, passed in validation.get("checks", {}).items()
        )
        validation_html = f"<section class='validation'><div><small>JOINT VALIDATION</small><h2>安全 × 功能联合验收</h2><p>{escape(str(validation.get('conclusion', '')))}</p></div><strong>{escape(str(validation.get('status', '未知')))}</strong><div class='checks'>{check_rows}</div></section>"
    guardrails = "".join(f"<li>{escape(str(value))}</li>" for value in plan.get("guardrails", []))
    html = f"""<!doctype html><html lang='zh-CN'><meta charset='utf-8'><meta name='viewport' content='width=device-width'><title>TraceChain-FD 自动修复决策报告</title>
<style>:root{{--bg:#061019;--panel:#0b1d28;--line:#21414e;--cyan:#3ce7d3;--red:#ff667d;--green:#62e69b;--muted:#86a6b3}}*{{box-sizing:border-box}}body{{margin:0;background:radial-gradient(circle at 85% 0,#123547 0,transparent 38%),var(--bg);color:#eefafd;font:14px/1.6 system-ui,"Microsoft YaHei"}}main{{max-width:1120px;margin:auto;padding:48px 24px}}header small,.validation small{{color:var(--cyan);letter-spacing:.18em}}h1{{font-size:42px;margin:.2em 0}}header p{{color:var(--muted)}}.metrics{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:28px 0}}.metric,.action,.validation,.guardrails{{border:1px solid var(--line);background:linear-gradient(145deg,rgba(14,38,50,.94),rgba(6,21,29,.9));border-radius:14px;box-shadow:0 22px 60px #0005}}.metric{{padding:18px}}.metric span{{display:block;color:var(--muted)}}.metric strong{{font-size:25px;color:var(--cyan)}}.action{{display:grid;grid-template-columns:70px 1fr;gap:14px;padding:24px;margin:14px 0}}.action-no{{font:700 22px Consolas;color:var(--cyan)}}.action h2{{margin:0}}.action p{{color:var(--muted)}}.action p b{{color:var(--red)}}dl{{display:grid;grid-template-columns:100px 1fr;gap:8px}}dt{{color:var(--muted)}}dd{{margin:0}}details{{border-top:1px solid var(--line);padding-top:12px;margin-top:14px}}summary{{cursor:pointer;color:var(--cyan)}}pre,.events{{display:block;white-space:pre-wrap;word-break:break-all;background:#041018;border:1px solid #173642;border-radius:8px;padding:12px;color:#bdeee8}}.validation{{margin:28px 0;padding:24px;display:grid;grid-template-columns:1fr auto;gap:18px}}.validation>strong{{font-size:32px;color:var(--green)}}.checks{{grid-column:1/-1;display:flex;flex-wrap:wrap;gap:8px}}.check{{padding:7px 10px;border-radius:99px;background:#102832}}.check.ok{{color:var(--green)}}.check.fail{{color:var(--red)}}.guardrails{{padding:20px 36px;color:var(--muted)}}.empty{{padding:45px;border:1px dashed var(--line);text-align:center;color:var(--muted)}}@media(max-width:700px){{h1{{font-size:31px}}.metrics{{grid-template-columns:1fr 1fr}}.action{{grid-template-columns:1fr}}.validation{{grid-template-columns:1fr}}}}</style><main>
<header><small>EVIDENCE-DRIVEN / ALIAS-AWARE</small><h1>可验证的自动修复顾问</h1><p>由真实违规证据生成最小覆盖方案，不修改任意源码，不把证据不足当作安全。</p></header>
<section class='metrics'><div class='metric'><span>计划状态</span><strong>{escape(str(plan.get('status', '未知')))}</strong></div><div class='metric'><span>发现覆盖</span><strong>{float(coverage.get('coverage_rate', 0) or 0):.1f}%</strong></div><div class='metric'><span>残留 FD</span><strong>{int(coverage.get('residual_slot_count', 0) or 0)}</strong></div><div class='metric'><span>同源实例</span><strong>{int(coverage.get('distinct_open_id_count', 0) or 0)}</strong></div></section>
{validation_html}<section>{''.join(action_cards)}</section><section class='guardrails'><h2>安全边界</h2><ul>{guardrails}</ul></section></main></html>"""
    destination.write_text(html, encoding="utf-8")


def write_comparison_html(comparison: dict[str, Any], destination: Path) -> None:
    rows = []
    for row in comparison["runs"]:
        style = "bad" if row["policy_decision"] == "VIOLATION" or row["repair_status"] != "PASS" else "good"
        decision = _display(row["policy_decision"], DECISION_TEXT)
        repair = _display(row["repair_status"], REPAIR_TEXT)
        function = _display(row["function_status"], FUNCTION_TEXT)
        rows.append(
            "<tr>"
            f"<td>{escape(row['run_id'])}</td><td>{escape(str(row.get('fixture_case', '未知')))}</td>"
            f"<td class='{style}'>{escape(decision)}</td>"
            f"<td>{escape(repair)}</td><td>{escape(function)}</td>"
            f"<td>{row['finding_count']}</td></tr>"
        )
    compatibility = "通过" if comparison["compatible"] else "不通过"
    check_labels = {
        "policy_semantics": "策略语义一致",
        "target_programs": "目标程序摘要一致",
        "input_digest": "虚构输入摘要一致",
        "analyzer_version": "分析器版本一致",
    }
    check_rows = "".join(
        f"<tr><td>{escape(check_labels.get(key, key))}</td>"
        f"<td class='{'good' if passed else 'bad'}'>{'通过' if passed else '不通过'}</td></tr>"
        for key, passed in comparison.get("compatibility_checks", {}).items()
    )
    check_table = f"<h2>兼容性逐项检查</h2><table><tr><th>检查项</th><th>结果</th></tr>{check_rows}</table>" if check_rows else ""
    notes = "".join(f"<li>{escape(note)}</li>" for note in comparison["notes"]) or "<li>无</li>"
    html = f"""<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>TraceChain-FD 修复对照</title>
<style>body{{font:16px system-ui;margin:2rem;color:#172033}}table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #b9c5d6;padding:.55rem;text-align:left}}th{{background:#eaf2ff}}.bad{{color:#a11;font-weight:700}}.good{{color:#176b35;font-weight:700}}</style>
<h1>TraceChain-FD 修复对照报告</h1><p>运行兼容性：<strong>{compatibility}</strong></p>
{check_table}
<table><tr><th>运行编号</th><th>受控场景</th><th>策略结论</th><th>修复验证</th><th>功能</th><th>违规数</th></tr>{''.join(rows)}</table>
<h2>比较约束与说明</h2><ul>{notes}</ul></html>"""
    destination.write_text(html, encoding="utf-8")
