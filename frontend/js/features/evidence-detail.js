import{compact,esc}from"../core/runtime.js";
import{labels,reasonLabels,repairLabels}from"../core/catalog.js";

function processSvg(detail){
  const edges=(detail.process_edges||[]).slice(0,20),boundaries=detail.boundaries||[],pids=[];
  edges.forEach(edge=>{pids.push(Number(edge.parent_pid),Number(edge.child_pid))});boundaries.forEach(item=>pids.push(Number(item.pid)));
  const unique=[...new Set(pids.filter(Number.isFinite))].slice(0,12);
  if(!unique.length)return'<div class="empty-detail">该运行没有可展示的进程创建关系。</div>';
  const positions=new Map(unique.map((pid,index)=>[pid,{x:65+(index%4)*175,y:58+Math.floor(index/4)*72}])),boundaryByPid=new Map(boundaries.map(item=>[Number(item.pid),item]));
  const lines=edges.map(edge=>{const a=positions.get(Number(edge.parent_pid)),b=positions.get(Number(edge.child_pid));return a&&b?`<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}"/>`:""}).join("");
  const nodes=unique.map(pid=>{const pos=positions.get(pid),boundary=boundaryByPid.get(pid),eventId=boundary?.event_id?String(boundary.event_id):"",interactive=eventId?` class="process-map-node linked-evidence" role="button" tabindex="0" data-evidence-id="${esc(eventId)}" aria-label="查看 PID ${pid} 执行边界事件 ${esc(eventId)}"`:"";return`<g${interactive} transform="translate(${pos.x} ${pos.y})"><circle class="${boundary?"boundary-node":""}" r="22"/><text y="4">${boundary?"EXEC ":"PID "}${pid}</text></g>`}).join("");
  return`<svg class="process-map" viewBox="0 0 680 220" role="img" aria-label="进程传播拓扑；执行边界节点可打开关联事件">${lines}${nodes}</svg>`;
}

function proofHtml(finding,evidence){
  const ids=(finding.evidence_ids||[]).map(String),omitted=Number(finding.evidence_omitted_count)||0;let parts=[];
  ids.forEach((id,index)=>{if(index===1&&omitted>0)parts.push(`<div class="proof-omitted">已压缩省略<br><strong>${compact(omitted)}</strong> 个中间事件</div>`);const row=evidence[id]||{};parts.push(`<button class="proof-node linked-evidence" type="button" data-evidence-id="${esc(id)}" aria-label="联动查看证据 ${esc(id)}"><b>${esc(id)}</b><span>${esc(row.raw||"原始行由 raw/ 保存")}</span></button>`)});
  return parts.join("")||'<div class="empty-detail">没有关键事件编号。</div>';
}

function sourceDetailHtml(mapping={}){
  if(!mapping||!mapping.status)return'<section class="detail-section source-detail"><h3>SourceLens 源码关联 <span>NOT CAPTURED</span></h3><div class="empty-detail">该运行未启用 strace -k 源码栈采集。</div></section>';
  const summary=mapping.summary||{},locations=Object.entries(mapping.event_locations||{}),rows=locations.map(([eventId,value])=>{const primary=value.primary||{},file=String(primary.source_file||primary.module||"未知模块"),short=file.split(/[\\/]/).pop();return`<button type="button" class="source-frame-card linked-evidence ${primary.project_frame?"project":"dependency"}" data-evidence-id="${esc(eventId)}" aria-label="联动查看源码事件 ${esc(eventId)}"><div><b>${esc(eventId)}</b><span>${primary.project_frame?"工程源码":"依赖模块"}</span></div><strong>${esc(primary.function||primary.symbol||"未知函数")}</strong><p title="${esc(file)}">${esc(short)}<em>:${esc(primary.source_line||"?")}</em></p></button>`}).join("")||'<div class="empty-detail">栈已采集，但关键证据没有可解析的符号。</div>';
  const exact=Number(summary.exact_source_event_count)||0,total=Number(summary.requested_event_count)||0,rate=Number(summary.exact_source_coverage_rate)||0;
  return`<section class="detail-section source-detail" data-evidence-region="source"><h3>SourceLens 源码关联 <span>${esc(mapping.status)} · ${rate.toFixed(1)}% EXACT</span></h3><div class="source-detail-summary"><div><span>精确源码行</span><strong>${exact} / ${total}</strong></div><div><span>保留栈帧</span><strong>${summary.frame_count||0}</strong></div><div><span>解析引擎</span><strong>${esc(mapping.engine||"—")}</strong></div></div><div class="source-frame-grid">${rows}</div></section>`;
}

function remediationDetailHtml(plan={}){
  const coverage=plan.coverage||{},actions=Array.isArray(plan.actions)?plan.actions:[];
  const cards=actions.length?actions.map(action=>{const slots=(action.residual_slots||[]).map(slot=>`FD ${slot.fd} / ${slot.open_id}`).join("、")||"无",code=action.snippets?.c||"无 C 模板";return`<article class="repair-action-card"><header><span>${esc(action.priority||"P0")}</span><code>${esc(action.reason_code)}</code></header><h4>${esc(action.title)}</h4><p>${esc(action.primary_fix)}</p><div class="alias-strip"><b>同源覆盖</b><span>${esc(slots)}</span></div><pre>${esc(code)}</pre><small>${esc(action.location_hint)}</small></article>`}).join(""):'<div class="empty-detail">完整证据下无需生成修复动作。</div>';
  return`<section class="detail-section repair-detail"><h3>自动修复建议 <span>${actions.length} ACTIONS / ${Number(coverage.coverage_rate||0).toFixed(1)}% COVERED</span></h3><div class="repair-detail-head"><strong>${esc(plan.status||"BLOCKED_EVIDENCE")}</strong><span>${coverage.residual_slot_count||0} 个残留入口 · ${coverage.distinct_open_id_count||0} 个同源打开实例</span></div>${cards}<p class="repair-guard">建议定位到系统调用事件而非源码行；修改后必须重新采集，并同时通过安全性与功能完整性验收。</p></section>`;
}

export function renderDetail(detail){
  const overview=detail.overview||{},decision=String(overview.policy_decision||"INCONCLUSIVE"),causal=detail.causal_proof||{},verification=detail.verification||{},findings=detail.findings||[],evidence=detail.evidence||{};
  const findingRows=findings.length?findings.map((item,index)=>{const slots=(item.residual_slots||[]).map(slot=>`FD ${slot.fd} / ${slot.open_id}`).join("、")||"未记录",first=String((item.evidence_ids||[])[0]||"");return`<article class="finding-card" data-finding-index="${index}"><div class="finding-top"><strong>${esc(reasonLabels[item.reason_code]||item.reason_code||"敏感入口暴露")}</strong><button class="policy-evidence-link linked-evidence" type="button" data-evidence-id="${esc(first)}" ${first?"":"disabled"}>${esc(item.reason_code||"UNKNOWN")}</button></div><p>资源 ${esc(item.resource_id)} · 边界 ${esc(item.boundary_id)} · 残留 ${esc(slots)}</p><div class="proof-chain">${proofHtml(item,evidence)}</div></article>`}).join(""):'<div class="empty-detail">该运行没有违规传播路径。</div>';
  const evidenceIds=[...new Set(findings.flatMap(item=>item.evidence_ids||[]))].slice(0,24);
  const evidenceRows=evidenceIds.length?evidenceIds.map(id=>{const row=evidence[id]||{};return`<div class="evidence-row linked-evidence" data-evidence-id="${esc(id)}"><b>${esc(id)}<br>${esc(row.file||"raw/")}:${esc(row.line||"—")}</b><code>${esc(row.raw||"该事件原文未进入有界详情投影")}</code></div>`}).join(""):'<div class="empty-detail">没有需要展示的关键原始行。</div>';
  const issues=(detail.issues||[]).length?`<ul class="issue-list">${detail.issues.map(issue=>`<li>${esc(issue)}</li>`).join("")}</ul>`:'<div class="empty-detail">未发现数据质量或覆盖问题。</div>';
  return`<div class="detail-summary"><div><span>策略结论</span><strong class="${decision.toLowerCase()}">${esc(labels[decision]||decision)}</strong><small>${esc(overview.coverage_status)}</small></div><div><span>事件 / 进程</span><strong>${compact(overview.event_count)} / ${overview.process_count||"—"}</strong><small>状态机规模</small></div><div><span>紧凑证明</span><strong>${compact(causal.omitted_event_count||0)}</strong><small>已省略中间事件</small></div><div><span>修复验证</span><strong>${esc(repairLabels[verification.repair_status]||verification.repair_status||"—")}</strong><small>功能 ${esc(verification.function_status||"—")}</small></div></div><div class="evidence-link-status" id="evidenceLinkStatus" role="status" aria-live="polite"><i aria-hidden="true"></i><span><b>跨视图证据联动</b><small>点击拓扑、策略原因、因果节点或源码帧，定位同一条原始系统调用。</small></span><em>等待选择</em></div><section class="detail-section"><h3>进程与执行边界拓扑 <span>${(detail.process_edges||[]).length} EDGES / ${(detail.boundaries||[]).length} BOUNDARIES</span></h3>${processSvg(detail)}</section><section class="detail-section" data-evidence-region="policy"><h3>FD 传播与紧凑因果证明 <span>${findings.length} FINDINGS</span></h3>${findingRows}</section>${remediationDetailHtml(detail.remediation)}${sourceDetailHtml(detail.source_mapping)}<section class="detail-section" data-evidence-region="raw"><h3>关键原始系统调用 <span>${evidenceIds.length} EVENTS</span></h3><div class="evidence-list">${evidenceRows}</div></section><section class="detail-section"><h3>数据质量与范围限制 <span>${(detail.issues||[]).length} ISSUES</span></h3>${issues}</section>`;
}

export function bindEvidenceLinks(container,{onSelect,initialEvent=null}={}){
  function activate(eventId,{scroll=true}={}){
    if(!eventId)return false;const linked=[...container.querySelectorAll("[data-evidence-id]")].filter(node=>node.dataset.evidenceId===String(eventId));
    if(!linked.length)return false;
    container.querySelectorAll(".evidence-linked-active").forEach(node=>node.classList.remove("evidence-linked-active"));linked.forEach(node=>node.classList.add("evidence-linked-active"));
    const status=container.querySelector("#evidenceLinkStatus");status.querySelector("em").textContent=`已联动 ${eventId}`;status.classList.add("active");
    onSelect?.(String(eventId));
    if(scroll){const raw=linked.find(node=>node.classList.contains("evidence-row"))||linked.at(-1);raw.scrollIntoView({behavior:matchMedia("(prefers-reduced-motion: reduce)").matches?"auto":"smooth",block:"center"})}
    return true;
  }
  container.addEventListener("click",event=>{const target=event.target.closest("[data-evidence-id]");if(target)activate(target.dataset.evidenceId)});
  container.addEventListener("keydown",event=>{const target=event.target.closest('[role="button"][data-evidence-id]');if(target&&(event.key==="Enter"||event.key===" ")){event.preventDefault();activate(target.dataset.evidenceId)}});
  if(initialEvent)requestAnimationFrame(()=>activate(initialEvent));
  return{activate};
}
