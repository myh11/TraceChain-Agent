import{byId,compact,esc,formatTime}from"../core/runtime.js";
import{evidenceTypeName,explainAlert}from"../core/alert-explainer.js";

function objectLabel(event={}){
  const object=event.object||{};
  return object.path||object.executable||object.endpoint||object.resource_path||object.command||event.tool_name||"系统对象";
}

function nodeClass(event={},isTrigger=false){
  if(isTrigger)return"danger";
  if(["prompt","tool_call_start"].includes(event.event_type))return"semantic";
  return"kernel";
}

export function createAgentMonitor({request}){
  let currentRun=null,currentDetail=null,currentAlert=0;

  function renderCorridor(index=0){
    const preview=byId("agentCausalPreview"),alerts=currentDetail?.alerts||[];
    if(!alerts.length){preview.innerHTML='<div class="agent-empty-graph"><i></i><strong>本次运行未发现异常</strong><span>策略通过只在当前声明覆盖范围内成立</span></div>';return}
    currentAlert=Math.max(0,Math.min(index,alerts.length-1));
    const alert=alerts[currentAlert],evidence=currentDetail.evidence||{},ids=Array.isArray(alert.evidence_ids)?alert.evidence_ids:[];
    const explanation=explainAlert(alert,evidence[alert.trigger_event_id]);
    const nodes=ids.map(id=>evidence[id]).filter(Boolean).map(event=>{
      const trigger=idEquals(event.event_id,alert.trigger_event_id),label=evidenceTypeName(event.event_type),detail=objectLabel(event);
      return`<article class="agent-causal-node ${nodeClass(event,trigger)}"><i></i><b>${esc(label)}${trigger?" · 触发点":""}</b><span title="${esc(detail)}">${esc(detail)}</span><small>${esc(event.agent_id||"未归属")} · PID ${esc(event.pid??"—")}</small><code title="原始事件 ID">${esc(event.event_id||"—")}</code></article>`;
    }).join("");
    const tabs=alerts.slice(0,8).map((item,itemIndex)=>`<button type="button" data-agent-alert="${itemIndex}" class="${itemIndex===currentAlert?"active":""}">${esc(explainAlert(item).title)}<small>${esc(item.agent_id||"未归属")}</small></button>`).join("");
    preview.innerHTML=`<div class="agent-alert-head"><div><span>${esc(alert.severity||"high")} · ${esc(alert.reason_code||alert.type)}</span><strong>${esc(explanation.title)}</strong><small>${esc(alert.agent_id||"未知 Agent")} · PID/TID ${esc(alert.pid??"—")}/${esc(alert.tid??"—")} · ${esc(explanation.attribution)}</small></div><a href="/api/agents/report/${currentRun.id}" target="_blank" rel="noopener">完整报告 ↗</a></div><div class="agent-alert-explanation"><p><b>发生了什么</b>${esc(explanation.what)}</p><p><b>为什么报警</b>${esc(explanation.why)}</p><p><b>证据怎么核对</b>${esc(explanation.proof)}</p><small>${esc(explanation.limit)}</small></div><div class="agent-causal-corridor">${nodes||'<div class="agent-empty">该告警没有可投影的因果事件</div>'}</div><div class="agent-alert-tabs">${tabs}</div>`;
    preview.querySelectorAll("[data-agent-alert]").forEach(button=>button.addEventListener("click",()=>renderCorridor(Number(button.dataset.agentAlert))));
  }

  async function selectRun(run,button){
    currentRun=run;
    byId("agentLatest").querySelectorAll(".agent-run-item").forEach(item=>item.classList.toggle("active",item===button));
    byId("agentCausalPreview").innerHTML='<div class="agent-empty-graph"><span class="loader"></span><strong>正在重建跨层因果走廊</strong></div>';
    try{currentDetail=await request(`/api/agents/runs/${run.id}`);renderCorridor(0)}catch(error){byId("agentCausalPreview").innerHTML=`<div class="agent-empty-graph"><strong>证据读取失败</strong><span>${esc(error.message)}</span></div>`}
  }

  function renderRuns(runs=[]){
    const list=byId("agentLatest");
    if(!runs.length){list.innerHTML='<p class="agent-empty">尚无多智能体跨层运行；在 Linux 中执行 agent-run 后同步证据库。</p>';return}
    list.innerHTML=runs.map(run=>{
      const decision=String(run.decision||"INCONCLUSIVE"),css=decision.toLowerCase(),agents=(run.agents||[]).join(" / ")||"未知 Agent";
      return`<button class="agent-run-item ${css}" type="button" data-agent-run="${run.id}"><i></i><span><b title="${esc(agents)}">${esc(agents)}</b><small>${compact(run.event_count)} EVENTS · ${compact(run.alert_count)} ALERTS · ${esc(formatTime(run.created_utc))}</small></span><em>${esc(decision)}</em></button>`;
    }).join("");
    list.querySelectorAll("[data-agent-run]").forEach((button,index)=>button.addEventListener("click",()=>selectRun(runs[index],button)));
    const first=list.querySelector("[data-agent-run]");if(first)selectRun(runs[0],first);
  }

  async function load(){
    const section=byId("agentMonitor");
    try{
      const[summary,runsPage]=await Promise.all([request("/api/agents/summary"),request("/api/agents/runs?limit=10")]),runs=runsPage.items||[],total=Number(summary.total)||0,alerts=Number(summary.alert_total)||0,complete=Number(summary.complete_coverage_total)||0;
      byId("agentRunCount").textContent=compact(total);byId("agentCount").textContent=compact(summary.agent_total||0);byId("agentAlertCount").textContent=compact(alerts);byId("agentCoverageRate").textContent=total?`${(complete/total*100).toFixed(1)}%`:"—";
      const backends=[...new Set(runs.map(item=>item.collector_backend).filter(Boolean))];byId("agentCollectorState").textContent=backends.length?backends.join(" / "):"等待真实采集";
      const violations=Number(summary.decisions?.VIOLATION)||0;section.className=`agent-observatory ${violations?"violation":"ready"}`;byId("agentMonitorState").innerHTML=`<i></i>${total?`${total} 次真实运行 · ${violations} 次确认异常`:"尚无跨层运行证据"}`;
      renderRuns(runs);
    }catch(error){section.className="agent-observatory unavailable";byId("agentMonitorState").innerHTML="<i></i>跨层证据读取失败";byId("agentLatest").innerHTML=`<p class="agent-empty">${esc(error.message)}</p>`}
  }

  return{load};
}

function idEquals(left,right){return String(left??"")===String(right??"")}
