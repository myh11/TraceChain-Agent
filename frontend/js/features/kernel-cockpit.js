import{byId,esc}from"../core/runtime.js";
import{evidenceTypeName,explainAlert}from"../core/alert-explainer.js";

const LANE_Y={process:.43,file:.57,network:.71,fd:.85};
const LANE_LABEL={process:"进程",file:"文件",network:"网络",fd:"FD"};
const COLORS={process:"#4db5ff",file:"#e8b562",network:"#b485ff",fd:"#51e4d1",agent:"#7be6ec",alert:"#ff6d8e"};
const STAGE_LABELS={runtime_selected:"选定受控负载",workload_started:"负载进程启动",events_observed:"原始事件写入",analysis:"语义关联与策略分析",finished:"归档与报告"};

export function createKernelCockpit(){
  const canvas=byId("kernelFlowCanvas"),ctx=canvas.getContext("2d"),stage=byId("cockpitStage"),feed=byId("cockpitEventFeed"),note=byId("cockpitNote");
  let stream=null,taskId=null,rawCount=0,alertCount=0,frame=0;
  const agents=new Map(),pidAgents=new Map(),laneCounts={process:0,file:0,network:0,fd:0},seen=new Set(),recent=[],particles=[];
  const reduced=matchMedia("(prefers-reduced-motion: reduce)");
  function size(){const dpr=Math.min(devicePixelRatio||1,2),w=stage.clientWidth,h=stage.clientHeight,cw=Math.round(w*dpr),ch=Math.round(h*dpr);if(canvas.width!==cw||canvas.height!==ch){canvas.width=cw;canvas.height=ch}ctx.setTransform(dpr,0,0,dpr,0,0);return{w,h}}
  function routePoint(t,w,h,y){
    if(t<.5){const u=t*2,start={x:w*.18,y:h*.49},end={x:w*.48,y:h*y},control={x:w*.34,y:h*.49};return{x:(1-u)**2*start.x+2*(1-u)*u*control.x+u*u*end.x,y:(1-u)**2*start.y+2*(1-u)*u*control.y+u*u*end.y}}
    const u=(t-.5)*2,start={x:w*.48,y:h*y},end={x:w*.85,y:h*.5},control={x:w*.69,y:h*y};return{x:(1-u)**2*start.x+2*(1-u)*u*control.x+u*u*end.x,y:(1-u)**2*start.y+2*(1-u)*u*control.y+u*u*end.y};
  }
  function paint(now){
    const{w,h}=size();ctx.clearRect(0,0,w,h);
    for(const [kind,y] of Object.entries(LANE_Y)){
      ctx.beginPath();for(let step=0;step<=28;step++){const point=routePoint(step/28,w,h,y);step?ctx.lineTo(point.x,point.y):ctx.moveTo(point.x,point.y)}
      ctx.strokeStyle=COLORS[kind]+"38";ctx.lineWidth=1.5;ctx.stroke();
    }
    for(let i=particles.length-1;i>=0;i--){
      const item=particles[i],t=(now-item.start)/1400;if(t>=1){particles.splice(i,1);continue}
      for(let trail=5;trail>=0;trail--){const u=Math.max(0,t-trail*.023),point=routePoint(u,w,h,item.y);ctx.beginPath();ctx.arc(point.x,point.y,trail?Math.max(1,5-trail*.7):6,0,Math.PI*2);ctx.fillStyle=item.color+Math.round((1-trail/7)*220).toString(16).padStart(2,"0");ctx.shadowBlur=trail?7:25;ctx.shadowColor=item.color;ctx.fill()}
      ctx.shadowBlur=0;
    }
    frame=particles.length&&!reduced.matches?requestAnimationFrame(paint):0;
  }
  function pulse(kind){if(reduced.matches)return;particles.push({start:performance.now(),y:LANE_Y[kind]||.5,color:COLORS[kind]||COLORS.agent});if(particles.length>36)particles.shift();if(!frame)frame=requestAnimationFrame(paint)}
  function spotlight(event,replay=false){
    byId("cockpitStoryMark").textContent=replay?"事件回看":"实时观察";
    if(event.kind==="process"&&["clone","clone3","fork","vfork"].includes(event.syscall)&&Number(event.ret)>0){
      const parent=pidAgents.get(Number(event.pid));
      if(parent)pidAgents.set(Number(event.ret),parent);
    }
    const actor=event.agent_id||pidAgents.get(Number(event.pid))||`PID ${event.pid??"未归属"}`;
    const basis=event.agent_id?"显式身份":pidAgents.has(Number(event.pid))?"进程血缘展示推断":"身份待归属";
    const action=event.kind==="prompt"?"产生 Prompt 标记":event.kind==="tool_call_start"?"发起工具调用":event.kind==="agent_register"?"完成身份登记":event.kind==="tool_call_end"?"结束工具调用":`${LANE_LABEL[event.kind]||"系统"}事件 ${event.syscall||""}`;
    byId("cockpitLiveHeadline").textContent=`${actor} → ${action}`;
    byId("cockpitLiveSub").textContent=`实际事件 ${event.id} · ${basis} · ${event.object||"对象未在实时画面展示"}`;
    byId("cockpitAgentCards").querySelectorAll("[data-agent-id]").forEach(card=>card.classList.toggle("focused",card.dataset.agentId===actor));
  }
  function renderAgents(){byId("cockpitAgentCards").innerHTML=agents.size?[...agents.entries()].slice(0,6).map(([id,pid])=>`<div class="cockpit-agent-card" data-agent-id="${esc(id)}"><b>${esc(id)}</b><em>注册 PID ${esc(pid)}</em></div>`).join(""):"<span>等待身份登记</span>";byId("cockpitAgents").textContent=String(agents.size)}
  function renderFeed(){
    feed.innerHTML=recent.length?recent.slice(-18).reverse().map(event=>{
      const label=event.kind==="prompt"?"Prompt 标记":event.kind==="tool_call_start"?"工具调用":event.kind==="agent_register"?"身份登记":LANE_LABEL[event.kind]||event.kind;
      return`<button type="button" data-event-id="${esc(event.id)}"><code>${esc(label)}</code> ${esc(event.syscall||event.object||"")} · ${esc(event.agent_id||pidAgents.get(Number(event.pid))||"待归属")} · PID ${esc(event.pid??"—")}</button>`;
    }).join(""):"等待事件进入采集器";
    feed.querySelectorAll("[data-event-id]").forEach(button=>button.addEventListener("click",()=>{
      const row=recent.find(item=>item.id===button.dataset.eventId);
      if(!row)return;
      spotlight(row,true);
      note.textContent=`原始事件 ${row.id} · ${row.source} · PID/TID ${row.pid??"—"}/${row.tid??"—"} · ${row.syscall||row.kind} · ${row.object||"对象未展示"}`;
    }));
  }
  function renderStages(stages){
    if(!Array.isArray(stages)||!stages.length)return;
    const present=new Set(stages.map(stage=>stage.name));
    byId("cockpitStages").innerHTML=Object.entries(STAGE_LABELS).map(([name,label])=>`<span class="${present.has(name)?"done":"pending"}" title="${esc(stages.find(stage=>stage.name===name)?.detail||"尚未到达")}">${esc(label)}</span>`).join("");
  }
  function showProof(alert,proofs){
    const nodes=proofs?.[String(alert.alert_id)]||[];
    const box=byId("cockpitProof");
    const explanation=explainAlert(alert);
    byId("cockpitStoryMark").textContent="告警解释";
    byId("cockpitLiveHeadline").textContent=`${alert.agent_id||"未知 Agent"} → ${explanation.title}`;
    byId("cockpitLiveSub").textContent=explanation.what;
    box.innerHTML=`<h5>${esc(explanation.title)} · 证据解读</h5><p><b>发生了什么</b>${esc(explanation.what)}</p><p><b>为什么报警</b>${esc(explanation.why)}</p><p><b>证据</b>${esc(explanation.proof)}</p><small class="cockpit-proof-limit">${esc(explanation.limit)}</small>${nodes.length?`<div class="cockpit-proof-chain">${nodes.map(node=>`<div class="cockpit-proof-node ${node.id===alert.trigger_event_id?"trigger":""}"><b>${esc(evidenceTypeName(node.kind))}${node.id===alert.trigger_event_id?" · 触发点":""}</b><span>${esc(node.agent_id||"未归属")} · PID ${esc(node.pid??"—")}</span><small>${esc(node.label||node.source||"")}</small><code title="原始事件 ID">${esc(node.id||"")}</code></div>`).join("")}</div>`:"<p>该告警没有可展示的证据节点；请打开完整任务报告核对。</p>"}`;
    pulse("alert");
  }
  function accept(message){rawCount+=Number(message.new_raw_events)||0;byId("cockpitEvents").textContent=String(rawCount);renderStages(message.stages);if(message.backend){byId("cockpitBackend").textContent=`${message.backend.toUpperCase()} · 已由运行结果确认`;byId("cockpitCollector").textContent=message.backend.toUpperCase();byId("cockpitKernelCore").textContent=message.backend.toUpperCase();byId("cockpitCollectorHint").textContent=message.backend==="ebpf"?"eBPF 原始事件通道":"strace 无实时 eBPF 原始通道"}
    for(const event of message.events||[]){if(!event.id||seen.has(event.id))continue;seen.add(event.id);if(seen.size>6000)seen.clear();recent.push(event);if(recent.length>40)recent.shift();if(event.kind==="agent_register"&&event.agent_id){agents.set(event.agent_id,event.pid);pidAgents.set(Number(event.pid),event.agent_id);renderAgents()}spotlight(event);if(LANE_Y[event.kind]){laneCounts[event.kind]++;byId(`lane${event.kind[0].toUpperCase()}${event.kind.slice(1)}`).textContent=String(laneCounts[event.kind]);const lane=document.querySelector(`[data-lane="${event.kind}"]`);lane?.classList.add("active");setTimeout(()=>lane?.classList.remove("active"),650);pulse(event.kind)}else if(event.kind==="tool_call_start"||event.kind==="prompt")pulse("agent")}
    renderFeed();if(message.status==="completed"||message.status==="failed"){
      const alerts=message.alerts||[];alertCount=alerts.length;
      const failed=message.status==="failed",covered=message.coverage==="within_declared_scope";
      byId("cockpitAlerts").textContent=`${alertCount} 条告警${alertCount>=12?"（仅展示前 12 条）":""}`;
      byId("cockpitVerdict").textContent=failed?"任务失败；不能判定安全":alerts.length?"点击告警查看因果证据":covered?"本轮未发现所选规则告警":"证据不足；不能判定安全";
      byId("kernelCockpit").dataset.state=failed?"failed":alerts.length?"alert":covered?"complete":"failed";
      const alertFeed=byId("cockpitAlertFeed");
      alertFeed.innerHTML=alerts.length?alerts.map((item,index)=>{const explanation=explainAlert(item);return`<button type="button" data-alert-index="${index}"><b>${esc(explanation.title)}</b><span>${esc(explanation.what)}</span><small>${esc(item.agent_id||"未归属")} · PID ${esc(item.pid??"—")} · ${esc(item.reason_code||"")}</small></button>`}).join(""):failed?"任务失败；请核对任务日志与覆盖状态":"本轮未发现所选规则的告警";
      alertFeed.querySelectorAll("[data-alert-index]").forEach(button=>button.addEventListener("click",()=>showProof(alerts[Number(button.dataset.alertIndex)],message.proofs)));
      if(alerts.length)showProof(alerts[0],message.proofs);else{byId("cockpitProof").textContent="";byId("cockpitLiveHeadline").textContent=failed?"本轮任务失败：无法确认安全":covered?"本轮完成：未发现所选规则告警":"本轮证据不足：无法确认安全";byId("cockpitLiveSub").textContent=failed?"查看任务日志与报告中的失败原因。":"结论只对本轮已声明且证据完整的监测范围成立。"}
      byId("cockpitCoverage").textContent=covered?"声明范围完整":"证据不足或核验中";
      if(message.backend==="strace")note.textContent="本轮使用 strace；内核通道光点仅支持 eBPF 原始 JSONL，完整结果请查看任务报告。";
      stream?.close();stream=null;
    }}
  function start(id){if(stream)stream.close();taskId=id;rawCount=0;alertCount=0;agents.clear();pidAgents.clear();seen.clear();recent.length=0;particles.length=0;byId("kernelCockpit").dataset.state="running";Object.keys(laneCounts).forEach(key=>{laneCounts[key]=0;byId(`lane${key[0].toUpperCase()}${key.slice(1)}`).textContent="0"});renderAgents();renderFeed();byId("cockpitStages").textContent="等待任务启动";byId("cockpitAlerts").textContent="0 条告警";byId("cockpitVerdict").textContent="等待分析结果";byId("cockpitAlertFeed").textContent="正在等待分析结果";byId("cockpitProof").textContent="";byId("cockpitLiveHeadline").textContent="等待本轮真实事件";byId("cockpitLiveSub").textContent="工作负载启动后，实际事件会沿 Agent、内核通道和策略判定逐步出现。";byId("cockpitBackend").textContent="采集后端待实际确认";byId("cockpitCollector").textContent="待确认";byId("cockpitKernelCore").textContent="待确认";byId("cockpitCoverage").textContent="核验中";note.textContent="连接本轮真实事件流；仅展示有界样本，原始 JSONL 保留在任务目录。";stream=new EventSource(`/api/tasks/${encodeURIComponent(id)}/stream`);stream.onmessage=event=>{try{const data=JSON.parse(event.data);if(data.task_id===taskId)accept(data)}catch(_){note.textContent="事件流解析失败；请检查原始任务日志"}};stream.onerror=()=>{if(stream){note.textContent="实时连接中断，浏览器正在重连；最终结论以任务报告为准"}}}
  function renderTask(task){
    if(task.kind!=="agent"){
      if(task.task_id!==taskId){stream?.close();stream=null;taskId=task.task_id;byId("kernelCockpit").dataset.state="inactive";byId("cockpitLiveHeadline").textContent="当前实验没有多智能体事件流";byId("cockpitLiveSub").textContent="切换到“多智能体跨层异常监测”后，此处才会显示该任务的真实采集链。";byId("cockpitAlertFeed").textContent="等待多智能体实验";byId("cockpitProof").textContent="";byId("cockpitEvents").textContent="0";byId("cockpitAgents").textContent="0";byId("cockpitAlerts").textContent="0 条告警";byId("cockpitAgentCards").textContent="等待身份登记";byId("cockpitKernelCore").textContent="待确认";byId("cockpitCollectorHint").textContent="等待多智能体实验";byId("cockpitCollector").textContent="待确认";byId("cockpitBackend").textContent="等待多智能体实验";byId("cockpitCoverage").textContent="不适用";byId("cockpitVerdict").textContent="等待多智能体分析";byId("cockpitStages").textContent="等待多智能体任务";Object.keys(laneCounts).forEach(key=>byId(`lane${key[0].toUpperCase()}${key.slice(1)}`).textContent="0");feed.textContent="等待多智能体事件"}
      byId("cockpitStoryMark").textContent="不适用";
      return;
    }
    if(task.task_id!==taskId){start(task.task_id);byId("cockpitStoryMark").textContent="实时观察";byId("cockpitCollectorHint").textContent="等待实际后端确认"}
    if(task.status==="completed"||task.status==="failed"){
      byId("cockpitEvents").textContent=String(task.event_count||rawCount);
      byId("cockpitCoverage").textContent=task.live_coverage==="within_declared_scope"?"声明范围完整":"证据不足或核验中";
      const backend=task.live_metrics?.agent_collector_backend;
      if(backend){byId("cockpitBackend").textContent=`${backend.toUpperCase()} · 已由运行结果确认`;byId("cockpitCollector").textContent=backend.toUpperCase();byId("cockpitKernelCore").textContent=backend.toUpperCase();byId("cockpitCollectorHint").textContent=backend==="ebpf"?"eBPF 原始事件通道":"strace 无实时 eBPF 原始通道"}
    }
  }
  window.addEventListener("resize",()=>{if(!frame)paint(performance.now())});paint(performance.now());return{renderTask};
}
