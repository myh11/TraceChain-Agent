import{byId,compact,formatBytes}from"../core/runtime.js";

export function createPerformanceTelemetry(){
  let lastRateSample=null,rateSamples=[];
  function reset(){lastRateSample=null;rateSamples=[]}
  function render(task){
    const now=performance.now(),events=Number(task.event_count)||0,metrics=task.live_metrics||{};let rate=0;
    if(lastRateSample&&lastRateSample.task===task.task_id&&events>=lastRateSample.events){const seconds=(now-lastRateSample.time)/1000;if(seconds>.15)rate=(events-lastRateSample.events)/seconds}
    if(task.status==="completed"&&Number(metrics.analysis_events_per_second)>0)rate=Number(metrics.analysis_events_per_second);else if(task.status==="completed"&&rate===0&&task.started_utc&&task.finished_utc){const seconds=(new Date(task.finished_utc)-new Date(task.started_utc))/1000;if(seconds>0)rate=events/seconds}
    if(!lastRateSample||lastRateSample.task!==task.task_id)rateSamples=[];lastRateSample={task:task.task_id,events,time:now};rateSamples.push(Math.max(0,rate));rateSamples=rateSamples.slice(-18);
    byId("liveRate").textContent=compact(Math.round(rate));const maxRate=Math.max(1,...rateSamples),points=rateSamples.map((value,index)=>`${rateSamples.length===1?0:index/(rateSamples.length-1)*120},${25-value/maxRate*23}`).join(" ");byId("rateSparkline").innerHTML=`<polyline points="${points}"/>`;
    const poll=Number(metrics.poll_ms)||0,windowSize=Number(metrics.max_causal_evidence_per_slot)||0,omitted=Number(metrics.omitted_causal_event_count)||0,checkpointBytes=Number(metrics.checkpoint_bytes||task.checkpoint_bytes)||0,checkpointMs=Number(metrics.checkpoint_write_ms)||0,graph=task.live_graph||{},nodes=(graph.nodes||[]).length,edges=(graph.edges||[]).length;
    byId("livePoll").textContent=`${poll.toFixed(poll>=100?0:1)} ms`;byId("proofWindow").textContent=`${windowSize} / 12`;byId("proofOmitted").textContent=compact(omitted);byId("checkpointMetric").textContent=formatBytes(checkpointBytes);byId("checkpointLatency").textContent=`${checkpointMs.toFixed(checkpointMs>=100?0:1)} ms · recoverable`;byId("projectionMetric").textContent=`${nodes} / ${edges}`;byId("performanceMode").textContent=task.kind==="causal_stress"?"真实内核压力模式":task.kind==="topology_scale"?"多进程拓扑模式":task.status==="running"?"实时采集中":"增量引擎快照";
    byId("pollBudgetBar").style.setProperty("--fill",`${Math.min(100,poll/10)}%`);byId("proofBudgetBar").style.setProperty("--fill",`${Math.min(100,windowSize/12*100)}%`);byId("compactBudgetBar").style.setProperty("--fill",`${Math.min(100,omitted/Math.max(1,events)*100)}%`);
  }
  return{render,reset};
}
