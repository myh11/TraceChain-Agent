import{byId,compact,esc,updateQuery}from"../core/runtime.js";

export function createShell({taskOptions,labels}){
  function setUiMode(mode,{syncUrl=true}={}){
    const selected=mode==="expert"?"expert":"presentation";document.body.dataset.mode=selected;
    document.querySelectorAll("[data-ui-mode]").forEach(button=>{
      const active=button.dataset.uiMode===selected;button.classList.toggle("active",active);button.setAttribute("aria-pressed",String(active));
    });
    if(syncUrl)updateQuery({mode:selected==="expert"?"expert":null});
    try{localStorage.setItem("tracechain-ui-mode",selected)}catch(_){}
  }

  function fillTaskOptions(){
    const kind=byId("taskKind").value,options=taskOptions[kind]||[];
    byId("taskScenario").innerHTML=options.map(([value,label])=>`<option value="${esc(value)}">${esc(label)}</option>`).join("");
  }

  function selectPreset(kind,scenario,{syncUrl=true,focusLaunch=false}={}){
    if(!taskOptions[kind])return;
    byId("taskKind").value=kind;fillTaskOptions();
    if(taskOptions[kind].some(([value])=>String(value)===String(scenario)))byId("taskScenario").value=String(scenario);
    document.querySelectorAll("[data-task-kind]").forEach(button=>{
      const active=button.dataset.taskKind===kind&&button.dataset.taskScenario===String(scenario);
      button.classList.toggle("selected",active);button.setAttribute("aria-pressed",String(active));
    });
    if(syncUrl)updateQuery({kind,scenario,page:null,event:null});
    if(focusLaunch)byId("startTask").focus();
  }

  function setJourney(task){
    const steps=[...document.querySelectorAll("#journeySteps li")],events=Number(task?.event_count)||0,processes=Number(task?.process_count)||0,decision=String(task?.live_decision||""),complete=task?.status==="completed",failed=task?.status==="failed";
    let reached=0;if(task)reached=1;if(events>0)reached=2;if(events>0&&processes>0)reached=3;if(decision)reached=4;if(complete||failed)reached=5;
    const failureIndex=failed?Math.min(Math.max(reached-1,0),4):-1;
    steps.forEach((step,index)=>{
      step.classList.toggle("complete",complete||index<(failed?failureIndex:reached));
      step.classList.toggle("active",!complete&&!failed&&index===Math.min(reached,4));
      step.classList.toggle("failed",failed&&index===failureIndex);
    });
    const verdict=byId("journeyVerdict");
    if(!task){verdict.className="";verdict.textContent="等待实验";return}
    const text=failed?"实验失败":complete?(labels[decision]||decision||"验证完成"):decision?`实时：${labels[decision]||decision}`:"真实采集中";
    verdict.className=failed?"failed":complete?(decision==="VIOLATION"?"violation":"pass"):"running";verdict.textContent=text;
    const truth=byId("truthExperiment"),badge=truth.nextElementSibling;
    truth.textContent=complete?`${labels[decision]||decision||"完成"} · 已归档`:failed?"实验失败 · 查看日志":events?`${compact(events)} 事件 · 实时分析`:"任务已创建";
    badge.textContent=events?"L3":"等待";badge.className=`evidence-level ${events?"l3":"pending"}`;
  }

  function initialize(){
    const params=new URLSearchParams(location.search);let savedMode="presentation";
    try{savedMode=localStorage.getItem("tracechain-ui-mode")||savedMode}catch(_){}
    setUiMode(params.get("mode")||savedMode,{syncUrl:false});
    selectPreset(params.get("kind")||"demo",params.get("scenario")||"exposed",{syncUrl:false});
    document.querySelectorAll("[data-ui-mode]").forEach(button=>button.addEventListener("click",()=>setUiMode(button.dataset.uiMode)));
    document.querySelectorAll("[data-task-kind]").forEach(button=>button.addEventListener("click",()=>{
      selectPreset(button.dataset.taskKind,button.dataset.taskScenario,{focusLaunch:true});
      if(button.dataset.taskJump==="live")byId("live").scrollIntoView({behavior:"smooth",block:"start"});
    }));
    byId("taskKind").addEventListener("change",()=>{fillTaskOptions();selectPreset(byId("taskKind").value,byId("taskScenario").value)});
    byId("taskScenario").addEventListener("change",()=>selectPreset(byId("taskKind").value,byId("taskScenario").value));
    byId("motionToggle").addEventListener("click",event=>{
      const paused=document.body.classList.toggle("motion-paused");event.currentTarget.setAttribute("aria-pressed",String(paused));event.currentTarget.querySelector("span").textContent=paused?"恢复动态效果":"暂停动态效果";
    });
    document.querySelectorAll(".rail nav a").forEach(link=>link.addEventListener("click",()=>{
      document.querySelectorAll(".rail nav a").forEach(item=>item.classList.remove("active"));link.classList.add("active");
    }));
    setJourney(null);return params;
  }

  return{initialize,fillTaskOptions,selectPreset,setJourney,setUiMode};
}
