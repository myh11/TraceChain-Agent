import{byId,esc,updateQuery}from"../core/runtime.js";
import{AGENT_KINDS,FD_KINDS,KIND_LABELS,displayNodeLabel,graphFamily,kindsFor,layoutGraph,overviewGraph,summarizeGraph}from"../core/graph-model.js";

const KIND_ORDER=[...new Set([...FD_KINDS,...AGENT_KINDS])];
const VALID_MODES=new Set(["overview","detail","corridor"]);

export function createLiveGraph(){
  const svg=byId("liveGraph"),empty=byId("liveGraphEmpty"),state=byId("liveGraphState"),focusPanel=byId("liveGraphFocus"),focusTitle=byId("liveGraphFocusTitle"),focusDetail=byId("liveGraphFocusDetail"),lodState=byId("graphLodState"),searchInput=byId("graphNodeSearch"),searchState=byId("graphSearchState"),title=byId("liveGraphTitle"),intro=byId("liveGraphIntro"),section=svg.closest(".live-causality");
  const modeButtons={overview:byId("graphOverview"),detail:byId("graphDetail"),corridor:byId("graphCorridor")};
  const params=new URLSearchParams(location.search),initialMode=params.get("graph_view"),initialKind=params.get("graph_kind");
  let graph={nodes:[],edges:[]},selectedId=params.get("node"),explicitMode=VALID_MODES.has(initialMode)?initialMode:"auto",activeKind=KIND_ORDER.includes(initialKind)?initialKind:null,renderedNodeCount=0;

  const rawNodes=()=>Array.isArray(graph.nodes)?graph.nodes:[];
  const rawEdges=()=>Array.isArray(graph.edges)?graph.edges:[];
  const family=()=>graphFamily(graph);
  const graphSummary=()=>summarizeGraph(graph,family());
  function effectiveMode(){const total=graphSummary().totalNodes;if(explicitMode==="auto")return total>28?"overview":"detail";if(explicitMode==="corridor"&&!selectedId)return"detail";return explicitMode}
  function nodeDetail(node){
    if(node.kind==="agent")return`${node.label} · 已登记的 Agent 身份；连线指向归属进程`;
    if(node.kind==="alert")return`${displayNodeLabel(node)} · 由相连进程触发；完整 Prompt → 工具 → 系统调用证据见多智能体异常观测中心`;
    if(node.kind==="process")return`${node.label} · ${node.image||"可执行映像未知"}`;
    if(node.kind==="resource")return`${node.label} · ${node.path||"资源路径未知"}`;
    if(node.kind==="fd")return`${node.label} · PID ${node.pid} · ${node.cloexec?"CLOEXEC 已设置":"可跨执行继承"}${node.exposure_reason?` · ${node.exposure_reason}`:""}`;
    return`${node.label} · PID ${node.pid||"—"} · ${node.target_path||"执行目标未知"}`;
  }
  function syncUrl({replace=true}={}){updateQuery({node:selectedId||null,graph_view:explicitMode==="auto"?null:explicitMode,graph_kind:activeKind||null},{replace})}
  function updateControls(mode=effectiveMode()){
    Object.entries(modeButtons).forEach(([name,button])=>button.setAttribute("aria-pressed",String(name===mode)));
    modeButtons.corridor.disabled=!selectedId;const summary=graphSummary();lodState.textContent=summary.totalNodes?`LOD ${summary.totalNodes} → ${renderedNodeCount} 节点`:`LOD 等待数据`;
  }
  function applyFocus({sync=false}={}){
    const nodes=rawNodes(),edges=rawEdges(),selected=nodes.find(node=>String(node.id)===String(selectedId));
    if(!selected)selectedId=null;
    const related=new Set(selectedId?[String(selectedId)]:[]);
    if(selectedId){
      const rounds=family()==="agent"&&effectiveMode()==="corridor"?2:1;
      for(let round=0;round<rounds;round++)edges.forEach(edge=>{if(related.has(String(edge.source))||related.has(String(edge.target))){related.add(String(edge.source));related.add(String(edge.target))}});
    }
    svg.querySelectorAll(".live-node:not(.cluster)").forEach(node=>{const id=node.dataset.nodeId;node.classList.toggle("selected",id===selectedId);node.classList.toggle("related",Boolean(selectedId)&&id!==selectedId&&related.has(id));node.classList.toggle("dimmed",Boolean(selectedId)&&!related.has(id));node.setAttribute("aria-pressed",String(id===selectedId))});
    svg.querySelectorAll(".live-edge").forEach(edge=>{const connected=selectedId&&related.has(edge.dataset.source)&&related.has(edge.dataset.target);edge.classList.toggle("focused",Boolean(connected));edge.classList.toggle("dimmed",Boolean(selectedId)&&!connected)});
    focusPanel.hidden=!selected;if(selected){focusTitle.textContent=`${KIND_LABELS[selected.kind]||"节点"} / ${displayNodeLabel(selected)}`;focusDetail.textContent=nodeDetail(selected)}
    if(sync)syncUrl();updateControls();
  }
  function overviewProjection(){
    return overviewGraph(graph,family());
  }
  function detailProjection(){
    const nodes=rawNodes(),edges=rawEdges();if(!activeKind)return{nodes,edges,omitted:0};
    const selected=new Set(nodes.filter(node=>node.kind===activeKind).map(node=>String(node.id)));
    const rounds=family()==="agent"?2:1;
    for(let round=0;round<rounds;round++)edges.forEach(edge=>{if(selected.has(String(edge.source))||selected.has(String(edge.target))){selected.add(String(edge.source));selected.add(String(edge.target))}});
    if(selectedId)selected.add(selectedId);
    const projected=nodes.filter(node=>selected.has(String(node.id))).slice(0,48),ids=new Set(projected.map(node=>String(node.id)));
    return{nodes:projected,edges:edges.filter(edge=>ids.has(String(edge.source))&&ids.has(String(edge.target))),omitted:Math.max(0,selected.size-projected.length)};
  }
  function corridorProjection(){
    const nodes=rawNodes(),edges=rawEdges(),ids=new Set(selectedId?[selectedId]:[]);
    const rounds=family()==="agent"?2:1;
    for(let round=0;round<rounds;round++)edges.forEach(edge=>{if(ids.has(String(edge.source))||ids.has(String(edge.target))){ids.add(String(edge.source));ids.add(String(edge.target))}});
    const projected=nodes.filter(node=>ids.has(String(node.id))).sort((a,b)=>Number(String(b.id)===selectedId)-Number(String(a.id)===selectedId)).slice(0,24),visible=new Set(projected.map(node=>String(node.id)));
    return{nodes:projected,edges:edges.filter(edge=>visible.has(String(edge.source))&&visible.has(String(edge.target))),omitted:Math.max(0,ids.size-projected.length)};
  }
  function projection(){const mode=effectiveMode();return{mode,value:mode==="overview"?overviewProjection():mode==="corridor"?corridorProjection():detailProjection()}}
  function select(id,{sync=true}={}){
    selectedId=String(id||"")===selectedId?null:String(id||"")||null;
    if(selectedId&&family()==="agent"&&rawNodes().find(node=>String(node.id)===selectedId)?.kind==="alert"){explicitMode="corridor";activeKind=null;if(sync)syncUrl();renderGraph();return}
    if(!selectedId&&explicitMode==="corridor"){explicitMode="detail";renderGraph()}else applyFocus({sync});
  }
  function changeMode(mode,{kind=null,push=false}={}){
    explicitMode=mode;activeKind=mode==="detail"?kind:null;if(mode==="overview")selectedId=null;
    syncUrl({replace:!push});renderGraph();
  }
  function locateNode(query){
    const normalized=String(query||"").trim().toLocaleLowerCase("zh-CN");if(!normalized){searchState.textContent="请输入节点关键词";searchInput.setAttribute("aria-invalid","true");return}
    const found=rawNodes().find(node=>[node.label,displayNodeLabel(node),node.id,node.pid,node.fd,node.path,node.image,node.target_path].some(value=>String(value??"").toLocaleLowerCase("zh-CN").includes(normalized)));
    if(!found){searchState.textContent="没有匹配节点";searchInput.setAttribute("aria-invalid","true");return}
    searchInput.removeAttribute("aria-invalid");searchState.textContent=`已定位 ${displayNodeLabel(found)}`;selectedId=String(found.id);explicitMode="corridor";activeKind=null;syncUrl({replace:false});renderGraph();requestAnimationFrame(()=>svg.querySelector(`[data-node-id="${CSS.escape(selectedId)}"]`)?.focus());
  }
  function renderAgentGraph(shown,projected,events,summary){
    const positions=layoutGraph(shown.nodes,"agent");
    const violating=new Set(shown.edges.filter(edge=>edge.kind==="violates").map(edge=>String(edge.source)));
    const edgeLabels=[];
    const lines=shown.edges.map((edge,index)=>{
      const a=positions.get(String(edge.source)),b=positions.get(String(edge.target));
      if(!a||!b)return"";
      const kind=["owns","fork","violates"].includes(edge.kind)?edge.kind:"owns";
      const mid=(a.x+b.x)/2;
      const path=kind==="fork"?"M "+a.x+" "+a.y+" C "+(a.x+95)+" "+a.y+", "+(b.x+95)+" "+b.y+", "+b.x+" "+b.y:
        "M "+a.x+" "+a.y+" C "+mid+" "+a.y+", "+mid+" "+b.y+", "+b.x+" "+b.y;
      if(edge.cluster)edgeLabels.push('<text class="cluster-edge-label '+kind+'" x="'+mid+'" y="'+((a.y+b.y)/2-14-index%2*18)+'">'+esc(edge.label||kind)+'</text>');
      return '<path class="live-edge '+kind+'" data-source="'+esc(edge.source)+'" data-target="'+esc(edge.target)+'" d="'+path+'"><title>'+esc(edge.label||kind)+'</title></path>';
    }).join("");
    const glyphs=shown.nodes.map(node=>{
      const pos=positions.get(String(node.id));if(!pos)return"";
      const kind=node.kind,label=esc(displayNodeLabel(node));
      const attributes=' data-node-id="'+esc(node.id)+'" transform="translate('+pos.x+' '+pos.y+')" role="button" tabindex="0"';
      if(node.cluster){
        const sub=kind==="process"&&node.spawn_count?node.spawn_count+" 条派生边":"点击查看明细";
        return '<g class="live-node cluster '+kind+'" data-cluster-kind="'+kind+'"'+attributes+' aria-label="下钻 '+label+'，共 '+node.count+' 个"><circle r="40"/><text class="cluster-count" y="7">'+node.count+'</text><text y="57">'+label+'</text><text class="sub-label" y="70">'+esc(sub)+'</text></g>';
      }
      const risk=kind==="process"&&violating.has(String(node.id))?" risk":"";
      const subtitle=kind==="agent"?"身份来源":kind==="alert"?"点击查看归因":"系统进程";
      const width=kind==="alert"?180:kind==="agent"?150:112;
      const height=kind==="process"?32:50;
      const x=-width/2,y=-height/2;
      const shortLabel=label.length>22?label.slice(0,21)+"…":label;
      return '<g class="live-node '+kind+risk+'"'+attributes+' aria-label="'+esc(KIND_LABELS[kind])+' '+label+'"><rect x="'+x+'" y="'+y+'" width="'+width+'" height="'+height+'" rx="11"/><text class="node-title" y="'+(kind==="process"?4:-1)+'">'+shortLabel+'</text>'+(kind==="process"?"":'<text class="sub-label" y="17">'+subtitle+'</text>')+'</g>';
    }).join("");
    svg.innerHTML='<defs><marker id="liveArrow" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto"><path d="M0,0 L7,3.5 L0,7 Z" fill="#527888"/></marker></defs>'+lines+edgeLabels.join("")+glyphs;
    byId("liveEventTicker").innerHTML=events.length?events.slice(-10).reverse().map(item=>'<span><b>'+esc(item.syscall||item.kind||"事件")+'</b>PID '+esc(item.pid||"—")+' · '+esc(item.event_id||"—")+'</span>').join(""):'<em>暂无状态变更</em>';
    applyFocus();updateControls(projected.mode);
  }
  function renderGraph(){
    const nodes=rawNodes(),events=Array.isArray(graph.recent_events)?graph.recent_events:[];if(selectedId&&!nodes.some(node=>String(node.id)===selectedId)){selectedId=null;if(explicitMode==="corridor")explicitMode="detail"}const projected=projection(),shown=projected.value,summary=graphSummary();renderedNodeCount=shown.nodes.length;
    const graphType=family(),isAgent=graphType==="agent";
    section.classList.toggle("agent-graph",isAgent);
    title.textContent=isAgent?"多 Agent 异常归因图":"实时 FD 因果态势图";
    intro.textContent=isAgent?"Agent 身份 → 归属进程 → 异常告警；点击红色告警追踪来源":"敏感资源如何经进程和 FD 传到执行边界";
    searchInput.placeholder=isAgent?"Agent / PID / 异常类型":"PID / FD / 资源 / 路径";
    section.querySelectorAll("[data-graph-kind]").forEach(item=>{item.hidden=item.dataset.graphKind!==graphType});
    svg.setAttribute("viewBox",isAgent?"0 0 960 560":"0 0 760 300");
    svg.setAttribute("aria-label",isAgent?"多 Agent 身份、归属进程与异常告警因果关系；节点可聚焦":"敏感资源、进程、文件描述符与执行边界关系；节点可聚焦");
    if(isAgent){
      empty.classList.toggle("hidden",nodes.length>0);
      const modeLabel=projected.mode==="overview"?"语义总览":projected.mode==="corridor"?"告警归因链":activeKind?(KIND_LABELS[activeKind]||"节点")+"下钻":"归因明细";
      state.textContent=nodes.length?modeLabel+" · "+summary.totalNodes+" 节点 / "+summary.totalEdges+" 边"+(shown.omitted?" · "+shown.omitted+" 折叠":""):"等待事件";
      renderAgentGraph(shown,projected,events,summary);
      return;
    }
    empty.classList.toggle("hidden",nodes.length>0);const modeLabel=projected.mode==="overview"?"语义总览":projected.mode==="corridor"?"因果走廊":activeKind?`${KIND_LABELS[activeKind]}下钻`:"投影明细";state.textContent=nodes.length?`${modeLabel} · ${summary.totalNodes} 节点 / ${summary.totalEdges} 边${shown.omitted?` · ${shown.omitted} 折叠`:""}`:"等待事件";
    const columns={resource:62,process:245,fd:485,boundary:700},positions=new Map();
    Object.keys(columns).forEach(kind=>{const group=shown.nodes.filter(node=>node.kind===kind),step=group.length>1?248/(group.length-1):0;group.forEach((node,index)=>positions.set(String(node.id),{x:columns[kind],y:group.length===1?150:26+index*step}))});
    const safeKinds=new Set(["process","resource","owns","exec","violation"]),violationSources=new Set(shown.edges.filter(edge=>edge.kind==="violation").map(edge=>String(edge.source))),edgeLabels=[];
    const lines=shown.edges.map((edge,index)=>{const a=positions.get(String(edge.source)),b=positions.get(String(edge.target));if(!a||!b)return"";const kind=safeKinds.has(edge.kind)?edge.kind:"process",bend=Math.max(24,Math.abs(b.x-a.x)*.42);if(edge.cluster)edgeLabels.push(`<text class="cluster-edge-label ${kind}" x="${(a.x+b.x)/2}" y="${(a.y+b.y)/2-8-index%2*12}">${esc(edge.label)}</text>`);return`<path class="live-edge ${kind}" data-source="${esc(edge.source)}" data-target="${esc(edge.target)}" d="M ${a.x} ${a.y} C ${a.x+bend} ${a.y}, ${b.x-bend} ${b.y}, ${b.x} ${b.y}"><title>${esc(edge.label||kind)}</title></path>`}).join("");
    const glyphs=shown.nodes.map(node=>{const pos=positions.get(String(node.id));if(!pos)return"";const kind=KIND_ORDER.includes(node.kind)?node.kind:"process";if(node.cluster){const sub=kind==="process"&&node.spawn_count?`${node.spawn_count} 条派生边`:"点击下钻明细";return`<g class="live-node cluster ${kind}" data-cluster-kind="${kind}" data-node-id="${esc(node.id)}" transform="translate(${pos.x} ${pos.y})" role="button" tabindex="0" aria-label="下钻 ${esc(node.label)}，共 ${node.count} 个"><circle r="32"/><text class="cluster-count" y="6">${node.count}</text><text y="49">${esc(node.label)}</text><text class="sub-label" y="60">${esc(sub)}</text></g>`}const violating=kind==="fd"&&violationSources.has(String(node.id)),exposed=violating?" exposed":"",radius=kind==="process"?18:kind==="boundary"?16:14,label=String(node.label||kind).slice(0,15),sub=kind==="fd"?(violating?"违规残留":node.cloexec?"CLOEXEC":"可继承"):kind==="resource"?"敏感入口":kind==="boundary"?"EXEC":"进程实体";return`<g class="live-node ${kind}${exposed}" data-node-id="${esc(node.id)}" transform="translate(${pos.x} ${pos.y})" role="button" tabindex="0" aria-label="聚焦 ${esc(label)}" aria-pressed="false"><circle r="${radius}"/><text y="${radius+13}">${esc(label)}</text><text class="sub-label" y="${radius+23}">${esc(sub)}</text><title>${esc(node.path||node.target_path||node.id)}</title></g>`}).join("");
    svg.innerHTML=`<defs><marker id="liveArrow" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto"><path d="M0,0 L7,3.5 L0,7 Z" fill="#527888"/></marker></defs>${lines}${edgeLabels.join("")}${glyphs}`;
    byId("liveEventTicker").innerHTML=events.length?events.slice(-10).reverse().map(item=>`<span><b>${esc(item.syscall)}</b>PID ${esc(item.pid)} · ${esc(item.event_id)}</span>`).join(""):'<em>暂无状态变更</em>';
    applyFocus();updateControls(projected.mode);
  }
  function render(nextGraph={}){
    const before=rawNodes().length?family():null;
    graph=nextGraph&&typeof nextGraph==="object"?nextGraph:{};
    if(before&&rawNodes().length&&before!==family()){selectedId=null;explicitMode="auto";activeKind=null;syncUrl()}
    renderGraph();
  }

  svg.addEventListener("click",event=>{const node=event.target.closest(".live-node");if(!node)return;if(node.dataset.clusterKind)changeMode("detail",{kind:node.dataset.clusterKind,push:true});else select(node.dataset.nodeId)});
  svg.addEventListener("keydown",event=>{if(!["Enter"," "].includes(event.key))return;const node=event.target.closest(".live-node");if(!node)return;event.preventDefault();if(node.dataset.clusterKind)changeMode("detail",{kind:node.dataset.clusterKind,push:true});else select(node.dataset.nodeId)});
  modeButtons.overview.addEventListener("click",()=>changeMode("overview",{push:true}));modeButtons.detail.addEventListener("click",()=>changeMode("detail",{push:true}));modeButtons.corridor.addEventListener("click",()=>{if(selectedId)changeMode("corridor",{push:true})});
  byId("graphSearchForm").addEventListener("submit",event=>{event.preventDefault();locateNode(searchInput.value)});
  searchInput.addEventListener("input",()=>{searchInput.removeAttribute("aria-invalid");searchState.textContent=""});
  byId("clearLiveGraphFocus").addEventListener("click",()=>{selectedId=null;if(explicitMode==="corridor")explicitMode="detail";syncUrl();renderGraph();svg.querySelector(".live-node")?.focus()});
  window.addEventListener("popstate",()=>{const restored=new URLSearchParams(location.search),mode=restored.get("graph_view"),kind=restored.get("graph_kind");selectedId=restored.get("node");explicitMode=VALID_MODES.has(mode)?mode:"auto";activeKind=KIND_ORDER.includes(kind)?kind:null;renderGraph()});
  return{render,clear:()=>{selectedId=null;explicitMode="auto";activeKind=null;render({})}};
}
