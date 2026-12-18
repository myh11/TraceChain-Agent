import assert from "node:assert/strict";
import {createLiveGraph} from "../frontend/js/features/live-graph.js";

function element(){
  const attributes=new Map(),listeners=new Map();
  return{
    dataset:{},hidden:false,disabled:false,innerHTML:"",textContent:"",placeholder:"",
    classList:{toggle(){}},
    setAttribute(name,value){attributes.set(name,String(value))},
    getAttribute(name){return attributes.get(name)},
    addEventListener(name,handler){listeners.set(name,handler)},
    trigger(name,event){listeners.get(name)?.(event)},
    querySelectorAll(){return[]},
    closest(){return section}
  };
}
const ids=["liveGraph","liveGraphEmpty","liveGraphState","liveGraphFocus","liveGraphFocusTitle","liveGraphFocusDetail","graphLodState","graphNodeSearch","graphSearchState","liveGraphTitle","liveGraphIntro","graphOverview","graphDetail","graphCorridor","liveEventTicker","graphSearchForm","clearLiveGraphFocus"];
const elements=new Map(ids.map(id=>[id,element()]));
const legend=[{dataset:{graphKind:"fd"},hidden:false},{dataset:{graphKind:"agent"},hidden:true}];
const section={classList:{toggle(){}},querySelectorAll(){return legend}};
globalThis.document={getElementById:id=>elements.get(id)};
globalThis.location={search:"",pathname:"/",hash:""};
globalThis.history={replaceState(){},pushState(){}};
globalThis.window={addEventListener(){}};

const graph=createLiveGraph();
graph.render({
  nodes:[
    {id:"agent:coder",kind:"agent",label:"coder"},
    {id:"process:123",kind:"process",label:"PID 123"},
    {id:"alert-node:1",kind:"alert",label:"unexpected_shell"}
  ],
  edges:[
    {source:"agent:coder",target:"process:123",kind:"owns"},
    {source:"process:123",target:"alert-node:1",kind:"violates"}
  ],
  recent_events:[{syscall:"execve",pid:123,event_id:"e1"}]
});
const svg=elements.get("liveGraph");
assert.match(elements.get("liveGraphTitle").textContent,/多 Agent/);
assert.equal(svg.getAttribute("viewBox"),"0 0 960 560");
assert.match(svg.innerHTML,/data-node-id="agent:coder"/);
assert.match(svg.innerHTML,/data-node-id="alert-node:1"/);
assert.match(svg.innerHTML,/异常 Shell/);
assert.match(svg.innerHTML,/live-edge violates/);
assert.equal(legend[0].hidden,true);
assert.equal(legend[1].hidden,false);
svg.trigger("click",{target:{closest:()=>({dataset:{nodeId:"alert-node:1"}})}});
assert.equal(elements.get("graphCorridor").getAttribute("aria-pressed"),"true");
assert.match(elements.get("liveGraphFocusTitle").textContent,/异常 Shell/);

graph.render({
  nodes:[
    {id:"resource:1",kind:"resource",label:"虚构敏感文件"},
    {id:"process:1",kind:"process",label:"PID 1"},
    {id:"fd:1",kind:"fd",label:"FD 4"},
    {id:"boundary:1",kind:"boundary",label:"报告程序"}
  ],
  edges:[{source:"resource:1",target:"fd:1",kind:"resource"},{source:"fd:1",target:"boundary:1",kind:"violation"}]
});
assert.match(elements.get("liveGraphTitle").textContent,/实时 FD/);
assert.equal(svg.getAttribute("viewBox"),"0 0 760 300");
assert.match(svg.innerHTML,/data-node-id="fd:1"/);
assert.equal(legend[0].hidden,false);
assert.equal(legend[1].hidden,true);

if(process.argv[2]){
  const response=await fetch(process.argv[2]);
  assert.equal(response.status,200);
  const task=await response.json();
  assert.ok(task.live_graph?.nodes?.some(node=>node.kind==="agent"));
  graph.render(task.live_graph);
  const counts=Object.groupBy(task.live_graph.nodes,node=>node.kind);
  for(const kind of ["agent","process","alert"])assert.equal((svg.innerHTML.match(new RegExp('class="live-node '+kind+'(?: |")',"g"))||[]).length,counts[kind].length);
  assert.match(svg.innerHTML,/live-edge violates/);
  console.log("live-graph: 实际任务 API 的三类节点均已绘制");
}
console.log("live-graph: Agent 归因链、告警下钻与 FD 原图切换通过");
