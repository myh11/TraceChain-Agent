import assert from "node:assert/strict";
import {graphFamily,layoutGraph,overviewGraph,summarizeGraph,displayNodeLabel} from "../frontend/js/core/graph-model.js";

const agentNodes=[
  ...["orchestrator","coder","reviewer","operator"].map(name=>({id:"agent:"+name,kind:"agent",label:name})),
  ...Array.from({length:15},(_,index)=>({id:"process:"+(1000+index),kind:"process",label:"PID "+(1000+index)})),
  ...Array.from({length:8},(_,index)=>({id:"alert-node:"+(index+1),kind:"alert",label:index===0?"unexpected_shell":"logic_loop"}))
];
const agentEdges=[
  ...Array.from({length:15},(_,index)=>({source:"agent:"+["orchestrator","coder","reviewer","operator"][index%4],target:"process:"+(1000+index),kind:"owns"})),
  ...Array.from({length:14},(_,index)=>({source:"process:"+(1000+index),target:"process:"+(1001+index),kind:"fork"})),
  ...Array.from({length:8},(_,index)=>({source:"process:"+(1000+index),target:"alert-node:"+(index+1),kind:"violates"}))
];
const agentGraph={nodes:agentNodes,edges:agentEdges};
assert.equal(graphFamily(agentGraph),"agent");
assert.deepEqual(summarizeGraph(agentGraph).nodeCounts,{agent:4,process:15,alert:8});
assert.equal(summarizeGraph(agentGraph).totalEdges,37);
const agentOverview=overviewGraph(agentGraph);
assert.equal(agentOverview.nodes.length,3);
assert.deepEqual(agentOverview.edges.map(edge=>edge.kind),["owns","violates"]);
assert.equal(displayNodeLabel(agentNodes.at(-8)),"异常 Shell");
const agentPositions=layoutGraph(agentNodes,"agent");
assert.equal(agentPositions.size,27);
assert.ok(agentEdges.every(edge=>agentPositions.has(edge.source)&&agentPositions.has(edge.target)));
assert.ok(agentPositions.get("agent:coder").x<agentPositions.get("process:1000").x);
assert.ok(agentPositions.get("process:1000").x<agentPositions.get("alert-node:1").x);

const fdGraph={
  nodes:["resource","process","fd","boundary"].map(kind=>({id:kind,kind,label:kind})),
  edges:[{source:"resource",target:"fd",kind:"resource"},{source:"process",target:"fd",kind:"owns"},{source:"fd",target:"boundary",kind:"violation"}]
};
assert.equal(graphFamily(fdGraph),"fd");
assert.equal(overviewGraph(fdGraph).nodes.length,4);
assert.equal(layoutGraph(fdGraph.nodes,"fd").size,4);
console.log("graph-model: agent 27 节点/37 边及 FD 四层布局通过");
