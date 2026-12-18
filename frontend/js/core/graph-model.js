export const FD_KINDS=["resource","process","fd","boundary"];
export const AGENT_KINDS=["agent","process","alert"];
export const KIND_LABELS={resource:"敏感资源",process:"进程实体",fd:"活动 FD",boundary:"执行边界",agent:"Agent 身份",alert:"异常告警"};
export const EDGE_LABELS={resource:"资源来源",owns:"持有",exec:"程序执行",violation:"违规残留",fork:"派生进程",violates:"触发告警"};
const FD_ROUTES={resource:["resource","fd"],owns:["process","fd"],exec:["process","boundary"],violation:["fd","boundary"]};
const AGENT_ROUTES={owns:["agent","process"],violates:["process","alert"]};
const ALERT_LABELS={unexpected_shell:"异常 Shell",sensitive_file_access:"敏感资源越权",dangerous_delete:"越界删除",workspace_escape:"越界写入",network_policy:"网络越权",sensitive_fd_propagation:"敏感 FD 暴露",logic_loop:"逻辑循环",multi_agent_competition:"多 Agent 竞争"};

export const graphFamily=graph=>Array.isArray(graph?.nodes)&&graph.nodes.some(node=>node.kind==="agent"||node.kind==="alert")?"agent":"fd";
export const kindsFor=family=>family==="agent"?AGENT_KINDS:FD_KINDS;
export const displayNodeLabel=node=>node.kind==="alert"?(ALERT_LABELS[node.label]||node.label||"异常告警"):String(node.label||KIND_LABELS[node.kind]||"节点");

export function summarizeGraph(graph,family=graphFamily(graph)){
  const nodes=Array.isArray(graph?.nodes)?graph.nodes:[],edges=Array.isArray(graph?.edges)?graph.edges:[];
  const provided=graph?.summary||{},counts=provided.node_counts||{},edgeCounts=provided.edge_counts||{};
  const nodeKinds=kindsFor(family),relationKinds=family==="agent"?["owns","fork","violates"]:["process","resource","owns","exec","violation"];
  const node_counts=Object.fromEntries(nodeKinds.map(kind=>[kind,Number(counts[kind])||nodes.filter(node=>node.kind===kind).length]));
  const edge_counts=Object.fromEntries(relationKinds.map(kind=>[kind,Number(edgeCounts[kind])||edges.filter(edge=>edge.kind===kind).length]));
  return{nodeCounts:node_counts,edgeCounts:edge_counts,totalNodes:Number(provided.total_nodes)||Object.values(node_counts).reduce((a,b)=>a+b,0),totalEdges:Number(provided.total_edges)||Object.values(edge_counts).reduce((a,b)=>a+b,0)};
}

export function overviewGraph(graph,family=graphFamily(graph)){
  const summary=summarizeGraph(graph,family),kinds=kindsFor(family);
  const nodes=kinds.filter(kind=>summary.nodeCounts[kind]>0).map(kind=>({id:`cluster:${kind}`,kind,label:KIND_LABELS[kind],count:summary.nodeCounts[kind],cluster:true,spawn_count:kind==="process"?summary.edgeCounts.fork||summary.edgeCounts.process||0:0}));
  const available=new Set(nodes.map(node=>node.kind)),edges=[],routes=family==="agent"?AGENT_ROUTES:FD_ROUTES;
  Object.entries(routes).forEach(([kind,[sourceKind,targetKind]])=>{
    const count=summary.edgeCounts[kind]||0;
    if(count&&available.has(sourceKind)&&available.has(targetKind))edges.push({source:`cluster:${sourceKind}`,target:`cluster:${targetKind}`,kind,label:`${EDGE_LABELS[kind]} × ${count}`,count,cluster:true});
  });
  return{nodes,edges,omitted:Math.max(0,summary.totalNodes-nodes.length)};
}

export function layoutGraph(nodes,family=graphFamily({nodes})){
  const positions=new Map();
  if(family==="agent"){
    const columns={agent:112,process:470,alert:835};
    Object.entries(columns).forEach(([kind,x])=>{
      const group=nodes.filter(node=>node.kind===kind);
      const top=kind==="agent"?82:kind==="alert"?54:30;
      const bottom=kind==="agent"?478:kind==="alert"?506:530;
      group.forEach((node,index)=>positions.set(String(node.id),{x,y:group.length===1?280:top+(bottom-top)*index/(group.length-1)}));
    });
    return positions;
  }
  const columns={resource:62,process:245,fd:485,boundary:700};
  Object.entries(columns).forEach(([kind,x])=>{
    const group=nodes.filter(node=>node.kind===kind),step=group.length>1?248/(group.length-1):0;
    group.forEach((node,index)=>positions.set(String(node.id),{x,y:group.length===1?150:26+index*step}));
  });
  return positions;
}
