import fs from"node:fs";
import path from"node:path";

const endpoint=process.argv[2]||"http://127.0.0.1:9335",appUrl=process.argv[3]||"http://127.0.0.1:8877",output=process.argv[4]||"runs/frontend-ux-p3-20261029";
fs.mkdirSync(output,{recursive:true});
const taskPayload=await fetch(`${appUrl}/api/tasks`).then(response=>response.json()),task=taskPayload.items?.[0],processNode=task?.live_graph?.nodes?.find(node=>node.kind==="process");
if(!processNode)throw new Error("最新真实任务没有可用于下钻的进程节点");
const pages=await fetch(`${endpoint}/json/list`).then(response=>response.json()),page=pages.find(item=>item.type==="page"&&(item.url.startsWith(appUrl)||item.url==="about:blank"||item.url===""))||pages.find(item=>item.type==="page"&&!/^(chrome-extension|edge):/.test(item.url));
if(!page)throw new Error("没有可用的 Edge 调试页面");
const socket=new WebSocket(page.webSocketDebuggerUrl),pending=new Map(),errors=[];let sequence=0;
await new Promise((resolve,reject)=>{socket.addEventListener("open",resolve,{once:true});socket.addEventListener("error",reject,{once:true})});
socket.addEventListener("message",event=>{const message=JSON.parse(event.data);if(message.id&&pending.has(message.id)){const item=pending.get(message.id);pending.delete(message.id);message.error?item.reject(new Error(message.error.message)):item.resolve(message.result);return}if(message.method==="Runtime.exceptionThrown")errors.push({source:"runtime",text:message.params.exceptionDetails?.text||"运行时异常",url:message.params.exceptionDetails?.url||""});if(message.method==="Log.entryAdded"&&message.params.entry?.level==="error")errors.push({source:message.params.entry.source,text:message.params.entry.text,url:message.params.entry.url||""})});
function send(method,params={}){return new Promise((resolve,reject)=>{const id=++sequence;pending.set(id,{resolve,reject});socket.send(JSON.stringify({id,method,params}))})}
const wait=milliseconds=>new Promise(resolve=>setTimeout(resolve,milliseconds));
async function evaluate(expression){const result=await send("Runtime.evaluate",{expression,awaitPromise:true,returnByValue:true});if(result.exceptionDetails)throw new Error(result.exceptionDetails.text);return result.result.value}
async function screenshot(name){const result=await send("Page.captureScreenshot",{format:"png",fromSurface:true,captureBeyondViewport:false});fs.writeFileSync(path.join(output,name),Buffer.from(result.data,"base64"))}

await send("Page.enable");await send("Runtime.enable");await send("Log.enable");await send("Emulation.setDeviceMetricsOverride",{width:1440,height:1000,deviceScaleFactor:1,mobile:false});await send("Page.navigate",{url:appUrl});await wait(2600);
await evaluate(`(()=>{const target=document.querySelector(".live-causality"),top=target.getBoundingClientRect().top+scrollY;scrollTo({top,behavior:"instant"})})()`);await wait(250);
const overview=await evaluate(`(()=>({mode:document.getElementById("graphOverview").getAttribute("aria-pressed"),clusters:document.querySelectorAll("#liveGraph .live-node.cluster").length,rendered:document.querySelectorAll("#liveGraph .live-node").length,lod:document.getElementById("graphLodState").textContent,state:document.getElementById("liveGraphState").textContent,edgeLabels:[...document.querySelectorAll("#liveGraph .cluster-edge-label")].map(node=>node.textContent),overflow:document.documentElement.scrollWidth>innerWidth}))()`);
if(overview.mode!=="true"||overview.clusters!==4||overview.rendered!==4||!overview.lod.includes("60 → 4")||overview.overflow)throw new Error(`语义总览失败：${JSON.stringify(overview)}`);
await screenshot("semantic-overview-1440x1000.png");

await evaluate(`document.querySelector('#liveGraph [data-cluster-kind="process"]').focus()`);await send("Input.dispatchKeyEvent",{type:"keyDown",key:"Enter",code:"Enter",windowsVirtualKeyCode:13});await send("Input.dispatchKeyEvent",{type:"keyUp",key:"Enter",code:"Enter",windowsVirtualKeyCode:13});await wait(350);
const drilldown=await evaluate(`(()=>({mode:document.getElementById("graphDetail").getAttribute("aria-pressed"),nodes:document.querySelectorAll("#liveGraph .live-node:not(.cluster)").length,url:location.search,state:document.getElementById("liveGraphState").textContent}))()`);
if(drilldown.mode!=="true"||drilldown.nodes<=4||!drilldown.url.includes("graph_kind=process")||!drilldown.state.includes("进程实体下钻"))throw new Error(`键盘下钻失败：${JSON.stringify(drilldown)}`);

await evaluate(`(()=>{const input=document.getElementById("graphNodeSearch");input.value=${JSON.stringify(processNode.label)};document.getElementById("graphSearchForm").requestSubmit()})()`);await wait(350);
const corridor=await evaluate(`(()=>({mode:document.getElementById("graphCorridor").getAttribute("aria-pressed"),nodes:document.querySelectorAll("#liveGraph .live-node:not(.cluster)").length,selected:document.querySelectorAll("#liveGraph .live-node.selected").length,url:location.search,state:document.getElementById("liveGraphState").textContent,focus:document.getElementById("liveGraphFocusTitle").textContent,result:document.getElementById("graphSearchState").textContent}))()`);
if(corridor.mode!=="true"||corridor.selected!==1||corridor.nodes<2||corridor.nodes>=60||!corridor.url.includes("graph_view=corridor")||!corridor.state.includes("因果走廊"))throw new Error(`节点定位或因果走廊失败：${JSON.stringify(corridor)}`);
await screenshot("causal-corridor-1440x1000.png");

await evaluate(`document.getElementById("graphOverview").click()`);await wait(200);const restored=await evaluate(`({clusters:document.querySelectorAll("#liveGraph .live-node.cluster").length,node:document.querySelectorAll("#liveGraph .live-node.selected").length,url:location.search})`);
if(restored.clusters!==4||restored.node!==0||restored.url.includes("node="))throw new Error(`总览恢复失败：${JSON.stringify(restored)}`);
await send("Emulation.setDeviceMetricsOverride",{width:390,height:844,deviceScaleFactor:1,mobile:true,screenWidth:390,screenHeight:844});await send("Page.reload",{ignoreCache:true});await wait(2200);await evaluate(`(()=>{const target=document.querySelector(".live-causality"),top=target.getBoundingClientRect().top+scrollY;scrollTo({top,behavior:"instant"})})()`);await wait(250);
const mobile=await evaluate(`({width:innerWidth,scrollWidth:document.documentElement.scrollWidth,overflow:document.documentElement.scrollWidth>innerWidth,clusters:document.querySelectorAll("#liveGraph .live-node.cluster").length,toolbar:document.querySelector(".graph-toolbar").getBoundingClientRect().width})`);
if(mobile.overflow||mobile.clusters!==4||mobile.toolbar>390)throw new Error(`移动端语义总览失败：${JSON.stringify(mobile)}`);await screenshot("semantic-overview-mobile-390x844.png");

const result={schema_version:"frontend-p3-browser-1.0",created_date:"2026-10-29",edge:await evaluate(`navigator.userAgent`),source_task:task.task_id,source_projection:{nodes:task.live_graph.nodes.length,edges:task.live_graph.edges.length},overview,drilldown,corridor,mobile,console_errors:errors};
fs.writeFileSync(path.join(output,"browser-summary.json"),JSON.stringify(result,null,2)+"\n");socket.close();console.log(JSON.stringify(result,null,2));
