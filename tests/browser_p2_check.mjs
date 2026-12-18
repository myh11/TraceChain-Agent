import fs from"node:fs";
import path from"node:path";

const endpoint=process.argv[2]||"http://127.0.0.1:9334";
const appUrl=process.argv[3]||"http://127.0.0.1:8876";
const output=process.argv[4]||"runs/frontend-ux-p2-20261028";
fs.mkdirSync(output,{recursive:true});

const pages=await fetch(`${endpoint}/json/list`).then(response=>response.json());
if(!pages.length)throw new Error("没有可用的 Edge 调试页面");
const page=pages.find(item=>item.type==="page"&&(item.url.startsWith(appUrl)||item.url==="about:blank"))||pages.find(item=>item.type==="page"&&!item.url.startsWith("chrome-extension:"));
if(!page)throw new Error("没有可用的普通网页调试目标");
const socket=new WebSocket(page.webSocketDebuggerUrl),pending=new Map(),errors=[];let sequence=0;
await new Promise((resolve,reject)=>{socket.addEventListener("open",resolve,{once:true});socket.addEventListener("error",reject,{once:true})});
socket.addEventListener("message",event=>{const message=JSON.parse(event.data);if(message.id&&pending.has(message.id)){const{resolve,reject}=pending.get(message.id);pending.delete(message.id);message.error?reject(new Error(message.error.message)):resolve(message.result);return}if(message.method==="Runtime.exceptionThrown")errors.push({source:"runtime",text:message.params.exceptionDetails?.text||"运行时异常",url:message.params.exceptionDetails?.url||""});if(message.method==="Log.entryAdded"&&message.params.entry?.level==="error")errors.push({source:message.params.entry.source,text:message.params.entry.text,url:message.params.entry.url||""})});
function send(method,params={}){return new Promise((resolve,reject)=>{const id=++sequence;pending.set(id,{resolve,reject});socket.send(JSON.stringify({id,method,params}))})}
const wait=milliseconds=>new Promise(resolve=>setTimeout(resolve,milliseconds));
async function evaluate(expression){const value=await send("Runtime.evaluate",{expression,awaitPromise:true,returnByValue:true});if(value.exceptionDetails)throw new Error(value.exceptionDetails.text);return value.result.value}
async function screenshot(name){const result=await send("Page.captureScreenshot",{format:"png",fromSurface:true,captureBeyondViewport:false});fs.writeFileSync(path.join(output,name),Buffer.from(result.data,"base64"))}

await send("Page.enable");await send("Runtime.enable");await send("Log.enable");
await send("Emulation.setDeviceMetricsOverride",{width:1440,height:1000,deviceScaleFactor:1,mobile:false});
await send("Page.navigate",{url:appUrl});await wait(2600);
const initial=await evaluate(`(()=>({title:document.title,page:document.getElementById("archivePageStatus")?.textContent,total:document.getElementById("visibleCount")?.textContent,nextDisabled:document.getElementById("archiveNext")?.disabled,nodes:document.querySelectorAll("#liveGraph .live-node").length,overflow:document.documentElement.scrollWidth>innerWidth,width:innerWidth}))()`);
if(initial.title!=="TraceChain-FD · 实时因果安全驾驶舱"||initial.nextDisabled||initial.nodes<1||initial.overflow)throw new Error(`桌面初始状态不符合预期：${JSON.stringify(initial)}`);

const firstRun=await evaluate(`document.querySelector("#runs tr .run-id")?.textContent`);
await evaluate(`document.getElementById("archiveNext").click()`);await wait(900);
const secondPage=await evaluate(`(()=>({page:document.getElementById("archivePageStatus").textContent,url:location.search,run:document.querySelector("#runs tr .run-id")?.textContent,previousDisabled:document.getElementById("archivePrevious").disabled}))()`);
if(!secondPage.url.includes("cursor=")||!secondPage.url.includes("page=2")||secondPage.run===firstRun||secondPage.previousDisabled)throw new Error(`游标翻页失败：${JSON.stringify(secondPage)}`);
await evaluate(`document.getElementById("runsSection").scrollIntoView({block:"start"})`);await wait(250);await screenshot("archive-cursor-page2-1440x1000.png");
await evaluate(`document.getElementById("archivePrevious").click()`);await wait(800);
const restoredPage=await evaluate(`document.getElementById("archivePageStatus").textContent`);
if(!restoredPage.includes("1 /"))throw new Error(`上一页恢复失败：${restoredPage}`);

await evaluate(`(()=>{const input=document.getElementById("runSearch");input.value="__tracechain_no_match__";input.dispatchEvent(new Event("input",{bubbles:true}))})()`);await wait(750);
const filtered=await evaluate(`(()=>({count:document.getElementById("visibleCount").textContent,empty:document.querySelector("#runs .empty")?.textContent,url:location.search}))()`);
if(!filtered.count.includes("没有")||!filtered.url.includes("search="))throw new Error(`服务端搜索状态失败：${JSON.stringify(filtered)}`);
await evaluate(`(()=>{const input=document.getElementById("runSearch");input.value="";input.dispatchEvent(new Event("input",{bubbles:true}))})()`);await wait(750);

await evaluate(`document.getElementById("liveGraph").scrollIntoView({block:"center"})`);await wait(350);
await evaluate(`document.querySelector("#liveGraph .live-node")?.focus()`);await send("Input.dispatchKeyEvent",{type:"keyDown",key:"Enter",code:"Enter",windowsVirtualKeyCode:13});await send("Input.dispatchKeyEvent",{type:"keyUp",key:"Enter",code:"Enter",windowsVirtualKeyCode:13});await wait(250);
const focused=await evaluate(`(()=>({selected:document.querySelectorAll("#liveGraph .live-node.selected").length,related:document.querySelectorAll("#liveGraph .live-node.related").length,dimmed:document.querySelectorAll("#liveGraph .live-node.dimmed").length,panel:!document.getElementById("liveGraphFocus").hidden,url:location.search,title:document.getElementById("liveGraphFocusTitle").textContent}))()`);
if(focused.selected!==1||!focused.panel||!focused.url.includes("node=")||focused.dimmed<1)throw new Error(`因果节点聚焦失败：${JSON.stringify(focused)}`);
await screenshot("live-graph-focus-1440x1000.png");
await evaluate(`document.getElementById("clearLiveGraphFocus").click()`);await wait(150);
const cleared=await evaluate(`({selected:document.querySelectorAll("#liveGraph .live-node.selected").length,panel:document.getElementById("liveGraphFocus").hidden,url:location.search})`);
if(cleared.selected!==0||!cleared.panel||cleared.url.includes("node="))throw new Error(`清除节点聚焦失败：${JSON.stringify(cleared)}`);

await send("Emulation.setDeviceMetricsOverride",{width:390,height:844,deviceScaleFactor:1,mobile:true,screenWidth:390,screenHeight:844});
await send("Page.reload",{ignoreCache:true});await wait(2200);await evaluate(`(()=>{const target=document.querySelector(".live-causality"),top=target.getBoundingClientRect().top+scrollY;scrollTo({top,behavior:"instant"})})()`);await wait(300);
const mobile=await evaluate(`(()=>{const rect=document.querySelector(".live-causality").getBoundingClientRect();return{width:innerWidth,scrollWidth:document.documentElement.scrollWidth,overflow:document.documentElement.scrollWidth>innerWidth,nodes:document.querySelectorAll("#liveGraph .live-node").length,scrollY,graphTop:Math.round(rect.top)}})()`);
if(mobile.overflow||mobile.nodes<1)throw new Error(`移动端布局失败：${JSON.stringify(mobile)}`);
await screenshot("live-graph-mobile-390x844.png");

const result={schema_version:"frontend-p2-browser-1.0",app_url:appUrl,edge:await evaluate(`navigator.userAgent`),desktop:initial,cursor_page:secondPage,server_filter:filtered,graph_focus:focused,mobile,console_errors:errors};
fs.writeFileSync(path.join(output,"browser-summary.json"),JSON.stringify(result,null,2)+"\n");
socket.close();
console.log(JSON.stringify(result,null,2));
