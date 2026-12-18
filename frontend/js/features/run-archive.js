import{byId,compact,esc,formatTime,updateQuery}from"../core/runtime.js";

export function createRunArchive({request,labels,repairLabels,onOpen,onItemsChanged}){
  const allowedSizes=new Set([25,50,100]),initial=new URLSearchParams(location.search);
  let items=[],total=0,page=1,pageCount=1,pageSize=Number(initial.get("page_size"))||25,currentCursor=positiveInt(initial.get("cursor")),previousCursor=null,nextCursor=null,searchTimer=null,requestSequence=0,lastArchiveQuery="";
  if(!allowedSizes.has(pageSize))pageSize=25;

  const search=byId("runSearch"),decision=byId("decisionFilter"),tbody=byId("runs"),previous=byId("archivePrevious"),next=byId("archiveNext"),pageStatus=byId("archivePageStatus"),sizeSelect=byId("archivePageSize"),section=byId("runsSection");
  search.value=initial.get("search")||"";if(initial.get("decision"))decision.value=initial.get("decision");sizeSelect.value=String(pageSize);

  function positiveInt(value){const parsed=Number(value);return Number.isSafeInteger(parsed)&&parsed>0?parsed:null}
  function archiveQuery(){return JSON.stringify({search:search.value.trim(),decision:decision.value,pageSize,currentCursor})}
  function syncUrl({replace=true}={}){updateQuery({search:search.value.trim()||null,decision:decision.value||null,page_size:pageSize!==25?pageSize:null,cursor:currentCursor,page:page>1?page:null},{replace})}
  function apiUrl(){const params=new URLSearchParams({limit:String(pageSize)});if(search.value.trim())params.set("search",search.value.trim());if(decision.value)params.set("decision",decision.value);if(currentCursor)params.set("cursor",String(currentCursor));return`/api/runs?${params}`}

  function render(){
    const start=total?(page-1)*pageSize:0,end=Math.min(start+items.length,total);
    byId("visibleCount").textContent=total?`显示 ${start+1}–${end} / ${total} 条数据库筛选结果`:`当前筛选没有运行档案`;
    pageStatus.textContent=`第 ${page} / ${pageCount} 页`;previous.disabled=page<=1;next.disabled=!nextCursor;
    if(!items.length){tbody.innerHTML='<tr><td colspan="7" class="empty">没有符合条件的运行档案</td></tr>'}
    else tbody.innerHTML=items.map(item=>{
      const verdict=String(item.policy_decision||"INCONCLUSIVE"),repair=repairLabels[item.repair_status]||item.repair_status||"未执行修复验证",fun=item.function_status?`功能：${item.function_status==="pass"?"正常":"失败"}`:"无功能数据";
      const quality=item.issue_count?`<strong class="has-issues">${item.issue_count} 个问题</strong><span>${esc(item.coverage_status||"inconclusive")}</span>`:`<strong>证据完整</strong><span>${esc(item.coverage_status||"—")}</span>`;
      return`<tr><td><span class="run-name">${esc(item.fixture_case||"离线分析")}</span><span class="run-id">${esc(item.run_id)}</span></td><td><span class="badge ${verdict.toLowerCase()}">${esc(labels[verdict]||verdict)}</span></td><td class="dual-status"><span>${esc(repair)}</span><em>${esc(fun)}</em></td><td class="scale-cell"><strong>${compact(item.event_count)}</strong><span>系统调用事件</span></td><td class="quality">${quality}</td><td>${formatTime(item.created_utc||item.updated_utc)}</td><td><div class="row-actions"><button class="causal-button" type="button" data-run-id="${item.id}">因果视图</button>${item.report_exists?`<a class="report" target="_blank" rel="noopener" href="/api/report/${item.id}">完整报告</a>`:""}</div></td></tr>`;
    }).join("");
  }

  async function load({replaceUrl=true}={}){
    const sequence=++requestSequence;tbody.setAttribute("aria-busy","true");
    try{
      const data=await request(apiUrl());if(sequence!==requestSequence)return;
      items=Array.isArray(data.items)?data.items:[];total=Number(data.total)||0;page=Math.max(1,Number(data.page)||1);pageCount=Math.max(1,Number(data.page_count)||1);currentCursor=positiveInt(data.cursor);previousCursor=positiveInt(data.previous_cursor);nextCursor=positiveInt(data.next_cursor);
      onItemsChanged(items);render();syncUrl({replace:replaceUrl});lastArchiveQuery=archiveQuery();
    }finally{if(sequence===requestSequence)tbody.removeAttribute("aria-busy")}
  }

  function resetAndLoad(){currentCursor=null;page=1;load()}
  async function navigate(cursor,targetPage){currentCursor=positiveInt(cursor);page=Math.max(1,targetPage);syncUrl({replace:false});await load({replaceUrl:true});section.scrollIntoView({behavior:matchMedia("(prefers-reduced-motion: reduce)").matches?"auto":"smooth",block:"start"})}

  decision.addEventListener("change",resetAndLoad);
  search.addEventListener("input",()=>{clearTimeout(searchTimer);searchTimer=setTimeout(resetAndLoad,180)});
  previous.addEventListener("click",()=>navigate(previousCursor,page-1));next.addEventListener("click",()=>{if(nextCursor)navigate(nextCursor,page+1)});
  sizeSelect.addEventListener("change",()=>{pageSize=Number(sizeSelect.value)||25;if(!allowedSizes.has(pageSize))pageSize=25;resetAndLoad()});
  tbody.addEventListener("click",event=>{const button=event.target.closest("[data-run-id]");if(button)onOpen(button.dataset.runId,button)});
  window.addEventListener("popstate",()=>{const params=new URLSearchParams(location.search);const restoredSize=Number(params.get("page_size"))||25;search.value=params.get("search")||"";decision.value=params.get("decision")||"";pageSize=allowedSizes.has(restoredSize)?restoredSize:25;sizeSelect.value=String(pageSize);currentCursor=positiveInt(params.get("cursor"));if(archiveQuery()!==lastArchiveQuery)load({replaceUrl:false})});

  return{load,render,getItems:()=>items};
}
