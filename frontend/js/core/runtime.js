export const byId=id=>document.getElementById(id);

export const esc=value=>String(value??"—").replace(/[&<>"']/g,char=>({
  "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"
}[char]));

export const formatTime=value=>{
  if(!value)return"—";
  try{
    return new Intl.DateTimeFormat("zh-CN",{
      month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit",second:"2-digit"
    }).format(new Date(value));
  }catch(_){return String(value)}
};

export const compact=value=>new Intl.NumberFormat("zh-CN",{
  notation:Number(value)>=10000?"compact":"standard",maximumFractionDigits:1
}).format(Number(value)||0);

export const formatBytes=value=>{
  let size=Number(value)||0;const units=["B","KB","MB","GB"];let unit=0;
  while(size>=1024&&unit<units.length-1){size/=1024;unit+=1}
  return`${size>=10||unit===0?size.toFixed(0):size.toFixed(1)} ${units[unit]}`;
};

export async function request(url,options={}){
  const controller=new AbortController();const timeout=setTimeout(()=>controller.abort(),20000);
  try{
    const response=await fetch(url,{...options,signal:options.signal||controller.signal});let data={};
    try{data=await response.json()}catch(_){throw new Error(`服务响应不可解析（${response.status}）`)}
    if(!response.ok)throw new Error(data.error||`请求失败：${response.status}`);
    return data;
  }catch(error){
    if(error?.name==="AbortError")throw new Error("请求超时；请检查本地服务或 WSL 任务状态");
    throw error;
  }finally{clearTimeout(timeout)}
}

export function updateQuery(values,{replace=true}={}){
  const params=new URLSearchParams(location.search);
  Object.entries(values).forEach(([key,value])=>value!==null&&value!==undefined&&value!==""?params.set(key,String(value)):params.delete(key));
  const query=params.toString(),url=`${location.pathname}${query?`?${query}`:""}${location.hash}`;
  history[replace?"replaceState":"pushState"](null,"",url);
}
