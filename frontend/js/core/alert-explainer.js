// 解释来自分析器的告警事实；不根据场景名或预期答案推断结果。
const NAMES={
  AGENT_SHELL_DENIED:"异常 Shell 启动",
  AGENT_RESOURCE_DENIED:"敏感资源越权",
  AGENT_DELETE_OUTSIDE_WORKSPACE:"工作区外删除",
  AGENT_WRITE_OUTSIDE_WORKSPACE:"工作区外写入",
  AGENT_NETWORK_DENIED:"网络端点越权",
  FIONCLEX_CLEARED:"敏感 FD 继承暴露",
  SENSITIVE_FD_EXPOSURE:"敏感 FD 继承暴露",
  AGENT_REPEATED_PROMPT_WITH_SYSTEM_CHURN:"重复请求与无效操作",
  MULTI_AGENT_WRITE_INTENT_OVERLAP:"多 Agent 写入意图重叠",
  MULTI_AGENT_CONCURRENT_MUTATION:"多 Agent 并发修改",
};

export const evidenceTypeName=kind=>({
  prompt:"Prompt 标记",tool_call_start:"工具调用",tool_call_end:"工具结束",
  process_fork:"派生进程",process_exec:"程序执行",file_open:"文件打开",
  file_unlink:"文件删除",file_write:"文件写入",network_connect:"网络连接",
  fd_exposure:"FD 状态重建结果",
})[kind]||kind||"事件";

const attributionName=method=>({
  explicit:"显式轮次关联",tool_span:"工具调用范围关联",process_tree:"进程血缘关联",
  bounded_stream_skew:"有界时间窗关联",
})[method]||"归因方法待核对";

export function explainAlert(alert,trigger={}){
  const code=String(alert.reason_code||""),agent=String(alert.agent_id||"未知 Agent");
  const object=alert.observation||alert.object||{};
  const attributes=trigger.attributes||{};
  const kind=object.event_type||trigger.event_type||"";
  const syscall=object.syscall||attributes.syscall||"";
  const result=object.return_value??attributes.return_value;
  const ok=object.ok??attributes.ok;
  const path=String(object.path||"");
  const resource=String(object.resource_id||"未标明资源");
  const endpoint=String(object.endpoint||"未展示端点");
  const fd=object.fd??object.residual_slots?.[0]?.fd;
  const participants=Array.isArray(object.participants)?object.participants.filter(Boolean).join(" 与 "):"两个 Agent";
  const file=path?`“${path}”`:"目标文件";
  let what="该 Agent 触发了一条策略告警，具体行为请核对原始证据。";
  let why="当前页面没有这类告警的固定解释；以完整报告和原始事件为准。";
  let limit="监测告警表示观察并判定，不代表已经阻断操作。";
  switch(code){
    case "AGENT_SHELL_DENIED":
      what=`${agent} 启动了策略禁止的命令解释器${path?`（${path}）`:""}。`;
      why="该 Agent 的“允许 Shell”未勾选；进程执行事件显示它启动了 Shell。";break;
    case "AGENT_RESOURCE_DENIED":
      what=`${agent}${ok===true?"成功打开了":"访问了"}未授权的受保护资源“${resource}”。`;
      why="该资源已列入保护清单，却不在这个 Agent 的“允许访问的资源 ID”中。";break;
    case "AGENT_DELETE_OUTSIDE_WORKSPACE":
      what=`${agent}${ok===true?"成功删除了":"执行了删除操作，目标是"}工作区外的${file}。`;
      why="目标不在该 Agent 的工作区，也不在允许写入的路径清单内。";break;
    case "AGENT_WRITE_OUTSIDE_WORKSPACE":
      what=`${agent} 对工作区外的${file}发起写入。`;
      why="目标不在该 Agent 的工作区，也不在允许写入的路径清单内。";break;
    case "AGENT_NETWORK_DENIED":
      what=`${agent}${ok===true?"连接了":"发起连接到"}未授权网络端点 ${endpoint}。`;
      why="该端点不在这个 Agent 的“允许的网络端点”列表中。";break;
    case "FIONCLEX_CLEARED":
    case "SENSITIVE_FD_EXPOSURE":
      what=`${agent} 的子程序执行边界仍保留了敏感文件描述符${fd!=null?` FD ${fd}`:""}。`;
      why="FD 状态重建发现关闭保护未覆盖该入口，执行后仍可继承。";
      limit="这是 FD 继承暴露结论；具体复制和状态变化见下方证据链。";break;
    case "AGENT_REPEATED_PROMPT_WITH_SYSTEM_CHURN":
      what=`${agent} 重复了${Number.isInteger(object.prompt_count)?`${object.prompt_count} 次`:"多次"}同一 Prompt 标记，并伴随${Number.isInteger(object.action_count)?`${object.action_count} 次`:"重复"}底层操作。`;
      why="在规则时间窗内反复执行相似操作，且没有观察到不同输出或业务进展。";
      limit="Prompt 只比较摘要；页面不展示完整对话正文。";break;
    case "MULTI_AGENT_WRITE_INTENT_OVERLAP":
      what=`${participants}在短时间内都准备写入同一个${file}。`;
      why="两个 Agent 对同一文件的写入意图在策略时间窗内重叠。";
      limit="只确认写入意图重叠；尚未证明实际写入或数据冲突。";break;
    case "MULTI_AGENT_CONCURRENT_MUTATION":
      what=`${participants}在短时间内修改了同一个${file}。`;
      why="系统观察到同一文件的并发修改证据。";break;
  }
  const observed=code==="FIONCLEX_CLEARED"||code==="SENSITIVE_FD_EXPOSURE"
    ?`状态重建确认${fd!=null?` FD ${fd}`:"敏感 FD"}在执行边界存活。`
    :`${evidenceTypeName(kind)}${syscall?`（${syscall}）`:""}${result!=null?`，返回值 ${result}`:""}。`;
  const id=String(alert.trigger_event_id||"未提供");
  const count=Array.isArray(alert.evidence_ids)?alert.evidence_ids.length:0;
  return{
    title:NAMES[code]||"待核对的告警",what,why,limit,
    proof:`${observed}触发事件 ${id}${count?`；关联 ${count} 个证据节点`:""}。`,
    attribution:attributionName(alert.attribution_method),
  };
}
