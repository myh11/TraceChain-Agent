export const labels={VIOLATION:"确认异常",PASS:"策略通过",INCONCLUSIVE:"证据不足",NOT_APPLICABLE:"不适用"};

export const reasonLabels={
  LIVE_ALIAS_AT_EXEC:"执行边界仍有存活入口",
  DUP_CLEARED_CLOEXEC:"复制产生未保护别名",
  F_SETFD_CLEARED:"F_SETFD 清除关闭标志",
  FIONCLEX_CLEARED:"FIONCLEX 清除关闭标志",
  SCM_RIGHTS_WITHOUT_CLOEXEC:"SCM_RIGHTS 接收入口未保护"
};

export const repairLabels={PASS:"修复通过",FAIL_SECURITY:"安全目标失败",FAIL_FUNCTION_OR_EVIDENCE:"功能或证据失败",INCONCLUSIVE:"无法确认"};

export const taskOptions={
  agent:[["all","多智能体综合异常 · 六类归因"],["normal","正常协作基线"],["fd_leak","Prompt → 敏感 FD 继承"]],
  guardrail:[["exec_boundary","审计 → 主动收敛 → 联合验证"],["concurrency_atomicity","多线程 + CLONE_FILES 内核原子快照"]],
  collector_budget:[["profile_compare","全量 vs 聚焦采集等价性"]],
  source_lens:[["alias_source","真实栈 → ELF → fd_demo.c 行号"]],
  remediation:[["alias_gap","别名遗漏 → 完整修复 → 过度修复"]],
  demo:[["exposed","未修复暴露"],["protected","打开时保护"],["partial","部分修复"],["fixed_fcntl","完整修复"],["fixed_dup3","dup3 完整修复"],["fixed_close","关闭别名"],["overclosed","过度修复"],["scm_rights","SCM_RIGHTS 传播"],["clone_files","CLONE_FILES 共享"],["execveat","execveat 边界"]],
  topology_scale:[["3x2x4","15 进程 / 3 层 / 4 资源"],["4x2x6","31 进程 / 4 层 / 6 资源"],["4x3x8","121 进程 / 4 层 / 8 资源"]],
  causal_stress:[["1000","1,000 轮 / 约 4K 变更"],["5000","5,000 轮 / 约 20K 变更"],["20000","20,000 轮 / 约 80K 变更"]],
  complex:[["4","4 线程"],["8","8 线程"],["16","16 线程"],["32","32 线程"]],
  service:[["exposed","服务未修复"],["partial","服务部分修复"],["fixed","服务完整修复"]]
};
