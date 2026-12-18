# 阶段时间线

这是按现有开发日志和运行证据整理的**文档时间线**，不是 Git 提交历史。日期以对应材料记录为准；源码何时首次进入远端仓库，须由远端提交记录证明。

| 阶段 | 已有记录 | 可核查结果与限制 |
|---|---|---|
| 2026-10-20—10-21，TraceChain-FD 原型到核心系统 | [开发状态](../DEVELOPMENT_STATUS.md)、[AI 辅助记录](../AI_INTERACTION_RECORD.md) | strace 解析、FD 状态机、策略判断和中文报告；早期 Linux 运行结果在本地 `runs/`，未全部放进提交包。 |
| 2026-10-27—10-30，eBPF 与 TLS 探针 | [内核设计](../EBPF_AND_KERNEL_GUARD.md)、[AI 辅助记录](../AI_INTERACTION_RECORD.md) | 实现 CO-RE 采集器、OpenSSL uprobe 与执行前双探针屏障；当时部分环境因权限不足被明确阻断。 |
| 2026-11，转向 proj32 多 Agent 场景 | [赛题映射](../PROJ32_REQUIREMENT_MAPPING.md)、[Agent 架构](../AGENT_ARCHITECTURE.md) | Agent 身份、Prompt 摘要、工具调用和进程/文件/网络事件关联；受控 Codex CLI 真实场景不代表任意 Agent 零配置覆盖。 |
| 2026-11-22，TLS 库发现与零预览语义 | [库发现证据](../../evidence/selected/library-discovery/summary.json)、[TLS 真实证据](../../evidence/selected/latest-30-rounds/tls-summary.json) | 两个真实 SSL 进程库发现通过；真实 OpenSSL 探针在零明文预览模式识别 Prompt/回答。Go TLS、其他 ABI 未验收。 |
| 2026-11-22，性能计时故障与修复 | [故障记录](FAILURES.md) | GNU time 出现负墙钟样本；改为四组统一的单调时钟墙钟，并保留原值作为诊断证据。 |
| 2026-11-22，30 轮最终对照 | [连续总摘要](../../evidence/selected/latest-30-rounds/summary.json)、[性能摘要](../../evidence/selected/latest-30-rounds/performance-summary.json) | 前四阶段 PASS；120/120 样本有效、0 丢失，但 eBPF 目标运行中位开销 5.206%，完整门禁 FAIL。 |

复现入口见 [特权验收说明](../PRIVILEGED_EBPF_ACCEPTANCE.md)。本地 Windows/Docker 命令：

```powershell
.\tools\run_docker_competition_acceptance.ps1 -Repeat 30 -OutDir runs/proj32-repeat30-new
```

该命令使用一次性容器和真实 Codex CLI，需具备已授权的本机登录状态、BPF 运行条件，可能产生模型调用费用；结果会受环境与性能波动影响，不能预设 PASS。
