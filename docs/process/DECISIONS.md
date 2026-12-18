# 关键设计决策

| 决策 | 原因及实现位置 | 验证或限制 |
|---|---|---|
| 内核采集、用户态归因 | CO-RE 探针采集进程/文件/网络事件；用户态把 Agent 语义和进程血缘关联。见 `ebpf/tracechain_collect.bpf.c`、`tracechain_agent/analyzer.py`。 | [最新总摘要](../../evidence/selected/latest-30-rounds/summary.json)的等价、真实 Agent 阶段通过；当前硬门禁的性能阶段失败。 |
| 对不完整证据失败闭锁 | 丢失事件、身份无法证明或采集失败时，分析不能默认安全。见 `tracechain_agent/identity.py`、`tracechain_agent/analyzer.py`。 | [开发状态](../DEVELOPMENT_STATUS.md)记录了真实失败与降级场景。 |
| TLS 默认不落盘明文 | 用户态只持久化摘要与固定协议标记，明文预览默认为零。见 `ebpf/tracechain_tls.c`、`tracechain_agent/tls_adapter.py`。 | [TLS 摘要](../../evidence/selected/latest-30-rounds/tls-summary.json)通过零预览检查；通用 TLS 栈未覆盖。 |
| 采集开销分两种口径 | 目标进程运行开销与包含探针启动的端到端墙钟分别统计，避免混淆。见 `tests/run_agent_performance_matrix.py`。 | [30 轮性能摘要](../../evidence/selected/latest-30-rounds/performance-summary.json)：目标中位 5.206%，端到端中位 99.336%。 |
| 连续验收不拼接独立 PASS | 五阶段绑定同次内核、源码、加载器与证据链。见 `tests/run_proj32_privileged_acceptance.py`。 | 最新总摘要因性能阶段 FAIL，不能用早期 PASS 替代。 |

以上是从现有代码和证据概括的设计关系，并非事后补造的会议纪要；如有团队当时的原始讨论记录，可另行附上并标明来源。
