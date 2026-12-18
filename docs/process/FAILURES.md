# 失败、修复与复测

| 发现的问题 | 原始证据 | 后续动作与结果 |
|---|---|---|
| GNU time 第 4 轮基线墙钟为 -2.94 秒，性能汇总中断。 | [失败总摘要](../../evidence/selected/clock-failure/summary.json)、[原始 TSV](../../evidence/selected/clock-failure/round-004-baseline-time.tsv)、[60 条样本](../../evidence/selected/clock-failure/performance-samples.jsonl) | 改用父进程单调时钟作为四组墙钟主测量，保留 GNU time 原值和异常标记；[后续完整样本](../../evidence/selected/latest-30-rounds/performance-samples.jsonl)完成 120/120。负值原因未被形式化证明。 |
| 短负载每次采集都额外做一次完整 eBPF 预探测。 | [优化前通过轮](../../evidence/selected/earlier-pass/performance-summary.json)显示端到端中位开销 187.517%。 | 显式 eBPF 模式去掉重复探测，正式采集仍先附加再执行目标；最新 30 轮端到端中位开销 99.336%，仍很高。不同运行的差值不能当作严格同次 A/B 因果效果。 |
| 最新性能门禁未达标。 | [最终总摘要](../../evidence/selected/latest-30-rounds/summary.json)、[性能摘要](../../evidence/selected/latest-30-rounds/performance-summary.json) | 30 轮、120/120 有效、0 丢失，目标运行中位开销 5.206%，95% bootstrap 区间 4.081%—6.213%；保持 FAIL。下一步需在物理 Linux 与长时负载验证常驻采集/启动成本，不能放宽规则或只挑早期 PASS。 |

完整实验历史在 [开发状态](../DEVELOPMENT_STATUS.md)；本页只选最能解释“发现—修复—复测”的几组证据。
