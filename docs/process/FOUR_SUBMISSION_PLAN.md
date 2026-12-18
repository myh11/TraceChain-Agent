# 四次比赛仓库提交拆分方案

这是把**现有资料按依赖关系分批导入**远端仓库的方案。每次提交都使用实际日期，后续提交标题直接写本次内容；过程说明如实记录资料来源，不声称代码是在提交当天首次开发，也不把它们说成过去已经发生的线上提交。是否满足平台对“逐步改进版本”的评审口径，以平台和评审认定为准。若找到可验证的完整历史源码快照，应优先用真实快照替代下述按目录拆分。

| 顺序 | 提交主题与可审查成果 | 本次主要加入 | 本次明确不加入 | 验证 |
|---|---|---|---|---|
| 1 | 需求与 FD 原型 | `docs/TraceChain_FD_PRD_v1.0.md`、`docs/DEVELOPMENT_PROMPT.md`、`prototype/`、当前真实的 AI 使用声明、`.gitignore`；另写一份**只描述本阶段内容**的 README | 最终版 README、后期实验结果、Agent/eBPF/Web 源码 | Linux/GCC 上运行 `python3 prototype/run_checks.py --repeat 3 --out local_results.json`；没有 Linux 时标未验证 |
| 2 | TraceChain-FD 可运行核心 | `tracechain_fd/`、FD 策略与无害样例、FD 单元/集成测试、与本阶段相符的架构说明；更新 README 为 CLI 使用方法 | 不能把最终连续 eBPF/Agent 结果写成此阶段成果 | Windows 单元测试与 Linux strace 集成分别记录，不合并为一次 PASS |
| 3 | proj32 多 Agent 与内核采集 | `tracechain_agent/`、`ebpf/`、`docker/`、Agent/eBPF/TLS 专项测试、Agent/内核设计文档；更新 README 与 AI 使用范围 | 最终 Web 页面、用户手册和最终性能结论先留到第 4 次 | 有权限时跑同轮 eBPF/Agent 验收；缺权限时如实记阻断 |
| 4 | Web 演示与完整交付 | `frontend/`、`webapp/*.py`、`tools/`、`judge_start.bat`、`start_tracechain.bat`、`docs/用户操作手册.md`及五张配图、其余结果/部署/过程文档、`evidence/selected/`、最终 README、`SHA256SUMS.txt` | `runs/`、`webapp/data/`、编译产物、凭据和私钥 | 254 项 Windows Python 回归、页面版本与精选证据哈希；真实 Linux/eBPF 结果按对应原始运行单独陈述 |

## 执行规则

1. 每次先从远端最新分支拉取，确认没有队友提交冲突；仅暂存本阶段文件，用 `git diff --cached --name-only` 人工核对。
2. 每次提交说明写清：**本次导入的资料范围、它在实际开发时间线中的位置、当次真实执行的测试、未验证项、AI 辅助情况**。源文件的修改时间和文档记录日期可以说明来源，不能冒充 Git 线上提交日期。
3. 阶段 1 至 3 不使用当前最终版 README 或完整 `docs/DEVELOPMENT_STATUS.md` 来声称尚未导入的模块已可运行；阶段 README 应按实际仓库内容写。阶段 4 再并入完整状态与最新性能门禁 FAIL。
4. 四次 Git 提交和四次平台提交是不同事情。若平台以推送/提交记录计数，需核对平台显示的实际次数。建议间隔 3—7 天只能在真实赛程允许时做到，不能事后回填时间。
5. 本方案不是过去四个完整源码快照。若找不到旧源码，需向平台如实说明“历史过程有本地证据，线上仓库现在分批导入”；不能宣传为完整的历史版本控制记录。
