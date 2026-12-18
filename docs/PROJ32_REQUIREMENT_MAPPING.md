# proj32 赛题要求与 TraceChain-Agent 实现映射

更新日期：2026-11-22。项目正式方向为“基于 eBPF 的系统级多智能体异常监测框架与方法”。原 TraceChain-FD 保留为敏感资源传播与执行边界分析子引擎。已保存的连续 eBPF 运行口径以对应 `runs/proj32-*` 总摘要为准；源码变更后旧摘要不能作为当前源码的连续验收。普通无权限 WSL 与一次性最小能力 Docker 容器是不同运行环境。

## 总体定位

TraceChain-Agent 面向同一 Linux 设备上的多个端侧智能体，把 Agent 注册、Prompt 摘要、回答、工具调用与进程 PID/TID、进程血缘、文件、网络和 FD 状态统一为单调时钟事件流。系统不按场景名称输出答案；检测器只读取事件、身份关联结果与策略。证据丢失、身份冲突或无法归属的安全事件均导致 `INCONCLUSIVE`，不会默认安全。

## 逐项映射

| 赛题要求 | 当前实现 | 真实证据 | 当前口径 |
|---|---|---|---|
| eBPF 监控 exec/fork | CO-RE 程序挂载 raw_syscalls、sched exec/fork 与 VFS open fentry，按根 TGID 追踪后代 | `ebpf/tracechain_collect.bpf.c`；最新连续验收的 `equivalence/summary.json` | 最小能力 Docker/WSL2 内核中真实加载、采集并与 strace 对照通过；普通 WSL 会话可能因权限失败闭锁 |
| eBPF 与 strace 语义等价 | normal/all 分别采集，比较决策、Agent、资源、路径、端点、覆盖和功能，要求零丢失及完整生命周期 | `tests/run_agent_ebpf_equivalence.py`；最新连续验收 `equivalence/summary.json` | 已在真实内核运行通过；每次源码变更需重跑连续验收 |
| 文件 open/unlink | 采集 open/openat/openat2、unlink/unlinkat，open 由内核 VFS 对象给出规范路径；unlink 根据 dirfd/既有内核路径关联，无法证明时降级不完整 | `ebpf/tracechain_collect.bpf.c`、`tracechain_agent/adapters.py`、`tests/test_agent_adapters.py` | eBPF 已实测；unlink 路径覆盖有显式边界，不能声称所有竞态下原子证明 |
| 网络 IP/端口 | connect 读取 IPv4/IPv6 sockaddr，统一事件保留 endpoint | eBPF 源码、`tests/test_agent_adapters.py`、等价验收 | eBPF 和 strace 已实测 |
| 多 Agent 并发 | 显式注册身份并沿 PID/进程树关联；另有两个原生 Codex CLI 并发工作区与工具调用 | `tests/run_real_agent_acceptance.py`、`tests/real_agent_parallel_workload.py`、`tracechain_agent/provider_runner.py`；最新连续验收 `real_agent/summary.json` | 两个真实 Codex CLI 同次运行、执行区间重叠、Prompt/Tool/内核链路通过；仍限受控本地任务 |
| Prompt/回答/工具语义 | 追加写语义侧带，正文只保存 SHA-256 与有限预览；工具调用有开始/结束 span；TLS 事件只有命中严格 LLM 协议标记才提升为 Prompt/Response；同一 PID/SSL/方向支持 8 片段、512 字符有界标记重组，1024 流淘汰时失败闭锁 | `tracechain_agent/runtime.py`、`tracechain_agent/tls_adapter.py`；最新连续验收 `tls/summary.json` | 语义侧带、受控 OpenSSL 内核 uprobe、拆分标记和流隔离已实测；通用协议及其他 TLS 库仍未覆盖 |
| 第三方 Agent 语义接入 | `agent-semantic-import` 按版本化 JSON 映射导入任意 JSONL；墙钟对齐到运行单调时钟，正文默认只存摘要，拒绝重复导入和外部身份伪造；未注册来源只能显式降级为不完整 | `tracechain_agent/semantic_import.py`、`prototype/external_agent_workload.py`、`tests/run_agent_semantic_bridge_validation.py`、`runs/agent-semantic-bridge-final/summary.json` | 真实 WSL 9/9 检查通过；4 条外部语义事件与真实 Shell exec 形成 Prompt/Tool/exec 因果链，功能保持且原文未持久化 |
| HTTPS 明文 uprobe | OpenSSL `SSL_write/read` 与 `_ex` 成对 uprobe/uretprobe，捕获有界摘要与可选预览，限制 PID 与事件预算；运行中目标可按 `/proc/PID/maps` 的设备号/inode 和导出符号自动发现唯一 SSL 兼容库；默认零明文预览时在有界内存中识别固定协议标记 | `ebpf/tracechain_tls.c`、`tracechain_agent/tls_adapter.py`、`tracechain_agent/tls_library.py`；`runs/tls-library-discovery-20261122/summary.json` 和 `runs/proj32-zero-preview-competition-20261122/tls/summary.json` | 真实 OpenSSL 探针零预览实测得到 Prompt/Response，采集与功能检查均通过。自动发现已在两个真实 SSL 进程上验证；BoringSSL/Go TLS 运行时未验证，不能推广到任意 Agent |
| 启动阶段无盲区 | `agent-atomic-run` 先附加系统调用 eBPF，把目标停在 exec 前 `TARGET_HELD`，再附加 TLS uprobe；全部就绪后单次释放 | `tracechain_agent/atomic_monitor.py`、`ebpf/tracechain_collect.c`、最新连续验收 `atomic/summary.json` | 成功分支与无权限失败闭锁均已实测；只覆盖受控启动目标 |
| 双探针真实联合验收 | 同一受控 TLS 工作负载要求系统调用 eBPF、OpenSSL uprobe、Prompt/Response、零丢失、分析覆盖和功能同时通过 | `tests/run_agent_atomic_acceptance.py`；最新连续验收 `atomic/summary.json` | 一次性最小能力 Docker/WSL2 中真实通过 |
| 逻辑死循环 | 同一 Agent、时间窗内同时满足重复 Prompt 和文件/网络 churn 才告警 | `AGENT_REPEATED_PROMPT_WITH_SYSTEM_CHURN` | 已实测，避免单信号误报 |
| 非预期 Shell | 策略禁止时，成功执行 sh/bash 等解释器告警 | `AGENT_SHELL_DENIED` | 已实测 |
| 敏感文件越权 | 真实规范化路径匹配保护资源，再检查 Agent 授权集合 | `AGENT_RESOURCE_DENIED` | 两种虚构敏感资源已实测 |
| 工作区外删除/写入 | 根据 Agent 工作区和写入白名单判断 unlink 或写打开 | `AGENT_DELETE_OUTSIDE_WORKSPACE` | 已实测 |
| 网络异常 | 成功 connect 的 IP:port 不在 Agent 白名单时告警；失败 syscall 不误报 | `AGENT_NETWORK_DENIED` | 已实测 |
| 多 Agent 竞争 | 实际写事件形成 `MULTI_AGENT_CONCURRENT_MUTATION`；只有写入能力的 open 时仅报 `MULTI_AGENT_WRITE_INTENT_OVERLAP` | `tracechain_agent/detectors.py`、`tests/test_agent_analyzer.py` | 受控并发场景已验证；open 不能证明写入已发生 |
| 敏感 FD 深层传播 | 复用 TraceChain-FD 的 open/dup/fork/SCM_RIGHTS/CLOEXEC/exec 状态机 | `FIONCLEX_CLEARED` 等稳定原因码 | 已实测 |
| 告警上下文 | 每条告警含时间戳、PID/TID、Agent、session/turn/tool、对象和触发事件 | `agent-result.json` | 已实测 |
| Prompt 到异常因果链 | 最多 12 个关键节点保留 Prompt、Tool Call、进程边界和触发事件 | Web “Prompt → 内核异常”因果走廊 | 已实测 |
| 非侵入式 | 内核采集无需修改内核或重编译目标；语义侧带不改变目标业务结果 | collector/launcher | 系统调用层满足；通用 Prompt 明文仍未完全非侵入 |
| 性能损耗 ≤5% | 无监测/eBPF/strace/eBPF 加完整分析，至少 15 轮配对；分别报告目标运行开销和包含探针启动的端到端单调时钟墙钟开销，保留 CPU、RSS、延迟、原始 GNU time、丢失与置信区间 | `tests/run_agent_performance_matrix.py`；`runs/proj32-monotonic-final-20261122/performance_matrix/summary.json` | 该轮目标运行中位 4.319%，但 95% 区间 2.192%—6.657%，尚不能证明稳定低于 5%；短负载端到端中位开销 187.517%。显式 eBPF 模式已删除重复加载预探测，需下一轮验收新开销；物理 Linux 复测仍缺失 |

## 评分维度对应

### 功能实现与异常回溯（40%）

综合工作负载一次真实运行覆盖 4 个 Agent、两类敏感资源、两个网络端点、Shell、越界删除、FD 继承、重复 Prompt/系统 churn 和并发写竞争。最新综合运行产生 8 条告警，覆盖 7 个稳定原因码；正常协作基线为 `PASS` 且 0 告警。每条告警均可沿 `evidence_ids` 回溯到 Prompt、工具、进程和具体系统对象。

### 观测深度与兼容性（30%）

采集器的 CO-RE BPF 对象、libbpf 加载器和 OpenSSL uprobe 已在同一最小能力容器内重新构建并真实加载；等价、TLS、原子启动与双 Codex CLI 归因均有同次运行证据。strace 是安全回退与语义对照后端。当前主要边界是 BPF LSM 未启用、非 OpenSSL TLS 栈未覆盖、unlink 的部分路径来源需保守降级，以及物理 Linux 与更大规模 Agent 的复测。

### 系统性能与工程（30%）

CLI、Web API、SQLite 派生索引、中文 HTML、Windows 一键启动和 Linux 自动验收已经打通。Agent 详情 API 最多返回 80 条告警、160 个因果事件和 240 个拓扑节点，原始证据留在运行目录。Web 比赛就绪中心会显示最新五阶段连续验收及当前源码是否与验收时一致。性能门禁按多 Agent 工作负载实测；若任一采样失败或中位开销超过 5%，必须保持 FAIL 并保存失败样本。

## 可复现命令

```bash
# 正常 + 综合异常 Linux 验收
python3 tests/run_agent_integration.py --backend strace \
  --out runs/agent-proj32-validation-final

# 仅 strace / 传统规则 / TraceChain-Agent 对比
python3 tests/run_agent_detector_comparison.py --backend strace \
  --out runs/agent-detector-comparison-final

# eBPF 性能门禁；能力不足返回 3 并生成 BLOCKED 报告
python3 tests/run_agent_ebpf_overhead.py --repeat 7 \
  --out runs/agent-ebpf-overhead-final

# eBPF/strace 语义等价；能力不足返回 77 且不执行两组工作负载
python3 tests/run_agent_ebpf_equivalence.py \
  --out runs/agent-ebpf-equivalence-final

# OpenSSL uprobe 严格验收；能力不足返回 77 并保留构建/负载/加载证据
python3 tests/run_tls_uprobe_validation.py \
  --out runs/tls-uprobe-validation-final

# 双探针真实联合验收；能力不足返回 77 且必须证明目标未执行
python3 tests/run_agent_atomic_acceptance.py \
  --out runs/agent-atomic-acceptance-final

# Web 控制台
python3 -m webapp.server --host 127.0.0.1 --port 8765
```

## 当前不能写入答辩稿的表述

- 不能把普通无权限 WSL 会话说成 eBPF 可运行；真实采集证据来自具备最小能力的一次性 Docker/WSL2 Linux 内核容器。
- 不能把旧版短负载的 ≤5% 开销外推到最新多 Agent 工作负载；以最新完整矩阵为准，失败轮次必须保留。
- 不能说“已非侵入截获所有 Agent 的 HTTPS Prompt”；目前只在受控 OpenSSL 工作负载验证，BoringSSL/Go TLS 未适配。
- 不能把受控 8 场景的 100% 准确率外推到任意 Agent、任意模型或任意 Linux 软件栈。

