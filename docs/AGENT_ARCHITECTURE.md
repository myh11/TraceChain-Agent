# TraceChain-Agent 软件架构与核心算法

## 1. 分层架构

```text
Agent / CLI / IDE 智能体
  └─ 语义侧带：Agent、session、turn、Prompt digest、Tool span
             │ 单调时钟 + PID/TID
Linux 内核观测层
  ├─ CO-RE eBPF：exec/fork/open/unlink/connect/FD 状态调用
  ├─ OpenSSL uprobe：显式 PID 的 SSL_read/write 明文摘要与受限预览
  └─ strace 安全回退：同一统一事件契约
             │
跨层关联层
  ├─ Agent 注册表
  ├─ PID/TID 与父子进程血缘
  ├─ session/turn/tool span
  └─ TraceChain-FD 敏感入口传播结果
             │
异常检测与因果证明
  ├─ Shell / 文件 / 删除 / 网络策略
  ├─ Prompt 重复 + 系统 churn
  ├─ 多 Agent 并发修改
  └─ FD 别名传播与 exec 暴露
             │
CLI JSON/HTML ─ SQLite 派生索引 ─ 中文 Web 驾驶舱
```

## 2. 统一事件契约

所有后端转换为 `UnifiedEvent`：

- 身份：`agent_id/session_id/turn_id/tool_call_id`；
- 内核上下文：`timestamp_ns/pid/tid/ppid/cgroup_id/sequence`；其中 eBPF 系统调用事件以 `sys_exit` 的状态提交时刻作为 `timestamp_ns`，并在属性中保留 `enter_ktime_ns/duration_ns`，防止多线程交错调用按进入时刻错误重放；
- 行为：`event_type/object/attributes`；
- 质量：`source/coverage_complete`。

未知事件类型、非法整数、重复事件编号和损坏 JSONL 都显式进入问题列表。eBPF 的进入时刻、提交时刻和耗时必须满足 `duration_ns = ktime_ns - enter_ktime_ns`；字段缺失的旧事件仍可读取，但覆盖显式降级，时间不守恒则拒绝。`collector_status` 报告 ring 丢失时，整个运行不可能得到安全 `PASS`。

## 3. 身份与跨层关联

Agent 包装器在同一 PID 执行目标前写入真实注册事件。`IdentityIndex` 以 PID 注册为强身份，fork 后通过进程血缘继承；显式事件身份与注册身份冲突时标记歧义。启动包装器导入阶段的内核事件通过同一运行中的注册预读归属，不使用进程名猜测。

第三方 Agent 可以通过 `agent-semantic-import` 接入已有 JSONL，而不需要导入项目 SDK。字段映射固定为 `tracechain-semantic-mapping-1.0`：事件类型、嵌套字段路径、时间单位和时钟域都必须显式声明。墙钟记录利用 `agent-manifest.json` 的起始双时钟转换到单调域；Prompt/Response 默认只持久化 SHA-256、字节数和零长度预览。外部日志不能导入 `agent_register`，只有同目录中由进程内注册或 PID+`/proc` 身份校验建立的 Agent 才能完整归因。缺少可信注册时默认拒绝；排障时显式允许导入也会把事件标为不完整，最终不能得到安全 `PASS`。输入和映射摘要写入回执，同一输入摘要拒绝重复导入。

告警触发后，因果压缩器只从同一 Agent、时间不晚于触发事件的历史中选取最近 Prompt、最近工具调用、当前 PID 的祖先进程 fork/exec 与触发事件。每条链最多 12 个事件，因此长时间运行不会让单条解释无限增长；完整原始历史仍在 JSONL/trace 日志中。

## 4. 异常算法

- 单事件策略：成功 syscall 才进入 Shell、保护资源、工作区与网络规则；失败调用不误报。
- 逻辑循环：必须同时满足同一 Prompt digest 达到阈值和同一 Agent 的文件/网络活动达到阈值。
- 资源竞争：规范化路径相同、Agent 不同、写事件间隔不超过策略窗口。
- FD 传播：成熟 FD 状态机重建 open instance、别名、CLOEXEC、fork/CLONE_FILES、SCM_RIGHTS 与 exec 边界，转换为 `fd_exposure` 事件进入统一因果图。

## 5. 采集后端

`agent` profile 使用 exec/fork/open/unlink/connect 及 FD 状态调用。eBPF 程序只追踪加载器启动的根 TGID 和 sched fork 发现的后代；ring buffer 事件在用户态加入全局 sequence。连接事件读取 sockaddr 的地址与网络序端口。显式请求 eBPF 时，能力不足会失败；`auto` 只在目标尚未启动时安全回退，避免一次任务被执行两次。

OpenSSL 语义桥使用独立的成对 uprobe/uretprobe 观察 `SSL_write/read` 与 `_ex`。它不做全机监听，只接受显式 PID 列表；内核单事件最多读取 512 B，用户态默认不保留明文预览，显式预览上限为 128 B，默认总事件预算为 10000，并计算捕获前缀 SHA-256。预算耗尽会停止持久化并把统计标成不完整。`tls_adapter.py` 只在预览命中明确 LLM HTTP/JSON 标记时生成 Prompt/Response，其他内容保持为普通 TLS 网络事件；标记可在相同 PID、SSL 指针和方向内跨最多 8 个片段、512 字符重组，不会因旧窗口残留重复命中。重组状态最多保留 1024 条流，LRU 淘汰会产生覆盖问题而不是静默漏报。截断、坏摘要、无预览或无法分类同样会输出问题或降低覆盖。当前只适配 OpenSSL ABI；BoringSSL/Go TLS、完整 HTTP/2 帧解析和生产级消息重组仍是明确限制。

产品命令 `agent-tls-observe` 不按进程名猜 Agent。操作者必须提供策略内的 `Agent=PID`；控制面读取 `/proc/PID/stat` 启动时钟、`exe` 和命令行 SHA-256，拒绝重复 Agent、一 PID 多身份、进程已经消失和已有 TLS 证据覆盖。绑定事件明确标记 `operator_declared_pid`，其信任强度低于 Agent 进程内自注册，但可由 PID 与启动时钟审计。TLS 生命周期或统计失败会进入 `load_run_events` 的覆盖问题，即使同目录已有完整系统调用日志也不能静默退化成安全通过。TLS-only 必须显式选择，且因缺少系统层证据保持 `INCONCLUSIVE`。

`agent-atomic-run` 解决手工附加可能遗漏首个 Prompt 的竞态。CO-RE 加载器在 BPF 已附加并注册 TGID 后让 fork 子进程停在 exec 前，写出 `TARGET_HELD`；控制面把该 PID 交给 TLS 加载器，只有收到可校验的 `ATTACHED` 生命周期后才向继承的匿名管道写入单字节 `R`。EOF、错误令牌、TLS 提前退出或超时都会让仍停止的目标被清理，`target_released=false`。目标释放后任一采集层失败则为 `FAILED_CLOSED_POST_RELEASE`，禁止自动重跑。进程内 launcher 注册统一标记为 `in_process_registration`，与运维声明 PID 的 `operator_declared_pid` 分开审计。

当前环境限制：Linux 6.6 WSL2 有 BTF，但 `kernel.unprivileged_bpf_disabled=2` 且会话无 CAP_BPF/CAP_PERFMON/CAP_SYS_ADMIN，所以没有运行附加证据。

## 6. 数据与展示

权威结果是运行目录中的 `agent-result.json`、`agent-report.html`、语义 JSONL 与原始采集日志。SQLite 只索引摘要，可删除重建。Web 接口对告警、证据和拓扑做有界投影；前端展示真实 Agent 列表、采集后端、覆盖率和可切换的告警因果走廊。

## 7. 安全边界

示例仅使用 `/tmp/tracechain-agent-lab` 中的虚构凭据与本地环回 Socket。Web 只允许白名单场景，不接受任意命令。项目不自动 sudo、不改 sysctl、不关闭安全机制，也不会为了通过门禁伪造 eBPF 数据。

