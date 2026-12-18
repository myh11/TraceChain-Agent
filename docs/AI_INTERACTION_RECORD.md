# AI 辅助开发交互记录索引

记录日期：2026-10-20—2026-11-04。

本文件是 AI 辅助开发活动的可审计索引，不冒充完整逐字会话。正式参赛时，团队应把 Codex 会话导出或平台可访问链接、对应源码版本和人工复核记录一并提交，并在设计文档和答辩 PPT 中设置独立章节。

## 工具与模型

- 工具：OpenAI Codex 桌面应用。
- 用途：工程检查、Linux/WSL 编码与调试、测试生成、故障定位、实验脚本、中文文档和前端交互优化。
- 决策责任：参赛团队。AI 输出不作为测试通过或安全结论，所有关键结论必须由源码、真实系统调用证据和独立真值复核。

## 主要交互主题

| 日期范围 | 人类提出的目标 | AI 辅助内容 | 人工/机器复核证据 |
|---|---|---|---|
| 10-20—10-21 | 从原型完善为可运行检测系统 | strace 解析、FD 状态重建、策略判断、中文报告和验收场景 | Windows/WSL 单元测试、真实 Linux 集成、`runs/` 原始日志 |
| 10-21—10-22 | 补齐高风险边界与复杂负载 | CLONE_FILES、execveat、SCM_RIGHTS、多线程、服务启动链 | 41 场景集成、真实 HTTP 服务、独立 `/proc/self/fd` 真值 |
| 10-22—10-23 | 做对比实验与明确指标 | 仅 strace/传统规则/TraceChain-FD，对准确率、误漏报、开销和规模进行汇总 | `docs/EXPERIMENT_RESULTS.md` 与对应 JSON/HTML |
| 10-23—10-24 | 深化因果证明、采集预算和主动防护 | 有界证据窗口、TraceBudget、SourceLens、CI 门禁、GuardRail | 10 万事件、30 分钟、121 进程、双轨防护报告 |
| 10-24—10-26 | 解决多线程和共享 FD 表竞态，比赛化封装 | `unshare(CLONE_FILES)` 私有快照、全局时间线重放、Web 白名单场景、比赛就绪门禁与前端就绪中心 | 120/120 双环境单测、12/12 并发实验、41/41 Linux 集成、在线任务 |
| 10-27 | 增加真实eBPF后端与低绕过面门禁 | CO-RE ring buffer采集、libbpf加载器、BPF LSM `bprm_check_security`、CLOEXEC位图判定、零工作负载探针、三阶段防重复执行回退和Web能力矩阵 | 133/133双环境单测；clang/bpftool/GCC真实构建；两种无工作负载探针返回125并保存阻断证据 |
| 10-27 | 深化BPF LSM为内核驻留敏感FD索引 | 64资源槽位与目标位图、open/dup/close/fcntl/ioctl/SCM_RIGHTS增量同步、覆盖状态撤销、256槽保守回退、索引/扫描审计指标和Web索引卡片 | 135/135双环境单测；clang 18/bpftool/GCC `-Werror`重建通过；新双探针仍返回125并如实保持 `COMPILED_RUNTIME_BLOCKED` |
| 10-28 | 收紧内核验收驱动并打通前端证据分层 | 未知工作负载模式显式拒绝、五类无害FD路径独立自检、内核能力API有界投影和前端“负载自检/内核运行”分层展示 | open/CLOEXEC/高编号FD/外部SCM_RIGHTS/共享FD表均返回0，非法模式返回2；Windows与WSL单测各135/135；比赛技术门禁8/8，内核运行仍为 `COMPILED_RUNTIME_BLOCKED` |
| 10-28 | 深化内核索引容量韧性与因果可解释性 | 主/备witness、map/跟踪失败指标、16层祖先链保守恢复、进程退出回收、witness丢失负载和前端韧性契约 | clang 18/bpftool/GCC `-Werror`真实重建；六种负载均返回0；Windows/WSL各136/136；新guard摘要 `cca52e35…f5b1`，特权运行仍诚实阻断 |
| 10-28 | 增加内核索引确定性模型检验 | 独立FD表oracle、随机状态机、容量故障注入、五项定向反例、中文报告、Web有界投影和比赛第9项技术门禁 | 128,000次变更、12,160次exec对照、假阴性/假阳性/索引不一致均为0；Windows/WSL各140/140；明确不替代BPF运行 |
| 10-29 | 增加受限 OpenSSL uprobe 跨层语义链 | `SSL_write/read` 与 `_ex` 成对探针、`agent-tls-observe` 稳定 PID 身份绑定、512 B 捕获/128 B 预览/总事件预算、SHA-256 摘要、严格 LLM 协议分类、本地 TLS 无害负载和失败闭锁验收 | clang 18/bpftool/GCC `-Werror` 构建与 TLS 功能负载通过；加载因 capability 返回 `Operation not permitted`；真实产品 CLI 为 `FAILED_CLOSED/3`、TLS-only 分析为 `INCONCLUSIVE/11`，不冒充内核运行通过 |
| 10-30 | 强化 TLS 产品接入与分片语义恢复 | 运维声明 PID 的独立归因可信度、动态库路径 JSON 转义、按 PID/SSL/方向的 8 片段/512 字符标记重组、1024 流 LRU 失败闭锁、证据和比赛门禁同步 | Windows/WSL 各 168/168；9 个前端模块语法通过；新加载器 `507bbc91…d855`；真实 WSL Python 绑定为 `operator_declared_pid`，内核权限不足时仍为 `FAILED_CLOSED/INCONCLUSIVE`；比赛技术门禁 11/13 |
| 10-30 | 消除 Agent 启动期双探针附加竞态 | CO-RE `TARGET_HELD`、匿名管道一次性释放令牌、TLS `ATTACHED` 前置门槛、`agent-atomic-run`、释放前/后失败闭锁和前端原子能力展示 | collector `efbfaf99…ecd88` 以 `-Werror` 构建；Windows/WSL 各 172/172；真实 WSL 为 `BLOCKED_PRE_EXEC/3` 且目标未释放；内核验收仍诚实保持 `COMPILED_RUNTIME_BLOCKED`，没有冒充成功附加 |
| 10-30 | 收口 proj32 原子启动发布门禁 | 将 `BLOCKED_PRE_EXEC/target_released=false` 作为独立可审计检查，新增源码与测试进入发布摘要，修正旧版“技术全通过”口径并统一 Web/README 门禁路径 | Windows/WSL 各 172/172；134 项 SHA-256 全一致；proj32 技术门禁 12/14、正式门禁 1/5，总状态 `FAIL`；仅真实 eBPF ≤5% 与 OpenSSL uprobe 运行仍未通过 |
| 10-30 | 增加双探针真实联合验收 | 回环 TLS Agent、系统调用/TLS 双探针、原子释放、Prompt/Response、零丢失、完整覆盖与功能保持合并为一条特权 Linux 硬门禁；失败闭锁不再替代成功分支 | 当前 WSL 为 `BLOCKED_RUNTIME_CAPABILITY/77`，6/6 失败闭锁检查通过、目标未创建；Windows/WSL 各 174/174；136 项 SHA-256 全一致；总门禁收紧为技术 12/15、正式 1/5 |
| 10-30 | 增加 eBPF/strace 语义等价硬门禁 | normal/all 双后端对照、稳定告警对象归一化、覆盖/功能/Agent 数一致、eBPF 零丢失与完整生命周期；无权限时禁止启动两组工作负载 | 当前 WSL 为 `BLOCKED_RUNTIME_CAPABILITY/77`、`workloads_executed=false`；Windows/WSL 各 176/176；138 项 SHA-256 全一致；总门禁收紧为技术 12/16、正式 1/5 |
| 10-30 | 增加 proj32 特权一键总验收 | 内核门禁→跨后端等价→TLS→原子双探针→性能五阶段失败即停，二次校验 schema、摘要和硬指标；不自动提权或改内核 | 当前 WSL 7 项前置通过 3 项，`BLOCKED_PREREQUISITE/77`，阶段数 0；Windows/WSL 各 178/178；140 项 SHA-256 全一致 |
| 10-30 | 加固CO-RE采集器的线程生命周期与完整性 | `CLONE_THREAD`不再把TID误当TGID；Map内自旋锁维护线程引用，最后退出回收防PID复用；处理非主线程exec `old_pid`；connect入参快照、Unix族别校验、Map/跟踪失败计数及用户态二次失败闭锁 | clang 18/bpftool 7.4/GCC `-Werror`重建对象/骨架/加载器；Windows/WSL各180/180；真实load探针仍因capability返回125，全部特权门禁继续诚实阻断 |
| 11-02 | 消除pending淘汰与SCM/消费账本静默缺口 | pending从LRU改为HASH；clone/exec/退出不配对显式计数；sendmsg/recvmsg分阶段快照最多4个cmsg，`MSG_CTRUNC`或超过8 FD失败闭锁；加入进入=发出+丢失、发出=消费守恒，性能/等价/原子验收复用同一严格校验 | collector对象/骨架/加载器 `9d255eaa…3358f`/`53926cae…42f1`/`991af425…f1f5`；Windows/WSL各180/180；当前WSL仍为真实capability阻断，未伪造运行或≤5%PASS |
| 11-03 | 修正多线程系统调用提交顺序并刷新权威证据 | eBPF事件改为以 `sys_exit` 完成时刻作为FD状态提交排序键，保留 `enter_ktime_ns/duration_ns`；统一适配器校验三者守恒、保存延迟证据，并把旧格式或参数读取故障计入覆盖不完整 | collector对象/骨架/加载器 `4903a552…46e7`/`11dfaeeb…9971`/`85165ee0…6ce5`；Windows/WSL各183/183；六种无害工作负载通过；特权总验收仍为 `BLOCKED_PREREQUISITE/77`，目标未释放；技术门禁12/16、正式1/5 |
| 11-04 | 补齐第三方 Agent 通用语义接入 | 新增版本化 JSONL 映射、墙钟到单调钟转换、正文摘要化、重复导入防护与可信 PID/session 注册约束；使用不依赖 TraceChain SDK 的外部 Agent 做真实 WSL 因果验收 | `runs/agent-semantic-bridge-final/summary.json` 9/9 通过；4 条语义事件、Prompt/Tool/exec 因果链、Shell 告警、功能保持、完整覆盖和原文零持久化均通过；首次误用无 strace 发行版的失败证据保留 |
| 11-04 | 修复多 WSL 发行版误选 | Web 后端改为能力探测式发行版选择，兼容 `wsl -l -q` 的 UTF-8/UTF-16LE 输出，排除 Docker 内部发行版，验证项目挂载、Python/GCC/strace/模块并支持显式固定 | 当前主机多发行版探测与真实 normal Agent 任务 8/8 通过；实际命令记录 `-d Ubuntu`，strace 后端、覆盖和功能均通过；无效固定值单测失败关闭 |

## 关键失败与修正

1. 进程共享 robust mutex 方案无法可靠覆盖 raw clone 子任务恢复，未作为通过方案。
2. 共享 FD 表中的 OFD flock 锁描述符会被其他共享者继续持有，无法作为 exec 释放信号，未作为通过方案。
3. 重复使用固定证据目录会混入旧 `trace.log.*`；失败结果保留，相关驱动现拒绝非空输出目录。
4. 旧后端与新后端同时监听 8765 导致请求分流；核对命令行后只终止旧进程，并完成真实 Web 任务复测。
5. 比赛门禁首次直接执行时缺少项目模块路径；脚本改为从自身位置解析项目根目录，不依赖预置 `PYTHONPATH`。

## 需要团队补充的材料

- Codex 会话的完整导出或可访问记录。
- 每次关键变更对应的 Git 提交；当前资料包不是 Git 仓库，不能事后伪造历史。
- 团队成员对 AI 生成或修改代码的审阅人、审阅日期和结论。
- 在最终设计说明书、PPT 和报名系统中同步本索引与 `OPEN_SOURCE_AND_AI_DISCLOSURE.md`。
