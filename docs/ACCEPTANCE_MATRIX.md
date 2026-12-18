# TraceChain-Agent / TraceChain-FD 验收矩阵

## proj32 多智能体异常监测矩阵

| 编号 | 场景 | 期望行为 | 当前证据 |
|---|---|---|---|
| A01 | 正常 coder/reviewer 协作 | 多 Agent 可归属；允许文件和网络不误报；PASS | WSL `agent-proj32-validation-final` |
| A02 | 非预期 Shell | 回溯到 coder Prompt/Tool/PID/TID/exec；`AGENT_SHELL_DENIED` | 真实 strace 集成 |
| A03 | 两类敏感文件越权 | 分别识别实际路径与资源 ID；不因同一父进程授权而放行 coder | 真实 strace 集成 |
| A04 | 工作区外删除 | 只在成功 unlink 后告警；输出目标和工作区 | 真实 strace 集成 |
| A05 | 未授权网络端点 | 解析真实 IP/端口；失败 connect 不误报；`AGENT_NETWORK_DENIED` | 真实 strace 集成与适配器单测 |
| A06 | Prompt 逻辑循环 | 重复 Prompt 与文件/网络 churn 均过阈值才告警 | 真实 strace 集成与单测 |
| A07 | 多 Agent 并发写 | 不同 Agent 在窗口内修改同一路径时归因双方 | 真实 strace 集成与单测 |
| A08 | 敏感 FD 跨 exec | FD 状态机识别复制别名保留，并进入同一 Agent 因果链 | 真实 strace + FD 双引擎 |
| A09 | 采集丢失或身份缺口 | 无告警时仍为 INCONCLUSIVE，不得默认 PASS | 单元测试 |
| A10 | eBPF 进程/文件/网络采集 | 对象和加载器构建；有权限 Linux 中 lost=0 并与 strace 语义等价 | `runs/proj32-monotonic-final-20261122/equivalence/summary.json` 为 PASS；一次性 Docker/WSL2 内核真实运行。普通无权限 WSL 会话仍可能失败闭锁 |
| A11 | HTTPS 明文 uprobe | 对显式 PID 范围内 OpenSSL 明文进行有界采集；稳定进程身份绑定，默认零预览、SHA-256 摘要，严格协议标记后才提升为 Prompt/Response；拆分标记按 PID/SSL/方向有界重组，容量或运行失败必须污染整体覆盖 | 对象/加载器与 `agent-tls-observe` 已接入；单片段/拆分/隔离/淘汰测试通过，本地 TLS 功能通过，真实 CLI 为 `FAILED_CLOSED/3`、TLS-only 分析为 `INCONCLUSIVE/11`；特权加载/关联仍未通过 |
| A12 | eBPF 开销门禁 | 配对中位性能损耗 ≤5%，ring 丢失 0 | `runs/proj32-monotonic-final-20261122/performance_matrix/summary.json` 同轮 PASS；但目标运行开销 95% 区间跨越 5%，随后 `runs/proj32-single-load-final-20261122/` 的中位数 5.819% 使整轮 FAIL，不能宣称稳定低于 5% |
| A13 | 三方检测对比 | 统一真值报告准确率、误报率、漏报率和覆盖率 | 8 个真实 Linux 场景报告已生成 |
| A14 | Web 因果展示 | 真实索引、Agent 列表、覆盖率、告警切换和最多 12 节点因果走廊 | Web/SQLite 回归通过 |
| A15 | 双探针原子启动 | 系统调用 eBPF 先附加并持有未 exec 目标；TLS uprobe `ATTACHED` 后才能经匿名管道释放；任一失败不得执行或重跑目标 | `runs/proj32-monotonic-final-20261122/atomic/summary.json` 的成功分支 PASS；无权限环境失败闭锁另有证据 |
| A16 | 双探针真实端到端验收 | 启动无害回环 TLS Agent；真实系统调用 eBPF 与 OpenSSL uprobe 同时附加后原子释放；Prompt/Response、两侧零丢失、完整覆盖、业务结果和单次执行全部通过 | `runs/proj32-monotonic-final-20261122/atomic/summary.json` 为 PASS；结果只适用于该受控 OpenSSL 工作负载 |
| A17 | eBPF/strace 多智能体语义等价 | normal/all 同一真实工作负载分别采集；决策、稳定告警对象、Agent 数、覆盖及功能一致；eBPF 生命周期完整且零丢失 | `runs/proj32-monotonic-final-20261122/equivalence/summary.json` 为 PASS；该结果属于对应源码和运行环境 |
| A18 | 第三方 Agent JSONL 语义桥 | 不依赖项目 SDK；版本化字段映射、墙钟/单调钟对齐、Prompt/Response 摘要化、重复导入拒绝；外部日志不得伪造进程注册 | `runs/agent-semantic-bridge-final/summary.json`：真实 WSL 9/9，通过 4 条语义事件、Prompt/Tool/exec 因果链、功能保持、完整覆盖与原文零持久化；无可信注册默认拒绝，显式降级为 INCONCLUSIVE |
| A19 | 多 WSL 发行版确定性选择 | Windows Web 枚举非 Docker 发行版，验证项目挂载、Python/GCC/strace/模块后才启动白名单任务；支持显式固定，命令记录实际发行版 | `runs/wsl-runtime-selection-final/summary.json`：发现多个发行版，能力选择与真实 normal Agent strace 任务 8/8 通过；错误固定值单测失败关闭 |
| A20 | 可选监控策略 | 专家模式可选择检测器与单 Agent 授权，本轮独立保存策略快照 | `frontend/app.js` 向 `/api/tasks` 提交策略；`runs/judge-web-8770/online-tasks/e1329b243306449fbe7de0b09d60314f/agent-policy.json` 与 SHA-256 存档；自定义策略不套用默认场景准确率 |
| A21 | 内核采集过程展示 | 阶段、实际后端、Agent 身份、四类事件通道和告警由同轮任务更新 | `frontend/js/features/kernel-cockpit.js`；`runs/judge-web-8770/online-tasks/e1329b243306449fbe7de0b09d60314f/summary.json` 为 eBPF、945 事件、4 Agent、8 告警、六项检查通过；用户截图为展示证据，未替代独立视觉验收 |
| A22 | 多 Agent 异常归因图与启动入口 | 画出 Agent → PID → 告警，点击告警聚焦；一键脚本核对页面版本 | `frontend/js/features/live-graph.js`、`tools/judge_ui_contract.ps1`；真实任务 API 渲染断言通过，8766/8770 页面版本与服务顺序检查通过 |

### 12.2 核心场景矩阵

以下全部为产品验收用例设计。U 表示单元或构造事件测试，I 表示真实采集集成测试，E 表示端到端验证。一个用例可以同时属于多个层次。

| 编号 | 场景 | 期望行为 | 层次 |
|---|---|---|---|
| T01 | 无保护打开后 fork+exec | 目标边界存在禁止入口；保留传播证据 | I/E |
| T02 | O_CLOEXEC 打开，不复制 | 成功 exec 后该入口不保留 | I/E |
| T03 | 原入口受保护，普通 dup 出别名 | 别名残留；解释部分修复失败 | I/E |
| T04 | 对复制入口设置 FD_CLOEXEC | 目标入口消失，正常输出保留 | I/E |
| T05 | 使用 dup3(O_CLOEXEC) | 新入口也在成功 exec 关闭 | I/E |
| T06 | 使用 F_DUPFD_CLOEXEC | 同上；按返回 FD 建立关系 | I/E |
| T07 | 使用 F_DUPFD，最小编号已占用 | 采用实际返回编号，正确发现残留 | U/I |
| T08 | dup2(fd,fd) | 不改变原 CLOEXEC | U/I |
| T09 | dup3(fd,fd,flags) | 失败且状态不变 | U/I |
| T10 | dup2 源无效、目标有效 | 失败后保留目标原映射 | U/I |
| T11 | dup2 成功替换已占目标 | 旧目标被替换，新来源正确 | U/I |
| T12 | FD 关闭后编号复用 | 后续事件不串到旧资源 | U/I |
| T13 | fork 后父关闭原 FD | 子进程入口仍可保留 | I/E |
| T14 | fork 后仅父设置 CLOEXEC | 不替子进程修改标志 | U/I |
| T15 | execve 失败 | 不更新映像、不清 CLOEXEC；无成功边界 | U/I |
| T16 | F_SETFD 设为 0 | 原保护被清除，并能解释来源 | U/I |
| T17 | 同一文件独立打开两次，仅保护一个 | 两实例分别处理，未保护实例仍可暴露 | I/E |
| T18 | 正常日志资源被显式允许传递 | 不误报为敏感资源违反策略 | I/E |
| T19 | 敏感文件被 dup2 到 0/1/2 | 不因 FD 编号自动允许 | U/I |
| T20 | 辅助程序成功 exec 后立即关闭敏感 FD | 保留此前边界暴露，不以最终关闭消除 | I/E |
| T21 | 敏感入口均关闭但正常 stdout 也关闭 | 无该类残留，但功能失败，不能修复通过 | I/E |
| T22 | 分拆 unfinished/resumed，含复杂字符串 | 合并正确，原始位置可追溯 | U/I |
| T23 | 子事件早于父创建返回记录 | 用创建关系和快照恢复，而非时间硬排 | U/I |
| T24 | PID/FD 编号在不同运行或代次复用 | 实例不合并 | U |
| T25 | 成功使用 CLONE_FILES/线程共享表 | 不支持提示；不能完整通过 | U/I |
| T26 | 成功使用暂不支持的 close_range/execveat | 降级，不静默丢弃状态影响 | U |
| T27 | 关键日志截断或 resumed 缺失 | INCONCLUSIVE，并指明缺口 | U/E |
| T28 | manifest 摘要不符/重复事件 ID | 拒绝或显式不完整，不能当作正常日志 | U/E |
| T29 | 不曾执行目标辅助程序或 truth 缺失 | NOT_APPLICABLE 或验证不足，不通过 | E |
| T30 | 不同策略、输入或辅助程序版本被强行比较 | 拒绝比较或 INCONCLUSIVE | E |
| T31 | 先发现明确暴露，之后其他分支缺日志 | 保留已知暴露并标明覆盖不足 | U/E |
| T32 | 原始字符串含 HTML/脚本标记 | 报告按文本转义，不执行 | U/E |
| T33 | 分析器无法访问 truth/expected | 检测结果不变，证明非读取答案 | U/E |
| T34 | 普通 helper 重新按路径打开敏感文件 | 与继承问题区分；不将修复称为整体访问隔离 | I |
| T35 | 支持范围内同输入反复重放 | 规范化结论相同、无随机判断 | U/E |
| T36 | 保护文件未创建/打开失败却尝试验证修复 | 资源前提失败，不能以无入口判通过 | I/E |

### 12.3 发布门槛

所有 P0 功能、语义契约与对应 U 测试必须通过；至少完成 T01—T06、T12—T13、T17—T21、T29、T33、T36 的真实端到端或集成运行。剩余标为 I 的用例需完成真实采集后才能在兼容清单声明支持；不能只靠构造事件声称真实集成覆盖。

若某项 P0 语义只有 U 通过，发布状态必须写“P0 未完成”，并在运行支持列表中限制该操作。T01—T04 与 T21 组成现场必须可演示的核心链路。所有失败与跳过都要保留，禁止删除失败样例以提高通过率。

确定性：相同固定日志、策略和分析器版本，排除生成时间与临时路径后，结果摘要相同。可追溯性：所有 VIOLATION 都有有效事件引用与边界；不存在越界或缺失的原始行跳转。

### 当前执行状态（2026-10-21）

T01—T23、T25—T36 已在 WSL2 上完成真实 strace 集成或端到端运行；T24 已完成其要求的构造事件验证。由此，36 项矩阵中定义的预期行为均有对应自动化覆盖。项目在原始最低要求上进一步实现了 close_range 状态更新、CLONE_FILES 共享表，以及 execveat 的绝对路径、AT_EMPTY_PATH、目录 FD 相对路径和 AT_FDCWD 相对路径恢复；无法取得可信目录来源的 execveat 仍按 T26 降级。详细命令和证据目录见 `DEVELOPMENT_STATUS.md` 与 `EXPERIMENT_RESULTS.md`。

### 比赛增强验收（2026-10-24）

| 编号 | 增强场景 | 验收结果 | 证据 |
|---|---|---|---|
| C01 | 从真实别名暴露生成修复方案 | 计划覆盖全部 finding、残留 FD 和同源 open_id；未知原因不宣称覆盖 | `runs/remediation-validation-真实闭环/remediation.json` |
| C02 | 完整修复联合回归 | 策略 PASS、零发现、目标与资源前提成立、功能正常、证据完整 | `validation.json`，10/10 检查通过 |
| C03 | 过度修复反例 | 无敏感 FD 暴露但正常功能损坏，必须拒绝修复通过 | `run-overclosed-*` 与 `comparison.html` |
| C04 | 真实工程命令接入 | CLI 在指定工作目录真实采集用户命令；记录退出码且无独立 oracle 时不误判修复通过 | `runs/project-ingestion-real/run-project-20261023T175753Z-5273b694/` |
| C05 | SourceLens 源码因果定位 | 关键事件关联真实 strace 栈；4/4 有工程帧，2/4 精确到行；无行号帧不计为精确覆盖 | Web 任务 `332380049170418e90e0fa8f79831c6a` 与 `result.json` |
| C06 | 默认拒绝策略矩阵 | 资源×目标组合完整展开；显式允许项不再生成拒绝规则；生成后通过正式策略校验 | `runs/policy-forge-evidence/preview.json` |
| C07 | 严格 CI 门禁 | 完整修复退出 0，真实暴露退出 10，证据不完整退出 11，过度修复因功能损坏退出 12 | `runs/ci-gate-evidence/strict-*` |
| C08 | 历史债务基线门禁 | 相同稳定指纹与数量通过；新增类型或数量增长退出 10；PID/FD 不进入指纹 | `tests/test_policy_gate.py` 与 `baseline-unchanged/gate.json` |
| C09 | SARIF 源码告警 | 输出 SARIF 2.1.0；真实违规告警关联 SourceLens 的 `fd_demo.c:213` | `runs/ci-gate-evidence/source-lens-strict/tracechain-fd.sarif` |
| C10 | TraceBudget 聚焦采集契约 | `fd-state-v1` 与分析器共享 19 类系统调用集合（含 `unshare`）；全量模式不设置过滤器；运行元数据记录配置、模型、实际后端和回退原因 | `tests/test_collector_budget.py` 与运行 `manifest.json` |
| C11 | 全量/聚焦语义等价 | `partial` 与 `fixed_fcntl` 各三组真实对照，策略、覆盖、根因、功能和修复状态 6/6 等价 | `runs/collector-budget-final/summary.json` |
| C12 | 后端协商失败关闭 | `auto` 在 eBPF 不可用时明确回退 strace；显式 eBPF 请求拒绝运行；不得把 BTF 存在冒充后端完成 | `collector_capabilities()`、`tests/test_collector_budget.py` |
| C13 | 采集预算可视化 | Web 白名单任务真实执行基准；前端从任务结果展示日志体积、采集耗时、缩减率、语义等价率和后端回退状态，不使用演示常量 | `runs/collector-budget-final/report.html` 与 Web TraceBudget 驾驶舱 |
| C14 | GuardRail 策略拒绝对编译 | 只编译 successful_exec deny 单元；显式 allow 不受动作影响；目标摘要或资源身份无效时拒绝配置 | `tests/test_guardrail.py`、`guard_policy_scope()` |
| C15 | 审计/执行同程序双轨 | 同一未修复二进制 audit 为 VIOLATION 且不改状态；enforce 真实产生 F_SETFD 后为 PASS | `runs/guardrail-final/summary.json` 与两组 raw strace |
| C16 | 别名感知主动收敛 | inode 匹配 2 个同源入口；保留 1 个既有 CLOEXEC，真实修改 1 个 dup 别名；目标观察暴露为 0 | 执行轨 `guard-audit.jsonl`、`truth.json` |
| C17 | 安全与功能联合验证 | 执行轨策略 PASS、独立观察 0、stdout/退出码正常；90/90 重复样本符合各模式预期 | `runs/guardrail-final/summary.json` 的 checks/samples |
| C18 | 严格失败闭锁 | 资源身份在边界前丢失时记录 resource_unresolved 与 boundary_blocked，目标 exec 不发生，探针退出 77 | `fail-closed-*/probe.json`、JSONL 与 full strace |
| C19 | GuardRail Web 可视化 | Web 只运行预设双轨实验；前端从任务 summary 展示两轨结论、动作数、安全/功能和失败闭锁，不使用默认通过值 | `tests/test_webapp.py` 与 GuardRail 主动防护舱 |
| C20 | 多线程执行边界私有快照 | 工作线程持续 `dup/close` 时，审计轨真实暴露；执行轨先 `unshare(CLONE_FILES)`，重复运行目标观察始终为零且功能正常 | `runs/guardrail-concurrency-final/summary.json` |
| C21 | CLONE_FILES 共享者隔离 | 共享 FD 表父进程并发修改时，子任务执行边界完成内核私有化，之后的旧表变更不能重新污染目标快照 | `clone_files-enforce-*` 的 raw strace、JSONL 与 truth |
| C22 | 全局时间线重放 | 创建依赖先建立，再按时间戳交错重放父子事件；父进程后续关闭不得被错误提前到子进程 exec 之前 | `tests/test_analyzer.py` 的 CLONE_FILES 时序回归 |
| C23 | 并发主动防护 Web 任务 | Web 只接受白名单 `concurrency_atomicity`，任务结果真实回填审计/执行、安全、功能、快照和证据路径 | `tests/test_webapp.py` 与在线任务目录 |
| C24 | CO-RE eBPF真实后端 | 两套BPF对象与libbpf加载器必须真实编译；无工作负载探针先验证load/attach，正式采集以生命周期保证只在目标未启动时回退，释放后失败不得重跑；进程/线程必须按TGID引用计数跟踪，非主线程exec与PID复用不得错归因；事件必须按sys_exit状态提交时刻重放并保留进入时刻/耗时，三者不守恒必须拒绝、旧格式必须降级；pending事件不得静默淘汰，`SCM_RIGHTS` 截断/超界必须失败闭锁；有权限Linux中三组strace/eBPF签名等价，ring丢失/未配对/路径与参数错误/Map失败/跟踪失败均为0，且进入=发出+丢失、发出=消费 | `tests/run_ebpf_kernel_validation.py`、`tests/test_collector_budget.py` 与 `tests/test_ebpf.py`；对象/骨架/加载器重建和双环境契约回归通过，当前运行证据为 `COMPILED_RUNTIME_BLOCKED`，不得标PASS |
| C25 | BPF LSM直接syscall与增量FD索引门禁 | `bprm_check_security` audit允许未修复直接 `SYS_execve` 并记录，enforce返回EACCES并记录；同一资源带 `FD_CLOEXEC` 时必须放行。覆盖完整时审计路径必须为 `incremental_index`；open/dup/close/CLOEXEC/SCM_RIGHTS后资源计数一致。CLONE_FILES/多线程、复杂SCM、io_uring与未建模入口必须撤销快速路径并记录原因，回退扫描不完整时enforce失败闭锁。审计零丢失 | 同一验收脚本及 `prototype/kernel_guard_workload.c`；源码/构建/单元契约已通过，等待启用BPF LSM的特权Linux补做运行分支与性能验收 |
| C26 | 内核索引容量韧性与可解释witness | map写入或子进程注册失败必须计数并撤销快速路径；注册遗漏的目标exec沿最多16层祖先链恢复到扫描。资源计数保留主/备witness，连续关闭两者而仍有别名时必须记录 `witness_lost`，扫描找到真实剩余FD；所有特权验收运行须零map/跟踪失败且观察到退出回收 | clang 18/bpftool/GCC `-Werror`重建通过；`tests/test_ebpf.py`容量审计契约与六种无害负载通过；真实BPF分支等待特权Linux |
| C27 | 内核索引差分模型与故障注入 | 独立FD表oracle对照至少10万次状态变更和1万次exec；map压力、witness丢失、高编号扫描缺口及FD复用定向场景全部通过；假阴性、假阳性、完整索引/oracle不一致均为0；报告必须声明不替代内核运行 | `runs/kernel-index-model-final/summary.json`、中文报告和 `tests/test_kernel_index_model.py` |

