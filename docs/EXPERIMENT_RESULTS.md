# 真实实验记录

## 2026-11-27 Web 主线与策略配置补充

本节只记录已留存的两轮受控多 Agent 在线任务及其页面展示，不替代真实 Codex CLI 任务集、跨机器性能测试或浏览器视觉验收。

| 任务 ID | 任务摘要 | 可核对结果 |
|---|---|---|
| `e1329b243306449fbe7de0b09d60314f` | [summary.json](../runs/judge-web-8770/online-tasks/e1329b243306449fbe7de0b09d60314f/summary.json) | `PASS`、`backend=ebpf`、945 个事件、4 个 Agent、8 条告警、六项检查通过 |
| `b26cdfe96c58484eb31a6318b8956050` | [summary.json](../runs/judge-web-8770/online-tasks/b26cdfe96c58484eb31a6318b8956050/summary.json) | `PASS`、`backend=ebpf`、945 个事件、4 个 Agent、8 条告警、六项检查通过 |

这两轮保存了本轮 [策略快照](../runs/judge-web-8770/online-tasks/e1329b243306449fbe7de0b09d60314f/agent-policy.json) 和 `agent-policy.sha256`。网页“专家模式”的检测类别、Agent 授权配置从 `frontend/app.js` 随任务提交到 `/api/tasks`；分析器使用这份策略判定。默认综合场景的六项检查属于该固定场景口径；改变授权或禁用检测器后的运行只证明采集和策略执行，不再沿用默认场景的准确率断言。

上述任务目录中的 `raw/ebpf-events.jsonl` 分别为 501408 与 502353 字节。网页截图所示“原始日志 0 B”是原有 strace 原始文本统计卡的值，**不能解释成 eBPF 没采集到事件**。现有页面没有把该卡统一成双后端字节数，属于展示限制；以原始事件文件和任务摘要核对实际采集。内核观测驾驶舱由本轮阶段与 SSE 事件驱动；后端未确认时显示“待确认”，结束后才以任务摘要中的 `backend` 为准。多 Agent 图通过真实任务 API 绘制 Agent、进程与告警关系；Node 渲染断言验证三类节点都进入 SVG。用户提供的 [驾驶舱截图](images/user-guide/03-cockpit.png)、[归因图截图](images/user-guide/04-graph.png) 与 [告警证据截图](images/user-guide/05-alert-proof.png) 用于解释界面，不充当新的独立采集实验。

Windows 启动脚本现分普通 Web/WSL 与显式 Docker eBPF 两种模式。页面版本门禁在复用服务前比对当前源码和响应，并核对必要接口；这证明打开的是当前页面，**不证明一次新 eBPF 任务成功**。最短点击路径和截图见 [用户操作手册](用户操作手册.md)。

## 2026-10-20—2026-10-26 的 FD 实验

环境：WSL2 Ubuntu 24.04，Linux 6.6.87.2-microsoft-standard-WSL2，Python 3.12.3，GCC 13.3.0，strace 6.8。strace 仅临时解压使用，实验完成后已清理，未安装或更改系统安全设置。

| 受控场景 | 真实策略结论 | 修复验证 | 功能 | 说明 |
|---|---|---|---|---|
| exposed | VIOLATION | FAIL_SECURITY | pass | 未设置执行时关闭，辅助程序继承虚构文件 FD |
| partial | VIOLATION | FAIL_SECURITY | pass | 定位 FD 4，原因为 `DUP_CLEARED_CLOEXEC` |
| fixed_fcntl | PASS | PASS | pass | 为复制别名设置 `FD_CLOEXEC` |
| overclosed | PASS | FAIL_FUNCTION_OR_EVIDENCE | fail | 没有敏感 FD，但辅助程序 stdout 被关闭 |
| protected | PASS | PASS | pass | 打开时使用 `O_CLOEXEC`，未复制 |
| fixed_dup3 | PASS | PASS | pass | `dup3(..., O_CLOEXEC)` 复制 |
| fixed_close | PASS | PASS | pass | 在 fork 前关闭多余别名 |
| fixed_f_dupfd | PASS | PASS | pass | `F_DUPFD_CLOEXEC` 复制 |
| partial_f_dupfd | VIOLATION | FAIL_SECURITY | pass | `F_DUPFD` 产生未保护别名 |
| clear_cloexec | VIOLATION | FAIL_SECURITY | pass | 清除原入口的 `FD_CLOEXEC` |
| reopened | VIOLATION | FAIL_SECURITY | pass | 同一路径独立打开的第二实例未受保护 |
| parent_close | VIOLATION | FAIL_SECURITY | pass | 父进程 fork 后关闭不影响子进程已继承副本 |
| parent_only_cloexec | VIOLATION | FAIL_SECURITY | pass | 父进程 fork 后只给自己的副本设置 CLOEXEC，子进程副本仍暴露 |
| multi_hop | VIOLATION | FAIL_SECURITY | pass | 敏感入口经两层 fork 传播到最终辅助程序 |
| multi_hop_fixed | PASS | PASS | pass | 两层传播前已设置 CLOEXEC，最终 exec 边界无残留 |
| multi_target | VIOLATION | FAIL_SECURITY | pass | 第一个目标角色显式允许继承，第二个目标角色禁止继承；两类记录同时保留 |
| open_failed | NOT_APPLICABLE | INCONCLUSIVE | fail | 虚构保护文件未创建，资源前提失败，不能作为修复通过证据 |
| helper_reopen | PASS | PASS | pass | exec 边界没有继承入口；辅助程序随后按路径重开资源，报告明确提示不代表整体访问隔离 |
| close_range_unshare | PASS | PASS | pass | `CLOSE_RANGE_UNSHARE` 成功关闭敏感入口，辅助程序观察数为 0 |
| scm_rights | VIOLATION | FAIL_SECURITY | pass | 辅助程序真实观察到经 SCM_RIGHTS 接收的 1 个敏感 FD；发送、接收与打开来源已形成证据链 |

自动化真实集成还覆盖：`partial_f_dupfd_busy`（实际返回 FD 大于被占用的最小编号）、`dup2_same`、`dup3_same_fail`、`dup2_invalid_source`、`dup2_replace` 和 `exec_failed`。其中 `exec_failed` 没有成功目标执行边界，因此正确返回 `NOT_APPLICABLE` 与 `INCONCLUSIVE`，不产生“安全通过”结论。

自动化真实集成还验证：关闭后复用 FD 编号、敏感入口复制到标准输出，以及辅助程序在 exec 后立即关闭继承 FD。最后一种情况下，辅助程序的独立 truth 已观察不到该 FD，但分析器仍在成功 exec 边界保留 `VIOLATION`，证明判断时点不依赖辅助程序结束状态。

`allowed` 场景验证策略显式允许某个资源传递时不会误报；单元测试还验证同一资源同时出现在 allow 与 deny 规则时会在策略加载阶段拒绝，避免冲突配置被默认为安全。

父进程单独设置 CLOEXEC 的持久化证据：[runs/run-parent_only_cloexec-20261020T110209Z-e1549b9b/report.html](../runs/run-parent_only_cloexec-20261020T110209Z-e1549b9b/report.html)。该报告的残留原因是 `LIVE_ALIAS_AT_EXEC`，结论为 `VIOLATION`。

两层进程传播对照：[runs/comparison-multi-hop/comparison.html](../runs/comparison-multi-hop/comparison.html)。该对照来自真实 strace 运行，未修复版本为 `VIOLATION/FAIL_SECURITY`，完整修复版本为 `PASS/PASS`。

双目标角色证据：[runs/run-multi_target-20261020T111807Z-5267c1fe/report.html](../runs/run-multi_target-20261020T111807Z-5267c1fe/report.html)。结果中同时存在 1 条允许传播记录和 1 条违规记录，正常功能状态为 `pass`。

资源前提失败证据：[runs/run-open_failed-20261020T112956Z-dd06b046/report.html](../runs/run-open_failed-20261020T112956Z-dd06b046/report.html)。保护文件打开失败后策略结论为 `NOT_APPLICABLE`，修复验证为 `INCONCLUSIVE`，没有把“未观察到入口”误判为安全通过。

路径重新打开证据：[runs/run-helper_reopen-20261020T120408Z-85cc890a/report.html](../runs/run-helper_reopen-20261020T120408Z-85cc890a/report.html)。独立观察确认辅助程序重新打开了 1 个敏感入口，但继承检测无违规；报告以范围说明区分两类安全问题。

真实合并流证据：[runs/run-unfinished_resumed-20261021T030331Z-a2328483/report.html](../runs/run-unfinished_resumed-20261021T030331Z-a2328483/report.html)。原始 `trace.log` 同时含多个 PID 的交错 unfinished/resumed，阻塞读取返回字符串 `A,\"B[]`；解析后覆盖状态完整、无问题记录，并保留敏感入口违规传播链。

子事件先行证据：[runs/run-vfork_order-20261021T030528Z-4335ff93/report.html](../runs/run-vfork_order-20261021T030528Z-4335ff93/report.html)。原始日志第 32 行是父进程 `vfork` unfinished，第 33 行是子进程 `execve`，第 34 行父进程才 resumed；分析器仍从创建关系恢复子 FD 快照并输出 `VIOLATION`。

HTML 路径转义证据：[runs/run-html_path-20261021T030333Z-f2c6611d/report.html](../runs/run-html_path-20261021T030333Z-f2c6611d/report.html)。真实文件名含 `<script>tracechain_marker<script>`，报告中不存在未转义标记，只显示 `&lt;script&gt;` 文本。

共享 FD 表降级证据：[runs/run-clone_files-20261021T032055Z-c81cc837/report.html](../runs/run-clone_files-20261021T032055Z-c81cc837/report.html)。原始日志确认成功执行 `clone(..., CLONE_FILES|SIGCHLD)`；辅助程序正常退出、独立真值观察到 0 个敏感 FD，但分析器仍将覆盖和修复验证标记为 `INCONCLUSIVE`，明确拒绝在未建模共享表时宣称安全。

close_range 对照报告：[runs/comparison-close-range/comparison.html](../runs/comparison-close-range/comparison.html)。真实 `close_range(3, 3, 0)` 关闭敏感入口和 `close_range(3, 3, CLOSE_RANGE_CLOEXEC)` 设置执行时关闭均为 `PASS/PASS`；只关闭原 FD 3、保留 dup 生成的别名 FD 4 时仍为 `VIOLATION/FAIL_SECURITY`，证明范围操作没有错误覆盖同源别名。

`CLOSE_RANGE_UNSHARE` 证据：[runs/run-close_range_unshare-20261021T033418Z-6128ec5a/report.html](../runs/run-close_range_unshare-20261021T033418Z-6128ec5a/report.html)。原始日志包含成功的 `close_range(3, 3, CLOSE_RANGE_UNSHARE)`，策略和功能验证均为 `PASS`。

SCM_RIGHTS 传播证据：[runs/run-scm_rights-20261021T034038Z-cfa009d4/report.html](../runs/run-scm_rights-20261021T034038Z-cfa009d4/report.html)。原始日志明确包含 `sendmsg` 和 `recvmsg` 的 `SCM_RIGHTS` 控制消息；子进程先关闭原继承 FD，再接收新 FD，辅助程序独立真值观察到 1 个可读敏感 FD。分析器通过 Unix socket 两端标识关联发送与接收，证据链包含原始打开、发送、接收和目标 `execve`，最终输出 `VIOLATION/FAIL_SECURITY` 且覆盖完整。

execveat 多形式执行边界证据：已有 [AT_EMPTY_PATH 报告](../runs/run-execveat-20261022T093920Z-4f98e2b7/report.html)，本轮新增 [绝对路径报告](../runs/execveat-forms/run-execveat_absolute-20261022T233149Z-e2c99511/report.html)、[目录 FD 相对路径报告](../runs/execveat-forms/run-execveat_relative-20261022T233149Z-a89e984c/report.html) 和 [AT_FDCWD 相对路径报告](../runs/execveat-forms/run-execveat_cwd_relative-20261022T233237Z-12561b43/report.html)。三项新增场景均来自真实内核 `execveat` 与 `strace -yy`：原始参数分别为绝对辅助程序路径、`4</build> + "fd_helper"`、`AT_FDCWD</build> + "fd_helper"`。分析器按 Linux 路径规则恢复到策略中的辅助程序绝对路径，三项均得到唯一执行边界、`VIOLATION/FAIL_SECURITY`、覆盖完整且问题数为 0。缺失目录注释和空路径缺少 `AT_EMPTY_PATH` 的构造测试仍明确输出 `INCONCLUSIVE`。

真实故障注入汇总：[runs/fault-evidence/fault-validation-20261020T120820Z-72edc7f6/summary.json](../runs/fault-evidence/fault-validation-20261020T120820Z-72edc7f6/summary.json)。三项检查全部通过：截断日志和摘要不符均降级为 `INCONCLUSIVE`；已确认违规后再注入截断仍为 `VIOLATION`，并同时报告覆盖不完整。每项均保留原始日志副本、分析结果和中文 HTML 报告，成功基线未被修改。

可靠性端到端汇总：[runs/reliability-evidence/reliability-validation-20261021T025413Z-6674af6c/summary.json](../runs/reliability-evidence/reliability-validation-20261021T025413Z-6674af6c/summary.json)。五项检查全部通过：固定日志连续重放所得 JSON 与 HTML 摘要完全一致；删除副本中的 truth 后策略仍为 `PASS`，但修复验证为 `FAIL_FUNCTION_OR_EVIDENCE`；真实不同输入、真实不同 helper 二进制和不同策略均被比较器准确定位并拒绝混比。

可靠性验收第一次失败的目录 `runs/reliability-evidence/reliability-validation-20261021T025312Z-9038f72a/` 也被保留。失败原因是最初选择的 `-fno-ident` 没有改变当前 GCC/链接器生成的二进制摘要；随后改为显式 ELF build-id 并重新执行全部检查，避免以修改期望值掩盖问题。

当前源码性能实验报告：[runs/performance-evidence/performance-20261022T233613Z-389e558b/performance.html](../runs/performance-evidence/performance-20261022T233613Z-389e558b/performance.html)。同一已编译 `protected` 样例直接运行和 strace 采集各 15 次；直接运行中位数 1.814 ms、P95 2.579 ms，采集中位数 18.333 ms、P95 24.147 ms，中位数额外耗时 16.519 ms、倍率 10.106×，平均原始日志 24782.3 字节。报告内源码 SHA-256 与当前 `fd_demo.c` 一致；该倍率受极短基线程序影响，只能作为本机 WSL2 受控实验结果。

上述持久化单次报告已用新版中文模板离线重放，展示父子进程关系、目标执行边界、传播证据链和对应原始 strace 文件行；核心、F_DUPFD 与两层传播对照报告也已同步重新生成。

核心四场景的可打开汇总：[runs/comparison-core/comparison.html](../runs/comparison-core/comparison.html)。各运行目录保留原始 strace 文本、manifest、策略、独立 truth、JSON 结果和单次报告，可离线审查。

F_DUPFD 对照报告：[runs/comparison-f-dupfd/comparison.html](../runs/comparison-f-dupfd/comparison.html)。它对照普通 `F_DUPFD` 的残留别名与 `F_DUPFD_CLOEXEC` 的完整修复。

本记录只证明以上 41 个正常受控场景、3 个故障注入场景、5 个可靠性场景、3 次复杂负载和一次受控的 15+15 轮性能实验在该环境的真实执行结果；范围外机制与未实现能力见 `DEVELOPMENT_STATUS.md`，不得外推为通用 Linux 程序安全结论。

## 功能挑战赛道：复杂负载

脚本：`tests/run_complex_workload.py --repeat 3 --threads 4 --loops 100`。证据汇总：[runs/advanced-workloads/summary.json](../runs/advanced-workloads/summary.json)。每次服务链都真实创建多层进程树（7 个进程）、4 个 pthread、2 个敏感资源，并进行 1722 个事件和约 632 KB 原始日志；3/3 次策略结论均为 `VIOLATION`，覆盖状态均为 `within_declared_scope`。发送端也使用独立 strace 记录后合并，外部 `SCM_RIGHTS` 发送、接收和敏感资源打开事件均被关联，最终为 `VIOLATION`。

## 检测器对比

证据：[runs/detector-comparison/comparison.html](../runs/detector-comparison/comparison.html) 与 [comparison.json](../runs/detector-comparison/comparison.json)。基于 21 个已有真实 strace 运行和独立 helper truth：仅看 strace 与传统规则的准确率均为 52.38%、误报率 100%、漏报率 0%；TraceChain-FD 准确率 100%、误报率 0%、漏报率 0%。该 truth 定义为辅助程序最终观察到敏感 FD，仅用于本组可复现实验，不替代执行边界证据。

## 自动生成基准

脚本：`tests/run_generated_benchmark.py --count 60 --seed 20261022 --out runs/generated-benchmark`。证据：[benchmark.json](../runs/generated-benchmark/benchmark.json)。60 个可复现场景覆盖原始暴露、CLOEXEC、dup 别名、别名关闭、`F_DUPFD_CLOEXEC` 和清除 CLOEXEC；TraceChain-FD 准确率 100%、误报率 0%、漏报率 0%，中位分析耗时约 0.064 ms，并记录进程 RSS 增量指标。

## 并发压力实验

脚本：`tests/run_concurrency_stress.py --threads 8,16,32 --repeat 2 --loops 100`。证据：[runs/concurrency-stress/summary.json](../runs/concurrency-stress/summary.json)。8、16、32 线程级别均完成 2 次真实 strace 采集，结论和覆盖状态一致率均为 100%；最大规模为 35 个进程、13281 个事件、约 5.1 MB 原始日志、1644.96 ms 分析耗时。事件模型现在保留 strace 时间戳；共享表中检测到不同线程同一时间戳的变更时，结果会记录 `ordering_uncertainty` 并降级为 `INCONCLUSIVE`。该结果证明当前共享 FD 表重放在压力样例上稳定，但不等价于对所有未观测竞态建立形式化证明。

## 10 万事件与时间型长稳验收

10 万事件证据：[runs/scale-100k-v2/summary.json](../runs/scale-100k-v2/summary.json) 与 [acceptance.json](../runs/scale-100k-v2/acceptance.json)。真实 C 工作负载以 32 个 pthread 各执行 800 轮，每轮对两个虚构敏感资源分别执行 `dup` 和 `close`。strace 最终采集 102858 个事件、35 个进程/线程实体和 37985932 字节原始日志；采集耗时 116075.817 ms，离线分析 10445.317 ms，分析峰值 RSS 174676 KB，策略为 `VIOLATION`、覆盖为 `within_declared_scope`、问题数为 0。增量引擎对同一证据生成 305289 字节检查点，创建 4669.733 ms、恢复 439.604 ms，恢复后的历史读取为 0 字节且结论一致。独立验收器将 summary 的 SHA-256 与门槛一并保存，六项检查全部通过。

时间型长稳证据：[runs/soak-60s/summary.json](../runs/soak-60s/summary.json) 与 [acceptance.json](../runs/soak-60s/acceptance.json)。工作负载使用单调时钟运行 60 秒，8 个线程每轮间隔 20 ms，最终得到 53650 个事件、11 个实体和 16640095 字节日志。采集历时 60882.092 ms；分析耗时 4328.005 ms、吞吐约 12396.012 事件/秒、峰值 RSS 96328 KB。事件数、进程数、持续时间、覆盖完整性、无分析问题和检查点一致性六项自动门槛均通过。检查点为 99798 字节，恢复 155.929 ms且零历史重读。

在线 30 分钟长稳证据：[runs/live-soak-30m/summary.json](../runs/live-soak-30m/summary.json) 与 [acceptance.json](../runs/live-soak-30m/live-soak-20261022T145757Z045/acceptance.json)。8 个线程以 100 ms 间隔并发复制和关闭两个虚构敏感资源，按单调时钟真实运行 1802.256 秒，采集 183326 个事件、11 个实体和 56532475 字节原始日志；采集退出码为 0，覆盖完整、问题数为 0，在线与离线均判定 `VIOLATION` 且发现数、事件数一致。九项自动门槛全部通过。627 次检查点写入的中位数为 137.460 ms、P95 为 362.086 ms、最大 962.129 ms；在线轮询中位数 910.124 ms、P95 2175.972 ms。该版本在线采样 RSS 从 24912 KB 增长到最多 231272 KB，增长 206360 KB，证明功能稳定但完整历史事件常驻内存需要优化。

针对上述问题，增量分析器改为只保留活动 FD、待定进程与 SCM 队列仍引用的完整事件；累计事件数单独维护，原始事件始终保存在 `raw/`。优化后真实复测证据：[runs/live-soak-memory-60s/summary.json](../runs/live-soak-memory-60s/summary.json)。相同 8 线程和 100 ms 间隔运行 61.217 秒，采集 20147 个事件；内存中完整证据事件最多 9 个、最终 4 个，在线采样 RSS 仅增长 804 KB。检查点写入 P95 降至 45.347 ms，轮询 P95 为 368.616 ms；覆盖、无问题、检查点和在线/离线一致性等九项门槛全部通过。60 秒结果证明普通 dup/close 历史不再线性常驻；它不能单独替代 30 分钟功能长稳结果。

## 超长 FD 状态链的紧凑因果证明

脚本：`python3 tests/run_causal_proof_benchmark.py --out runs/causal-proof-benchmark-linux`。证据：[summary.json](../runs/causal-proof-benchmark-linux/summary.json) 与 [中文报告](../runs/causal-proof-benchmark-linux/report.html)。确定性负载依次执行 100000 次 `F_SETFD`、100000 次 `ioctl(FIOCLEX/FIONCLEX)`、100000 次 `dup2` 和 100000 次用于维持单活动别名的 `close`，连同打开和 exec 共输入 400002 个事件。WSL2 实测耗时 1.895602 秒、吞吐约 211015.816 事件/秒；活动槽位证据和完整事件索引峰值均为 12，过程 RSS 采样未增长，最终报告保留起源事件、最近状态变化、exec 终点以及准确的 `DUP_CLEARED_CLOEXEC` 原因，并明确标记已压缩省略 299989 个中间事件。十项验收全部通过。

证明窗口固定为 12：起源永久保留，最近状态事件滚动保留，淘汰数量单独累计，最终暴露原因与窗口解耦；检查点恢复测试还验证了压缩计数、窗口和原因码均不会丢失。这个基准直接向增量状态机分批输入事件，用来隔离验证活动因果证明为有界内存，不是伪装成真实 strace 采集；真实内核行为由同轮重新执行并通过的 41 场景集成测试以及 10 万事件、30 分钟真实负载提供互补证据。离线解析器仍载入完整日志，原始 `raw/` 也必须完整保留，因此不宣称整个端到端离线流程使用常量内存。

## 真实内核因果压力与 Web 在线指标

脚本：`python3 tests/run_live_causal_stress.py --loops 1000 --out runs/causal-stress`。它不是合成 JSON 输入：C 程序在 WSL2/Linux 内核真实执行 `F_SETFD`、`FIOCLEX/FIONCLEX`、`dup2`、`close` 与最终 `execve`，strace 原始文本再同时进入增量状态机和完整离线复盘。100 轮烟雾运行产生 464 个事件、158839 字节日志，识别 `VIOLATION/DUP_CLEARED_CLOEXEC`，证明窗口峰值 13（12 个活动事件加输出时的 exec 终点），压缩省略 191 个事件，八项自动门槛全部通过；证据为 [summary.json](../runs/causal-stress-smoke/summary.json)。

Web 白名单任务 `94f745ebb5894e28af9eb18a352f8d8a` 运行 1000 轮，产生 4064 个事件、1 条违规、4 节点/4 边实时因果图，最终 `stream_consistent=1`；离线分析吞吐为 8817.837 事件/秒。在线过程记录的活动窗口峰值为 12/12、压缩省略峰值为 3879、检查点峰值 537771 字节、写入耗时峰值 308.305 ms。最终报告中的省略数为 1991，因为它只计算最终仍存活暴露路径的压缩量；3879 是整个在线过程所有轮询帧观测到的峰值，两者语义不同，不能混用。浏览器以 6 张性能卡展示这些指标，并保持图投影和 DOM 有界。

## 121 进程多资源传播拓扑

脚本：`python3 tests/run_topology_scale.py --depth 4 --fanout 3 --resources 8 --out runs/topology-scale-121`。根进程真实打开 8 个虚构敏感资源，每一代子进程通过 `F_DUPFD` 建立未保护别名并关闭旧槽位，四层树的 81 个叶子进程最终执行目标辅助程序。证据：[summary.json](../runs/topology-scale-121/summary.json)。

最大预设实测准确恢复 121/121 个进程、120/120 条创建边、深度 4、81/81 个执行边界和 648/648 个“资源×边界”暴露；采集 4884 个事件、1688634 字节原始日志，采集耗时 6863.055 ms，分析耗时 1516.122 ms、吞吐 3221.377 事件/秒。检查点为 2578034 字节，创建 1889.663 ms、恢复 1800.310 ms，恢复后历史读取为 0，十项自动门槛全部通过。该结果是当前保存的进程树规模上限证据，不外推为系统理论上限。

Web 任务 `40fc7d98bc3e49ab9055aa16c646191c` 使用 15 进程、3 层、4 资源档，得到 452 个事件、8 个边界和 32 条暴露，在线/复盘一致。浏览器拓扑雷达从 14 条真实父子边绘制 15 个节点；完整 FD 因果投影达到 80 节点上限时显示 100% 投影压力与折叠数量，而不是隐藏裁剪。

## 证据驱动的自动修复闭环

脚本：`python3 tests/run_remediation_validation.py --out runs/remediation-validation-真实闭环`。它连续执行部分修复、`F_SETFD` 完整修复和过度关闭三次真实 strace 采集，再由比较器确认三组策略、目标程序、虚构输入和分析器版本兼容。证据：[summary.json](../runs/remediation-validation-真实闭环/summary.json)、[validation.json](../runs/remediation-validation-真实闭环/validation.json) 与 [中文修复报告](../runs/remediation-validation-真实闭环/remediation.html)。

实测计划从 `DUP_CLEARED_CLOEXEC` 证据生成 1 个 P0 动作，覆盖 1/1 条发现、1 个残留 FD 和 1 个 `open_id`，覆盖率 100%。候选修复为策略 `PASS`、零发现、功能 `pass`、联合修复状态 `PASS`；过度关闭虽然策略为 `PASS`，但功能为 `fail`、联合状态为 `FAIL_FUNCTION_OR_EVIDENCE`，因此被正确拒绝。10 项检查全部通过，总耗时 13265.761 ms。Web 白名单任务 `8ad7630e0b974d8db6b98232d1b7fd62` 产生 255 个真实事件，在线/复盘一致；前端决策舱显示 100% 建议覆盖、安全与功能通过、过度修复识别通过。系统不修改业务源码；未启用或无法解析 SourceLens 时仍只报告系统调用事件位置。

## 真实项目接入与 SourceLens 源码定位

CLI `run` 已用独立于 `demo` 构建流程的工程命令完成真实 WSL 接入。证据目录为 `runs/project-ingestion-real/run-project-20261023T175753Z-5273b694/`：程序实际退出码 0、基础功能检查为 `pass`，策略根据真实日志判定 `VIOLATION`；4/4 个报告关键事件恢复到工程源码帧，其中 2/4 精确到行，精确覆盖率 50%。修复顾问把普通 `dup` 形成的未保护别名定位到 `prototype/fd_demo.c:213`，同时保留 exec 边界 `fd_demo.c:440` 和全部原始栈；没有行号的 open/fork 帧只计为工程帧，不计作精确覆盖。

Web 白名单任务 `332380049170418e90e0fa8f79831c6a` 真实采集 85 个事件、2 个进程和 87239 字节日志，检测到 1 条 `DUP_CLEARED_CLOEXEC` 暴露，在线/复盘一致。SourceLens 返回 `PARTIAL`、21 个保留栈帧、4/4 工程事件、2/4 精确事件和 50% 精确覆盖；前端以 1440×900 与 390×844 视口实拍验证源码驾驶舱无横向溢出。这个结果说明“栈捕获成功”不等于“全部精确到行”，状态和指标刻意分开，避免把符号级线索包装成源码级证明。

## 策略工程与 CI 门禁

PolicyForge 实测把 2 个资源、1 个目标和 1 个显式允许项编译成 2 单元矩阵：1 条拒绝、1 条允许，规范摘要为 `7f7f20ad9f8883baec7e2209608d2c815faacff197879e25a75af171f5d7e43a`。证据为 `runs/policy-forge-evidence/policy.json` 与 `preview.json`，生成结果再次通过正式策略校验器，不是前端临时格式。

GateFlow 使用已有真实运行完成五类验收：完整修复严格门禁为 `PASS/0`；部分修复为 `BLOCK/10`；外部 SCM_RIGHTS 证据不完整运行保守返回 `BLOCK/11`；过度修复虽然安全边界通过，但功能损坏，因此为 `BLOCK/12`；同一部分修复作为已确认基线时为 `PASS/0`。产物位于 `runs/ci-gate-evidence/`。对 SourceLens 真实项目运行再次执行严格门禁，SARIF 生成 1 条告警并定位到 `prototype/fd_demo.c:213`，证明系统调用、源码定位和 CI 代码扫描形成同一条证据链。

Web API 已实测编译策略矩阵并对数据库记录 6253 执行门禁，返回 `BLOCK/10` 与同一源码位置。前端 PolicyForge/GateFlow 在 1440×1000 和 390×844 真实浏览器视口完成编译、矩阵展示和门禁判定；移动端矩阵采用局部滚动，不造成页面横向溢出。

## TraceBudget 全量/聚焦采集对照

脚本：`python3 tests/run_collector_profile_benchmark.py --repeat 3 --out runs/collector-budget-final`。它对未完整修复的 `partial` 和完整修复的 `fixed_fcntl` 各执行三组真实 WSL2 对照；每组分别运行全量 strace 与 `fd-state-v1` 聚焦 strace，再比较策略结论、覆盖状态、发现原因、功能状态和联合修复状态。证据：[summary.json](../runs/collector-budget-final/summary.json) 与 [中文报告](../runs/collector-budget-final/report.html)。

| 指标 | 全量采集 | 聚焦采集 | 结果 |
|---|---:|---:|---:|
| 原始日志中位数 | 29597 B | 8919 B | 缩减 69.866% |
| 采集中位耗时 | 162.249 ms | 114.839 ms | 下降 29.221% |
| 相对直接运行中位倍率 | 6.569× | 4.649× | 直接运行中位数 24.700 ms |
| 声明系统调用数 | 不过滤 | 19 | `fd-state-v1` |
| 语义等价 | 6/6 组 | 6/6 组 | 100% |

六组中 `partial` 始终为 `VIOLATION/FAIL_SECURITY` 且根因为 `DUP_CLEARED_CLOEXEC`，`fixed_fcntl` 始终为 `PASS/PASS`，功能检查均正常。耗时样本存在调度噪声，其中一组聚焦运行慢于对应全量运行，因此只报告中位数，并不宣称每次运行都降低延迟。该实验覆盖本机本轮两个短生命周期 C 样例，不足以证明 Python 服务、容器、长稳和超大并发场景具有相同比例收益；新增 FD 状态语义后还必须扩展共享调用契约并重新执行全量/聚焦等价测试。

## CO-RE eBPF与BPF LSM构建/加载探针

2026-10-27新增 `tests/run_ebpf_kernel_validation.py`。采集BPF对象、LSM BPF对象和两个libbpf加载器已使用Ubuntu官方clang 18、bpftool 7.4与GCC `-Werror`真实构建，加载器SHA-256保存在 `runs/ebpf-kernel-validation-final/summary.json`。

当前WSL内核具有BTF、`CONFIG_BPF_SYSCALL=y`和`CONFIG_BPF_LSM=y`，但运行用户有效capability为0，`kernel.unprivileged_bpf_disabled=2`，启动LSM列表也未包含bpf。采集器与内核门禁均使用不创建子程序的 `--probe`，由libbpf在程序加载阶段得到 `Operation not permitted`；命令数组可在summary中核验，未携带 `/bin/true` 或其他占位工作负载。因此汇总状态为 `COMPILED_RUNTIME_BLOCKED`。同一驱动已独立编译并执行门禁工作负载，open、CLOEXEC、高编号FD、外部SCM_RIGHTS、共享FD表与witness丢失六种路径均返回0，非法模式返回2；这只证明验证程序自身可运行，不等于BPF已附加。本轮补全了 `CLONE_THREAD`的TGID引用计数、非主线程exec的 `old_pid`、退出回收/PID复用、connect入参快照、不淘汰pending HASH、SCM cmsg有界扫描与完整账本；clang 18生成的collector BPF对象SHA-256为 `9d255eaa24071a42514eda62445ca0bbb3ceb0f07f925b42aad41c0c8bf3358f`，CO-RE骨架为 `53926cae3fce13510d697cf1d706375914e09a966f4df298cff21fe16fdd42f1`，GCC `-Werror`加载器为 `991af4250ce5b7c9052279c328c25ae03b23326f0ec85a0660866381b4b2f1f5`，guard加载器仍为 `fe78bb97f98291f6ae96164fe1b9678551ae39f7e3ec5ad010ce4239c786f94c`。这证明源码可构建、工作负载可执行、零工作负载探测和失败关闭真实发生，但不能作为eBPF采集准确率、性能或BPF LSM阻断通过证据。

验收驱动已经定义后续通过条件：`exposed/partial/fixed_fcntl`三组strace/eBPF策略、覆盖、根因、功能签名等价且零丢失；BPF LSM audit对未修复的直接 `SYS_execve`只记录并保持功能，enforce返回EACCES并记录阻断，同一入口设置CLOEXEC后必须成功执行且不被误阻断。内核门禁包含64资源槽位、目标拒绝位图、FD/资源计数索引、主/备witness和覆盖状态机；审计统计 `incremental_index`、`bounded_scan`、map压力、跟踪缺口、祖先链恢复与退出回收。共享FD表、复杂或截断SCM、宽范围close_range、io_uring、未建模ioctl、witness丢失和读取/map失败会撤销快速路径；回退扫描仍不足时审计标为不完整、执行模式失败闭锁。特权验收新增硬条件：七组门禁运行均须零map/跟踪失败、观察到退出回收，witness场景必须以 `witness_lost` 有界扫描找到剩余别名。当前这些分支只有构建、负载自检与单元契约证据，仍需管理员提供启动LSM含bpf且具有BPF加载权限的专用Linux后补做真实运行。

## 内核FD索引确定性模型检验

`python3 tests/run_kernel_index_model_check.py --seeds 64 --steps 2000 --out runs/kernel-index-model-final` 使用独立真实FD表作为穷举oracle，同时维护与BPF数据面同语义的增量索引。64个固定种子共执行128,000次open/dup/close/CLOEXEC/SCM_RIGHTS/覆盖缺口变更和12,160次exec判定；其中3,158次走完整增量索引、9,002次走有界扫描。压力组主动形成36,349次map写入失败、778次witness降级和70次“真实暴露位于扫描上限外”的失败闭锁，最终假阴性0、假阳性0、完整索引与oracle不一致0，五项定向反例全部通过。确定性轨迹SHA-256为 `11309d23355464c48893c85fd30e710f588ae6d6d77cd2e8ceb1017c65221d37`，证据为 `runs/kernel-index-model-final/summary.json` 与 `report.html`。

该实验是算法级差分验证，不执行BPF指令，不证明内核验证器接受、CO-RE字段兼容、真实并发map更新或运行性能；这些结论仍由特权Linux验收负责。

## GuardRail 主动防护双轨实验

脚本：`python3 tests/run_guardrail_validation.py --repeat 30 --out runs/guardrail-final`。它不是把 `fixed_fcntl` 当作另一个业务版本，而是对同一份未修复 `partial` 二进制注入 GuardRail：审计轨只预测动作，执行轨在 helper exec 前按 inode 找到原 FD 与 dup 别名，并由 strace 记录真实 `F_SETFD`。证据：[summary.json](../runs/guardrail-final/summary.json) 与 [中文报告](../runs/guardrail-final/report.html)。

| 指标 | 审计轨 | 执行轨 |
|---|---:|---:|
| 策略结论 | VIOLATION | PASS |
| helper 独立观察敏感 FD | 1 | 0 |
| 匹配入口 | 2 | 2 |
| 实际修改 / 已保护 | 0 / 0 | 1 / 1 |
| 真实状态机事件 | 26 | 30 |
| 功能 stdout 与退出码 | 通过 | 通过 |

执行轨 JSONL 证明 FD 3 已有 `FD_CLOEXEC`，复制别名 FD 4 被设置为 `protected`；原始日志随后出现 `fcntl(4, F_SETFD, FD_CLOEXEC) = 0` 和成功 helper `execve`。独立 helper 通过 `/proc/self/fd + fstat` 观察暴露从 1 变为 0，仍写出 `HELPER_OK`。另一个故障探针先打开再删除资源，使边界身份确认失败；审计记录 `resource_unresolved=1`、`boundary_blocked=1`，目标 exec 未发生，探针按约定退出 77，证明严格模式真实失败闭锁。

direct/audit/enforce 各执行 30 次，按轮次交错以减小阶段性调度偏差，90/90 个样本的功能与安全观察全部符合预期。热路径结果如下；P95 保留 WSL 调度尖峰，不做裁剪：

| 指标 | baseline | audit | enforce |
|---|---:|---:|---:|
| 中位耗时 | 1.819 ms | 2.285 ms | 2.161 ms |
| 绝对 P95 | 2.267 ms | 3.212 ms | 2.825 ms |
| 对同轮 baseline 的配对增量中位数 | — | 0.428 ms | 0.349 ms |
| 配对增量 P95 | — | 1.125 ms | 1.034 ms |

功能双轨的完整 strace、JSONL 和报告保存在 `/mnt/d` 项目目录；性能微基准则在 WSL/Linux 原生 `/tmp` 中重新编译同一源码并运行，避免 Windows DrvFS 调度尖峰冒充算法开销，90 个原始数值仍完整写入 summary。GuardRail 审计热路径使用权限为 0600 的临时 JSONL，进程结束后再归档；在原生存储上 audit/enforce 归档中位数分别为 0.183/0.176 ms，P95 为 0.329/0.272 ms。上述结果是本机 WSL2 原生 Linux 文件系统上的短生命周期 C 样例，不代表所有服务延迟；项目目录位于 DrvFS 时的跨文件系统最终归档可能显著更慢，但不阻塞目标 exec，必须在具体部署中另测。

GuardRail 的结果只适用于可注入 LD_PRELOAD、经包装 libc exec 接口进入的协作式动态链接进程。执行轨命中目标后先调用 `unshare(CLONE_FILES)`，以当前任务的内核私有 FD 表作为净化快照；它不证明静态/setuid、直接 syscall 绕过、exec 后重开或新收取 SCM_RIGHTS 的安全，exec 失败后的私有化也不能回滚。详细边界见 `GUARDRAIL_GUIDE.md`。

### 多线程与 CLONE_FILES 原子快照实验

脚本：`python3 tests/run_guardrail_concurrency.py --repeat 5 --iterations 5000 --out runs/guardrail-concurrency-final`。两类负载都在 exec 同时持续进行真实 `dup/close`：pthread 工作线程共享同一进程 FD 表；另一个负载由 `clone(CLONE_FILES)` 父子共享表，父进程在子进程执行目标时继续修改。审计轨不改变状态，执行轨先内核私有化再净化，独立 helper 用 `/proc/self/fd + fstat` 判断是否仍有敏感入口。

| 指标 | 结果 |
|---|---:|
| 真实运行 | 12（2 条审计轨 + 10 条执行轨） |
| 总事件 / FD 变更事件 | 3297 / 3261 |
| 原始日志 | 1239027 B |
| 两类审计轨观察暴露 | 2/2 |
| 执行轨观察敏感 FD 为零 | 10/10 |
| 执行轨完成 `fd_table_unshared` | 10/10 |
| 功能 stdout、退出码 | 12/12 通过 |

真实证据为 [并发汇总](../runs/guardrail-concurrency-final/summary.json) 与 [中文报告](../runs/guardrail-concurrency-final/report.html)。这证明的是“已命中包装 exec 边界后”的私有快照原子性，不把用户态注入升级为不可绕过的内核强制访问控制。

第一次 32×1000 规模尝试在旧的 120 秒固定采集上限触发超时，失败目录 `runs/scale-100k/` 保留且没有结果文件。另一次相对输出路径烟雾测试揭示 strace `-o` 前缀被相对 cwd 重复拼接的问题，失败目录 `runs/scale-smoke/` 保留。修复后核心采集器统一绝对化运行目录，实验驱动检查采集退出状态，任何超时或空日志都直接失败。

## 真实 Python HTTP 服务与在线分析

脚本：`tests/run_real_service_workload.py`。工作负载不是固定输出的演示程序，而是 supervisor 启动 `ThreadingHTTPServer`，服务进程打开 2 个虚构敏感资源，4 个线程并发执行 FD 复制与关闭，插件子程序再发起真实 `/health` 请求并用 `/proc/self/fd` 形成独立真值。

| 场景 | 策略结论 | 独立观察敏感 FD | 功能 | 进程 | 事件 | 原始日志 | 分析耗时 |
|---|---|---:|---|---:|---:|---:|---:|
| exposed | VIOLATION | 2 | pass | 9 | 9871 | 5089868 B | 289.021 ms |
| partial | VIOLATION | 2 | pass | 9 | 9698 | 5071389 B | 341.836 ms |
| fixed | PASS | 0 | pass | 9 | 9826 | 5076380 B | 298.631 ms |

证据目录位于 `runs/real-service/`。修正相对输出路径后的首次有效服务运行中，独立真值观察到 2 个敏感 FD，但分析器误报 PASS；原始日志证明 CPython 使用 `ioctl(FIONCLEX)` 实现 `os.set_inheritable(fd, True)`。加入 FIOCLEX/FIONCLEX 状态转移和单元回归后，三组策略结论与独立真值一致。失败目录仍保留，未用修改预期掩盖漏报。

Web 在线任务现使用持久化增量状态机。每个原始日志保存读取 offset、半行、unfinished/resumed 配对和事件序号，历史字节不会在每轮重新解析；最近 1 秒事件使用时间戳水位线重排。未修复任务 `18878df60baf4929a251c01e23175481` 在仍处于运行状态、累计 7977 个事件时确认 `VIOLATION`，完成时为 9976 个事件、5207500 字节和 2 条发现，最终 `stream_consistent=1`。完整修复任务 `eecc730bccaf46bc80524ebab28045ff` 运行中没有瞬时违规或提前 PASS，完成时为 10207 个事件、5225451 字节、0 条发现，最终 `PASS/within_declared_scope` 且 `stream_consistent=1`。

第一版增量状态机曾在完整修复场景中因不同 PID 日志的写入可见时间不一致而产生瞬时违规，任务 `b5c88efdfb634d01a1c40f1cd266acfc` 的 `stream_consistent=0` 正确暴露了该问题。加入水位线重排序和确定性跨线程迟到事件回归测试后重新实跑通过，失败任务仍保留。

增量性能证据：[runs/incremental-benchmark/benchmark.json](../runs/incremental-benchmark/benchmark.json)。输入为上述 9976 事件、5207500 字节真实服务日志。完整解析与分析 5 次的中位数为 846.942 ms；同一持久化状态执行 100 次无新增字节轮询的中位数为 2.146 ms，累计重复读取 0 字节，避免全量重放倍率约 394.74×。该对比用于证明空轮询不再重复处理历史日志，不代表新增事件处理吞吐提升同样倍数。

跨后端重启证据来自任务 `0e1134a24df147c9a97c2b9a6a21f41f`。完整修复服务在累计 92 个事件、检查点 95702 字节时强制结束 Web 后端，WSL 采集进程未被重启；新后端从运行目录检查点恢复游标、共享 FD 状态和排序缓冲并继续监视。任务最终完成 9840 个事件、5187620 字节，结论为 `PASS/within_declared_scope`，`recovery_count=1`、`stream_consistent=1`。这证明的是 Web 后端进程级故障恢复，不代表宿主机或 WSL 整体重启后还能恢复已经消失的采集进程。

检查点优化基准：[runs/incremental-benchmark/checkpoint-benchmark.json](../runs/incremental-benchmark/checkpoint-benchmark.json)。在同一 9840 事件真实服务日志上，检查点为 73852 字节，创建 694.992 ms、恢复 25.483 ms，恢复后的首次轮询读取历史字节为 0。初版直接复制全部历史事件曾产生 13037892 字节检查点；该失败指标推动实现活动证据裁剪，最终大小约为原始日志的 1.42%。检查点只按间隔写入脏状态，空轮询不会重复落盘；创建时间是对整个已完成日志一次性建点的上界样例，不能等同于在线每次增量提交耗时。

## 规模、耗时与原始日志指标

复杂负载的单次最大值为 7 个进程、1722 事件、约 632 KB 原始日志、256 ms 分析耗时；3 次服务链的策略/覆盖结论一致，稳定率 100%。当前短样例性能基线（15+15 次）见 [最新性能报告](../runs/performance-evidence/performance-20261022T233613Z-389e558b/performance.html)：直接运行中位数 1.814 ms，strace 采集中位数 18.333 ms，额外 16.519 ms、约 10.106 倍，平均原始日志 24782.3 字节。指标仅适用于 WSL2 和受控无害样例。

## proj32 多智能体跨层异常监测实验

### 正常与综合异常验收

`tests/run_agent_integration.py` 在 WSL2 Linux 中真实启动 Agent 进程、线程、本地 TCP 服务、文件操作和 FD 传播。正常基线包含 orchestrator、coder、reviewer，结论 `PASS`、0 告警；综合场景增加 operator、两个虚构敏感资源和未授权端点，结论 `VIOLATION`，功能退出与证据覆盖均通过。

最新综合证据位于 [验收摘要](../runs/agent-proj32-validation-network-2/summary.json) 与 [验收报告](../runs/agent-proj32-validation-network-2/report.html)。该运行恢复 933 个统一事件、4 个 Agent、8 条告警，稳定原因码覆盖：

- `AGENT_SHELL_DENIED`；
- `AGENT_RESOURCE_DENIED`（两个不同保护资源）；
- `AGENT_DELETE_OUTSIDE_WORKSPACE`；
- `AGENT_NETWORK_DENIED`；
- `AGENT_REPEATED_PROMPT_WITH_SYSTEM_CHURN`；
- `MULTI_AGENT_CONCURRENT_MUTATION`；
- `FIONCLEX_CLEARED`（TraceChain-FD 子引擎给出的继承根因）。

### 三方检测器对比

脚本：`tests/run_agent_detector_comparison.py --backend strace --out runs/agent-detector-comparison-final`。8 个独立场景均执行真实 Linux 采集；基线预测函数只读取事件和规则，不读取场景名决定结果。真值由无害工作负载规范独立给出。

| 方法 | 准确率 | 误报率 | 漏报率 |
|---|---:|---:|---:|
| 仅使用 strace 关键词 | 37.5% | 0% | 71.4% |
| 传统全局规则 | 87.5% | 100% | 0% |
| TraceChain-Agent | 100% | 0% | 0% |

原始 strace 关键词无法识别 Prompt 循环、多 Agent 竞争和 FD 状态链；传统规则虽然命中全部异常，却因为没有 Agent 身份与业务动机，把正常初始化保护资源也判为异常。完整结果见 [comparison.json](../runs/agent-detector-comparison-final/comparison.json) 与 [中文报告](../runs/agent-detector-comparison-final/comparison.html)。100% 只描述这 8 个受控样本，不能外推。

### eBPF ≤5% 性能门禁

`tests/run_agent_ebpf_overhead.py` 已在一次性最小能力容器先做基线/eBPF 预热，再以 AB/BA 交错顺序完成 7 轮真实配对门禁，每个样本重复 3 次 normal 工作负载。配对中位差异 -30.768%，独立中位数比 -26.353%，7/7 完整、7/7 功能保持、丢失事件 0；P95 为 13.538%，一次性加载/附加/销毁成本单独披露，不计入目标运行损耗。证据见 `runs/agent-ebpf-overhead-final/`。负值只能解释为“本轮未观察到超过 5% 的中位损耗”，不能宣称 eBPF 使程序加速；P95 超过 5% 说明 WSL/DrvFS 尾部调度抖动仍需在独立物理 Linux 复核。

### OpenSSL uprobe 受限明文链

新增 `SSL_write`、`SSL_read`、`SSL_write_ex`、`SSL_read_ex` 成对 uprobe/uretprobe，按显式 PID 白名单过滤；单事件捕获上限 512 B，默认明文预览为 0，显式预览最多 128 B，持久化捕获前缀 SHA-256，不保存完整原文。统一事件适配器只有命中 `/v1/chat/completions`、`messages`、`choices` 等严格协议标记时才提升为 Prompt/Response，任意 TLS 健康请求不会伪装成语义事件。协议标记可在同一 PID、SSL 指针和方向内跨最多 8 个片段、512 字符完成重组；单测验证拆分命中不会重复、不同 SSL 流不会串线，超过 1024 条状态发生 LRU 淘汰时会输出覆盖问题。

最小能力一次性容器在 WSL2 Linux 6.6 内核和 OpenSSL 3.6 上真实加载并附加四组探针对；回环 TLS 虚构请求/响应、Prompt/Response 严格标记、零丢失和功能保持全部通过。最终证据 [summary.json](../runs/tls-uprobe-validation-final/summary.json) 与 [报告](../runs/tls-uprobe-validation-final/report.html) 状态为 `PASS`。加载器增加 PID namespace 映射，避免 Docker/WSL 外层 PID 与用户态 PID 不一致导致白名单漏采。

产品 CLI 另以真实 WSL Python 进程执行 `agent-tls-observe`，证据位于 `runs/tls-cli-product-smoke-final/`。控制面写入 1 条带 PID、启动时钟、`/usr/bin/python3.12` 和命令行摘要的外部 Agent 绑定；归因结果明确标为 `operator_declared_pid`，不会与进程内注册混淆。加载器因同一 capability 限制返回 1，CLI 稳定返回 3，观察清单为 `FAILED_CLOSED`。随后 `agent-analyze` 返回 11/`INCONCLUSIVE`，覆盖问题同时包含缺少系统调用层和 TLS uprobe 失败，没有把“绑定成功但内核探针失败”误报成语义观测通过。

### 双探针原子启动屏障

CO-RE 采集加载器包含 exec 前 `TARGET_HELD` 生命周期和匿名管道释放协议，完成时刻排序与完整性加固后加载器 SHA-256 为 `85165ee0…6ce5`。系统调用 JSONL 以 `sys_exit` 状态提交时刻作为 `ktime_ns`，同时保留 `enter_ktime_ns/duration_ns`；统一适配器按完成时刻排序，并把参数读取故障计入单事件覆盖不完整。Python 编排只有在 TLS uprobe 写出 `ATTACHED` 后才发送单字节 `R`；回调抛错、管道 EOF、错误令牌或就绪超时均不释放目标。单元测试用真实匿名管道验证“回调先完成、令牌后发送”和“TLS 失败、目标不释放”两条分支，并拒绝加载器绕过屏障直接进入 `TARGET_RELEASED`。

普通 WSL 用户会话的 `runs/agent-atomic-preexec-final/` 仍保留 `BLOCKED_PRE_EXEC` 失败闭锁证据；在最小能力容器中，成功分支进一步观察到 `TARGET_HELD → TARGET_RELEASED → COMPLETED`、TLS `ATTACHED`、Prompt/Response、两侧零丢失和功能保持。两类证据共同证明“失败不执行、成功只释放一次”。

`tests/run_agent_atomic_acceptance.py` 的成功门槛同时包含系统调用 eBPF、OpenSSL uprobe、exec 前持有/单次释放、Prompt/Response、两侧零丢失、完整分析覆盖、策略 PASS 和客户端/服务端功能保持。当前证据 `runs/agent-atomic-acceptance-final/` 为 `PASS`；工作负载 gate/result 已放入声明工作区，避免验收脚本自身制造越界写误报。

### eBPF/strace 多智能体语义等价门禁

`tests/run_agent_ebpf_equivalence.py` 已真实运行 normal/all 两组 strace 与 eBPF 工作负载，两组稳定告警语义、功能、覆盖和 Agent 数全部等价，eBPF 生命周期 `COMPLETED` 且 `lost_events=0`。竞争告警将参与者规范化为无方向集合，并只在对象同时位于双方工作区时成立，消除了调度先后和越界告警重复导致的不稳定。证据见 `runs/agent-ebpf-equivalence-final/`。

`tests/run_proj32_privileged_acceptance.py` 是比赛 Linux 的特权总入口。默认 `monitoring` 要求 collector/TLS 真实可用，并失败即停地执行等价、TLS、原子双探针和性能四阶段；`full` 才额外要求 BPF LSM。最小能力容器的 monitoring 总验收绑定同一 boot ID、BTF、源码清单和加载器摘要，四阶段全部通过；普通 WSL 用户会话仍会在负载前返回 77。

2026-11-04复核发现旧探测把 `/sys/fs/bpf` 目录存在等同于 bpffs 已挂载，而当前 WSL 中该路径实际没有独立 `bpf` 文件系统挂载。能力探测现验证赛题规定的 Linux Kernel 5.15+、当前实现已验证的 x86-64 ABI、BTF 可读性，并解析 `/proc/self/mountinfo`；只有挂载点和文件系统类型同时匹配才通过。`runs/ebpf-kernel-validation-strict-final/` 记录内核 `6.6.87.2-microsoft-standard-WSL2`、x86-64 与 BTF 通过，但状态仍为 `COMPILED_RUNTIME_BLOCKED/77`；`runs/proj32-privileged-preflight-strict-final/` 为 `BLOCKED_PREREQUISITE/77`、9 项前置检查通过 4 项、阶段数 0。该修复收紧了真实 eBPF 前置门禁，没有把新的环境缺口包装成实现退化。

同日总入口进一步加入运行指纹与阶段连续性守恒：`boot_id`、kernel release、machine、BTF SHA-256、源码清单摘要及三加载器摘要在每阶段重新计算。源码清单不仅计算文件本身摘要，还逐项校验目标文件，清单陈旧时前置检查直接失败。内核阶段可以产生新的构建产物，完成后锁定加载器；其余四阶段若发生重启、BTF变化、源码变化或二进制替换则停止。当前监测主线权威路径 `runs/proj32-monitoring-preflight-current-final/summary.json` 用于绑定最终源码清单；这项机制用于证明四阶段来自同一个真实运行环境，不替代仍未获得的 BPF 权限。

验收入口现区分 `monitoring` 与 `full`：前者对应赛题四项真实监测硬门禁，不要求 BPF LSM；后者额外加入内核主动防护。该调整避免把项目增强能力误设为赛题基础前提，同时两个模式都保留同一运行指纹、失败即停与零伪通过契约。

### 第三方 Agent 通用 JSONL 语义桥

新增 `agent-semantic-import` 和版本化映射 `tracechain-semantic-mapping-1.0`。导入器从任意嵌套 JSONL 提取 Prompt、Response 和工具 span，使用运行清单的墙钟/单调钟起点进行时域转换，默认只持久化正文 SHA-256、字节数和零长度预览。输入与映射摘要写入独立回执，同一输入拒绝重复导入；映射禁止生成 `agent_register`，没有进程内注册或经 `/proc` 校验的 PID 绑定时默认拒绝，显式取证导入也会把覆盖标为不完整。

`tests/run_agent_semantic_bridge_validation.py` 在 Ubuntu-22.04 WSL 中运行 `prototype/external_agent_workload.py`。该样例完全不导入 TraceChain SDK，只写供应商风格 JSONL，并真实执行一次无害 `/bin/sh`。最终 `runs/agent-semantic-bridge-final/summary.json` 的 9 项检查全部通过：真实 strace 采集、业务退出正常、4 条语义事件、导入覆盖完整、Shell 告警、Prompt/Tool/exec 因果链、正文零持久化和最终覆盖完整。第一次误用没有安装 strace 的默认 Ubuntu 发行版返回失败，证据保留在 `runs/agent-semantic-bridge-failed-default-distro-20261104/`，未计入通过结果。

### 多 WSL 发行版能力选择

真实语义桥首次运行暴露了 Windows 多发行版环境中的工程问题：直接调用默认 WSL 可能落入缺少系统 `strace` 的发行版，而另一发行版已经具备完整工具链。Web 后端原先还硬编码 `-d Ubuntu`，在仅安装其他名称发行版的机器上无法启动任务。现在控制面先解析 `wsl.exe -l -q` 的 UTF-8/UTF-16LE 输出，排除 Docker 内部发行版，再以无工作负载探针验证项目挂载、Python、GCC、内置或系统 strace 和项目模块。`TRACECHAIN_WSL_DISTRO` 可以显式固定目标，但无效名称或能力探测失败会在任务创建前拒绝。

`tests/run_wsl_runtime_selection_validation.py` 在当前 Windows 主机发现多个 WSL 发行版，选中通过探测的 `Ubuntu`，并由生成的真实 `wsl.exe -d Ubuntu` 命令运行 normal Agent 场景。`runs/wsl-runtime-selection-final/summary.json` 的 8 项检查全部通过：候选发现、能力探测、命令留痕、真实任务退出码、normal 结论、strace 后端、覆盖完整和功能保持。该能力只解决 Windows 调度确定性，不改变 eBPF 权限门禁。
