# TraceChain-FD 软件架构与核心算法

## 分层架构

```text
受控 C 主程序/辅助程序
        │
TraceBudget 后端协商（auto / strace / CO-RE eBPF）
        │
strace full/focused 或 fd-state-ebpf-v1 focused（19 类调用）
        │
原始 trace.log.<pid> + manifest
        │
解析器（PID、本地顺序、unfinished/resumed、FD 注释、字符串转义）
        │
状态机（进程实例、打开实例、FD 槽位、FD_CLOEXEC）
        │
成功 execve 边界策略判定 ──┐
        │                   ├─ 独立 truth + stdout/退出状态验证
发现、别名覆盖、事件证据 ──┘
        │
JSON 结果、单次中文 HTML、多运行中文对照 HTML
        │
SQLite 可重建运行/任务索引 ── 本地 HTTP API ── 中文 Web 控制台
                                      │
                          增量游标、可恢复检查点与实时因果图
```

Web 层既索引已完成结果，也可启动白名单内的无害 WSL/Linux 采集任务。任务运行时，每个 `trace.log*` 都有独立 byte offset、半行缓冲、unfinished/resumed 状态和事件序号；轮询只读取 offset 之后的新字节。新增事件经过时间戳水位线排序后进入长期存在的进程/FD 状态机，不重复解析历史日志。脏状态每 2 秒以内原子替换运行目录中的 JSON 检查点；检查点使用策略 SHA-256、日志长度和已读尾部指纹防止错误续接，并保持共享 FD 表的对象关系。Web 后端重启时根据 SQLite 中的采集 PID 接管仍存活的任务，恢复游标与分析状态。违规可以提前确认，非违规结论在进程退出前保持 `INCONCLUSIVE`。任务结束后由完整 `result.json` 回填最终结论，并将事件数、发现数和策略结论的一致性写入 `stream_consistent`。数据库删除后可从证据目录重建运行摘要。

前端驾驶舱通过 `/api/runs/<id>` 读取单次运行的有界可视化投影：最多返回 80 条发现、边界或进程关系，160 条被证明引用的关键事件，每条原始文本最多 1600 字符。在线任务另由 `IncrementalAnalyzer.live_graph()` 直接投影当前进程表、活动敏感 FD、打开来源、exec 边界和违规残留边，限制为 80 个节点、120 条边、16 条最近变更；多运行任务的节点 ID 带运行前缀，不会互相碰撞。投影随检查点恢复，并以紧凑 JSON 存入 SQLite，因此后端或浏览器刷新不会退回演示数据。完整 `event_index` 与 raw 日志不会被复制到页面。全局摘要还聚合累计事件、发现、问题和覆盖完整运行数。前端与 API 默认绑定 `127.0.0.1`，不依赖 Node、CDN、账户系统或远程服务。

## 在线增量流水线

1. 文件游标只消费新追加字节；无新增内容的轮询读取量为 0。
2. 不完整文本行和未返回的系统调用跨轮次保留，避免把写入中的日志当作损坏证据。
3. 最近 1 秒事件留在重排序缓冲区，吸收不同 PID 文件写入可见时间不一致；任务结束时排空缓冲区。
4. `IncrementalAnalyzer` 对新增事件执行一次状态转移，并保留打开来源、FD 表、共享表、SCM_RIGHTS 队列和紧凑因果证明。
5. 状态改变后按间隔原子写入检查点；只保存活动 FD 仍引用的紧凑事件窗口、已省略事件计数和最终暴露原因，原始证据继续由 `raw/` 保存，避免复制整份日志。损坏、策略不匹配或日志尾部指纹不匹配的检查点会被改名留证，并从原始日志安全重放。
6. 后端启动时扫描 SQLite 的运行中任务，若采集 PID 仍存在则恢复检查点并继续监视；采集进程已消失且没有有效结果时明确失败。
7. 完成后仍运行权威离线复盘；两条路径不一致会令 `stream_consistent=0`，不会隐藏差异。
8. 每轮状态转移后生成有界实时图；只保存节点属性和最近事件编号，不保存完整原始行，前端红色违规边与后端 finding 来自同一状态。

## 三层状态模型

1. **资源**：策略声明的虚构测试文件，以绝对路径和资源 ID 标识。
2. **打开实例**：每次成功 `open/openat` 创建一个内部 `open_id`；同一路径的两次打开不会合并。
3. **FD 槽位**：`(PID, FD)` 指向打开实例，且独立保存 `FD_CLOEXEC`。`dup` 和 `fork` 共享打开来源，但不共享槽位标志。

## 核心转移

- 成功 `open/openat`：若路径为受保护资源，创建打开实例；从 `O_CLOEXEC` 初始化槽位标志。
- 成功 `dup/dup2`：新槽位引用同一打开实例，且默认清除新槽位的执行时关闭标志。
- 成功 `dup3(..., O_CLOEXEC)` 与 `F_DUPFD_CLOEXEC`：新槽位带执行时关闭标志。
- `F_SETFD`：仅改变当前进程、当前槽位的标志；不会影响同一打开实例的其他别名或 fork 后的子槽位。
- `ioctl(FIOCLEX/FIONCLEX)`：分别设置或清除当前槽位的 `FD_CLOEXEC`；覆盖 CPython `os.set_inheritable()` 的真实 Linux 行为。
- 普通 `fork/clone`：在创建返回点复制父 FD 表；父进程随后关闭或设置标志不会回写子表。
- 成功 `execve`：先删除 `FD_CLOEXEC` 槽位，再在目标辅助程序边界检查剩余受保护资源。失败 `execve` 不改变状态，也不生成边界。

## 判定与降级原则

目标角色、资源和禁止继承规则来自 JSON 策略。检测器不读取场景名称、测试预期或辅助程序 truth 来形成安全结论。`close_range` 的范围关闭、`CLOSE_RANGE_CLOEXEC` 与 `CLOSE_RANGE_UNSHARE` 组合会更新 FD 状态；无法解释的标志仍显式降级。受控进程族内的 `SCM_RIGHTS` 使用 `strace -yy` 给出的 Unix socket 两端标识按消息顺序关联，接收槽位沿用发送槽位的打开实例与证据链；`MSG_CMSG_CLOEXEC` 会设置接收槽位的执行时关闭状态。`CLONE_FILES` 成员引用同一 FD 表。`execveat` 对绝对路径直接标准化；空路径从 `AT_EMPTY_PATH` 的 FD 注释恢复；相对路径与目录 FD 或 `AT_FDCWD` 的 `-yy` 绝对路径注释拼接并按 Linux 路径规则标准化。恢复路径写入目标边界和中文报告。若发送来源在进程族外、端点或控制消息无法解释，`execveat` 相对路径缺少目录注释、目录来源已删除、共享表同时间戳竞态或关键日志缺失，则写入问题并输出 `INCONCLUSIVE`，不会默认安全。

分析结果同时保存 `process_edges`、目标执行边界、允许传播、违规传播以及事件索引。进程创建事件会进入描述符槽位的证据链，因此多层 fork 的报告可以从打开事件逐步回溯到每次继承和最终 exec，而不是只展示最后一个 FD 编号。

## 紧凑因果证明

每个活动 FD 槽位的证明窗口最多保存 12 个事件编号：第一个位置固定为资源打开或传播起源，其余位置保存最近的状态改变。窗口溢出时只淘汰已经被后续状态覆盖的中间事件，同时累计 `evidence_omitted_count`；最终暴露原因独立保存在 `exposure_reason`，因此反复执行 `F_SETFD`、`FIOCLEX/FIONCLEX`、`dup*`、fork 或 `SCM_RIGHTS` 后，原因不会因压缩而丢失。exec 边界作为终点追加到输出证明，不占活动槽位窗口。

该表示的活动证明内存为 `O(活动敏感槽位数 × 12)`，不随同一槽位的历史变更次数线性增长。检查点保存同一窗口、压缩计数和原因码，恢复后继续保持上界。离线与在线结果只索引报告真正引用的关键事件；被省略事件的完整原文仍保存在不可替代的 `raw/trace.log*` 中，HTML 以“已压缩省略 N 个中间事件”明确标记，不会伪装成完整逐事件列表。离线解析器为了全量因果排序仍会载入输入事件，因此这里的有界结论特指活动 FD 因果证明状态和增量事件索引，不宣称整个离线解析过程为常量内存。

多运行比较不使用 PID、FD 编号或临时目录路径作为等价条件。比较器核对资源与角色标识、目标程序 SHA-256、允许/禁止规则、虚构输入摘要和分析器版本；任何一项不同都会拒绝给出修复优劣结论。

别名覆盖原因通过同一 `open_id` 的存活槽位推导。例如原槽位有 `CLOEXEC`、但普通 `dup` 别名在目标 exec 后仍存活，会报告 `DUP_CLEARED_CLOEXEC` 并回链到打开、复制与 exec 事件。

## 真实在线因果压力链路

`complex_workload causal_chain` 在真实 Linux 内核中打开虚构敏感文件，然后按轮次交替执行 `fcntl(F_SETFD)`、`ioctl(FIOCLEX/FIONCLEX)`、`dup2` 和 `close`，最终制造一个未带 CLOEXEC 的同源别名并执行辅助程序。`tests/run_live_causal_stress.py` 负责编译、strace 采集、策略分析、检查点恢复和八项验收，不按场景名称决定检测结论。

在线指标来自增量状态机自身，而不是前端估算检测结果。后端对因果窗口峰值、压缩省略量、检查点大小和写入耗时采用单调峰值合并，避免快速负载结束时最后一帧覆盖过程峰值；事件吞吐使用最终分析结果回填。浏览器只绘制 80 节点/120 边的投影，原始证据和完整审计日志仍落在运行目录。最终摘要由后端在子进程退出后追加到任务日志，因此 WSL 混合编码诊断不会遮蔽权威结论。

## 规模化传播拓扑实验室

`complex_workload topology_tree` 先以 `O_CLOEXEC` 打开多个虚构敏感资源，再按配置生成固定深度与分支数的真实进程树。每个子进程都使用普通 `F_DUPFD` 把父代入口换成未保护别名并关闭旧槽位，叶子进程最终执行同一受策略约束的辅助程序。因此每条发现都必须从资源打开经过多次复制、fork 继承和 exec 边界恢复，不能靠叶子 FD 编号或场景名称推断。

`tests/run_topology_scale.py` 对理论进程数、创建边、最大深度、叶子边界、资源×边界发现矩阵、覆盖状态与检查点恢复执行十项独立验收。Web 仅允许 15、31、121 进程三个预设，C 层另限制深度、分支、资源数与总进程不超过 256，防止误用成任意 fork 压力器。拓扑雷达只根据在线图中的真实 `process` 边布局；普通因果图继续遵守 80 节点/120 边上限，并明确报告折叠量和投影压力。

## 可验证的自动修复顾问

`remediation.py` 只读取分析器输出的原因码、资源、执行边界、残留槽位、同源 `open_id` 与证据编号，不读取场景名或预期答案。它把同一“边界—资源—根因”的发现合并为一个动作，确保建议覆盖全部别名，并为 `dup`、`F_SETFD`、`FIONCLEX`、`SCM_RIGHTS` 和一般存活入口提供 C/Python 最小修复模板。未知原因或不完整覆盖会进入 `BLOCKED_EVIDENCE`，不会输出伪安全结论。

`tests/run_remediation_validation.py` 以三个独立真实运行验证方案：部分修复必须先确认暴露；候选修复必须同时满足策略 PASS、零发现、目标边界到达、资源前提成立、独立功能正常和完整证据；过度修复必须因功能损坏被拒绝。比较器同时核对策略语义、目标程序摘要、输入摘要与分析器版本。顾问不会直接修改任意项目源码；启用 SourceLens 且调试符号解析成功时，建议会附带经证据关联的源码行，否则退回系统调用事件级定位，补丁应用仍需开发者确认。

## 真实项目接入与 SourceLens

`tracechain-fd run` 是面向本地 Linux 工程的受控 CLI 入口：使用者显式提供策略、工作目录、源码根目录和命令，采集器在指定工作目录启动该程序及其后代。Web API 不接受任意命令，仍只运行固定无害场景。运行清单记录命令、实际退出码、工作目录、策略摘要和源码根目录；在没有独立功能 oracle 时，即使程序退出码符合预期也只报告基础功能检查，不把安全 PASS 升格为修复验证 PASS。

启用源码映射时，采集器向 strace 增加 `-k`，解析器忽略栈行以保持系统调用事件流不变，`source_mapper.py` 再按原始文件与行号把有界关键事件关联到紧随其后的用户态栈。每遇到非栈记录即切断当前关联，避免并发日志把无关线程栈错误接到上一事件。解析器用 `readelf` 区分 ET_EXEC 与 PIE/共享对象的地址基址，再调用 `addr2line -f -C` 恢复函数和源码位置；优先选择源码根目录内且有精确行号的帧。

结果分别统计“有栈事件、可解析事件、工程帧事件、精确行号事件”，只在全部关键事件都有精确行时标为 `COMPLETE`。无调试符号、优化内联、剥离 ELF、不可访问模块或直接系统调用会得到 `PARTIAL/UNAVAILABLE`，不会把函数级位置当作精确行。报告和 Web 详情最多投影 80 个事件，原始栈始终保留在 `raw/trace.log*`；因此源码关联增强可解释性，但不改变策略检测结论，也不替代原始系统调用证据。

## PolicyForge 与 GateFlow

`policy_forge.py` 将资源、目标角色和显式允许项编译为笛卡尔访问矩阵。除允许单元外，其余组合自动生成 `deny_inherited_handle` 规则，随后复用分析器的正式策略验证器检查 ID、路径、引用和允许/拒绝冲突。规范 JSON 计算 SHA-256，CLI 可选择读取目标程序并绑定二进制摘要；Web 只处理结构化文本并返回预览，不访问或执行用户提供的路径。

`ci_gate.py` 将一个或多个 `result.json` 聚合为三道门槛：确认暴露、覆盖/证据完整性、正常功能。严格模式阻断全部确认暴露；基线模式使用“规则—资源—目标角色—原因码”稳定指纹，并比较同类出现次数，只阻断新增类型或数量增长。PID、FD、临时目录和事件编号不进入指纹，避免每次运行随机变化；基线本身必须来自人工确认并保留原始证据。

门禁输出 `gate.json` 和 SARIF 2.1.0，退出码 10、11、12 分别表示安全、证据和功能阻断，输入无效使用 2。SARIF 优先读取 SourceLens 精确源码行，没有精确行时保留无位置告警，不伪造源文件。Web GateFlow 只对 SQLite 已索引且路径仍位于 `runs/` 内的结果执行预览；真正影响 CI 进程退出状态的动作只由 CLI 完成。

## TraceBudget 自适应采集预算

`model.py` 中的 `FD_STATE_SYSCALLS` 是采集器、离线分析器与增量状态机共享的版本化语义契约。当前 `fd-state-v1` 包含 19 类调用：文件打开，FD 复制、标志修改、关闭与范围关闭，`SCM_RIGHTS` 发送/接收，四类进程创建，`unshare`，以及 `execve/execveat`。`focused` 配置把该集合编译成 strace 的 `-e trace=...` 过滤器；`full` 不设置系统调用过滤器，作为发现契约漂移和复盘差异的对照基线。每次采集都会把配置、模型版本、请求/实际后端、过滤集合、回退原因、耗时、日志字节数和摘要写入运行元数据，并进入中文报告。

后端协商把“源码已实现”“二进制已构建”和“当前会话可加载”分开处理。CO-RE程序使用一个全局ring buffer采集19类建模调用、fork/exec边界和后代TGID；`CLONE_THREAD`只增加所属TGID的加锁引用计数，最后线程退出才回收跟踪身份，非主线程exec通过tracepoint `old_pid`与进入事件配对。pending调用使用HASH保存而不允许LRU静默淘汰；connect、socket身份和sendmsg控制消息在进入时快照，recvmsg控制消息在返回时有界读取。加载器同时写入规范JSONL、兼容现有解析器的 `trace.log` 及完整性账本。`auto` 只有在BTF、bpffs、二进制和BPF加载权限全部满足，且没有请求full或SourceLens调用栈时才选择eBPF；其余情况记录原因并回退strace。显式eBPF请求在任一前提不满足时失败关闭。ring丢失、未配对事件、路径/参数读取错误、Map写入失败、跟踪不变式破坏或进入/发出/消费账本不守恒都会进入分析问题，用户态会复核计数而非盲信 `complete`。

当前两套CO-RE对象和libbpf加载器已在WSL中经clang 18、bpftool和GCC `-Werror`真实构建；但该WSL有效capability为0、`unprivileged_bpf_disabled=2`且启动LSM列表未包含bpf，因此加载探针被内核拒绝，尚无strace/eBPF语义等价通过结论。`tests/run_ebpf_kernel_validation.py` 只在具有权限的Linux上执行 `exposed/partial/fixed_fcntl` 三组双后端对照；当前保存状态为 `COMPILED_RUNTIME_BLOCKED`。详细数据契约和限制见 `EBPF_AND_KERNEL_GUARD.md`。

后端协商包含无工作负载加载探针：collector与BPF LSM加载器的 `--probe` 只执行BPF open/load/attach，不创建被测子进程。普通真实采集写入 `ATTACHED_NO_TARGET → TARGET_RELEASED → COMPLETED`；原子 Agent 模式增加 `TARGET_HELD`，在系统调用 eBPF 已注册目标、TLS uprobe 也写出 `ATTACHED` 后才经匿名管道释放。只有目标尚未释放时，`auto`才可清理临时输出并回退strace。目标一旦释放执行，任何采集失败都禁止自动重跑，避免带副作用的命令执行两次；加载器超时由独立进程组终止，根任务同时设置父进程死亡信号。

`tests/run_collector_profile_benchmark.py` 对 `partial` 与 `fixed_fcntl` 各重复三次真实采集，逐组比较策略结论、覆盖状态、发现原因、功能状态和联合修复状态，而不是只比较事件数量。最终 6 组全量/聚焦结果语义等价率为 100%；本机本轮日志中位数缩减 69.866%，采集中位耗时下降 29.221%。该结果证明当前两个无害短样例上的契约等价与预算收益，不构成跨语言、长生命周期或任意内核版本的普遍性能保证。

## GuardRail 受控执行边界

GuardRail 在现有“策略—检测—修复—回归”控制面之外增加一个可选数据面。`guard.py` 先复用正式策略验证器，只编译 `successful_exec + deny_inherited_handle` 规则；显式允许单元不会进入防护集合。目标可执行文件和资源路径在启动前必须存在，带 SHA-256 的目标角色还必须与策略一致。编译结果以精确的“规范目标路径 + 资源路径”对传给 C11 防护库，环境清单只记录覆盖变量名称，不把值复制进 manifest。

`prototype/tracechain_guard.c` 通过 LD_PRELOAD 包装 `execv`、`execve`、`execveat` 和 `fexecve`。执行模式命中边界后先调用 `unshare(CLONE_FILES)`：内核为当前任务复制私有 FD 表，线程或共享进程随后对旧表执行的 `dup/close` 不会再改变该快照。然后它枚举 `/proc/self/fd`，使用资源与槽位的 `st_dev + st_ino` 而不是 FD 数字或路径字符串匹配同一打开来源的全部别名。`audit` 只写 `would_protect`；`enforce` 默认保留当前进程状态并为匹配槽位设置 `FD_CLOEXEC`，也可显式选择 `close`。动作完成后仍由原始 libc/syscall 进入目标，所以 strace 会同时记录真实 `unshare(CLONE_FILES)`、`fcntl(F_SETFD)` 与成功 exec。每条动作记录携带策略 SHA-256、规则 ID、PID、目标、FD、资源、动作、结果和 errno；审计文件以 `O_NOFOLLOW|O_APPEND|O_CLOEXEC` 打开，同一边界的多条记录批量写入，避免审计 FD 自身跨越目标边界。

严格模式把“无法确认”与“防护成功”分开：目标命中后，只要资源身份解析、FD 枚举或动作失败，就写入稳定的 `resource_unresolved/scan_failed/action_failed/boundary_blocked` 记录并以 `EPERM` 拒绝 exec。`tests/run_guardrail_validation.py` 使用资源打开后删除的独立故障探针证明这个分支真实发生；普通双轨实验则要求审计轨为 VIOLATION、执行轨为 PASS、helper 观察敏感 FD 为 0、正常输出保留，并保存 direct/audit/enforce 原始耗时样本。

该数据面没有伪装成内核安全边界。LD_PRELOAD 不覆盖静态或 setuid 程序、直接 `syscall(SYS_execveat)`、主动移除注入的进程；目标在 exec 后按路径重开或新接收 SCM_RIGHTS 也不受控制。`unshare(CLONE_FILES)` 消除了命中边界上“共享表扫描期间被并发修改”的 TOCTOU，但不把 LD_PRELOAD 变成不可绕过的强制访问控制；若后续 exec 失败，当前任务保持私有 FD 表，这一状态变化不能回滚。若以后增加 seccomp user notification、ptrace 或 LSM/eBPF 仲裁，必须使用相同策略对、动作审计和独立 oracle 重新验收，不能沿用本模块结果宣称强隔离。

## BPF LSM 内核执行门禁

`ebpf/tracechain_guard.bpf.c` 为独立的低绕过面执行门禁。控制面复用GuardRail策略范围，把目标二进制和资源编译为设备号/inode拒绝对；数据面附加到 `bprm_check_security`，只对加载器启动的进程族生效。它同时读取FD表与 `close_on_exec` 位图：仅未设置 `FD_CLOEXEC`、会实际传播的敏感入口触发audit/enforce，已完整修复的入口放行。audit记录携带敏感FD的目标exec，enforce返回 `-EACCES`。该路径不依赖libc包装，因而可覆盖静态程序和直接exec syscall，但它不会像LD_PRELOAD版本那样设置CLOEXEC后继续执行，功能保持必须单独评估。

策略控制面为最多64个受保护资源分配稳定槽位，并为每个目标inode编译拒绝位图。内核数据面以HASH map维护每个TGID的敏感FD身份、每个资源的可继承入口计数和覆盖状态；open/dup/close/close_range、fcntl/ioctl及外部SCM_RIGHTS接收会同步索引。覆盖完整时，`bprm_check_security` 只需按目标位图查询资源计数；不再受256个FD槽位限制。首个exec负责从真实FD表建立基线。

快速路径带有可撤销的完整性证明：多线程或 `CLONE_FILES`、复杂/截断SCM、io_uring、未建模ioctl、宽范围close_range、map或内核读取失败都会把覆盖状态标成不完整并回退256槽位有界扫描；扫描仍不足时audit标记不完整，enforce失败闭锁。每个资源计数保存主/备witness，最后可解释witness丢失时以 `witness_lost` 降级，不输出无法解释的 `fd=-1` 快速判定；map写失败、跟踪注册失败、祖先链恢复、FD更新/删除和进程退出回收都有独立计数。子进程注册失败时，目标exec可沿最多16层 `real_parent` 找到跟踪域并只走保守扫描。审计事件标明 `incremental_index` 或 `bounded_scan`、资源槽位、命中数和降级原因。程序和加载器已用clang 18、bpftool及GCC `-Werror`真实构建，但本WSL没有BPF加载权限且启动LSM未启用bpf，所以不能宣称内核验证器或运行性能已经通过。特权Linux验收使用 `prototype/kernel_guard_workload.c` 直接调用 `SYS_execve`，已准备高FD、SCM_RIGHTS、共享表和witness丢失降级分支。详细命令见 `EBPF_AND_KERNEL_GUARD.md`。

`tracechain_fd/kernel_index_model.py` 是与BPF实现分离的确定性参考模型。它把真实FD表作为穷举oracle，把索引状态作为被测对象，对每次exec比较策略结果；`PASS`覆盖真实暴露才计为假阴性，高编号入口超出回退扫描范围则保持 `INCONCLUSIVE/失败闭锁`。正式基准以固定种子注入map容量不足、witness丢失、FD复用和SCM接收，输出可复现轨迹摘要。该层用于在无特权环境中发现算法反例，不参与“BPF已运行”的能力判定。
