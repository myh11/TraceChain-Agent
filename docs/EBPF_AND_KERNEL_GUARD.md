# CO-RE eBPF 采集与 BPF LSM 内核门禁

## 当前完成状态

项目已经包含可编译的 CO-RE 采集器和 BPF LSM 执行门禁，但“源码实现”“编译成功”和“当前内核完成加载验收”是三个不同状态：

| 层次 | 当前结果 | 证据 |
|---|---|---|
| CO-RE/BPF LSM 源码 | 已实现 | `ebpf/*.bpf.c`、两个 libbpf 加载器及 Makefile |
| 真实工具链构建 | 已通过 | clang 18、bpftool 7.4、GCC `-Werror`；两个 x86-64 ELF 加载器已生成 |
| 当前 WSL 内核加载 | 被权限和启动配置阻断 | 非特权 BPF 为 2、有效 capability 为 0、启动 LSM 列表未包含 `bpf`；两个加载探针均返回 125 |
| strace/eBPF 语义等价 | 等待特权 Linux | 验收驱动已实现，当前不会把未执行实验标成通过 |
| BPF LSM audit/enforce | 等待启用 BPF LSM 的特权 Linux | 直接 `syscall(SYS_execve)` 无害工作负载和双轨验收已准备 |

当前权威证据是 `runs/ebpf-kernel-validation-strict-final/summary.json`。状态为 `COMPILED_RUNTIME_BLOCKED`，不是 `PASS`。严格探测同时要求 Linux Kernel 5.15+、当前已验证的 x86-64 ABI、BTF 可读和真实 bpffs 挂载：不再因 `/sys/fs/bpf` 目录存在就判定 bpffs 可用，而是解析当前进程的 `/proc/self/mountinfo`，要求该挂载点文件系统类型确实为 `bpf`。当前 WSL 的内核 6.6 与 x86-64 架构通过，bpffs 实测为未挂载。旧目录保留为历史构建证据，不再作为 Web 能力矩阵首选。其中 `workload_smoke` 已真实编译并执行 open、CLOEXEC、高编号FD、外部SCM_RIGHTS、共享FD表和 witness 丢失六条路径，并验证非法模式返回2；它只确认验收负载可用，不能替代BPF程序加载、附加与阻断证据。

## 采集数据面

`tracechain_collect.bpf.c` 在 `raw_syscalls/sys_enter`、`raw_syscalls/sys_exit`、`sched_process_exec`、`sched_process_fork` 和 `sched_process_exit` 上附加程序。加载器在启动被测命令前把19类 `fd-state-v1` 系统调用号写入过滤 map，因此BPF代码不硬编码x86系统调用编号。根任务先进入 `SIGSTOP`，加载器注册TGID和初始线程计数后再继续；普通采集可直接释放，`agent-atomic-run` 则把它保持在 exec 前的 `TARGET_HELD`，等待 TLS uprobe 完成附加。fork事件按 `CLONE_THREAD` 区分线程TID和新进程TGID，线程计数由Map值内的 `bpf_spin_lock` 保护；最后一个线程退出时回收跟踪项，防止PID复用后误归因。非主线程exec使用 `sched_process_exec.old_pid` 查找进入时事件，不会因TID改写丢失执行边界。

所有CPU共同写入一个8 MiB BPF ring buffer。内核在 `sys_exit` 生成事件时记录 `ktime_ns`，以系统调用完成/FD状态提交边界作为跨线程重放排序键；`sys_enter` 时刻另存为 `enter_ktime_ns`，用户态计算 `duration_ns`。用户态消费者按读取顺序分配全局 `sequence`，在纳秒时间相同时作为稳定决胜键，同时保留CPU、PID和TID。输出包括：

- `raw/ebpf-events.jsonl`：规范内核事件和消费顺序；
- `raw/trace.log`：与现有保守解析器兼容的文本投影；
- `raw/ebpf-stats.json`：进入、内核发出、用户态消费、丢失、未配对、路径/参数读取失败、Map写入/跟踪注册失败、退出回收和采集器健康状态；
- `raw/ebpf-lifecycle.json`：`ATTACHED_NO_TARGET`、可选 `TARGET_HELD`、`TARGET_RELEASED`、`COMPLETED` 四阶段执行状态。

只要出现 ring buffer 丢失、建模调用未配对、路径/参数读取失败、Map写入失败、TGID/线程跟踪不变式破坏或消费者错误，`complete=false`。pending syscall使用普通HASH而不是LRU，容量耗尽只能显式失败，不能静默淘汰成功exec的入口证据。加载器和Python分析会双重校验 `entered = events + lost_events` 及 `events = consumed_events`，不信任单个 `complete=true`。`connect` 的IP/端口在sys_enter时从用户参数快照，避免返回时缓冲区已被其他线程改写；Unix socket身份只在核对象族别确认为 `AF_UNIX` 后读取。sendmsg的 `SCM_RIGHTS` 在调用进入时快照，recvmsg在成功返回时读取；有界扫描4个cmsg，超过8个FD、`MSG_CTRUNC`、布局损坏或读取失败都进入 `argument_faults` 并阻止PASS。`auto`在静态能力满足后先执行 `tracechain-ebpf-collect --probe`，真实验证BPF对象可加载且tracepoint可附加，但不启动工作负载。即使探针与正式采集之间发生环境竞态，也只有生命周期证明目标尚未释放时才允许回退strace；`TARGET_RELEASED`之后的超时、消费者错误或统计缺失一律失败关闭，不会通过重跑命令制造双重副作用。原子模式使用继承的匿名管道 FD，不使用可被其他进程伪造的路径文件；加载器只接受字节 `R`，EOF、错误令牌或 TLS 回调失败都会杀死仍停止的子进程。回退证据保存在 `ebpf-fallback.json`。显式 `--collector-backend ebpf` 始终失败关闭。

当前eBPF采集面还有以下边界：

- 只实现19类聚焦语义，不提供strace `full`全量审计；
- 尚不采集用户态调用栈，启用SourceLens时自动回退strace，显式eBPF请求会被拒绝；
- 路径字段最多256字节；超过或读取失败会使证据不完整；
- 单条 `SCM_RIGHTS` 最多保留8个FD、最多扫描4个cmsg，超界会失败闭锁；当前按x86-64用户态 `msghdr` ABI读取，其他架构必须先补充ABI验收；
- 相对 `execveat` 的目录FD路径没有strace `-yy`注释时，现有分析器会保守输出 `INCONCLUSIVE`；
- CO-RE解决内核结构偏移，不承诺tracepoint字段和用户态ABI永远不变，所以每个目标内核仍必须运行语义等价验收。

## BPF LSM 执行门禁

`tracechain_guard.bpf.c` 附加到 `lsm/bprm_check_security`。Python控制面复用正式策略验证器，把每条 `successful_exec + deny_inherited_handle` 规则编译成目标二进制和敏感资源的设备号/inode拒绝对。

门禁只作用于加载器启动并跟踪的命令及其后代。策略编译器先把受保护资源稳定分配到最多64个槽位，再为每个目标inode生成拒绝资源位图。数据面在进程第一次exec时读取FD表和 `close_on_exec` 位图建立基线，随后在 open/openat/openat2、dup族、pidfd_getfd、open_by_handle_at、close/close_range、fcntl、ioctl 与 recvmsg(SCM_RIGHTS) 返回后增量维护“TGID + FD → 资源槽位”和“TGID + 资源槽位 → 暴露入口数量”两级索引。

覆盖状态为完整时，目标exec不再逐FD扫描，而是以目标拒绝位图查询最多64个资源计数；已经带 `FD_CLOEXEC` 的入口不进入暴露计数，因此不会被误报为传播。审计JSONL同时记录 `decision_path=incremental_index|bounded_scan`、资源槽位、同资源命中数和降级原因，报告可区分索引命中与保守回退。特权验收仍要求未修复入口被阻断、CLOEXEC完整修复被放行：

- `audit`：写入 `would_block`，允许exec继续；
- `enforce`：写入 `blocked`并从LSM返回 `-EACCES`，拒绝不安全exec。

因此它覆盖静态链接程序、直接 `syscall(SYS_execve*)` 和移除 `LD_PRELOAD` 等用户态绕过方式。它与GuardRail LD_PRELOAD的语义不同：GuardRail尝试给别名设置CLOEXEC后继续执行；BPF LSM门禁不能安全修改目标任务FD表，只能在内核边界拒绝执行。业务是否能处理 `EACCES` 必须单独验证，不能把“已阻断”直接宣称为“功能保持”。

增量索引不会在覆盖不确定时冒充权威状态。检测到多线程或 `CLONE_FILES` 共享表、超过8个FD或复杂布局的SCM控制消息、宽范围/UNSHARE close_range、任意未建模ioctl、recvmmsg、io_uring、unshare、map容量不足或内核读取失败时，覆盖状态立即失效，目标exec回退到原有最多256个FD的有界扫描。扫描范围仍不足或读取失败时，audit写入 `incomplete`，enforce失败闭锁并拒绝exec。FD状态与资源计数使用普通HASH而非LRU，容量不足会显式撤销快速路径，不允许静默淘汰形成假阴性。

容量韧性层为每个资源计数保存主/备两个witness FD；如果连续关闭使剩余别名失去可解释witness，覆盖原因变为 `witness_lost`，目标exec必须通过有界扫描重新取得真实FD证据。运行统计记录FD状态更新/回收、资源计数创建/回收、map写失败、子进程注册失败、祖先链恢复和进程退出清理。fork注册失败时，目标exec可沿最多16层 `real_parent` 找到已跟踪祖先并强制走扫描；找不到跟踪祖先则不扩大到无关主机进程。最后线程退出时清理0—255常用FD槽位、资源计数、覆盖状态和跟踪项；高编号残留不会被新进程当成完整索引，map压力仍会明确降级。

当前clang 18/bpftool/GCC `-Werror`重建已经通过，策略槽位、容量统计、审计聚合和Web投影由单元测试覆盖；六种无害验证负载（open、CLOEXEC、高编号FD、外部SCM_RIGHTS、共享FD表、witness丢失）均可独立运行。但本WSL不能加载BPF程序，所以尚无内核验证器接受快速路径、witness降级、退出回收或性能收益的运行证据。它也不是完整主机MAC：只仲裁exec继承边界，不阻止程序在成功exec后重开资源或接收FD并继续使用；后续再次exec时才重新仲裁。

## 构建与运行

Ubuntu/Debian目标机需要管理员安装官方构建依赖：

```bash
sudo apt install clang llvm bpftool libbpf-dev libelf-dev zlib1g-dev gcc make
python3 -m tracechain_fd ebpf-build
python3 -m tracechain_fd doctor
```

采集器需要BTF、bpffs和BPF程序加载权限。BPF LSM还要求内核配置 `CONFIG_BPF_LSM=y`，并在启动时的LSM列表中包含 `bpf`：

```bash
cat /sys/kernel/security/lsm
```

项目不会自动修改内核启动参数、capability、sysctl或安全策略。若目标机没有启用BPF LSM，应由系统管理员在专用实验机上评估和配置，不能在比赛现场临时关闭安全机制。

聚焦采集示例：

```bash
python3 -m tracechain_fd run \
  --policy policy.json --cwd . --source-root . --no-source-map \
  --collector-profile focused --collector-backend ebpf \
  -- ./build/server
```

内核门禁必须先审计再执行：

```bash
python3 -m tracechain_fd kernel-guard --policy policy.json --mode audit -- ./build/server
python3 -m tracechain_fd kernel-guard --policy policy.json --mode enforce -- ./build/server
```

完整验收：

```bash
python3 tests/run_ebpf_kernel_validation.py \
  --out runs/ebpf-kernel-validation-strict-final
```

权限或启动配置不足时退出码为77并生成中文阻断报告；阻断分支使用collector和BPF LSM各自的 `--probe`，不会启动 `/bin/true` 等占位工作负载。只有strace/eBPF三场景语义等价、零丢失，以及BPF LSM对直接syscall的audit/enforce双轨全部通过时才返回0。
