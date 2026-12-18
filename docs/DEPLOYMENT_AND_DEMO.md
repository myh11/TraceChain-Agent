# Windows / WSL / Linux 部署与答辩演示

## 部署

Windows 只用于编辑和运行语义单元测试；真实采集必须在 WSL2 或 Linux。Ubuntu/Debian 示例：

```bash
sudo apt update
sudo apt install -y python3 gcc strace
cd /mnt/d/大三上/操作系统/项目/TraceChain_FD_DevKit
python3 -m tracechain_fd doctor
python3 -m unittest discover -s tests -v
```

proj32 多智能体主线的最小真实验收：

```bash
python3 tests/run_agent_integration.py --backend strace \
  --out runs/agent-proj32-validation-final
python3 tests/run_agent_detector_comparison.py --backend strace \
  --out runs/agent-detector-comparison-final
```

第一条执行正常协作与综合异常；第二条执行 8 个独立真实工作负载并比较原始 strace、传统全局规则和 TraceChain-Agent。运行后双击 `start_tracechain.bat`，在首页“多智能体异常观测中心”选择最新运行，查看 Prompt → Tool Call → 进程边界 → 系统异常因果走廊。所有文件与凭据均位于 `/tmp/tracechain-agent-lab`，是虚构数据。

第三方 Agent 已有 JSONL 日志时，不需要修改其源码导入 TraceChain SDK。先用 `agent-run` 包装目标以建立可信 PID/进程树，再按版本化映射导入语义：

```bash
python3 -m tracechain_fd agent-semantic-import \
  --run-dir runs/<已有Agent运行> \
  --input /path/to/agent.jsonl \
  --mapping examples/agent_semantic_mapping.json
python3 -m tracechain_fd agent-analyze \
  --run-dir runs/<已有Agent运行> --policy examples/agent_policy.json
```

默认不保存 Prompt/Response 原文。外部日志没有可信 Agent 注册时命令拒绝导入；`--allow-unregistered` 仅用于取证排障，并强制覆盖不完整。真实 SDK-free 验收命令为 `python3 tests/run_agent_semantic_bridge_validation.py --out runs/agent-semantic-bridge-final`。

strace采集不需要root。工具只启动并跟踪自己启动的受控程序及其后代；不会附加任意进程、改动ptrace/Yama配置或读取真实敏感文件。eBPF后端需要BPF程序加载权限，但项目不会自动调用sudo、授予capability或修改内核安全开关。

`doctor` 同时报告 TraceBudget、CO-RE采集、BPF LSM门禁与 OpenSSL uprobe 能力。当前版本可使用 `full` 和 `focused` 两档strace，也包含只支持focused的eBPF后端。`auto`在二进制、BTF、bpffs或权限任一不足时输出原因并回退strace；bpffs 必须在 `/proc/self/mountinfo` 中显示 `/sys/fs/bpf` 的文件系统类型为 `bpf`，普通 sysfs 目录不算可用。静态条件满足后还会先运行不启动业务的 `--probe`，验证BPF真实load/attach。普通正式采集使用 `ATTACHED_NO_TARGET → TARGET_RELEASED → COMPLETED`；原子 Agent 模式增加 exec 前 `TARGET_HELD`，等 TLS 探针也就绪后经匿名管道释放。只有目标尚未释放时才能降级，目标已释放后禁止重跑。full和SourceLens调用栈继续使用strace。当前WSL中的系统调用采集、BPF LSM 与 TLS uprobe 三套eBPF程序已经真实编译，但 bpffs 未真实挂载、`kernel.unprivileged_bpf_disabled=2`、有效capability为0且启动LSM列表没有bpf，所以加载探针被内核拒绝，尚未完成运行等价实验。

比赛专用 Linux 准备完成后，使用以下单一命令收口全部特权证据：

```bash
python3 tests/run_proj32_privileged_acceptance.py \
  --profile monitoring --repeat 30 \
  --out runs/proj32-privileged-acceptance-final
```

总入口不会自动提权或更改内核配置。前置失败返回 77 且不执行工作负载；`monitoring` 按跨后端等价、TLS、原子启动、性能顺序失败即停。BPF LSM 是额外主动防护，使用 `--profile full` 单独纳入，不作为赛题基础监测的前置条件。详细环境要求和判据见 `docs/PRIVILEGED_EBPF_ACCEPTANCE.md`。

在管理员提供的专用Linux环境中，先按 `EBPF_AND_KERNEL_GUARD.md` 安装clang、bpftool和libbpf开发包，再执行：

```bash
python3 -m tracechain_fd ebpf-build
python3 tests/run_ebpf_kernel_validation.py --out runs/ebpf-kernel-validation-strict-final
python3 tests/run_tls_uprobe_validation.py --out runs/tls-uprobe-validation-final
```

退出码77表示编译产物存在但当前内核/权限阻断；只有退出码0才表示eBPF三场景等价与BPF LSM直接syscall双轨均已实测通过。

proj32 的 eBPF 开销门禁必须在同一台有权限 Linux 上执行：

```bash
python3 tests/run_agent_ebpf_overhead.py --repeat 7 \
  --out runs/agent-ebpf-overhead-final
```

只有报告状态 `PASS` 才能在答辩中陈述“本轮至少 7 个 AB/BA 配对样本未观察到超过 5% 的中位目标运行损耗”；`BLOCKED_RUNTIME_CAPABILITY` 表示环境没有启动工作负载，不能用构建成功替代性能结论。当前最小能力容器的 7 轮证据为 PASS，但 P95 仍为 13.538%，必须同时说明 WSL/DrvFS 尾部抖动并在独立物理 Linux 复核；普通 WSL 用户会话仍会按权限不足安全阻断。

TLS uprobe 验收只使用本机 `127.0.0.1` 与虚构 Prompt/Response。加载器只附加显式 PID，单事件最多捕获 512 B，默认不保存明文预览，默认总预算为 10000 事件；验收显式启用的预览仍限制在 128 B、总预算限制为 128 事件，完整内容不持久化。返回 77 和 `COMPILED_RUNTIME_BLOCKED` 只证明构建及本地 TLS 功能负载，不证明 Prompt/Response 已由内核探针截获。

接入已经运行的 OpenSSL Agent 时，先用系统采集生成运行目录，再在另一个终端绑定明确 PID：

```bash
python3 -m tracechain_fd agent-tls-observe \
  --run-dir runs/<运行目录> --policy examples/agent_policy.json \
  --library /lib/x86_64-linux-gnu/libssl.so.3 \
  --target coder=<PID> --duration 30 --preview-bytes 128
python3 -m tracechain_fd agent-analyze \
  --run-dir runs/<运行目录> --policy examples/agent_policy.json
```

命令拒绝覆盖已有 `tls-events.jsonl`、统计或生命周期；没有系统事件时默认拒绝。`--allow-tls-only` 只用于排障，最终分析按设计为证据不足。

在有 BPF 权限的专用 Linux 上，应优先用原子命令启动需要捕获首个 Prompt 的 Agent：

```bash
python3 -m tracechain_fd agent-atomic-run \
  --agent-id coder --workspace /tmp/tracechain-agent-lab/workspace \
  --policy examples/agent_policy.json \
  --library /lib/x86_64-linux-gnu/libssl.so.3 \
  --cwd . --preview-bytes 128 --require-tls-semantic \
  -- python3 prototype/tls_agent_workload.py client <业务参数>
```

若系统调用或 TLS 任一探针未就绪，命令返回 3 且证据必须显示 `BLOCKED_PRE_EXEC/target_released=false`；一旦目标已释放，后续故障返回 11 并标为 `FAILED_CLOSED_POST_RELEASE`，不会再次执行命令。当前 WSL 的真实阻断证据位于 `runs/agent-atomic-preexec-final/`。

GuardRail 同样不需要 root，但只支持 Linux/WSL 中允许 LD_PRELOAD 的动态链接受控程序。先运行 `audit`，确认策略目标和动作审计正确后再切换 `enforce`：

```bash
python3 -m tracechain_fd guard-run --policy policy.json --mode audit \
  --cwd . --source-root . -- ./build/your-program arg1
python3 -m tracechain_fd guard-run --policy policy.json --mode enforce \
  --action cloexec --strict --cwd . --source-root . -- ./build/your-program arg1
```

`cloexec` 是默认动作，只影响目标 exec 后的继承状态；`close` 会提前关闭当前进程槽位，应只在应用语义已确认时使用。执行轨命中目标后先用 `unshare(CLONE_FILES)` 创建私有 FD 表快照；默认严格模式在快照、资源身份或动作无法确认时拒绝 exec。`--no-strict` 只适合观察性排障。正式接入前必须阅读 `GUARDRAIL_GUIDE.md` 中的静态/setuid、直接 syscall、exec 失败不可回滚和边界后重开限制。

BPF LSM门禁是另一条低绕过面路径，必须先audit再enforce：

```bash
python3 -m tracechain_fd kernel-guard --policy policy.json --mode audit -- ./build/your-program
python3 -m tracechain_fd kernel-guard --policy policy.json --mode enforce -- ./build/your-program
```

它在 `bprm_check_security` 对直接exec syscall同样生效，但enforce通过EACCES拒绝执行，不会像GuardRail那样净化FD后继续运行。当前实现为最多64个策略资源维护内核敏感FD索引，跟踪open/dup/close、CLOEXEC变化和外部SCM_RIGHTS接收；覆盖完整时按目标资源位图判定。多线程/CLONE_FILES、复杂SCM、io_uring或未建模入口会撤销快速路径并回退最多256个FD槽位扫描，超限或内核状态读取失败在audit中标为不完整、在enforce中失败闭锁。功能保持必须由业务oracle单独验证；当前WSL只完成构建，未完成加载与性能验收。

Web 在线实验也遵守相同限制：只能从固定场景列表启动任务，不能提交任意命令。Windows 后端会调用 Ubuntu WSL2，Linux 后端则直接启动 Python CLI；可恢复增量状态机只读取日志新增字节，按间隔原子保存游标与 FD 状态检查点，任务运行中显示事件数、进程数、字节数、检查点状态、实时风险和压力性能指标。Web 后端重启后会按 SQLite 中保存的采集 PID 自动接管仍存活的任务。实时阶段只能提前确认违规，安全通过必须等完整结果生成；完成后界面还会显示恢复次数与实时/复盘一致性。任务失败、退出码和最近日志会保存在 SQLite 与 `webapp/data/task-logs/`。比赛版首页还可直接打开任一运行的因果视图，展示进程/执行边界拓扑、FD 传播证明、压缩省略数量和关键原始系统调用。后端优先使用项目 `webapp/data/linux-tools/strace/usr/bin/` 中已存在的本地运行时，再回退到 WSL/Linux 系统 PATH；项目不会自动提权或修改系统安装。

### Windows 一键启动 Web 控制台

双击项目根目录的 `start_tracechain.bat`。它会检查 Python、启动本地后端与 SQLite、同步已有 `runs/` 证据，并打开已通过驾驶舱与因果链版本检查的实际 URL。8765 被旧服务占用时会选择其他端口，不能把旧页面当作比赛版。SQLite 文件位于 `webapp/data/tracechain.db`，只保存可从 JSON 重建的摘要；删除数据库不会删除运行证据。Web 控制台既可浏览结果，也可从白名单启动 WSL/Linux 中的真实 `strace` 采集；它不允许任意命令。

多 WSL 环境无需把可用发行版设为系统默认。Web 后端会枚举发行版并执行无工作负载能力探测，要求项目挂载可读且 Python、GCC、strace 和项目模块均可用；Docker Desktop 内部发行版不会作为候选。选择结果写入任务命令。可通过环境变量 `TRACECHAIN_WSL_DISTRO` 固定发行版，拼写错误、未安装或能力不足都会在任务启动前失败。复现实验：`python tests/run_wsl_runtime_selection_validation.py --out runs/wsl-runtime-selection-final`。

## 现场演示流程

1. 运行 `python3 -m tracechain_fd doctor`，展示 Linux、GCC 与 strace 检查结果。
2. 双击 `start_tracechain.bat`，先展示比赛版因果安全驾驶舱：当前证据库的策略分布、累计事件、覆盖完整率和核心能力矩阵；从“运行档案”打开一个 `VIOLATION` 的因果视图，现场解释进程边界、残留 FD、原因码和关键系统调用。数量以现场 API 同步值为准，避免把持续增长的运行数写成固定演示数据。
3. 运行未修复版本：`python3 -m tracechain_fd demo exposed --out runs`。打开该运行目录的 `report.html`，展示目标 `execve` 边界、FD 和打开事件证据。
4. 运行部分修复版本：`python3 -m tracechain_fd demo partial --out runs`。展示 `DUP_CLEARED_CLOEXEC` 以及残留别名。
5. 运行完整修复：`python3 -m tracechain_fd demo fixed_fcntl --out runs`。展示策略 `PASS`、功能 `pass`、修复验证 `PASS`。
6. 运行过度修复：`python3 -m tracechain_fd demo overclosed --out runs`。展示敏感 FD 已消失但 stdout 功能失败，因此修复验证不通过。
7. 用四个刚生成的运行目录执行 `tracechain_fd compare ... --out runs/comparison`，展示安全性与功能完整性的联合比较。
8. 运行 `python3 tests/run_linux_integration.py`，展示 41 场景的自动化真实采集验收；其中包括 close_range 范围关闭、CLOEXEC、UNSHARE 与别名遗漏，真实 SCM_RIGHTS 跨进程传播、CLONE_FILES 有序共享，以及 `execveat` 的空路径、绝对路径、目录 FD 相对路径和 `AT_FDCWD` 相对路径恢复。中文报告会显示恢复后的目标路径。unfinished/resumed 合并流、子事件先于父 vfork 返回以及 HTML 路径转义也在同一套验收中。exec 失败、资源打开失败或无法安全关联的范围外机制按设计输出“不可适用/证据不足”，不会伪装成安全通过。
9. 运行 `python3 tests/run_fault_integration.py --out runs/fault-evidence`，展示真实日志截断、摘要不符以及“确认违规后日志不完整”的 3 类保守处理结果。
10. 运行 `python3 tests/run_reliability_integration.py --out runs/reliability-evidence`，展示确定性重放、truth 缺失，以及策略、输入和目标程序摘要不一致时拒绝比较。
11. 运行 `python3 tests/run_performance_experiment.py --repeat 15 --out runs/performance-evidence`，展示本机受控样例的直接运行与采集耗时；答辩时同时说明短程序倍率不能外推。
12. 运行 `python3 tests/run_complex_workload.py --repeat 3 --threads 4 --loops 100` 和 `python3 tests/run_detector_comparison.py --runs-root runs --out runs/detector-comparison`，展示功能挑战赛道的复杂负载、稳定性指标和三种检测器对比。
13. 运行 `python3 tests/run_generated_benchmark.py --count 60 --seed 20261022 --out runs/generated-benchmark`，展示 60 个自动生成场景的准确率、误报率、漏报率、中位分析耗时和 RSS 增量。
14. 展示 10 万事件规模证据 `runs/scale-100k-v2/summary.json`：102858 个真实事件、35 个实体、37.99 MB 日志、覆盖完整、检查点恢复一致。
15. 展示在线 30 分钟长稳证据 `runs/live-soak-30m/summary.json`：183326 个事件、11 个实体、56.53 MB 日志、九项门槛全部通过；同时展示优化后内存复测 `runs/live-soak-memory-60s/summary.json`，其中 20147 个累计事件只保留最多 9 个活动完整证据事件，在线采样 RSS 增长 804 KB。30 分钟复现命令：

```bash
python3 tests/run_live_soak.py --out runs/live-soak-30m --threads 8 \
  --duration-seconds 1800 --pause-us 100000 --poll-seconds 1.0 \
  --min-events 100000 --min-processes 11
```

该命令会在采集期间持续记录检查点耗时、轮询耗时、RSS 和活动证据数，结束后再执行完整离线重放；必须以新生成的 `summary.json` 与 `acceptance.json` 为准。
16. 运行 `python3 tests/run_concurrency_stress.py --threads 8,16,32 --repeat 2 --loops 100`，展示多线程共享 FD 表在不同规模下的稳定性、进程数、事件数、日志大小和分析耗时。
17. 运行 `python3 tests/run_causal_proof_benchmark.py --out runs/causal-proof-benchmark-linux`，打开生成的 `report.html`。展示 30 万次 `F_SETFD/ioctl/dup2` 状态变化后，活动路径仍最多保留 12 个事件，报告保留打开起源、最终 exec 和 `DUP_CLEARED_CLOEXEC` 原因，并明确显示省略 299989 个中间事件。答辩时说明这是状态机内存上界专项基准，真实内核采集由第 8、14—16 项实验验证。
18. 在 Web 控制台选择“真实因果压力 → 1,000 轮”，展示真实事件增长、12/12 因果窗口、压缩省略量、检查点耗时和实时因果图；完成后核对终端最终摘要中的 `VIOLATION/DUP_CLEARED_CLOEXEC` 与在线/复盘一致性。命令行等价复现为 `python3 tests/run_live_causal_stress.py --loops 1000 --out runs/causal-stress`。
19. 在 Web 控制台选择“传播拓扑实验室 → 15 进程 / 3 层 / 4 资源”，展示随真实 fork 边增长的拓扑雷达、进程覆盖、传播深度、执行边界和投影压力。最大档证据位于 `runs/topology-scale-121/summary.json`；现场时间允许时可执行 `python3 tests/run_topology_scale.py --depth 4 --fanout 3 --resources 8 --out runs/topology-scale-121`，核对 121 进程、81 个边界和 648 条暴露。
20. 在 Web 控制台选择“真实 Python 服务 → 服务未修复”，任务仍在运行时展示实时 `VIOLATION`、2 条发现和增长中的事件数；再运行“服务完整修复”，展示运行中保持证据收集状态、完成后才变为 `PASS`。
21. 命令行复现实服务三组对照：

```bash
python3 tests/run_real_service_workload.py --scenario exposed --out runs/real-service
python3 tests/run_real_service_workload.py --scenario partial --out runs/real-service
python3 tests/run_real_service_workload.py --scenario fixed --out runs/real-service
```

展示 supervisor、HTTP 服务、线程池和插件子程序的真实启动链，以及安全性结论与 `/health` 功能结果的联合验证。
22. 对刚生成的服务运行执行增量基准：

```bash
python3 tests/run_incremental_benchmark.py --run <服务运行目录> --out runs/incremental-benchmark/benchmark.json
```

展示完整重放耗时、增量首次处理耗时、100 次空轮询耗时、重复读取字节数、检查点大小、恢复耗时以及实时/离线一致性。答辩时还可展示任务 `0e1134a24df147c9a97c2b9a6a21f41f`：它在 Web 后端被强制重启后由新后端接管，最终 `recovery_count=1`、`stream_consistent=1`。

23. 在 Web 控制台选择“SourceLens 源码定位”，现场展示真实 `strace -k` 栈、ELF 地址修正和 `addr2line` 解析形成的 `fd_demo.c:213` 证据。命令行等价复现：

```bash
python3 -m tracechain_fd demo partial --source-map --out runs/source-lens
python3 -m tracechain_fd run --policy policy.json --cwd . --source-root . \
  --out runs/project -- ./build/your-program arg1
```

自有程序建议用 `-g -fno-omit-frame-pointer` 构建。答辩时同时解释：工程帧覆盖与精确行号覆盖是两个指标；缺少符号时系统显示 `PARTIAL/UNAVAILABLE`，不会伪造行号；Web 继续拒绝任意命令，真实工程接入只通过本地 CLI。

24. 打开“策略工程与 CI 门禁中枢”，现场编译默认拒绝矩阵并下载 `policy.json`；选择最新真实运行执行严格门禁，展示安全、证据、功能三道状态以及退出码。命令行复现：

```bash
python3 -m tracechain_fd policy-init --id 项目策略 \
  --resource '密钥=${PROJECT_ROOT}/secret.env' \
  --target '插件=${PROJECT_ROOT}/plugin' --out policy.json
python3 -m tracechain_fd gate <运行目录> --out tracechain-gate
python3 -m tracechain_fd gate <候选运行> --baseline <已确认基线> --out tracechain-gate
```

打开 `tracechain-gate/gate.json` 展示稳定机器码，再展示 `tracechain-fd.sarif` 中由 SourceLens 提供的源码行。强调基线模式不是忽略风险：同类暴露数量增加也会退出 10；证据不足和功能失败分别退出 11、12。平台模板与替换项见 `docs/CI_GATE_GUIDE.md`。

25. 在 Web 控制台选择“TraceBudget 采集预算 → 全量 vs 聚焦采集等价性”，展示后端协商链、19 类声明调用、双通道日志体积和耗时条以及语义等价率。命令行等价复现为：

```bash
python3 tests/run_collector_profile_benchmark.py \
  --repeat 3 --out runs/collector-budget-final
```

打开 `runs/collector-budget-final/report.html` 与 `summary.json`，核对 6 组结果 100% 等价、日志中位数 29597 B → 8919 B（缩减 69.866%）、采集中位耗时 162.249 ms → 114.839 ms（下降 29.221%），相对直接运行的中位倍率为 6.569× → 4.649×。答辩时必须同时说明：这是当前 WSL2 上本轮两个短生命周期无害样例的实测，不是通用开销承诺；eBPF 卡片展示的是不可用原因与安全回退，不代表 eBPF 采集已经完成。

26. 在 Web 控制台选择“GuardRail 主动防护 → 审计 → 主动收敛 → 联合验证”，展示审计轨 `VIOLATION`、执行轨 `PASS`、实际收敛别名、安全/功能双通过和失败闭锁证据。命令行等价复现为：

```bash
python3 tests/run_guardrail_validation.py \
  --repeat 30 --out runs/guardrail-final
```

打开 `runs/guardrail-final/report.html`，再展开执行轨原始日志中的 `unshare(CLONE_FILES)`、`fcntl(4, F_SETFD, FD_CLOEXEC)` 与随后成功的 helper `execve`；打开 `guard-audit.jsonl` 核对 `fd_table_unshared`、FD 3 的 `already_protected` 和复制别名 FD 4 的 `protected`。最后展示失败探针的 `resource_unresolved` 与 `boundary_blocked`，说明系统遇到身份丢失不会谎报已防护。

27. 选择“GuardRail 主动防护 → 多线程 + CLONE_FILES 内核原子快照”，或运行：

```bash
python3 tests/run_guardrail_concurrency.py \
  --repeat 5 --iterations 5000 --out runs/guardrail-concurrency-final
```

展示多线程、共享 FD 表两类审计轨均能观察到暴露，而重复执行轨的 helper 观察均为 0；同时核对每次执行轨的 `fd_table_unshared` 和原始 `unshare(CLONE_FILES)`。答辩时仍须说明它是已注入动态链接进程的命中边界保证，不是 LSM/MAC，不能覆盖直接系统调用执行绕过。

所有 `demo` 数据均为运行目录内新建的 `fake_secret.txt`，内容固定为虚构教学字符串；辅助程序仅通过已持有 FD 的 `fstat/pread` 观察，并不按路径重新打开文件。
