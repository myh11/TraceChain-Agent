# TraceChain-Agent：基于 eBPF 的多智能体系统级异常监测与因果归因系统

公开展示页：[GitHub Pages](https://myh11.github.io/TraceChain-Agent/)。完整 Linux eBPF 采集需按下述部署说明在具备 BPF 权限的环境运行；展示页只提供静态介绍和留存截图。仓库收录源码、测试、文档和精选证据；体积较大的 `runs/` 与本机 `webapp/data/` 保存在本地，不随 Git 仓库上传。

首次使用请看 [用户操作手册](docs/用户操作手册.md)：从双击启动脚本、点击“启动标准演示”，到运行采集及阅读驾驶舱和归因图，均附页面截图。Windows 演示入口是项目目录下的 `judge_start.bat`。

真实 Codex CLI 多步骤任务集、独立真值与复现命令见 [真实 Agent 任务集](docs/REAL_AGENT_TASKSET.md)。受控脚本场景的准确率不能代替真实 Agent 任务集结论。

目标赛题：操作系统设计大赛功能挑战赛道 proj32。系统从 Linux 内核观测出发，关联 Agent/Prompt/Tool Call 与进程、文件、网络、FD 事件，检测逻辑死循环、非预期 Shell、敏感文件越权、工作区外删除、异常网络访问、多 Agent 资源竞争和敏感 FD 深层传播。原 TraceChain-FD 保留为资源传播子引擎。

当前真实口径（2026-11-22）：在一次性最小能力 Docker 容器的 Linux 6.6/WSL2 内核上，CO-RE 系统调用采集、OpenSSL uprobe、原子双探针及两个真实 Codex CLI 并发 Agent 已真实运行。默认零明文预览的真实 TLS 探针仍识别出 Prompt/Response。保留的连续验收中，`runs/proj32-monotonic-final-20261122/` 五阶段 PASS，60/60 性能样本有效且 0 丢失；紧随的 `runs/proj32-single-load-final-20261122/` 在前四阶段 PASS 后因目标运行中位开销 5.819% 超过门槛而总验收 FAIL。显式 eBPF 模式去掉重复加载后，短负载端到端墙钟中位开销由 187.517% 降到 111.665%，但仍很高，且不能宣称稳定低于 5%。内核侧捕获文件与目录删除的目标 dentry，仍有路径和竞态边界；普通 Windows/WSL 用户会话可能缺少 BPF 权限，BPF LSM 未在该内核启用。最新源码绑定状态以 Web 比赛就绪中心和最新运行目录为准。详见 `docs/DEVELOPMENT_STATUS.md`。

## proj32 快速验收

在 Windows PowerShell 7 且 Docker Desktop 可用时，完整连续验收命令为：

```powershell
pwsh -NoProfile -File tools/run_docker_competition_acceptance.ps1 -Repeat 15 -OutDir runs/proj32-docker-competition-自定义新目录
```

它会在一次性容器中重新编译 eBPF 并连续执行等价、TLS、原子启动、双 Codex CLI 和四模式性能矩阵；输出目录必须为空。需要本机有效的 Codex CLI 认证文件。2026-11-19 的受控多 Agent 实验见 `runs/proj32-docker-competition-multi-p17-20261119/`：五阶段 PASS，但 eBPF 开销 95% 区间跨越 5%，完整分析中位开销也略高于 5%。

在 Linux/WSL2 中执行：

```bash
python3 -m tracechain_fd doctor
python3 tests/run_agent_integration.py --backend strace \
  --out runs/agent-proj32-validation-final
python3 tests/run_agent_detector_comparison.py --backend strace \
  --out runs/agent-detector-comparison-final
python3 tests/run_tls_uprobe_validation.py \
  --out runs/tls-uprobe-validation-final
```

第一条验收会真实运行正常协作与综合异常工作负载；综合场景包含 4 个 Agent、进程/线程、本地网络、两种虚构敏感资源、FD 复制继承和并发写竞争。第二条在 8 个真实 Linux 场景上比较原始 strace、传统规则与 TraceChain-Agent。Windows 双击 `start_tracechain.bat` 后，首页“多智能体异常观测中心”会读取这些真实结果并展示 Prompt → Tool Call → 进程边界 → 系统异常的因果走廊。

对已经运行、且 PID 由操作者明确确认的 Agent，可尝试把兼容 OpenSSL `SSL_read/SSL_write` ABI 的 TLS 语义追加到同一个运行目录：

```bash
python3 -m tracechain_fd agent-tls-observe \
  --run-dir runs/<已有Agent运行> \
  --policy examples/agent_policy.json \
  --target coder=1234 --target reviewer=1235 \
  --duration 30 --preview-bytes 128 --max-events 10000
python3 -m tracechain_fd agent-analyze \
  --run-dir runs/<已有Agent运行> --policy examples/agent_policy.json
```

绑定会同时保存 PID、`/proc/PID/stat` 启动时钟、可执行文件和命令行 SHA-256，拒绝一 PID 多 Agent、策略外 Agent 和已有证据覆盖。默认 `--library auto` 会检查所有目标进程实际映射的设备号/inode 及导出符号，只接受唯一的双向 `SSL_read/SSL_write` 兼容库；库尚未加载、目标使用不同库或符号被剥离时会拒绝自动绑定。仍可显式传 `--library /绝对路径/libssl.so`，该路径由操作者负责确认。默认预览为 0；采集器会在内存中的最多 512 字节前缀识别固定协议标记，只持久化标记类型与摘要，不保存明文片段。显式开启预览后，适配器还能在同一 PID、SSL 指针和方向内对最多 8 个片段、512 字符进行有界标记重组；超过 1024 条并行 TLS 流发生状态淘汰会明确降低整体覆盖。没有系统调用证据时必须增加 `--allow-tls-only`，后续分析仍为 `INCONCLUSIVE`。自动发现已在真实 WSL2 上验证，但不等于 BoringSSL/Go TLS 内核探针运行验收。

第三方 Agent 已经能在不导入 TraceChain Python SDK 的情况下接入现有 JSONL 语义日志。版本化映射声明事件类型、嵌套字段和时钟域；导入器将墙钟转换为运行目录的单调时钟，Prompt/Response 默认只保存 SHA-256，且同一输入不能重复导入。外部日志不能建立可信进程身份，必须复用启动包装器或显式 PID 绑定；否则默认拒绝，显式 `--allow-unregistered` 也只会得到证据不完整：

```bash
python3 -m tracechain_fd agent-semantic-import \
  --run-dir runs/<已有Agent运行> \
  --input /path/to/third-party-agent.jsonl \
  --mapping examples/agent_semantic_mapping.json
python3 -m tracechain_fd agent-analyze \
  --run-dir runs/<已有Agent运行> --policy examples/agent_policy.json
python3 tests/run_agent_semantic_bridge_validation.py \
  --out runs/agent-semantic-bridge-final
```

最后一条命令使用一个完全不依赖 TraceChain SDK 的外部 Agent 样例，在真实 WSL 中验证 4 条语义事件、Prompt/Tool/exec 因果链、正文零持久化、Shell 告警和功能保持。通过证据位于 `runs/agent-semantic-bridge-final/`；第一次误用无 `strace` 发行版的失败证据也保留。

在具备 BPF 权限的专用 Linux 中，推荐使用原子启动命令消除首个 Prompt 的附加竞态：

```bash
python3 -m tracechain_fd agent-atomic-run \
  --agent-id coder --workspace /tmp/tracechain-agent-lab/workspace \
  --policy examples/agent_policy.json \
  --library /lib/x86_64-linux-gnu/libssl.so.3 \
  --preview-bytes 128 --require-tls-semantic \
  -- python3 your_agent.py
```

采集器先加载系统调用 eBPF，再把未 `exec` 的目标停在 `TARGET_HELD`；OpenSSL uprobe 写出 `ATTACHED` 生命周期后，控制面才能通过匿名管道发送一次性释放令牌。任一探针失败都会保持 `target_released=false`，不会先运行 Agent 再补采集，也不会自动重跑有副作用的命令。

## 从哪里开始

阅读 docs/TraceChain_FD_PRD_v1.0.md（或同名 Word 版），再把 docs/DEVELOPMENT_PROMPT.md 交给可读写文件和运行终端的开发智能体。整个文件夹一并提供，比只发一段提示词更可靠。

## 包含内容

- docs/TraceChain_FD_PRD_v1.0.md：完整产品需求、核心语义、36 项测试与验收。
- docs/TraceChain_FD_PRD_v1.0.docx：同内容 Word 阅读版。
- docs/DEVELOPMENT_PROMPT.md：完整开发提示词和会话恢复提示词。
- docs/DEVELOPMENT_STATUS.md：当前实际开发状态与待实现模块。
- docs/ACCEPTANCE_MATRIX.md：便于开发时单独读取的验收矩阵。
- docs/PROJ32_REQUIREMENT_MAPPING.md：赛题要求、实现、真实证据和缺口逐项映射。
- docs/AGENT_ARCHITECTURE.md：跨层事件契约、身份关联、异常算法和后端架构。
- examples/：策略、事件和结果的格式示例；它们不是实测结果。
- prototype/：可编译运行的无害 C 语义验证程序、Python 检查器及真实检查结果。
- frontend/：本地中文 Web 控制台，不依赖 CDN 或前端框架。
- webapp/：Python 标准库 HTTP API 与 SQLite 运行摘要索引。
- start_tracechain.bat：Windows 下一键启动前端、后端和数据库并打开浏览器。

## 兼容保留的 TraceChain-FD 能力

项目同时保留无害语义原型和可真实采集的 TraceChain-FD 产品核心。仅验证 C 语义时，在 Linux 环境有 Python 3 和 GCC 时执行：

```bash
cd prototype
python3 run_checks.py --repeat 3 --out local_results.json
```

它在专用临时目录创建虚构文件，编译主程序与辅助程序，验证 32 种描述符处理情况；不会安装依赖、修改系统安全策略、访问真实凭据或联网。运行完成后清理自建临时目录，JSON 结果保留。

所附 verified_results.json 是本轮 WSL 环境的实际结果：96/96 检查通过（32 个场景各重复 3 次）。应在自己的课程虚拟机重跑；该记录不是对其他环境的保证，也不能代替产品的真实采集与分析验收。

## 产品核心（M0 已实现）

`tracechain_fd/` 已提供命令行核心：真实 `strace` 采集、原始日志解析、FD 状态重建、成功 `execve` 边界策略判定、独立真值与功能验证、JSON 结果及中文离线 HTML 报告。报告包含进程创建关系、目标边界、允许与违规传播、传播证据链和对应原始日志行。

在 Linux/WSL2 的项目根目录执行：

```bash
python3 -m tracechain_fd doctor
python3 -m tracechain_fd demo exposed --out runs
python3 -m tracechain_fd demo partial --out runs
python3 -m tracechain_fd demo fixed_fcntl --out runs
python3 -m tracechain_fd remediate runs/<一次已完成运行>
python3 -m tracechain_fd demo partial --source-map --out runs
python3 -m tracechain_fd policy-init --id 项目策略 --resource '密钥=${PROJECT_ROOT}/secret.env' --target '插件=${PROJECT_ROOT}/plugin' --out policy.json
python3 -m tracechain_fd gate runs/<一次已完成运行> --out tracechain-gate
python3 tests/run_guardrail_validation.py --repeat 30 --out runs/guardrail-final
python3 tests/run_guardrail_concurrency.py --repeat 5 --out runs/guardrail-concurrency-final
python3 tests/run_competition_readiness.py \
  --official-problem-id proj32 \
  --out runs/competition-readiness-proj32-final \
  --refresh-derived
```

`demo` 只会在新建的运行目录中编译并运行无害样例、创建虚构文件、采集该进程及其后代；它不读取真实敏感文件，也不会提升权限或修改系统安全设置。必须先由使用者在 Linux 中安装 `strace`；缺失时命令会明确拒绝运行，绝不伪造采集结果。

采集层现提供 TraceBudget 两档配置：`full` 保留全量 strace 作为审计与对照基线；`focused` 根据与分析器共享的 `fd-state-v1` 契约，只采集 19 类会影响 FD 状态、进程传播和执行边界的系统调用。`run` 默认使用 `focused`，`demo` 为兼容完整教学观察仍默认使用 `full`。CO-RE eBPF聚焦后端已经实现源码、ring丢失统计、全局消费顺序和libbpf加载器；线程组以加锁引用计数处理 `CLONE_THREAD`、非主线程exec和PID复用，pending调用不允许LRU静默淘汰，connect端点与sendmsg控制消息在调用进入时快照。系统调用事件以 `sys_exit` 完成时刻作为状态提交排序键，并额外保留 `enter_ktime_ns/duration_ns`，避免多线程交错调用按进入时刻错误重放。采集完整性同时要求进入/发出/丢失和发出/消费数量守恒；Map、跟踪、路径、网络或 `SCM_RIGHTS` 参数缺口一律失败闭锁。对象、CO-RE 骨架和加载器已在一次性最小能力容器中重新构建并真实加载；normal/all 跨后端语义等价已连续通过。普通无权限 WSL 会话仍按能力探测失败闭锁。`auto`除检查二进制、内核和权限外，还先执行不启动业务的load/attach探针；正式采集只在生命周期证明目标未启动时回退strace，目标释放后禁止重跑。full/SourceLens继续使用strace，显式eBPF请求始终失败关闭。

主动防护现有两条可比较路径：`guard-run`使用LD_PRELOAD净化别名后继续exec，已有完整真实闭环；`kernel-guard`使用BPF LSM在 `bprm_check_security` 审计或拒绝携带敏感FD的exec，可覆盖直接syscall和静态程序。内核数据面现为最多64个策略资源维护敏感FD增量索引，跟踪open/dup/close、CLOEXEC变化与外部SCM_RIGHTS接收；覆盖完整时按目标资源位图判定，出现共享FD表、复杂控制消息或未建模入口时自动回退256槽扫描。索引为同一资源保留主/备witness，map写入与进程注册失败会形成显式容量指标并撤销快速路径；注册遗漏的目标exec还能沿最多16层祖先链进入保守扫描，进程退出会回收常用FD槽位与资源计数。enforce会返回EACCES而不是修改FD，索引和扫描均无法证明安全时失败闭锁。当前内核门禁已真实编译，因WSL没有BPF capability且启动LSM列表未启用bpf而未完成挂载实测。详情见 `docs/EBPF_AND_KERNEL_GUARD.md`。

## 本地 Web 控制台

Windows 下双击项目根目录的 `start_tracechain.bat`。脚本会检查运行中服务的首页、内核观测驾驶舱、Agent/FD 因果链脚本与当前源码是否一致；符合要求才复用。若 8765 被旧服务占用，会在其他空闲端口启动当前源码的本地后端和 SQLite，并打印、打开实际 URL。不会把健康但过时的页面当成比赛版。

Windows 安装多个 WSL 发行版时，Web 后端不再硬编码 `Ubuntu`。首次启动真实任务会枚举发行版，排除 Docker 内部发行版，并逐一验证项目挂载、Python、GCC、strace 和项目模块；任务命令及 SQLite 审计记录会保存实际选择的发行版。需要固定环境时可在启动后端前设置 `TRACECHAIN_WSL_DISTRO=Ubuntu-22.04`，不存在或探测失败会明确拒绝任务，不会悄悄切换。真实选择验收见 `runs/wsl-runtime-selection-final/summary.json`。

中文控制台现在是面向比赛演示的实时因果安全驾驶舱，同时支持在线实验与离线浏览。在线实验区会根据真实增量状态机动态绘制“敏感资源 → 活动 FD → exec 执行边界”的因果关系，同时展示进程创建、FD 持有、违规暴露边和最近状态变更流；不是按场景名称播放预设动画。图投影固定限制为 80 个节点、120 条边和 16 条最近事件，可随任务检查点恢复并持久化到 SQLite。运行档案可在当前页面打开因果抽屉，交互查看进程/执行边界拓扑、FD 传播链、紧凑证明和关键原始系统调用。详情 API 使用有界投影，每类集合最多 80 条、关键事件最多 160 条、单条原文最多 1600 字符；完整证据仍保存在运行目录。

首页还提供“比赛就绪中心”：后端优先读取 `runs/competition-readiness-proj32-final/summary.json`（旧目录仅作兼容回退）的有界投影，将系统能力证据和正式提交材料拆成两道门禁，并可打开对应中文报告。7 卡内核能力矩阵把“原子失败闭锁”和“真实双探针端到端运行”分开展示；第 7 卡可直达联合验收报告。界面不会根据场景名或固定常量显示通过。当前真实门禁为技术 12/16、正式 1/5，总状态 `FAIL`；新增 eBPF/strace 语义等价也是独立硬检查。

在管理员准备的特权 Linux 5.15+ 环境中，可用一条命令执行全部内核运行硬门禁：`python3 tests/run_proj32_privileged_acceptance.py --repeat 30 --out runs/proj32-privileged-acceptance-final`。它不会自动提权或修改内核配置；前置条件不足返回 77 且不启动工作负载，运行阶段任一失败立即停止。完整说明见 `docs/PRIVILEGED_EBPF_ACCEPTANCE.md`。

在线实验只能选择预定义无害场景、15/31/121 进程传播拓扑、1,000/5,000/20,000 轮真实因果压力、4/8/16/32 线程复杂负载或真实 Python HTTP 服务对照；后端在 WSL/Linux 中真实启动 strace。可恢复增量状态机为每个日志文件保存 byte offset、半行、unfinished/resumed 配对和 PID 事件序号，只解析新增字节，并实时刷新进程数、事件数、日志大小、策略结论、覆盖状态和发现数。性能区展示分析吞吐、单轮轮询耗时、12 事件因果窗口、压缩量、检查点和浏览器有界图投影；传播拓扑雷达则从真实父子边绘制进程层级，展示进程覆盖、传播深度、敏感资源、执行边界与投影压力。活动状态按间隔原子写入运行目录检查点，保存进程/FD 表、`CLONE_FILES` 共享关系、SCM_RIGHTS 队列和水位线缓冲；完整事件对象只保留活动 FD 等未来状态转移仍引用的证据，全部原始历史仍在 `raw/`。Web 后端重启后会按已记录的采集 PID 接管任务并从检查点继续。1 秒时间戳水位线用于重排跨线程迟到事件。运行中只能提前确认违规，未发现违规一律显示“证据收集中”；任务结束后删除临时检查点，以完整离线复盘结果回填并记录实时/复盘一致性，并在终端追加不受 WSL 输出编码影响的最终摘要。接口不接受任意 shell 命令、可执行文件路径或自定义参数。

在线实验还提供“自动修复闭环”：从真实违规事件生成别名感知计划，并实际运行部分修复、完整修复和过度修复版本，在决策舱分别展示建议覆盖、安全目标、功能完整和过度修复识别结果。Web 仍只接受预定义无害场景，不开放任意命令执行。

在线实验还提供“SourceLens 源码定位”：后端用真实 `strace -k` 捕获关键系统调用的用户态栈，根据 ELF 类型修正装载基址，再由 `addr2line` 恢复函数、源码文件和行号。驾驶舱展示从系统调用到源码行的证据路径；没有调试符号时只报告已经证明的模块/函数级位置，不补造行号。详情接口只返回最多 80 个关键事件的有界源码映射，完整栈原文仍保存在 `raw/`。

在线实验还提供“TraceBudget 采集预算”：后端真实执行全量与 19 类聚焦采集，前端以双通道预算舱展示后端协商、日志体积、采集耗时和语义等价率。最终保存的 6 组 WSL2 对照全部等价，日志中位数从 29597 B 降至 8919 B（缩减 69.866%），采集中位耗时从 162.249 ms 降至 114.839 ms（下降 29.221%）；相对直接运行的中位倍率由 6.569× 降至 4.649×。这些数值只描述本机本轮短生命周期无害样例，不外推为所有工作负载的固定收益。

在线实验新增“GuardRail 主动防护”：同一份未修复程序先以 `audit` 模式确认别名暴露，再以 `enforce` 模式按照策略中的“目标程序 × 资源”拒绝单元；命中目标边界后先调用 `unshare(CLONE_FILES)` 获取执行线程的内核私有 FD 表快照，再对同一 inode 的全部 FD 别名设置 `FD_CLOEXEC`。Web 还可直接运行“多线程 + CLONE_FILES 内核原子快照”对照实验。后端保存独立 JSONL 动作审计、原始 strace、helper 真值和 direct/audit/enforce 重复耗时；前端只读取任务真实指标展示双轨收敛、安全/功能联合结论和严格失败闭锁。通用本地工程可使用 `python3 -m tracechain_fd guard-run --policy policy.json --mode audit -- <程序> [参数...]`；Web 仍不接受任意命令。详细威胁模型见 `docs/GUARDRAIL_GUIDE.md`。

首页新增 PolicyForge / GateFlow 中枢：资源和目标子程序被编译成默认拒绝的完整矩阵，可下载为正式 `policy.json`；GateFlow 直接读取证据库中的真实运行，分别展示安全暴露、证据覆盖和功能完整三道门槛。严格模式阻断全部暴露，基线差异模式按稳定指纹与出现次数只阻断新增风险。CLI 同时生成 `gate.json` 与 SARIF 2.1.0，SourceLens 成功时 SARIF 可定位到实际源码行。稳定退出码为 0（通过）、10（安全暴露）、11（证据不完整）、12（功能失败）。完整接入说明见 `docs/CI_GATE_GUIDE.md`，GitHub Actions、GitLab CI、Jenkins 和通用 shell 模板位于 `examples/ci/`。

接入自己的 Linux 工程应使用 CLI，而不是 Web 任意命令入口。建议以 `-g -fno-omit-frame-pointer` 构建待测程序：

```bash
python3 -m tracechain_fd run \
  --policy policy.json --cwd . --source-root . --out runs/project \
  --collector-profile focused --collector-backend auto \
  -- ./build/server --config ./test-config.json
```

`run` 会真实执行指定程序、采集其后代、分析策略、生成中文报告与修复建议；退出码只用于基础功能检查，未配置独立功能 oracle 时不会把一次正常退出宣称为“修复已通过”。该任意工程命令能力只在本机 CLI 暴露。

也可以手动运行：

```bash
python -m webapp.server --host 127.0.0.1 --port 8765
```

Web 数据库只是可删除、可重建的摘要索引；策略结论和证据仍以各运行目录中的 `result.json`、原始日志和 `report.html` 为准。Web 服务默认只监听本机，不提供远程登录或任意命令执行入口。真实系统调用采集仍须在 Linux/WSL2 中使用 CLI 完成。

完整的真实 Linux 集成复现命令为：

```bash
python3 tests/run_linux_integration.py
python3 tests/run_fault_integration.py --out runs/fault-evidence
python3 tests/run_reliability_integration.py --out runs/reliability-evidence
python3 tests/run_performance_experiment.py --repeat 15 --out runs/performance-evidence
```

第一条命令会运行全部 41 个无害产品集成场景，并校验核心四场景的多运行对照；第二条命令基于真实采集日志的副本执行 3 个故障注入端到端场景；第三条命令执行确定性重放、truth 缺失及策略、输入、helper 不兼容共 5 项可靠性验收；第四条命令测量同一已编译样例直接运行与 strace 采集的耗时。其中原型自身保留 32 个基础语义场景。脚本在缺少必要 Linux 工具时以退出码 77 明确说明跳过原因。

功能挑战赛道的复杂负载与检测器对比：

```bash
python3 tests/run_complex_workload.py --repeat 3 --threads 4 --loops 100
python3 tests/run_detector_comparison.py --runs-root runs --out runs/detector-comparison
python3 tests/run_generated_benchmark.py --count 60 --seed 20261022 --out runs/generated-benchmark
python3 tests/run_concurrency_stress.py --threads 8,16,32 --repeat 2 --loops 100
python3 tests/run_complex_workload.py --out runs/scale-100k --threads 32 --loops 800 --repeat 1 --skip-external-scm --collector-timeout 600 --require-min-events 100000 --require-min-processes 35
python3 tests/run_live_soak.py --out runs/live-soak-30m --threads 8 --duration-seconds 1800 --pause-us 100000 --poll-seconds 1.0 --min-events 100000 --min-processes 11
python3 tests/run_real_service_workload.py --scenario exposed --out runs/real-service
python3 tests/run_real_service_workload.py --scenario partial --out runs/real-service
python3 tests/run_real_service_workload.py --scenario fixed --out runs/real-service
python3 tests/run_incremental_benchmark.py --run <已完成运行目录> --out runs/incremental-benchmark/benchmark.json
python3 tests/run_causal_proof_benchmark.py --out runs/causal-proof-benchmark-linux
python3 tests/run_live_causal_stress.py --loops 1000 --out runs/causal-stress
python3 tests/run_topology_scale.py --depth 4 --fanout 3 --resources 8 --out runs/topology-scale-121
python3 tests/run_remediation_validation.py --out runs/remediation-validation
python3 tests/run_collector_profile_benchmark.py --repeat 3 --out runs/collector-budget-final
python3 tests/run_kernel_index_model_check.py --seeds 64 --steps 2000 --out runs/kernel-index-model-final
```

这些命令真实创建多层进程树、多线程、多个虚构敏感资源、并发复制/关闭和外部 `SCM_RIGHTS`；检测器脚本用 21 个真实运行比较“仅 strace、传统规则、TraceChain-FD”；自动基准生成 60 个可复现场景；压力命令分别覆盖多档并发、10 万事件门槛和按单调时钟控制的在线长稳模式。内核索引模型脚本以独立穷举FD表oracle对照128,000次确定性状态变更，注入map压力、witness丢失和高编号扫描缺口；它验证算法安全语义，但不替代BPF运行。已保存的 30 分钟证据包含 183326 个事件，优化后的 60 秒内存复测中活动完整证据最多 9 个。紧凑因果证明基准隔离验证状态机内存上界；真实因果压力形成内核到报告的同一条可审计链；拓扑规模实验进一步验证 121 个真实进程、4 层传播、8 个资源和 81 个叶子 exec 边界。结果及指标见 `runs/` 和 `docs/EXPERIMENT_RESULTS.md`。

## 尚未完成的能力与限制

多运行修复比较器和 PRD 36 项预期行为覆盖已实现；受控进程族内、可由 `strace -yy` 关联 Unix socket 两端的 `SCM_RIGHTS` 传播、`CLONE_FILES|CLONE_THREAD` 共享表、`execveat` 的绝对路径、`AT_EMPTY_PATH`、目录 FD 相对路径和带工作目录注释的 `AT_FDCWD` 相对路径，以及 `ioctl(FIOCLEX/FIONCLEX)` 均已支持。缺少目录注释的相对 `execveat`、已删除目录来源和未同时采集发送端的外部 FD 来源仍会明确降级为“证据不足”，不会默认安全。SourceLens 依赖 Linux `strace -k`、可访问 ELF 和调试信息；剥离符号、编译优化/内联或直接系统调用可能只能得到模块或函数，状态会保持 `PARTIAL/UNAVAILABLE`。TraceBudget 的 `focused` 只对版本化的 19 类 FD 语义采集契约负责，新增状态转移必须先扩展共享契约并重跑全量/聚焦等价实验；它不是任意系统调用审计器。eBPF 源码、加载器和内核 FD 增量索引已编译；collector 与 TLS 探针在一次性最小能力 Docker/WSL2 Linux 6.6 容器中真实加载、采集并验收。普通无 BPF 权限的 WSL 用户会话仍失败关闭，启动 LSM 列表未包含 bpf，不能宣称 BPF LSM 已运行；性能与准确率仅适用于各自保存的受控工作负载。内核索引的共享表、复杂SCM、io_uring与未建模入口会撤销快速路径并保守扫描，不是通用MAC。在线引擎已避免周期性全量重放并支持跨Web后端重启恢复；若宿主机或WSL整体重启导致采集进程消失且尚未生成结果，任务会明确失败。最终离线复盘仍是权威结果。

GuardRail 是可选的用户态 exec 边界净化器，不是 Linux LSM/MAC、容器隔离或通用沙箱。它只覆盖成功注入动态库并通过已包装 `execv/execve/execveat/fexecve` 接口进入的受控动态链接进程；静态/setuid 程序、直接 `syscall(SYS_execveat)`、主动清除 `LD_PRELOAD`、exec 后按路径重开或新接收 `SCM_RIGHTS` 都不在防护保证内。对于命中的执行轨，它用内核 `unshare(CLONE_FILES)` 先将当前任务与线程/共享者的 FD 表分离，再扫描和净化私有快照，因此并发直接系统调用不会重新污染该快照；但 exec 随后失败时，FD 表私有化无法回滚。严格模式能在资源身份确认、私有化或动作失败时阻断目标 exec，但不能撤回边界前已读取的数据。

## 使用与来源

技术依据见 PRD 第 18 节。选题的课程认可、正式赛题映射、参赛资格、组员人数和截止日期仍需由团队确认。包内不包含字体文件、真实敏感信息或第三方获奖代码；比赛就绪评分与提交门禁见 `docs/COMPETITION_READINESS.md`，开源组件和 AI 辅助使用清单见 `docs/OPEN_SOURCE_AND_AI_DISCLOSURE.md`。
