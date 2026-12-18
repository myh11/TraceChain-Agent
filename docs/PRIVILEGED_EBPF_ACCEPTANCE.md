# proj32 特权 Linux eBPF 最终验收清单

本文用于管理员提供的专用 Linux 5.15+ 环境。项目不会自动提权、改 sysctl、关闭安全防护或替用户启用 BPF LSM。

## 0. 一键严格总验收

环境由管理员准备完成后，建议先运行唯一总入口：

```bash
python3 tests/run_proj32_privileged_acceptance.py \
  --profile monitoring \
  --repeat 30 \
  --out runs/proj32-privileged-acceptance-final
```

默认 `monitoring` 是 proj32 必需主线：先核验 Linux、BTF、bpffs、collector 与 TLS uprobe 加载能力，不把可选 BPF LSM 当成监测前提。前置条件不满足时返回 77、阶段数为 0，不执行任何工作负载。通过后按以下顺序串行执行并验证各自 JSON schema 和 SHA-256：

1. normal/all 多智能体 eBPF/strace 语义等价；
2. OpenSSL Prompt/Response uprobe；
3. 双探针 exec 前原子启动；
4. 至少 30 轮配对性能门禁。

比赛整改后的正式 P0 连续验收使用 `competition` 档，并显式选择 Linux 原生真实 Agent：

Windows + Docker Desktop 可从项目根目录运行一次性最小能力容器：

```powershell
.\tools\run_docker_competition_acceptance.ps1 -Repeat 15 -OutDir runs/proj32-docker-competition-new
```

脚本先构建 `docker/competition/Dockerfile`，把宿主源码只读挂载，复制到可销毁的容器工作区，并将本机 Codex 认证文件只读挂载后仅复制到容器 tmpfs。仅导出运行证据；容器移除状态及能力配置写入 `docker-attestation.json`。运行会发起真实模型请求，可能产生模型费用。Docker Desktop 容器不能创建 Codex 的嵌套 Bubblewrap 命名空间，因此工具执行由一次性容器隔离。该模式使用 host PID、`BPF/PERFMON/SYS_ADMIN` 能力和 `seccomp=unconfined`，不等于无权限容器，也不能用于运行不受信任的任意任务。2026-11-18 的同容器连续通过证据位于 `runs/proj32-docker-competition-final-20261118/`；性能结果限定于该工作负载与内核环境。

```bash
python3 tests/run_proj32_privileged_acceptance.py \
  --profile competition --repeat 30 \
  --real-agent-provider codex \
  --real-agent-executable /usr/local/bin/codex \
  --consent-live-agent \
  --out runs/proj32-competition-continuous-final
```

该命令在任何工作负载启动前检查真实 Agent、strace、GNU time、eBPF collector、TLS uprobe、BTF 与源码/加载器摘要。随后在同一个父进程和空证据目录内执行“等价性→TLS→原子启动→真实 Agent→四组性能矩阵”。每个阶段都绑定同一个 `acceptance_id`，并把阶段摘要 SHA-256 与前一阶段链接摘要串成哈希链。Windows CLI 或 WSL 中 `/mnt/c` 透传的 Windows CLI 不算 Linux 原生 Agent；缺少显式同意时不会使用登录凭据或发起模型调用。

单独预检/验收真实 Agent 与性能矩阵：

```bash
python3 tests/run_real_agent_acceptance.py \
  --provider codex --executable /usr/local/bin/codex \
  --consent-live-agent --out runs/real-agent-final

python3 tests/run_agent_performance_matrix.py \
  --repeat 30 --out runs/agent-performance-matrix-final
```

完成赛题主线后，可另运行 `--profile full`，它会在上述四阶段之前增加 CO-RE collector 与 BPF LSM 主动防护验收，并要求启动 LSM 列表包含 `bpf`。因此目标机没有 BPF LSM 时只会阻断额外主动防护，不会错误阻断赛题要求的非侵入式监测。

任一阶段退出非零、摘要不是 `PASS`、证据字段缺失或严格指标失败时立即停止，后续负载不会执行。只有总摘要 `status=PASS` 才能宣称 proj32 特权运行验收完成。下面各节用于定位单项问题和人工复核。

总入口在执行前生成 `tracechain-runtime-attestation-1.0` 指纹：读取当前 `boot_id`，流式计算内核 BTF、`SHA256SUMS.txt` 和三个 eBPF 加载器的 SHA-256，并逐项验证源码清单内容。每一阶段结束后重新取证，要求内核启动、内核版本、架构、BTF 和源码清单保持一致；内核阶段允许先重建加载器，随后四阶段必须保持加载器摘要一致。任一连续性检查失败都会停止后续阶段，不能把跨重启、跨源码或替换二进制的结果拼成一次通过。

`docs/DEVELOPMENT_STATUS.md` 是验收完成后持续追加的运行日志，明确不进入源码清单；`tools/update_source_manifest.py` 会排除它。运行代码、测试、策略、README 与其他固定文档仍在清单中。这样追加真实结果不会使刚完成的源码指纹失效；该排除不允许改动运行代码后继续沿用旧验收。

## 1. 环境前提

- Linux Kernel 5.15+，`/sys/kernel/btf/vmlinux` 可读；当前加载器、BPF 编译目标与用户态消息 ABI 仅完成 x86-64 验收；
- `/sys/fs/bpf` 必须是文件系统类型为 `bpf` 的真实挂载点；仅目录存在不算可用；
- clang、bpftool、gcc、make、pkg-config、libbpf/libelf/zlib 开发文件；
- 运行账户具备 root，或 CAP_BPF + CAP_PERFMON；旧内核可由管理员决定是否使用 CAP_SYS_ADMIN；
- 若验收 BPF LSM 主动门禁，启动参数的 LSM 列表必须包含 `bpf`。

只读检查：

```bash
uname -r
uname -m
test -r /sys/kernel/btf/vmlinux && echo BTF_OK
mount | grep ' /sys/fs/bpf '
test "$(findmnt -n -o FSTYPE --target /sys/fs/bpf)" = bpf && echo BPFFS_OK
grep '^CapEff:' /proc/self/status
cat /proc/sys/kernel/unprivileged_bpf_disabled
cat /sys/kernel/security/lsm
```

## 2. 构建与零工作负载探针

```bash
python3 -m tracechain_fd ebpf-build
python3 -m tracechain_fd doctor
```

`doctor` 必须报告 collector 运行可用。加载探针先加载并附加 BPF 程序，不启动 Agent 目标；失败时不得继续声称 eBPF 已运行。

## 3. CO-RE 与 strace 语义等价

```bash
python3 tests/run_ebpf_kernel_validation.py \
  --out runs/ebpf-kernel-validation-proj32

python3 tests/run_agent_ebpf_equivalence.py \
  --out runs/agent-ebpf-equivalence-proj32
```

至少检查：进程 fork/exec、open/dup/close/CLOEXEC/exec 边界、网络地址/端口、全局 sequence、ring 丢失、未配对退出和路径读取错误。退出码 0 才能记为运行通过；77 或 125 都是阻断，不是通过。

### OpenSSL uprobe 明文关联

```bash
python3 tests/run_tls_uprobe_validation.py \
  --out runs/tls-uprobe-validation-privileged
```

该命令先运行仅访问 `127.0.0.1`、只含虚构 Prompt/Response 的本地 TLS 功能负载，再真实加载并附加 `SSL_write`、`SSL_read`、`SSL_write_ex`、`SSL_read_ex` 探针对。最终必须同时满足：业务功能保持、加载器退出码 0、统计 `complete=true`、丢失和读取错误为 0、严格协议分类得到 Prompt 与 Response、没有持久化完整明文。只编译成功或仅功能负载成功都不能通过。

### 原子启动与首个 Prompt 覆盖

在准备好本地 TLS Agent 工作负载后，使用产品命令执行一次原子启动：

```bash
python3 -m tracechain_fd agent-atomic-run \
  --agent-id coder --workspace /tmp/tracechain-agent-lab/workspace \
  --policy examples/agent_policy.json \
  --library /lib/x86_64-linux-gnu/libssl.so.3 \
  --preview-bytes 128 --require-tls-semantic \
  -- python3 <本地无害Agent入口>
```

验收证据必须同时满足：系统生命周期包含 `TARGET_HELD → TARGET_RELEASED → COMPLETED`；TLS 生命周期先出现 `ATTACHED`；`atomic-monitor.json` 为 `COMPLETED`、`target_released=true`；Prompt 与 Response 均被识别；系统调用/TLS 两侧统计完整且零丢失；业务退出码符合预期。另需故意提供不可附加的 TLS 库或符号执行失败轨，确认返回 3、`target_released=false` 且业务 oracle 没有运行。

## 4. 多智能体 eBPF 端到端

```bash
python3 tests/run_agent_integration.py --backend ebpf \
  --out runs/agent-proj32-ebpf-final
```

验收标准：正常场景 `PASS/0 alerts`；综合场景 `VIOLATION`；功能均为 `pass`；覆盖完整；collector backend 为 `ebpf`；`ebpf_event_count > 0`；统计文件 `complete=true` 且 `lost_events=0`。

## 5. ≤5% 性能门禁

```bash
python3 tests/run_agent_ebpf_overhead.py --repeat 30 \
  --out runs/agent-ebpf-overhead-final
```

正式答辩建议至少 30 轮，在原生 Linux 文件系统与稳定 CPU 电源策略下运行。门禁要求：

- 配对中位损耗 ≤5%；
- ring 丢失为 0；
- 基线与监测轨功能退出一致；
- 保留每轮原始值，不裁剪不利样本；
- 同时报告 P95，不只报均值。

若失败，应优化采集字段、ring 大小、过滤范围或工作负载长度后重新生成独立证据；不得手工修改 summary。

## 6. BPF LSM（可选主动防护）

```bash
python3 -m tracechain_fd kernel-guard --policy examples/agent_fd_policy.json \
  --mode audit -- ./build/target
python3 -m tracechain_fd kernel-guard --policy examples/agent_fd_policy.json \
  --mode enforce -- ./build/target
```

先 audit 再 enforce。必须覆盖直接 syscall、静态目标、CLONE_FILES、外部 SCM_RIGHTS、高编号 FD、map 容量和丢失失败闭锁。功能保持由独立 oracle 检查。

## 7. 仍未覆盖的进阶项

当前已实现 OpenSSL ABI 的显式 PID 白名单探针：单事件最多 512 B，默认预览为 0，显式预览上限为 128 B，默认总预算为 10000 事件，完整原文不持久化，输出捕获前缀 SHA-256；预算耗尽会失败关闭，符号对全部缺失时加载器失败。严格协议标记支持同一 PID/SSL/方向内最多 8 个片段、512 字符的有界重组，1024 流状态淘汰会降级覆盖，但这不是完整 HTTP/2 消息解析。OpenSSL 3.6 的四组探针对已在最小能力容器真实 load/attach，并通过 Prompt/Response、零丢失和功能保持验收。BoringSSL/Go TLS、完整帧/消息重组及生产级内容字段化仍未覆盖，结论不得外推到所有 Agent TLS 栈。

