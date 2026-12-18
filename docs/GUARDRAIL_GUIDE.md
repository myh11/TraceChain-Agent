# GuardRail 运行时防护指南

GuardRail 是 TraceChain-FD 的可选 exec 边界净化器。它把现有策略中的 `successful_exec + deny_inherited_handle` 单元编译成精确的“目标程序 × 资源”动作，在受控动态链接进程调用 exec 前处理敏感 FD。它用于课程实验、修复缓冲和可验证对照，不是 Linux LSM/MAC、容器隔离或通用沙箱。

项目另提供独立的BPF LSM内核门禁。二者不能混称：本指南中的GuardRail能够净化FD并继续exec，但依赖LD_PRELOAD；BPF LSM覆盖直接syscall和静态程序，却通过返回EACCES拒绝不安全exec。其构建、权限和有界扫描限制见 `EBPF_AND_KERNEL_GUARD.md`。

## 1. 两种模式

- `audit`：扫描目标边界，记录 `would_protect`，不修改 FD。应作为任何真实工程接入的第一步。
- `enforce`：默认设置 `FD_CLOEXEC`；已有保护记录为 `already_protected`，新动作记录为 `protected`。

`--action cloexec` 不会提前关闭当前程序的槽位，只在成功 exec 时生效，是默认选择。`--action close` 会立即关闭匹配槽位，可能破坏当前进程功能，只适用于已经验证其语义的程序。

## 2. 真实工程命令

```bash
python3 -m tracechain_fd guard-run \
  --policy policy.json --mode audit \
  --cwd . --source-root . \
  -- ./build/your-program arg1

python3 -m tracechain_fd guard-run \
  --policy policy.json --mode enforce --action cloexec --strict \
  --cwd . --source-root . \
  -- ./build/your-program arg1
```

运行目录包含 `policy.json`、`manifest.json`、`raw/trace.log*`、`guard-audit.jsonl`、`guard-audit-summary.json`、`result.json` 和中文 `report.html`。manifest 只记录环境覆盖项名称；原始 strace 仍可能包含明确传给子进程的策略路径，因此运行目录应按安全测试证据管理。

策略目标建议使用绝对路径，并让被测启动链在 exec 时同样传入绝对路径。GuardRail 动作层会规范化相对路径后匹配，但当前离线策略分析坚持对原始 exec 目标做精确身份比较；只出现相对目标时会返回 `NOT_APPLICABLE`，`guard-run` 以退出码 3 拒绝把动作记录误报成完整策略通过。

受控比赛实验：

```bash
python3 tests/run_guardrail_validation.py \
  --repeat 30 --out runs/guardrail-final

python3 tests/run_guardrail_concurrency.py \
  --repeat 5 --iterations 5000 --out runs/guardrail-concurrency-final
```

## 3. 策略和身份

GuardRail 复用正式策略校验器，不读取场景名称或预期答案。只有以下规则进入动作集合：

```json
{
  "boundary": "successful_exec",
  "effect": "deny_inherited_handle",
  "target_role": "报告插件",
  "resource_id": "配置密钥"
}
```

显式 `allow_inherited` 单元不受动作影响。目标和资源必须在启动前存在；如果目标角色带 `sha256`，摘要必须一致。边界内使用 `st_dev + st_ino` 匹配已经打开的槽位，因此普通 `dup/dup2/dup3/F_DUPFD` 别名不会因 FD 编号不同而漏掉。

## 4. 失败语义和审计

默认 `--strict`。目标命中后出现资源身份丢失、`/proc/self/fd` 扫描失败或动作失败时，GuardRail 写入原因并以 `EPERM` 拒绝 exec：

- `resource_unresolved`：策略资源在边界无法取得可信 inode。
- `fd_table_unshare_failed`：执行轨无法建立私有 FD 表快照。
- `scan_failed`：无法枚举 FD 表。
- `action_failed`：CLOEXEC/close 动作失败。
- `boundary_blocked`：严格模式已拒绝进入目标。

`--no-strict` 允许程序继续，但该次运行不能宣称已防护。JSONL 每条记录含 schema、策略 SHA-256、规则 ID、PID、目标、FD、资源、动作、结果、errno 和严格模式状态；同一边界批量写入，审计句柄带 `O_CLOEXEC|O_NOFOLLOW`。WSL 实验把热日志写入 Linux 0600 临时文件，任务结束后完整归档到项目目录，并分别报告运行时与归档耗时。

## 5. 能力边界

当前明确不保证：

- 静态链接、setuid/setgid 或动态加载器忽略 LD_PRELOAD 的程序；
- 直接 `syscall(SYS_execveat)`、主动清除环境或绕过已包装 libc 接口；
- exec 前已经读取或外传的数据；
- 目标 exec 后按路径重新打开资源，或随后通过 SCM_RIGHTS 收取的新 FD；
- 范围外进程和没有注入防护库的启动链；
- exec 包装入口完成 `unshare(CLONE_FILES)` 之前已经发生的数据读取或 FD 外传；
- exec 最终失败后的状态回滚（此时任务继续使用已经私有化的 FD 表）。

执行模式在目标命中后先调用 `unshare(CLONE_FILES)`，再扫描并净化内核复制出的私有 FD 表。由此，其他线程或 `CLONE_FILES` 共享者随后在旧表上的并发 `dup/close` 无法重新污染目标快照；真实多线程和共享表压力由独立 helper 验证。答辩表述应是“受策略约束、别名感知、内核私有快照、可审计并可失败闭锁的协作式 exec 边界净化”，不能称为“完整内核沙箱”或“不可绕过强制访问控制”。

## 6. 发布检查

1. audit 轨必须真实发现预期暴露，并且不会改变 helper 观察。
2. enforce 轨必须出现实际动作证据、策略 PASS 和 helper 观察 0。
3. stdout、退出码、健康检查等独立功能断言必须通过。
4. allow 单元、无关目标和非敏感 FD 不得被动作。
5. 身份确认故障必须生成 `boundary_blocked`，不能返回 PROTECTED。
6. direct/audit/enforce 应保存原始样本、中位数、P95 和归档耗时。
7. 多线程与 CLONE_FILES 必须运行 `run_guardrail_concurrency.py`，审计轨观察到暴露、全部执行轨观察为零且均记录 `fd_table_unshared`。
