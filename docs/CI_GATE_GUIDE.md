# PolicyForge 与 GateFlow 接入指南

## 1. 生成访问传播策略

下面的命令把两个资源和一个目标子程序编译为完整矩阵。矩阵默认拒绝，只有显式列入 `--allow` 的单元允许继承：

```bash
python3 -m tracechain_fd policy-init \
  --id 项目插件隔离 \
  --resource '配置密钥=${PROJECT_ROOT}/config/secret.env' \
  --resource '审计日志=${RUN_ROOT}/data/audit.log' \
  --target '报告插件=${PROJECT_ROOT}/build/reporter' \
  --allow '报告插件:审计日志' \
  --out ci/tracechain-policy.json \
  --preview-out ci/policy-matrix.json
```

对已经存在的目标二进制可增加 `--hash-targets`，策略会记录 SHA-256 身份。路径允许使用 `${PROJECT_ROOT}` 和 `${RUN_ROOT}`；实际运行时由 CLI 解析。Web 的 PolicyForge 只编译和下载策略，不访问用户输入的任意路径，也不执行命令。

## 2. 运行真实工程

```bash
python3 -m tracechain_fd run \
  --policy ci/tracechain-policy.json \
  --cwd "$PWD" --source-root "$PWD" --out runs/ci \
  -- ./build/integration-test
```

建议用 `-g -fno-omit-frame-pointer` 构建测试目标，以便 SARIF 告警定位到源码行。没有调试符号不会改变检测结论，只会降低源码定位覆盖率。

## 3. 执行 CI 门禁

严格模式阻断任何确认暴露：

```bash
python3 -m tracechain_fd gate runs/ci/run-project-* --out tracechain-gate
```

已有历史债务的项目可先指定一次经过确认的真实运行作为基线。此时稳定指纹由规则、资源、目标角色和原因码构成；只有新增类型或同类暴露次数增长才会阻断：

```bash
python3 -m tracechain_fd gate runs/ci/candidate \
  --baseline baselines/approved-run \
  --out tracechain-gate
```

门禁同时检查证据覆盖和功能状态，优先级为功能损坏、证据不完整、安全暴露。稳定退出码如下：

| 退出码 | 含义 |
|---:|---|
| 0 | 门禁通过 |
| 2 | 输入、文件或 JSON 无效 |
| 10 | 确认暴露，或相对基线出现安全回归 |
| 11 | 日志、覆盖或分析证据不完整 |
| 12 | 正常功能检查失败 |

输出目录始终包含：

- `gate.json`：稳定机器可读结论、运行摘要、指纹和回归计数。
- `tracechain-fd.sarif`：SARIF 2.1.0；SourceLens 成功时包含真实源码文件与行号。

模板位于 `examples/ci/`，分别覆盖通用 shell、GitHub Actions、GitLab CI 和 Jenkins。模板中的构建脚本、策略路径与测试命令是项目占位符，接入时必须替换成自己的无害测试工作负载。

## 4. GateFlow 与 GuardRail 的职责边界

GateFlow 是构建/发布门禁：它读取已经完成的 `result.json`，通过稳定退出码阻止流水线继续，不修改被测进程的 FD。GuardRail 是可选的运行时 exec 边界动作：它只能在成功注入的受控动态链接进程中，对策略拒绝对匹配的 FD 设置 CLOEXEC 或关闭，并另存 JSONL 审计。两者不能混称。

推荐顺序是：先用 `run + gate` 找到和固定问题，再用 `guard-run --mode audit` 验证 GuardRail 作用域，最后在专门回归环境切到 `--mode enforce`。即使 GuardRail 执行轨通过，CI 仍应保留 GateFlow 对证据完整性与功能回归的检查；真实工程没有独立功能 oracle 时，`guard-run` 不会仅凭退出码宣称联合修复通过。
