# FD 语义验证原型

这是项目原理的可运行验证，不是监测、检测或溯源产品。运行器用同一个 C 源文件分别编译主程序与辅助程序。主程序仅操作临时目录中的虚构文件；辅助程序观察已持有的 FD，并验证固定 stdout 输出。

## 运行

```bash
python3 run_checks.py --repeat 3 --out local_results.json
```

要求 Linux、可访问 /proc/self/fd、Python 3.10+ 和 GCC。无需 strace，无需 root，不联网。编译参数包含 -std=c11 -O2 -Wall -Wextra -Werror；不会将编译产物留在用户工程。

## 十五种情况

| case | 实验内容 | 预期敏感 FD 个数 | 正常输出 |
|---|---|---|---|
| exposed | 未设置执行时关闭 | 1 | 正常 |
| protected | 原入口带 CLOEXEC，没有复制 | 0 | 正常 |
| partial | 原入口带 CLOEXEC，普通 dup 出未保护别名 | 1 | 正常 |
| fixed_fcntl | 给复制出的别名补上 CLOEXEC | 0 | 正常 |
| fixed_dup3 | 通过 dup3(O_CLOEXEC) 复制 | 0 | 正常 |
| fixed_close | 关闭不需要的复制别名 | 0 | 正常 |
| fixed_f_dupfd | 通过 F_DUPFD_CLOEXEC 复制 | 0 | 正常 |
| partial_f_dupfd | 通过 F_DUPFD 复制出未保护别名 | 1 | 正常 |
| clear_cloexec | 将原入口的 FD_CLOEXEC 清除 | 1 | 正常 |
| reopened | 同一路径独立打开第二次且未保护 | 1 | 正常 |
| fd_reuse | 关闭后复用原 FD 编号重新打开 | 1 | 正常 |
| to_stdout | 将敏感入口复制至标准输出 | 1 | 失败，作为功能反例 |
| helper_close_after_exec | 辅助程序启动后立即关闭继承入口 | 0 | 正常 |
| parent_close | fork 后父关闭，子仍有已继承副本 | 1 | 正常 |
| overclosed | 敏感入口已保护，但子 stdout 也被关闭 | 0 | 失败，作为预期反例 |

报告中的 passed 表示符合该场景预期，不表示该场景本身安全。例如 exposed 的正确暴露，以及 overclosed 的功能失败，都是测试应当验证到的结果。

## 真值与边界

辅助程序使用实际 fstat 和 pread 观察目标资源，不重新按路径打开敏感文件；只记录是否能读取，不输出虚构文件内容。功能写入在创建 truth 文件之前发生，避免 truth 文件复用 stdout 编号造成假通过。

观察时点是辅助程序代码开始执行后，并非精确的内核 exec 边界。完整产品仍需独立解析日志、重建状态并在成功 exec 边界核验。原型源码、场景名和结果文件都不能作为分析器的检测答案。

当前 verified_results.json 包含本轮 WSL 环境的 96 次真实检查（32 个场景 × 3 次），全部符合预期。未验证完整产品、真实采集或 PRD 全部测试。

## GuardRail 专用原型

`tracechain_guard.c` 是产品 GuardRail 在受控动态链接进程中使用的 C11 LD_PRELOAD 防护层，不由 `run_checks.py` 单独判定结果；真实编译、注入、strace 复盘和 helper 独立真值由 `tests/run_guardrail_validation.py` 联合完成。`guard_concurrency_demo.c` 用 pthread 与 `clone(CLONE_FILES)` 持续制造真实 `dup/close` 竞态，由 `tests/run_guardrail_concurrency.py` 验证执行任务先 `unshare(CLONE_FILES)` 后净化的私有快照。`guard_fault_demo.c` 只用于严格模式故障注入：它打开虚构资源后删除路径，再尝试 exec 策略目标，预期被 GuardRail 以 `EPERM` 拒绝。这些程序都不访问真实敏感文件、不提权、不修改宿主机安全设置。
