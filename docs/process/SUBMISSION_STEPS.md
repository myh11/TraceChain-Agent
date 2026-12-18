# 比赛仓库提交步骤

## 先确认真实远端历史

当前开发目录没有 `.git`。先打开比赛平台分配的 Git 仓库，检查是否已有真实提交及团队成员的分支。如果已有历史，**克隆该仓库并在克隆目录提交**；不要在当前资料目录另建一个不相关的仓库，再声称它延续了过去历史。如果远端为空，以当前可运行版本作为第一笔真实提交，说明“此前开发活动由文档和实验记录证明；Git 历史从此次导入开始”。

## 放入哪些文件

- 源码和构建：`tracechain_agent/`、`tracechain_fd/`、`ebpf/`、`prototype/`、`frontend/`、`webapp/*.py`、`tools/`、`docker/`、`examples/`、`tests/`。
- 文档：`README.md`、`docs/`（包括`docs/用户操作手册.md`及其配图）、`.gitignore`、`SHA256SUMS.txt`、`judge_start.bat`、`start_tracechain.bat`。
- 过程证据：`evidence/selected/`。先在本机执行 SHA-256 校验；检查是否包含不宜公开的信息。
- **不要整体复制：**`runs/`、`webapp/data/`、`ebpf/build/`、`__pycache__/`、`.chart-data-*`、本地日志和认证文件。完整运行目录保留在团队机器，必要时通过合规的单独附件交付；仓库内的索引需说明这一点。

上述是提交范围建议，仍须以比赛平台的文件大小、许可证与材料要求为准。`deliverables/` 中的答辩材料按平台要求提交，不要把演示稿当作开发历史。

## 提交前检查

在克隆好的比赛仓库中复制上述白名单文件，再执行：

```bash
git status --short
git add README.md .gitignore SHA256SUMS.txt judge_start.bat start_tracechain.bat docs evidence/selected \
  tracechain_agent tracechain_fd ebpf prototype frontend tools docker examples tests \
  webapp/__init__.py webapp/database.py webapp/server.py
git diff --cached --stat
git diff --cached --name-only
```

逐项核对暂存清单，确认没有 `runs/`、`webapp/data/`、密钥或大体积生成文件；必要时先从暂存区移除意外文件。然后按**真实发生的工作**提交：

```bash
git commit -m "导入 TraceChain-Agent 源码、测试与可核查过程证据"
git push origin <实际分支名>
git log --oneline --decorate -5
```

此后每完成一个真实阶段再提交对应改动与测试结果。把远端提交链接和提交 ID 补进过程材料；在拿到比赛仓库地址前，不能写一个虚构链接。不要改提交日期或拆分当前快照来伪造过去的迭代。
