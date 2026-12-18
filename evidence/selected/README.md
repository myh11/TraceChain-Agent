# 精选过程证据

以下 12 个文件是从 `runs/` **逐字节复制**的原始结果，复制后与来源逐项比较 SHA-256：12/12 一致。相对路径及当前副本摘要见 [SHA256SUMS.txt](SHA256SUMS.txt)。本目录总大小约 393 KB，不能代替本地约 4.33 GB 的完整实验库。仓库提交前仍应由团队人工复查隐私与授权。

| 子目录 | 来源运行 | 提供什么 |
|---|---|---|
| `latest-30-rounds/` | `runs/proj32-repeat30-final-20261122/` | 最新连续验收总摘要、容器证明、TLS/真实 Agent 摘要、30 轮性能汇总及 120 条原始样本；总状态 **FAIL**。 |
| `earlier-pass/` | `runs/proj32-monotonic-final-20261122/` | 早期五阶段 PASS 与当轮性能数据；仅用于前后对照，不能代替最新结论。 |
| `clock-failure/` | `runs/proj32-final-evidence-20261122/` | 负墙钟导致统计中断的总摘要、样本和第 4 轮原始 GNU time TSV；保留失败历史。 |
| `library-discovery/` | `runs/tls-library-discovery-20261122/` | 两个真实 SSL 进程的自动库发现与未加载 SSL 进程的拒绝结果；只证明库发现，不证明 BoringSSL/Go TLS 探针。 |

在此目录运行 `sha256sum -c SHA256SUMS.txt` 可检查副本完整性。Windows PowerShell 可逐项用 `Get-FileHash -Algorithm SHA256` 对照。原始 `runs/` 因体量和可能包含受控语义片段而不建议整体上传。

这些是**实验文件证据**，不是 Git 提交历史。提交历史必须由比赛远端仓库中的真实提交记录提供。
