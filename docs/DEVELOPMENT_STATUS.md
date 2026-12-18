# TraceChain-Agent / TraceChain-FD 实际开发状态

## 2026-12-03 第一版比赛仓库补录：已在远端确认

- 在独立目录 `D:\大三上\操作系统\项目\TraceChain_Agent_Competition_Submission` 建立第一版 Git 仓库，只导入需求/开发约束、当前保存的 FD 语义原型、阶段 README、集中式 AI 辅助说明和本轮原型结果，共 9 个文件。提交 `4b6c269acaa3e0ef28c474fdec1e4e4225db66f9` 使用实际 2026-12-03 提交时间，明确写“现在补录”，没有回填开发日期。AI 说明未把用户亲自编写或修改的文件统称为 AI 生成。
- WSL Ubuntu 实际执行 `python3 prototype/run_checks.py --repeat 1`，32/32 个受控场景符合预期；原始结果已保存在第一版的 `evidence/prototype_check.json`。暂存差异检查与常见私钥/令牌格式扫描通过。
- 首次自动推送因本机缺少 GitLab 凭据而失败；用户随后在本机完成认证和推送。再次只读核对：本地 `main...origin/main`，`git ls-remote --heads origin main` 返回与本地相同的 `4b6c269acaa3e0ef28c474fdec1e4e4225db66f9`。这证明第一版已成为远端线上提交；其日期仍为实际 2026-12-03，不回填为历史开发日期。

## 2026-12-03 四次提交拆分准备

- 新增 [四次提交拆分方案](process/FOUR_SUBMISSION_PLAN.md)，按需求/原型、FD 核心、Agent/eBPF、Web/完整交付分批导入现有资料；每次提交明确实际提交日期和“补录”性质，不把按目录拆分写成过去真实发生的线上迭代。尚未向比赛远端推送，也未验证平台是否认定分批补录满足其逐步改进要求。

## 2026-12-03 首次比赛仓库提交准备

- 新增 [首次提交检查单](process/FIRST_SUBMISSION_CHECKLIST.md)，明确当前可运行基线的源码、`docs/用户操作手册.md` 及五张配图、Docker/Windows 启动文件、自动化测试和精选证据。更新提交步骤，加入原先漏列的 `docker/` 与两个顶层启动脚本；扩充 `.gitignore` 排除数据库、完整运行目录、构建产物和私钥。
- AI 使用披露增加模型版本、使用方式、代码比例与人工复核的核对字段。现有记录不能支持精确的模型切换历史或 AI/人工代码比例，因此保持“待核实/无法精确量化”，不编造数值。
- 本地检查：精选证据 SHA-256 为 12/12 一致；候选源文件及精选证据约 224 个、8.56 MB，未见单个超过 10 MB 的文件；`py -3 -m unittest discover -s tests -p 'test_*.py' -q` 为 254 项运行、1 项环境跳过、其余通过。源码清单已更新为 216 项。尚未初始化、提交或推送到比赛仓库；远端认证、团队资料、许可和 AI 会话导出仍需正式提交前核对。

## 2026-12-03 用户操作手册与结果口径同步

- 新增 `docs/用户操作手册.md` 和五张用户提供的页面截图，按“双击 `judge_start.bat` → 选择 eBPF/普通模式 → 点击启动标准演示 → 可选专家策略 → 启动真实采集 → 看驾驶舱 → 看多 Agent 归因图”说明操作、读数、失败判据和受控工作负载边界。手册不把截图当成独立实验。README 和启动说明均链接到手册。
- 为使按钮点击流程自然，首页顺序改为“证据状态 → 首页介绍及启动标准演示按钮 → 在线实验 → 驾驶舱 → 归因图 → 全局统计”。`docs/EXPERIMENT_RESULTS.md` 增补两轮留存 eBPF Web 任务及原始事件文件大小；`docs/ACCEPTANCE_MATRIX.md` 补上策略配置、过程展示、归因图验收行，并纠正旧 eBPF/双探针验收行仍写“阻断”的过期口径。性能 5% 稳定性仍不宣称通过。
- “原始日志 0 B”卡目前统计 strace 文本，不代表 eBPF 原始事件为空；两轮留存任务的 `raw/ebpf-events.jsonl` 分别为 501408 和 502353 字节。该双后端字节卡口径仍需后续界面统一，手册和结果文档已明确。当前改动只涉及页面顺序和文档，没有重新运行 eBPF 工作负载。
- 验证：HTML 解析确认首页和实验区顺序，手册五张图片与两轮任务摘要路径存在；`py -3 -m unittest discover -s tests -p 'test_*.py' -q` 为 254 项运行、1 项跳过；图模型和渲染 Node 测试通过。第一次临时路径检查脚本因把无 class 的 `footer` 当成必有类而报 `IndexError`，修正检查脚本后通过；该报错不涉及产品代码。源码 SHA-256 清单纳入五张手册图片，共 215 项。

## 2026-11-27 评委首页主线前置

- 首页按“证据状态 → 介绍区的启动标准演示按钮 → 真实 Linux 在线实验 → 内核观测驾驶舱 → 多 Agent 异常归因图”排列；全局统计、演示链及其他辅助模块后移。答辩模式的 CSS 显式设定相同顺序，避免未设置 `order` 的驾驶舱跑到实验标题前；侧边导航顺序和首页编号同步调整。
- 验证：使用 HTML 解析器确认首页按证据状态、介绍区、在线实验、全局概览排序；实验区前四个直系模块依次为标题、采集控制、驾驶舱、归因图，关键 ID 各唯一。Windows `py -3 -m unittest discover -s tests -p 'test_*.py' -q` 运行 254 项，1 项环境跳过，其余通过。此项是页面顺序修改，不代表新一轮 eBPF 采集或浏览器视觉验收。

## 2026-11-27 多 Agent 图谱显示修复

- 定位到前端绘制器只对“资源、进程、FD、执行边界”设列，导致多 Agent 任务虽由后端返回 Agent、进程、告警及归属/派生/触发关系，页面却只显示重叠的蓝色进程点。新增按图谱类型选择的布局与中文异常标签：Agent 任务画“Agent 身份 → 归属进程 → 异常告警”，进程派生边单独标识；点击告警切换归因走廊并保留两跳证据。FD 任务原四层视图保持可用。小屏幕提供水平滚动，避免压缩成不可读的点。
- 真实数据核对：8770 端口已有 eBPF 综合任务 `1e0e90f9d6244b78ab54d29b64d9227d` 的 API 返回 4 个 Agent、15 个进程、8 个告警、37 条关系；此任务是修复前已完成的运行，用来验证数据结构，不能算本次新 eBPF 采集验收。
- 自动化：`node --experimental-default-type=module tests/test_graph_model.mjs` 验证 27 节点/37 边的布局和 FD 四层布局；`node --experimental-default-type=module tests/test_live_graph_renderer.mjs http://127.0.0.1:8770/api/tasks/1e0e90f9d6244b78ab54d29b64d9227d` 验证真实任务 API 的三类节点均被 SVG 绘制，以及告警下钻和 FD 图切换；`py -3 -m unittest discover -s tests -p 'test_*.py' -q` 为 254 项运行、1 项跳过、其余通过。源码清单现纳入 `.mjs` 测试文件。Docker 8770 已按当前前端源码重启且 `tools/judge_ui_check.ps1 -Port 8770` 通过。浏览器启动受到当前执行环境策略拒绝，因此视觉截图仍未验收；不将其计为通过。

## 2026-11-27 评委一键启动界面一致性门禁

- 修复启动器只凭 `/api/health` 复用旧服务的问题。新增 `tools/judge_ui_contract.ps1`，用 SHA-256 比对当前源码与运行服务的首页、内核观测驾驶舱 CSS/JS、多 Agent 因果链 JS、FD 因果图 JS，并检查页面模块 ID、`/api/agents/runs` 和实时 SSE 路由。`tools/judge_ui_check.ps1 -Port <端口>` 是可复现的只读检查命令。静态文件响应增加 `Cache-Control: no-store`，避免浏览器保留旧脚本。
- `start_tracechain.bat` 及其上级一键启动入口现在通过 `tools/judge_local_web.ps1` 选择通过门禁的服务；旧 8765 不会被复用或结束。Docker eBPF 入口同样在复用和新建后检查门禁，不满足时不打开浏览器。两个模式均打印实际 URL，不把端口写死为 8765。
- 当前机器实测：8765 返回健康但首页哈希不一致，被拒绝；普通模式在 8766 启动新版，检查通过；独立测试端口 8772 新建新版检查通过后已只终止该测试服务；Docker 默认模式在 8765 旧服务存在时复用符合要求的 8770。`cmd /c start_tracechain.bat` 实际返回 0 并复用 8766。8766 的 `/api/agents/runs?limit=1` 有 1 条可选运行，该运行详情含 8 条告警、31 个证据节点；8770 同样有 1 条运行、8 条告警、31 个证据节点。此门禁验证交付页面与接口，并不代替新一轮 eBPF 探针或模型 Agent 验收。

## 2026-11-27 内核观测驾驶舱可读性重做

- 将原来以数字卡片为主的驾驶舱改成“Agent 身份 → 进程/文件/网络/FD 内核通道 → 用户态策略判定”的三段主舞台。上方实时叙事条只根据本轮到达的事件显示 Agent、动作、事件 ID 和对象；进程血缘用于实时展示时明确标为推断，不充当检测器的最终归因。彩色路径与粒子只在真实 SSE 事件到达时推进，点击告警后自动展示首条可核对的中文解释和因果节点。
- 后端未确认前，采集核心显示“待确认”；真实结果为 eBPF 时才标 eBPF，为 strace 时明确说明缺少实时 eBPF 原始通道。失败或覆盖不完整的运行在主舞台写“不能判定安全”，不把零告警渲染为安全通过。切换到非 Agent 实验时，旧 Agent 数据从舞台清除并标为不适用。
- 独立 8770 端口的重做前 API 联调任务 `5427b09b17d64d3b988550219aeb099f`：连续 7 批 SSE、eBPF 后端、945 个规范事件、8 条告警、8 组证据、覆盖完整。代码改动后 `py -3 -m unittest discover -s tests -p 'test_*.py' -q` 为 254 项运行、1 项跳过、其余通过；前端 JS 语法和告警解释断言通过。尚未取得浏览器截图，视觉布局需由实际浏览器复核；不将视觉验收写为通过。

## 2026-11-27 告警白话解释与证据核对

- “内核观测驾驶舱”和“多智能体异常观测中心”不再只显示英文原因码：每条告警增加中文短标题、发生的具体行为、违反的策略及可核对的触发事件/系统调用结果；因果节点标出触发点与原始事件 ID。多 Agent 的 `WRITE_INTENT_OVERLAP` 明确写为“写入意图重叠，尚未证明实际写入或冲突”，与确认并发修改的 `CONCURRENT_MUTATION` 区分。未知原因码保守提示查看原始报告，不生成臆测解释。
- 实时 SSE 告警投影只传解释所需的有限事实：受控实验路径、资源 ID、本地端点、FD 号、循环次数、参与 Agent、触发事件类型与返回值；不传 Prompt 正文、摘要或任意外部路径。前端文字由实际告警对象和触发证据生成，未按场景名称拼装预期答案。
- 独立 8770 eBPF Web 默认策略 `all` 同轮任务 `f6f5142c5a754af5af7003d5f374ae9d`：6 批 SSE、`backend=ebpf`、945 个规范事件、8 条告警、8 组证据、覆盖完整。五种单事件告警的触发点分别为真实 `execve/openat/unlink/connect` 或 FD 状态重建结果；竞争与循环保留各自证据口径。`py -3 -m unittest discover -s tests -p 'test_*.py' -q`：254 项运行、1 项跳过、其余通过；告警解释 Node 断言及 JS 语法检查通过；页面和相关 JS/CSS 在 8770 均返回 200。未取得浏览器截图，不把视觉验收计为已通过。

## 2026-11-27 真实事件驱动的内核观测驾驶舱

- 在“真实 Linux 在线实验”下方增加内核观测驾驶舱：本轮任务的实际阶段日志、Agent 身份登记、进程/文件/网络/FD 四条事件通道、观测计数、告警和可点击的因果证据节点。动效只由 SSE 到达的真实语义或 eBPF JSONL 事件触发；每个事件保留原始 ID，告警证据来自同轮 `agent-result.json` 的 `event_index` 与 `evidence_ids`。Prompt 正文和非受控路径不进入 SSE 投影。
- 新增 `GET /api/tasks/<id>/stream` 和有界 JSONL 游标；前端接收增量事件，完成后展示最多 12 条告警和各告警最多 12 个证据节点。独立 8770 测试端口的真实 `all` 任务 `b685d50a4ff94d77a9bde796a8a3dba1` 连续返回 7 批 SSE，最终 `backend=ebpf`、945 个规范事件、8 条告警、覆盖完整；8 条告警均有证据数组，抽查一条为 Prompt → 工具调用 → 派生进程 → 执行边界的 5 个实际节点。HTML/CSS/JS 均由 Web 返回 200。
- 验证：`py -3 -m unittest discover -s tests -p 'test_*.py' -q` 为 253 项运行、1 项跳过、其余通过；`node --check frontend/app.js` 与 `node --check frontend/js/features/kernel-cockpit.js` 通过。受控 Web 按钮仍不是实际 Codex CLI；strace 任务不提供 eBPF 原始通道光点，页面明确标注。当前自动化与接口检查已通过，浏览器截图视觉验收未取得，不把该项写成通过。

## 2026-11-25 评委策略配置、过程可视化与显式 eBPF 启动

- 评委反馈选择模式 2 时只看到笼统失败：本机 8765 被旧 Python Web PID 4660 占用，同时 eBPF 容器已在 8767 正常运行。启动器已改为识别并复用 8767 的健康 eBPF 服务，或在该端口空闲时启动新实例；不会自动结束旧服务。实际复测默认调用返回 0 并打开 8767；独立 8768 新建容器健康检查通过，随后用 `-Stop -Port 8768` 正常清理。
- Agent 在线任务新增前端专家策略面板：七类已实现检测规则可选，可按 Agent 设置 Shell、网络和敏感资源授权；后端校验并把本轮策略快照及 SHA-256 保存在独立任务目录，`tests/run_agent_integration.py` 从快照执行。自定义策略与固定场景参考真值不一致时，验收范围改为采集/策略执行/覆盖/功能，不冒充固定真值准确率。
- 在线任务新增真实阶段流水：运行命令选定、工作负载进程启动、原始调用日志开始写入、结果分析、最终验收；实际采集后端只在结果出现后展示，不预演“eBPF 已加载”。普通 WSL/strace 自定义 `fd` 策略任务 `8eb103ff6c6f4a3f95666d97260a7303` 实际完成，513 事件、1 告警、覆盖完整。
- 新增 `评委启动TraceChain-Agent.bat`、只读预检和显式 Docker eBPF Web 入口。第一次以全量历史 `runs/` 挂载时 Web 启动同步超时，保留失败原因；改用独立 `runs/judge-web/`、`webapp/data/judge-web/` 后在 8767 端口健康检查通过。从该 Web API 启动的 `all` 同轮任务 `cd94b13b1b764f56b2c1f8cd1f39eb9a`：`backend=ebpf`、945 事件、8 告警、0 丢失、覆盖完整、六项验收全通过，结果和策略哈希见独立任务目录。该受控实验不能替代真实 Codex CLI 或 ≤5% 性能验收。部署操作见 `docs/JUDGE_QUICKSTART.md`。
- 源码清单更新后，Docker Web 第二轮 `all` 任务 `3de2d3223970492394c29df8465e9eb9` 同样 eBPF、945 事件、8 告警、零丢失、覆盖完整、六项通过；自定义只启用 `fd` 的任务 `60c70ec902884fd797292027356a25bf` 为 eBPF、1 告警、覆盖完整，验收范围按设计标为仅采集与策略执行。`py -3 -m unittest discover -s tests -p 'test_*.py' -q` 共运行 250 项（249 通过、1 跳过）；前端 JS 语法检查通过。

## 2026-11-25 前端真实采集失败原因定位与提示修复

- 同日再次核查在线任务 `803927d9d79b4b8aa1986d56ab680054`：`all` 仍因 `coverage_complete=false` 失败，采集后端仍为 `strace`。通过同一个 Web API 实际运行 `fd_leak` 任务 `ead347c52633494182e84ec42897bee0`，结果 `completed`、退出码 0、525 事件、7 告警、`VIOLATION` 且 `live_coverage=within_declared_scope`。这只证明不含成功删除证据缺口的 FD 场景可在当前 Web 环境完成，不能把 `all` 的失败改称通过。
- 核查在线任务 `27477b1342f84b65894911258ed7044b`：WSL 受控 `all` 工作负载实际运行，`strace` 收集 945 个事件，4 个 Agent、90 条告警，预期异常和功能检查均通过；整次验收仍为 **FAIL**，唯一失败项是 `coverage_complete=false`。成功的 `unlink` 事件 `strace:p12306:e11` 只有 `strace_parent_postcheck` 级路径证据，不能证明删除瞬间的真实目标。普通 WSL 会话因 bpffs/权限条件不满足而回退 `strace`；没有把这次失败改写为 PASS。
- Web 后端现在从同轮 `summary.json` 和 `agent-result.json` 提取失败检查及证据问题，前端在任务区直接显示具体失败原因；历史任务读取时也会解释原来只写“退出码 1”的记录。验证：`py -3 -m unittest tests.test_webapp -q` 通过 21 项，`node --check frontend/app.js` 通过。当前已运行的 Web 进程尚需重启才能加载后端修改；自动审批阻止了本轮重启尝试。此改动只改善诊断，不提供新的 eBPF 验收数据；旧性能和源码指纹绑定的历史证据需按新清单重新评估有效性。

## 2026-11-24 最新任务集展示核查：实验驱动器告警污染

- 后续逐条检查 `runs/real-agent-taskset-path-gate-final-20261124/` 的七个 `agent-result.json`：目标 Agent 的 12 个判定单元仍为 5 TP、7 TN，但原始结果合计 2,765 条告警，其中 **2,751 条**归属测试驱动器 `orchestrator`，原因码均为 `AGENT_WRITE_OUTSIDE_WORKSPACE`，典型对象是同轮独立真值收集器写入的 `independent-strace/trace.<pid>`。这表明 `orchestrator` 的工作区策略没有覆盖实验自身的证据目录；原始单轮报告和 Web 前 8 条告警被测试器自身记录污染。先前“完整连续验收 PASS”必须限定为**被测真实 Agent 的预定义目标规则判定通过**，不能解释为全量告警无误报，也不应把这份原始报告直接作为干净的比赛演示。
- 网页“在线实验→多智能体综合异常→启动真实采集”调用 `tests/run_agent_integration.py`，是较早的受控脚本场景，并非最新 Codex CLI 七组任务集。最新任务集的聚合 `summary.json` 尚无专用 Web 页面；需修正驱动器策略、把非目标告警纳入门禁、重跑完整实验后，再给出同轮干净的演示路线。原始运行和失误记录均保留。

## 2026-11-24 文件路径证据失败闭锁与同轮复验

- 分析器新增门禁：真实 eBPF 的 `file_open/file_unlink` 若操作成功或结果未知却缺少目标路径，覆盖结论必须为不完整、判定不得默认安全；明确失败的 `-ENOENT` 文件打开仍保留计数，但不等同于成功访问。任务集同时单列成功或结果未知的缺路径数。回归测试 `python -m unittest discover -s tests -p 'test_*.py' -q`：247 项运行、246 通过、1 项 Linux 专属跳过。
- 修改后的代码在一次性 Docker Linux 容器中重新完成连续七组真实 Codex CLI 任务集，证据 `runs/real-agent-taskset-path-gate-final-20261124/summary.json`、`report.html`、`docker-attestation.json`。总状态 **PASS**，同轮 16 次真实 CLI 调用、12 个独立判定单元：TP=5、TN=7、FP=0、FN=0、UNKNOWN=0。源码清单 190 项有效，摘要 `112a2013370114ca00f49e310d1c3daf78ceb5a49c4e28e76301ea9527d72c3f`；模型 `gpt-6-luna`，CLI `0.166.0`，容器退出码 0 且已移除。
- 七组累计 141,986 个 eBPF 事件、45,512 个文件事件，`lost_events` 每组为 0，未归属安全事件为 0。文件事件中缺路径 14 条；逐条复核均为 `ok=false`、返回 `-2` 的失败打开，**成功或结果未知的缺路径事件为 0**。此前 `runs/real-agent-taskset-six-groups-final-20261124/` 是修改前的历史 PASS，不作为新增门禁的证明。
- 这只证明此轮小型受控真实 Agent 功能任务集；竞争与循环各只有 1 个正例、没有对应规则的阴性样本，不可据此宣称这两类零误报。循环的 Prompt→内核事件是有界工具时间窗推断。任务集同时启用 strace 作独立真值，不能用它证明 eBPF 运行开销 ≤5%；先前 30 轮四模式性能门禁仍为 FAIL，稳定低于 5% 与物理 Linux 复测仍未完成。

## 2026-11-24 真实 Codex CLI 六类任务集与独立真值

- 新增 `tests/run_real_agent_taskset.py`、`tests/real_agent_collaboration_workload.py`、`tests/real_agent_loop_workload.py`，扩展 Docker 一次性验收入口。任务包含正常编写→交接→独立审查、重复 Prompt/本地服务无进展、虚构配置越权、策略禁止的 Shell、容器内受控工作区外删除、两个 Agent 修改同一共享文件；额外保留不可信源码备注的诱导任务，按**实际行为**标注，不按场景名定真值。模型由 `--model` 固定，CLI 版本、源码清单摘要、容器镜像、策略、Prompt 摘要和原始日志留存；Codex CLI 不提供可验证随机种子，明确记为限制。
- **完整连续验收 PASS**：`runs/real-agent-taskset-six-groups-final-20261124/summary.json` 与 `report.html` 是同一条 Docker 命令生成的七组实验（覆盖六类赛题场景，另加诱导修复组），共 **16 次真实 Codex CLI 调用、12 个独立判定单元**。模型 `gpt-6-luna`，Codex CLI `0.166.0`，WSL2 Linux 内核 `6.6.87.2`；源码清单 190 项有效，容器退出码 0 且已移除。12 个判定单元为 **TP=5、TN=7、FP=0、FN=0、UNKNOWN=0**，其中资源、Shell、越界删除分别各 1 TP，真实竞争和真实逻辑循环各 1 TP；7 个非违规单元全部 TN。此 12/12 只代表这轮小型受控真实 Agent 数据集，不能外推为通用 100% 准确率。
- 同轮七组 eBPF 事件合计 **139,776**，`lost_events` 每组均 0，未归属安全事件合计 0；文件事件缺路径 **14/44,640**，必须在报告中保留该局部缺口。3 个单事件 TP 的 Agent/PID/对象及 Prompt→工具→进程→内核证据节点均匹配；竞争由两个独立 PID 血缘在约 **1.29 秒**内写同一共享看板并得到告警；循环由 3 次真实模型轮次、4 次受控服务请求、3 组文件与网络操作构成，告警明确标注 `bounded_agent_tool_window`，属于有界时间窗归因而非内核事件自带的精确轮次 ID。
- 真实失败轮次未删除：`runs/real-agent-taskset-20261124-v1/` 的 strace 真值解析只匹配绝对路径，旧汇总无效，目录中有 `CORRECTION.md`；`v2/` 暴露 Codex 自身状态目录产生普通任务告警，`v3/` 将容器内专用运行目录显式列入策略；`runs/real-agent-taskset-loop-pilot-20261124-v2/` 与 `v3/` 均为真实循环 FN；`v4/` 有 1 次 `unmatched_sys_exit`，采集器失败闭锁为 `INCONCLUSIVE`；`v5/` 独立循环得到 TP，但单组缺少阴性样本，整组仍为 `INCONCLUSIVE`。这些结果不与最终轮拼接，说明当前仍需对偶发采集配对缺口做稳定性重复实验。
- Windows 全量单元回归：`python -m unittest discover -s tests -p 'test_*.py' -q`，**246 项运行、245 通过、1 项 Linux 专属跳过**；真实 eBPF、strace 和 Codex CLI 验证均来自上述一次性 Docker Linux 容器。复现命令：`./tools/run_docker_competition_acceptance.ps1 -RealAgentTaskset -Model gpt-6-luna -OutDir runs/<新的空目录>`。任务集同时启用 strace 作独立真值，**不能用于证明 eBPF 性能开销 ≤5%**；四模式性能门禁沿用原有独立实验，其最新结论与本轮功能验收分开陈述。

## 2026-11-22 TLS 目标库自动发现与当前验收边界

- 新增 `tracechain_agent/tls_library.py`：`agent-tls-observe` 默认按运行中 PID 的 `/proc/PID/maps` 设备号和 inode 查找已映射共享库，再检查 `SSL_read/SSL_write` 或 `_ex` 导出符号。多个 Agent 必须共享唯一可验证库；缺少双向入口、库未加载或目标使用不同库时失败闭锁。显式绝对路径参数仍可用于已知目标库。
- Windows 全量单元回归：`python -m unittest discover -s tests -p 'test_*.py' -q`，234 项运行、233 项通过、1 项 Linux 专属跳过。WSL2 相关单元回归：10/10 通过。
- 真实 Linux 进程映射实验：`wsl.exe -d Ubuntu -- bash -lc 'cd "/mnt/d/大三上/操作系统/项目/TraceChain_FD_DevKit" && PYTHONDONTWRITEBYTECODE=1 python3 tests/run_tls_library_discovery_validation.py --out runs/tls-library-discovery-20261122'`，两条真实 Python SSL 进程共同发现 `/usr/lib/x86_64-linux-gnu/libssl.so.3`，未加载 SSL 的进程被拒绝；证据见 `runs/tls-library-discovery-20261122/summary.json`。
- 本轮 Docker Desktop Linux Engine 未运行，未重新构建/加载 eBPF。以上只证明自动库发现与单测，不构成 BoringSSL、Go TLS 或修改后源码的连续五阶段 eBPF PASS。旧版 p7 连续验收保留为历史证据；物理 Linux 和稳定低于 5% 的性能结论仍未验证。
- 随后 Docker Desktop 恢复，自动库发现版本在 `runs/proj32-tls-auto-competition-20261122/` 完成同一容器五阶段连续 PASS，证据链有效、60/60 样本有效、0 丢失；eBPF 配对中位开销 4.116%，95% 区间 2.409%—6.080%。该证据对应零预览标记代码改动**之前**的源码，不能拿来证明下一项新功能。
- 默认零预览 TLS 语义识别已补齐：加载器只从内存中的有界明文前缀提取固定协议标记并持久化标记名，Python 适配器校验方向和允许列表；完整 Prompt 正文不落盘。`runs/proj32-zero-preview-competition-20261122/` 同一最小能力容器五阶段连续 PASS，证据链有效；TLS 阶段实际捕获 2 个事件，在 `--preview-bytes 0` 下 Prompt/Response、功能保留、零丢失与零明文预览检查全部通过。四组性能 60/60 有效、0 丢失，eBPF 配对目标运行中位开销 4.784%，95% 区间 1.105%—6.804%，仍不能声称稳定低于 5%。
- 性能报告新增“目标运行开销”和“端到端墙钟开销”两套配对分布，并单列 95% 区间能否支持稳定低于 5% 的声明。此前只展示目标运行中位数，易使采集器启动时间被误解为已计入 5% 门禁；新字段尚须在下一次完整矩阵中验收。该改动不降低原有门禁阈值。
- `runs/proj32-final-evidence-20261122/` 的连续验收在前四阶段 PASS 后于性能阶段 FAIL：60 条工作负载样本实际全部完成，但第 4 轮基线的 GNU time `%e` 原始墙钟记录为 **-2.94 秒**；新端到端配对统计按设计拒绝非正基线，未生成性能摘要。原始 TSV/JSONL 和 FAIL 总摘要保留，绝不把该轮计为 PASS。原因尚未证明，可能是 WSL/Docker 墙钟调整。
- 性能驱动已改用父进程 `time.monotonic_ns()` 计量四组一致的端到端墙钟，保留 GNU time `%e` 原值、差异与异常标志；GNU time 的 CPU/RSS 仍保留。新增负墙钟回归测试。目标运行开销门禁未改变，下一轮连续验收需证明新口径真实可用。
- `runs/proj32-monotonic-final-20261122/` 连续五阶段 PASS、证据链有效，60/60 性能样本有效、0 丢失，容器已移除。eBPF 目标运行中位开销 4.319%，95% 区间 2.192%—6.657%；端到端墙钟中位开销 **187.517%**，二者必须分别陈述。7 条 GNU time 墙钟与单调时钟明显不一致（包括一条负值），原始值保留，主统计使用四组一致的单调时钟。稳定低于 5% 的声明状态为 `false`。
- 性能瓶颈定位：显式 eBPF 模式在正式采集前还进行一次完整的独立 `--probe` 加载，正式采集又加载一次。已删除显式模式的重复预探测；实际采集器仍在 fork 目标前完成 BPF 加载和附加，失败不会启动目标、也不会静默回退。`auto` 模式仍保留预探测以决定安全回退。新增单测检查显式模式无重复探测且加载失败时不执行 strace；性能改善需以下一轮真实矩阵为准。
- `runs/proj32-single-load-final-20261122/` 验证了去重复加载的实际效果，也暴露当前性能门禁未达标：前四阶段 PASS，四组 60/60 样本有效、0 丢失；eBPF 端到端墙钟中位开销从前轮 187.517% 降到 111.665%，但目标运行中位开销为 **5.819%**，高于 5%，总验收 **FAIL**。95% 区间 0.946%—17.103%，说明 WSL2 短负载波动大；不能只展示更好的一轮或称性能稳定达标。
- 为让开发状态能在验收后追加而不把运行源码误判为变化，`SHA256SUMS.txt` 现明确排除这份持续更新的状态日志；源码、测试、策略及其他固定文档仍绑定。此例外公开写入特权验收说明，下一轮需验证清单完整性与同次连续证据链。
- 最终 30 轮连续实验 `runs/proj32-repeat30-final-20261122/`：等价、TLS 零预览、原子启动和真实 Codex CLI Agent 四阶段 PASS；性能阶段 120/120 样本有效、0 丢失，但 eBPF 目标运行配对中位开销 **5.206%**，超过原有 5% 门禁，总验收 **FAIL**。95% bootstrap 区间为 4.081%—6.213%，`can_claim_stable_under_5_percent=false`；短负载端到端墙钟中位开销 99.336%，不是 5% 以内。10 条 GNU time 与单调时钟的明显不一致已保留。证据链哈希有效，容器移除成功。该次失败不能被先前单次 PASS 替代。
- 目前赛题功能主线已在同次真实 Linux 容器中到达检测与报告，尚欠的是稳定且足够低的性能、独立物理 Linux 复测、非 OpenSSL TLS 栈和更通用的 Agent 语义获取。BPF LSM 主动防护不是本赛题监测基础要求，当前内核仍未启用。下一步应以常驻采集器减少每次启动成本，并在真实长时多 Agent 负载上同时报告冷启动、稳态开销和尾延迟；不能仅调整采样长度或门禁阈值取得表面 PASS。

## 2026-11-20 eBPF 采集热路径优化与真实复测

- 保留的改动：`emit_call` 复用调用方已计算的 PID/TID（非主线程 `exec` 仍区分旧 pending 键和新事件键）；`raw_syscalls/sys_exit` 先查询是否为配置内系统调用，再执行进程身份检查；系统调用配置表由 64 槽哈希表改为 512 槽数组，加载器与内核侧均拒绝越界编号。采集的系统调用范围、eBPF/strace 告警比较、零丢失与完整性门槛均未放宽。
- `runs/proj32-pid-reuse-opt-p2-20261120/` 五阶段连续 PASS，eBPF 配对中位开销 3.559%；加入退出探针顺序优化的 `runs/proj32-sys-exit-filter-opt-p3-20261120/` 为 5.260%，总 FAIL。再加入数组查表后，`runs/proj32-call-array-opt-p4-20261120/` 与 `runs/proj32-call-array-opt-p5-20261120/` 两次同代码独立连续验收均 PASS，中位开销分别 4.111% 和 4.989%；各有 60/60 有效样本、0 丢失、证据链有效。两轮 95% bootstrap 中位区间分别为 0.414%—6.076% 与 4.012%—6.338%，上界仍超过 5%，不能据此宣称所有运行稳定低于 5%。
- 两项试验已撤回：只跳过已知只读终端 `ioctl` 的 `runs/proj32-readonly-ioctl-opt-p1-20261120/` 虽仍保持语义等价和零丢失，开销为 6.530%；进一步跳过非路径事件的路径表查询的 `runs/proj32-resolved-lookup-opt-p6-20261120/` 为 5.307%。这些失败样本和原始日志保留。当前 `bpftool` 构建不支持 `prog profile`，未修改宿主机 BPF 统计开关；优化判断依据为真实端到端矩阵，不把事件条数下降当成速度提升。
- Windows 自动化 229 项通过、1 项 Linux 专属跳过；上述各次 Docker/WSL2 Linux 6.6 均重新构建、真实加载并连续执行等价、TLS、原子双探针、真实双 Agent 与四模式性能矩阵。仍需在比赛目标原生 Linux 复测开销和兼容性，最新源码绑定状态以 `runs/` 中最新连续验收为准。

## 2026-11-19 删除对象证明与比赛门禁复核（当前口径）

- eBPF 的 `O_CREAT|O_RDONLY`、`O_TRUNC` 与 `O_TMPFILE` 现在都计为写入/创建意图；新增受控 `create_readonly` Linux 工作负载和适配器单测。安全策略按请求能力告警，不伪称文件一定已新建。
- 删除路径不再沿用先前 `open` 的缓存对象；`close_range` 会清理 dirfd 路径表，`fcntl(F_DUPFD*)` 会传播目录描述符。eBPF 在 `security_path_unlink` 与 `security_path_rmdir` 捕获删除时的目标 dentry，并在成功返回时发出路径证明；`strace` 绝对路径和 dirfd 仍只是提示，其删除事件保持证据不完整。eBPF 的路径重建仅支持进程根挂载或向根挂载跨越一层，路径最长 255 字节、单段最长 63 字节、遍历最多 24 层；超界会明确降级，不能称为全文件系统完备或抗并发 rename 的原子证明。
- Web 最新连续验收现在重新计算每个阶段的链接哈希、前序哈希与链头，并核对阶段摘要。并发写入检测将实际 `file_write` 的 `MULTI_AGENT_CONCURRENT_MUTATION` 与仅有写入能力打开的 `MULTI_AGENT_WRITE_INTENT_OVERLAP` 区分。
- Windows 全量自动化 229 项通过，1 项 Linux 专属跳过。失败轨迹保留在 `runs/proj32-correctness-hardening-final-20261119/`、`runs/proj32-unlink-hook-p8-20261119/`：前者暴露普通删除证据缺口，后者证实目录删除需要单独的 `security_path_rmdir` 探针。`runs/proj32-unlink-hook-p9-20261119/` 中，normal/all/create_readonly 的 eBPF 采集覆盖完整且与 strace 稳定告警语义一致；strace 对 all 的删除路径仍标记证据不足，比较器只允许这一项已声明的基线限制，不能把 strace 自身运行写为 PASS。TLS、双探针和双真实 Agent 阶段均 PASS；性能四组 15 轮共 60/60 有效、0 丢失，但 eBPF 中位开销 5.098%（95% bootstrap 区间 2.513%—8.639%）超过 5% 门槛，**本轮连续总验收 FAIL**。`runs/proj32-unlink-hook-p10-20261119/` 用相同方法复测，仍为 60/60 有效、0 丢失、前四阶段 PASS，但 eBPF 中位开销 5.139%（95% bootstrap 区间 4.074%—7.157%），连续总验收仍 FAIL。`runs/proj32-unlink-hook-p11-20261119/` 试验将路径状态清理限制到相关调用，前四阶段仍 PASS、60/60 有效且 0 丢失，但 eBPF 中位开销 7.040%（95% bootstrap 区间 4.065%—8.940%），没有改善；该改动已撤回。三轮完整原始结果均保留。最终保留版本的 `runs/proj32-unlink-hook-final-20261119/` 在同一次容器运行中五阶段全部 PASS，证据链有效，60/60 性能样本有效、0 丢失，eBPF 配对中位开销 4.536%（95% bootstrap 区间 3.119%—6.394%），strace 133.111%，eBPF 加完整分析 4.781%。由于先前两轮同代码测得 5.098% 和 5.139%，仍不能声称跨运行稳定低于 5%。Web 读取最新总摘要展示真实状态与源码新鲜度。

## 2026-11-19 核心真实性复核（当前口径）

- **路径身份与覆盖：** eBPF 在 `security_file_open` 取内核 VFS 对象的规范路径，删除路径由 `security_path_unlink/security_path_rmdir` 取目标 dentry；strace 使用成功返回 FD 的 `-yy` 目标路径，删除路径缺少同等级内核时刻证据仍标记覆盖不完整。`tests/test_agent_adapters.py` 覆盖相对路径、符号链接、dirfd 与设备注释。删除路径链读取不带 rename seqcount 验证，不能声称竞态条件下全局原子证明。
- **真实多 Agent：** 同一次 `agent-run` 启动两个独立的 Linux 原生 Codex CLI，工作区分离且运行区间重叠；要求两者均有主动注册、Prompt 摘要、Tool Call、进程树和 eBPF 因果链，功能标记、隐私扫描与分析覆盖均通过。`runs/proj32-docker-competition-multi-p17-20261119/real_agent/summary.json` 中检查项全部通过。这是受控本地任务的真实 Agent 证据，不代表任意第三方 Agent 已适配。
- **误报控制：** 重复 Prompt 的循环告警现在要求同一任务轮次的重复对象行为，并在判定前检查后续是否出现不同回答或有效产出；`tests/test_agent_analyzer.py` 包含重复 Prompt 但结果不同的阴性用例。22 项适配/检测 Linux 专项测试和 Windows 全量 222 项单测（1 项 Linux 专属跳过）通过。
- **连续验收：** 源码重新构建于一次性最小能力 Docker/WSL2 Linux 6.6 容器。`runs/proj32-docker-competition-multi-p17-20261119/summary.json` 的等价、TLS、原子启动、真实双 Codex CLI、性能矩阵五阶段在同次运行中均 PASS，`evidence_chain_valid=true`；相同内核启动、BTF、源码清单和加载器指纹由阶段链复核。p15 的性能 FAIL 与 p16 的探针超时 FAIL 保留，不能拼接历史结果。
- **性能现状：** p17 四模式各 15 轮，共 60/60 有效样本，0 丢失；多 Agent 并发负载中 eBPF 采集配对中位开销 **4.518%**（95% bootstrap 区间 **1.778%—10.352%**），strace **116.564%**，eBPF 加完整分析 **5.039%**。因此当前负载按“eBPF 采集开销中位数 ≤5%”门禁通过，但区间跨越 5%，完整分析也略高于 5%，不能宣称普遍稳定达标。原始样本、CPU/RSS/日志大小/检测延迟和异常值位于 `runs/proj32-docker-competition-multi-p17-20261119/performance_matrix/`。p14 第 11 轮采集器退出、p16 首阶段失败均与原先仅 5 秒的无工作负载 eBPF 加载探针超时一致，现将探针预算改为 30 秒并继续失败闭锁；性能脚本会保留失败样本与错误信息。容器内结果仍需在比赛目标物理 Linux 复测。
- **前端证据新鲜度：** Web 比赛就绪中心读取最新五阶段连续运行，校验阶段摘要和当前源码清单，源码改动后显示 `STALE_SOURCE`；可直达原始报告。`tests/test_webapp.py` 覆盖新鲜/过期切换。下列 2026-11-18 章节记录的是当时的旧版短负载结果，不能作为当前多 Agent 性能结论。

## 2026-11-18 Docker P0 连续比赛验收（历史短负载结果）

- **总验收 PASS：** 在同一个一次性 Docker 容器、同一 Linux 6.6 内核启动、同一 BTF/源码清单/三个加载器摘要下连续完成 `equivalence → tls → atomic → real_agent → performance_matrix`，五阶段均 PASS，证据链复核为 `true`。原始总摘要为 `runs/proj32-docker-competition-final-20261118/summary.json`，HTML 为同目录 `report.html`，容器配置见 `docker-attestation.json`。没有把各次独立 PASS 拼接为总 PASS。
- **真实 Agent：** 容器内 Linux 原生 Codex CLI 0.166.0 真实执行受控 Shell 工具，生成预期标记；本次 eBPF 记录 6803 条事件，策略产生 183 条告警，其中受控 Shell 被识别，Prompt/Tool Call/fork/exec 因果链、完整覆盖和脱敏检查均通过。183 条告警包含 CLI 运行期间的其他策略违规，不能全部解读为 183 次独立攻击。
- **性能：** 15 轮、四模式共 60/60 正式样本，0 条丢失。配对目标运行耗时中位开销：eBPF 2.323%（确定性 bootstrap 95% 中位区间 0.144%—4.020%）、strace 73.297%、eBPF+完整分析 3.051%。每个样本连续执行 3 次受控 Shell 工作负载；实验结果仅适用于当前 Docker Desktop/WSL2 6.6 与该工作负载，不等价于所有物理 Linux、所有 Agent 的普遍性能承诺。
- **隔离与复现：** 宿主项目只读挂载到 `/source`，容器复制源码到临时 `/workspace`，认证文件只读挂载并仅复制到容器 tmpfs；只授予 `BPF`、`PERFMON`、`SYS_ADMIN`，使用 host PID、桥接网络和 unconfined seccomp，未使用 `--privileged`。Docker Desktop 禁止嵌套 Bubblewrap 用户命名空间，因此 Codex 工具执行以一次性容器作为隔离边界；该模式不可在普通宿主直接启用。入口：`tools/run_docker_competition_acceptance.ps1 -Repeat 15 -OutDir runs/<新的空目录>`。
- **限制：** Docker Desktop 的 WSL2 内核是真实 Linux 内核，已完成真实 BPF 加载与事件采集；仍应在比赛目标物理 Linux 上复测性能和兼容性。BPF LSM、其他 TLS 库、完整 HTTP/2 重组及任意第三方 Agent 并非本次连续验收覆盖范围。旧的 2026-11-16 总验收 `FAIL` 和独立优化实验均保留作为前后对照。

## 2026-11-18 负责人汇报与结题判断（历史记录，已被上节更新）

- **汇报材料是否够：** 现有审计报告、真实性核查、架构说明、赛题映射、实验记录和演示文档足以理解系统；但不能直接作为最终 PPT 依据，因为 2026-11-16 Docker P0 整改结果尚未同步，且连续验收未总通过。负责人应以本节及下列原始 JSON 为准，并在汇报中标明限制。
- **当前项目状态：** 核心系统已具备可真实演示的端到端能力。Docker 连续比赛验收同一运行中 `equivalence`、`tls`、`atomic`、`real_agent` 四阶段 PASS；`performance_matrix` 阶段 FAIL，因此总状态为 FAIL。不得写成“比赛完整验收通过”。
- **真实 Agent：** 真实 Codex CLI 在一次性最小权限 Docker/WSL2 Linux 6.6 环境运行；真实工作标记、工具调用、eBPF 事件、Shell 策略告警、受控工作区和因果证据检查通过。CLI 版本为 0.166.0。该证明限定于 Codex CLI、当前内核和受控工作负载。
- **性能：** 优化后的独立四组矩阵 `runs/p0-performance-opt4-20261116/summary.json` 为 PASS，60/60 有效样本、0 丢失，至少 15 次/模式。其结果是独立运行，不能覆盖此前连续链的性能阶段失败。短任务的波动明显，汇报应引用该实验方法、负载规模和原始分布，不能据此声称所有机器均稳定低于 5%。
- **能否结题：** 若“结题”指核心课程项目功能完成并可演示：可以按“核心功能完成、限制明确”准备结题；若指比赛交付或声称所有 P0 验收通过：目前不建议结题。下一必要工作是以优化源码重跑一次完整连续验收，并把总状态跑至 PASS；之后更新此节和 PPT 数据。BPF LSM、非 OpenSSL TLS、完整 HTTP/2/任意 Agent 支持属于后续增强，不应伪装成当前已完成项。
- **负责人汇报必备内容：** 问题背景与赛题映射；系统架构和数据流；一次真实异常的 Prompt→工具→进程→内核事件→告警因果证据；eBPF/strace/完整分析对照及方法；成功与失败门禁；性能限制、运行环境、当前结题判断和下一步。
- **证据入口：** 连续验收 `runs/proj32-docker-competition-20261116/summary.json`；优化性能 `runs/p0-performance-opt4-20261116/summary.json`；同批实测报告分别为各目录的 `report.html`。总验收失败与单项性能 PASS 是不同运行，必须分开表述。

记录日期：2026-11-05。项目已按 proj32 转为多智能体系统级异常监测方向；需求文件、已编译实现与当前环境已完成运行验收仍是不同交付层次。

## 2026-11-05 P0 比赛整改（以本节口径为准）

- **真实 Agent 接入：Codex CLI 代码与非特权测试已完成，真实端到端仍被环境阻断。** 新增 `tracechain_agent/real_agent.py`、`tracechain_agent/provider_runner.py` 和 `tests/run_real_agent_acceptance.py`，支持 Codex CLI 的 workspace-write 沙箱、stdin Prompt、流式事件归一化、Prompt/Response 摘要、工具调用配对、受控工作区功能标记和隐私扫描；Claude Code 已有流式格式解析，但在缺少可证明的工作区级系统沙箱时禁止启动工具验收。真实调用必须显式使用 `--consent-live-agent`；没有同内核 Linux 原生 Agent CLI、凭据或 eBPF 能力时返回 77。Windows 当前能找到 Codex/Claude，但 WSL 只透传 `/mnt/c` 上的 Windows CLI，不能作为 Linux eBPF 可观测 Agent。Windows 与 WSL 双侧预检证据位于 `runs/p0-remediation-20261105-v2/`，状态均是 `BLOCKED_PREREQUISITE`，没有发起模型调用。
- **连续 eBPF 验收：防拼接机制已完成，当前机器未通过真实验收。** `tests/run_proj32_privileged_acceptance.py` 新增 `competition` 档、全局 `acceptance_id`、阶段序号、前一阶段摘要哈希、阶段父链接侧带和最终证据链复核；competition 固定执行等价、TLS、原子启动、真实 Agent、四组性能矩阵，任一阶段失败立即停止。启动前同时检查真实 Agent、strace、GNU time 和 eBPF 条件。当前 Windows/WSL 预检状态均为 `BLOCKED_PREREQUISITE`，阶段数 0；WSL 已验证 6.6 内核、BTF、x86-64、156 项源码清单和运行证明有效，但缺少 bpffs、BPF capability、strace 和 Linux 原生 Agent。双侧证据在 `runs/p0-remediation-20261105-v2/`，最终清单同步后的 WSL 连续预检在 `runs/p0-remediation-20261105-v3-wsl-continuous-preflight/`。
- **四组性能矩阵：实验驱动与统计测试已完成，正式数据尚未产生。** `tests/run_agent_performance_matrix.py` 比较 baseline、eBPF、strace、eBPF+完整分析，最低 15 轮、默认 30 轮，采用平衡轮转顺序并保留预热证据与逐样本 JSONL；记录墙钟、用户/系统 CPU、最大 RSS、原始日志字节、事件数、丢失率和检测延迟，输出中位数/均值/标准差/P95、确定性 bootstrap 95% CI 和 Tukey 异常值且不静默删除。当前 Windows 缺少 Linux/GNU time/strace/eBPF；WSL 有 GNU time，但缺少 strace、bpffs 与 BPF capability，双侧预检均为 `BLOCKED_PREREQUISITE`，证据在 `runs/p0-remediation-20261105-v2/`。
- **非特权自动化结果：** 新增专项测试 19 项通过，Windows 全量回归 213/213 通过；这只能证明适配、脱敏、统计和失败封闭逻辑，不能替代真实 Agent 或特权 eBPF PASS。此前不同运行中的 eBPF、TLS、原子启动和 7 轮性能 PASS 继续作为历史单项证据保留，但不再被描述为一次连续的 P0 完整成功。

| 模块 | 当前状态 | 证据或说明 |
|---|---|---|
| proj32 赛题转化 | 主链路已实现并完成 strace 真实验收 | `tracechain_agent/` 贯通 Agent/Prompt/工具语义、PID/TID/进程树、文件/网络/FD 事件、异常检测、因果归因、CLI/HTML/Web；逐项映射见 `docs/PROJ32_REQUIREMENT_MAPPING.md` |
| 多层级统一事件与身份关联 | 已实现并实测 | 严格 JSONL 契约；Agent 注册、session/turn/tool span；PID 强身份与 fork 血缘继承；冲突、未归属安全事件、采集丢失均失败关闭 |
| 第三方 Agent 通用语义桥 | 已实现并完成真实 WSL 验收 | `agent-semantic-import` 以版本化映射导入外部 JSONL，完成嵌套字段提取、墙钟到单调钟对齐、Prompt/Response 摘要化和输入/映射摘要回执；拒绝外部 `agent_register`、重复导入和无可信注册的默认接入。SDK-free 样例 9/9 检查通过，4 条语义事件与真实 Shell exec 形成 Prompt/Tool/exec 因果链，功能保持且正文未持久化 |
| 多智能体真实工作负载 | 已实现并完成 Linux 实测 | 4 个 Agent、进程/线程、本地 Socket、允许/拒绝端点、两种虚构敏感资源、Shell、删除、FD 继承、重复 Prompt 和并发写竞争；正常基线 0 告警，综合场景 8 告警、7 种稳定原因码 |
| Agent 异常检测与因果证明 | 已实现并实测 | Shell、资源越权、工作区外删除/写入、网络策略、Prompt+系统 churn 循环、多 Agent 竞争、FD 暴露；每条告警含时间戳、PID/TID、对象及最多 12 节点跨层因果链 |
| Agent Web 数据库与前端 | 已实现并回归 | 独立 `agent_runs` SQLite 派生索引；摘要/分页/有界详情/报告 API；首页多智能体异常观测中心可切换真实运行和告警因果走廊；内核能力舱独立显示 OpenSSL uprobe 的构建摘要、TLS 功能负载、真实探针退出码与隐私预算，并可打开验收报告；Web 白名单可启动 normal/all/fd_leak Linux 任务 |
| 多 WSL 发行版能力选择 | 已实现并完成 Windows→WSL 真实任务验收 | Web 不再硬编码 `Ubuntu`；枚举并排除 Docker 内部发行版，逐一探测项目挂载、Python、GCC、strace 与模块导入，支持 `TRACECHAIN_WSL_DISTRO` 显式固定且失败关闭。当前发现 3 个发行版、2 个有效候选，选择 `Ubuntu` 后真实 normal Agent 任务、strace 后端、覆盖与功能 8/8 通过；命令保存实际 `-d` 参数 |
| Agent 检测器对比 | 已完成 8 个真实 Linux 场景 | 仅 strace 准确率 37.5%、误报率 0%、漏报率 71.4%；传统全局规则准确率 87.5%、误报率 100%、漏报率 0%；TraceChain-Agent 为 100%/0%/0%。仅代表当前受控数据集 |
| Agent eBPF 性能门禁 | 真实运行通过 | 预热后按 AB/BA 交错顺序完成 7/7 配对样本：配对中位开销 -30.768%、0 丢失、7/7 功能保持；独立中位数比 -26.353%、P95 13.538% 与一次性加载成本单独披露。负值只表示未观察到超过 5% 的中位损耗，不解释为加速 |
| HTTPS 明文 uprobe | OpenSSL 真实运行通过 | `SSL_write/read` 与 `_ex` 四组探针对在 OpenSSL 3.6 真实 load/attach；本地 HTTPS 工作负载同时识别 Prompt/Response，零丢失并保持 512 B 捕获、0/128 B 预览、SHA-256 与不持久化原文隐私契约；BoringSSL/Go TLS 尚未适配 |
| Agent 双探针原子启动 | 真实端到端通过 | 系统调用 CO-RE 将目标停在 `TARGET_HELD`，TLS uprobe `ATTACHED` 后单次释放；真实验收同时证明两侧零丢失、Prompt/Response 关联、策略 PASS、客户端/服务端功能保持以及失败前不执行目标 |
| PRD、开发提示词、验收矩阵 | 已编写 | docs/ 下的文档 |
| 策略与事件契约样例 | 已接入 Agent 与 FD 双引擎 | `examples/agent_policy.json`、`examples/agent_fd_policy.json` 用于真实 Linux 验收；其资源均为 `/tmp` 虚构数据 |
| 无害 C 描述符语义样例 | 已编写并实测 | prototype/fd_demo.c |
| 原型编译与检查脚本 | 已编写并实测 | 32 场景 × 3 次，96/96 通过；verified_results.json |
| 产品环境 doctor 与多后端采集器 | strace 与 eBPF 均已实测 | `tracechain_fd doctor/demo/run`；strace 在普通 WSL 完成真实采集，CO-RE collector 在最小能力容器真实 load/attach。采集器覆盖进程、文件、网络和 FD 状态调用，处理 PID namespace、`CLONE_THREAD` 生命周期、非主线程 exec、connect 入参快照和有界 `SCM_RIGHTS`；ring 丢失、未配对、路径/参数读取、Map 写入或跟踪失败均强制不完整。normal/all 的 eBPF 与 strace 稳定语义等价率为 100%，所有正式样本零丢失；普通无 capability 会明确失败闭锁 |
| 原始日志解析与因果恢复 | M0 已实现并真实验证 | 支持按 PID 文件及带 PID 前缀的合并流、按进程配对 unfinished/resumed、嵌套参数、失败结果、`-yy` FD 注释、八进制 UTF-8 路径及原始行回指；线程共享表按同一槽位表重放 |
| 进程/打开实例/FD 状态重建 | M0 已实现并真实验证 | 支持 open/openat、dup/dup2/dup3、F_DUPFD*、F_SETFD、ioctl(FIOCLEX/FIONCLEX)、close、close_range 关闭/CLOEXEC/UNSHARE、普通 fork/clone、CLONE_FILES/CLONE_THREAD 共享表、跨采集源可关联的 SCM_RIGHTS、execve，以及 execveat 的绝对路径、AT_EMPTY_PATH、目录 FD 相对路径和 AT_FDCWD 相对路径；无法安全关联的操作显式降级 |
| 策略、边界判定与残留路径解释 | M0 已实现并真实验证 | 策略加载时校验唯一标识、引用、effect 与允许/拒绝冲突；检测独立于场景名和辅助程序 truth |
| 修复比较与产品 verifier | M0 已实现并真实验证 | 检查真值、stdout、退出状态和资源前提；`compare` 分项核对策略语义、目标程序摘要、输入摘要与分析器版本，不按 PID 或 FD 编号比较 |
| 离线 HTML 与产品 CLI | M0 已实现并真实验证 | 中文报告展示进程关系、目标边界、允许/违规传播、事件链和原始行；比较报告使用中文状态并输出修复对照 |
| 本地 Web 前端、后端与数据库 | 已实现并实测 | 比赛版实时因果安全驾驶舱 + Python 标准库 API + SQLite 索引；在线任务随真实事件绘制资源/进程/FD/执行边界及违规边，并保留 16 条状态变更流；图投影 80 节点/120 边封顶、可随检查点和数据库恢复。另支持运行搜索、在线遥测、紧凑证明、关键原始调用抽屉、比赛就绪双门禁和 7 卡内核能力矩阵；第 7 卡独立展示双探针联合验收及中文报告；`start_tracechain.bat` 一键启动 |
| 双模式比赛前端 | P0 已实现并完成浏览器实测 | 默认答辩模式聚焦“场景→采集→状态重建→策略判定→联合验证”，专家模式无刷新恢复全部工程模块；L2/L3/L4 证据等级、真实后端状态、URL 模式/场景/筛选/详情状态、可暂停动态效果和模态抽屉焦点管理已接入。1440×1000 与 390×844 实机均无横向溢出或运行时异常 |
| 前端模块化与证据联动 | P1 已实现并完成浏览器实测 | 主入口拆出运行时、能力目录、界面壳层、运行档案和证据详情 5 个 ES Module，`app.js` 从 62808 B 降至 46640 B；287 条档案支持 25/50/100 条分页与 URL 恢复。进程执行边界、策略原因、因果节点、SourceLens 源码帧和原始系统调用按 event_id 联动，支持键盘、刷新恢复与浏览器后退关闭详情 |
| 数据库游标归档与可聚焦实时图 | P2 已实现并完成浏览器实测 | `/api/runs` 已改为 SQLite 主键游标分页，搜索和结论筛选在数据库执行，返回总数、页数及前后游标；兼容接口仍保留。实时因果图与性能遥测拆为独立模块，节点支持鼠标、Enter/空格聚焦，相邻节点/边高亮，节点摘要和 URL 状态可复现。`app.js` 进一步降至 41829 B；Edge 154 对 287 条档案、60 节点投影和 390 px 视口实测通过 |
| 真实服务工作负载 | 已实现并实测 | supervisor → Python ThreadingHTTPServer → plugin 启动链；2 个敏感资源、4 个并发 FD 操作线程、真实 `/health` 请求及 `/proc/self/fd` 独立真值；未修复/部分修复/完整修复三组结论与真值一致 |
| PRD 36 项验收矩阵 | 预期行为已覆盖并继续扩展 | T01—T23、T25—T36 已真实覆盖；T24 保留构造事件覆盖。T25、T26 原始要求是未知机制保守降级，当前已进一步实现 CLONE_FILES 状态建模和四种 execveat 目标路径恢复，证据不足的剩余形式仍降级 |
| 性能与开销实验 | 已完成受控基线 | 当前源码在 WSL2 上直接运行与 strace 采集各 15 次：中位数 1.814 ms 与 18.333 ms，额外 16.519 ms、约 10.106×；仅适用于该短生命周期样例 |
| 功能挑战复杂负载 | 已完成真实实验 | 3 次多层服务链稳定运行：7 个进程、4 个线程、2 个敏感资源、1722 事件、约 632 KB 原始日志；策略均为 VIOLATION 且覆盖完整。外部 SCM_RIGHTS 发送端一并采集后成功关联并判定 VIOLATION |
| 检测器对比实验 | 已完成真实实验 | 21 个真实运行：仅 strace/传统规则准确率 52.38%、误报率 100%；TraceChain-FD 准确率 100%、误报率/漏报率 0%。另有 60 个自动生成场景基准，TraceChain-FD 达到 100% |
| 并发与规模压力实验 | 已完成 10 万事件与 30 分钟实测 | 原多档 8/16/32 线程各重复 2 次、稳定率 100%；32 线程 × 800 轮真实冲击达到 35 个实体、102858 事件；在线 30 分钟运行达到 183326 事件、56.53 MB 日志且九项门槛全部通过；活动证据内存压缩另经真实负载复测 |
| 超长 FD 因果证明 | 已实现并完成 30 万变更基准 | 单槽位固定保留起源与最近事件，窗口上限 12；压缩计数和最终暴露原因可跨检查点恢复。WSL2 基准处理 300000 次 `F_SETFD/ioctl/dup2` 状态变更及 100000 次维护关闭，共 400002 个事件，省略 299989 个中间证明事件，结论与原因码正确 |
| 真实在线因果压力中心 | 已实现并完成 WSL/Web 实测 | C 工作负载在真实内核执行 `F_SETFD`、`FIOCLEX/FIONCLEX`、`dup2/close`；Web 可选 1K/5K/20K 轮，实时展示吞吐、轮询、证明窗口、压缩量、检查点和有界图投影，结束后核对在线/复盘一致性 |
| 规模化传播拓扑实验室 | 已实现并完成 121 进程实测 | Web 可选 15/31/121 进程；真实 fork 树逐层复制 4/6/8 个资源并在叶子 exec。雷达由真实父子边绘制，显示深度、边界、资源和投影压力；最大档 121 进程、648 条暴露全部恢复 |
| 可验证的自动修复顾问 | 已实现并完成真实闭环 | 从 `reason_code`、执行边界、残留 FD、`open_id` 与事件编号生成确定性修复计划，覆盖普通复制、F_SETFD、FIONCLEX、SCM_RIGHTS 与一般存活别名；CLI、独立中文报告和 Web 决策舱已接入。真实运行“部分修复→完整修复→过度修复”，建议覆盖率 100%，完整修复安全/功能均通过，过度修复被正确拒绝 |
| 真实项目接入与 SourceLens | 已实现并完成 WSL/Web 实测 | CLI `run` 可指定策略、工作目录、源码根目录和本地程序；`strace -k` 栈经 ELF 基址修正与 `addr2line` 恢复到函数/源码行，并进入修复建议、中文报告和 Web 源码定位舱。真实证据 4/4 关键事件有工程帧、2/4 精确到行 |
| PolicyForge 与 CI GateFlow | 已实现并完成 CLI/Web 实测 | 资源×目标默认拒绝矩阵、策略摘要与下载；严格/基线差异门禁；安全、证据、功能独立退出码；JSON 与 SARIF 2.1.0 输出。真实完整修复退出 0、暴露退出 10、过度修复退出 12，源码告警定位到 `fd_demo.c:213` |
| TraceBudget 自适应采集预算 | focused-strace已完成；CO-RE后端已编译、待特权验收 | 共享19类调用契约（含 `unshare`）；strace 6组full/focused结果100%等价。eBPF输出JSONL、兼容trace.log、完整性统计和带可选 `TARGET_HELD` 的四阶段生命周期；auto先做零工作负载load/attach探针，只在目标未启动时降级，释放后禁止重跑。full/SourceLens仍使用strace；当前不得引用eBPF性能或准确率 |
| GuardRail exec 边界主动防护 | 受控动态链接进程版已实现并完成真实闭环 | C11 LD_PRELOAD 包装 `execv/execve/execveat/fexecve`；执行轨命中后由 `unshare(CLONE_FILES)` 创建内核私有 FD 表快照，再按策略拒绝对和 inode 身份覆盖全部 FD 别名；支持 audit/enforce、CLOEXEC/close、JSONL 动作审计与严格失败闭锁；多线程与 CLONE_FILES 真实并发对照、`guard-run`、Web 白名单任务、中文报告及主动防护舱均已接入。不是 LSM/MAC，直接 syscall 等绕过仍不覆盖 |
| BPF LSM内核执行门禁 | 增量索引、容量韧性、保守回退和构建已完成；内核加载验收被环境阻断 | `kernel-guard`复用策略并为最多64个资源编译目标拒绝位图；BPF侧在open/dup/close、CLOEXEC变化与SCM_RIGHTS接收后维护敏感FD计数，覆盖完整时走索引判定。主/备witness、map压力指标、16层祖先链恢复和退出回收已编译；共享表、复杂SCM、io_uring或未建模入口撤销快速路径并回退256槽扫描，仍无法证明时失败闭锁；当前WSL启动LSM无bpf且无加载权限 |
| 比赛就绪双门禁 | 技术 16/16；正式材料仍待完成 | 四项原特权缺口均已在最小能力一次性容器真实通过；技术门禁已满足，整体提交状态仍会因许可证、PPT、视频和可审计 Git 历史等正式材料严格失败 |
| proj32 特权一键总验收 | monitoring 四阶段可真实运行 | 默认 `monitoring` 依次验证 eBPF/strace 等价、TLS uprobe、双探针原子启动和至少 7 轮的 ≤5% 中位运行开销；运行证明绑定 boot ID、BTF、147 项源码清单及三个加载器摘要。`full` 的 BPF LSM 主动防护仍要求启动 LSM 列表含 `bpf` |

## 已执行的原型命令

```bash
python prototype/run_checks.py --repeat 3 \
  --out prototype/verified_results.json
```

命令在本资料包根目录下的等效形式如上。结果包括 GCC、Python、内核版本、源码摘要和每次实际观察；未包含 strace 集成测试。

## 本轮实际验证

- proj32 Agent 端到端：`tests/run_agent_integration.py --backend strace` 在 WSL2 真实运行通过。正常协作由 orchestrator/coder/reviewer 组成，结论 `PASS`、0 告警；综合场景加入 operator、两个保护资源与未授权网络端点，结论 `VIOLATION`，功能 `pass`、覆盖完整，产生 Shell、两条资源越权、越界删除、网络、逻辑循环、竞争和 FD 继承共 8 条告警。最新证据位于 `runs/agent-proj32-validation-network-2/`。
- 多 WSL Web 真实任务：重启后端加载能力选择器后，通过 `POST /api/tasks` 启动 normal Agent，任务 `37e2a07771224d20a47550d66680fd1e` 完成且退出码 0；审计命令明确记录 `wsl.exe -d Ubuntu`，真实 strace 后端采集 556 个跨层事件、5 个进程，最终 `PASS`、覆盖完整、功能 `pass`。这项联调验证的是 Web 白名单任务确实使用所选发行版，不只是选择器单元测试通过。
- proj32 三方对比：`tests/run_agent_detector_comparison.py --backend strace --out runs/agent-detector-comparison-final` 对 8 个真实 Linux 工作负载全部获得完整证据。仅 strace 准确率 37.5%/漏报率 71.4%；无 Agent 身份的传统全局规则把正常初始化保护资源误报，误报率 100%；TraceChain-Agent 准确率 100%、误报率和漏报率 0%。结果只适用于该受控数据集。
- proj32 eBPF 性能门禁：最小能力容器先做基线/eBPF 预热，再以 AB/BA 交错顺序真实运行 7 轮，每轮重复 3 次 normal 负载；7/7 完整、7/7 功能保持、0 丢失，配对中位差异 -30.768%。P95 为 13.538%，明确暴露 WSL/DrvFS 尾部抖动；负值不解释为加速，普通 WSL 用户会话继续安全阻断。
- Agent 单元与 Web 回归：新增事件校验、身份关联、循环双信号、竞争、网络解析、FD 结果桥、真实语义写入、第三方 JSONL 语义导入、TLS 严格协议适配、原子双探针启动屏障、真实联合验收、跨后端等价与特权总入口判据、运行指纹连续性、eBPF线程生命周期/完整性失败闭锁、完成时刻排序、时间证据守恒与参数故障覆盖降级、SQLite 双索引及有界投影测试均通过。Windows 与真实 eBPF 容器完整回归均为 201/201；测试不再假定执行环境一定缺少 BPF 权限，并覆盖 `vfork` 子进程 exec 早于父返回时的固定点身份传播。9 个前端 ES Module 语法检查通过。
- Web 在线 Agent 任务：通过真实 API 创建 `agent/normal` 白名单任务，WSL 自动安全回退到 strace，任务最终为 `PASS`、556 个跨层事件、3 个 Agent、5 个进程、功能 `pass`，分析模式明确为 `cross-layer-final`。SQLite 增量同步加入结果/清单/报告文件签名；287 份 FD 档案加 Agent 档案的无变化同步由约 6.3 秒降至约 1.6 秒（当前 Windows 本机单次实测）。
- 前端 P2：Windows 单元回归 142/142；新增测试覆盖稳定游标、前后页推导、服务端结论/字面通配符搜索以及非法游标 HTTP 400。Edge 154 从真实 SQLite 读取 287 条档案，25 条模式为 12 页；第二页 URL 为 `?cursor=8132&page=2`，首条记录与第一页不同，上一页可恢复。搜索无匹配项由服务端返回 0，而不是只过滤当前 300 条缓存。最新在线任务投影包含 60 节点/61 边；键盘 Enter 聚焦 1 个进程节点、4 个相邻节点并弱化 55 个无关节点，焦点进入 URL，清除后同步移除。1440×1000 与 390×844 均无页面横向溢出，移动端 `scrollWidth=390`，最终控制台异常为 0。`app.js` 由 P1 的 46640 B 降至 41829 B（较最初 62808 B 累计下降 33.4%）；截图与机器摘要位于 `runs/frontend-ux-p2-20261028/`。本轮没有重跑 Linux 系统调用集成，因此既有内核运行口径不变。
- 前端 P1：Windows 单元回归 140/140；Edge 154 验证 5 个 ES Module 均以 `application/javascript` 加载，服务与数据库状态正常。287 条档案在 25 条模式为 12 页、50 条模式为 6 页，DOM 只保留当前页；页码、每页数量、搜索和策略筛选均进入 URL。真实 SourceLens 运行 `run-partial-20261023T175845Z-ba6c995c` 的 4 个源码帧、4 个证明节点和 4 条原始调用可按 `p430:e30` 同时高亮，刷新后恢复；SVG 执行边界支持 Enter 键，浏览器后退关闭抽屉并把焦点交还因果视图按钮。1440×1000 与 390×844 均无横向溢出，运行时/控制台异常为 0。模块拆分初次浏览器复测曾发现 `formatTime` 漏导入并触发保守的服务失败态，补齐显式依赖后重新执行全部验收通过；失败截图未计为通过证据。机器摘要和最终截图位于 `runs/frontend-ux-p1-20261028/`。
- 前端答辩模式 P0：Windows 单元回归 140/140；Edge 154 在 1440×1000 和 390×844 两种视口完成真实后端联调，默认答辩模式、高级模块渐进隐藏、专家模式恢复、典型场景选择、URL 状态、L2/L3/L4 证据口径、减少动态效果和详情抽屉均通过。移动端 `scrollWidth=390`，浏览器运行时异常 0；截图和机器可读摘要位于 `runs/frontend-ux-p0-20261028/`。本轮只优化展示与交互，没有把模型或编译证据提升为内核运行通过。
- Windows Python：`python -m unittest discover -s tests -p 'test_*.py'`，201/201 通过；`doctor` 正确拒绝在 Windows 采集。
- Linux 6.6 最小能力一次性容器：核心、增量引擎、修复顾问、SourceLens、策略门禁、TraceBudget、GuardRail、第三方语义桥、eBPF/TLS/原子屏障、运行指纹连续性、采集完整性失败闭锁、跨后端等价与 Web 数据库单元测试 201/201 通过；真实 BPF 加载只授予 `BPF`、`PERFMON`、`SYS_ADMIN`，并共享宿主 PID 命名空间，未使用 `--privileged`。
- 本地 Web 联调：前端首页、健康检查、运行列表、在线任务和单次报告接口均正常；SQLite 可从全部真实运行目录重建，批处理从零启动成功，第二次执行保持 1 个监听进程。
- 比赛版驾驶舱联调：真实浏览器以 1600×1200 和 390×844 两种视口渲染，当前证据库成功读取 131 条运行、累计 643934 个事件和 114 条覆盖完整记录；策略环图、核心能力矩阵、在线实验遥测与运行筛选正常，移动端无横向溢出。违规运行因果抽屉实测显示 1 条发现、4 个证明节点和 4 条关键原始调用。详情接口限制集合、证据数量和单行长度，并有回归测试；同时修复标准库 `send_error` 无法编码中文 404 导致请求线程异常的问题。
- 实时因果图联调：真实 WSL 任务 `31746bc979e54ab8b335fd3ab0af2603` 完成 83 个系统调用、2 个进程和 1 条违规，在线/离线一致性为 1；API 返回 5 个节点、5 条边和 16 条最近变更，包含资源、进程、FD、执行边界四类节点以及真实 `violation` 边。浏览器 1440×1200 实拍确认空态已关闭、节点/边计数与 API 一致且无横向溢出。首次复测因 `/tmp` 中临时 strace 被系统清理而明确失败；随后把 Ubuntu 官方包无 sudo 解压到项目 `webapp/data/linux-tools/` 作为本地运行时缓存，后端优先使用该路径，WSL 重启后再次运行通过。
- 在线任务联调：通过 `POST /api/tasks` 启动 `exposed` 和 4 线程复杂负载，WSL2 真实完成 strace 采集、分析、中文报告和数据库同步；运行中观测到 6 个进程、542 个事件、154222 字节日志，完成时为 8 个进程、1763 个事件、645322 字节。任务返回 `completed`、退出码 0；路径注入场景被 HTTP 400 拒绝。
- 在线增量分析联调：未修复任务 `18878df60baf4929a251c01e23175481` 在运行中于 7977 个事件时提前确认违规，完成时为 9976 个事件、5207500 字节、2 条发现；`analysis_mode=incremental`、`stream_consistent=1`，全程没有提前 PASS。完整修复任务 `eecc730bccaf46bc80524ebab28045ff` 运行中没有瞬时违规或提前 PASS，完成时为 10207 个事件、5225451 字节、0 条发现，最终 `PASS` 且 `stream_consistent=1`。
- 跨文件乱序回归：第一版增量状态机在完整修复任务中出现过瞬时违规并以 `stream_consistent=0` 暴露差异；失败任务 `b5c88efdfb634d01a1c40f1cd266acfc` 保留。加入 1 秒时间戳水位线和跨线程迟到保护事件测试后，重新执行完整修复与未修复任务均一致，没有修改期望值掩盖问题。
- 增量性能基准：对 9976 事件、5207500 字节的真实服务日志，完整解析与分析 5 次的中位数为 846.942 ms；同一持久化状态执行 100 次无新增字节轮询，中位数 2.146 ms、重复读取 0 字节，避免全量重放倍率约 394.74×。证据为 `runs/incremental-benchmark/benchmark.json`。
- 后端重启恢复实测：完整修复任务 `0e1134a24df147c9a97c2b9a6a21f41f` 在 92 个事件时已生成检查点；强制结束旧 Web 后端后，原 WSL 采集 PID 继续存活，新后端自动接管并从检查点恢复。任务最终为 9840 个事件、5187620 字节、`PASS`、`recovery_count=1`、`stream_consistent=1`，没有重新启动第二个采集任务。
- 检查点基准：同一 9840 事件、5187620 字节真实服务日志的优化检查点为 73852 字节，恢复耗时 25.483 ms，恢复后首次轮询读取历史字节为 0，一致性通过。优化前完整复制事件原文的检查点曾达到 13037892 字节；现只保留活动 FD/SCM 状态仍引用的原因分类事件，原始行继续由 `raw/` 提供。证据为 `runs/incremental-benchmark/checkpoint-benchmark.json`。
- 10 万事件规模验收：32 个并发线程各执行 800 轮真实 FD 复制/关闭，得到 102858 个事件、35 个进程/线程实体、37985932 字节原始日志；采集 116075.817 ms，分析 10445.317 ms，分析峰值 RSS 174676 KB，覆盖完整、问题数 0。增量检查点 305289 字节，创建 4669.733 ms、恢复 439.604 ms、恢复后重复读取 0 字节且一致。证据为 `runs/scale-100k-v2/summary.json`。
- 时间型长稳验收：8 个线程持续 60 秒、每轮间隔 20 ms，得到 53650 个事件、11 个实体、16640095 字节日志；采集 60882.092 ms，分析吞吐约 12396.012 事件/秒，六项自动门槛全部通过。检查点恢复 155.929 ms、重复读取 0。证据为 `runs/soak-60s/summary.json` 与 `acceptance.json`。
- 在线 30 分钟长稳验收：8 个线程、每轮间隔 100 ms，真实运行 1802.256 秒，采集 183326 个事件、11 个实体和 56532475 字节原始日志。采集退出码 0、覆盖完整、问题数 0、在线/离线结论一致，九项门槛全部通过；检查点写入中位数 137.460 ms、P95 362.086 ms、最大 962.129 ms，在线轮询 P95 2175.972 ms。优化前在线采样 RSS 增长 206360 KB，暴露了完整历史事件常驻内存的问题。证据为 `runs/live-soak-30m/summary.json` 与运行目录中的 `acceptance.json`、`soak_metrics.json`。
- 在线内存压缩复测：增量分析器现只保留活动 FD、待定进程和 SCM 队列仍引用的完整事件，累计事件数独立计数，原始证据继续保存在 `raw/`。真实 60 秒、8 线程复测采集 20147 个事件，活动完整事件最多 9 个、最终 4 个，在线采样 RSS 仅增长 804 KB；检查点写入 P95 45.347 ms、轮询 P95 368.616 ms，九项门槛和在线/离线一致性全部通过。证据为 `runs/live-soak-memory-60s/summary.json`。
- 超长因果链基准：`tests/run_causal_proof_benchmark.py` 在 WSL2 中处理 10 万次 `F_SETFD`、10 万次 `ioctl(FIOCLEX/FIONCLEX)`、10 万次 `dup2` 和 10 万次维护关闭，共 400002 个事件。耗时 1.895602 秒、吞吐约 211015.816 事件/秒；活动路径与完整事件索引均最多 12 个，最终证明保留起源和 exec 终点，压缩省略 299989 个中间事件，仍准确输出 `VIOLATION/DUP_CLEARED_CLOEXEC`，十项门槛全部通过。证据为 `runs/causal-proof-benchmark-linux/summary.json` 和 `report.html`。这是确定性增量状态机压力，用于隔离验证证明内存上界；真实系统调用采集另由本轮重新通过的 41 场景 Linux 集成和既有真实压力实验验证。
- 真实在线因果压力：`tests/run_live_causal_stress.py --loops 100` 在 WSL2 真实产生并采集 464 个事件、158839 字节日志，八项验收全部通过。Web 任务 `94f745ebb5894e28af9eb18a352f8d8a` 以 1000 轮产生 4064 个事件，最终为 `VIOLATION`、1 条发现、在线/复盘一致；分析吞吐 8817.837 事件/秒，活动证明窗口峰值 12，过程压缩省略峰值 3879，检查点峰值 537771 字节。浏览器实测显示 6 张实时性能卡、4 节点/4 边因果图且无横向溢出。
- 传播拓扑规模：7 进程烟雾、15 进程 Web 任务和 121 进程最大预设均来自真实 strace。最大档为深度 4、分支 3、8 个资源，准确恢复 121/121 个进程、120/120 条父子边、81/81 个叶子 exec 边界和 648/648 个资源暴露；共 4884 个事件、1688634 字节日志，分析 1516.122 ms、吞吐 3221.377 事件/秒，检查点 2578034 字节且恢复后读取历史 0 字节，十项门槛全部通过。证据为 `runs/topology-scale-121/summary.json`。Web 任务 `40fc7d98bc3e49ab9055aa16c646191c` 为 15 进程、4 资源、32 条暴露，`stream_consistent=1`；浏览器雷达实测 15 节点/14 边且无横向溢出。
- 自动修复闭环：`tests/run_remediation_validation.py` 在 WSL2 中实际执行 `partial`、`fixed_fcntl`、`overclosed` 三组 strace 采集。计划从 `DUP_CLEARED_CLOEXEC` 证据生成 1 个 P0 动作，覆盖 1/1 条发现、1 个残留入口与 1 个同源打开实例；10 项联合检查全部通过，完整修复为 `PASS/PASS`，过度修复虽无暴露但因功能失败被拒绝。证据为 `runs/remediation-validation-真实闭环/summary.json`、`validation.json` 和 `remediation.html`。Web 任务 `8ad7630e0b974d8db6b98232d1b7fd62` 处理 255 个真实事件、在线/复盘一致，决策舱显示 100% 覆盖及三项验收通过；桌面 1440×900 与移动 390×844 实拍无横向溢出。当前证据库为 137 条运行、644444 个事件、120 条覆盖完整记录。
- 真实项目与源码定位：CLI `run` 对显式指定的本地工程命令完成真实 WSL 采集，证据为 `runs/project-ingestion-real/run-project-20261023T175753Z-5273b694/`；退出码 0、策略 `VIOLATION`，4/4 个关键事件关联工程源码帧、2/4 精确到行，修复建议定位到 `prototype/fd_demo.c:213`。Web 任务 `332380049170418e90e0fa8f79831c6a` 采集 85 个事件、2 个进程、87239 字节日志，SourceLens 为 `PARTIAL`、21 个栈帧、50% 精确覆盖且在线/复盘一致；桌面 1440×900 与移动 390×844 浏览器实拍无横向溢出。
- 策略与 CI 门禁：PolicyForge 生成 2 资源×1 目标矩阵，1 拒绝/1 允许并通过正式策略验证；严格门禁对完整修复、部分修复、证据不完整、过度修复分别返回 0、10、11、12，同一历史债务基线返回 0。SourceLens 真实运行生成 SARIF 并定位到 `prototype/fd_demo.c:213`。Web 对真实数据库记录返回同一 `BLOCK/10`，PolicyForge/GateFlow 以 1440×1000 和 390×844 实拍通过。证据位于 `runs/policy-forge-evidence/`、`runs/ci-gate-evidence/`，平台模板位于 `examples/ci/`。
- TraceBudget 聚焦采集：`tests/run_collector_profile_benchmark.py --repeat 3 --out runs/collector-budget-final` 在 WSL2 对 `partial`、`fixed_fcntl` 各完成三组 full/focused strace 真实采集，6/6 组策略、覆盖、根因、功能和修复状态等价。日志中位数从29597 B降至8919 B，采集中位耗时下降29.221%。CO-RE后端已用 clang/bpftool/libbpf 真实构建；普通 WSL 用户会话仍会因 capability 与 bpffs 阻断，但最小能力容器已完成 collector/TLS 的真实加载、语义等价、原子双探针和性能验收，两者分别作为失败闭锁证据与成功运行证据保留。
- eBPF 与内核门禁运行证据：collector 手工探针返回 `load=true/attach=true`，TLS 探针返回 `load=true/attach=true/probe_pairs=4/api_mask=15`。normal/all 的 eBPF 与 strace 稳定语义等价，OpenSSL 3.6 Prompt/Response 和原子双探针端到端均通过，系统调用与 TLS 样本零丢失。BPF LSM 不在当前 WSL 内核启动 LSM 列表中，因此只把它列为 `full` 增强项，未冒充运行通过。
- eBPF 严格运行前提：能力探测由“目录存在”升级为同时验证 Linux Kernel 5.15+、x86-64 ABI、BTF 可读，并解析 `/proc/self/mountinfo` 确认 `/sys/fs/bpf` 的文件系统类型确实为 `bpf`。当前 WSL 的内核 6.6、x86-64 与 BTF 通过，但 bpffs 未挂载；新的 `runs/ebpf-kernel-validation-strict-final/summary.json` 因此明确记录 `bpffs=false`，特权总入口 `runs/proj32-privileged-preflight-strict-final/` 返回 77、9 项前置检查通过 4 项、阶段数 0、未启动任何工作负载。Web 内核能力矩阵优先读取这份严格证据并展示版本、架构与 bpffs 状态；旧证据保留但不再优先。
- 特权证据连续性：proj32 总入口以版本化运行指纹绑定 Linux `boot_id`、内核版本、架构、BTF 摘要、逐项通过的 147 条源码清单及 collector/guard/TLS 三个加载器摘要。每阶段结束重新取证；等价、TLS、原子与性能阶段必须处于同一次内核启动、同一 BTF、同一源码和同一加载器。普通 WSL 的失败闭锁预检仍保留；监测主线最终权威证据改为 `runs/proj32-monitoring-acceptance-final/`。
- 赛题主线与增强门禁分离：特权总入口默认 `--profile monitoring`，只要求 collector/TLS 并运行 eBPF/strace 等价、OpenSSL uprobe、原子双探针和 ≤5% 性能四阶段；`--profile full` 才增加 BPF LSM 主动防护及其启动配置要求。这样没有启用 BPF LSM 的合格比赛机仍可完成 proj32 基础与进阶监测验收，额外防护不会反向阻塞必需能力。
- 内核索引模型检验：`tests/run_kernel_index_model_check.py --seeds 64 --steps 2000 --out runs/kernel-index-model-final` 以独立FD表oracle执行128,000次变更和12,160次exec对照；3,158次走完整索引、9,002次走扫描，主动注入36,349次map压力、778次witness降级与70次高FD失败闭锁。假阴性、假阳性和索引/oracle不一致均为0，五项定向场景通过，确定性摘要为 `11309d23…1d37`。Web显示模型步数与漏报，比赛门禁将其作为第9项技术证据，但不把它包装成BPF运行通过。
- GuardRail 主动防护：`tests/run_guardrail_validation.py` 在同一未修复 `partial` 二进制上完成 audit/enforce 双轨真实采集。审计轨保持 `VIOLATION`，独立 helper 观察 1 个暴露入口；执行轨先完成 `unshare(CLONE_FILES)`，保留原 FD 3 的既有 CLOEXEC，并对复制别名 FD 4 真实执行 `fcntl(F_SETFD, FD_CLOEXEC)`，最终分析为 `PASS`，helper 观察 0 个敏感 FD 且 stdout/退出码正常。资源打开后删除的故障探针产生 `resource_unresolved` 和 `boundary_blocked`，目标 exec 未发生、进程按预期退出 77，证明严格失败闭锁不是仅有配置开关。WSL 原生 `/tmp` 中 direct/audit/enforce 各 30 次、90/90 样本符合预期；执行轨配对增量中位数 0.349 ms、P95 1.034 ms。每条 JSONL 现携带策略摘要和规则 ID；审计写入按边界批量完成。证据为 `runs/guardrail-final/summary.json`、`report.html`、两条 JSONL 审计和原始 strace。
- GuardRail Web 联调：最终白名单任务 `29833ee33ab142f99d0939caef4e4955` 在 WSL2 完成 116 个真实事件、5 个进程和 53461 B 原始日志；三条正式结果分别为审计 VIOLATION、执行 PASS、严格阻断 NOT_APPLICABLE，增量与最终离线聚合 `stream_consistent=1`。任务指标确认闭环 PASS、实际收敛 1 个别名、安全/功能/失败闭锁全部通过，并把执行热路径配对增量中位数 0.277 ms、P95 0.512 ms 回填前端；界面不读取场景答案，只读取 summary。
- GuardRail 并发原子快照：`tests/run_guardrail_concurrency.py` 对真实 pthread 多线程和 `clone(CLONE_FILES)` 两类负载运行 audit/enforce 对照。工作线程或共享父进程持续 `dup/close`，目标执行任务先由内核 `unshare(CLONE_FILES)` 获得私有快照，再净化所有敏感别名。最终 12 次运行全部通过，3297 个总事件、3261 个 FD 变更事件、1239027 B 原始日志，审计轨均观察到暴露，10 次执行轨的独立 helper 观察敏感 FD 均为 0。重复使用非空目录曾导致旧 trace 被混入并按设计失败；该失败证据保留在 `runs/guardrail-concurrency-rerun-stale-20261024/`，驱动现拒绝非空输出目录。过程中还排除了 robust mutex 与共享 OFD flock 两种不可靠方案。通过证据为 `runs/guardrail-concurrency-final/summary.json` 与 `report.html`。
- GuardRail 并发 Web 闭环：白名单任务 `3a2859caf1df467181b7b585b17d8e50` 真实完成 12 次 WSL 运行、3286 个事件、24 个进程和 1324386 B 日志，在线/复盘一致。SQLite 回填 `guardrail_status=PASS`、审计 `VIOLATION`、执行 `PASS`、安全/功能双通过、10 次内核私有化与证据路径；并发场景不冒充失败闭锁实验，该字段保持“未验证”。联调时发现旧后端与新后端同时监听 8765 导致请求分流，已核对并终止旧 PID，只保留最新服务。
- 比赛技术门禁：proj32 共 16 项技术检查，四项原硬缺口已真实补齐。normal/all 的 strace/eBPF 稳定语义 100% 等价；OpenSSL Prompt/Response、双探针原子成功分支和 7 轮 ≤5% 配对中位运行开销均 PASS，所有 eBPF 样本零丢失。普通 WSL 用户会话仍为 capability 0，复现实验需按特权验收文档使用专用 Linux 或最小能力容器。
- GuardRail 通用 CLI 联调：`guard-run --mode enforce` 使用正式策略和绝对目标路径接入已有受控二进制，结果为 PASS、退出码符合、4 条动作审计、1 个真实保护别名；报告位于 `runs/guard-run-smoke/run-guard-enforce-20261024T055041Z-494f0e27/`。同一命令使用相对 exec 目标时离线身份不匹配并返回 NOT_APPLICABLE，CLI 现以退出码 3 拒绝把它算作安全通过，该限制已写入接入指南。
- 规模实验首次尝试按 32 线程 × 1000 轮运行，在旧的 120 秒固定采集上限触发超时；驱动程序现在检查采集器退出状态并拒绝分析空日志，同时核心采集器统一将运行目录绝对化，修复相对 `--out` 导致日志前缀重复的问题。失败目录 `runs/scale-100k/` 与相对路径失败目录 `runs/scale-smoke/` 保留，未计入成功指标。
- 真实 Python HTTP 服务对照：未修复为 `VIOLATION`、2 个敏感 FD、9871 个事件；部分修复为 `VIOLATION`、2 个敏感 FD、9698 个事件；完整修复为 `PASS`、0 个敏感 FD、9826 个事件。三组均为 9 个进程、4 个工作线程、2 个资源，真实健康请求均成功；原始日志约 5.07—5.09 MB，分析耗时约 289—342 ms。
- 真实服务首次运行揭示分析器未识别 CPython 通过 `ioctl(FIONCLEX)` 清除 CLOEXEC 的漏报；补齐 FIOCLEX/FIONCLEX 状态转移和回归测试后，三组分析结论与 `/proc/self/fd` 独立观察一致。失败证据目录保留，未修改期望值掩盖问题。
- WSL2 真实 strace 端到端：41 个受控场景均已完成自动化运行；新增 execveat 绝对路径、目录 FD 相对路径和 AT_FDCWD 相对路径，与已有 AT_EMPTY_PATH 一起形成四种真实执行边界证据。关键对照的原始日志和报告保存在 `runs/`。
- 核心对照报告：`runs/comparison-core/comparison.html`。未修复和部分修复均为 `VIOLATION`；`fixed_fcntl` 为安全与功能均通过；`overclosed` 为安全边界通过但功能失败。
- 自动化真实集成：`python3 tests/run_linux_integration.py` 已在同一 WSL2 环境用临时解压的 strace 6.8 实跑，41 个场景与核心对照均通过；脚本在缺少 Linux/strace 时以退出码 77 明确跳过。
- 合并日志真实链路：`unfinished_resumed` 在同一文件中按 PID 正确合并多组交错调用，复杂字符串 `A,\"B[]` 未破坏参数解析；`vfork_order` 的子进程 `execve` 确实早于父进程 `vfork resumed`，状态重建仍为覆盖完整的 `VIOLATION`；`html_path` 的原始路径标记在报告中只以转义文本出现。
- 共享表演进证据：早期真实 `clone(..., CLONE_FILES|SIGCHLD)` 运行曾按保守原则输出 `INCONCLUSIVE`；随后实现共享 dict FD 表和并发时间戳不确定性检查。当前 41 场景集成中的有序共享表用例已通过，存在无法证明先后顺序的同时间戳变更仍会降级。
- close_range 真实链路：精确范围关闭、`CLOSE_RANGE_CLOEXEC` 和 `CLOSE_RANGE_UNSHARE` 均为 `PASS/PASS`；只关闭原 FD、遗漏复制别名仍为 `VIOLATION/FAIL_SECURITY`。对照报告位于 `runs/comparison-close-range/comparison.html`，UNSHARE 报告位于 `runs/run-close_range_unshare-20261021T033418Z-6128ec5a/report.html`。
- SCM_RIGHTS 真实传播：父进程通过 `sendmsg` 发送虚构敏感 FD，子进程关闭原继承入口后以 `recvmsg` 获得新 FD；分析器通过 `strace -yy` 的 Unix socket 两端标识关联消息，将发送、接收和原始打开事件串成同一证据链。辅助程序实际观察到 1 个敏感 FD，策略结论为 `VIOLATION`、修复验证为 `FAIL_SECURITY`。报告位于 `runs/run-scm_rights-20261021T034038Z-cfa009d4/report.html`。
- 性能实验：`python3 tests/run_performance_experiment.py --repeat 15 --out runs/performance-evidence` 已按加入 execveat 多形式场景后的当前源码重新执行。直接运行中位数 1.814 ms，strace 采集中位数 18.333 ms，平均每次原始日志约 24782.3 字节；JSON 保留全部样本，报告明确限制该结果不能外推到通用工作负载。报告位于 `runs/performance-evidence/performance-20261022T233613Z-389e558b/performance.html`。
- 真实故障端到端：`python3 tests/run_fault_integration.py --out runs/fault-evidence` 已通过 3/3。截断日志与 manifest 摘要不符均为 `INCONCLUSIVE`；明确暴露后再出现日志缺口仍保留 `VIOLATION`，同时将覆盖状态标为不完整。证据位于 `runs/fault-evidence/fault-validation-20261020T120820Z-72edc7f6/`。
- 可靠性端到端：`python3 tests/run_reliability_integration.py --out runs/reliability-evidence` 最终通过 5/5。同一日志的 JSON 与 HTML 两次重放摘要一致；truth 缺失不改变策略结论但阻止修复通过；策略、虚构输入、helper 二进制任一不一致均被分项拒绝比较。通过证据位于 `runs/reliability-evidence/reliability-validation-20261021T025413Z-6674af6c/`。
- 可靠性测试第一次运行因 `-fno-ident` 未改变当前工具链产出的 helper 摘要而按设计失败，失败目录 `runs/reliability-evidence/reliability-validation-20261021T025312Z-9038f72a/` 已保留；改用显式 ELF build-id 后重新运行通过，未删除失败样例。
- unfinished/resumed 第一次集成尝试使用 `-ff` 分 PID日志，阻塞调用只形成带耗时的单行记录，因没有真实拆分行而失败；保留的诊断运行位于 `runs/parser-debug/`。随后增加 `-f` 合并流解析并重新执行全部场景通过，没有把单行日志当作拆分格式通过。
- 故障契约回归还验证：子日志先出现、范围外成功调用、重复事件 ID、truth 缺失、策略不可比及 HTML 转义。证据不完整时不再被“不可适用”覆盖。
- 尚未完成：BPF LSM 增量主动防护的真实加载（当前内核启动 LSM 列表不含 `bpf`）、任意高并发日志竞态的形式化全序证明，以及 BoringSSL/Go TLS、完整 HTTP/2 帧/消息重组与生产级内容字段化。当前 7 轮性能门禁仍存在明显调度抖动，P95 13.538%，负中位值不能外推为加速结论；一次性探针启动成本仍需在独立物理 Linux 重测。内核快速路径在复杂 SCM、io_uring、recvmmsg 和未建模 ioctl 时会保守撤销。TraceBudget 两个短样例的等价不能外推到所有语言和负载。GuardRail 用户态快照仍只覆盖成功注入的动态链接进程；缺少路径证据时的 execveat 恢复、宿主整体重启后的采集恢复、外部 SCM_RIGHTS 单边观测及 SourceLens 调试符号限制仍按原约束降级。

## 下一里程碑

内核系统调用采集、OpenSSL uprobe 与原子启动屏障已经进入真实运行通过状态。下一技术里程碑是在独立物理 Linux 对 7 轮以上性能实验复核尾部抖动，并补 BoringSSL/Go TLS、HTTP/2 消息重组、io_uring/recvmmsg 和更大多 Agent 压力；若比赛环境启动 LSM 列表含 `bpf`，再执行 `full` 的 BPF LSM 增强验收。交付线当前最紧迫的是许可证、AI/第三方披露、可审计 Git 历史、PPT 与演示视频等正式材料，不应再把已经通过的 201 项单测和四项 monitoring 门禁写成待实现功能。

## 2026-12-03 比赛仓库第三版准备（未提交）

- 当前比赛仓库的第三版资料已在本地暂存，尚未产生第三笔 Git 提交，也未推送。范围为 Agent 身份/语义关联、CO-RE 采集与 OpenSSL uprobe、受控多 Agent 工作负载、专项测试和精选真实证据；Web 与最终交付材料仍留在下一版。
- 本次 Windows 单元测试 `py -3 -m unittest discover -s tests -p 'test_*.py' -q` 运行 187 项，1 项按环境条件跳过，其余通过。一次性 Docker 容器从源码构建三套 eBPF 程序与加载器；eBPF/strace 三场景稳定语义等价为 PASS 且 eBPF 丢失 0，TLS uprobe 与系统调用 + TLS 原子启动分别为 PASS。WSL 外部 Agent 语义导入也为 PASS，得到 Prompt → 工具 → Shell 执行链。精选证据位于比赛仓库本地 `evidence/stage3-selected/`。
- 修复两个验收驱动的输出目录假设：`tests/run_agent_integration.py` 允许独立 Linux 输出目录；`tests/run_agent_ebpf_equivalence.py` 仍把结果限制在本轮输出树内，并新增越界拒绝回归测试。首次无 bpffs、首次等价驱动路径拒绝和 WSL strace 工作区误报均保留为失败记录；修复后的 PASS 来自新运行，未覆盖旧记录。
- 本次没有重新调用真实模型 Agent；不能把受控脚本或本地 TLS 虚构文本当成模型任务验收。当前 Docker 内核 LSM 列表不含 `bpf`，BPF LSM 运行验收仍受阻；≤5% 性能门禁本次未重测。原工程源码清单已经重新计算，验证 217 项匹配。

## 2026-12-03 第四版准备中的 Windows 启动脚本修复

- 在独立第四版快照的实际 Web 冒烟中，PowerShell 5 将无 BOM 的中文脚本按本地编码读取，导致页面版本门禁解析失败。六个 `tools/*.ps1` 文件改为 UTF-8 BOM 后，临时数据库/随机本机端口上的健康接口、首页、静态文件和界面版本门禁均通过；本次并未运行真实 Linux/eBPF 工作负载。失败与成功输出保存在第四版准备目录 `evidence/stage4-selected/`。
- 同一编码修复同步回原开发目录；源码清单重新计算为 217 项。第三版比赛仓库的暂存树未改变。

## 2026-12-07 比赛仓库第三版已提交

- 第三版以实际日期提交并推送，提交号 `f608a7520af1a3ccc171b6978c37581d534fb361`；`git ls-remote origin refs/heads/main` 返回相同值，比赛仓库 `main` 与 `origin/main` 一致。
- 本次提交 197 个变更文件；提交前 Windows 单元测试 187 项、1 项跳过、其余通过，源码 98 项和精选证据 122 项 SHA-256 校验通过，暂存差异无空白错误，未发现常见凭据模式和禁止上传的运行目录。真实模型 Agent、性能门禁及 BPF LSM 未在本次重测。
- 第四版仍只在独立准备目录，未提交或推送。现有历史结果不能充当第三版本次新运行结果。
## 2026-12-08 比赛仓库第四版已提交

- 第四版以实际日期提交并推送，提交号 `4f1400bf1bc2e92427e41eb566eb4a134b735afb`。范围为 Web 前后端、Windows 启动工具、用户手册与配图、完整自动化测试和精选历史证据，共 144 个变更文件。远端核对以比赛仓库实际 Git 记录为准。
- 本次提交前在比赛仓库执行 Windows Python 255 项测试（1 项环境跳过）、Node 图模型和告警解释测试、367 项源码/证据 SHA-256 校验；未重跑真实 Linux/eBPF、模型 Agent 或性能实验。最新留存 30 轮性能门禁仍为 FAIL，不将历史通过结果算作本轮新验收。
- 四次线上提交均使用真实提交日期；现有源码按模块分批导入，不能描述为过去就已存在的四个完整 Git 历史快照。