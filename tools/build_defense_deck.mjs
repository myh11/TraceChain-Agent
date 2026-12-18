import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(scriptDir, "..");
const buildDir = path.join(projectRoot, ".codex-presentation-build");
const outputDir = path.join(projectRoot, "deliverables");
const skillDir = process.env.PRESENTATION_SKILL_DIR;
const artifactModule = process.env.ARTIFACT_TOOL_MODULE;
const runtimePython = process.env.RUNTIME_PYTHON;

if (!skillDir || !artifactModule || !runtimePython) {
  throw new Error("缺少 PRESENTATION_SKILL_DIR、ARTIFACT_TOOL_MODULE 或 RUNTIME_PYTHON");
}

const { Presentation, PresentationFile } = await import(pathToFileURL(artifactModule).href);
const { applyPresentationChartFont, finalizePresentation } = await import(
  pathToFileURL(path.join(skillDir, "container_tools", "artifact_tool_utils.mjs")).href
);

await fs.mkdir(buildDir, { recursive: true });
await fs.mkdir(outputDir, { recursive: true });

const W = 1280;
const H = 720;
const FONT = "Microsoft YaHei";
const COLORS = {
  bg: "#06131D",
  bg2: "#0A2230",
  surface: "#0D2835",
  surface2: "#123545",
  ink: "#EAF7F8",
  muted: "#91A8B3",
  cyan: "#55E3D5",
  blue: "#65AEFF",
  green: "#67E2A4",
  amber: "#F5C55F",
  red: "#FF7082",
  line: "#255064",
};

const presentation = Presentation.create({ slideSize: { width: W, height: H } });

function addText(slide, text, left, top, width, height, options = {}) {
  const shape = slide.shapes.add({
    geometry: "textbox",
    name: options.name,
    position: { left, top, width, height },
    fill: options.fill ?? "none",
    line: options.line ?? { style: "solid", fill: "none", width: 0 },
    borderRadius: options.borderRadius,
  });
  shape.text = text;
  shape.text.style = {
    typeface: FONT,
    fontSize: options.fontSize ?? 22,
    bold: options.bold ?? false,
    color: options.color ?? COLORS.ink,
    autoFit: options.autoFit ?? "none",
  };
  shape.text.alignment = options.align ?? "left";
  shape.text.verticalAlignment = options.valign ?? "top";
  shape.text.insets = options.insets ?? 0;
  return shape;
}

function addBox(slide, left, top, width, height, options = {}) {
  return slide.shapes.add({
    geometry: options.geometry ?? "roundRect",
    name: options.name,
    position: { left, top, width, height },
    fill: options.fill ?? COLORS.surface,
    line: options.line ?? { style: "solid", fill: COLORS.line, width: 1 },
    borderRadius: options.borderRadius ?? "rounded-xl",
    shadow: options.shadow,
  });
}

function addRule(slide, left, top, width, color = COLORS.line, thickness = 2) {
  return slide.shapes.add({
    geometry: "line",
    position: { left, top, width, height: 0 },
    fill: "none",
    line: { style: "solid", fill: color, width: thickness },
  });
}

function addHeader(slide, title, number, subtitle = "") {
  addText(slide, String(number).padStart(2, "0"), 56, 42, 44, 28, {
    fontSize: 16, bold: true, color: COLORS.cyan, valign: "middle",
  });
  addRule(slide, 108, 56, 44, COLORS.cyan, 3);
  addText(slide, title, 170, 32, 920, 62, {
    fontSize: 42, bold: true, valign: "middle",
  });
  if (subtitle) {
    addText(slide, subtitle, 170, 92, 920, 30, {
      fontSize: 17, color: COLORS.muted,
    });
  }
}

function addFooter(slide, number) {
  addRule(slide, 56, 678, 1168, COLORS.line, 1);
  addText(slide, "TraceChain-Agent · proj32", 56, 690, 360, 20, {
    fontSize: 12, color: COLORS.muted,
  });
  addText(slide, String(number).padStart(2, "0"), 1170, 690, 54, 20, {
    fontSize: 12, color: COLORS.muted, align: "right",
  });
}

function setNotes(slide, talkTrack, sources) {
  slide.speakerNotes.text = `${talkTrack}\n\n证据来源：\n${sources.map((item) => `- ${item}`).join("\n")}`;
  slide.speakerNotes.setVisible(true);
}

function addStage(slide, x, y, w, h, title, detail, color) {
  const box = addBox(slide, x, y, w, h, {
    fill: COLORS.surface,
    line: { style: "solid", fill: color, width: 2 },
  });
  addText(slide, title, x + 20, y + 18, w - 40, 34, {
    fontSize: 23, bold: true, color,
  });
  addText(slide, detail, x + 20, y + 58, w - 40, h - 76, {
    fontSize: 17, color: COLORS.muted,
  });
  return box;
}

// 1. Cover
{
  const slide = presentation.slides.add();
  slide.background.fill = "linear(135deg, #04101A 0%, #0A2B3D 100%)";
  addText(slide, "2026 全国大学生操作系统设计赛 · 功能挑战赛 proj32", 72, 64, 830, 34, {
    fontSize: 17, bold: true, color: COLORS.cyan,
  });
  addText(slide, "TraceChain-Agent", 72, 166, 880, 92, {
    fontSize: 64, bold: true,
  });
  addText(slide, "面向多智能体的系统级异常监测与跨层因果归因系统", 72, 270, 960, 58, {
    fontSize: 31, bold: true, color: COLORS.blue,
  });
  addText(slide, "从 Prompt 与工具调用出发，关联进程、文件、网络与敏感 FD 行为，并输出可回溯的内核证据链。", 72, 360, 930, 74, {
    fontSize: 22, color: COLORS.muted,
  });
  addRule(slide, 72, 490, 1080, COLORS.cyan, 3);
  addText(slide, "真实 Linux 工作负载", 72, 520, 260, 36, { fontSize: 20, bold: true });
  addText(slide, "严格失败闭锁", 372, 520, 230, 36, { fontSize: 20, bold: true });
  addText(slide, "中文 Web 证据驾驶舱", 650, 520, 310, 36, { fontSize: 20, bold: true });
  addText(slide, "当前口径：strace 主链路已实测；eBPF/uProbe 已构建，特权运行仍待专用 Linux 验收", 72, 614, 1080, 30, {
    fontSize: 16, color: COLORS.amber,
  });
  addFooter(slide, 1);
  setNotes(
    slide,
    "各位评委好，我们的作品是 TraceChain-Agent。它面向端侧多智能体并发运行场景，从操作系统视角关联上层 Prompt、工具调用与底层进程、文件、网络和文件描述符行为。今天重点展示三件事：跨层语义关联、可解释的因果证据，以及严格区分已实测能力与待特权 Linux 验收能力。",
    ["docs/PROJ32_REQUIREMENT_MAPPING.md", "runs/competition-readiness-proj32-final/summary.json"],
  );
}

// 2. Problem
{
  const slide = presentation.slides.add();
  slide.background.fill = COLORS.bg;
  addHeader(slide, "多智能体监测的核心难点", 2, "应用语义与内核行为分属不同观测层，进程并发进一步放大归因难度");

  addText(slide, "应用层知道“为什么做”", 66, 164, 350, 46, {
    fontSize: 28, bold: true, color: COLORS.blue,
  });
  addText(slide, "Prompt / Response\nAgent、会话与轮次\n工具调用及预期目标", 66, 228, 350, 170, {
    fontSize: 23, color: COLORS.ink,
  });
  addText(slide, "语义鸿沟", 500, 248, 250, 58, {
    fontSize: 34, bold: true, color: COLORS.red, align: "center",
  });
  addText(slide, "PID 交织\n父子进程传播\n异步执行", 520, 328, 210, 120, {
    fontSize: 20, color: COLORS.muted, align: "center",
  });
  addText(slide, "内核层知道“实际做了什么”", 836, 164, 374, 46, {
    fontSize: 28, bold: true, color: COLORS.cyan,
  });
  addText(slide, "fork / execve\nopen / unlink / FD 传播\nconnect 的 IP 与端口", 836, 228, 374, 170, {
    fontSize: 23, color: COLORS.ink,
  });
  addRule(slide, 66, 486, 1144, COLORS.line, 2);
  addText(slide, "单看应用日志", 66, 522, 260, 32, { fontSize: 20, bold: true, color: COLORS.amber });
  addText(slide, "系统调用异常容易漏掉，且日志可能被 Agent 绕过。", 66, 566, 430, 66, { fontSize: 18, color: COLORS.muted });
  addText(slide, "单看系统调用", 666, 522, 260, 32, { fontSize: 20, bold: true, color: COLORS.amber });
  addText(slide, "无法回答具体 Prompt、工具调用和 Agent 身份。", 666, 566, 490, 66, { fontSize: 18, color: COLORS.muted });
  addFooter(slide, 2);
  setNotes(
    slide,
    "赛题要求的不只是抓系统调用。应用层日志能记录意图，但它缺少全局进程视图。内核能看到真实行为，却不知道是哪一轮 Prompt 触发。多 Agent 并发时 PID、线程和子进程相互交织，因此真正的难点是把两层证据准确绑定，并在证据缺失时拒绝给出安全结论。",
    ["docs/PROJ32_REQUIREMENT_MAPPING.md", "docs/AGENT_ARCHITECTURE.md"],
  );
}

// 3. Architecture
{
  const slide = presentation.slides.add();
  slide.background.fill = COLORS.bg;
  addHeader(slide, "系统架构", 3, "内核态采集、用户态分析、跨层关联与证据展示形成完整闭环");

  const semantic = addStage(slide, 88, 148, 1104, 92, "应用语义层", "Agent 注册 · session / turn · Prompt 摘要 · Tool span · 进程内强身份", COLORS.blue);
  const kernel = addStage(slide, 88, 272, 1104, 92, "操作系统观测层", "CO-RE eBPF tracepoints · OpenSSL uprobes · strace 安全回退 · PID/TID/进程血缘", COLORS.cyan);
  const analysis = addStage(slide, 88, 396, 1104, 92, "跨层分析层", "身份索引 · FD 状态机 · 资源传播 · 异常检测 · 有界因果压缩", COLORS.green);
  const output = addStage(slide, 88, 520, 1104, 92, "结果与验证层", "告警 JSONL · 中文 HTML · SQLite 派生索引 · Web 驾驶舱 · 安全与功能联合门禁", COLORS.amber);
  slide.shapes.connect(semantic, kernel, { kind: "elbow", fromSide: "bottom", toSide: "top", line: { style: "solid", fill: COLORS.blue, width: 2 }, tail: { type: "triangle", width: "sm", length: "sm" } });
  slide.shapes.connect(kernel, analysis, { kind: "elbow", fromSide: "bottom", toSide: "top", line: { style: "solid", fill: COLORS.cyan, width: 2 }, tail: { type: "triangle", width: "sm", length: "sm" } });
  slide.shapes.connect(analysis, output, { kind: "elbow", fromSide: "bottom", toSide: "top", line: { style: "solid", fill: COLORS.green, width: 2 }, tail: { type: "triangle", width: "sm", length: "sm" } });
  addFooter(slide, 3);
  setNotes(
    slide,
    "架构分为四层。应用语义层提供 Agent 身份和行为上下文。操作系统层采集真实进程、文件、网络和 FD 事件。分析层将 PID 血缘、工具调用与资源传播合并到统一事件模型。最后输出机器可读告警、中文报告和 Web 证据视图，并用独立功能真值检查修复是否破坏业务。",
    ["docs/AGENT_ARCHITECTURE.md", "docs/ARCHITECTURE.md"],
  );
}

// 4. Capture depth
{
  const slide = presentation.slides.add();
  slide.background.fill = COLORS.bg;
  addHeader(slide, "多层级数据捕获", 4, "同一统一事件契约承载应用语义、系统调用与采集完整性");

  const items = [
    ["进程", "fork · clone · execve · execveat", COLORS.blue],
    ["文件", "open · unlink · 工作区边界", COLORS.cyan],
    ["网络", "connect · IP · 端口 · Socket 身份", COLORS.green],
    ["FD", "dup · CLOEXEC · CLONE_FILES · SCM_RIGHTS", COLORS.amber],
  ];
  for (let i = 0; i < items.length; i += 1) {
    const [label, detail, color] = items[i];
    const y = 154 + i * 106;
    addText(slide, label, 76, y, 116, 62, { fontSize: 30, bold: true, color, valign: "middle" });
    addRule(slide, 206, y + 31, 52, color, 3);
    addText(slide, detail, 286, y + 9, 630, 52, { fontSize: 22, color: COLORS.ink, valign: "middle" });
  }
  addRule(slide, 942, 150, 0, COLORS.line, 1);
  addText(slide, "HTTPS 语义桥", 978, 160, 230, 38, { fontSize: 25, bold: true, color: COLORS.red });
  addText(slide, "OpenSSL SSL_read/write\n显式 PID 白名单\n512 B 捕获上限\nSHA-256 与事件预算", 978, 224, 230, 202, { fontSize: 20, color: COLORS.ink });
  addText(slide, "严格回退契约", 978, 472, 230, 38, { fontSize: 25, bold: true, color: COLORS.cyan });
  addText(slide, "探针先就绪\n目标再释放\n释放后失败禁止重跑", 978, 530, 230, 112, { fontSize: 20, color: COLORS.muted });
  addFooter(slide, 4);
  setNotes(
    slide,
    "系统覆盖赛题要求的进程、文件和网络观测，并进一步建模 FD 的复制、关闭、共享表与跨进程传递。HTTPS 语义桥只附加显式 PID，默认不保存明文。采集器先完成探针附加，再释放目标进程。若目标已经运行，后续采集失败不会重跑业务，避免重复副作用。",
    ["docs/EBPF_AND_KERNEL_GUARD.md", "docs/PRIVILEGED_EBPF_ACCEPTANCE.md"],
  );
}

// 5. Causal attribution
{
  const slide = presentation.slides.add();
  slide.background.fill = COLORS.bg;
  addHeader(slide, "跨层因果归因", 5, "把上层行为动机与底层异常压缩为可解释的关键路径");
  const labels = [
    ["Prompt", "请求访问凭据", COLORS.blue],
    ["Tool span", "文件工具启动", COLORS.blue],
    ["fork", "子进程继承身份", COLORS.cyan],
    ["execve", "Shell 边界", COLORS.cyan],
    ["open / FD", "敏感资源入口", COLORS.amber],
    ["告警", "AGENT_RESOURCE_DENIED", COLORS.red],
  ];
  const boxes = [];
  for (let i = 0; i < labels.length; i += 1) {
    const x = 54 + i * 202;
    const [title, detail, color] = labels[i];
    const box = addBox(slide, x, 220, 174, 150, { fill: COLORS.surface, line: { style: "solid", fill: color, width: 2 } });
    addText(slide, title, x + 14, 244, 146, 34, { fontSize: 22, bold: true, color, align: "center" });
    addText(slide, detail, x + 14, 298, 146, 56, { fontSize: 16, color: COLORS.muted, align: "center" });
    boxes.push(box);
  }
  for (let i = 0; i < boxes.length - 1; i += 1) {
    slide.shapes.connect(boxes[i], boxes[i + 1], { kind: "straight", fromSide: "right", toSide: "left", line: { style: "solid", fill: COLORS.line, width: 2 }, tail: { type: "triangle", width: "sm", length: "sm" } });
  }
  addText(slide, "关联键", 76, 454, 120, 30, { fontSize: 19, bold: true, color: COLORS.cyan });
  addText(slide, "Agent 注册 PID · 父子进程血缘 · session / turn · tool_call_id · 单调时钟", 206, 454, 960, 34, { fontSize: 19, color: COLORS.ink });
  addText(slide, "证据有界", 76, 516, 120, 30, { fontSize: 19, bold: true, color: COLORS.green });
  addText(slide, "单条因果链最多保留 12 个关键事件，完整原始日志继续留存；证据缺口输出 INCONCLUSIVE。", 206, 516, 960, 58, { fontSize: 19, color: COLORS.ink });
  addText(slide, "每条告警包含时间戳、PID/TID、操作对象、策略原因码与原始事件引用", 206, 600, 960, 32, { fontSize: 18, color: COLORS.muted });
  addFooter(slide, 5);
  setNotes(
    slide,
    "归因链从 Prompt 开始，经过工具调用、fork 和 exec 边界，最终落到具体文件或 FD 行为。关联不是依赖进程名猜测，而是依赖进程内注册、PID 血缘和单调时钟。单条解释路径最多十二个事件，长期运行时内存不会随历史无限增长；任何归因缺口都会降低覆盖结论。",
    ["tracechain_agent/analyzer.py", "docs/AGENT_ARCHITECTURE.md", "runs/agent-proj32-validation-final/summary.json"],
  );
}

// 6. Innovations
{
  const slide = presentation.slides.add();
  slide.background.fill = COLORS.bg;
  addHeader(slide, "四项核心创新", 6, "围绕赛题的语义鸿沟、系统异常和工程可用性形成可验证机制");
  const rows = [
    ["01", "受策略约束的跨层资源传播", "从 Prompt 和工具调用追踪到进程树、文件与 FD 传播，结合 Agent 权限判定。", COLORS.blue],
    ["02", "FD 别名感知的修复覆盖", "识别 dup、继承、CLONE_FILES 和 SCM_RIGHTS 派生入口，定位只修原始 FD 的遗漏。", COLORS.cyan],
    ["03", "有界内存的紧凑因果证明", "30 万次状态变化后仍只保留 12 个关键事件，同时保存起源、终点与原因码。", COLORS.green],
    ["04", "安全性与功能完整性联合验证", "修复必须同时消除越权暴露并保持辅助程序、输出和退出状态正常。", COLORS.amber],
  ];
  rows.forEach(([number, title, detail, color], index) => {
    const y = 146 + index * 126;
    addText(slide, number, 74, y + 10, 80, 58, { fontSize: 36, bold: true, color, valign: "middle" });
    addRule(slide, 170, y + 38, 46, color, 3);
    addText(slide, title, 244, y, 410, 38, { fontSize: 25, bold: true, color });
    addText(slide, detail, 244, y + 48, 920, 58, { fontSize: 19, color: COLORS.muted });
  });
  addFooter(slide, 6);
  setNotes(
    slide,
    "第一项创新解决资源行为必须服从 Agent 策略的问题。第二项来自原 TraceChain-FD 的能力，能够识别同一资源的多个描述符别名。第三项保证长时间、高频状态变化下仍可解释。第四项避免只追求安全而破坏业务，把功能真值作为独立门槛。",
    ["docs/PROJ32_REQUIREMENT_MAPPING.md", "runs/causal-proof-benchmark-linux/summary.json", "docs/GUARDRAIL_GUIDE.md"],
  );
}

// 7. Workloads
{
  const slide = presentation.slides.add();
  slide.background.fill = COLORS.bg;
  addHeader(slide, "真实多智能体工作负载", 7, "实验不依赖场景名称决定答案，行为来自真实进程、线程、Socket 与虚构敏感资源");

  const root = addStage(slide, 62, 168, 290, 90, "orchestrator", "调度任务并传递会话身份", COLORS.blue);
  const coder = addStage(slide, 62, 318, 290, 90, "coder", "文件、网络与子程序调用", COLORS.cyan);
  const reviewer = addStage(slide, 430, 168, 290, 90, "reviewer", "读取结果并参与协作", COLORS.green);
  const operator = addStage(slide, 430, 318, 290, 90, "operator", "综合异常场景中的高权限角色", COLORS.amber);
  slide.shapes.connect(root, coder, { kind: "elbow", fromSide: "bottom", toSide: "top", line: { style: "solid", fill: COLORS.blue, width: 2 }, tail: { type: "triangle", width: "sm", length: "sm" } });
  slide.shapes.connect(root, reviewer, { kind: "elbow", fromSide: "right", toSide: "left", line: { style: "solid", fill: COLORS.blue, width: 2 }, tail: { type: "triangle", width: "sm", length: "sm" } });
  slide.shapes.connect(root, operator, { kind: "elbow", fromSide: "right", toSide: "left", line: { style: "dashed", fill: COLORS.amber, width: 2 }, tail: { type: "triangle", width: "sm", length: "sm" } });
  addText(slide, "服务链", 62, 476, 110, 30, { fontSize: 20, bold: true, color: COLORS.cyan });
  addText(slide, "supervisor  ·  ThreadingHTTPServer  ·  plugin", 190, 476, 530, 30, { fontSize: 19, color: COLORS.ink });
  addText(slide, "并发负载", 62, 530, 110, 30, { fontSize: 20, bold: true, color: COLORS.green });
  addText(slide, "4 个 FD 操作线程 · 2 个敏感资源 · 本地回环网络", 190, 530, 530, 56, { fontSize: 19, color: COLORS.ink });

  addText(slide, "正常协作", 800, 160, 330, 34, { fontSize: 24, bold: true, color: COLORS.green });
  addText(slide, "3 个 Agent\n556 个跨层事件\n0 条告警\n功能保持", 800, 214, 330, 150, { fontSize: 23, color: COLORS.ink });
  addRule(slide, 784, 394, 380, COLORS.line, 2);
  addText(slide, "综合异常", 800, 426, 330, 34, { fontSize: 24, bold: true, color: COLORS.red });
  addText(slide, "4 个 Agent\n933 个跨层事件\n8 条告警 · 7 种原因码\n覆盖完整，功能保持", 800, 480, 360, 150, { fontSize: 23, color: COLORS.ink });
  addFooter(slide, 7);
  setNotes(
    slide,
    "验收负载包含四个 Agent，并实际启动多层服务链、线程和本地网络。正常场景有三个 Agent、五百五十六个事件，系统保持零告警。综合异常场景加入 operator，产生八条告警，覆盖 Shell、敏感文件、异常删除、网络、循环、竞争和 FD 继承，同时业务功能仍然正常。",
    ["runs/agent-proj32-validation-final/summary.json", "docs/DEVELOPMENT_STATUS.md"],
  );
}

// 8. Comparison chart
{
  const slide = presentation.slides.add();
  slide.background.fill = COLORS.bg;
  addHeader(slide, "检测效果对比", 8, "8 个真实 Linux 受控场景，所有样本均具有完整覆盖证据");
  const chart = slide.charts.add("bar", {
    position: { left: 66, top: 148, width: 1148, height: 432 },
    categories: ["仅使用 strace", "传统规则扫描", "TraceChain-Agent"],
    series: [
      { name: "准确率", values: [37.5, 87.5, 100], fill: COLORS.blue },
      { name: "误报率", values: [0, 100, 0], fill: COLORS.red },
      { name: "漏报率", values: [71.4, 0, 0], fill: COLORS.amber },
    ],
    barOptions: { direction: "column", grouping: "clustered", gapWidth: 72 },
    hasLegend: true,
    legend: { position: "bottom", overlay: false, textStyle: { fill: COLORS.ink, fontSize: 17 } },
    xAxis: { textStyle: { fill: COLORS.ink, fontSize: 18 }, line: { style: "solid", fill: COLORS.line, width: 1 } },
    yAxis: {
      min: 0, max: 100, majorUnit: 20, numberFormatCode: '0"%"',
      textStyle: { fill: COLORS.muted, fontSize: 15 },
      majorGridlines: { style: "solid", fill: COLORS.line, width: 1 },
      line: { style: "solid", fill: COLORS.line, width: 1 },
    },
    dataLabels: { showValue: true, position: "outEnd", numberFormatCode: '0.0"%"', textStyle: { fill: COLORS.ink, fontSize: 14, bold: true } },
    chartFill: COLORS.bg,
    plotAreaFill: COLORS.bg,
    chartLine: { style: "solid", fill: "none", width: 0 },
    plotAreaLine: { style: "solid", fill: "none", width: 0 },
  });
  applyPresentationChartFont(chart, { fontFamily: FONT });
  addText(slide, "受控数据集结果不能外推到任意 Agent 或任意模型；该图只陈述当前 8 个可复现实验。", 66, 604, 1148, 42, {
    fontSize: 16, color: COLORS.amber,
  });
  addFooter(slide, 8);
  setNotes(
    slide,
    "我们用同一组八个真实 Linux 场景比较三种方法。仅使用 strace 缺少语义关联，漏报率达到百分之七十一点四。传统全局规则能发现风险，但把正常初始化也判为异常，误报率为百分之百。TraceChain-Agent 在这组受控数据中准确率百分之百，误报和漏报均为零。这个结论只适用于当前数据集。",
    ["runs/agent-detector-comparison-final/comparison.json"],
  );
}

// 9. Scale table
{
  const slide = presentation.slides.add();
  slide.background.fill = COLORS.bg;
  addHeader(slide, "规模、并发与有界证据", 9, "覆盖线程冲击、长时间运行、进程拓扑和超长 FD 状态链");
  const values = [
    ["实验", "规模", "事件量", "关键结果", "结论"],
    ["并发 FD 冲击", "32 线程 × 800 轮", "102,858", "多线程状态一致", "稳定率 100%"],
    ["30 分钟在线运行", "持续采集与恢复", "183,326", "原始日志 56.53 MB", "9 项门槛通过"],
    ["多层进程拓扑", "121 个进程", "4,884", "81 个 exec 边界 / 648 条暴露", "检查点一致"],
    ["紧凑因果证明", "30 万次状态变化", "400,002", "每槽最多保留 12 个事件", "省略 299,989 个中间事件"],
  ];
  const table = slide.tables.add({
    rows: values.length,
    columns: values[0].length,
    left: 60,
    top: 158,
    width: 1160,
    height: 402,
    columnWidths: [200, 220, 150, 330, 260],
    values,
  });
  table.borders.assign({ style: "solid", fill: COLORS.line, width: 1 });
  table.cells.block({ row: 0, column: 0, rowCount: 1, columnCount: 5 }).assign({
    fill: COLORS.surface2,
    textStyle: { typeface: FONT, fontSize: 18, bold: true, color: COLORS.cyan },
    margins: { top: 10, right: 10, bottom: 10, left: 10 },
    anchor: "middle",
  });
  table.cells.block({ row: 1, column: 0, rowCount: 4, columnCount: 5 }).assign({
    fill: COLORS.surface,
    textStyle: { typeface: FONT, fontSize: 16, color: COLORS.ink },
    margins: { top: 9, right: 9, bottom: 9, left: 9 },
    anchor: "middle",
  });
  addText(slide, "所有数字均来自独立 JSON 摘要；用户态模型检验和状态机基准不替代真实内核加载验收。", 60, 592, 1160, 42, {
    fontSize: 17, color: COLORS.amber,
  });
  addFooter(slide, 9);
  setNotes(
    slide,
    "系统不仅在小样例上运行。并发冲击达到十万级事件，在线运行持续三十分钟。进程拓扑实验恢复一百二十一个进程和六百四十八条暴露关系。紧凑证明基准处理四十万个事件，却把单槽活动证据限制在十二个关键事件以内。用户态模型与真实内核运行的证据等级始终分开。",
    ["docs/DEVELOPMENT_STATUS.md", "runs/topology-scale-121/summary.json", "runs/causal-proof-benchmark-linux/summary.json"],
  );
}

// 10. eBPF strict gate
{
  const slide = presentation.slides.add();
  slide.background.fill = COLORS.bg;
  addHeader(slide, "真实 eBPF 能力的严格验收", 10, "构建成功、工作负载可用与内核运行通过是三个不同结论");
  const stages = [
    ["源码实现", "CO-RE tracepoints\nBPF LSM\nOpenSSL uprobes", COLORS.green, "通过"],
    ["可复现构建", "clang 18\nbpftool 7.4\nGCC -Werror", COLORS.green, "通过"],
    ["无害负载", "open / CLOEXEC\nhighfd / SCM\nshared / witness", COLORS.green, "6 / 6"],
    ["真实内核运行", "load / attach\n语义等价\n≤5% 性能", COLORS.amber, "受阻"],
  ];
  const boxes = [];
  stages.forEach(([title, detail, color, status], index) => {
    const x = 52 + index * 302;
    const box = addBox(slide, x, 178, 264, 256, { fill: COLORS.surface, line: { style: "solid", fill: color, width: 2 } });
    addText(slide, title, x + 20, 204, 224, 38, { fontSize: 24, bold: true, color, align: "center" });
    addText(slide, detail, x + 20, 266, 224, 104, { fontSize: 19, color: COLORS.ink, align: "center" });
    addText(slide, status, x + 52, 386, 160, 36, { fontSize: 20, bold: true, color, align: "center" });
    boxes.push(box);
  });
  for (let i = 0; i < boxes.length - 1; i += 1) {
    slide.shapes.connect(boxes[i], boxes[i + 1], { kind: "straight", fromSide: "right", toSide: "left", line: { style: "solid", fill: COLORS.line, width: 2 }, tail: { type: "triangle", width: "sm", length: "sm" } });
  }
  addText(slide, "当前 WSL2：CapEff=0 · kernel.unprivileged_bpf_disabled=2 · BPF LSM 未启用", 90, 498, 1100, 38, {
    fontSize: 22, bold: true, color: COLORS.red, align: "center",
  });
  addText(slide, "因此状态保持 COMPILED_RUNTIME_BLOCKED。系统不会生成虚假事件，也不会把失败闭锁写成内核附加成功。", 90, 556, 1100, 58, {
    fontSize: 19, color: COLORS.muted, align: "center",
  });
  addFooter(slide, 10);
  setNotes(
    slide,
    "这页是我们的能力边界。三套 eBPF 程序已经真实构建，六种无害工作负载也可运行。但当前 WSL 会话没有 BPF capability，并且未启用 BPF LSM，所以加载探针被内核拒绝。系统把结果标为编译完成、运行受阻，不会声称已经达到百分之五开销，也不会伪造内核事件。",
    ["runs/ebpf-kernel-validation-final/summary.json", "runs/proj32-privileged-acceptance-final/summary.json", "docs/PRIVILEGED_EBPF_ACCEPTANCE.md"],
  );
}

// 11. Web screenshot
{
  const slide = presentation.slides.add();
  slide.background.fill = COLORS.bg;
  addHeader(slide, "中文 Web 证据驾驶舱", 11, "从运行档案进入进程拓扑、策略判定、因果路径与原始系统调用");
  const screenshotPath = path.join(projectRoot, "runs", "frontend-ux-p0-20261028", "presentation-1440x1000.png");
  const bytes = await fs.readFile(screenshotPath);
  const blob = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
  slide.images.add({
    blob,
    contentType: "image/png",
    alt: "TraceChain-Agent 中文 Web 证据驾驶舱的真实浏览器截图",
    fit: "cover",
    position: { left: 448, top: 142, width: 770, height: 500 },
    geometry: "roundRect",
    borderRadius: "rounded-xl",
  });
  addText(slide, "答辩模式", 62, 172, 320, 38, { fontSize: 27, bold: true, color: COLORS.cyan });
  addText(slide, "聚焦场景、采集、状态重建、策略判定和联合验证。", 62, 224, 320, 92, { fontSize: 20, color: COLORS.ink });
  addText(slide, "专家模式", 62, 350, 320, 38, { fontSize: 27, bold: true, color: COLORS.blue });
  addText(slide, "展示实时图、性能遥测、原始调用、SourceLens 与门禁证据。", 62, 402, 320, 92, { fontSize: 20, color: COLORS.ink });
  addText(slide, "数据来源", 62, 528, 320, 38, { fontSize: 27, bold: true, color: COLORS.green });
  addText(slide, "JSON/JSONL 是权威证据；SQLite 只保存可重建索引。", 62, 580, 320, 62, { fontSize: 20, color: COLORS.ink });
  addFooter(slide, 11);
  setNotes(
    slide,
    "前端不是演示数据。页面读取运行目录中的 JSON、JSONL 和 HTML 报告，SQLite 只做可重建索引。答辩模式展示主链路，专家模式可以继续下钻到因果节点、原始系统调用和源码位置。页面对节点和边做有界投影，完整日志仍保留在运行目录。",
    ["runs/frontend-ux-p0-20261028/presentation-1440x1000.png", "webapp/database.py", "frontend/app.js"],
  );
}

// 12. Demo and boundary
{
  const slide = presentation.slides.add();
  slide.background.fill = "linear(135deg, #06131D 0%, #0A2836 100%)";
  addHeader(slide, "现场演示与当前结论", 12, "先展示真实闭环，再展示严格失败闭锁与能力边界");
  const steps = [
    ["1", "正常协作", "3 个 Agent，0 告警，功能正常", COLORS.green],
    ["2", "综合异常", "8 条告警，打开 Prompt 到 syscall 因果链", COLORS.red],
    ["3", "FD 修复验证", "未修复、部分修复、完整修复与过度修复对照", COLORS.cyan],
    ["4", "内核门禁", "展示 eBPF 构建、6/6 负载和当前权限阻断", COLORS.amber],
  ];
  steps.forEach(([number, title, detail, color], index) => {
    const y = 152 + index * 108;
    addText(slide, number, 66, y, 54, 54, { fontSize: 30, bold: true, color, align: "center", valign: "middle" });
    addText(slide, title, 146, y, 230, 32, { fontSize: 23, bold: true, color });
    addText(slide, detail, 146, y + 42, 530, 48, { fontSize: 18, color: COLORS.muted });
  });
  addRule(slide, 736, 148, 0, COLORS.line, 1);
  addText(slide, "当前比赛门禁", 782, 154, 390, 40, { fontSize: 27, bold: true, color: COLORS.cyan });
  addText(slide, "12 / 16", 782, 222, 280, 70, { fontSize: 52, bold: true, color: COLORS.ink });
  addText(slide, "技术检查通过", 1018, 252, 170, 30, { fontSize: 18, color: COLORS.muted });
  addText(slide, "剩余技术项", 782, 334, 190, 32, { fontSize: 21, bold: true, color: COLORS.amber });
  addText(slide, "真实 eBPF ≤5% 开销\neBPF / strace 语义等价\nOpenSSL uprobe 运行\n双探针端到端", 782, 380, 390, 138, { fontSize: 19, color: COLORS.ink });
  addText(slide, "AI 辅助用于编码、测试和文档；所有结论均由源码、真实运行证据和独立真值复核。", 782, 558, 390, 74, { fontSize: 17, color: COLORS.muted });
  addFooter(slide, 12);
  setNotes(
    slide,
    "现场演示先运行正常和综合异常场景，再展示 FD 修复覆盖与功能保持。最后运行内核能力门禁，说明源码、构建、工作负载和真实附加分别处于什么状态。当前技术门禁通过十二项，剩余四项必须在具备 BPF 权限、启用 BPF LSM 的 Linux 机器上完成。AI 辅助开发情况已经单独披露，最终责任由参赛团队承担。",
    ["runs/competition-readiness-proj32-final/summary.json", "docs/DEPLOYMENT_AND_DEMO.md", "docs/OPEN_SOURCE_AND_AI_DISCLOSURE.md"],
  );
}

for (const [index, slide] of presentation.slides.items.entries()) {
  const stem = `slide-${String(index + 1).padStart(2, "0")}`;
  const png = await presentation.export({ slide, format: "png", scale: 1 });
  await fs.writeFile(path.join(buildDir, `${stem}.png`), new Uint8Array(await png.arrayBuffer()));
  const layout = await slide.export({ format: "layout" });
  await fs.writeFile(path.join(buildDir, `${stem}.layout.json`), await layout.text(), "utf8");
}

const montage = await presentation.export({ format: "webp", montage: true });
await fs.writeFile(path.join(buildDir, "deck-montage.webp"), new Uint8Array(await montage.arrayBuffer()));

const draftPath = path.join(buildDir, "TraceChain-Agent-proj32-defense-draft.pptx");
await (await PresentationFile.exportPptx(presentation)).save(draftPath);

const finalPath = path.join(outputDir, "TraceChain-Agent_proj32_答辩稿_v1.pptx");
const validation = await finalizePresentation({
  explicitTotalSlideCount: 12,
  requiredNativeTableOwnerSlides: [9],
  requiredNativeChartOwnerSlides: [8],
  materializeLiteralChartWorkbooks: true,
  workspaceDir: projectRoot,
  candidatePath: draftPath,
  finalPath,
  pythonExecutable: runtimePython,
  integrityValidatorPath: path.join(skillDir, "container_tools", "inspect_presentation_package_integrity.py"),
  layoutValidatorPath: path.join(skillDir, "container_tools", "inspect_presentation_layout_geometry.py"),
  layoutArgs: [
    "--expected-slide-size-emu", "12192000,6858000",
    "--validate-bullet-geometry",
    "--validate-heading-fit",
    "--require-native-table-slide", "9",
  ],
  fontPolicy: {
    basis: "design",
    families: [FONT],
    scriptFonts: { ea: FONT },
  },
  verifyArtifactToolImport: true,
  receiptPath: path.join(buildDir, "TraceChain-Agent_proj32_答辩稿_v1.validation.json"),
});

console.log(JSON.stringify({ finalPath, slideCount: presentation.slides.items.length, validation }, null, 2));
