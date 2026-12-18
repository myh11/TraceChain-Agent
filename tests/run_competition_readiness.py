#!/usr/bin/env python3
"""汇总真实证据并生成比赛技术/正式提交双门禁。"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import html
import json
from pathlib import Path
import sys

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from tracechain_fd.model import FD_STATE_SYSCALLS


def load_object(path: Path) -> dict[str, object]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"不是 JSON 对象：{path}")
    return value


def verify_manifest(project: Path) -> tuple[bool, list[str], int]:
    manifest = project / "SHA256SUMS.txt"
    errors: list[str] = []
    count = 0
    for number, line in enumerate(manifest.read_text(encoding="utf-8").splitlines(), 1):
        digest, separator, relative = line.partition("  ")
        if not separator or len(digest) != 64 or not relative:
            errors.append(f"第 {number} 行格式无效")
            continue
        target = (project / relative).resolve()
        try:
            target.relative_to(project)
        except ValueError:
            errors.append(f"路径越界：{relative}")
            continue
        if not target.is_file():
            errors.append(f"文件缺失：{relative}")
            continue
        actual = hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != digest.lower():
            errors.append(f"摘要不匹配：{relative}")
        count += 1
    return not errors, errors, count


def write_report(summary: dict[str, object], destination: Path) -> None:
    def rows(section: str) -> str:
        return "".join(
            "<tr>"
            f"<td>{html.escape(label)}</td>"
            f"<td class='{'ok' if passed else 'bad'}'>{'通过' if passed else '未通过'}</td>"
            f"<td>{html.escape(str(detail))}</td></tr>"
            for label, item in summary[section].items()
            for passed, detail in [(bool(item["passed"]), item["detail"])]
        )

    destination.write_text(f"""<!doctype html><html lang='zh-CN'><meta charset='utf-8'>
<title>TraceChain-Agent proj32 比赛就绪门禁</title><style>
:root{{--bg:#050b13;--panel:#0a2030;--line:#1d506b;--cyan:#47f2ce;--red:#ff6b80;--gold:#ffc56d}}
*{{box-sizing:border-box}}body{{margin:0;background:radial-gradient(circle at 12% 0,#16435d,transparent 38%),var(--bg);color:#eaffff;font:15px/1.6 system-ui,"Microsoft YaHei"}}main{{max-width:1120px;margin:auto;padding:46px 24px}}h1{{font-size:40px;margin:.2em 0}}.eyebrow{{color:var(--cyan);letter-spacing:.18em}}.status{{display:inline-block;padding:9px 14px;border:1px solid var(--line);border-radius:999px;color:var(--gold)}}.grid{{display:grid;grid-template-columns:1fr 1fr;gap:18px;margin-top:28px}}section,table{{background:linear-gradient(145deg,#0e2a3be8,#071620ee);border:1px solid var(--line);border-radius:16px;box-shadow:0 22px 70px #0007}}section{{padding:20px}}table{{width:100%;border-collapse:collapse;overflow:hidden}}th,td{{padding:11px 13px;border-bottom:1px solid #173c51;text-align:left;vertical-align:top}}th{{color:#8db1c1}}.ok{{color:var(--cyan)}}.bad{{color:var(--red)}}@media(max-width:760px){{h1{{font-size:30px}}.grid{{grid-template-columns:1fr}}}}
</style><main><p class='eyebrow'>TRACECHAIN-AGENT / PROJ32 RELEASE GATE</p><h1>多智能体异常监测比赛就绪门禁</h1>
<p class='status'>{html.escape(str(summary['status']))}</p><p>技术证据与正式提交材料分开核验；缺少赛题编号、许可证、PPT 或视频不会被伪装成完全就绪。</p>
<div class='grid'><section><h2>技术证据</h2><table><thead><tr><th>门槛</th><th>状态</th><th>证据</th></tr></thead><tbody>{rows('technical_checks')}</tbody></table></section>
<section><h2>正式提交</h2><table><thead><tr><th>门槛</th><th>状态</th><th>说明</th></tr></thead><tbody>{rows('formal_checks')}</tbody></table></section></div>
<p>生成时间：{html.escape(str(summary['created_utc']))}</p></main></html>""", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("runs/competition-readiness"))
    parser.add_argument("--official-problem-id", default="")
    parser.add_argument("--license-file", type=Path, default=Path("LICENSE"))
    parser.add_argument("--deck", type=Path)
    parser.add_argument("--video", type=Path)
    parser.add_argument("--require-formal", action="store_true")
    parser.add_argument("--refresh-derived", action="store_true", help="仅覆盖现有 summary.json/report.html 派生门禁")
    args = parser.parse_args()
    project = PROJECT
    output = args.out.resolve()
    if output.exists() and any(output.iterdir()):
        existing = {path.name for path in output.iterdir()}
        if not args.refresh_derived or not existing <= {"summary.json", "report.html"}:
            print(f"比赛门禁拒绝复用非空证据目录：{output}", file=sys.stderr)
            return 2
    output.mkdir(parents=True, exist_ok=True)
    try:
        guard = load_object(project / "runs" / "guardrail-final" / "summary.json")
        concurrency = load_object(project / "runs" / "guardrail-concurrency-final" / "summary.json")
        budget = load_object(project / "runs" / "collector-budget-final" / "summary.json")
        prototype = load_object(project / "prototype" / "verified_results.json")
        index_model = load_object(project / "runs" / "kernel-index-model-final" / "summary.json")
        latest_task_file = project / "webapp" / "data" / "last_guardrail_task.txt"
        latest_task_id = latest_task_file.read_text(encoding="utf-8-sig").strip()
        if not latest_task_id or any(character not in "0123456789abcdef" for character in latest_task_id.lower()):
            raise ValueError("last_guardrail_task.txt 不含有效任务编号")
        online = load_object(project / "runs" / "online-tasks" / latest_task_id / "summary.json")
        wsl_selection = load_object(project / "runs" / "wsl-runtime-selection-final" / "summary.json")
        agent_acceptance = load_object(project / "runs" / "agent-proj32-validation-final" / "summary.json")
        semantic_bridge = load_object(project / "runs" / "agent-semantic-bridge-final" / "summary.json")
        agent_comparison = load_object(project / "runs" / "agent-detector-comparison-final" / "comparison.json")
        agent_overhead = load_object(project / "runs" / "agent-ebpf-overhead-final" / "summary.json")
        agent_equivalence = load_object(project / "runs" / "agent-ebpf-equivalence-final" / "summary.json")
        tls_uprobe = load_object(project / "runs" / "tls-uprobe-validation-final" / "summary.json")
        atomic_candidates = sorted(
            (project / "runs" / "agent-atomic-preexec-final").glob("run-agent-atomic-*/atomic-monitor.json")
        )
        if len(atomic_candidates) != 1:
            raise ValueError(f"原子启动证据数量必须为 1，实际为 {len(atomic_candidates)}")
        atomic_preexec = load_object(atomic_candidates[0])
        atomic_acceptance = load_object(
            project / "runs" / "agent-atomic-acceptance-final" / "summary.json"
        )
        manifest_ok, manifest_errors, manifest_count = verify_manifest(project)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"比赛门禁读取证据失败：{exc}", file=sys.stderr)
        return 2

    guard_ok = (
        guard.get("status") == "PASS"
        and (guard.get("audit") or {}).get("decision") == "VIOLATION"
        and (guard.get("enforce") or {}).get("decision") == "PASS"
        and guard.get("fail_closed") is True
    )
    concurrency_ok = (
        concurrency.get("status") == "PASS"
        and concurrency.get("run_count") == 2 * (int(concurrency.get("repeat_per_scenario") or 0) + 1)
        and concurrency.get("enforce_exposure_count") == 0
        and all(bool(value) for value in (concurrency.get("checks") or {}).values())
    )
    budget_metrics = budget.get("metrics") or {}
    budget_ok = (
        budget.get("status") == "PASS"
        and budget_metrics.get("syscall_count") == len(FD_STATE_SYSCALLS)
        and budget_metrics.get("semantic_equivalence_rate") == 100
    )
    prototype_ok = prototype.get("passed") == prototype.get("total") and int(prototype.get("total") or 0) >= 96
    wsl_selection_checks = (
        wsl_selection.get("checks") if isinstance(wsl_selection.get("checks"), dict) else {}
    )
    wsl_selection_ok = (
        wsl_selection.get("schema_version") == "tracechain-wsl-runtime-selection-1.0"
        and wsl_selection.get("status") == "PASS"
        and len(wsl_selection_checks) >= 8
        and all(value is True for value in wsl_selection_checks.values())
        and bool(wsl_selection.get("selected_distribution"))
    )
    online_ok = (
        online.get("status") == "PASS"
        and online.get("enforce_exposure_count") == 0
        and wsl_selection_ok
    )
    model_metrics = index_model.get("metrics") if isinstance(index_model.get("metrics"), dict) else {}
    model_scenarios = index_model.get("explicit_scenarios") if isinstance(index_model.get("explicit_scenarios"), dict) else {}
    index_model_ok = (
        index_model.get("status") == "PASS"
        and int(model_metrics.get("operations") or 0) >= 100000
        and int(model_metrics.get("exec_checks") or 0) >= 10000
        and model_metrics.get("false_negatives") == 0
        and model_metrics.get("false_positives") == 0
        and model_metrics.get("index_oracle_mismatches") == 0
        and len(model_scenarios) >= 5
        and all(value is True for value in model_scenarios.values())
    )
    agent_runs = agent_acceptance.get("runs") if isinstance(agent_acceptance.get("runs"), list) else []
    agent_acceptance_ok = (
        agent_acceptance.get("status") == "PASS"
        and len(agent_runs) >= 2
        and all(run.get("passed") is True for run in agent_runs if isinstance(run, dict))
        and any(run.get("case") == "normal" and run.get("decision") == "PASS" for run in agent_runs if isinstance(run, dict))
        and any(run.get("case") == "all" and run.get("decision") == "VIOLATION" for run in agent_runs if isinstance(run, dict))
    )
    semantic_bridge_checks = (
        semantic_bridge.get("checks") if isinstance(semantic_bridge.get("checks"), dict) else {}
    )
    semantic_bridge_ok = (
        semantic_bridge.get("schema_version") == "tracechain-agent-semantic-bridge-acceptance-1.0"
        and semantic_bridge.get("status") == "PASS"
        and len(semantic_bridge_checks) >= 9
        and all(value is True for value in semantic_bridge_checks.values())
        and (semantic_bridge.get("metrics") or {}).get("imported_events") == 4
    )
    comparison_metrics = agent_comparison.get("metrics") if isinstance(agent_comparison.get("metrics"), dict) else {}
    tracechain_metrics = comparison_metrics.get("TraceChain-Agent") if isinstance(comparison_metrics.get("TraceChain-Agent"), dict) else {}
    agent_comparison_ok = (
        int(agent_comparison.get("sample_count") or 0) >= 8
        and agent_comparison.get("coverage_rate") == 1.0
        and tracechain_metrics.get("accuracy") == 1.0
        and tracechain_metrics.get("false_positive_rate") == 0.0
        and tracechain_metrics.get("false_negative_rate") == 0.0
    )
    overhead_metrics = agent_overhead.get("metrics") if isinstance(agent_overhead.get("metrics"), dict) else {}
    agent_ebpf_performance_ok = (
        agent_overhead.get("status") == "PASS"
        and float(overhead_metrics.get("median_overhead_percent") or 100.0) <= 5.0
        and int(overhead_metrics.get("lost_events") or 0) == 0
    )
    equivalence_metrics = (
        agent_equivalence.get("metrics")
        if isinstance(agent_equivalence.get("metrics"), dict) else {}
    )
    equivalence_comparisons = (
        agent_equivalence.get("comparisons")
        if isinstance(agent_equivalence.get("comparisons"), list) else []
    )
    agent_ebpf_equivalence_ok = (
        agent_equivalence.get("schema_version") == "tracechain-agent-ebpf-equivalence-1.0"
        and agent_equivalence.get("status") == "PASS"
        and agent_equivalence.get("workloads_executed") is True
        and int(equivalence_metrics.get("case_count") or 0) >= 2
        and float(equivalence_metrics.get("semantic_equivalence_rate") or 0.0) == 100.0
        and int(equivalence_metrics.get("ebpf_lost_events") or 0) == 0
        and len(equivalence_comparisons) >= 2
        and all(
            isinstance(item, dict) and item.get("passed") is True
            for item in equivalence_comparisons
        )
    )
    tls_runtime = tls_uprobe.get("runtime") if isinstance(tls_uprobe.get("runtime"), dict) else {}
    tls_uprobe_ok = tls_uprobe.get("status") == "PASS" and tls_runtime.get("passed") is True
    atomic_preexec_ok = (
        atomic_preexec.get("schema_version") == "tracechain-agent-atomic-monitor-1.0"
        and atomic_preexec.get("state") == "BLOCKED_PRE_EXEC"
        and atomic_preexec.get("target_released") is False
        and atomic_preexec.get("complete") is False
        and atomic_preexec.get("exit_code") == 3
        and bool(atomic_preexec.get("blockers"))
    )
    atomic_acceptance_checks = (
        atomic_acceptance.get("checks")
        if isinstance(atomic_acceptance.get("checks"), dict) else {}
    )
    atomic_acceptance_monitor = (
        atomic_acceptance.get("monitor")
        if isinstance(atomic_acceptance.get("monitor"), dict) else {}
    )
    atomic_acceptance_ok = (
        atomic_acceptance.get("schema_version") == "tracechain-agent-atomic-acceptance-1.0"
        and atomic_acceptance.get("status") == "PASS"
        and len(atomic_acceptance_checks) >= 14
        and all(value is True for value in atomic_acceptance_checks.values())
        and atomic_acceptance_monitor.get("state") == "COMPLETED"
        and atomic_acceptance_monitor.get("complete") is True
        and atomic_acceptance_monitor.get("target_released") is True
        and atomic_acceptance_monitor.get("semantic_required_satisfied") is True
        and atomic_acceptance_monitor.get("analysis_coverage_complete") is True
    )
    disclosure = project / "docs" / "OPEN_SOURCE_AND_AI_DISCLOSURE.md"
    ai_record = project / "docs" / "AI_INTERACTION_RECORD.md"
    technical_checks = {
        "proj32 多智能体跨层验收": {
            "passed": agent_acceptance_ok and semantic_bridge_ok,
            "detail": (
                f"{len(agent_runs)} 组内置真实 Linux 运行；正常 PASS，综合异常 VIOLATION；"
                f"第三方 JSONL 语义桥={semantic_bridge.get('status')}，"
                "Prompt/Tool/exec 因果链与隐私契约联合核验"
            ),
        },
        "proj32 检测准确率与覆盖": {
            "passed": agent_comparison_ok,
            "detail": (
                f"{agent_comparison.get('sample_count')} 场景，覆盖率 {agent_comparison.get('coverage_rate')}，"
                f"准确率 {tracechain_metrics.get('accuracy')}，FPR {tracechain_metrics.get('false_positive_rate')}，FNR {tracechain_metrics.get('false_negative_rate')}"
            ),
        },
        "proj32 eBPF 运行与 ≤5% 开销": {
            "passed": agent_ebpf_performance_ok,
            "detail": (
                f"状态 {agent_overhead.get('status')}；中位开销 {overhead_metrics.get('median_overhead_percent', '无运行数据')}%；"
                f"丢失 {overhead_metrics.get('lost_events', '未知')}；{'；'.join(str(item) for item in (agent_overhead.get('blockers') or [])[:2])}"
            ),
        },
        "eBPF/strace 多智能体语义等价": {
            "passed": agent_ebpf_equivalence_ok,
            "detail": (
                f"状态 {agent_equivalence.get('status')}；"
                f"工作负载已执行={agent_equivalence.get('workloads_executed')}；"
                f"等价场景 {equivalence_metrics.get('equivalent_cases', 0)}/"
                f"{equivalence_metrics.get('case_count', 0)}；"
                f"eBPF 丢失 {equivalence_metrics.get('ebpf_lost_events', '未知')}"
            ),
        },
        "OpenSSL uprobe 明文跨层关联": {
            "passed": tls_uprobe_ok,
            "detail": (
                f"状态 {tls_uprobe.get('status')}；本地 TLS 功能负载="
                f"{(tls_uprobe.get('workload_smoke') or {}).get('passed')}；"
                "必须真实加载并同时识别 Prompt/Response 才通过"
            ),
        },
        "双探针原子启动失败闭锁": {
            "passed": atomic_preexec_ok,
            "detail": (
                f"状态 {atomic_preexec.get('state')}；目标已释放={atomic_preexec.get('target_released')}；"
                "该项只验证预执行失败闭锁，不替代特权 Linux 成功释放"
            ),
        },
        "双探针原子端到端运行": {
            "passed": atomic_acceptance_ok,
            "detail": (
                f"状态 {atomic_acceptance.get('status')}；"
                f"检查 {sum(1 for value in atomic_acceptance_checks.values() if value is True)}/"
                f"{len(atomic_acceptance_checks)}；"
                f"目标已释放={atomic_acceptance_monitor.get('target_released')}；"
                "必须在特权 Linux 同时证明系统调用/TLS 探针、Prompt/Response、零丢失与功能保持"
            ),
        },
        "GuardRail 双轨与失败闭锁": {"passed": guard_ok, "detail": "audit=VIOLATION，enforce=PASS，严格故障拒绝"},
        "多线程/CLONE_FILES 内核快照": {"passed": concurrency_ok, "detail": f"{concurrency.get('run_count')} 次运行，执行轨逃逸 {concurrency.get('enforce_exposure_count')}"},
        "TraceBudget 语义等价": {"passed": budget_ok, "detail": f"{budget_metrics.get('syscall_count')} 类调用，等价率 {budget_metrics.get('semantic_equivalence_rate')}%"},
        "无害原型独立真值": {"passed": prototype_ok, "detail": f"{prototype.get('passed')}/{prototype.get('total')}"},
        "内核索引模型差分检验": {
            "passed": index_model_ok,
            "detail": (
                f"用户态模型{model_metrics.get('operations')}步、exec对照{model_metrics.get('exec_checks')}次、"
                f"假阴性{model_metrics.get('false_negatives')}；不替代BPF运行验收"
            ),
        },
        "Web 白名单并发任务": {
            "passed": online_ok,
            "detail": (
                f"任务 {latest_task_id}，真实 WSL、SQLite 回填和在线/复盘证据；"
                f"多发行版能力选择={wsl_selection.get('selected_distribution')}，"
                f"候选 {len(wsl_selection.get('candidates') or [])} 个"
            ),
        },
        "源码与文档 SHA-256": {"passed": manifest_ok, "detail": f"{manifest_count} 项；{'；'.join(manifest_errors[:3]) if manifest_errors else '全部一致'}"},
        "开源与 AI 披露": {"passed": disclosure.is_file(), "detail": str(disclosure.relative_to(project))},
        "AI 交互记录索引": {"passed": ai_record.is_file(), "detail": str(ai_record.relative_to(project))},
    }
    license_path = (project / args.license_file).resolve() if not args.license_file.is_absolute() else args.license_file.resolve()
    formal_checks = {
        "官方赛题编号": {"passed": bool(args.official_problem_id.strip()), "detail": args.official_problem_id.strip() or "待参赛团队选择"},
        "项目许可证": {"passed": license_path.is_file(), "detail": str(license_path) if license_path.is_file() else "待权利人选择并加入 LICENSE"},
        "答辩 PPT": {"passed": bool(args.deck and args.deck.is_file()), "detail": str(args.deck) if args.deck else "待制作"},
        "演示视频": {"passed": bool(args.video and args.video.is_file()), "detail": str(args.video) if args.video else "待制作"},
        "可审计版本历史": {"passed": (project / ".git").is_dir(), "detail": "存在 Git 历史" if (project / ".git").is_dir() else "当前资料包不是 Git 仓库，不能补造历史提交"},
    }
    technical_pass = all(bool(item["passed"]) for item in technical_checks.values())
    formal_pass = all(bool(item["passed"]) for item in formal_checks.values())
    status = "READY" if technical_pass and formal_pass else "TECHNICAL_PASS_FORMAL_BLOCKED" if technical_pass else "FAIL"
    summary = {
        "schema_version": "competition-readiness-2.0-proj32",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "status": status,
        "technical_pass": technical_pass,
        "formal_pass": formal_pass,
        "technical_checks": technical_checks,
        "formal_checks": formal_checks,
    }
    (output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    write_report(summary, output / "report.html")
    print(f"比赛技术门禁={'PASS' if technical_pass else 'FAIL'}；正式提交={'READY' if formal_pass else 'BLOCKED'}")
    print(f"状态={status}；报告={output / 'report.html'}")
    if not technical_pass:
        return 1
    if args.require_formal and not formal_pass:
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
