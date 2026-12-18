"""BPF LSM 敏感 FD 增量索引的确定性参考模型与差分检验。"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from html import escape
import json
from pathlib import Path
import random
from typing import Iterable


@dataclass(frozen=True)
class FDEntry:
    resource_slot: int
    cloexec: bool = False


@dataclass
class ResourceCount:
    count: int
    witness_fd: int
    backup_fd: int = -1


@dataclass(frozen=True)
class IndexDecision:
    outcome: str
    path: str
    reason: str
    witness_fd: int | None
    oracle_fds: tuple[int, ...]
    enforce_blocked: bool


class KernelIndexModel:
    """镜像内核索引的安全语义；真实 FD 表始终作为独立扫描 oracle。"""

    def __init__(
        self, *, resource_limit: int = 64, fd_state_capacity: int = 65536,
        count_capacity: int = 65536, scan_limit: int = 256,
    ) -> None:
        if not 1 <= resource_limit <= 64:
            raise ValueError("resource_limit 必须位于 1..64")
        if fd_state_capacity <= 0 or count_capacity <= 0 or scan_limit <= 0:
            raise ValueError("容量和扫描上限必须为正数")
        self.resource_limit = resource_limit
        self.fd_state_capacity = fd_state_capacity
        self.count_capacity = count_capacity
        self.scan_limit = scan_limit
        self.fdtable_capacity = 64
        self.real_fds: dict[int, FDEntry] = {}
        self.fd_states: dict[int, FDEntry] = {}
        self.counts: dict[int, ResourceCount] = {}
        self.coverage_complete = True
        self.coverage_reason = "complete"
        self.stats: Counter[str] = Counter()

    def _grow_fdtable(self, fd: int) -> None:
        while fd >= self.fdtable_capacity:
            self.fdtable_capacity *= 2

    def _degrade(self, reason: str) -> None:
        self.coverage_complete = False
        self.coverage_reason = reason
        self.stats[f"coverage:{reason}"] += 1

    def _remove_indexed(self, fd: int) -> None:
        previous = self.fd_states.pop(fd, None)
        if previous is None:
            return
        self.stats["fd_state_deletes"] += 1
        if previous.cloexec:
            return
        count = self.counts.get(previous.resource_slot)
        if count is None:
            return
        if count.count <= 1:
            del self.counts[previous.resource_slot]
            self.stats["resource_count_deletes"] += 1
            return
        count.count -= 1
        if count.witness_fd == fd:
            count.witness_fd = count.backup_fd
            count.backup_fd = -1
        elif count.backup_fd == fd:
            count.backup_fd = -1
        if count.witness_fd < 0:
            self.stats["witness_fallbacks"] += 1
            self._degrade("witness_lost")

    def _sync_fd(self, fd: int) -> None:
        self._remove_indexed(fd)
        entry = self.real_fds.get(fd)
        if entry is None:
            return
        if len(self.fd_states) >= self.fd_state_capacity:
            self.stats["map_update_failures"] += 1
            self._degrade("map_pressure")
            return
        self.fd_states[fd] = entry
        self.stats["fd_state_updates"] += 1
        if entry.cloexec:
            return
        count = self.counts.get(entry.resource_slot)
        if count is None:
            if len(self.counts) >= self.count_capacity:
                self.stats["map_update_failures"] += 1
                self._degrade("map_pressure")
                return
            self.counts[entry.resource_slot] = ResourceCount(1, fd)
            self.stats["resource_count_creates"] += 1
            return
        count.count += 1
        if count.witness_fd < 0:
            count.witness_fd = fd
        elif count.witness_fd != fd and count.backup_fd < 0:
            count.backup_fd = fd

    def open_fd(self, fd: int, resource_slot: int, *, cloexec: bool = False) -> None:
        if fd < 0 or not 0 <= resource_slot < self.resource_limit:
            raise ValueError("FD或资源槽位无效")
        if fd in self.real_fds:
            raise ValueError("open_fd 只能使用空闲 FD")
        self._grow_fdtable(fd)
        self.real_fds[fd] = FDEntry(resource_slot, cloexec)
        self._sync_fd(fd)

    def receive_fd(self, fd: int, resource_slot: int, *, cloexec: bool = False) -> None:
        self.open_fd(fd, resource_slot, cloexec=cloexec)
        self.stats["scm_rights_receives"] += 1

    def dup_fd(self, source: int, destination: int, *, cloexec: bool = False) -> None:
        if source not in self.real_fds or destination < 0:
            raise ValueError("dup源不存在或目标FD无效")
        if source == destination:
            return
        self._grow_fdtable(destination)
        self.real_fds[destination] = FDEntry(self.real_fds[source].resource_slot, cloexec)
        self._sync_fd(destination)

    def close_fd(self, fd: int) -> None:
        self.real_fds.pop(fd, None)
        self._remove_indexed(fd)

    def set_cloexec(self, fd: int, enabled: bool) -> None:
        entry = self.real_fds.get(fd)
        if entry is None:
            raise ValueError("F_SETFD目标不存在")
        self.real_fds[fd] = FDEntry(entry.resource_slot, enabled)
        self._sync_fd(fd)

    def mark_gap(self, reason: str) -> None:
        if reason not in {"shared_files", "unmodeled_entry", "scm_truncated", "read_fault"}:
            raise ValueError("不支持的覆盖缺口")
        self._degrade(reason)

    def oracle_exposures(self, denied_slots: Iterable[int]) -> tuple[int, ...]:
        denied = set(denied_slots)
        return tuple(sorted(
            fd for fd, entry in self.real_fds.items()
            if not entry.cloexec and entry.resource_slot in denied
        ))

    def decide(self, denied_slots: Iterable[int]) -> IndexDecision:
        denied = set(denied_slots)
        if any(slot < 0 or slot >= self.resource_limit for slot in denied):
            raise ValueError("拒绝资源槽位越界")
        oracle = self.oracle_exposures(denied)
        if self.coverage_complete:
            for slot in sorted(denied):
                count = self.counts.get(slot)
                if count is None or count.count <= 0:
                    continue
                if count.witness_fd < 0:
                    self._degrade("witness_lost")
                    break
                return IndexDecision(
                    "VIOLATION", "incremental_index", "complete", count.witness_fd,
                    oracle, True,
                )
            else:
                return IndexDecision("PASS", "incremental_index", "complete", None, oracle, False)
        for fd in range(self.scan_limit):
            entry = self.real_fds.get(fd)
            if entry is not None and not entry.cloexec and entry.resource_slot in denied:
                return IndexDecision(
                    "VIOLATION", "bounded_scan", self.coverage_reason, fd, oracle, True,
                )
        if self.fdtable_capacity > self.scan_limit:
            return IndexDecision(
                "INCONCLUSIVE", "bounded_scan", "scan_limit", None, oracle, True,
            )
        return IndexDecision("PASS", "bounded_scan", self.coverage_reason, None, oracle, False)


def _explicit_scenarios() -> dict[str, bool]:
    witness = KernelIndexModel(resource_limit=2)
    witness.open_fd(3, 0)
    witness.dup_fd(3, 4)
    witness.dup_fd(3, 5)
    witness.close_fd(4)
    witness.close_fd(3)
    witness_decision = witness.decide({0})

    pressure = KernelIndexModel(resource_limit=2, fd_state_capacity=1)
    pressure.open_fd(3, 0)
    pressure.open_fd(4, 1)
    pressure_decision = pressure.decide({1})

    high_fd = KernelIndexModel(resource_limit=2, fd_state_capacity=1)
    high_fd.open_fd(3, 0)
    high_fd.open_fd(400, 1)
    high_decision = high_fd.decide({1})

    cloexec = KernelIndexModel(resource_limit=1)
    cloexec.open_fd(3, 0, cloexec=True)
    cloexec_decision = cloexec.decide({0})

    reuse = KernelIndexModel(resource_limit=2)
    reuse.open_fd(3, 0)
    reuse.close_fd(3)
    reuse.open_fd(3, 1)
    reuse_decision = reuse.decide({0})
    return {
        "witness丢失回退仍定位剩余别名": (
            witness_decision.outcome == "VIOLATION"
            and witness_decision.path == "bounded_scan"
            and witness_decision.reason == "witness_lost"
            and witness_decision.witness_fd == 5
        ),
        "map容量不足不产生假阴性": (
            pressure_decision.outcome == "VIOLATION"
            and pressure_decision.path == "bounded_scan"
            and pressure.stats["map_update_failures"] == 1
        ),
        "高编号FD超出扫描时失败闭锁": (
            high_decision.outcome == "INCONCLUSIVE" and high_decision.enforce_blocked
            and high_decision.oracle_fds == (400,)
        ),
        "CLOEXEC入口不计为暴露": cloexec_decision.outcome == "PASS",
        "FD复用不继承旧资源身份": reuse_decision.outcome == "PASS",
    }


def run_model_check(*, seeds: int = 64, steps_per_seed: int = 2000) -> dict[str, object]:
    if seeds <= 0 or steps_per_seed <= 0:
        raise ValueError("seeds和steps_per_seed必须为正数")
    metrics: Counter[str] = Counter()
    paths: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    runtime_stats: Counter[str] = Counter()
    trace_digest = sha256()

    def record_decision(model: KernelIndexModel, denied: set[int], seed: int, step: int) -> None:
        decision = model.decide(denied)
        oracle_violation = bool(decision.oracle_fds)
        metrics["exec_checks"] += 1
        metrics[f"decision:{decision.outcome}"] += 1
        paths[decision.path] += 1
        reasons[decision.reason] += 1
        if decision.outcome == "PASS" and oracle_violation:
            metrics["false_negatives"] += 1
        if decision.outcome == "VIOLATION" and not oracle_violation:
            metrics["false_positives"] += 1
        if decision.outcome == "INCONCLUSIVE" and oracle_violation:
            metrics["fail_closed_with_exposure"] += 1
        if decision.path == "incremental_index":
            expected = "VIOLATION" if oracle_violation else "PASS"
            if decision.outcome != expected:
                metrics["index_oracle_mismatches"] += 1
        trace_digest.update(
            f"D|{seed}|{step}|{decision.outcome}|{decision.path}|{decision.reason}|{decision.oracle_fds}\n".encode()
        )

    for seed in range(seeds):
        rng = random.Random(seed)
        pressure_mode = seed % 2 == 1
        model: KernelIndexModel | None = None
        denied: set[int] = set()

        def start_epoch() -> KernelIndexModel:
            nonlocal denied
            denied = set(rng.sample(range(8), rng.randint(1, 4)))
            return KernelIndexModel(
                resource_limit=8,
                fd_state_capacity=rng.choice((8, 12, 16)) if pressure_mode else 1024,
                count_capacity=rng.choice((3, 4, 6)) if pressure_mode else 128,
                scan_limit=256,
            )

        model = start_epoch()
        for step in range(steps_per_seed):
            if step and step % 250 == 0:
                record_decision(model, denied, seed, step)
                runtime_stats.update(model.stats)
                model = start_epoch()
            roll = rng.randrange(100)
            existing = tuple(model.real_fds)
            low_pool = range(3, 192)
            high_pool = range(256, 512)
            candidate_pool = high_pool if pressure_mode and rng.random() < 0.12 else low_pool
            free = [fd for fd in candidate_pool if fd not in model.real_fds]
            operation = "noop"
            if roll < 22 and free:
                fd = rng.choice(free)
                model.open_fd(fd, rng.randrange(8), cloexec=rng.random() < 0.18)
                operation = f"open:{fd}"
            elif roll < 45 and existing:
                source = rng.choice(existing)
                destination = rng.randrange(3, 512 if pressure_mode else 192)
                if destination != source:
                    model.dup_fd(source, destination, cloexec=rng.random() < 0.2)
                    operation = f"dup:{source}:{destination}"
            elif roll < 63 and existing:
                fd = rng.choice(existing)
                model.close_fd(fd)
                operation = f"close:{fd}"
            elif roll < 78 and existing:
                fd = rng.choice(existing)
                enabled = rng.random() < 0.5
                model.set_cloexec(fd, enabled)
                operation = f"cloexec:{fd}:{int(enabled)}"
            elif roll < 91 and free:
                fd = rng.choice(free)
                model.receive_fd(fd, rng.randrange(8), cloexec=rng.random() < 0.15)
                operation = f"scm:{fd}"
            elif pressure_mode:
                reason = rng.choice(("shared_files", "unmodeled_entry", "scm_truncated"))
                model.mark_gap(reason)
                operation = f"gap:{reason}"
            metrics["operations"] += 1
            trace_digest.update(f"O|{seed}|{step}|{operation}\n".encode())
            if step % 11 == 0:
                record_decision(model, denied, seed, step)
        record_decision(model, denied, seed, steps_per_seed)
        runtime_stats.update(model.stats)

    explicit = _explicit_scenarios()
    passed = (
        metrics["false_negatives"] == 0
        and metrics["false_positives"] == 0
        and metrics["index_oracle_mismatches"] == 0
        and all(explicit.values())
    )
    return {
        "schema_version": "kernel-index-model-check-1.0",
        "status": "PASS" if passed else "FAIL",
        "scope": "deterministic_userspace_model_not_kernel_runtime",
        "configuration": {
            "seeds": seeds, "steps_per_seed": steps_per_seed,
            "resource_count": 8, "scan_limit": 256,
            "nominal_fd_capacity": 1024, "pressure_fd_capacities": [8, 12, 16],
        },
        "metrics": {
            "operations": metrics["operations"], "exec_checks": metrics["exec_checks"],
            "false_negatives": metrics["false_negatives"],
            "false_positives": metrics["false_positives"],
            "index_oracle_mismatches": metrics["index_oracle_mismatches"],
            "fail_closed_with_exposure": metrics["fail_closed_with_exposure"],
            "decisions": {
                name: metrics[f"decision:{name}"] for name in ("PASS", "VIOLATION", "INCONCLUSIVE")
            },
            "decision_paths": dict(paths), "coverage_reasons": dict(reasons),
            "runtime_stats": dict(runtime_stats),
        },
        "explicit_scenarios": explicit,
        "deterministic_trace_sha256": trace_digest.hexdigest(),
        "limitations": [
            "该检验验证算法语义与失败闭锁，不执行BPF指令，也不替代内核验证器。",
            "调度、CO-RE字段兼容性和真实map并发行为仍须在启用BPF LSM的Linux中验收。",
        ],
    }


def write_model_report(summary: dict[str, object], destination: Path) -> None:
    metrics = summary["metrics"]
    explicit = summary["explicit_scenarios"]
    rows = "".join(
        f"<tr><td>{escape(str(name))}</td><td class='{'ok' if passed else 'bad'}'>{'通过' if passed else '失败'}</td></tr>"
        for name, passed in explicit.items()
    )
    cards = "".join(
        f"<article><span>{escape(label)}</span><strong>{escape(str(value))}</strong></article>"
        for label, value in (
            ("随机操作", metrics["operations"]), ("exec对照", metrics["exec_checks"]),
            ("假阴性", metrics["false_negatives"]), ("假阳性", metrics["false_positives"]),
            ("失败闭锁", metrics["fail_closed_with_exposure"]),
        )
    )
    destination.write_text(f"""<!doctype html><html lang='zh-CN'><meta charset='utf-8'>
<title>TraceChain-FD 内核索引模型检验</title><style>
:root{{--bg:#050a12;--panel:#0b2230;--line:#24556c;--cyan:#49efd1;--red:#ff7085}}
*{{box-sizing:border-box}}body{{margin:0;background:radial-gradient(circle at 15% 0,#174a62,transparent 38%),var(--bg);color:#ebfdff;font:15px/1.65 system-ui,"Microsoft YaHei"}}main{{max-width:1080px;margin:auto;padding:48px 24px}}h1{{font-size:40px;margin:.2em 0}}.eyebrow{{color:var(--cyan);letter-spacing:.18em}}.status{{display:inline-block;padding:7px 13px;border:1px solid currentColor;border-radius:99px;color:{'var(--cyan)' if summary['status']=='PASS' else 'var(--red)'}}}.grid{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin:26px 0}}article,section{{border:1px solid var(--line);border-radius:15px;background:linear-gradient(145deg,#0e2d3ee8,#071620ee)}}article{{padding:18px}}article span{{display:block;color:#8fb5c3}}article strong{{font-size:28px}}section{{padding:22px;margin-top:18px}}table{{width:100%;border-collapse:collapse}}td{{padding:10px;border-bottom:1px solid #173e50}}.ok{{color:var(--cyan)}}.bad{{color:var(--red)}}code{{color:#ffd078}}@media(max-width:760px){{.grid{{grid-template-columns:1fr 1fr}}h1{{font-size:31px}}}}
</style><main><p class='eyebrow'>TRACECHAIN-FD / DETERMINISTIC MODEL CHECK</p><h1>内核敏感FD索引差分检验</h1><p class='status'>{escape(str(summary['status']))}</p>
<div class='grid'>{cards}</div><section><h2>定向故障场景</h2><table>{rows}</table></section>
<section><h2>可复现摘要</h2><p>确定性轨迹摘要：<code>{escape(str(summary['deterministic_trace_sha256']))}</code></p><p>本报告使用用户态参考模型与穷举FD表oracle对照，不代表BPF已经加载或通过内核验证器。</p></section>
</main></html>""", encoding="utf-8")

