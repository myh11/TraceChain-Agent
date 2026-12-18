from __future__ import annotations

from dataclasses import dataclass, field


MAX_CAUSAL_EVIDENCE = 12

# TraceBudget、离线分析与增量状态机共享同一份语义采集契约。
FD_TABLE_MUTATING_SYSCALLS = (
    "open", "openat", "openat2", "dup", "dup2", "dup3", "fcntl", "ioctl",
    "close", "close_range", "sendmsg", "recvmsg", "unshare", "execve", "execveat",
)
FD_STATE_SYSCALLS = (
    *FD_TABLE_MUTATING_SYSCALLS[:13], "fork", "vfork", "clone", "clone3",
    *FD_TABLE_MUTATING_SYSCALLS[13:],
)


@dataclass(frozen=True)
class RawRef:
    file: str
    line: int


@dataclass
class Event:
    event_id: str
    pid: int
    seq: int
    syscall: str
    args: str
    ok: bool
    value: int | None
    raw: str
    ref: RawRef
    timestamp: float | None = None


@dataclass
class Slot:
    open_id: str
    cloexec: bool
    evidence: list[str] = field(default_factory=list)
    omitted_evidence_count: int = 0
    exposure_reason: str | None = None

    def __post_init__(self) -> None:
        if len(self.evidence) > MAX_CAUSAL_EVIDENCE:
            omitted = len(self.evidence) - MAX_CAUSAL_EVIDENCE
            self.evidence = [self.evidence[0], *self.evidence[-(MAX_CAUSAL_EVIDENCE - 1):]]
            self.omitted_evidence_count += omitted

    def append_evidence(self, event_id: str) -> None:
        """保留起源和最近事件，旧的中间状态只累计数量。"""
        if len(self.evidence) < MAX_CAUSAL_EVIDENCE:
            self.evidence.append(event_id)
            return
        self.evidence = [self.evidence[0], *self.evidence[-(MAX_CAUSAL_EVIDENCE - 2):], event_id]
        self.omitted_evidence_count += 1

    def derive(self, event_id: str | None, cloexec: bool, exposure_reason: str | None) -> "Slot":
        derived = Slot(
            self.open_id, cloexec, list(self.evidence),
            self.omitted_evidence_count, exposure_reason,
        )
        if event_id:
            derived.append_evidence(event_id)
        return derived

    def proof_fields(self, terminal_event_id: str) -> dict[str, object]:
        return {
            "evidence_ids": [*self.evidence, terminal_event_id],
            "evidence_omitted_count": self.omitted_evidence_count,
            "evidence_compacted": self.omitted_evidence_count > 0,
        }


@dataclass
class ProcessState:
    pid: int
    image: int = 0
    fds: dict[int, Slot] = field(default_factory=dict)

    def fork_copy(self, child_pid: int, event_id: str | None = None) -> "ProcessState":
        return ProcessState(child_pid, self.image, {
            fd: slot.derive(event_id, slot.cloexec, slot.exposure_reason)
            for fd, slot in self.fds.items()
        })
