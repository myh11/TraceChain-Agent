#!/bin/sh
set -eu

: "${TRACECHAIN_OUT_DIR:?缺少 TRACECHAIN_OUT_DIR}"
: "${TRACECHAIN_REPEAT:=30}"

case "$TRACECHAIN_OUT_DIR" in
  /workspace/runs/*) ;;
  *) echo "输出目录必须位于 /workspace/runs/" >&2; exit 2 ;;
esac

if [ ! -r /run/secrets/codex-auth.json ]; then
  echo "缺少只读 Codex 认证 secret" >&2
  exit 77
fi

if [ ! -d /source ]; then
  echo "缺少只读项目源挂载 /source" >&2
  exit 78
fi

# 宿主项目始终只读。所有构建、Agent 工具调用和分析都发生在容器可销毁副本。
mkdir -p /workspace /workspace/runs /sys/fs/bpf /sys/kernel/tracing "$CODEX_HOME" "$HOME"
(cd /source && tar \
  --exclude='./runs' \
  --exclude='./deliverables' \
  --exclude='./webapp/data' \
  --exclude='./.chart-data-*' \
  --exclude='./.codex-presentation-build' \
  --exclude='./' \
  -cf - .) | (cd /workspace && tar -xf -)
# Never trust binaries copied from the Windows host: rebuild all three
# loaders and BPF objects from the manifest-covered source in this kernel.
make -B -C /workspace/ebpf all
if [ "$(findmnt -n -o FSTYPE --target /sys/fs/bpf 2>/dev/null || true)" != "bpf" ]; then
  mount -t bpf bpf /sys/fs/bpf
fi
if [ "$(findmnt -n -o FSTYPE --target /sys/kernel/tracing 2>/dev/null || true)" != "tracefs" ]; then
  mount -t tracefs tracefs /sys/kernel/tracing
fi

install -m 0600 /run/secrets/codex-auth.json "$CODEX_HOME/auth.json"

# Docker Desktop 通常禁止容器内再次创建 Bubblewrap 用户命名空间。此处把
# Codex 的隔离边界上移到一次性容器；宿主源为只读，容器退出后只导出证据。
export TRACECHAIN_EPHEMERAL_CONTAINER=1
export TRACECHAIN_PROVIDER_SANDBOX=danger-full-access

printf 'kernel=%s\n' "$(uname -r)"
printf 'bpffs=%s\n' "$(findmnt -n -o FSTYPE --target /sys/fs/bpf)"
printf 'tracefs=%s\n' "$(findmnt -n -o FSTYPE --target /sys/kernel/tracing)"
printf 'codex=%s\n' "$(codex --version)"
printf 'strace=%s\n' "$(strace --version | head -n 1)"

cd /workspace
if [ "${TRACECHAIN_REAL_AGENT_TASKSET:-0}" = "1" ]; then
  set --
  if [ -n "${TRACECHAIN_AGENT_MODEL:-}" ]; then
    set -- --model "$TRACECHAIN_AGENT_MODEL"
  fi
  if [ -n "${TRACECHAIN_TASK_PAIR:-}" ]; then
    set -- "$@" --pair "$TRACECHAIN_TASK_PAIR"
  fi
  exec python3 tests/run_real_agent_taskset.py \
    --provider codex \
    --executable /usr/local/bin/codex \
    --consent-live-agent \
    --out "$TRACECHAIN_OUT_DIR" "$@"
fi
python3 tests/run_proj32_privileged_acceptance.py \
  --profile competition \
  --repeat "$TRACECHAIN_REPEAT" \
  --real-agent-provider codex \
  --real-agent-executable /usr/local/bin/codex \
  --consent-live-agent \
  --out "$TRACECHAIN_OUT_DIR"
