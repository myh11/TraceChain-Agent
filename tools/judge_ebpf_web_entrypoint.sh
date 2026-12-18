#!/bin/sh
set -eu
test -d /source || { echo '缺少只读项目源目录' >&2; exit 2; }
mkdir -p /workspace /sys/fs/bpf /sys/kernel/tracing
(cd /source && tar --exclude='./runs' --exclude='./webapp/data' -cf - .) | (cd /workspace && tar -xf -)
make -B -C /workspace/ebpf all
if [ "$(findmnt -n -o FSTYPE --target /sys/fs/bpf 2>/dev/null || true)" != 'bpf' ]; then
    mount -t bpf bpf /sys/fs/bpf
fi
if [ "$(findmnt -n -o FSTYPE --target /sys/kernel/tracing 2>/dev/null || true)" != 'tracefs' ]; then
    mount -t tracefs tracefs /sys/kernel/tracing
fi
test "$(findmnt -n -o FSTYPE --target /sys/fs/bpf)" = 'bpf'
export PYTHONPATH=/workspace
export TRACECHAIN_AGENT_BACKEND=ebpf
cd /workspace
exec python3 -m webapp.server --host 0.0.0.0 --port 8765
