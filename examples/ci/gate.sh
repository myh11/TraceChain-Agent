#!/usr/bin/env bash
set -euo pipefail

# 在调用本脚本前先用 tracechain-fd run 生成真实运行目录，并设置：
# TRACECHAIN_RUN=/absolute/path/to/run-project-...
# 可选：TRACECHAIN_BASELINE=/absolute/path/to/approved-baseline-run
run_dir=${TRACECHAIN_RUN:?必须设置 TRACECHAIN_RUN}
output_dir=${TRACECHAIN_GATE_OUT:-tracechain-gate}

arguments=("$run_dir" --out "$output_dir")
if [[ -n "${TRACECHAIN_BASELINE:-}" ]]; then
  arguments+=(--baseline "$TRACECHAIN_BASELINE")
fi

set +e
python3 -m tracechain_fd gate "${arguments[@]}"
gate_code=$?
set -e

echo "TraceChain-FD gate exit code: $gate_code"
echo "JSON: $output_dir/gate.json"
echo "SARIF: $output_dir/tracechain-fd.sarif"
exit "$gate_code"
