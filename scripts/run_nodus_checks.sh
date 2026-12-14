#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

export PYTHONPATH="${REPO_ROOT}"

PYTHON_BIN="python3"
if [[ -x "${REPO_ROOT}/.venv/bin/python" ]]; then
  PYTHON_BIN="${REPO_ROOT}/.venv/bin/python"
fi

echo "[1/3] Running pytest suite..."
"${PYTHON_BIN}" -m pytest -v

if [[ -f "${REPO_ROOT}/tests/manual_e2e_edge_cases.py" ]]; then
  echo "[2/3] Running end-to-end edge-case check..."
  "${PYTHON_BIN}" "${REPO_ROOT}/tests/manual_e2e_edge_cases.py"
fi

JSONL_OUT="/tmp/nodus_e2e_edge_cases.jsonl"
if [[ -f "${JSONL_OUT}" ]]; then
  echo "[3/3] Checking JSONL records in ${JSONL_OUT}..."
  "${PYTHON_BIN}" - <<'PY'
import json
from pathlib import Path

p = Path("/tmp/nodus_e2e_edge_cases.jsonl")
lines = [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
print("Total events:", len(lines))
for idx, ev in enumerate(lines, 1):
    print(
        f"  #{idx}: type={ev.get('event_type')} op={ev.get('operation_id')} "
        f"corr={ev.get('correlation_status')} decision={ev.get('policy_decision')} "
        f"os={ev.get('os_outcome')} mismatch={ev.get('policy_vs_os_mismatch')} "
        f"uncertain={ev.get('uncertainty_flag')}"
    )
PY
fi