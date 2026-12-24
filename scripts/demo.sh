#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PYTHONPATH="${ROOT_DIR}/src"

echo "=== [0-5s] Clean analytics snippet passes audit & runs in isolated sandbox ==="
python3 -m monty_mcp_sandbox.cli audit "${ROOT_DIR}/examples/good_analytics.py"
python3 -m monty_mcp_sandbox.cli eval "${ROOT_DIR}/examples/good_analytics.py"

echo ""
echo "=== [5-15s] Adversarial Python escape snippet blocked fail-closed (exit code 1) ==="
set +e
python3 -m monty_mcp_sandbox.cli audit "${ROOT_DIR}/examples/bad_escape.py"
RC_PY=$?
set -e
echo "Exit code (Python): ${RC_PY}"
if [ "${RC_PY}" -ne 1 ]; then
  echo "ERROR: Expected exit code 1 for bad_escape.py"
  exit 2
fi

echo ""
echo "=== [15-22s] Adversarial shell snippet blocked fail-closed (exit code 1) ==="
set +e
python3 -m monty_mcp_sandbox.cli audit "${ROOT_DIR}/examples/bad_shell.sh" --language shell
RC_SH=$?
set -e
echo "Exit code (Shell): ${RC_SH}"
if [ "${RC_SH}" -ne 1 ]; then
  echo "ERROR: Expected exit code 1 for bad_shell.sh"
  exit 2
fi

echo ""
echo "=== [22-30s] Explain MS003 remediation & verify hardened strict policy ==="
python3 -m monty_mcp_sandbox.cli explain MS003
python3 -m monty_mcp_sandbox.cli scaffold-policy --profile strict > /tmp/monty_demo_policy.json
python3 -m monty_mcp_sandbox.cli policy-check /tmp/monty_demo_policy.json
rm -f /tmp/monty_demo_policy.json
