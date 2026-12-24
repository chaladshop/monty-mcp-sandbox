---
name: monty-mcp-sandbox
description: Use when auditing or safely executing untrusted AI-generated Python or shell snippets, enforcing capability policies, or blocking sandbox escapes in CI.
---

# monty-mcp-sandbox

Local-first, zero-dependency MIT CLI, deterministic isolated safe-eval runner, and 5-tool stdio MCP server that audits and executes untrusted AI-generated code fail-closed (`MS001`–`MS010`).

## When to Trigger
- Auditing agent-generated Python or shell code for dangerous imports, dynamic `eval`/`exec`, dunder escapes, path traversal, network egress, resource bombs, or secret env reads (`MS001`–`MS010`).
- Running untrusted LLM calculation or data-transform Python snippets inside a zero-env subprocess with strict CPU, memory, output, and timeout limits.
- Validating or scaffolding fail-closed sandbox capability policies for CI gates and multi-agent tool servers.

## Workflows (5 stdio MCP Tools)
1. `sandbox_audit(code?, path?, language?, profile?, sarif?)` — Audit Python or shell code against rules `MS001`–`MS010` and emit JSON or SARIF 2.1.0.
2. `sandbox_eval(code, inputs?, profile?, timeout_s?, max_memory_mb?)` — Gate fail-closed via AST rules, then run safe Python inside an isolated zero-env subprocess with rlimits and timeout caps.
3. `sandbox_policy_check(policy_json?, policy_path?)` — Score a sandbox capability policy 0–100 for hardening issues (forbidden imports, unbounded timeouts, enabled shell/env flags).
4. `sandbox_explain(rule)` — Inspect any rule (`MS001`–`MS010`) or slug with threat context, remediation, and bad/good examples.
5. `sandbox_scaffold_policy(profile?, extra_imports?, timeout_s?, max_memory_mb?)` — Generate a hardened capability policy JSON (`strict`, `data_math`, `agent_calc`, `ci_audit`, `shell_readonly`). Strictly read-only over MCP.

## CLI Quick Reference

```bash
PYTHONPATH=src python3 -m monty_mcp_sandbox.cli self-test
PYTHONPATH=src python3 -m monty_mcp_sandbox.cli audit examples/good_analytics.py --json
PYTHONPATH=src python3 -m monty_mcp_sandbox.cli audit examples/bad_escape.py --sarif
PYTHONPATH=src python3 -m monty_mcp_sandbox.cli eval --code "sum(x * x for x in range(10))" --json
PYTHONPATH=src python3 -m monty_mcp_sandbox.cli scaffold-policy --profile strict
PYTHONPATH=src python3 -m monty_mcp_sandbox.cli explain MS003
PYTHONPATH=src python3 -m monty_mcp_sandbox.cli mcp
```

## Safety Rules
- Never weaken or disable `MS001` (dangerous imports), `MS002` (dynamic code exec), `MS003` (dunder escape), or `MS008` (secret env access) for untrusted snippets.
- Always keep `allow_shell=false`, `allow_env_read=false`, `allow_filesystem=false`, and `allow_network=false` for LLM-generated code execution.
- All checks and subprocess execution run locally with zero third-party packages and zero outbound network telemetry.
