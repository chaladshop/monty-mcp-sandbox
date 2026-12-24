# Changelog

## v1.0.0 — 2026-12-24
- Initial MIT release of `chaladshop-monty-mcp-sandbox` (`monty-mcp-sandbox` / `chaladshop-monty-mcp-sandbox`).
- 10 deterministic fail-closed AST & capability sandbox rules (`MS001`–`MS010`) covering Python and shell snippets with JSON and SARIF 2.1.0 output.
- Deterministic isolated subprocess safe-eval runner with empty environment, restricted builtins, guarded safe imports, `RLIMIT_CPU`, delta `RLIMIT_AS`, `RLIMIT_FSIZE=0`, bounded stdout, wall-clock timeout, and optional `pydantic-monty` backend hook.
- Zero-dependency 5-tool JSON-RPC 2.0 stdio MCP server (`sandbox_audit`, `sandbox_eval`, `sandbox_policy_check`, `sandbox_explain`, `sandbox_scaffold_policy`).
- Full Claude Code, Cursor, Grok, and Glama manifests plus Dockerfile, 26 unit + red-team tests, and PyPI OIDC publishing workflow.
