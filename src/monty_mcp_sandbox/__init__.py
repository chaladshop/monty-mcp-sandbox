"""monty-mcp-sandbox — Fail-closed AST & capability sandbox + stdio MCP server."""
from __future__ import annotations

__version__ = "1.0.0"

from .auditor import audit_code, audit_file, to_sarif
from .policy import SandboxPolicy, check_policy, scaffold_policy
from .rules import RULES, explain_rule
from .runner import run_selftest, safe_eval

__all__ = [
    "__version__",
    "RULES",
    "SandboxPolicy",
    "audit_code",
    "audit_file",
    "check_policy",
    "explain_rule",
    "run_selftest",
    "safe_eval",
    "scaffold_policy",
    "to_sarif",
]
