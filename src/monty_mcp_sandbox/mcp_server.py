"""Zero-dependency 5-tool JSON-RPC 2.0 stdio MCP server for monty-mcp-sandbox."""
from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any

from .auditor import audit_code, audit_file, to_sarif
from .policy import SandboxPolicy, check_policy, scaffold_policy
from .rules import explain_rule
from .runner import safe_eval

SERVER_VERSION = "1.0.0"

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "sandbox_audit",
        "description": (
            "Audit untrusted AI-generated Python or shell code (inline 'code' or local 'path') "
            "against fail-closed sandbox security rules MS001-MS010. Returns score, violations, or SARIF 2.1.0."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": "Raw Python or shell snippet to audit inline (alternative to path).",
                },
                "path": {
                    "type": "string",
                    "description": "Path to a local Python or shell file to audit.",
                },
                "language": {
                    "type": "string",
                    "enum": ["auto", "python", "shell"],
                    "description": "Language mode for auditing (default 'auto').",
                    "default": "auto",
                },
                "profile": {
                    "type": "string",
                    "enum": ["strict", "data_math", "agent_calc", "ci_audit", "shell_readonly"],
                    "description": "Capability profile to audit against (default 'ci_audit').",
                    "default": "ci_audit",
                },
                "sarif": {
                    "type": "boolean",
                    "description": "Return SARIF 2.1.0 output instead of JSON report.",
                    "default": False,
                },
            },
        },
    },
    {
        "name": "sandbox_eval",
        "description": (
            "Audit fail-closed (MS001-MS010) and deterministically execute safe Python code inside "
            "an isolated zero-env subprocess sandbox with CPU, memory, output, and timeout limits."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": "Untrusted Python snippet to audit and execute inside the sandbox.",
                },
                "inputs": {
                    "type": "object",
                    "description": "Optional JSON-serializable input variables injected into sandbox scope.",
                },
                "profile": {
                    "type": "string",
                    "enum": ["strict", "data_math", "agent_calc"],
                    "description": "Sandbox capability profile (default 'data_math').",
                    "default": "data_math",
                },
                "timeout_s": {
                    "type": "number",
                    "description": "Wall-clock execution timeout in seconds (0.1 to 10.0, default 2.0).",
                    "default": 2.0,
                },
                "max_memory_mb": {
                    "type": "integer",
                    "description": "Memory ceiling in MB (16 to 512, default 128).",
                    "default": 128,
                },
            },
            "required": ["code"],
        },
    },
    {
        "name": "sandbox_policy_check",
        "description": (
            "Audit a sandbox capability policy JSON (inline 'policy_json' or 'policy_path') for "
            "fail-closed hardening, forbidden imports, unbounded limits, and isolation score (0-100)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "policy_json": {
                    "type": "string",
                    "description": "Raw JSON string of a sandbox policy object.",
                },
                "policy_path": {
                    "type": "string",
                    "description": "Path to a local sandbox policy JSON file.",
                },
            },
        },
    },
    {
        "name": "sandbox_explain",
        "description": (
            "Explain any monty-mcp-sandbox rule ID (MS001-MS010) or slug (e.g. dunder-sandbox-escape, "
            "resource-exhaustion-bomb) with remediation and concrete bad/good examples."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "rule": {
                    "type": "string",
                    "description": "Rule ID (MS001-MS010) or slug (e.g. dangerous-import, secret-env-access).",
                },
            },
            "required": ["rule"],
        },
    },
    {
        "name": "sandbox_scaffold_policy",
        "description": (
            "Generate a hardened fail-closed sandbox capability policy JSON for a profile "
            "(strict, data_math, agent_calc, ci_audit, shell_readonly). Strictly read-only over MCP."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": {
                    "type": "string",
                    "enum": ["strict", "data_math", "agent_calc", "ci_audit", "shell_readonly"],
                    "description": "Base sandbox policy profile (default 'strict').",
                    "default": "strict",
                },
                "extra_imports": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional safe stdlib modules to append to allowed_imports (privileged modules rejected).",
                },
                "timeout_s": {
                    "type": "number",
                    "description": "Optional wall-clock timeout in seconds (0.1 to 15.0).",
                },
                "max_memory_mb": {
                    "type": "integer",
                    "description": "Optional memory cap in MB (16 to 512).",
                },
            },
        },
    },
]


def _handle_tool_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "sandbox_audit":
        profile = str(args.get("profile", "ci_audit"))
        language = str(args.get("language", "auto"))
        try:
            pol = SandboxPolicy.from_profile(profile)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        if args.get("code") is not None:
            report = audit_code(str(args["code"]), language=language, policy=pol, source_name="<mcp-inline>")
        elif args.get("path"):
            report = audit_file(Path(str(args["path"])), language=language, policy=pol)
        else:
            return {"ok": False, "error": "Provide either 'code' or 'path'."}
        if bool(args.get("sarif", False)):
            return to_sarif(report, tool_version=SERVER_VERSION)
        return report

    if name == "sandbox_eval":
        if args.get("code") is None:
            return {"ok": False, "blocked": True, "error": "Provide 'code' string to evaluate."}
        profile = str(args.get("profile", "data_math"))
        try:
            base = SandboxPolicy.from_profile(profile).to_dict()
        except ValueError as exc:
            return {"ok": False, "blocked": True, "error": str(exc)}
        if args.get("timeout_s") is not None:
            base["timeout_s"] = max(0.1, min(10.0, float(args["timeout_s"])))
        if args.get("max_memory_mb") is not None:
            base["max_memory_mb"] = max(16, min(512, int(args["max_memory_mb"])))
        pol = SandboxPolicy.from_dict(base)
        inputs = args.get("inputs")
        return safe_eval(str(args["code"]), inputs=inputs, policy=pol)

    if name == "sandbox_policy_check":
        raw_text: str | None = None
        if args.get("policy_json") is not None:
            raw_text = str(args["policy_json"])
        elif args.get("policy_path"):
            p = Path(str(args["policy_path"]))
            if not p.exists():
                return {"ok": False, "hardening_score": 0, "error": f"Policy file not found: {p}"}
            raw_text = p.read_text(encoding="utf-8")
        else:
            return {"ok": False, "hardening_score": 0, "error": "Provide either 'policy_json' or 'policy_path'."}
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            return {"ok": False, "hardening_score": 0, "error": f"Invalid policy JSON: {exc}"}
        return check_policy(parsed)

    if name == "sandbox_explain":
        return explain_rule(str(args.get("rule", "")))

    if name == "sandbox_scaffold_policy":
        profile = str(args.get("profile", "strict"))
        extra = args.get("extra_imports")
        extra_list = [str(x) for x in extra] if isinstance(extra, list) else None
        t_val = float(args["timeout_s"]) if args.get("timeout_s") is not None else None
        m_val = int(args["max_memory_mb"]) if args.get("max_memory_mb") is not None else None
        try:
            return {"ok": True, "policy": scaffold_policy(profile, extra_list, t_val, m_val)}
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}

    return {"ok": False, "error": f"Unknown tool: {name}"}


def handle_rpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    mid = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}

    if method == "initialize":
        result: dict[str, Any] = {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "monty-mcp-sandbox", "version": SERVER_VERSION},
        }
    elif method == "notifications/initialized":
        return None
    elif method == "tools/list":
        result = {"tools": MCP_TOOLS}
    elif method == "tools/call":
        tname = str(params.get("name", ""))
        targs = params.get("arguments") or {}
        if not isinstance(targs, dict):
            targs = {}
        payload = _handle_tool_call(tname, targs)
        result = {"content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}]}
    elif method == "ping":
        result = {}
    else:
        if mid is None:
            return None
        return {
            "jsonrpc": "2.0",
            "id": mid,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    if mid is None:
        return None
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def serve_stdio() -> int:
    """Run line-delimited JSON-RPC 2.0 MCP server over stdin/stdout."""
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(msg, dict):
            continue
        resp = handle_rpc_message(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0
