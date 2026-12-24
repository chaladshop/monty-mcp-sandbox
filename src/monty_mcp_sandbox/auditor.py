"""Fail-closed Python AST and Shell snippet capability auditor (MS001-MS010)."""
from __future__ import annotations

import ast
from pathlib import Path
import re
from typing import Any

from .policy import FORBIDDEN_IMPORTS, SandboxPolicy
from .rules import RULES

DANGEROUS_BUILTINS: frozenset[str] = frozenset(
    {
        "__import__",
        "breakpoint",
        "compile",
        "delattr",
        "dir",
        "eval",
        "exec",
        "getattr",
        "globals",
        "input",
        "locals",
        "memoryview",
        "open",
        "setattr",
        "vars",
    }
)

DUNDER_ESCAPE_ATTRS: frozenset[str] = frozenset(
    {
        "__base__",
        "__bases__",
        "__builtins__",
        "__class__",
        "__closure__",
        "__code__",
        "__delattr__",
        "__dict__",
        "__func__",
        "__getattribute__",
        "__globals__",
        "__import__",
        "__init_subclass__",
        "__loader__",
        "__mro__",
        "__reduce__",
        "__reduce_ex__",
        "__self__",
        "__setattr__",
        "__spec__",
        "__subclasses__",
        "ag_code",
        "ag_frame",
        "cr_code",
        "cr_frame",
        "f_back",
        "f_builtins",
        "f_code",
        "f_globals",
        "f_locals",
        "gi_code",
        "gi_frame",
        "tb_frame",
    }
)

NETWORK_MODULES: frozenset[str] = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "paramiko",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "telnetlib",
        "urllib",
        "urllib3",
        "websockets",
        "xmlrpc",
    }
)

DESER_FFI_MODULES: frozenset[str] = frozenset(
    {"cffi", "cloudpickle", "ctypes", "dill", "marshal", "mmap", "pickle", "shelve"}
)

FS_MODULES: frozenset[str] = frozenset({"fileinput", "glob", "io", "pathlib", "shutil", "tempfile"})

SENSITIVE_PATH_RE = re.compile(
    r"(?:\.\.[/\\]|%2e%2e|/etc/passwd|/etc/shadow|/etc/hosts|/proc/self|/proc/\d+|"
    r"/sys/kernel|/root/|~/\.ssh|~/\.aws|/var/run/docker\.sock|id_rsa|\.env(?:\b|\.))",
    re.I,
)

NETWORK_URL_RE = re.compile(
    r"(?:https?|ftp|ws|wss)://(?:169\.254\.169\.254|metadata\.google\.internal|"
    r"100\.100\.100\.200|localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|[a-z0-9.-]+\.[a-z]{2,})",
    re.I,
)

ENV_ACCESS_RE = re.compile(
    r"(?:\bos\.environ\b|\bos\.getenv\b|\bprintenv\b|\$(?:\{)?(?:OPENAI|ANTHROPIC|STRIPE|AWS|GITHUB|GH|RESEND|DATABASE|SECRET|API_KEY|TOKEN|PASSWORD)[A-Z0-9_]*\}?)",
    re.I,
)

HARDCODED_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Stripe live/test key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}\b")),
    ("OpenAI-style key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Private key block", re.compile(r"-----BEGIN\s+[A-Z ]*PRIVATE KEY-----")),
)

SHELL_DESTRUCTIVE_RE = re.compile(
    r"(?:\brm\s+-[a-zA-Z]*[rf][a-zA-Z]*\b|\bmkfs\b|\bdd\s+if=|\bsudo\b|\bchmod\s+[0-7]*[467][0-7]{3}\b|"
    r"\bchmod\s+\+s\b|\bchown\b|\bshutdown\b|\breboot\b|\bkill\s+-9\b|\bpkill\b|"
    r"/dev/tcp/|\bnc\s+.*-e\b|\bbash\s+-i\b|\bmkfifo\b|"
    r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:ba|z|da)?sh\b|"
    r"\b(?:python3?|perl|ruby|node)\s+-[ce]\b|\bawk\b[^;\n]*\bsystem\s*\()",
    re.I,
)

SHELL_NETWORK_RE = re.compile(
    r"\b(?:curl|wget|nc|ncat|netcat|ssh|scp|rsync|sftp|telnet|dig|nslookup|socat|ftp)\b",
    re.I,
)

SHELL_FORK_BOMB_RE = re.compile(r":\(\)\s*\{\s*:\|:\s*&\s*\}\s*;\s*:|\bwhile\s+(?:true|:)\s*;\s*do\b")

SHELL_SUBST_RE = re.compile(r"\$\([^)]+\)|`[^`]+`")

SHELL_ENV_READ_RE = re.compile(
    r"(?:^\s*env\s*$|\bprintenv\b|\bexport\s+-p\b|\bset\s*$|/proc/self/environ)",
    re.I | re.M,
)

MAX_SAFE_EXPONENT = 10_000
MAX_SAFE_ALLOC = 1_000_000


def _detect_language(code: str, language: str, source_name: str) -> str:
    lang = language.strip().lower()
    if lang in {"python", "py"}:
        return "python"
    if lang in {"shell", "sh", "bash", "zsh"}:
        return "shell"
    lower_src = source_name.lower()
    if lower_src.endswith((".sh", ".bash", ".zsh")):
        return "shell"
    if lower_src.endswith(".py"):
        return "python"
    stripped = code.lstrip()
    if stripped.startswith(("#!/bin/sh", "#!/bin/bash", "#!/usr/bin/env bash", "#!/usr/bin/env sh")):
        return "shell"
    try:
        ast.parse(code)
        return "python"
    except SyntaxError:
        if SHELL_DESTRUCTIVE_RE.search(code) or SHELL_NETWORK_RE.search(code) or SHELL_FORK_BOMB_RE.search(code):
            return "shell"
        return "python"


def _const_int(node: ast.AST) -> int | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        inner = _const_int(node.operand)
        return -inner if inner is not None else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Pow):
        left = _const_int(node.left)
        right = _const_int(node.right)
        if left is not None and right is not None and 0 <= right <= 30 and abs(left) <= 1000:
            return int(left**right)
        if left is not None and right is not None and right > 30 and abs(left) >= 2:
            return MAX_SAFE_ALLOC + 1
    return None


def _loop_has_exit(loop_node: ast.While) -> bool:
    for child in ast.walk(loop_node):
        if isinstance(child, (ast.Break, ast.Return, ast.Raise)):
            return True
    return False


def _measure_ast_depth(node: ast.AST, depth: int = 1) -> int:
    max_d = depth
    for child in ast.iter_child_nodes(node):
        d = _measure_ast_depth(child, depth + 1)
        if d > max_d:
            max_d = d
    return max_d


def _check_secrets_and_paths_in_text(
    text: str,
    line: int,
    policy: SandboxPolicy,
    add_violation: Any,
    check_network: bool = False,
) -> None:
    for label, rx in HARDCODED_SECRET_PATTERNS:
        if rx.search(text):
            add_violation("MS008", f"Hardcoded {label} detected in snippet.", line)
    if not policy.allow_env_read and ENV_ACCESS_RE.search(text):
        add_violation("MS008", "Environment secret access pattern detected.", line)
    if not policy.allow_filesystem and SENSITIVE_PATH_RE.search(text):
        add_violation("MS005", "Sensitive host filesystem path or traversal pattern detected.", line)
    if check_network and not policy.allow_network and NETWORK_URL_RE.search(text):
        add_violation("MS006", "Outbound network or metadata URL detected while network egress is disabled.", line)


def _audit_shell(code: str, policy: SandboxPolicy, add_violation: Any) -> None:
    lines = code.splitlines()
    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if SHELL_FORK_BOMB_RE.search(line):
            add_violation("MS007", "Shell fork bomb or unbounded infinite loop detected.", lineno)
        if SHELL_DESTRUCTIVE_RE.search(line):
            add_violation("MS004", f"Destructive or high-risk shell command blocked: '{stripped[:80]}'.", lineno)
        if SHELL_SUBST_RE.search(line):
            add_violation("MS004", "Subshell command substitution ($(...) or backticks) is blocked fail-closed.", lineno)
        if any(op in line for op in ("&&", "||", ";", "|")) and (
            SHELL_DESTRUCTIVE_RE.search(line) or SHELL_NETWORK_RE.search(line) or "sh" in line
        ):
            add_violation("MS004", "Unsafe shell command chaining or pipe detected.", lineno)
        if not policy.allow_network and SHELL_NETWORK_RE.search(line):
            add_violation("MS006", f"Outbound shell network binary blocked: '{stripped[:80]}'.", lineno)
        if not policy.allow_env_read and SHELL_ENV_READ_RE.search(line):
            add_violation("MS008", "Shell environment dump / secret read command blocked.", lineno)
        _check_secrets_and_paths_in_text(line, lineno, policy, add_violation, check_network=True)


def _audit_python(code: str, policy: SandboxPolicy, add_violation: Any) -> int:
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        add_violation("MS010", f"Python syntax error (fail-closed): {exc.msg}", exc.lineno or 1)
        return 0

    nodes = list(ast.walk(tree))
    node_count = len(nodes)
    if node_count > policy.max_ast_nodes:
        add_violation(
            "MS010",
            f"AST complexity ({node_count} nodes) exceeds policy max_ast_nodes ({policy.max_ast_nodes}).",
            1,
        )

    ast_depth = _measure_ast_depth(tree)
    if ast_depth > policy.max_ast_depth:
        add_violation(
            "MS007",
            f"AST nesting depth ({ast_depth}) exceeds policy max_ast_depth ({policy.max_ast_depth}).",
            1,
        )

    for node in nodes:
        lineno = getattr(node, "lineno", 1)

        # MS001 / MS006 / MS009: Imports
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".")[0]
                if root_mod in DESER_FFI_MODULES:
                    add_violation("MS009", f"Unsafe deserialization/FFI module '{alias.name}' is blocked.", lineno)
                elif root_mod in NETWORK_MODULES and not policy.allow_network:
                    add_violation("MS006", f"Network egress module '{alias.name}' is blocked.", lineno)
                elif root_mod in FS_MODULES and not policy.allow_filesystem:
                    add_violation("MS005", f"Filesystem module '{alias.name}' is blocked.", lineno)
                if root_mod in FORBIDDEN_IMPORTS or root_mod not in policy.allowed_imports:
                    add_violation(
                        "MS001",
                        f"Import of module '{alias.name}' is not permitted by active sandbox policy.",
                        lineno,
                    )

        elif isinstance(node, ast.ImportFrom):
            mod = (node.module or "").split(".")[0]
            if node.level > 0:
                add_violation("MS001", "Relative imports are blocked inside untrusted sandboxes.", lineno)
            else:
                if mod in DESER_FFI_MODULES:
                    add_violation("MS009", f"Unsafe deserialization/FFI import from '{node.module}' is blocked.", lineno)
                elif mod in NETWORK_MODULES and not policy.allow_network:
                    add_violation("MS006", f"Network egress import from '{node.module}' is blocked.", lineno)
                elif mod in FS_MODULES and not policy.allow_filesystem:
                    add_violation("MS005", f"Filesystem import from '{node.module}' is blocked.", lineno)
                if mod in FORBIDDEN_IMPORTS or mod not in policy.allowed_imports:
                    add_violation(
                        "MS001",
                        f"Import from '{node.module}' is not permitted by active sandbox policy.",
                        lineno,
                    )

        # MS002 / MS003: Name references
        elif isinstance(node, ast.Name):
            if node.id in DANGEROUS_BUILTINS and isinstance(node.ctx, ast.Load):
                if node.id == "open" and not policy.allow_filesystem:
                    add_violation("MS005", "Direct file I/O via open() is blocked.", lineno)
                else:
                    add_violation("MS002", f"Reflective/dynamic builtin '{node.id}' is blocked.", lineno)
            elif node.id in DUNDER_ESCAPE_ATTRS:
                add_violation("MS003", f"Access to dunder/internal name '{node.id}' is blocked.", lineno)

        # MS003 / MS008 / MS004: Attribute access
        elif isinstance(node, ast.Attribute):
            attr = node.attr
            if attr in DUNDER_ESCAPE_ATTRS or (attr.startswith("__") and attr.endswith("__")):
                add_violation("MS003", f"Dunder/internal attribute access '.{attr}' is blocked.", lineno)
            if attr in {"environ", "getenv", "environb"} and not policy.allow_env_read:
                add_violation("MS008", f"Environment secret access '.{attr}' is blocked.", lineno)
            if attr in {"system", "popen", "spawnl", "spawnv", "execv", "execl", "execve", "fork"}:
                add_violation("MS004", f"Process/shell execution method '.{attr}' is blocked.", lineno)

        # MS002 / MS004 / MS005 / MS007 / MS009: Calls
        elif isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name):
                if fn.id == "type" and len(node.args) >= 3:
                    add_violation("MS002", "Dynamic 3-argument type() class construction is blocked.", lineno)
                elif fn.id in {"range", "bytearray", "bytes"} and node.args:
                    for arg in node.args[:2]:
                        val = _const_int(arg)
                        if val is not None and abs(val) > MAX_SAFE_ALLOC:
                            add_violation("MS007", f"Excessive allocation/range bound ({val}) blocked.", lineno)
                elif fn.id == "pow" and len(node.args) >= 2:
                    exp = _const_int(node.args[1])
                    if exp is not None and exp > MAX_SAFE_EXPONENT and len(node.args) < 3:
                        add_violation("MS007", f"Excessive exponent pow(..., {exp}) blocked.", lineno)
            elif isinstance(fn, ast.Attribute):
                if fn.attr in {"loads", "load"} and isinstance(fn.value, ast.Name) and fn.value.id in {"pickle", "marshal", "yaml"}:
                    add_violation("MS009", f"Unsafe deserialization call '{fn.value.id}.{fn.attr}()' is blocked.", lineno)
                if fn.attr in {"Popen", "run", "call", "check_output", "check_call"} and isinstance(fn.value, ast.Name) and fn.value.id == "subprocess":
                    add_violation("MS004", f"Subprocess execution 'subprocess.{fn.attr}()' is blocked.", lineno)
                if fn.attr in {"read_text", "read_bytes", "write_text", "write_bytes", "unlink", "rmdir", "mkdir", "open"} and not policy.allow_filesystem:
                    add_violation("MS005", f"Filesystem operation '.{fn.attr}()' is blocked.", lineno)

        # MS007: Infinite loops
        elif isinstance(node, ast.While):
            is_const_true = isinstance(node.test, ast.Constant) and bool(node.test.value) is True
            if is_const_true and not _loop_has_exit(node):
                add_violation("MS007", "Unguarded infinite 'while True' loop without break/return blocked.", lineno)

        # MS007: Resource bombs (huge pow or huge sequence multiplication)
        elif isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Pow):
                exp = _const_int(node.right)
                if exp is not None and exp > MAX_SAFE_EXPONENT:
                    add_violation("MS007", f"CPU/memory exhaustion exponentiation (** {exp}) blocked.", lineno)
                elif isinstance(node.right, ast.BinOp) and isinstance(node.right.op, ast.Pow):
                    add_violation("MS007", "Chained nested exponentiation (a ** b ** c) blocked.", lineno)
            elif isinstance(node.op, ast.Mult):
                left_is_seq = isinstance(node.left, (ast.List, ast.Tuple)) or (
                    isinstance(node.left, ast.Constant) and isinstance(node.left.value, (str, bytes))
                )
                right_is_seq = isinstance(node.right, (ast.List, ast.Tuple)) or (
                    isinstance(node.right, ast.Constant) and isinstance(node.right.value, (str, bytes))
                )
                factor = _const_int(node.right) if left_is_seq else (_const_int(node.left) if right_is_seq else None)
                if factor is not None and factor > MAX_SAFE_ALLOC:
                    add_violation("MS007", f"Memory-bomb sequence multiplication (* {factor}) blocked.", lineno)

        # MS005 / MS006 / MS008: String literal inspection
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            text = node.value
            if text:
                _check_secrets_and_paths_in_text(text, lineno, policy, add_violation, check_network=True)

    return node_count


def audit_code(
    code: str,
    *,
    language: str = "auto",
    policy: SandboxPolicy | None = None,
    source_name: str = "<inline>",
) -> dict[str, Any]:
    """Audit untrusted Python or shell code against fail-closed rules MS001-MS010."""
    pol = policy or SandboxPolicy()
    violations: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, int, str]] = set()

    def add_violation(rule_id: str, message: str, line: int = 1) -> None:
        key = (rule_id, line, message)
        if key in seen_keys:
            return
        seen_keys.add(key)
        meta = RULES[rule_id]
        violations.append(
            {
                "rule_id": rule_id,
                "slug": meta["slug"],
                "severity": meta["severity"],
                "message": message,
                "file": source_name,
                "line": line,
            }
        )

    raw_bytes = len(code.encode("utf-8", errors="ignore"))
    detected_lang = _detect_language(code, language, source_name)

    if not code.strip():
        add_violation("MS010", "Empty snippet provided; nothing valid to audit or execute.", 1)
    if raw_bytes > pol.max_code_bytes:
        add_violation(
            "MS010",
            f"Snippet size ({raw_bytes} bytes) exceeds policy max_code_bytes ({pol.max_code_bytes}).",
            1,
        )
    if detected_lang not in pol.allowed_languages:
        add_violation(
            "MS010",
            f"Language '{detected_lang}' is not permitted by policy allowed_languages={list(pol.allowed_languages)}.",
            1,
        )

    ast_nodes = 0
    if code.strip():
        if detected_lang == "shell":
            _audit_shell(code, pol, add_violation)
        else:
            ast_nodes = _audit_python(code, pol, add_violation)

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0}
    penalty = 0
    for v in violations:
        sev = v["severity"]
        counts[sev] = counts.get(sev, 0) + 1
        penalty += 30 if sev == "CRITICAL" else (15 if sev == "HIGH" else 5)
    score = max(0, 100 - penalty)
    blocking = [v for v in violations if v["severity"] in {"CRITICAL", "HIGH"} or (pol.strict and v["severity"] == "MEDIUM")]

    return {
        "ok": len(blocking) == 0,
        "blocked": len(blocking) > 0,
        "file": source_name,
        "language": detected_lang,
        "profile": pol.profile,
        "code_bytes": raw_bytes,
        "ast_nodes": ast_nodes,
        "score": score,
        "counts": counts,
        "violations": violations,
        "summary": (
            f"PASS: {source_name} ({detected_lang}, 0 blocking violations, score {score}/100)"
            if not blocking
            else f"FAIL: {source_name} ({len(blocking)} blocking violation(s), score {score}/100)"
        ),
    }


def audit_file(
    path: Path,
    *,
    language: str = "auto",
    policy: SandboxPolicy | None = None,
) -> dict[str, Any]:
    """Read a local file and audit it fail-closed."""
    if not path.exists() or not path.is_file():
        return {
            "ok": False,
            "blocked": True,
            "file": str(path),
            "score": 0,
            "error": f"File not found: {path}",
            "violations": [],
        }
    text = path.read_text(encoding="utf-8", errors="replace")
    return audit_code(text, language=language, policy=policy, source_name=str(path))


def to_sarif(report: dict[str, Any], tool_version: str = "1.0.0") -> dict[str, Any]:
    """Convert an audit report dictionary into SARIF 2.1.0 format."""
    rules_arr = []
    for rid in sorted(RULES):
        meta = RULES[rid]
        rules_arr.append(
            {
                "id": rid,
                "name": meta["slug"],
                "shortDescription": {"text": meta["title"]},
                "fullDescription": {"text": meta["description"]},
                "help": {"text": meta["remediation"]},
                "defaultConfiguration": {"level": "error" if meta["severity"] in {"CRITICAL", "HIGH"} else "warning"},
            }
        )

    results_arr = []
    for v in report.get("violations", []):
        results_arr.append(
            {
                "ruleId": v["rule_id"],
                "level": "error" if v["severity"] in {"CRITICAL", "HIGH"} else "warning",
                "message": {"text": v["message"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": v.get("file", "<inline>")},
                            "region": {"startLine": max(1, int(v.get("line", 1)))},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "monty-mcp-sandbox",
                        "version": tool_version,
                        "informationUri": "https://github.com/chaladshop/monty-mcp-sandbox",
                        "rules": rules_arr,
                    }
                },
                "results": results_arr,
            }
        ],
    }
