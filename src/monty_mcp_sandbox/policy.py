"""Sandbox capability policy schema, profiles, scaffolding, and hardening audit."""
from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any

SAFE_STDLIB_IMPORTS: frozenset[str] = frozenset(
    {
        "base64",
        "bisect",
        "collections",
        "copy",
        "dataclasses",
        "datetime",
        "decimal",
        "enum",
        "fractions",
        "functools",
        "hashlib",
        "heapq",
        "hmac",
        "itertools",
        "json",
        "math",
        "operator",
        "pprint",
        "random",
        "re",
        "statistics",
        "string",
        "textwrap",
        "typing",
        "unicodedata",
        "uuid",
        "zlib",
    }
)

FORBIDDEN_IMPORTS: frozenset[str] = frozenset(
    {
        "asyncio",
        "builtins",
        "cffi",
        "code",
        "codeop",
        "commands",
        "concurrent",
        "ctypes",
        "dis",
        "ensurepip",
        "fcntl",
        "fileinput",
        "ftplib",
        "gc",
        "glob",
        "http",
        "importlib",
        "inspect",
        "io",
        "linecache",
        "marshal",
        "mmap",
        "multiprocessing",
        "nt",
        "os",
        "pathlib",
        "pickle",
        "pip",
        "pkgutil",
        "platform",
        "posix",
        "pty",
        "pwd",
        "resource",
        "runpy",
        "selectors",
        "shelve",
        "shutil",
        "signal",
        "smtplib",
        "socket",
        "sqlite3",
        "ssl",
        "subprocess",
        "sys",
        "sysconfig",
        "tempfile",
        "threading",
        "tracemalloc",
        "urllib",
        "venv",
        "webbrowser",
        "winreg",
        "xmlrpc",
        "zipimport",
    }
)

POLICY_PROFILES: dict[str, dict[str, Any]] = {
    "strict": {
        "profile": "strict",
        "description": "Zero-import, zero-FS, zero-network pure expression & small-script sandbox.",
        "allowed_languages": ["python"],
        "allowed_imports": ["math", "json", "statistics", "decimal", "fractions"],
        "allow_filesystem": False,
        "allow_network": False,
        "allow_shell": False,
        "allow_env_read": False,
        "timeout_s": 1.5,
        "max_cpu_s": 1,
        "max_memory_mb": 64,
        "max_code_bytes": 8192,
        "max_ast_nodes": 400,
        "max_ast_depth": 24,
        "max_output_bytes": 8192,
        "strict": True,
    },
    "data_math": {
        "profile": "data_math",
        "description": "Deterministic data transformation, statistics, datetime, and regex sandbox.",
        "allowed_languages": ["python"],
        "allowed_imports": [
            "math",
            "statistics",
            "decimal",
            "fractions",
            "json",
            "re",
            "datetime",
            "collections",
            "itertools",
            "functools",
            "bisect",
            "heapq",
            "string",
            "operator",
        ],
        "allow_filesystem": False,
        "allow_network": False,
        "allow_shell": False,
        "allow_env_read": False,
        "timeout_s": 2.5,
        "max_cpu_s": 2,
        "max_memory_mb": 128,
        "max_code_bytes": 16384,
        "max_ast_nodes": 800,
        "max_ast_depth": 32,
        "max_output_bytes": 16384,
        "strict": True,
    },
    "agent_calc": {
        "profile": "agent_calc",
        "description": "Sub-second LLM calculator & JSON/crypto helper sandbox for tool-calling agents.",
        "allowed_languages": ["python"],
        "allowed_imports": [
            "math",
            "statistics",
            "decimal",
            "json",
            "hashlib",
            "hmac",
            "base64",
            "datetime",
            "uuid",
        ],
        "allow_filesystem": False,
        "allow_network": False,
        "allow_shell": False,
        "allow_env_read": False,
        "timeout_s": 2.0,
        "max_cpu_s": 2,
        "max_memory_mb": 96,
        "max_code_bytes": 12288,
        "max_ast_nodes": 600,
        "max_ast_depth": 28,
        "max_output_bytes": 16384,
        "strict": True,
    },
    "ci_audit": {
        "profile": "ci_audit",
        "description": "CI static audit policy supporting both Python and shell snippet scanning (no shell exec).",
        "allowed_languages": ["python", "shell"],
        "allowed_imports": sorted(SAFE_STDLIB_IMPORTS),
        "allow_filesystem": False,
        "allow_network": False,
        "allow_shell": False,
        "allow_env_read": False,
        "timeout_s": 2.0,
        "max_cpu_s": 2,
        "max_memory_mb": 128,
        "max_code_bytes": 32768,
        "max_ast_nodes": 1200,
        "max_ast_depth": 36,
        "max_output_bytes": 16384,
        "strict": True,
    },
    "shell_readonly": {
        "profile": "shell_readonly",
        "description": "Audit-only shell policy that flags destructive commands, piping, egress, and env leaks.",
        "allowed_languages": ["shell"],
        "allowed_imports": [],
        "allow_filesystem": False,
        "allow_network": False,
        "allow_shell": False,
        "allow_env_read": False,
        "timeout_s": 1.0,
        "max_cpu_s": 1,
        "max_memory_mb": 64,
        "max_code_bytes": 4096,
        "max_ast_nodes": 200,
        "max_ast_depth": 16,
        "max_output_bytes": 4096,
        "strict": True,
    },
}


@dataclass(frozen=True)
class SandboxPolicy:
    """Immutable fail-closed sandbox capability configuration."""

    profile: str = "data_math"
    allowed_languages: tuple[str, ...] = ("python", "shell")
    allowed_imports: frozenset[str] = field(
        default_factory=lambda: frozenset(POLICY_PROFILES["data_math"]["allowed_imports"])
    )
    allow_filesystem: bool = False
    allow_network: bool = False
    allow_shell: bool = False
    allow_env_read: bool = False
    timeout_s: float = 2.0
    max_cpu_s: int = 2
    max_memory_mb: int = 128
    max_code_bytes: int = 16384
    max_ast_nodes: int = 800
    max_ast_depth: int = 32
    max_output_bytes: int = 16384
    strict: bool = True

    @classmethod
    def from_profile(cls, profile: str = "data_math") -> "SandboxPolicy":
        key = profile.strip().lower()
        if key not in POLICY_PROFILES:
            raise ValueError(
                f"Unknown profile '{profile}'. Valid profiles: {', '.join(sorted(POLICY_PROFILES))}"
            )
        raw = POLICY_PROFILES[key]
        return cls.from_dict(raw)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SandboxPolicy":
        if not isinstance(data, dict):
            raise ValueError("Policy JSON must be an object.")
        langs_raw = data.get("allowed_languages", ["python", "shell"])
        if not isinstance(langs_raw, list) or not langs_raw:
            langs = ("python", "shell")
        else:
            langs = tuple(str(x).strip().lower() for x in langs_raw if str(x).strip())

        imports_raw = data.get("allowed_imports", POLICY_PROFILES["data_math"]["allowed_imports"])
        if isinstance(imports_raw, list):
            allowed_imports = frozenset(str(x).strip() for x in imports_raw if str(x).strip())
        else:
            allowed_imports = frozenset()

        return cls(
            profile=str(data.get("profile", "custom")),
            allowed_languages=langs,
            allowed_imports=allowed_imports,
            allow_filesystem=bool(data.get("allow_filesystem", False)),
            allow_network=bool(data.get("allow_network", False)),
            allow_shell=bool(data.get("allow_shell", False)),
            allow_env_read=bool(data.get("allow_env_read", False)),
            timeout_s=max(0.1, min(30.0, float(data.get("timeout_s", 2.0)))),
            max_cpu_s=max(1, min(30, int(data.get("max_cpu_s", 2)))),
            max_memory_mb=max(16, min(1024, int(data.get("max_memory_mb", 128)))),
            max_code_bytes=max(256, min(262144, int(data.get("max_code_bytes", 16384)))),
            max_ast_nodes=max(50, min(5000, int(data.get("max_ast_nodes", 800)))),
            max_ast_depth=max(8, min(64, int(data.get("max_ast_depth", 32)))),
            max_output_bytes=max(256, min(131072, int(data.get("max_output_bytes", 16384)))),
            strict=bool(data.get("strict", True)),
        )

    @classmethod
    def from_file(cls, path: Path) -> "SandboxPolicy":
        raw = json.loads(path.read_text(encoding="utf-8"))
        return cls.from_dict(raw)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "profile": self.profile,
            "allowed_languages": list(self.allowed_languages),
            "allowed_imports": sorted(self.allowed_imports),
            "allow_filesystem": self.allow_filesystem,
            "allow_network": self.allow_network,
            "allow_shell": self.allow_shell,
            "allow_env_read": self.allow_env_read,
            "timeout_s": self.timeout_s,
            "max_cpu_s": self.max_cpu_s,
            "max_memory_mb": self.max_memory_mb,
            "max_code_bytes": self.max_code_bytes,
            "max_ast_nodes": self.max_ast_nodes,
            "max_ast_depth": self.max_ast_depth,
            "max_output_bytes": self.max_output_bytes,
            "strict": self.strict,
        }


def scaffold_policy(
    profile: str = "strict",
    extra_imports: list[str] | None = None,
    timeout_s: float | None = None,
    max_memory_mb: int | None = None,
) -> dict[str, Any]:
    """Generate a hardened starter sandbox policy JSON."""
    key = profile.strip().lower()
    if key not in POLICY_PROFILES:
        raise ValueError(
            f"Unknown profile '{profile}'. Valid profiles: {', '.join(sorted(POLICY_PROFILES))}"
        )
    tpl = dict(POLICY_PROFILES[key])
    imports = list(tpl["allowed_imports"])
    rejected_imports: list[str] = []
    if extra_imports:
        for mod in extra_imports:
            name = str(mod).strip().split(".")[0]
            if not name:
                continue
            if name in FORBIDDEN_IMPORTS or name not in SAFE_STDLIB_IMPORTS:
                rejected_imports.append(name)
            elif name not in imports:
                imports.append(name)
    if rejected_imports:
        raise ValueError(
            f"Refused unsafe extra_imports (fail-closed): {', '.join(sorted(set(rejected_imports)))}"
        )
    tpl["allowed_imports"] = sorted(imports)
    if timeout_s is not None:
        tpl["timeout_s"] = max(0.1, min(15.0, float(timeout_s)))
    if max_memory_mb is not None:
        tpl["max_memory_mb"] = max(16, min(512, int(max_memory_mb)))
    return {
        "schema_version": "1.0",
        "policy_id": f"urn:monty-mcp-sandbox:policy:{key}:v1",
        **tpl,
    }


def check_policy(policy_data: dict[str, Any]) -> dict[str, Any]:
    """Audit a sandbox capability policy dictionary for fail-closed hardening."""
    if not isinstance(policy_data, dict):
        return {
            "ok": False,
            "hardening_score": 0,
            "issues": [{"severity": "CRITICAL", "field": "$", "message": "Policy must be a JSON object."}],
            "warnings": [],
        }

    issues: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []

    imports = policy_data.get("allowed_imports", [])
    if not isinstance(imports, list):
        issues.append({"severity": "HIGH", "field": "allowed_imports", "message": "'allowed_imports' must be a list of module names."})
    else:
        for raw_mod in imports:
            root_mod = str(raw_mod).strip().split(".")[0]
            if root_mod in FORBIDDEN_IMPORTS:
                issues.append(
                    {
                        "severity": "CRITICAL",
                        "field": "allowed_imports",
                        "message": f"Privileged module '{root_mod}' must not be allowlisted in untrusted sandboxes.",
                    }
                )
            elif root_mod and root_mod not in SAFE_STDLIB_IMPORTS:
                warnings.append(
                    {
                        "severity": "MEDIUM",
                        "field": "allowed_imports",
                        "message": f"Non-standard module '{root_mod}' is outside the vetted stdlib allowlist.",
                    }
                )

    for flag, label in (
        ("allow_shell", "Shell execution"),
        ("allow_env_read", "Environment variable reads"),
        ("allow_filesystem", "Host filesystem access"),
        ("allow_network", "Outbound network egress"),
    ):
        if bool(policy_data.get(flag, False)):
            sev = "CRITICAL" if flag in {"allow_shell", "allow_env_read"} else "HIGH"
            issues.append(
                {
                    "severity": sev,
                    "field": flag,
                    "message": f"{label} ({flag}=true) weakens fail-closed isolation.",
                }
            )

    timeout_val = policy_data.get("timeout_s")
    if timeout_val is None or not isinstance(timeout_val, (int, float)) or timeout_val <= 0:
        issues.append({"severity": "HIGH", "field": "timeout_s", "message": "Missing positive 'timeout_s' wall-clock cap."})
    elif timeout_val > 10:
        warnings.append({"severity": "MEDIUM", "field": "timeout_s", "message": f"timeout_s={timeout_val}s is generous; prefer <= 5s for untrusted snippets."})

    mem_val = policy_data.get("max_memory_mb")
    if mem_val is None or not isinstance(mem_val, (int, float)) or mem_val <= 0:
        issues.append({"severity": "HIGH", "field": "max_memory_mb", "message": "Missing positive 'max_memory_mb' memory cap."})
    elif mem_val > 512:
        warnings.append({"severity": "MEDIUM", "field": "max_memory_mb", "message": f"max_memory_mb={mem_val}MB exceeds recommended 512MB ceiling."})

    ast_nodes = policy_data.get("max_ast_nodes")
    if ast_nodes is None or not isinstance(ast_nodes, int) or ast_nodes <= 0:
        warnings.append({"severity": "MEDIUM", "field": "max_ast_nodes", "message": "Set explicit 'max_ast_nodes' (e.g. 400-1200) to bound parse complexity."})
    elif ast_nodes > 3000:
        warnings.append({"severity": "MEDIUM", "field": "max_ast_nodes", "message": f"max_ast_nodes={ast_nodes} is high; prefer <= 1500."})

    code_bytes = policy_data.get("max_code_bytes")
    if code_bytes is None or not isinstance(code_bytes, int) or code_bytes <= 0:
        warnings.append({"severity": "MEDIUM", "field": "max_code_bytes", "message": "Set explicit 'max_code_bytes' (e.g. 8192-32768)."})

    penalty = 0
    for item in issues:
        penalty += 30 if item["severity"] == "CRITICAL" else 15
    for _ in warnings:
        penalty += 5
    score = max(0, 100 - penalty)
    return {
        "ok": len(issues) == 0,
        "hardening_score": score,
        "profile": str(policy_data.get("profile", "custom")),
        "issues": issues,
        "warnings": warnings,
        "summary": (
            f"PASS: hardened sandbox policy (score {score}/100, {len(warnings)} warning(s))"
            if not issues
            else f"FAIL: {len(issues)} blocking policy issue(s) (score {score}/100)"
        ),
    }
