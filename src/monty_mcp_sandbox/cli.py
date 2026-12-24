"""CLI entrypoint for monty-mcp-sandbox."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from . import __version__
from .auditor import audit_code, audit_file, to_sarif
from .mcp_server import serve_stdio
from .policy import POLICY_PROFILES, SandboxPolicy, check_policy, scaffold_policy
from .rules import explain_rule
from .runner import run_selftest, safe_eval


def _load_policy(profile: str, policy_path: str | None) -> SandboxPolicy:
    if policy_path:
        return SandboxPolicy.from_file(Path(policy_path))
    return SandboxPolicy.from_profile(profile)


def _print_audit_human(report: dict) -> None:
    print(report.get("summary", ""))
    for v in report.get("violations", []):
        print(f"  [{v['severity']}] {v['rule_id']} {v['slug']} (line {v['line']}): {v['message']}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="monty-mcp-sandbox",
        description="Fail-closed AST & capability sandbox, safe-eval runner & 5-tool stdio MCP server.",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_audit = sub.add_parser("audit", help="Audit a Python or shell file/snippet against MS001-MS010")
    p_audit.add_argument("target", nargs="?", help="Path to a Python or shell file")
    p_audit.add_argument("--code", help="Inline code snippet to audit")
    p_audit.add_argument("--language", choices=["auto", "python", "shell"], default="auto")
    p_audit.add_argument("--profile", choices=sorted(POLICY_PROFILES), default="ci_audit")
    p_audit.add_argument("--policy", help="Optional custom policy JSON path")
    p_audit.add_argument("--json", action="store_true", dest="as_json")
    p_audit.add_argument("--sarif", action="store_true")
    p_audit.add_argument("--output", help="Optional output file path")

    p_eval = sub.add_parser("eval", help="Audit fail-closed and execute safe Python in isolated sandbox")
    p_eval.add_argument("target", nargs="?", help="Path to a Python file to execute")
    p_eval.add_argument("--code", help="Inline Python snippet to execute")
    p_eval.add_argument("--inputs", help="JSON object of input variables", default="{}")
    p_eval.add_argument("--profile", choices=["strict", "data_math", "agent_calc"], default="data_math")
    p_eval.add_argument("--policy", help="Optional custom policy JSON path")
    p_eval.add_argument("--timeout", type=float, default=None)
    p_eval.add_argument("--max-memory-mb", type=int, default=None)
    p_eval.add_argument("--backend", choices=["stdlib", "monty"], default="stdlib")
    p_eval.add_argument("--json", action="store_true", dest="as_json")

    p_pol = sub.add_parser("policy-check", help="Validate a sandbox capability policy JSON for hardening")
    p_pol.add_argument("target", nargs="?", help="Path to policy JSON file")
    p_pol.add_argument("--policy-json", help="Inline policy JSON string")
    p_pol.add_argument("--json", action="store_true", dest="as_json")

    p_exp = sub.add_parser("explain", help="Explain rule MS001-MS010 or slug")
    p_exp.add_argument("rule")
    p_exp.add_argument("--json", action="store_true", dest="as_json")

    p_scaf = sub.add_parser("scaffold-policy", help="Generate a hardened sandbox capability policy JSON")
    p_scaf.add_argument("--profile", choices=sorted(POLICY_PROFILES), default="strict")
    p_scaf.add_argument("--extra-import", action="append", default=[])
    p_scaf.add_argument("--timeout", type=float, default=None)
    p_scaf.add_argument("--max-memory-mb", type=int, default=None)
    p_scaf.add_argument("--output", help="Optional file path to write JSON")

    p_self = sub.add_parser("self-test", help="Run clean + red-team fail-closed self-test suite")
    p_self.add_argument("--json", action="store_true", dest="as_json")

    sub.add_parser("mcp", help="Run 5-tool JSON-RPC 2.0 stdio MCP server")
    sub.add_parser("version", help="Print version")

    args = ap.parse_args(argv)

    if args.cmd == "version":
        print(f"monty-mcp-sandbox {__version__}")
        return 0

    if args.cmd == "mcp":
        return serve_stdio()

    if args.cmd == "self-test":
        res = run_selftest()
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res["ok"] else 1

    if args.cmd == "explain":
        res = explain_rule(args.rule)
        if args.as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        elif res["ok"]:
            r = res["rule"]
            print(f"{r['id']} ({r['slug']}) [{r['severity']}] — {r['title']}")
            print(f"Description : {r['description']}")
            print(f"Remediation : {r['remediation']}")
            print(f"Bad example : {r['bad_example']}")
            print(f"Good example: {r['good_example']}")
        else:
            print(res["error"], file=sys.stderr)
        return 0 if res["ok"] else 1

    if args.cmd == "scaffold-policy":
        try:
            pol = scaffold_policy(
                profile=args.profile,
                extra_imports=args.extra_import or None,
                timeout_s=args.timeout,
                max_memory_mb=args.max_memory_mb,
            )
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        rendered = json.dumps(pol, ensure_ascii=False, indent=2) + "\n"
        if args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        return 0

    if args.cmd == "policy-check":
        try:
            if args.policy_json:
                data = json.loads(args.policy_json)
            elif args.target:
                data = json.loads(Path(args.target).read_text(encoding="utf-8"))
            else:
                print("ERROR: provide policy file path or --policy-json", file=sys.stderr)
                return 2
        except (OSError, json.JSONDecodeError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        res = check_policy(data)
        if args.as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(res["summary"])
            for item in res.get("issues", []):
                print(f"  [{item['severity']}] {item['field']}: {item['message']}")
            for item in res.get("warnings", []):
                print(f"  [{item['severity']}] {item['field']}: {item['message']}")
        return 0 if res["ok"] else 1

    if args.cmd == "audit":
        try:
            pol = _load_policy(args.profile, args.policy)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        if args.code is not None:
            report = audit_code(args.code, language=args.language, policy=pol, source_name="<cli-inline>")
        elif args.target:
            report = audit_file(Path(args.target), language=args.language, policy=pol)
        else:
            print("ERROR: provide a file path or --code", file=sys.stderr)
            return 2

        if args.sarif:
            out_txt = json.dumps(to_sarif(report, tool_version=__version__), ensure_ascii=False, indent=2) + "\n"
        elif args.as_json:
            out_txt = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
        else:
            out_txt = None

        if args.output:
            Path(args.output).write_text(out_txt or json.dumps(report, indent=2) + "\n", encoding="utf-8")
        elif out_txt is not None:
            sys.stdout.write(out_txt)
        else:
            _print_audit_human(report)
        return 0 if report.get("ok") else 1

    if args.cmd == "eval":
        try:
            pol = _load_policy(args.profile, args.policy)
            pdict = pol.to_dict()
            if args.timeout is not None:
                pdict["timeout_s"] = args.timeout
            if args.max_memory_mb is not None:
                pdict["max_memory_mb"] = args.max_memory_mb
            pol = SandboxPolicy.from_dict(pdict)
            inputs = json.loads(args.inputs)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        if args.code is not None:
            snippet = args.code
        elif args.target:
            snippet = Path(args.target).read_text(encoding="utf-8")
        else:
            print("ERROR: provide a Python file path or --code", file=sys.stderr)
            return 2
        res = safe_eval(snippet, inputs=inputs, policy=pol, backend=args.backend)
        if args.as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            if res.get("ok"):
                if res.get("stdout"):
                    sys.stdout.write(res["stdout"])
                print(f"OK ({res.get('exec_ms')}ms) -> {res.get('result')!r}")
            else:
                print(f"BLOCKED ({res.get('error_type')}): {res.get('error')}")
                for v in res.get("violations", []):
                    print(f"  [{v['severity']}] {v['rule_id']} {v['slug']}: {v['message']}")
        return 0 if res.get("ok") else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
