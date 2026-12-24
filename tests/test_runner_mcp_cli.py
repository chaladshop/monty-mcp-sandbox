"""Runner, 5-tool stdio MCP JSON-RPC, and CLI integration tests for monty-mcp-sandbox."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

from monty_mcp_sandbox.cli import main as cli_main
from monty_mcp_sandbox.mcp_server import MCP_TOOLS, handle_rpc_message
from monty_mcp_sandbox.runner import run_selftest, safe_eval

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestRunnerMcpAndCli(unittest.TestCase):
    def test_safe_eval_expression_inputs_and_stdout(self) -> None:
        res = safe_eval(
            "import math\nprint('calc')\nround(sum(v * v for v in nums) + math.sqrt(offset), 2)",
            inputs={"nums": [1, 2, 3, 4], "offset": 9},
        )
        self.assertTrue(res["ok"])
        self.assertFalse(res["blocked"])
        self.assertEqual(res["result"], 33.0)
        self.assertEqual(res["stdout"].strip(), "calc")
        self.assertEqual(res["audit_score"], 100)

    def test_selftest_passes(self) -> None:
        res = run_selftest()
        self.assertTrue(res["ok"])
        self.assertTrue(all(res["checks"].values()))

    def test_mcp_initialize_and_five_tools_list(self) -> None:
        init = handle_rpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertIsNotNone(init)
        self.assertEqual(init["result"]["serverInfo"]["name"], "monty-mcp-sandbox")

        tlist = handle_rpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        self.assertIsNotNone(tlist)
        names = [t["name"] for t in tlist["result"]["tools"]]
        self.assertEqual(len(MCP_TOOLS), 5)
        self.assertEqual(
            names,
            [
                "sandbox_audit",
                "sandbox_eval",
                "sandbox_policy_check",
                "sandbox_explain",
                "sandbox_scaffold_policy",
            ],
        )

    def test_mcp_all_five_tool_calls(self) -> None:
        # 1. sandbox_audit
        r1 = handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "sandbox_audit", "arguments": {"code": "import os\nos.environ"}},
            }
        )
        p1 = json.loads(r1["result"]["content"][0]["text"])
        self.assertFalse(p1["ok"])
        self.assertIn("MS001", {v["rule_id"] for v in p1["violations"]})

        # 2. sandbox_eval
        r2 = handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "sandbox_eval",
                    "arguments": {"code": "sum(x for x in vals)", "inputs": {"vals": [5, 10, 15]}},
                },
            }
        )
        p2 = json.loads(r2["result"]["content"][0]["text"])
        self.assertTrue(p2["ok"])
        self.assertEqual(p2["result"], 30)

        # 3. sandbox_scaffold_policy
        r3 = handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": "sandbox_scaffold_policy", "arguments": {"profile": "strict"}},
            }
        )
        p3 = json.loads(r3["result"]["content"][0]["text"])
        self.assertTrue(p3["ok"])
        pol_json = json.dumps(p3["policy"])

        # 4. sandbox_policy_check
        r4 = handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {"name": "sandbox_policy_check", "arguments": {"policy_json": pol_json}},
            }
        )
        p4 = json.loads(r4["result"]["content"][0]["text"])
        self.assertTrue(p4["ok"])
        self.assertEqual(p4["hardening_score"], 100)

        # 5. sandbox_explain
        r5 = handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": {"name": "sandbox_explain", "arguments": {"rule": "MS003"}},
            }
        )
        p5 = json.loads(r5["result"]["content"][0]["text"])
        self.assertTrue(p5["ok"])
        self.assertEqual(p5["rule"]["slug"], "dunder-sandbox-escape")

    def test_stdio_mcp_subprocess_roundtrip(self) -> None:
        req = (
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            + "\n"
        )
        proc = subprocess.run(
            [sys.executable, "-m", "monty_mcp_sandbox.cli", "mcp"],
            input=req,
            capture_output=True,
            text=True,
            timeout=10,
            cwd=str(REPO_ROOT),
            env={"PYTHONPATH": str(REPO_ROOT / "src")},
        )
        self.assertEqual(proc.returncode, 0)
        lines = [json.loads(ln) for ln in proc.stdout.strip().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(len(lines[1]["result"]["tools"]), 5)

    def test_cli_subcommands_exit_codes(self) -> None:
        self.assertEqual(cli_main(["version"]), 0)
        self.assertEqual(cli_main(["self-test"]), 0)
        self.assertEqual(cli_main(["explain", "MS001"]), 0)
        self.assertEqual(cli_main(["audit", "--code", "sum(range(5))", "--json"]), 0)
        self.assertEqual(cli_main(["audit", "--code", "import os; os.system('id')", "--json"]), 1)
        self.assertEqual(cli_main(["eval", "--code", "6 * 7", "--json"]), 0)
        self.assertEqual(cli_main(["eval", "--code", "open('/etc/passwd').read()", "--json"]), 1)


if __name__ == "__main__":
    unittest.main()
