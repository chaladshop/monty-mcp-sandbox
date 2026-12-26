# monty-mcp-sandbox

[![monty-mcp-sandbox 28s HD demo](https://www.chaladshop.store/demos/media/demo-monty-mcp-sandbox.gif)](https://www.chaladshop.store/demos/media/demo-monty-mcp-sandbox.mp4)

> **[Watch the 28-second 1280×720 HD demo (MP4) ↗](https://www.chaladshop.store/demos/media/demo-monty-mcp-sandbox.mp4)** · **[Threat Model](THREAT_MODEL.md)** · **[Live Hosted MCP](https://www.chaladshop.store/mcp/sandbox)**

**Fail-closed AST & capability sandbox, deterministic safe-eval runner & 5-tool stdio MCP server for untrusted AI-generated Python and shell snippets.**

Audit and execute LLM-generated code without Docker overhead, third-party dependencies, or host-secret exposure. Built with **Python >=3.11 stdlib only** — zero external dependencies, offline-first, zero telemetry, optional `pydantic-monty` backend hook, MIT licensed.

[Storefront](https://www.chaladshop.store) · [Live Hosted MCP](https://www.chaladshop.store/mcp/sandbox) · [Threat Model](THREAT_MODEL.md) · [Changelog](CHANGELOG.md)

---

## Why `monty-mcp-sandbox`?

Coding agents routinely generate Python or shell snippets to compute metrics, transform JSON, or verify outputs. Running untrusted code directly with `exec()` or `subprocess` exposes your workstation and CI runner to:
- Privileged imports (`os`, `subprocess`, `socket`, `ctypes`, `shutil`, `pathlib`) (`MS001`)
- Dynamic `eval()`/`exec()`/`__import__()`/`getattr()` reflection (`MS002`)
- Object-graph dunder escapes (`().__class__.__base__.__subclasses__()`, `gi_frame.f_globals`) (`MS003`)
- Destructive shell commands, reverse shells, and `curl | bash` piping (`MS004`)
- File path traversal (`../`, `/etc/passwd`, `~/.ssh`, `.env`) (`MS005`)
- Outbound network egress and cloud metadata SSRF (`169.254.169.254`) (`MS006`)
- Infinite loops, huge exponentiation, and memory bombs (`while True`, `9**9**9`, `'A'*50_000_000`) (`MS007`)
- Secret environment reads (`os.environ`, `os.getenv`, `printenv`) and hardcoded API keys (`MS008`)
- Unsafe binary deserialization (`pickle`, `marshal`) and native FFI (`ctypes`, `cffi`) (`MS009`)
- Syntax errors, oversized ASTs, or capability policy violations (`MS010`)

`monty-mcp-sandbox` gates every snippet **fail-closed (exit code `1`)** via static AST/capability checks and executes permitted Python inside an isolated zero-env subprocess with CPU, memory, file-size, stdout, and wall-clock timeout caps.

---

## 30-Second Proof (Reproducible)

```bash
git clone https://github.com/chaladshop/monty-mcp-sandbox.git
cd monty-mcp-sandbox
bash scripts/demo.sh
```

What happens:
1. **`0–5s`**: `monty-mcp-sandbox eval examples/good_analytics.py` → audits `100/100` and deterministically computes `{'count': 6, 'mean': 91.83, 'pstdev': 4.37, 'rms': 91.94}`.
2. **`5–20s`**: `monty-mcp-sandbox audit examples/bad_escape.py` and `examples/bad_shell.sh` → **FAIL** fail-closed with **exit code `1`** blocking `MS001–MS008`.
3. **`20–30s`**: `monty-mcp-sandbox explain MS003` prints exact remediation, and `monty-mcp-sandbox scaffold-policy --profile strict` + `policy-check` verifies `100/100` hardening.

---

## Install & Quick Start

```bash
# Run instantly via uvx (zero global install)
uvx chaladshop-monty-mcp-sandbox self-test

# Or install from PyPI
pip install chaladshop-monty-mcp-sandbox

# Or install Agent Skill (Claude Code / Cursor / Codex / Hermes)
npx skills add chaladshop/monty-mcp-sandbox --skill monty-mcp-sandbox
```

### CLI Commands

```bash
monty-mcp-sandbox audit examples/good_analytics.py --json
monty-mcp-sandbox audit examples/bad_escape.py --sarif
monty-mcp-sandbox audit examples/bad_shell.sh --language shell
monty-mcp-sandbox eval --code "import math; round(math.sqrt(144), 2)" --json
monty-mcp-sandbox eval examples/good_analytics.py --timeout 1.5 --max-memory-mb 64
monty-mcp-sandbox scaffold-policy --profile strict --output sandbox-policy.json
monty-mcp-sandbox policy-check sandbox-policy.json
monty-mcp-sandbox explain MS003
monty-mcp-sandbox self-test
monty-mcp-sandbox version
```

---

## 10 Deterministic Fail-Closed Rules (`MS001`–`MS010`)

| Rule | Slug | Severity | What It Blocks |
|---|---|---|---|
| `MS001` | `dangerous-import` | `CRITICAL` | Privileged or unapproved imports (`os`, `subprocess`, `socket`, `ctypes`, `sys`, `shutil`) |
| `MS002` | `dynamic-code-exec` | `CRITICAL` | `eval`, `exec`, `compile`, `__import__`, `getattr`, `setattr`, `globals`, `locals`, 3-arg `type` |
| `MS003` | `dunder-sandbox-escape` | `CRITICAL` | `__class__`, `__bases__`, `__subclasses__`, `__globals__`, `__builtins__`, `gi_frame`, `f_globals` |
| `MS004` | `shell-command-injection` | `CRITICAL` | Destructive shell commands, `curl \| bash`, `/dev/tcp`, `nc -e`, `os.system`, `subprocess.Popen` |
| `MS005` | `path-traversal-fs-access` | `CRITICAL` | `../` traversal, `/etc/passwd`, `/proc/`, `~/.ssh`, `.env`, `open()`, `pathlib` I/O |
| `MS006` | `network-egress` | `HIGH` | `socket`/`urllib`/`http`/`requests`, `curl`/`wget`, cloud metadata SSRF (`169.254.169.254`) |
| `MS007` | `resource-exhaustion-bomb` | `HIGH` | Unguarded `while True`, `9**9**9`, `'A'*50_000_000`, `range(10**9)`, deep AST, fork bombs |
| `MS008` | `secret-env-access` | `CRITICAL` | `os.environ`, `os.getenv`, `printenv`, `$OPENAI_API_KEY`, hardcoded live API keys/private keys |
| `MS009` | `unsafe-deserialization-ffi` | `HIGH` | `pickle`, `marshal`, `shelve`, unsafe `yaml.load`, `ctypes`, `cffi`, `mmap` |
| `MS010` | `policy-capability-violation` | `HIGH` | Syntax errors (fail-closed), oversized code bytes/AST nodes, disallowed language |

---

## MCP Server (5 Stdio Tools + Hosted Streamable HTTP)

- **Hosted Live MCP endpoint**: `https://www.chaladshop.store/mcp/sandbox`
- **Local Stdio MCP** (manifests included in `.claude-plugin/`, `.cursor-plugin/`, `.grok-plugin/`, `mcp.json`, and `glama.json`):

```json
{
  "mcpServers": {
    "monty-mcp-sandbox": {
      "command": "uvx",
      "args": ["chaladshop-monty-mcp-sandbox", "mcp"]
    }
  }
}
```

| Tool | Inputs | Behavior |
|---|---|---|
| `sandbox_audit` | `{code?, path?, language?, profile?, sarif?}` | Audit Python/shell code against `MS001`–`MS010` (JSON or SARIF 2.1.0) |
| `sandbox_eval` | `{code, inputs?, profile?, timeout_s?, max_memory_mb?}` | Audit fail-closed + execute safe Python in isolated zero-env subprocess |
| `sandbox_policy_check` | `{policy_json?, policy_path?}` | Validate a sandbox capability policy JSON (0–100 hardening score) |
| `sandbox_explain` | `{rule}` | Explain any rule (`MS001`–`MS010`) with remediation & bad/good examples |
| `sandbox_scaffold_policy` | `{profile?, extra_imports?, timeout_s?, max_memory_mb?}` | Generate a hardened starter capability policy JSON (read-only) |

---

## Open-Core (MIT) vs Pro Pack ($39 One-Time)

The CLI, all 10 rules (`MS001`–`MS010`), isolated safe-eval runner, SARIF 2.1.0 export, and 5-tool stdio MCP server are **MIT-licensed forever**.

Need enterprise sandbox rollout packs in minutes? Visit [chaladshop.store](https://www.chaladshop.store) for the **monty-mcp-sandbox Pro Pack ($39 one-time)** shipping 8 production files:
1. `sandbox-policy-profiles.json` — 32 curated capability profiles for fintech, healthcare, data-science, SaaS, CI, and multi-tenant LLM code execution.
2. `redteam-escape-corpus.jsonl` — 100 labelled adversarial Python/shell escape & clean regression cases covering dunder chains, SSRF, resource bombs, and secret access.
3. `seccomp-linux-profile.json` — Hardened Linux seccomp-bpf syscall allowlist profile for defense-in-depth container deployments.
4. `python-gateway-middleware.py` — Drop-in fail-closed Python tool-execution middleware enforcing per-tenant budgets and audit logs.
5. `ci-github-sandbox-gate.yml` — Drop-in GitHub Actions PR gate with SARIF 2.1.0 Code Scanning upload and red-team CI regression job.
6. `pre-commit-config.yaml` — Local pre-commit hook scanning agent-generated scripts before commit.
7. `enterprise-hardening-playbook.md` — Architecture & zero-trust deployment guide covering AST gates, subprocess rlimits, Monty Rust integration, and seccomp.
8. `LICENSE-PRO.txt` — Commercial team license + free v1.x updates.

---

MIT License · Copyright (c) 2026 [Chaladshop AI Tools](https://www.chaladshop.store)
