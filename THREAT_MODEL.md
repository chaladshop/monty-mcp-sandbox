# Threat Model — monty-mcp-sandbox v1.0.0

`monty-mcp-sandbox` defends developer workstations, CI runners, and agent tool servers against untrusted AI-generated Python and shell snippets.

## Assets Protected
- Host environment variables and credentials (`OPENAI_API_KEY`, `STRIPE_API_KEY`, `AWS_SECRET_ACCESS_KEY`, SSH keys).
- Host filesystem integrity (blocking reads of `/etc/passwd`, `~/.ssh`, `.env`, and preventing disk writes).
- Network perimeter & cloud instance metadata endpoints (`169.254.169.254`, internal loopback services).
- CPU, RAM, and wall-clock availability against infinite loops, fork bombs, and exponential allocations.

## Threats & Mitigations

| Threat | Mitigation |
|---|---|
| **Privileged stdlib/system imports** | Fail-closed import allowlist (`MS001`) enforced both statically (AST) and dynamically via guarded `__import__` inside the child worker. |
| **Dynamic code compilation & reflection** | Blocks `eval`, `exec`, `compile`, `__import__`, `getattr`, `setattr`, `globals`, `locals`, `vars`, `dir`, `open`, and 3-arg `type()` (`MS002`). |
| **Python object-graph dunder escapes** | Blocks all `__dunder__` attribute access plus generator/coroutine/frame introspection (`gi_frame`, `cr_frame`, `f_globals`, `f_builtins`) (`MS003`). |
| **Destructive shell commands & piping** | Static shell analyzer blocks `rm -rf`, `curl \| sh`, `/dev/tcp`, `nc -e`, subshell substitution, and process-spawning calls (`MS004`). |
| **Filesystem traversal & sensitive paths** | Blocks `../`, `/etc/passwd`, `/proc/`, `~/.ssh`, `.env`, `open()`, and `pathlib` I/O (`MS005`), plus runs child workers in an empty temp dir with `RLIMIT_FSIZE=0`. |
| **Network egress & SSRF** | Blocks network modules, shell network binaries, and cloud metadata / outbound URLs (`MS006`). |
| **CPU / RAM / stdout exhaustion** | Static detection of infinite loops, huge exponents, and massive sequence multiplies (`MS007`) combined with subprocess `RLIMIT_CPU`, delta `RLIMIT_AS`, bounded stdout writer, and hard wall-clock timeout. |
| **Secret environment leakage** | Static detection of `os.environ`/`os.getenv`/`printenv` and hardcoded key patterns (`MS008`), plus child subprocess spawned with an empty environment (`PYTHONHASHSEED=0` only). |
| **Deserialization & FFI RCE** | Blocks `pickle`, `marshal`, `shelve`, unsafe `yaml.load`, `ctypes`, `cffi`, and `mmap` (`MS009`). |
| **Malformed input or policy bypass** | Fail-closed on syntax errors, oversized payloads, oversized ASTs, or disallowed languages (`MS010`), plus `sandbox_policy_check` to audit policy files. |

## Honest Limitations
- Pure-Python AST + subprocess rlimits provide strong defense-in-depth for developer workflows and CI, but multi-tenant hostile code execution in production should additionally pair `monty-mcp-sandbox` with kernel isolation (seccomp-bpf, gVisor, Firecracker, or the Rust `pydantic-monty` VM backend).
- Shell mode is strictly audit-only; `sandbox_eval` never executes shell commands.
