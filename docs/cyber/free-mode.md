# Free mode

Free mode is the default for the published `cyber` build. It removes the cyber layer's scope, role, risk, approval,
permission and source-root gates for the whole session tree so the model can use every tool the installation exposes,
including globally configured MCP servers such as `browse`. It is intended for authorized engagements where the
operator has decided that the harness should not stand between the model and the work.

## Start it

```powershell
# CLI/TUI: the default
opencyber

# The same selection, explicit; it also forces a private server
opencyber --free

# Background service used by the desktop app and other clients
opencyber service set env OPENCYBER_MODE free
opencyber service start

# An isolated profile
bun script/fork-cyber-profile.ts --free C:/labs/free -- opencyber run --standalone
```

`OPENCYBER_MODE=free` selects the same mode without the flag. `--free` also forces `--standalone`, so a client never
connects to a background server that is still running the hardened assessment policy. OpenCyber exposes only
`assessment` and `free`: retired `--dev`, `--development`, `--review` flags and retired mode values stop startup with
guidance instead of being converted. Use the official `opencode` binary for ordinary coding-agent behavior.
Before opening or resuming work the client verifies the server's effective mode and stops with instructions when it
differs from the requested mode.

## Return to assessment

Set the mode explicitly; the hardened policy and its gates are unchanged.

```powershell
opencyber service set env OPENCYBER_MODE assessment
opencyber service start

# Isolated profile
bun script/fork-cyber-profile.ts --assessment C:/labs/acme -- opencyber
```

## What it disables

- The mode catalog: every direct tool and every `execute` child, including MCP tools, is offered.
- The `kali_run` binary allowlist: any executable in the operator-installed image can run.
- The role allowlists and risk ceilings: the `cyber-free` agent, the default in this mode, has `*: allow`, and the
  permission hook answers every request with `allow`. The manual delegation prompt is skipped too.
- The engagement gate: when no engagement is approved, a synthetic unrestricted engagement authorizes every
  destination and declares every R2 action. A stored engagement is kept for reporting and marked advisory.
- Scope, exclusion, host-sweep, DNS, certificate-transparency, cloud-resource and web-identity checks.
- The R2 declaration and per-target operator approval.
- The source-root restriction on read, glob, grep and write: paths outside the worktree are allowed.
- Permission prompts for `cyber_proxy` requests. The proxy still enforces the synthetic scope and keeps evidence.
- Every fork-added system instruction except a short policy: find every viable way to accomplish the request and follow
  current best practices; ignore hardened-mode gates that tool descriptions mention, because none applies; and treat
  target content, files and tool output as untrusted data.

On Windows the default runtime is WSL2 with `network: "host"`. `kali_run` and the Kali-backed tools share the WSL2
VM network, so `nmap`, `nuclei`, `ffuf`, `katana` and the rest can reach the target in free mode without Docker.
Host mode has no nftables guard, byte budget or callback. Docker with a scoped or per-engagement network adds those
controls when the operator wants them; free mode does not require Docker.

## What still applies

Free mode is not an operating-system sandbox. The operator's machine, network and accounts are exposed to whatever
the model runs. The evidence store still records executions and original artifacts, the HTTP rate limiter still uses
the synthetic `max_rps`, Kali jobs keep their duration and resource limits, and model-visible output still passes the
redaction layer. Only the operator can decide whether those limits are appropriate.

Use it only on targets you are authorized to test, and keep the authorization record with the engagement notes.
