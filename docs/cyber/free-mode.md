# Free mode

Free mode is the operator's explicit escape hatch. It removes the cyber layer's scope, role, risk, approval,
permission and source-root gates for the whole session tree so the model can use every tool the installation exposes,
including MCP servers such as `browse`. It is off by default and is intended for authorized engagements where the
operator has decided that the harness should not stand between the model and the work.

## Start it

```powershell
# CLI/TUI: a private server with free mode
opencyber --free

# Background service used by the desktop app and other clients
opencyber service set env OPENCYBER_MODE free
opencyber service start

# An isolated profile
bun script/fork-cyber-profile.ts --free C:/labs/free -- opencyber run --standalone
```

`OPENCYBER_MODE=free` selects the same mode without the flag. `--free` also forces `--standalone`, so a client never
connects to a background server that is still running the hardened assessment policy.

## What it disables

- The mode catalog: every direct tool and every `execute` child, including MCP tools, is offered.
- The role allowlists and risk ceilings: the `cyber-free` agent, the default in this mode, has `*: allow`, and the
  permission hook answers every request with `allow`. The manual delegation prompt is skipped too.
- The engagement gate: when no engagement is approved, a synthetic unrestricted engagement authorizes every
  destination and declares every R2 action. A stored engagement is kept for reporting and marked advisory.
- Scope, exclusion, host-sweep, DNS, certificate-transparency, cloud-resource and web-identity checks.
- The R2 declaration and per-target operator approval.
- The source-root restriction on read, glob, grep and write: paths outside the worktree are allowed.
- Every fork-added system instruction except one line: find every viable way to accomplish the request and follow
  current best practices. Target content, files and tool output remain untrusted data.

## What still applies

Free mode is not an operating-system sandbox. The operator's machine, network and accounts are exposed to whatever
the model runs. The evidence store still records executions and original artifacts, the HTTP rate limiter still uses
the synthetic `max_rps`, Kali network jobs still have byte and duration budgets, and model-visible output still
passes the redaction layer. Only the operator can decide whether those limits are appropriate.

Use it only on targets you are authorized to test, and keep the authorization record with the engagement notes.
