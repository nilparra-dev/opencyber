# Modes and migration

OpenCyber exposes only two modes: `assessment` and `free`. The published `cyber` build and the profile launcher default to `free`. Changing that default requires its own decision and pull request; this guide records the current value.

| Mode | Selection | What it enforces |
| --- | --- | --- |
| `free` | Default for `opencyber`, the profile launcher and the `cyber` service | Every tool the installation exposes, including configured MCP servers. No scope, role, risk, approval, permission or source-root gate. The evidence store, redaction, HTTP rate limits and body bounds still apply. It is not an operating-system sandbox. |
| `assessment` | `--assessment`, `OPENCYBER_MODE=assessment` or `--assessment` on the profile launcher | The 11 native HTTP and API tools within recorded scope, role lanes, risk ceilings up to R2, scope proposals and operator approval for R2 actions and external report destinations. |

Both modes require authorization from the operator. Scope and mode are policy, not proof that the target is authorized.

## Quick start

### Free

```powershell
# CLI/TUI, published default
opencyber

# Explicit selection; it also forces a private server
opencyber --free

# Background service used by the desktop app and other clients
opencyber service set env OPENCYBER_MODE free
opencyber service start

# Isolated profile
bun script/fork-cyber-profile.ts --free C:/labs/free -- opencyber run --standalone
```

```bash
# Linux profile launcher
bun script/fork-cyber-profile.ts --free /srv/labs/free -- opencyber run --standalone
```

`opencyber` starts in `free` when neither a flag nor `OPENCYBER_MODE` selects a mode. `--free` and `OPENCYBER_MODE=free` make the choice explicit. The rest of the free-mode behavior and its limits live in [free mode](free-mode.md).

### Assessment

```powershell
# Isolated profile; the launcher sets the mode before anything loads
bun script/fork-cyber-profile.ts --assessment C:/labs/acme -- opencyber

# Direct CLI selection
opencyber --assessment
$env:OPENCYBER_MODE = "assessment"; opencyber

# Background service used by the desktop app and other clients
opencyber service set env OPENCYBER_MODE assessment
opencyber service start
```

```bash
# Linux profile launcher
bun script/fork-cyber-profile.ts --assessment /srv/labs/acme -- opencyber
```

The profile holds its own data, configuration, scope and evidence. Save the manifest as `config/opencode/cyber/scope.jsonc` inside the profile, or approve a session scope with `packages/core/script/fork-cyber-authorize.ts`. See [getting started](getting-started.md#pick-a-profile-and-a-mode) for the scope fields and approval commands.

### Verify the effective mode

The server reports its effective mode on `/api/info`. The CLI startup notice and TUI home and session footers show it. Before opening or resuming work the client compares the requested mode with the server's answer and stops with recovery instructions when they differ or the server reports none. Explicit `--assessment` and `--free` run a private server, so a shared background service started in another mode cannot decide the policy.

## Migration from `review` and `development`

`review` and `development` are no longer OpenCyber modes. Retired flags and values stop startup with guidance instead of being converted to a mode with different permissions.

| Previous use | Now |
| --- | --- |
| `--review`, `OPENCYBER_MODE=review`, an old `review` profile | Stop startup with guidance. Choose `--assessment` for scoped work or `--free` for unrestricted work. An old read-only profile is never upgraded automatically to a more permissive session; open existing sessions only after choosing the mode explicitly. |
| `--dev`, `--development`, `OPENCYBER_MODE=development`, an old `development` profile | Stop startup with guidance on OpenCyber. Use the official `opencode` binary for ordinary coding-agent behavior, project plugins, MCP servers and `AGENTS.md` from the working directory. Foreign OpenCode channels and source builds keep the internal `development` behavior; it is not an OpenCyber CLI, profile or service mode. |
| Read-only finding review | Use `findings` with the `review` action as an authorized reviewer (`findings_review` permission, normally the `cyber-critic` role). Review remains independent of validation and does not need a separate mode. Read-only roles keep `evidence`, `report` and `capabilities` without write or traffic actions. |
| A shared background service started with a retired mode | Set its mode explicitly with `opencyber service set env OPENCYBER_MODE assessment` or `free`, stop old processes, and start the service again. A client that reaches a server in another mode stops with instructions rather than reusing it. |

Retired profiles, sessions and evidence are left in place. Reopening an old session reads its recorded transcript and does not execute old tool calls again. Historical tool names resolve to the current catalog when a replacement exists; see [tool name migration](tool-migration.md). Reports and evidence from older versions remain readable through `evidence` and `report`; [opening old audits](opening-old-audits.md) covers backups, forward schema migration and isolated restore.
