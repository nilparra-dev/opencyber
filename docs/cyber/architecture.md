# Architecture

OpenCyber is a fork of OpenCode V2 with a security assessment layer on top. OpenCode provides the engine: sessions, the runner, permissions, compaction, providers and the TUI. The fork adds explicit scope, a risk policy, controlled execution backends, durable evidence and phase agents. The unit of work is an assessment session, not a code project.

It is not an operating system sandbox, it does not prove that a scope is real, and it does not replace human review of a report. It runs on the OpenCode engine and its own background service, database, configuration, state and directory tree; the built-in OpenCode provider keeps the Go subscription models available after signing in.

This page describes how the pieces fit. [`FORK.md`](../../FORK.md) covers how the fork follows upstream, and the [guides](README.md#guides) cover each module.

## Context

```mermaid
flowchart LR
  operator([Operator]) -->|TUI or CLI| client[opencyber client]
  client --> server[OpenCode server<br/>channel cyber]
  server --> models[(Model providers)]
  server --> plugin[ForkCyberPlugin]
  plugin --> backends[Scoped HTTP client, proxy,<br/>sequences and local evidence]
  backends --> targets[(In-scope targets)]
  server --> opencodedb[(opencode-cyber.db)]
  plugin --> evidencedb[(evidence.sqlite)]
```

The `opencyber` binary is the client. The engine runs in a local background server (`opencode serve --service` on the `cyber` channel), so tools run in the server and not in the TUI. The server opens SQLite, talks to the model and starts the backends. Evidence stays on the operator's machine. Each top-level assessment session also gets a stable audit workspace with `notes/`, `research/`, `reports/` and `tmp/` folders under the profile; raw evidence stays in `evidence.sqlite` outside those editable folders.

## Runtime

A normal OpenCode session goes prompt, server, `Session.prompt`, inbox, runner. The model receives the base context, `AGENTS.md`, skills and project instructions, then calls tools through the upstream permission system. Everything lands in `opencode-cyber.db` and the TUI follows it over SSE.

A cyber session adds this on top:

- The mode (`assessment` or `free`; the published build defaults to `free`; the internal `development` mode serves foreign channels and source builds) is chosen before the process starts. Free mode is documented in [free-mode.md](free-mode.md).
- The engagement, its scope and its rules of engagement go into the context.
- The tool catalog is filtered by role and risk ceiling.
- Each call passes the `execute.before` gate, gets a decision, asks for R2 approval if needed, and is captured.
- The backend runs it and produces artifacts, which feed tasks, findings and the report.

### What the fork changes in each layer

| Layer             | Upstream OpenCode V2                                                       | What the fork adds or changes                                                                                                           |
| ----------------- | -------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| CLI and TUI       | `packages/cli`, `packages/tui`: entry point, commands, Solid TUI, client   | Wordmark, ` (Cyber)` version, own updater, independent state (F-004), assessment profile launcher, export profiles                      |
| Server            | `packages/server`: HttpApi, auth, SSE, Location middleware                 | Session export handler and transfer contract. The rest is untouched                                                                     |
| Core              | Session runner, agents, tools, permissions, plugins, compaction, MCP       | `ForkCyberPlugin`, process policy, hardened file access, attempt tracing, tool input repair, manual delegation                          |
| Providers         | `packages/ai` protocols and providers                                      | Claude Pro/Max OAuth plugin (F-002)                                                                                                     |
| Data              | `opencode.db`: sessions, messages, credentials, projects, permissions      | `opencode-cyber.db` for OpenCyber, plus a separate `evidence.sqlite`; the official install's database is not read                   |
| Clients           | Web app, desktop, session UI, SDK                                          | Auto-approval and permission model adjustments in `app`. Desktop untouched                                                              |
| Build and release | Bun build, `latest` and `beta` channels, npm                               | `cyber` channel build, GitHub Releases, Windows verification, own installer and updater                                                 |
| CI                | Upstream workflows on hosted and Blacksmith runners (disabled in the fork) | `fork-*` workflows on `ubuntu-latest`: typecheck, tests, current contract/delivery lab, ledger, release, runner recovery |

Every change to an upstream file is recorded in the [ledger](../../FORK.md#7-ledger-of-fork-changes-to-upstream-code), and CI fails when one is missing.

## The cyber layer

The cyber layer is a built-in plugin that hooks into the OpenCode session lifecycle, not a separate service. It reads best as a stack:

| Plane       | What it holds                                                                        |
| ----------- | ------------------------------------------------------------------------------------ |
| Operator    | Authority and configuration that live outside the model: profile, scope, approvals   |
| Integration | Session lifecycle hooks: context, `execute.before`, `execute.after`, compaction      |
| Policy      | Mode, role, risk class, scope and approval                                           |
| Domains     | 11 typed tools grouped by target type, listed in the [tool reference](tools.md)      |
| Backends    | Bounded execution: scoped HTTP client, capture proxy, sequences and local evidence; historical runtime records stay readable |
| Evidence    | Artifacts, decisions, tasks, coverage and findings, across all planes                |

The code lives in `packages/core/src/fork-cyber/` (one module per domain), with tool registrations and the session hooks under `packages/core/src/fork-cyber/tools/`. `packages/core/src/plugin/fork-cyber.ts` is the thin plugin entrypoint. Tests are in `packages/core/test/plugin/fork-cyber*.test.ts`.

What is stored: the input and output of every non-administrative execution, binary artifacts with hashes, provenance, effective scope, allow and deny decisions, approvals, findings, validation and independent reviews, plus historical tasks, coverage and retired-tool artifacts. Current work uses the 11 native tools listed in the [tool reference](tools.md).

What is not stored: model reasoning or provider secrets. Secrets recorded historically inside evidence remain protected by the same redaction and access rules; retired runtime internal state was never stored.

## What happens in a tool call

The decision happens before execution. A denied call sends no traffic and opens no execution record. An allowed call opens its execution record before touching the target.

```mermaid
sequenceDiagram
  participant M as Model
  participant G as Cyber gate
  participant O as Operator
  participant E as Executor
  participant T as Target
  participant D as evidence.sqlite
  M->>G: tool call
  G->>D: write decision (allow or deny)
  alt denied
    G-->>M: refused_by_policy, no traffic
  else R2 action
    G->>O: approval prompt (action and target)
    O-->>G: approve for 10 minutes
  end
  G->>D: open execution record
  G->>E: run
  E->>E: scope, budget, claim
  E->>T: bounded request or job
  T-->>E: response
  E->>D: original bytes and hashes
  E-->>M: redacted preview and artifact IDs
```

The gate checks, in order:

1. Mode: `assessment` or `free` on OpenCyber (internal `development` on foreign channels and source builds).
2. Role: can this agent call this tool?
3. Action: is the variant declared with a risk class?
4. Ceiling: do the mode and the phase allow that risk?
5. Declaration: for R2, does the engagement declare the action?
6. Approval: for R2, is there a current operator approval?

Then the executor checks:

1. Scope: the exact host, CIDR, service or resource.
2. Budget: `max_rps`, bytes, connections and duration.
3. Claim: a phase worker needs an active task.

Each decision, allowed or denied, is written to `cyber_decision` before anything else happens. The table is append-only, enforced by a trigger. The model never sees raw credential values. It gets redacted previews of at most 8,000 characters and artifact IDs it can pass to `evidence`, which verifies stored bytes before previewing them.

## Policy

### Modes

`assessment` and `free` both disable target configuration, plugins, MCP servers, agents and instruction discovery before the Location starts, so a reviewed repository cannot load its own extensions. `assessment` scopes the 11 native HTTP and API tools and enforces roles, ceilings, declarations and approvals; `free` leaves the exposed global catalog unrestricted and is the published default. Neither mode installs or requires Kali, Docker, Podman, WSL or a browser. The server reports its effective mode on `/api/info`; clients verify it matches the requested mode before opening or resuming an audit and display the active mode in the startup notice and TUI footers. The internal `development` mode keeps ordinary OpenCode access and project discovery for foreign channels and source builds; it is not an OpenCyber mode. Retired `review` and `development` values stop OpenCyber startup with guidance, and profiles are never upgraded automatically. The [audit corrections](audit.md#controlled-modes) explain the details.

Modes are policy, not a process sandbox. Approved operator plugins keep the service's OS permissions.

### R2 approval

An R2 action runs only when all of this is true:

- The session is in `assessment` mode.
- The agent's phase ceiling reaches R2.
- The engagement declares the exact action in `rules_of_engagement.validation`.
- The operator approves that action on that target.

The approval lasts ten minutes and there is no "always". It does not prove that the target is a lab (`environment: laboratory` is a manifest attestation), it does not identify the operator cryptographically, and it covers origin plus path without the query string. See the [approval guide](approval.md).

### Roles and ceilings

| Agent               | Ceiling | Main lane                                                          | Can confirm findings          | Notes                                                                  |
| ------------------- | ------- | ------------------------------------------------------------------ | ----------------------------- | ---------------------------------------------------------------------- |
| primary (top-level) | By mode | Full assessment set plus delegation                                | Yes, with validation evidence and an independent critic support review | Only agent that can propose or change scope. In assessment it proposes |
| `cyber-recon`       | R1      | Observe: read, glob, grep, HTTP GET/HEAD/OPTIONS                    | No                            | Never exploits. No shell or replay                                  |
| `cyber-enum`        | R1      | Read, notes, evidence and HTTP requests                            | No                            | Produces candidates for exploitation                                   |
| `cyber-exploit-web` | R2      | HTTP replay, sequence and proxy                                    | Only with validation and an independent critic review | No host shell                                                           |
| `cyber-exploit-net` | R2      | HTTP request and offline evidence analysis                         | Only with validation and an independent critic review | No web tools                                                           |
| `cyber-postex`      | none    | None                                                               | No                            | No tools until a lab VM tier with per-action approval exists           |
| `cyber-validate`    | R2      | HTTP, evidence and findings validation                             | After an independent critic review | Reproduces from scratch and does not improve the finding          |
| `cyber-critic`      | R0      | Read evidence and report; record `findings` review verdicts          | No                            | Must be a different session from validation; never sends traffic        |
| `cyber-code-review` | R0      | Read local source, notes, evidence and findings                    | No                            | Historical source-review records; never runs project code              |
| `cyber-report`      | R0      | Read-only: historical coverage, findings, report                   | No                            | Never changes scope, notes, findings or the environment                |

The role lanes are in `packages/core/src/fork-cyber/roles.ts` and the risk table in `packages/core/src/fork-cyber/decision.ts`.

## Data

There are two databases with different owners and lifecycles.

**`opencode-cyber.db`** is OpenCyber's own OpenCode database, under `~/.local/share/opencyber`. It holds sessions, messages, events, credentials, projects, permissions and schedules, including the full transcript of an assessment with its targets and results. It is separate from the official install's `opencode.db` (F-004); upstream owns its migrations and the fork avoids touching them. Deleting a chat does not delete cyber evidence.

**`evidence.sqlite`** belongs to the harness and lives in `~/.local/share/opencyber/opencyber` (or the profile's data root). It holds engagements, notes, executions, artifacts, findings, reviews, proposals, historical tasks and coverage, decisions, approvals, sealed credentials, budgets and attempt traces, at schema version 20. Schema 20 adds structured `note_metadata` (kind and validated references) and durable `engagement_proposal` rows; finding reviews, conditions, variants, chains and chain links remain stored for historical reports. Each artifact has a SHA-256 hash. `cyber_decision` and `cyber_credential_lease` are append-only by trigger. Export and purge are manual and need the server stopped. The [storage guide](storage.md) covers the lifecycle and [opening old audits](opening-old-audits.md) covers forward migration and backups.

### Shared and isolated profiles

| Resource               | Default `opencyber`                                          | Isolated profile (`script/fork-cyber-profile.ts`)   |
| ---------------------- | ------------------------------------------------------------ | --------------------------------------------------- |
| Sessions and logins    | `opencode-cyber.db`, independent of the official install     | The profile's own database                          |
| Evidence               | `~/.local/share/opencyber/opencyber/evidence.sqlite`         | `<profile>/data/opencode/opencyber/evidence.sqlite` |
| Configuration          | `~/.config/opencyber`                                        | `<profile>/config/opencode`                         |
| TUI state              | `~/.local/state/opencyber`, `cyber` channel                  | `<profile>/state/opencode`, own channel             |
| Engagement credentials | Sealed in `evidence.sqlite`, key in `~/.local/state/opencyber/opencyber` | Key and database inside the profile    |
| Recommended for        | Assessments; `--assessment` for scoped work or `--free` for unrestricted work; official `opencode` for ordinary coding | Assessments with client data and isolated state     |

Engagement credentials are encrypted with AES-256-GCM, with the owner, label and kind as associated data. The key is kept in the state directory, apart from the database. On POSIX the file mode is forced to 0600. On Windows the profile ACL protects it. The isolated profile launcher sets a `077` umask on POSIX and keeps its root at `0700`, so the database, evidence and artifacts it creates stay user-only as well.
