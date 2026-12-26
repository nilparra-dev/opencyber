<h1 align="center">
  <img src=".github/assets/opencyber.svg" alt="OpenCyber" width="420">
</h1>

<p align="center"><strong>The open source cybersecurity harness.</strong></p>

<p align="center">
  <a href="https://github.com/nilparra-dev/opencyber/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/nilparra-dev/opencyber?style=flat-square"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/github/license/nilparra-dev/opencyber?style=flat-square"></a>
  <a href="https://opencyber.tech"><img alt="Website" src="https://img.shields.io/badge/website-opencyber.tech-b4232d?style=flat-square"></a>
</p>

OpenCyber is a terminal agent for authorized web and API security testing. Give it a target you own or have written permission to test; it records scope, tests one hypothesis at a time with scoped HTTP requests, and writes a report where every confirmed finding carries the request, the response and the steps that reproduce it.

It is built on [opencode](https://github.com/anomalyco/opencode), which provides the agent runtime, TUI, model providers and session storage. OpenCyber adds explicit engagement scope, durable evidence, 11 native assessment tools, findings validation, independent review and offline report export. It runs from a clean install without Kali, Docker, Podman, WSL or a browser download.

> [!WARNING]
> Use OpenCyber only against systems you own or have written permission to test. Read the [authorized use policy](https://opencyber.tech/authorized-use) before you start.

## Install

OpenCyber publishes prebuilt binaries for Linux x64 and Windows x64.

```bash
# Linux
curl -fsSL https://opencyber.tech/install | bash
```

```powershell
# Windows (PowerShell)
irm https://opencyber.tech/install.ps1 | iex
```

The installer places `opencyber` in `~/.opencyber/bin`. On Windows it adds that directory to your user `PATH`; on Linux it prints the line to add to your shell profile. To pin a release:

```bash
curl -fsSL https://opencyber.tech/install | OPENCYBER_VERSION=2.6.5-cyber.30 bash
```

```powershell
$env:OPENCYBER_VERSION = "2.6.5-cyber.30"; irm https://opencyber.tech/install.ps1 | iex
```

Prebuilt archives and `SHA256SUMS` are on [Releases](https://github.com/nilparra-dev/opencyber/releases). `opencyber --version` prints the upstream version with the fork marker, for example `2.6.5 (Cyber)`. Before publishing a release, CI verifies packaged installs and the synthetic audit workflow on Windows and Linux.

## Quick start

`opencyber` starts in `free` mode, where every exposed tool is available without scope, role or approval gates. For scoped client work, start an isolated profile in `assessment` mode:

```bash
cd /path/to/your/project
bun script/fork-cyber-profile.ts --assessment /path/to/audit-profile -- opencyber
```

The flag selects the hardened mode before anything loads; the launcher keeps its own data, configuration, state and evidence. By default `opencyber` is independent of the official `opencode` install: it uses `~/.config/opencyber`, its own `opencode-cyber.db`, `cyber` TUI state and data/cache/state/temporary roots. Save the approved scope in the profile's `config/opencode/cyber/scope.jsonc`, or approve a session scope with `packages/core/script/fork-cyber-authorize.ts`. The [modes guide](docs/cyber/modes.md) and [getting started](docs/cyber/getting-started.md) cover both modes and the exact commands.

Declare the engagement, then ask for the audit:

```text
Record an engagement for staging.example.com and api.staging.example.com.
Exclude admin.staging.example.com. I own this target and authorize testing.
Map the web app, test one hypothesis at a time, and write the report to ./report.
```

The agent records scope with `engagement`, observes with `notes`, sends authorized requests with `request`, `sequence`, `replay` and `compare`, controls intercepted traffic with `proxy`, stores and verifies evidence with `evidence`, records and reviews findings with `findings`, checks its role and permissions with `capabilities`, and exports with `report`. See the [tool reference](docs/cyber/tools.md) and [architecture](docs/cyber/architecture.md).

### Evidence and vulnerability writeups

Every execution and artifact is archived in `evidence.sqlite`. `evidence` verifies stored bytes before showing redacted previews, `findings` binds candidates to completed evidence, validation and independent review, and `/writeup` with `report` exports Markdown, HTML and an optional PDF offline from archived evidence. Private notes and captures not linked to a finding are excluded by default; a preview lists the exact inclusion manifest before writing. No runtime, container engine, WSL or browser is installed or downloaded on first run. If you configure an external Browse MCP yourself it is optional, counted apart from the 11 native tools and never added automatically.

## What a run produces

- **Scope first.** Hosts, CIDR ranges, services, exclusions and rate limits are structured operator data enforced by the harness, not text in the prompt.
- **Evidence, not prose.** Executions and artifacts are stored outside the model context, and findings link back to the request and response that proved them.
- **Hypotheses and coverage.** The report lists what was tested, what was ruled out and what remains unexamined, and says `Coverage not evaluated` when no coverage was recorded.
- **Clean install, verified history.** The 11 native tools run without Kali, Docker, Podman, WSL or browser downloads. Historical findings, analyzer reports and evidence remain readable and verifiable; see [opening old audits](docs/cyber/opening-old-audits.md).
- **Your model.** Use any provider opencode supports, including existing logins and configuration.

A finding in a report looks like this:

```text
HIGH  Broken access control on /api/invoices/{id}

GET /api/invoices/1042
Cookie: session=<user B>
200 OK  { "customer": "user A", "total": 1840.00 }

Fix: verify that the invoice belongs to the session's account before returning it.
```

## Current limits

- OpenCyber assesses authorized web and API targets. The 11 native tools cover engagement, notes, evidence, findings, reporting, capabilities, scoped HTTP request/replay/compare/sequence and a local HTTP/1.1 intercepting proxy. It is not an operating-system sandbox and it cannot verify that the authorization behind a scope is real.
- Retired discovery, browser, Kali, cloud, container, binary, source-review and surface tools remain readable as history but are not installed or callable.
- `free` mode removes scope, role, approval and instruction gates; the evidence store, redaction, rate limits and deadlines remain. `assessment` adds recorded scope, roles, ceilings and approvals up to R2.
- The latest packaged audit verification and cross-release results are recorded in [evaluation](docs/cyber/evaluation.md) and the [cyber guides index](docs/cyber/README.md).

## Documentation

| Topic | Guide |
| --- | --- |
| Install, profiles and first assessment | [Getting started](docs/cyber/getting-started.md) |
| Default mode, both quick starts and migration | [Modes and migration](docs/cyber/modes.md) |
| All cyber guides and reference | [Cyber assessment guides](docs/cyber/README.md) |
| How the runtime, policy and evidence fit together | [Architecture](docs/cyber/architecture.md) |
| The 11 native tools and risk classes | [Tool reference](docs/cyber/tools.md) |
| Opening previous sessions and evidence | [Opening old audits](docs/cyber/opening-old-audits.md) |
| Recorded evaluations and limits | [Evaluation](docs/cyber/evaluation.md) |
| Fork maintenance, sync and ledger | [FORK.md](FORK.md) |
| Historical design records | [Implementation plan](docs/cyber/plan.md), [toolset design](docs/cyber/toolset.md) |

Each guide states its verified limits. Laboratory fixtures are not capability claims. Live cloud accounts, emulators, devices, radio equipment and physical OT validation remain outside the current native workflow.

## Requirements

- Linux x64 or Windows x64 for the prebuilt binary.
- A model provider configured in `~/.config/opencyber/`, or an interactive login on first run.
- Permission to test the target.
- No container runtime, WSL distribution or browser installation is required. Report PDF rendering uses an already-installed Chrome, Edge or Chromium only when available; Markdown and HTML always export offline.

## Relationship to opencode

OpenCyber is a fork of [opencode](https://github.com/anomalyco/opencode) that follows its V2 releases. Upstream supplies the session engine, permissions, compaction and provider integrations; every fork change is recorded in [FORK.md](FORK.md). OpenCyber runs as an independent service with its own sessions, configuration, TUI state and data, cache, state and temporary directories. Its built-in OpenCode provider keeps working, so signing in with an OpenCode account keeps the OpenCode Go subscription models.

## Contributing

Read [FORK.md](FORK.md) and [AGENTS.md](AGENTS.md) before changing code, then follow [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities through [SECURITY.md](SECURITY.md), never in a public issue.

## License

MIT. See [LICENSE](LICENSE). The upstream opencode copyright notice is retained.
