# Getting started

This guide takes you from a fresh install to a first scoped assessment of a local lab. It assumes you are authorized to test the target. OpenCyber records scope and enforces it, but it cannot check that the authorization behind it is real.

## Requirements

- Windows x64 or Linux x64 for the released binary.
- A model provider account. Any provider OpenCode supports works, and Anthropic also accepts a Claude Pro/Max login.
- For the operator scripts used below: a clone of this repository and [Bun](https://bun.sh) at the version in `package.json` (`packageManager`).
- Optional: the assessment runtime for Kali jobs (Windows uses WSL2; Linux uses rootless Podman) and a Chromium executable for browser identities. Docker Desktop is not required.

## Install

Windows:

```powershell
irm https://raw.githubusercontent.com/nilparra-dev/opencyber/custom/script/fork-install.ps1 | iex
```

Linux:

```bash
curl -fsSL https://raw.githubusercontent.com/nilparra-dev/opencyber/custom/script/fork-install.sh | bash
```

The script installs `opencyber` into `~/.opencyber/bin` and adds it to `PATH`. Set `OPENCYBER_VERSION` (for example `2.2.7-cyber.1`) to pin a release. The binary checks this repository's releases on start and shows an `/update` notice when there is a newer one. It never installs on its own. Run `opencyber upgrade` or use the notice to update.

## Pick a profile and a mode

By default `opencyber` is independent of the official `opencode` install: it keeps its own `opencode-cyber.db` database, `~/.config/opencyber` configuration, `cyber` TUI state and its own data/cache/state/temporary roots. It starts in `free` mode: every tool the installation exposes is available, while project configuration, plugins, MCP servers and `AGENTS.md` from the working directory are still not loaded. Run `opencyber --dev`, or set `OPENCYBER_MODE=development`, for ordinary coding-agent behavior. Set `OPENCYBER_MODE=assessment` for the hardened scoped policy. For anything with client data, start an isolated profile in `assessment` mode. From the repository root:

```powershell
bun script/fork-cyber-profile.ts --assessment C:/labs/acme -- opencyber
```

```bash
bun script/fork-cyber-profile.ts --assessment /srv/labs/acme -- opencyber
```

The profile directory must be absolute. The launcher gives the process its own data, configuration, cache, state, database and temporary paths, and sets `OPENCYBER_MODE` before anything loads. Use the same command prefix for every later command against that profile (`opencyber service stop`, `opencyber session export ...`) so it finds the right background service.

| Mode          | What it allows                                                                                              |
| ------------- | ----------------------------------------------------------------------------------------------------------- |
| `development` | Ordinary OpenCode access plus the cyber tools up to R1. The model can write scope                           |
| `review`      | Source and evidence inspection and code review (R0). Target extensions and instructions are data            |
| `assessment`  | Scoped HTTP, browser, Kali and surface tools up to R2. Scope changes become proposals the operator approves |
| `free`        | Default. Every exposed tool and permission, including R2 and MCP servers. No scope, role or approval gate |

A new profile has no logins. Authenticate inside it the first time (`/connect` in the TUI, or `opencyber auth login opencode` from the CLI). If you use Anthropic with a subscription, choose "Claude Pro/Max". To use the OpenCode Go models, choose the OpenCode account; the device login is stored in opencyber's own database.

## Move sessions from opencode

`opencyber` does not read the official `opencode.db` (F-004). Sessions, configuration and credentials are separate. The first start after this split also moves the fork-owned database, evidence, credential key, service registration and `cyber` TUI state from the old shared roots. Official files are never moved. If a move is refused because the old background service still holds a file, stop it and start `opencyber` again.

| Data                | Default location                                             |
| ------------------- | ------------------------------------------------------------ |
| Sessions database   | `~/.local/share/opencyber/opencode-cyber.db`                 |
| Evidence            | `~/.local/share/opencyber/opencyber/evidence.sqlite`         |
| Configuration       | `~/.config/opencyber`                                        |
| State, service, key | `~/.local/state/opencyber`                                   |
| Cache               | `~/.cache/opencyber`                                         |
| Temporary           | `$TMP/opencyber` (for example `%TEMP%\opencyber` on Windows) |

Sessions from the shared era (or from the official install) are exported and imported one at a time:

```powershell
opencode session export <session-id> > session.json
opencyber session import session.json
```

The import keeps the transcript and its export metadata; it does not copy credentials, provider configuration or TUI state. Sign in again for every provider you use. The default export profile is `redacted`; choose `private` explicitly only on a private machine.

Configuration is separate too: create `~/.config/opencyber/opencode.json` for non-secret settings, or copy your existing `~/.config/opencode/opencode.json` and review it first. API keys and OAuth credentials are stored per install and must be added again.

If you already used an older `opencyber` build that shared `opencode.db`, export its sessions before upgrading, or export them afterwards with the official `opencode` binary, which still sees that database. Stop the old background service before replacing the binary if it is not managed by the updater.

## Check the setup

Diagnose the profile before touching a target. These commands only read and write the profile's configuration:

```powershell
bun packages/core/script/fork-cyber-setup.ts --profile C:/labs/acme
bun packages/core/script/fork-cyber-setup.ts --profile C:/labs/acme --runtime
```

`--runtime` also inspects the configured engine (Docker, Podman, WSL2, Lima or remote SSH), the pinned image and the network with read-only commands. Inside a session, the model can call `cyber_capabilities` for the same diagnosis plus what each role is allowed to call. A valid configuration is not proof that a backend starts, only that it is set up.

## Record the scope

The agent works only against an explicit engagement. Write the manifest yourself, with real values:

```jsonc
{
  "engagement": "local-api-lab",
  "authorized_by": "operator",
  "authorization_ref": "local-lab-plan",
  "scope": {
    "domains": ["localhost", "127.0.0.1", "::1"],
    "cidrs": [],
    "excluded": [],
  },
  "rules_of_engagement": {
    "no_dos": true,
    "max_rps": 2,
    "window": "local lab session",
    "contact": "operator",
  },
}
```

In an assessment profile, save it as `config/opencode/cyber/scope.jsonc` inside the profile directory. Files under the target's own `.opencode/cyber` are treated as data in hardened modes, so they cannot grant scope.

To approve a scope for one session instead, save the manifest as JSON outside the target and run this from your terminal. The last argument is the expected current revision, `0` for a new record:

```powershell
bun packages/core/script/fork-cyber-authorize.ts C:/labs/acme ses_example C:/labs/scope.json 0
```

The model cannot run this command. For a single web service, `packages/core/script/fork-cyber-web-scope.ts` writes a service-only proposal from a URL. The scope fields (typed targets, services, S3 resources and exclusions) are described in the [plan](plan.md#phase-1-usage-and-migration).

## Optional backends

- **Kali jobs.** Run `opencyber runtime setup`. On Windows it installs a managed WSL2 rootfs and never uses Docker Desktop; on Linux it uses rootless Podman. Then run `opencyber runtime doctor`. The TUI shows a `/runtime` notice and the same dialog when setup is needed. Outside free mode, `kali_run` only accepts allowlisted binaries. See the [signed runtime](runtime.md), the [Kali guide](kali.md) and the [network controls](network.md).
- **Browser identities.** Register a Chromium executable with `fork-cyber-setup.ts --chromium <path>`. See the [browser guide](browser.md).

Code review, offline artifact analysis and the HTTP tools work without Docker.

## Run an assessment

Start the TUI in your profile and describe the work in plain language. The primary agent reads the engagement, plans tasks with `cyber_tasks`, and delegates to phase agents. Delegation is manual by default: you approve each subagent call, or switch with `/subagents automatic`.

You can also start with `/audit <target>`. The command checks the approved engagement before anything runs. If the engagement covers the target, it starts the exhaustive assessment runbook. If it does not, the agent records a scope proposal and stops before sending traffic; approve the proposal with `fork-cyber-authorize.ts` and run `/audit` again. `/audit` without a target resumes work against the current engagement. Intrusive R2 actions still require their own operator approval.

Every tool call is checked against mode, role, risk and scope before it runs, and the decision is logged. Evidence lands in the profile's `evidence.sqlite`. A finding can only be confirmed after a `cyber-validate` task reproduces it. `cyber_report` gives the counts and pending coverage for the final report.

## Export and clean up

```powershell
bun script/fork-cyber-profile.ts --assessment C:/labs/acme -- opencyber session export <session-id> --standalone --profile analysis --reasoning=false
```

Exports are `redacted` by default. Use `private` for the original transcript or `analysis` for a technical trace with requests and evidence references. Stop the profile's service before you back up or purge its evidence. The [storage guide](storage.md) covers export, archive and purge.

## Next steps

- [Tool reference](tools.md) for what each tool does and its risk class.
- [Architecture](architecture.md) for how the policy, backends and data fit together.
- The [module guides](README.md#guides) for each target type.
