# Getting started

This guide takes you from a fresh install to a first scoped assessment of a local lab. It assumes you are authorized to test the target. OpenCyber records scope and enforces it, but it cannot check that the authorization behind it is real.

## Requirements

- Windows x64 or Linux x64 for the released binary.
- A model provider account. Any provider OpenCode supports works, and Anthropic also accepts a Claude Pro/Max login.
- For the operator scripts used below: a clone of this repository and [Bun](https://bun.sh) at the version in `package.json` (`packageManager`).
- No Kali, Docker, Podman, WSL, container engine or browser installation is required.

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

By default `opencyber` is independent of the official `opencode` install: it keeps its own `opencode-cyber.db` database, `~/.config/opencyber` configuration, `cyber` TUI state and its own data/cache/state/temporary roots. OpenCyber exposes only two modes: `free` (the published default, where every exposed tool is available but project configuration, plugins, MCP servers and `AGENTS.md` from the working directory are not loaded) and `assessment` (the hardened scoped policy). Set `OPENCYBER_MODE=assessment` or pass `--assessment` for the hardened policy. Retired flags such as `--dev`, `--development` and `--review`, and retired mode values, stop startup with guidance instead of being converted; use the official `opencode` binary for ordinary coding-agent behavior. The [modes guide](modes.md) covers both quick starts, effective-mode checks and migration from retired modes. For anything with client data, start an isolated profile in `assessment` mode. From the repository root:

```powershell
bun script/fork-cyber-profile.ts --assessment C:/labs/acme -- opencyber
```

```bash
bun script/fork-cyber-profile.ts --assessment /srv/labs/acme -- opencyber
```

The profile directory must be absolute. The launcher gives the process its own data, configuration, cache, state, database and temporary paths, and sets `OPENCYBER_MODE` before anything loads. Use the same command prefix for every later command against that profile (`opencyber service stop`, `opencyber session export ...`) so it finds the right background service.

| Mode         | What it allows                                                                                              |
| ------------ | ----------------------------------------------------------------------------------------------------------- |
| `assessment` | The 11 native HTTP and API assessment tools within scope up to R2. Scope changes become proposals the operator approves |
| `free`       | Default. Every tool and permission, including R2 and configured MCP servers. No scope, role or approval gate |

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

If you already used an older `opencyber` build that shared `opencode.db`, export its sessions before upgrading, or export them afterwards with the official `opencode` binary, which still sees that database. Stop the old background service before replacing the binary if it is not managed by the updater. [Opening old audits](opening-old-audits.md) covers backups, forward schema migration and isolated restore for previous profiles and evidence.

## Check the setup

Diagnose the profile before touching a target. This command only reads and writes the profile's configuration:

```powershell
bun packages/core/script/fork-cyber-setup.ts --profile C:/labs/acme
```

Inside a session, the model calls `capabilities` to inspect its role catalog, workspace permissions and the optional browser configuration used for PDF export. The 11 native tools need no container engine, WSL distribution or runtime setup.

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

## Clean-install runtime

All 11 native tools run without Kali, Docker, Podman, WSL, a container engine or an automatically downloaded browser component. The first run only starts OpenCyber with its normal update check; it does not download a Kali rootfs, container image, browser or MCP package. Historical Kali, browser, cloud and analyzer records remain readable through `evidence` and `report`. Report export works offline; when an already-installed Chrome, Edge or Chromium is available it may additionally render PDF, otherwise HTML and Markdown are produced.

## Run an assessment

Start the TUI in your profile and describe the work in plain language. The primary agent reads the engagement, sends scoped HTTP requests and sequences, records observations and blockers with `notes`, and delegates when useful. Delegation is manual by default: you approve each subagent call, or switch with `/subagents automatic`.

Every tool call is checked against mode, role, risk and scope before it runs, and the decision is logged. Evidence lands in the profile's `evidence.sqlite`. A finding can only be confirmed after a supported validation record is bound to the candidate revision with completed output evidence and an independent reviewer supports that revision. `findings` records candidates, validation and reviews; `report` gives the counts and pending coverage for the final report; `/writeup` exports the report bundle offline.

## Export and clean up

```powershell
bun script/fork-cyber-profile.ts --assessment C:/labs/acme -- opencyber session export <session-id> --standalone --profile analysis --reasoning=false
```

Exports are `redacted` by default. Use `private` for the original transcript or `analysis` for a technical trace with requests and evidence references. Stop the profile's service before you back up or purge its evidence. The [storage guide](storage.md) covers export, archive and purge.

## Next steps

- [Tool reference](tools.md) for what each tool does and its risk class.
- [Architecture](architecture.md) for how the policy, backends and data fit together.
- The [module guides](README.md#guides) for each target type.
