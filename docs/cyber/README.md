# Cyber assessment guides

OpenCyber records scope, runs bounded tests, stores evidence and writes findings. The [root README](../../README.md) covers install and quick start; [FORK.md](../../FORK.md) covers how the fork is maintained.

OpenCyber exposes two modes (`assessment` and `free`) and 11 native HTTP and API assessment tools. They run from a clean install without Kali, Docker, Podman, WSL or browser downloads. Full operation and assessment guides are listed under Active guides below. Older design records and retired-tool guides are kept as historical records and state their own limits; they are not installation instructions.

## Verified state

- Latest verified release: `v2.6.5-cyber.30` on Windows x64 and Linux x64. The release workflow verified the packaged binaries before publication.
- Published default mode: `free`. `assessment` is selected explicitly with `--assessment`, `OPENCYBER_MODE=assessment` or an assessment profile.
- Packaged release verification on Windows x64 and Linux x64 covers clean install, upgrade from the previous release, the synthetic two-audit baseline, an incomplete capture, findings validation and independent review, interruption/resume, session and writeup export, and restore into an isolated copy without changing the original databases. The release workflow runs this before publication.
- Cross-release comparison uses the Windows x64 binaries `v2.6.5-cyber.29` and `v2.6.5-cyber.30` with the same model, prompt, data, step budget and deadline; deterministic fixture results are reported separately. Provider billing prices are not configured, so cost is reported as unknown rather than zero. The methodology, tables, failures and limits live in [evaluation](evaluation.md).
- The current catalog is exact: 11 callable native names. Retired tools have no callable replacement; historical rows and permissions remain readable through [tool name migration](tool-migration.md).

## Active guides

| Document | What it covers |
| --- | --- |
| [Getting started](getting-started.md) | Install, isolated profiles, modes, recording scope, clean-install workflow and exports |
| [Modes and migration](modes.md) | Current default mode, quick start for both modes, effective-mode checks and migration from retired modes |
| [Architecture](architecture.md) | Runtime, the cyber layer, the decision chain, roles and data ownership |
| [Tool reference](tools.md) | The 11 native tools with their risk class per action and the guide for each |
| [Opening old audits](opening-old-audits.md) | Reopen previous profiles, sessions, evidence and reports safely |
| [Tool name migration](tool-migration.md) | Historical tool names, stored-history resolution and persisted permission rules |
| [Storage](storage.md) | Evidence archive, schema migrations, export and purge |
| [Free mode](free-mode.md) | The default operator mode that removes scope, role, permission and instruction gates |
| [Approvals](approval.md) | R2 actions, operator prompts and refusal reasons |
| [HTTP](http.md) | Request, replay, compare, scope, rate limits and evidence |
| [Proxy](proxy.md) | Intercepting HTTP(S) proxy, request and response editing, drops, synthetic responses and rules |
| [HTTP sequence](http-sequence.md) | Leased web identities, cookie jar, multi-step extraction and assertions |
| [Evaluation](evaluation.md) | Historical matched model comparison, cross-release audit comparison and scoring limits |
| [Roadmap](roadmap.md) | Current state, limits and next tracks |

## Historical records

These documents preserve earlier delivery decisions, retired tools and compatibility behavior. Current user-facing behavior is described by the active guides above.

| Document | What it records |
| --- | --- |
| [Implementation plan](plan.md) | Historical delivery phases, acceptance tests and engagement migration |
| [Toolset design](toolset.md) | Historical target catalog, risk classes and design rules |
| [Audit corrections](audit.md) | Historical controlled-mode corrections, provenance and findings design |
| [Harness](harness.md) | Historical diagnostics, exports, evaluation workflow and harness corrections |
| [Coordination](coordination.md) | Durable tasks, hypotheses, coverage and role permissions before tasks were retired |
| [Coverage and runtime](coverage-runtime.md) | Attack Surface Graph, obligation compiler, oracles, benchmark and retired managed runtime |
| [Attack surface](attack-surface.md) | ASG node and edge kinds, static ingestion and gaps |
| [Obligations](obligations.md) | Rule packs, coverage cells and the unknown register |
| [Coverage gates](coverage.md) | The compiled unknown register and report-integrity gates |
| [Authorization](authz.md) | The retired bodyless BOLA/BFLA matrix and controls |
| [Advice](advice.md) | Critic reviews, variant analysis, conditions and chains |
| [Credentials](credentials.md) | Retired brokered credential labels and custody design |
| [Network](network.md) | Historical scoped runtime network controls |
| [Scoreboard](scoreboard.md) | Pinned corpus and coverage gates |
| [Signed runtime](runtime.md) | Retired managed Kali runtime backends and installation |
| [Discovery](discovery.md), [Services](services.md), [Host](host.md), [Database](database.md), [Directory](directory.md), [Cloud](cloud.md), [Code review](code-review.md), [Binary](binary.md), [Surfaces](surfaces.md), [Fuzz](fuzz.md), [Advisory](advisory.md), [Supply chain](supply-chain.md), [Interact](interact.md), [Browser](browser.md), [Web validation](web-validation.md), [Kali](kali.md), [Container](container.md), [Directory auth](directory-auth.md) | Retired module guides retained for historical data compatibility |
