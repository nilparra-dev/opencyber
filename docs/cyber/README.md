# Cyber assessment guides

OpenCyber records scope, runs bounded tests, stores evidence and writes findings. The [root README](../../README.md) covers install and quick start; [FORK.md](../../FORK.md) covers how the fork is maintained.

Start with [getting started](getting-started.md) to run a first scoped assessment, or [architecture](architecture.md) to change the code. Phase 3 leaves 11 native HTTP and API assessment tools that run from a clean install without Kali, Docker, Podman, WSL or browser downloads. Guides for retired tools document historical data compatibility and are not installation instructions. The [active roadmap](roadmap.md) lists the next tracks; the [implementation plan](plan.md) and [toolset design](toolset.md) are the historical records they replace. Every guide states its verified limits. Laboratory fixtures are not capability claims.

## Reference

| Document | What it covers |
| --- | --- |
| [Getting started](getting-started.md) | Install, isolated profiles, modes, recording scope, clean-install workflow and exports |
| [Modes and migration](modes.md) | Current default mode, quick start for both modes, effective-mode checks and migration from retired modes |
| [Architecture](architecture.md) | Runtime, the cyber layer, the decision chain, roles and data ownership |
| [Coverage and runtime](coverage-runtime.md) | Attack Surface Graph, obligation compiler, oracles, benchmark, managed audit runtime and delivery plan |
| [Attack surface](attack-surface.md) | ASG node and edge kinds, static ingestion, gaps and the A1 corpus benchmark |
| [Obligations](obligations.md) | Rule packs, the deterministic compiler, coverage cells and the unknown register |
| [Coverage gates](coverage.md) | The compiled unknown register, report-integrity gates, fixture and CLI |
| [Authorization](authz.md) | The bodyless BOLA/BFLA matrix, its oracle, controls and the crAPI procedure |
| [Fuzz](fuzz.md) | Operator profiles, Schemathesis and Nuclei adapters, offline imports and the two-step sequence |
| [Advice](advice.md) | Critic reviews, variant analysis, finding conditions and the chain engine |
| [Signed runtime](runtime.md) | Historical record of the retired managed Kali runtime: digest-pinned toolbox installation, Docker, rootless Podman, Windows WSL2, macOS Lima and remote SSH backends, cosign identity, status and doctor, publishing and rollback. No current native tool requires it and the TUI `/runtime` install prompt is removed |
| [Tool reference](tools.md) | The 11 native tools with their risk class per action and the guide for each |
| [Tool name migration](tool-migration.md) | Historical tool names, stored-history resolution and persisted permission rules |
| [Roadmap](roadmap.md) | Active architecture decisions, triage outcomes and Tracks 0 to 5 |

## Guides

| Guide | What it covers |
| --- | --- |
| [Implementation plan](plan.md) | Historical delivery phases, acceptance tests, current limits and migration |
| [Toolset design](toolset.md) | Historical target catalog, risk classes, design rules and planned work |
| [Audit corrections](audit.md) | Controlled modes, provenance, findings and remaining backend work |
| [Harness](harness.md) | Diagnostics, exports, evidence access and the evaluation workflow |
| [Storage](storage.md) | Evidence archive, schema migrations, export and purge |
| [Coordination](coordination.md) | Durable tasks, hypotheses, coverage and role permissions |
| [Approvals](approval.md) | R2 actions, operator prompts and refusal reasons |
| [Free mode](free-mode.md) | The default operator mode that removes scope, role, permission and instruction gates |
| [Credentials](credentials.md) | Brokered labels and credential custody |
| [Network](network.md) | Destinations, exclusions, rates, byte budgets, per-engagement network, runtime SSRF callback and browser CDP isolation |
| [Evaluation](evaluation.md) | Matched model comparisons and scoring |
| [Scoreboard](scoreboard.md) | Pinned corpus, coverage metrics, gates and baseline recording |

## Web

| Guide | What it covers |
| --- | --- |
| [HTTP](http.md) | Request, replay, compare, scope, rate limits and evidence |
| [Proxy](proxy.md) | Intercepting HTTP(S) proxy, request and response editing, drops, synthetic responses and rules |
| [HTTP sequence](http-sequence.md) | Leased web identities, cookie jar, multi-step extraction and assertions |
| [Interact](interact.md) | OAST tokens, callbacks and polling |
| [Browser](browser.md) | Historical isolated Chromium identities, checkpoints and traffic capture; historical screenshots remain readable without a browser |
| [Web validation](web-validation.md) | R2 validators, oracles and validation records |

## Execution

| Guide | What it covers |
| --- | --- |
| [Kali](kali.md) | Historical container jobs, image builds, artifacts and resource limits; retired in Phase 3 |
| [Host](host.md) | Linux host audit and privilege configuration review |
| [Container](container.md) | Dockerfile, runtime and image review |
| [Database](database.md) | Unauthenticated, configuration and credential tests |

## Surfaces and review

| Guide | What it covers |
| --- | --- |
| [Discovery](discovery.md) | Passive DNS, certificates, host sweeps and fingerprints |
| [Services](services.md) | Bounded TCP service inventory |
| [Surfaces](surfaces.md) | TLS, SSH, identity, cloud, mobile, binary, wireless and OT |
| [Directory](directory.md) | Read-only directory service assessment |
| [Directory auth](directory-auth.md) | R2 directory authentication and cracking |
| [Binary](binary.md) | Offline ELF analysis and reproduction |
| [Cloud](cloud.md) | Offline configuration review and live read-only inventory |
| [Code review](code-review.md) | Source snapshots, SARIF import and SCA |
| [Advisory](advisory.md) | Pinned advisory snapshots and matching rules |
| [Supply chain](supply-chain.md) | Pinned OSV snapshots, CycloneDX SBOM, VEX and image inventories |
