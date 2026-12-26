# OpenCyber roadmap

Updated 26 December 2026. OpenCyber is the authorized web and API assessment harness built on OpenCode V2. The current product surface is two modes and 11 native tools; the final catalog and mode behavior are the baseline for the next work.

## Current state

- **Modes:** `assessment` (recorded scope, role lanes, ceilings up to R2, operator approvals, audit workspace) and `free` (the published default; every exposed tool, no cyber scope, role, risk, approval or source-root gate). Retired `review` and `development` values stop startup with guidance. See [modes](modes.md) and [free mode](free-mode.md).
- **Tools:** exactly 11 native names — `engagement`, `notes`, `evidence`, `findings`, `report`, `capabilities`, `request`, `replay`, `compare`, `sequence`, `proxy`. The versioned native contract and architecture test enforce the catalog, roles, policies, risk decisions, direct routes, input repair, hooks and post-compaction catalog. See [tool reference](tools.md).
- **Evidence and workspace:** `evidence.sqlite` at schema 20 stores executions, artifacts with SHA-256 verification, notes with structured metadata and references, findings with validation and independent review, decisions, approvals, historical rows and workspace proposals. Each top-level audit has a stable workspace with `notes/`, `research/`, `reports/` and `tmp/`.
- **Report:** `report` is offline and read-only; writeups export Markdown, HTML and optional PDF when a browser is already present, exclude private notes and unlinked captures by default, support preview without writing, and report `Coverage not evaluated` when no coverage was recorded.
- **Clean install:** no Kali, Docker, Podman, WSL, container engine or browser download is required. Historical records from retired tools remain readable through `evidence` and `report`.
- **Release verification:** `fork-release` gates publication on `verify-windows` and `verify-linux`. Both run the packaged audit verifier from a clean install, an upgrade from the previous release, the synthetic two-audit baseline, interruption/resume, session and writeup export, and restore into an isolated copy with original databases intact. See [evaluation](evaluation.md) for the current cross-release results and known limits.

Phase 0–6 of the `plan-nucleo` work are complete: automatic upstream releases, report corrections, the two-mode model with workspace permissions, the 11-tool catalog and short names, per-tool polish (engagement proposals, structured notes, evidence previews, confirmation readiness, report preview, complete request metadata, explicit replay confirmation, comparison verdicts, sequence progress, loopback proxy lifecycle), and full validation (mode/migration docs, packaged audit workflow, cross-release comparison and published guides). Detailed historical design records remain in [plan](plan.md), [toolset](toolset.md), [audit corrections](audit.md), [harness](harness.md) and the other historical documents listed in the [guides index](README.md#historical-records).

## Architecture decisions in force

- **ADR-01 (updated):** `opencyber` selects `assessment` or `free` before application modules load and never loads target project configuration, plugins, MCP servers or `AGENTS.md` in either OpenCyber mode. The published default is `free`; official `opencode` keeps ordinary coding behavior. The internal `development` mode remains for foreign channels and source builds only.
- **ADR-02 (historical):** Kali and host script execution designs are retired. No current native tool starts a container, WSL distribution or host shell; historical records remain readable.
- **ADR-03:** bounded automatic delegation remains available with hard caps (four concurrent, sixteen per delegating session); an approved engagement may lower them. Manual delegation stays per invocation.
- **ADR-04:** artifact payloads stay inside `evidence.sqlite`; move large payloads outward only when real engagements make the database large enough to matter.
- **ADR-05:** `opencyber` keeps its own sessions database, `~/.config/opencyber` configuration, `cyber` TUI state and data/cache/state/temporary roots; sessions from shared-era installs move with export/import and credentials are recreated by signing in.

## Current limits

- Targets are authorized web and API services; OpenCyber is not an OS sandbox and does not verify that a scope is real.
- `proxy` accepts HTTP/1.1 only; WebSocket upgrades, HTTP/2 and non-HTTP CONNECT tunnels are reported as unsupported.
- Retired tools have no callable replacement or alias. Historical rows, permissions and reports stay readable through [tool migration](tool-migration.md) and [opening old audits](opening-old-audits.md).
- Model evaluation is bounded to the published synthetic cases and model settings; provider billing prices are not configured, so cost is reported as unknown. Results are not a general model ranking.
- Live cloud accounts, emulators, devices, radio equipment and physical OT validation remain outside the current native workflow.

## Next tracks

1. **Model ergonomics and evidence:** measure repeated matched-budget audits with the current 11-tool catalog, record prompt/tool errors, interventions, known usage and latency, and tune context and bookkeeping without weakening confirmation or integrity gates.
2. **Web and API depth:** extend request/sequence/proxy workflows, authenticated multi-identity coverage and deterministic local labs while keeping the catalog small and the risk classes explicit.
3. **Optional future surfaces:** add new native tools only with reproducible local labs, clear limits and contract tests; current non-web/API surfaces stay historical until then.

## Fitness functions

- The native tool contract and architecture suites enforce the 11-name registry, mode policy, roles, permissions, per-action risk, routes, repair, hooks and compaction catalog.
- `script/fork-ledger-check.ts` enforces the fork ledger against upstream.
- `fork-ci` requires typecheck, tests, the current cyber contract/delivery lab and the ledger before merge; `fork-release` requires packaged audit verification on Windows and Linux before publishing.
