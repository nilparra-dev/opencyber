# Attack Surface Graph store

The surface graph is the durable inventory the obligation compiler reads: addressable assets, the inputs they accept, the threats and invariants that apply to them, the tests the surface requires, and what the engagement could not see. This guide covers the schema and repository added for Track A1. It does not describe a native tool yet; the [coverage and runtime](coverage-runtime.md) plan covers sections 4.2, 4.3 and 4.9.

## Scope

`packages/core/src/fork-cyber/surface-graph.ts` owns six entity tables plus the obligation evidence link:

| Table           | Purpose                                                                                                 |
| --------------- | ------------------------------------------------------------------------------------------------------- |
| `surface_asset` | One addressable node: host, service, route, identity, object, and the other node kinds from section 4.3 |
| `surface_input` | One input location on an asset: path, query, body or header parameter, file field, and its sink         |
| `threat`        | One abuse case or invariant tied to an asset                                                            |
| `obligation`    | One required test with its class, oracle, risk, priority and execution state                            |
| `coverage_cell` | Derived counts per asset and class; rebuilt by `coverage()`                                             |
| `unknown`       | Why an applicable cell is not tested, with its blocker and next action                                  |

Edges from section 4.3 (`resolves_to`, `exposes`, `shares_sink_with`, ...) are not stored yet. The compiler can still link an asset to its inputs and threats, which covers the runtime-to-code join this wave needs.

## Engagement isolation

Every table uses the engagement owner as the first key column:

```text
surface_asset(owner, id) PRIMARY KEY
surface_input(owner, id) PRIMARY KEY, FOREIGN KEY(owner, asset) -> surface_asset
threat(owner, id) PRIMARY KEY, FOREIGN KEY(owner, asset) -> surface_asset
obligation(owner, id) PRIMARY KEY, FOREIGN KEY(owner, asset), FOREIGN KEY(owner, input)
obligation_evidence(owner, obligation, artifact) PRIMARY KEY
coverage_cell(owner, asset, class) PRIMARY KEY
unknown(owner, asset, class) PRIMARY KEY
```

A child foreign key always includes the owner, so an id cannot resolve across engagements even when a caller supplies one by mistake. Every read, write and delete filters on `owner`. There is no unscoped query.

## Assets, inputs and threats

`upsertAsset` takes `owner`, `id`, `kind`, `locator`, `provenance` and `confidence`, plus optional `first_seen` and `last_seen` millisecond timestamps.

- A repeated upsert with the same id, kind and locator updates provenance, raises confidence when the new evidence is stronger, and moves `last_seen` forward. It never lowers a confirmed node to likely or candidate.
- A different kind or locator for an existing id fails. Ids are graph identities, not mutable labels; use a new id when the asset changes.
- `first_seen` is preserved.

`upsertInput` links to an existing asset and stores `location`, `name`, `type`, `constraints`, `required`, `auth`, `ownership`, `sink` and `canonicalization`. It is idempotent for the same asset; a different asset for the same input id fails. `required` is stored as 0/1 and returned as a boolean.

`upsertThreat` stores `category`, `abuse_case`, optional `invariant` and `source`. It follows the same id-stability rule.

The lists are deterministic. Each call returns an Effect; the examples omit the run step.

```ts
const graph = ForkCyberSurfaceGraph.make(sql)
graph.upsertAsset({
  owner,
  id: "route:order-read",
  kind: "route",
  locator: "GET /api/orders/{id}",
  provenance: "spec",
  confidence: "confirmed",
})
graph.upsertInput({
  owner,
  id: "input:order-id",
  asset: "route:order-read",
  location: "path",
  name: "id",
  required: true,
  auth: "required",
  ownership: "order",
})
graph.listAssets(owner) // ordered by kind, locator, id
graph.listInputs(owner) // ordered by asset, location, name, id
graph.listThreats(owner) // ordered by asset, id
```

## Obligations and the task claim

An obligation stores `asset`, optional `input`, `class`, `oracle`, `risk`, `priority`, `equivalence_key` and `rule_id`. The initial state is `derived`; the compiler may pass `planned` or `not_applicable`.

`upsertObligation` updates the definition (input, oracle, risk, priority, equivalence key) only while the obligation is `derived`, `planned` or `not_applicable`. A claimed or terminal obligation keeps the definition it ran with, so recompiling a rule pack cannot rewrite recorded coverage. The asset, class and rule id are identity and cannot change for an existing id.

There is one execution lock: the existing `cyber_task` claim. The task key is deterministic:

```text
obligation:<obligation id>
```

`claimObligation` does not create a second lock. It updates the obligation only when coordination already holds an active task with that key for the same owner, session and agent. The SQL is one `UPDATE` with an `EXISTS` check, so concurrent callers cannot both win.

`completeObligation` requires all of:

1. The obligation is `claimed` by this session and agent.
2. The task `obligation:<id>` is `completed` by the same session and agent with the same outcome.
3. The evidence list is non-empty, deduplicated, and every artifact is linked in `cyber_task_evidence` for that task.

The obligation then stores the outcome as its state and links the accepted artifact ids in `obligation_evidence`. A completion cannot precede its task, disagree with the task outcome, or cite an artifact from another task or engagement.

`blockObligation` moves pending or claimed work to `blocked` with a reason. The claimant can block its own work; the primary session (`session === owner`) can also close abandoned child work. Terminal obligations cannot be blocked or reclaimed. There is no release or retry transition in this repository; coordination owns retry through a successor task.

```ts
const key = ForkCyberSurfaceGraph.taskKey("obl-bola") // "obligation:obl-bola"
store.coordination.run(actor, {
  action: "create",
  key,
  asset,
  procedure: "authz_object",
  phase: "cyber-exploit-web",
  hypothesis,
})
store.coordination.run(actor, { action: "claim", key, revision: 1 })
graph.claimObligation({ ...actor, id: "obl-bola" })
// run the probe through the task, then:
store.coordination.run(actor, {
  action: "complete",
  key,
  revision: 2,
  outcome: "supported",
  rationale,
  evidence: [artifact],
})
graph.completeObligation({ ...actor, id: "obl-bola", outcome: "supported", rationale, evidence: [artifact] })
```

## Coverage

`coverage(owner)` rebuilds `coverage_cell` from `obligation` in one transaction and returns a snapshot:

```ts
{
  cells: [{ asset, class, applicable, tested, supported, refuted, unknown, blocked, not_applicable, gap }],
  assets: [{ asset, applicable, tested, supported, refuted, unknown, blocked, not_applicable, gap }],
  classes: [{ class, applicable, tested, supported, refuted, unknown, blocked, not_applicable, gap }],
  gaps: [{ asset, class, missing, reasons: [{ reason, blocker, next_action }] }],
}
```

| Count        | Rule                                                                                |
| ------------ | ----------------------------------------------------------------------------------- |
| `applicable` | Obligations whose state is not `not_applicable`                                     |
| `tested`     | `observed`, `supported` and `refuted`                                               |
| `unknown`    | `applicable - tested`; includes planned, claimed, running, inconclusive and blocked |
| `blocked`    | `blocked`; a subset of `unknown`                                                    |
| `gap`        | `applicable - tested`                                                               |

A tested cell with a stale `unknown` row is not a gap: the gap list is derived from the counts, then the matching reasons are attached. Nothing but `coverage()` writes `coverage_cell`.

The snapshot in `coverage_cell` is a cache. It can be stale until the next call; `computed_at` records when the last rebuild ran. The report shape is intentionally split by asset and by class, as section 4.9 requires; a single aggregate percentage hides a zero on the asset that matters.

## Unknowns

`upsertUnknown({ owner, asset, class, reason, blocker?, next_action? })` writes one row per cell. A newer reason replaces the older one, preserving `created_at`; the register does not accumulate duplicate explanations.

`unknowns(owner)` returns the rows ordered by asset and class. `clearUnknown(owner, asset, class)` removes one and reports whether it existed.

The compiler should write an unknown row for applicable work it has not scheduled; the executor should write one for a blocked or inconclusive cell. There is no automatic pruning: when a cell becomes tested, the caller that closes the work clears the stale row. The foreign key requires the asset to exist first.

## SQLite compatibility

The schema and queries work on SQLite 3.39.4:

- No `jsonb`, `->>` or `unixepoch()`.
- `RETURNING` (3.35+), upsert (3.24+), `IS NOT` and scalar `MAX` are used.
- Timestamps are supplied from JavaScript in milliseconds; no database clock function is required.
- Composite foreign keys include `owner`; `PRAGMA foreign_keys = ON` is required, as the store already sets it.

## Wiring

The repository is not exposed by the plugin in this wave. The orchestrator adds:

1. The next migration step in `packages/core/src/fork-cyber/store-migrations.ts`, with `up: ForkCyberSurfaceGraph.migrate(sql, version)`. `migrate` defaults to 14, but `finding_metadata` already uses 14 in the current tree, so call `migrate(sql, 15)` unless that step is renumbered instead. Do not wrap it in another transaction; `migrate` already uses one, like the coordination initializer at version 3.
2. `const surfaceGraph = ForkCyberSurfaceGraph.make(sql)` in `packages/core/src/fork-cyber/store.ts`, returned as `surfaceGraph`.
3. Purge in `packages/core/src/fork-cyber/store-archive.ts`, in this order:
   `obligation_evidence`, `coverage_cell`, `unknown`, `obligation`, `threat`, `surface_input`, `surface_asset`.
   Without these deletes, `purge` leaves the graph behind and a later read can still see the engagement's assets.
4. Export: add the same tables to the archive so export and import remain symmetric. This wave does not change the archive format.

The obligations tool still has to create and claim the `obligation:<id>` task through coordination before calling `claimObligation`. That keeps role, phase, revision and permission checks in the existing claim path.

## Tests

From `packages/core`:

```sh
bun test test/plugin/fork-cyber-surface-graph.test.ts
bun typecheck
```

The test opens a real fork database through `ForkCyberStore.open`, opens one or two additional SQLite clients over the same file, and runs the migration twice. It covers:

- Schema and index creation, the default `user_version = 14`, and idempotent migration.
- Repeated asset, input and threat upserts, confidence precedence, stable ids and owner isolation.
- Concurrent obligation claims across two clients, the task-claim precondition, completion ordering and evidence scoping.
- Coverage cells, per-asset and per-class sums, gaps with reasons, stale reasons excluded from gaps, and rebuild idempotence.
- Unknown row replacement, clearing, owner isolation and the asset foreign key.

Local result on Windows with Bun 1.4.4: 4 tests passed, 38 assertions. `bun typecheck` passed across the core package.

## Limits

- Surface edges are not modelled yet. An asset-to-asset edge table is the next schema change.
- The repository does not create tasks, choose phases or enforce role permissions. A caller can create any task through coordination and then claim the obligation; the obligations tool must bound which classes map to which phase.
- `closed` is not a separate state. Terminal outcomes are `observed`, `supported`, `refuted` and `inconclusive`, recorded with `completed_at`. There is no reopen or retest transition.
- Coverage counts obligations one by one. `equivalence_key` is stored for the compiler, but the repository does not collapse equivalent inputs into one cell.
- Unknown rows are explicit. Coverage does not prune a stale reason after the cell becomes tested, and `coverage_cell` is only refreshed when `coverage()` runs. An unknown row for an asset/class with no obligations is visible in `unknowns()` but does not create a coverage cell, because the denominator is obligations.
- Input `constraints`, `sink` and `canonicalization` are free text until the classifier and sink schema land.
- The node-kind and confidence vocabularies are SQL `CHECK` lists. Adding a kind requires a table rebuild migration, as with the credential-kind migrations.
- `purge` and archive export must be extended with the new tables before this repository is enabled in a shipped build.
