# Obligations and coverage (A2)

> **Historical record.** Obligation compilation tools are retired; historical projections remain readable through `report`. See the [tool reference](tools.md) and [roadmap](roadmap.md).

This is the A2 deliverable of [coverage and runtime](coverage-runtime.md#track-a-coverage). It turns the recorded attack surface graph (ASG) into deterministic, reviewed test obligations and reports coverage by asset and class. It is the compiler and coverage layer, not a vulnerability scanner: a supported obligation is a validated hypothesis, not a finding.

The `cyber_obligations` tool is retired in Phase 3. Historical `obligation`, `rule_pack`, input, unknown and derived cell rows remain readable through `report.obligation_coverage` and `coverage_gate`; no current tool compiles, claims or completes obligations. A new report with no compiled obligations declares `Coverage not evaluated`.

Status: implemented and verified against a loopback laboratory. The crAPI run is **not** performed or claimed here, and state-changing authorization remains gated behind R2 (see [authz](authz.md)). The local lab is the mechanism proof; it is not a capability claim for any real application.

## What the compiler reads

1. The ASG's `route` assets and their `surface_input` rows, historically written by `cyber_surface_map`.
2. The three frozen rule packs in `packages/core/src/fork-cyber/rule-packs.ts`.
3. The task and evidence tables written by the coordination layer.

The compiler never reads a prompt. The model cannot choose a rule pack, an image, a scope or an applicable class; it can only run the compiled work and record what happened.

## Rule packs

A pack has an `id`, a `version`, a reviewed title and source, a reviewer and date, and one or more rules. Each rule declares:

- `when`: `asset`, `method`, `body`, `auth`, `location` and `ownership` conditions.
- `require`: class, oracle, risk, phase, equivalence strategy and `healthy_control: "required"`.

The built-ins are:

| Pack id | Version | Class | Oracle | When (summary) |
| --- | --- | --- | --- | --- |
| `web-json-state-change-v1` | 1 | `authz_object`, `mass_assignment` | `cross_identity_diff`, `field_effect_diff` | State-changing JSON routes with required auth |
| `api-object-authorization-v1` | 1 | `authz_object` (BOLA/IDOR) | `cross_identity_diff` | Bodyless GET/HEAD/OPTIONS, authenticated, object identifier in path or query |
| `api-function-authorization-v1` | 1 | `authz_function` (BFLA) | `role_matrix_diff` | Bodyless GET/HEAD/OPTIONS, authenticated |

The SHA-256 over canonical JSON (sorted object keys, declared array order) is recorded with the exact manifest. The test suite hard-codes one expected hash per pack: an accidental edit changes the digest and fails. Recompiling a pack with the same id and version but different content is refused; publish a new version instead. On a version change, obligations for the older version are marked `superseded_at` and no longer count as current coverage.

The built-ins are deep-frozen in memory. The reviewed date is fixed, not the current clock.

## Compiler rules

- **Applicability first.** A rule is applied only when every declared `when` condition matches the route and its recorded inputs. A public route produces no authenticated obligation. A bodyless object authorization pack does not apply to a route without an object identifier.
- **One obligation per asset and class.** If several reviewed rules require the same class for one route, the most specific rule wins (more `when` clauses), then the higher priority, then the rule-pack id. The compiler does not generate a Cartesian product of methods, fields and payloads.
- **Conservative equivalence.** Inputs are linked to an obligation only when they are on the same route and share the rule's ownership or body signal. Two routes are never merged without handler, sink or authorization-path evidence, which the ASG does not yet carry. The readable `equivalence_key` records the route, class, auth value and contributing input names.
- **Deterministic identity.** The obligation id is SHA-256 over `owner`, pack id, pack version, asset id and class. The task key is `obligation:<id>`. Recompiling the same graph produces the same ids and creates no duplicates.
- **Deterministic priority.** Priority is a bounded score over exposure (auth), class impact, asset confidence, provenance and risk cost. It orders the work; it is not a severity.
- **Deterministic phase.** Object and function authorization and mass assignment use `cyber-validate`; a validation task always carries a hypothesis.
- **Idempotent and atomic.** Pack registration, supersession, obligations, input links, task creation and `not_started` unknowns commit in one SQLite transaction. A second compile reports `created: 0` and `existing: N`.

### Reserved task keys

Historical `cyber_task` rows remain the only claim records for stored obligations. The compiler wrote obligation tasks with the reserved `obligation:` prefix and `cyber_obligations` delegated claim, complete and block to `coordination.run` with an internal reserved path. Both tools are retired: no current tool creates, claims or completes an obligation task, while stored rows stay readable and reserved keys remain enforced internally.

## State and coverage

There is no obligation state column. State is derived from the linked `cyber_task` and its evidence:

| Derived state | Meaning |
| --- | --- |
| `planned` | A pending task exists and no execution has started |
| `claimed` | An active claim with no running execution |
| `running` | An active claim with at least one running execution |
| `supported`, `refuted`, `observed`, `inconclusive` | The task completed with that outcome |
| `blocked` | The task was blocked with a reason |
| `superseded` | An older rule-pack version; excluded from current coverage |

A coverage cell is keyed by asset and class. `coverage_cell` is a SQLite view; the retired `cyber_obligations.report` and `report` return the same counts as a flat cell list and aggregate by class:

- `tested`: supported, refuted or observed with evidence.
- `unknown`: planned, claimed, running, blocked or inconclusive. Unknown is the union, not a fourth finding state.
- `not_started` and `blocked` are subsets of unknown and are reported separately.
- `applicable` is the number of current obligations, not the whole attack surface.
- `compiled` is explicit, and `total_obligations` is a separate count of current obligation rows. The report uses that count to anchor the cell projection, so an empty report is distinguishable from a report whose cells were dropped.

`coverage_unknown` is append-only. The compiler inserts a `not_started` row for each pending obligation; `complete(inconclusive)` and `block` insert execution rows; a failing healthy control inserts a `control_failure` row linked to the claimed obligation. The report hides historical `not_started` rows once the task completes or blocks (an active task keeps its row visible), but never rewrites or deletes them. A `surface_gap` (an ASG ingest limitation) is a different table and is never reported as a coverage unknown.

## Retired `cyber_obligations`

The tool was retired in Phase 3; the actions below document stored rows and report projections only. It was risk class **R0** and sent no target traffic.

| Action | Input | Output |
| --- | --- | --- |
| `compile` | none | Pack registration, created/existing/superseded counts, task and unknown counts, pack hashes |
| `list` | optional `class`, `asset` (asset id), `include_superseded`, `offset` | 25 obligations with derived state, task revision, priority, rule and asset |
| `get` | `id` | Obligation, linked inputs, task/executions/evidence and unknowns |
| `claim` | `id`, `revision` | Delegates to `cyber_tasks.claim` for the reserved task |
| `complete` | `id`, `revision`, `outcome`, `rationale`, `evidence` | Requires task-owned completed output evidence; authz classes also require a passing `opencyber-authz-v1` summary whose oracle matches the outcome |
| `block` | `id`, `revision`, `reason` | Delegates to `cyber_tasks.block` and appends a blocked unknown |
| `report` | optional `offset` | `status`, `evaluated`, optional `reason`, `compiled`, `total_obligations`, totals, by-class aggregates, asset/class cells, rule packs and hashes, current unknowns with page offsets |

Completion is transactional. A stale revision, another session's claim, a running execution, missing evidence, evidence from another task, a summary without a passing healthy control, or an outcome that disagrees with the authorization oracle all fail without changing the task. The model cannot write a coverage cell or choose a pack.

## Unknown register and report gate

`report` merges this report as `obligation_coverage` and adds `coverage_gate`. The existing `report.coverage` field remains the `cyber_task` coverage page; the obligation register is a separate projection. When no obligations are compiled or the historical coverage tables are absent, the report returns `status: "not_evaluated"`, `evaluated: false` and a `reason` (`Coverage not evaluated: ...`); its `limitations` and Markdown/export output say the same. Absence of obligations is not complete coverage. The gate checks cell and total sums, an explicit compiled empty state anchored to `total_obligations`, unknown dispositions and the independent review of every confirmed finding. It never measures recall and never replaces the [scoreboard](scoreboard.md) gates. See [coverage gates](coverage.md) for the field list, gate definitions, fixture and CLI.

## Limits

- **crAPI was not run.** No automatable crAPI identity/token fixture is committed, so no crAPI result is claimed. See [authz](authz.md) for the manual procedure.
- **State-changing authorization is deferred.** `web-json-state-change-v1` records that object authorization applies to state-changing JSON routes, but `cyber_authz` only executes bodyless GET in A2. Those obligations stay unknown until an R2 matrix lands.
- **Mass assignment has no executor in A2.** Its obligations are compiled and remain unknown; the class is not silently dropped.
- **BFLA applicability is broad.** Without role assets in the ASG, every authenticated bodyless route receives a function-authorization obligation. The model must block the ones where no lower role exists.
- **Equivalence is conservative.** The ASG has no handler, sink or middleware evidence yet, so the compiler does not merge routes.
- **Coverage is not security.** A refuted hypothesis means the tested operation did not reproduce; it is not a proof that the asset is secure.

## Verification

From `packages/core`:

```sh
bun test test/plugin/fork-cyber-obligations.test.ts test/plugin/fork-cyber-coverage-gate.test.ts test/plugin/fork-cyber-authz.test.ts test/plugin/fork-cyber-architecture.test.ts
bun typecheck
```

The obligation test covers migration 14→15, pack hashes and supersession, applicability and idempotence, reserved keys, evidence gates, stale/running rejection, unknowns, coverage cells, the report anchor and the coverage gate over real store output. The coverage-gate test covers the committed fixture, every gate failure mode, strict decoding and the CLI. The authz test uses a loopback `Bun.serve` lab with a broken object route, a protected control, a broken function route and a protected control.
