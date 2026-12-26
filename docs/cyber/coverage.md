# Coverage gates and the unknown register (A5)

> **Historical record.** Coverage-gate tooling and compilation are retired; recorded projections remain readable through `report`. See the [tool reference](tools.md) and [roadmap](roadmap.md).

This is the A5 deliverable of [coverage and runtime](coverage-runtime.md#track-a-coverage). It does two things:

1. `report` shows the compiled coverage register explicitly: tested, refuted, supported, observed, inconclusive, blocked and not_started, by asset and class, with the reason, blocker and next action of every current unknown.
2. A pure gate rejects a report whose sums, dispositions or explicit empty state do not add up, or whose confirmed findings lack an independent support review.

Status: implemented and verified with local store and tool tests plus a committed fixture. No live corpus was run, crAPI was not run and this phase sends no target traffic. The fixture proves the mechanism, not recall.

## The three buckets

| Bucket | Fields | Meaning |
| --- | --- | --- |
| Tested | `tested = supported + refuted + observed` | The oracle returned a result with accepted evidence. It is not a severity and not proof that the asset is secure. |
| Unknown | `unknown = blocked + not_started + inconclusive` | The obligation was compiled but not tested. `not_started` includes planned, claimed and running work; `blocked` has a recorded reason; `inconclusive` completed without an oracle result. |
| Not applicable | not compiled | A reviewed rule that does not apply never becomes an obligation. An operator exclusion is absent from the register, not hidden in it. |

`applicable = tested + unknown`. A cell is keyed by asset and class and is never dropped because its zero is inconvenient.

A `control_failure` unknown is an execution disposition, not a cell bucket. It appears in `unknowns.by_reason` so a failed healthy control is visible, but it does not add to a cell's unknown count; the cell still classifies the obligation from its task state. This is why `unknowns.total` is not compared to the sum of cell unknown counts.

## Report fields

`report` keeps its existing fields and pagination, including the task `coverage` page. It adds:

| Field | Content |
| --- | --- |
| `obligation_coverage` | `format: opencyber-obligations-report-v1`, `status` (`evaluated` or `not_evaluated`), `evaluated`, optional `reason`, `compiled`, `total_obligations`, `coverage.totals`, `coverage.by_class`, `coverage.cells`, `unknowns` (25 per page with `offset`, `limit`, `has_more` and `next_offset`), `rule_packs` and `limitations`. |
| `coverage_gate` | `passed` and `gates`; each gate has `id`, `status`, `reason` and `metrics`. |
| `coverage_status`, `coverage_evaluated` | Explicit top-level state of the historical task coverage page. They never claim complete coverage when the task tables or rows are absent. |

The name `obligation_coverage` avoids overwriting the existing `coverage` field, which pages `cyber_task` coverage. The two projections answer different questions and both remain. The `report.offset` argument pages the unknown register together with the existing paginated sections; follow `unknowns.next_offset` until it is null.

Historical coverage is optional input, not a completeness assertion. `coverage`, `validation_coverage` and `obligation_coverage` each carry `status: "evaluated" | "not_evaluated"`, `evaluated` and, when absent, a `reason`. An engagement with no recorded task rows, no compiled obligations or missing optional coverage tables is reported as `not_evaluated`; a database with those tables and historical rows is read as recorded. Markdown output and writes state `Coverage not evaluated`, and the JSON `reason` and `limitations` carry the same label. An empty task or obligation list is never presented as complete coverage.

`compiled` is explicit so an empty report can be distinguished from a report that has no cells. `total_obligations` is a separate count of current obligation rows; it anchors the cell projection to storage instead of letting the cells be the only source of truth.

## Gates

The gates run in this fixed order. `passed` is true only when every present gate passes.

| Id | Check | Fails when |
| --- | --- | --- |
| `cells-sums` | Every cell has non-negative integer counts and `applicable = tested + unknown`, `tested = supported + refuted + observed`, `unknown = blocked + not_started + inconclusive`. | A count is negative or fractional, or any identity does not hold. |
| `totals-sums` | `totals` equals the sum of cells on every field; `by_class` equals the cells grouped by class, with no missing or extra class. | An aggregate differs from the cells or a class disappears from `by_class`. |
| `no-hidden-zero` | `compiled` matches `total_obligations > 0`; `total_obligations` equals `totals.applicable` and the cell applicable sum; every cell with `applicable > 0` has `tested + unknown = applicable`; an empty report is allowed only when `compiled` is false. | A cell hides unknown work, the anchor count disagrees, a compiled report has no cells, or an uncompiled report carries cells. |
| `unknown-dispositions` | `unknowns.by_reason` sums to `unknowns.total`; reason keys are known; every returned item has a non-empty class, reason, blocker and next action; every item reason is present in `by_reason`; pagination math holds; an item that names an obligation has an asset and a current cell for its asset and class. | A disposition is missing, a reason is unknown or contradicted, a page does not add up, or an item points outside the current cells. |
| `confirmed-reviews` | Every confirmed finding has an independent support review for the revision, validation and evidence it confirmed. | The review aggregate is missing a confirmed finding or reports a count mismatch. |

The fifth gate is present only when the input carries the `reviews` aggregate. `report` always merges that aggregate from `store.report`, so it always runs all five. The obligation-only report has no findings, so evaluating it alone runs four gates; the gate is omitted rather than faked from an obligation count.

A confirmation updates a candidate revision `r` to `r + 1`. The critic reviewed revision `r`, so the aggregate computes the subject from the confirmed row's previous revision, the stored validation and the sorted evidence ids. It reads the stored verdict; it does not re-run the critic.

## Fixture and CLI

`packages/core/test/fixture/fork-cyber-coverage/report.json` is mechanism data. It has two assets and classes: one tested and refuted cell, and one cell with two unknowns (blocked and not_started), each with a reason, blocker and next action. It also records one confirmed finding with an independent support review.

From `packages/core`:

```sh
bun script/fork-cyber-coverage-gate.ts --report test/fixture/fork-cyber-coverage/report.json
bun script/fork-cyber-coverage-gate.ts --report <report.json> --output gate.json
```

The script decodes with the strict schema (`onExcessProperty: "error"`), prints the gate result and exits 1 when a gate fails or the shape is refused. A failing report is generated in the test; no failing fixture is committed on the pass path.

`.github/workflows/fork-scoreboard.yml` runs the gate unit test and the script on the fixture after the scoreboard steps. The scoreboard gates for scope, healthy controls, evidence, precision, surface recall and class recall are unchanged; the coverage gate does not replace, duplicate or lower them.

## Limits

- Counts derive from compiled obligations and their `cyber_task` records when historical coverage exists. An absent, uncompiled or empty register is reported as `not_evaluated`, not as complete coverage. Counts are not the whole attack surface and not a count of security tests.
- No live corpus was run. A pass fixture proves the arithmetic and failure modes; it is not recall, precision or a capability claim.
- The gate checks the report against `total_obligations` and its own aggregates. It cannot prove that the database is complete, and code with write access could consistently rewrite the report and its anchor. The store is the source of truth; the gate catches omission and inconsistency in the projection.
- A refuted cell means "not reproduced", not "secure". An unknown is not a finding.
- The confirmed-reviews gate reads the current stored review aggregate. It does not establish impact, severity or reproducibility.
- The gate sends no target traffic and changes no finding, task or coverage row.
- The A0 scoreboard remains the regression gate for recall and precision. A5 does not weaken, duplicate or replace it.

## Verification

From `packages/core`:

```sh
bun test test/plugin/fork-cyber-coverage-gate.test.ts test/plugin/fork-cyber-obligations.test.ts test/plugin/fork-cyber-advice.test.ts
bun typecheck
bun run typecheck:tsc
```

From the repository root:

```sh
bun script/fork-ledger-check.ts --worktree
```
