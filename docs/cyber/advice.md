# Model roles, variants, chains and the critic (A4)

> **Historical record.** Variant and chain tooling is retired; independent finding review remains a `findings` function with the `cyber-critic` role and `findings_review` permission. See [storage](storage.md) and the [tool reference](tools.md).

This is the A4 deliverable of [coverage and runtime](coverage-runtime.md#track-a-coverage). It adds the
`cyber-critic` role, a critic gate on finding confirmation, deterministic variant analysis and an ordered chain
engine. It is a reasoning and evidence layer: nothing here sends target traffic, invents an asset or turns a
narrative into a confirmed vulnerability.

The native `cyber_variants` and `cyber_chain` tools are retired in Phase 3; historical conditions, variants and chain links remain readable through `report`. Status: implemented and verified with local SQLite and tool tests. crAPI was not run. Variant analysis and chains
operate on recorded obligations and findings only; the real Schemathesis/Nuclei image lab is still gated to
[CI](fuzz.md). This page is a mechanism description, not a capability claim for any target.

## What A4 does not do

- It does not send requests, run scanners or create target traffic.
- It does not create findings. A chain is a graph of existing confirmed findings; a sibling is an existing
  compiled obligation.
- It does not change finding status, severity or scope.
- It does not auto-confirm and does not auto-review. The model delegates the critic and records the verdict with
  `findings` (`review`). The validation author cannot review its own validation.
- It does not make chain evidence semantic proof that one finding enables the next. Evidence proves the link's
  provenance, not the attacker's transfer of impact.

## Roles

The role lanes are in `packages/core/src/fork-cyber/roles.ts` and the prompts in `agents.ts`.

| Agent | Ceiling | Job | Notes |
| --- | --- | --- | --- |
| primary | By mode | Delegate, confirm findings, run variants and chains | Needs an independent critic support review before confirmation |
| `cyber-critic` | R0 | Try to falsify a supported finding; record a verdict with `findings` `review` | Read-only and observe-only; different session from validation; never confirms findings |

`findings` review requires the `findings_review` permission, separate from the permission used to write findings, and `cyber-critic` is granted that permission by its role permissions. It never sends requests, confirms findings or changes scope. The store independence check is the real gate; the role only narrows the catalog. The legacy `cyber_critic` tool is retired; reviews use `findings` so the reviewer names only the finding, revision, verdict, reasons and optional control instead of copying validation or evidence.
| `cyber-validate` | R2 | Reproduce, then run variants and chains | Confirmation still needs an independent review |
| `cyber-exploit-web`, `cyber-exploit-net` | R2 | Assessment lanes with variants and chains | Their findings stay candidates until validation and review |

`cyber-critic` gets the read set and the separate `findings_review` permission. It never sends requests, confirms
findings or changes scope. The store independence check is the real gate; the role only narrows the catalog.

## The critic gate

A confirmed finding now requires an **independent support review for its exact current subject**.
`findings` `review` loads the candidate's recorded validation and evidence, checks that the candidate revision matches, and hashes them with the finding id and revision; a model never supplies a subject or copies validation/evidence. The store computes the subject:

```
sha256(canonical JSON [
  finding id,
  finding revision,
  validation object,
  sorted unique evidence ids
])
```

Canonical JSON sorts object keys recursively. The evidence ids are deduplicated and sorted, so the subject is
stable regardless of construction order.

`findings` `review` records one verdict:

| Verdict | Meaning |
| --- | --- |
| `support` | The evidence reproduced the claim and the healthy control separated it from the candidate |
| `refute` | The claim did not reproduce, or the control shows the same behavior without the candidate |
| `inconclusive` | The available evidence cannot decide |

Rules enforced by the store:

- The reviewer session must differ from the validation author session. A delegated `cyber-critic` child is the
  normal path; the top-level primary can review only when validation was performed by another session. The
  reviewer also needs the `findings_review` permission, separate from the author's finding-write permission. A
  review from the validation session is refused when recorded and ignored by the gate if a row exists.
- A review requires a candidate with recorded validation and evidence; a missing validation, stale candidate
  revision or record from another revision is refused.
- Changing the candidate revision, evidence or validation invalidates earlier reviews (candidate writes clear
  prior review rows and the subject gate refuses stale rows). A concurrent edit leaves a confirmation from the
  old revision refused.
- A `support` review requires non-empty control text describing the healthy behavior that was checked.
- `control_evidence` is optional, but every id must be a completed output artifact in this engagement. It is never
  required for refute or inconclusive.
- Review evidence and control evidence are completed outputs from this engagement. Invented ids are refused.
- Only an independent `support` review satisfies confirmation. A refute or inconclusive verdict, including one from
  an independent session, never counts as support.
- A later review by the same session for the same subject replaces its earlier verdict. Reviews by different
  sessions are separate rows.

The finding write checks the gate inside its transaction, before inserting the validation record and evidence. A
stale revision, changed validation text, changed evidence list or changed validation invalidates the review and
refuses with a diagnostic that names the subject and asks for an independent `findings` `review` of the current
candidate content.

The latest review and the current conditions are included in `findingsPage` and `report` as `review`,
`preconditions` and `postconditions`. Existing fields are unchanged.

## Variant analysis

The retired `cyber_variants.siblings` action implemented the deterministic part of coverage-runtime section 4.8; stored results remain readable through `report.finding_variants`:

1. Read the finding and its stored validation.
2. Require an obligation-backed validation task (`obligation:<id>`). A finding validated by an ordinary task
   returns `available: false` with the reason; the tool does not guess an obligation.
3. Compile the current obligations, so assets ingested since the last compile are considered.
4. Select current obligations with the same `rule_id` and `class` on **other assets**. The source obligation must
   still be current; a superseded source returns unavailable.
5. Insert `finding_variant` links and return sibling ids, asset labels, derived states and counts.

The model cannot supply a class, rule, pattern, path or asset. The tool sends no traffic, creates no findings and
confirms nothing. A linked sibling records applicable work, not a vulnerability: it must be claimed, executed and
completed with its own evidence.

## Chains

The retired `cyber_chain` tool had four actions; stored conditions, chains and links remain readable through `report.finding_conditions`, `finding_chains` and `finding_chain_links`:

| Action | Input | Behavior |
| --- | --- | --- |
| `conditions` | `finding`, `preconditions`, `postconditions` | Replaces the predicates for one **confirmed** finding. Empty lists are allowed. |
| `define` | `title`, `nodes` (2 to 8 finding ids) | Creates an ordered chain only when every node is confirmed and belongs to the engagement. Every consecutive pair gets a placeholder link. |
| `link` | `chain`, `from`, `to`, `evidence`, optional `note` | Fills one defined consecutive link. Requires at least one exact predicate match and mandatory evidence already recorded on an endpoint finding. |
| `read` | optional `id` | Returns chains, ordered nodes, links and status. Without `id`, returns every chain in the engagement. |

Predicate vocabulary (fixed schema literals in `chains.ts`):
`owner`, `peer`, `higher_role`, `lower_role`, `authenticated`, `anonymous`, `session`, `object_read`,
`object_write`, `field_write`, `field_ignore`, `internal_network`, `external_network`, `metadata_access`,
`credentials`.

The match is exact string equality between one finding's postcondition and the next finding's precondition. A
condition is a model-recorded label, not a derived fact; a reviewer must check that the evidence supports it.

Status is `validated` only when every node is still confirmed, every consecutive link exists, has non-empty
evidence and has at least one matching predicate. Otherwise the chain is `described`, and `reason` names missing
evidence or unmatched predicates.
`described` is never reported as confirmed. A chain adds no finding row and cannot change finding status, severity
or scope.

## Storage

Migration 16 adds, at schema version 16:

| Table | Key content |
| --- | --- |
| `finding_review` | finding, store-computed subject, verdict, reasons, control, control evidence JSON, reviewer session and agent |
| `finding_condition` | one predicate per finding and kind (`precondition` or `postcondition`) |
| `finding_variant` | finding to sibling obligation, with the rule id and class selected by the store |
| `finding_chain` | chain id, title and timestamps |
| `finding_chain_link` | ordered endpoint pair, evidence, note and creation time |

The archive exports the five tables and purge removes them before findings and obligations. All SQL is compatible
with SQLite 3.39.4.

## Limits

- **crAPI was not run.** No crAPI acceptance is claimed.
- **Variant links are not findings.** Two routes can share a rule and class and still differ in handler, sink and
  authorization path. The ASG does not yet carry that evidence.
- **Conditions are labels.** The fixed vocabulary keeps them comparable, but the model chooses them. The chain
  engine does not infer predicates from evidence.
- **Link evidence is provenance.** An artifact already on an endpoint finding proves where the link came from, not
  that the first finding actually enables the second. A human or a later independent review still owns the impact
  claim.
- **No automatic replay.** A described or validated chain never triggers traffic.
- **The critic is a process gate.** An independent support review is evidence that a second session checked the
  claim; it is not proof of impact and it does not replace operator severity review.

## Verification

From `packages/core`:

```sh
bun test test/plugin/fork-cyber-advice.test.ts test/plugin/fork-cyber-audit.test.ts
bun test test/plugin/fork-cyber-obligations.test.ts test/plugin/fork-cyber-store.test.ts
bun typecheck
```

The advice test covers migration 15 to 16, the critic gate (support, refute, same-session review, stale subject,
control evidence from another owner), variant analysis with same-rule siblings and excluded classes, unavailable
variant analysis without an obligation task, and chains (validated, described, mismatched predicates, unconfirmed
node, endpoint evidence and predicate schema).
