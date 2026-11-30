# Obligation compiler and `cyber_obligations`

Status: implemented and registered on the `coverage-engine` branch. This page covers sections 4.2, 4.5, 4.6 and 4.9 of [coverage and runtime](coverage-runtime.md). The tables and repository it reads are in [surface graph](surface-graph.md).

## Scope

`packages/core/src/fork-cyber/obligations.ts` owns the versioned rule pack, the compiler and the actions. `packages/core/src/fork-cyber/tools/obligations.ts` registers them as one R0 tool.

The compiler is a pure function over `ForkCyberSurfaceGraph` assets and inputs. It emits the tests the surface requires, creates their deterministic coordination tasks, and leaves execution, evidence and completion to the existing task and obligation paths. It never contacts a target, executes source, reads a model or opens a socket.

## Rule pack

A pack is `{ id, version, rules }`. Each rule declares `id`, `when` and `require`. `require` holds one or more `{ class, oracle, risk }` triples.

`when` uses only graph facts:

| Key      | Meaning                                                                                          |
| -------- | ------------------------------------------------------------------------------------------------ |
| `asset`  | Asset kinds the rule applies to, normally `route` and `operation`                                |
| `method` | HTTP methods parsed from the locator prefix, such as `GET /api/orders/{id}`                      |
| `body`   | `json`, `form`, `multipart` or `any`; derived from body inputs and their recorded content type   |
| `auth`   | `required`, `anonymous` or `any`; an unclassified asset counts as potentially authenticated      |
| `sink`   | Classified sink tokens; at least one input must reach one of them before a sink class is planned |

The default pack is `web-api` version 1. `packSummary` hashes its canonical JSON with SHA-256 so a review can pin the exact rules.

| Rule id                  | Class             | Oracle                | Risk | Applicability                                                                          |
| ------------------------ | ----------------- | --------------------- | ---- | -------------------------------------------------------------------------------------- |
| `web-authz-object-v1`    | `authz_object`    | `cross_identity_diff` | R1   | HTTP asset with authenticated or unknown auth                                          |
| `web-authz-function-v1`  | `authz_function`  | `role_diff`           | R1   | HTTP asset with authenticated or unknown auth                                          |
| `web-mass-assignment-v1` | `mass_assignment` | `field_effect_diff`   | R1   | POST, PUT or PATCH with a body                                                         |
| `web-injection-v1`       | `injection`       | `sink_specific`       | R2   | An input reaches SQL, NoSQL, LDAP, shell, template, expression, XML or deserialization |
| `web-xss-v1`             | `xss`             | `rendered_product`    | R2   | An input reaches HTML, DOM, template or a response body                                |
| `web-ssrf-v1`            | `ssrf`            | `callback_token`      | R2   | An input reaches HTTP, a URL fetch, the network, a webhook or a callback               |
| `web-path-traversal-v1`  | `path_traversal`  | `marker_file`         | R2   | An input reaches a file, filesystem, path or object store                              |
| `web-open-redirect-v1`   | `open_redirect`   | `canary_destination`  | R1   | An input reaches a redirect, location or return URL                                    |
| `web-business-logic-v1`  | `business_logic`  | `invariant_sequence`  | R1   | POST, PUT, PATCH or DELETE with authenticated or unknown auth                          |

The pack is compiled in. The tool cannot load a pack from disk or accept one from the model, so a model cannot raise coverage by inventing a rule. A new pack is a code change with its own version and rule ids.

## Compiler

`compile({ assets, inputs }, { classes? })` returns `obligations`, `groups`, `stats` and `limitations`.

### Applicability before volume

The compiler first decides whether a rule fits the asset. It does not enumerate payloads, methods or fields.

- The asset kind must be in `when.asset`. A `host` is outside the web/API pack.
- A method-scoped rule needs a method in the locator. A route with no method is not guessed.
- `auth: required` matches an authenticated asset and an unclassified one; `auth: anonymous` requires an explicit anonymous classification. An asset whose inputs all say `anonymous` gets no authorization classes.
- `body: json` needs a body input whose `type` says JSON; `body: any` needs any body input.
- A sink-scoped rule needs at least one input whose `sink` matches one of its tokens. `sql:orders` matches `sql`; `object_store` matches `object_store`; `object` does not match `object_store`.

When nothing matches, nothing is emitted. Missing classification produces a `limitations` entry, not a guessed obligation.

### Equivalence classes

Inputs that share the handler, the matched sink and the authorization path produce one obligation. The group is recorded in `equivalence_key`:

```text
<asset id>|<handler>|<sink or none>|<required|anonymous|unknown>[|<ownership>]
```

For `authz_object`, the ownership class is part of the authorization path, so it is appended when present. Two object types on one handler are two obligations even when they share the sink and auth model. The representative input is the first input id in the group, and `covered_inputs` lists the rest. A synthetic example:

```text
GET /search, anonymous
  q    -> sql:search
  sort -> sql:search
  lang -> html:results
```

compiles to one `injection` obligation on `q` with `covered_inputs: ["sort"]` and one `xss` obligation on `lang`. It does not emit three injection obligations. The `equivalence_savings` stat counts the input slots collapsed this way.

`authz_object` prefers inputs with `ownership` and falls back to one asset-level obligation when no ownership is classified. `mass_assignment` groups body inputs. `authz_function` and `business_logic` are asset-level.

### Deterministic ids and tasks

An obligation id is:

```text
ob-<class>-<first 16 hex of sha256(rule id, asset id, class, equivalence key)>
```

The id is stable for the same rule, asset, class and group. Compiling the same graph twice, in a different order, produces the same ids in the same order. The task key is the existing convention:

```text
obligation:<obligation id>
```

There is one execution lock. `compile` creates a pending `cyber_task` with that key for every planned obligation, the asset id, the class as `procedure`, the phase from the class table and a hypothesis. `claim` then claims the task through `store.coordination` and only then claims the obligation. No second lock is created. A compile that finds a conflicting task reports it in `task_conflicts` and leaves the obligation visible in `gaps`.

All default classes map to `cyber-exploit-web`. An unknown class stays on that lane.

### Priority

`priority = risk weight x exposure x state change x reachability x confidence`, rounded to two decimals. Higher comes first in `list`, `gaps` and the compile preview. The factors are:

- Risk: R0 1, R1 2, R2 3, R3 4.
- Exposure: anonymous 1.25, authenticated or unknown 1.
- State change: POST, PUT, PATCH and DELETE 1.15.
- Reachability: a classified sink or a selected input 1.2.
- Confidence: confirmed 1.15, likely 1.05, candidate 1.

The ordering is meant to be inspectable, not a measurement of risk.

## Actions

`cyber_obligations` is R0. It reads and writes local records only. All action inputs are one discriminated union.

| Action     | Writes                                                                             | Returns                                                                                                    |
| ---------- | ---------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `compile`  | Obligations, pending tasks, missing unknown reasons                                | Pack summary, counts, task conflicts, 25-obligation preview, per-asset and per-class coverage, limitations |
| `list`     | Nothing                                                                            | Filtered obligations in priority order, 25 per page, total and continuation                                |
| `get`      | Nothing                                                                            | One obligation, its task projection, its rule and its coverage cell                                        |
| `claim`    | Task claim then obligation claim                                                   | The claimed obligation and task                                                                            |
| `complete` | Obligation outcome and evidence link; stale unknown reason when the cell is closed | The completed obligation and its coverage cell                                                             |
| `block`    | Task block, obligation block, unknown reason                                       | The blocked obligation and whether its task was blocked                                                    |
| `gaps`     | Nothing                                                                            | Full coverage, a paged work queue with taskless ids, uncompiled and orphaned counts, limitations           |

`compile` accepts `dry_run: true` to return the plan without writing. `classes` narrows a compile to selected classes for diagnosis.

### Claim

`claim` refuses when any of these is true:

- The role's ceiling is below the obligation's risk class.
- The obligation is not `derived` or `planned`.
- The deterministic task does not exist. `compile` creates it; an obligation inserted another way has no task.
- The task is completed or blocked.
- Coordination cannot claim it for this session and role at the current revision.

If the obligation claim fails after the task claim won, the tool releases the task so the loser does not hold an active claim it cannot complete.

### Complete

`complete` requires all of:

1. The obligation is `claimed` by this session and agent.
2. The task is `completed` by the same session and agent.
3. The task outcome equals the requested outcome.
4. Every cited artifact is in the task's accepted completion evidence.

The task is the oracle result. The obligation cannot disagree with it. Completion stores the accepted artifacts in `obligation_evidence`, rebuilds coverage, and clears the cell's unknown reason when the cell has no remaining gap.

### Block

The claimant or the top-level primary can block pending or claimed work. A pending task is claimed and then blocked, so coordination and the obligation agree; an active task is blocked at its revision. The block reason becomes the cell's unknown reason. A revision bump is expected and recorded.

## Roles

`claim` checks `ForkCyberRoles.ceiling(agent)` through `withinCeiling`:

| Agent               | Ceiling | Can claim |
| ------------------- | ------- | --------- |
| `cyber-recon`       | R1      | R0, R1    |
| `cyber-enum`        | R1      | R0, R1    |
| `cyber-exploit-web` | R2      | R0 to R2  |
| `cyber-exploit-net` | R2      | R0 to R2  |
| `cyber-validate`    | R2      | R0 to R2  |
| `cyber-code-review` | R0      | R0        |
| `cyber-report`      | R0      | read only |
| primary session     | none    | all       |
| `cyber-postex`      | none    | nothing   |

The reporting agent can `list`, `get` and `gaps`; `compile`, `claim`, `complete` and `block` are refused. Mode ceilings, engagement declarations and R2 operator approval stay in the existing decision layer; this tool does not send traffic and therefore does not ask for approval itself.

## Gaps

`gaps` combines the derived coverage from section 4.9 with the records that explain it:

- `coverage`: cells, per-asset sums, per-class sums and gaps with unknown reasons.
- `work`: untested obligations in priority order, 25 per page, with ids whose task is missing.
- `uncompiled`: applicable obligations the compiler would emit but the database does not contain yet.
- `orphaned`: non-terminal obligations that the current graph and pack no longer plan.
- `stale`: obligations whose `rule_id` is not in the current pack.
- `limitations`: missing inputs, methods, sinks, auth models, body types and non-HTTP assets.

Compile writes an unknown reason only when the gap cell has none, so a blocker recorded by `block` is not overwritten. A terminal obligation is never rewritten by a later compile.

## Wiring

The tool is registered in the current tree. These entries are present and should be kept when rebasing onto a clean baseline.

1. `packages/core/src/plugin/fork-cyber.ts`: imports `ForkCyberObligationsTools` from `../fork-cyber/tools/obligations.js` (line 24) and calls `yield* ForkCyberObligationsTools.register(runtime)` (line 140).
2. `packages/core/src/fork-cyber/roles.ts` lists `"cyber_obligations"` in `read` (line 50).
3. `packages/core/src/fork-cyber/decision.ts` declares the seven actions as R0 under `cyber_obligations` (lines 31 to 40).
4. `docs/cyber/README.md` has this guide in the reference table (line 17).
5. `docs/cyber/tools.md` lists the tool under engagement and governance (line 33). The header counts the registered tools; keep it in step when rows change.

No migration or store change is needed. The tool uses `store.surfaceGraph` and `store.coordination`, both already returned by `ForkCyberStore.open`.

## Tests

From `packages/core`:

```sh
bun test test/plugin/fork-cyber-obligations.test.ts
bun typecheck
```

The file covers applicability by asset kind, method, auth, body and sink; equivalence grouping; deterministic ids and order; the pack summary; role ceilings; the action discriminator; compile counts and task creation; claim refusal without a task; completion ordering and outcome matching; coverage after completion; recompile retention; and the reporting-agent denial path.

## Limits

- Covered inputs are not persisted. `equivalence_key` and the compile result record the group, but a later `get` shows only the representative input. Persisting the group needs a new table or a rule-independent link table.
- The pack is compiled in. There is no operator pack file, no pack signature and no stored pack hash in the obligation row. The hash is reported per compile.
- The compiler cannot retire an obligation that is no longer applicable. There is no delete or reopen transition, so `gaps` reports it as orphaned and leaves the row for review.
- Sampling is not implemented. The compiler emits one obligation per equivalence class and never silently drops applicable work; a sampling policy would need an explicit policy field and an unknown row for every skipped cell.
- `threat` rows are not consulted. Business-logic obligations are generic per mutating route; an operator threat model would need a compiler input or an invariant-specific rule selector.
- Compiled obligations stay in `derived`. The repository sets state only on insert and has no derived-to-planned transition, so the tool does not use `planned`; `claim` accepts both states.
- Method, body kind, auth and sink are inferred from the locator and free-text input metadata. Missing classification reduces the plan rather than guessing. The surface-map import must classify these fields for full coverage.
- `auth: required` deliberately includes an unclassified asset. A route whose auth is unknown is planned for authorization tests; an explicit `anonymous` classification is the only exclusion.
- The tool checks the phase ceiling. It does not check the mode ceiling or R2 approval because it sends no traffic. Those stay with the decision layer when the planned work actually runs.
- `compile` creates pending tasks. Blocking a derived obligation claims and blocks that pending task, which adds a revision. A completed task whose obligation never became terminal is reported as a conflict rather than retried.
- `list`, `get`, `claim`, `complete`, `block` and `gaps` load the owner's obligations and select in memory. This is fine for the current graph sizes, not for tens of thousands of rows.
- Obligation ids truncate SHA-256 to 64 bits. A collision would be reported by `upsertObligation` as an identity mismatch; the chance is low but not zero.
- The tool always uses the default pack. A custom pack passed to the pure `compile` API must be supplied again to interpret the result; `get` and `gaps` only resolve the default pack.
