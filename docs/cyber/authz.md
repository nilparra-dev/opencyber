# Authorization matrix

The `cyber_authz` tool plans and runs an identity by endpoint by object authorization matrix. It is an R1 tool. It compares a higher-privilege identity, a lower-privilege identity and an anonymous control on the same request, and reports a BOLA or BFLA candidate only when the lower identity receives protected data that the declared policy denies it.

The tool uses the existing `ForkCyberWebSession` leases and `ForkCyberHttpSequence` steps. It does not open a second HTTP path and it does not keep a second cookie jar.

## Why

Broken object level authorization (BOLA) and broken function level authorization (BFLA) are policy failures, not parser failures. A 200 response alone proves nothing. A login page, a soft denial or a public resource can all return 200. The tool makes the policy explicit in the plan, runs three identities through the same request, and requires a healthy higher-privilege control before it calls anything a finding.

The matrix also keeps the test bounded. Every cell is a read method, every step is one request, and every response is recorded as status, body hash and evidence ID.

## Operator declaration

The `run` action needs declared web identities for the higher and lower labels. Add them to the approved engagement under `rules_of_engagement.web_identities`:

```json
{
  "rules_of_engagement": {
    "web_identities": [
      { "label": "alice", "origin": "https://app.example.test" },
      { "label": "bob", "origin": "https://app.example.test" }
    ]
  }
}
```

The anonymous control is not declared. The tool creates it with a fresh empty provider, so no stored cookie or header can make it authenticated. The label `anonymous` is reserved and cannot be used by a declared identity.

The origin must be in the engagement scope. `run` checks the scope before it opens a lease, and `ForkCyberHttp.run` checks it again for every request.

## Matrix

```json
{
  "origin": "https://app.example.test",
  "identities": [
    { "role": "higher", "label": "alice" },
    { "role": "lower", "label": "bob" }
  ],
  "endpoints": [
    {
      "id": "order-read",
      "class": "bola",
      "method": "GET",
      "path": "/orders/{{object}}",
      "objects": ["42"],
      "marker": "protected-record-42",
      "access": { "higher": "allowed", "lower": "denied", "anonymous": "denied" }
    }
  ]
}
```

The matrix has one origin and one to eight endpoints. An endpoint has up to eight object identifiers. The plan refuses a matrix with more than 64 cells.

| Field | Required | Meaning |
| --- | --- | --- |
| `origin` | yes | Bare HTTP(S) origin. No credentials, path, query or trailing slash. |
| `identities` | yes | One or two entries with role `higher` or `lower` and a declared web session label. |
| `endpoints[].id` | yes | Stable lowercase id used in the cell id. |
| `endpoints[].class` | yes | `bola` for object authorization, `bfla` for function authorization. |
| `endpoints[].method` | yes | HTTP method. `GET`, `HEAD` and `OPTIONS` are R1. The rest are R2 and refused. |
| `endpoints[].path` | yes | Path relative to the origin, starting with `/`. |
| `endpoints[].objects` | no | Object identifiers. A BOLA endpoint needs at least one. |
| `endpoints[].marker` | no | Protected-data value that a successful authorized response contains. |
| `endpoints[].access` | yes | Expected access for `higher`, `lower` and `anonymous`. `higher` must be `allowed` and `anonymous` must be `denied`. |
| `endpoints[].body` | no | Declared request body. A GET or HEAD cell cannot carry one. |
| `endpoints[].timeout_ms` | no | Per-step timeout from 1 to 120000 ms. Default is 15000. |

`{{object}}` is the only placeholder. The tool substitutes each declared object with URL encoding before the sequence step is built, so a value cannot add a path segment, a query parameter or a fragment. Object identifiers match `^[A-Za-z0-9][A-Za-z0-9._@:-]{0,127}$`, cannot start with a dot and cannot contain a slash or a brace.

An endpoint with objects needs `{{object}}` in its path. A BOLA endpoint needs both. A BFLA endpoint can omit objects, and then it produces one function-level cell.

## Actions

### plan

`plan` validates the matrix, assigns deterministic plan and cell ids, and stores the plan as a completed `cyber_authz` execution. It sends no traffic. The result contains:

- `plan_id`, a hash of the normalized matrix.
- `identities`, sorted by role.
- `missing_roles`, the roles the matrix does not declare.
- `endpoints`, with their cells and expected access.
- `cells`, each with an id, object, risk, state, marker, body hash, probes and validation route.
- `stats`, with counts of endpoints, objects, cells, ready, refused and missing-identity cells.
- `limitations`, including why a cell cannot run.

Cell state is `ready`, `refused` or `missing_identity`. A state-changing method is `refused` before the identity check. If a role is missing, every R1 cell is `missing_identity`.

The plan keeps the body's SHA-256 digest, not the body. An R2 body is never sent. Among R1 methods only OPTIONS can carry a body, and that HTTP execution stores the body as any other `http_request` capture does.

### run

`run` takes the same matrix and one cell id. It recomputes the plan, finds the cell and runs three probes in a fixed order: higher, lower, anonymous.

Each probe opens its lease, builds one `ForkCyberHttpSequence` step for the endpoint path, sends the declared method and body, and records:

- HTTP status.
- SHA-256 of the response body as UTF-8.
- Body size.
- Whether the marker appeared.
- The sequence outcome.
- The evidence ID.

The higher identity must receive the protected resource. The anonymous control must not. Only then does the lower identity's access decide the verdict.

A run result contains `cell`, `state`, `verdict`, `finding`, `probes`, `statuses`, `body_sha256`, `evidence` and `reason`. The three statuses and hashes are repeated at the top level so a caller can compare them without scanning the probes.

### list

`list` reads completed `cyber_authz` executions from the evidence store in execution order, with `offset` and `next_offset`. Each item is either a plan summary or a cell summary. It sends no traffic and does not read target artifacts.

## Oracle

Access is classified per probe:

| Observation | Access |
| --- | --- |
| A marker is declared, the status is 2xx and the marker is present | `granted` |
| A marker is declared, the status is 401, 403 or 404 and the marker is absent | `denied` |
| No marker is declared and the status is 2xx | `granted` |
| No marker is declared and the status is 401, 403 or 404 | `denied` |
| Anything else, including a transport error, a timeout or a redirect | `inconclusive` |

The marker is the stronger oracle. Without one, a 2xx is access by definition, so a login page or a soft denial can look like a finding. The plan states this limitation for every endpoint that has no marker.

Verdicts:

| Verdict | Meaning |
| --- | --- |
| `bola` | The lower identity was granted where `access.lower` is `denied`, the higher identity was granted and the anonymous control was not. The finding class is BOLA and the CWE is CWE-639. |
| `bfla` | Same conditions on a function-level endpoint. The finding class is BFLA and the CWE is CWE-285. |
| `healthy` | The lower identity was denied where the policy denies it, or was granted where the policy allows it, with a healthy higher control. |
| `control_unhealthy` | The higher identity did not receive the protected resource. No finding is possible. |
| `anonymous_access` | The anonymous control received the protected resource. The lower identity's access is not attributable to authorization. |
| `inconclusive` | A probe failed, a status could not be classified, or the lower identity was denied where the policy says it should be allowed. |
| `refused` | The cell is R2. No request was sent. |
| `missing_identity` | The matrix does not declare the higher or lower identity. No request was sent. |

A finding candidate carries `class`, `cwe`, `severity: high`, `confidence`, `dedupe_key`, `title`, `evidence` and `remediation`. Confidence is 0.9 with a marker and 0.6 without one. The tool does not create a finding record. Use the `findings` tool with the returned evidence IDs and the candidate metadata.

## R1 and R2

`GET`, `HEAD` and `OPTIONS` cells are R1. Every other method can change state, so the cell is R2 regardless of the declared class. The plan marks it `refused`, and `run` returns `refused` without opening a lease.

The refusal names the existing validation path:

```json
{
  "tool": "cyber_web_test",
  "action": "validate",
  "risk": "R2",
  "approval": "required",
  "reason": "DELETE can change state. Route this cell through the existing R2 validation path, which needs an engagement declaration and operator approval. The current validator pack has no authorization class."
}
```

The current `cyber_web_test.validate` pack covers open redirect, path traversal, SQL injection, command injection, XSS and SSRF. It has no authorization class. An R2 authorization cell therefore stays pending until the operator adds a validator or handles it under a separate approved action. Do not relabel a state-changing cell as R1 to get it through this tool.

The body is accepted for an R2 cell so the operator can carry the exact declared request into validation. This tool never sends it for an R2 method. Among R1 methods only OPTIONS accepts a body, and `ForkCyberHttp` still applies the observation-only rule to recon and enumeration phases.

## Evidence and redaction

Every probe reads its response body through the injected executor and hashes the UTF-8 string the executor returns. The body itself is not kept in the cell result. The evidence ID is the HTTP output artifact from `ForkCyberHttp.run`.

The lease owns the cookie and identity headers. Each HTTP execution records a request with `cookie` and every header name any lease in the cell declared removed, so a session value does not enter the HTTP input artifact. The cell result and the plan keep only names, statuses, hashes and evidence IDs.

Error text can echo a value from another identity. After the probes finish, the tool redacts every probe error with the union of all three leases' secrets, not only the lease that produced the error. The reason string passes through the same redactor and is capped at 2000 characters.

## Persistence

`plan` and `run` each write one execution with tool name `cyber_authz` and one output artifact. Plan provenance is `network: "none"`. Run provenance is `network: "scoped"` and carries the plan id. `list` reads completed executions and their output artifacts.

The plan input keeps the matrix with bodies replaced by `[REDACTED]` and a digest. The run input keeps the same redacted matrix and the cell id. The output artifact holds the plan or cell result, which contains no cookie, header value or response body.

## Integration

The new files are:

- `packages/core/src/fork-cyber/authz.ts`
- `packages/core/src/fork-cyber/tools/authz.ts`
- `packages/core/test/plugin/fork-cyber-authz.test.ts`
- `docs/cyber/authz.md`

The tool is not registered yet. These edits are required in the same change, because the architecture test reads every `editor.add` call in `tools/` and requires a declaration, an assessment-mode entry and a role owner.

### plugin/fork-cyber.ts

Add the import after `ForkCyberAnalysisTools` (current line 21):

```ts
import { ForkCyberAuthzTools } from "../fork-cyber/tools/authz.js"
```

Add the registration after `ForkCyberHttpSequenceTools.register(runtime)` (current line 139):

```ts
yield* ForkCyberAuthzTools.register(runtime)
```

### decision.ts

Add one entry inside `const declared`, after `cyber_artifacts: "R0",` (current line 20):

```ts
cyber_authz: { plan: "R0", run: "R1", list: "R0" },
```

`plan` and `list` send no traffic. `run` is R1.

### policy.ts

Add `"cyber_authz",` to `reviewTools` after `"cyber_directory",` (current line 33). This exposes `plan` and `list` in review mode. `run` stays denied there by the R0 ceiling.

Add `"cyber_authz",` to `assessmentTools` after `"http_sequence",` (current line 69).

### roles.ts

Add `"cyber_authz",` to `assess` after `"http_sequence",` (current line 62). This gives the tool to `cyber-validate`.

Add `"cyber_authz",` to `web` after `"http_sequence"` (current line 71). This gives it to `cyber-exploit-web`.

Recon, enumeration and network exploitation do not receive it.

### Documentation index

Add a row to `docs/cyber/README.md` in the Web table after the HTTP sequence row (current line 42):

```markdown
| [Authorization matrix](authz.md) | Identity, endpoint and object matrix, BOLA and BFLA oracles |
```

Add a row to `docs/cyber/tools.md` after the `http_sequence` row (current line 43):

```markdown
| `cyber_authz` | `plan`, `list` R0. `run` R1 | Builds and runs an identity by endpoint by object authorization matrix with a higher, lower and anonymous probe. | [authorization matrix](authz.md) |
```

## Tests

From `packages/core`:

```sh
bun test test/plugin/fork-cyber-authz.test.ts
bun check src/fork-cyber/authz.ts src/fork-cyber/tools/authz.ts test/plugin/fork-cyber-authz.test.ts
```

The suite uses a fake web session provider, a fake cipher and a fake executor. It covers:

- A lower identity that receives the protected object, reported as a BOLA candidate with CWE-639 and the expected evidence IDs.
- A BFLA healthy control with a denied lower identity and a denied anonymous control.
- An anonymous success that blocks a BOLA finding and returns `anonymous_access`.
- A missing lower identity that produces no traffic.
- A DELETE cell refused as R2 with a validation route.
- A cell id outside the plan refused before traffic.
- An executor error that echoes a cookie, redacted with the union of the lease secrets.
- The action discriminator for `plan`, `run` and `list`, including rejected variants.
- Unsafe object identifiers, a double-slash path, a GET body and a BOLA endpoint without objects.

Local result on Windows with Bun 1.4.4: 9 tests passed, 59 assertions. The isolated `bun check` passed across 1,135 files. A package-wide `bun typecheck` currently stops in `src/fork-cyber/api-test.ts`, which belongs to another workstream and is outside this change.

## Limits

- The matrix asserts the declared policy. It does not discover the authorization model, the roles, the object ownership or the real access rules.
- Without a marker, a 2xx is treated as access. A login page, a soft denial or an unrelated success page can create a false candidate. Add a marker whenever the protected representation has a stable value.
- A HEAD cell cannot carry a marker in the body. It can only use the status.
- The higher identity must be allowed. A cell where the higher identity is denied has no healthy control and never produces a finding.
- The lower identity must be denied by policy. If `access.lower` is `allowed`, the cell is a positive control and cannot produce a finding.
- The anonymous control is a fresh empty session. A target that treats a missing cookie differently from a logged-out browser session can answer differently.
- One matrix runs against one origin. Use a separate matrix and a separate label for another origin.
- The sequence does not follow redirects, run JavaScript, solve MFA or perform a login flow. Use the login steps that populate the leased jar before this tool, or use `cyber_browser` for rendered flows.
- R2 cells are not sent. The current validator pack has no authorization class, so an R2 authorization cell stays pending until the operator adds one.
- The tool returns a finding candidate but does not create a finding record. Confirmation still goes through the findings workflow.
- The lease release failure is ignored, as in `http_sequence`. If the session write fails, the next run starts from the last sealed state.
- The tool is not registered until the integration edits above are applied.
