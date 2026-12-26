# Authorization matrix (A2)

> **Historical record.** The authorization matrix tool is retired; stored results remain readable through `evidence` and `report`. See the [tool reference](tools.md).

The `cyber_authz` tool is retired in Phase 3; no current tool runs a new authorization matrix. Stored `cyber_authz` executions and `opencyber-authz-v1` summaries remain readable through `evidence` and `report`, and opening a report sends no traffic. The mechanism record below is historical.

`cyber_authz` is the A2 executor for object-level (BOLA/IDOR) and function-level (BFLA) authorization. It sends the same bodyless read operation as several identities, compares the target with a healthy control, and records a summary artifact. It is a mechanism proof: the local loopback lab is verified, the crAPI run is not.

## Scope and risk

- Action `matrix`, risk **R1**.
- Only `GET`, `HEAD` and `OPTIONS` without a body are accepted by the schema. In A2 the marker oracle requires a response body, so the executor refuses `HEAD` and `OPTIONS` before sending anything. State-changing authorization needs the R2 matrix and is **not implemented**.
- The target and the healthy control must share one origin. Every URL is checked with `ForkCyberHttp.authorize` before the tool writes an execution or artifact. The normal HTTP path repeats the check with resolved addresses.
- The agent needs `cyber_authz` in its role. Recon, enumeration, web/network exploitation, validation and the assessment-mode full role receive it through `observe`. A delegated worker must hold a `cyber-validate` task claim.

## Input

```json
{
  "action": "matrix",
  "url": "http://127.0.0.1:8080/items/alice",
  "class": "authz_object",
  "marker": "\"owner\":\"alice\"",
  "healthy_control": { "url": "http://127.0.0.1:8080/items/alice/secure" },
  "cases": [
    { "role": "owner", "source": "http-output-artifact-id" },
    { "role": "peer", "headers": { "Authorization": "Bearer bob" } },
    { "role": "anonymous" }
  ]
}
```

- `url` is the target operation. It is also the decision/approval target for the tool.
- `class` is `authz_object` (roles `owner`, `peer`, `anonymous`) or `authz_function` (roles `higher`, `lower`, `anonymous`). Three to eight cases are allowed; the required roles must be present and roles cannot be mixed across classes.
- `marker` is the object or role marker that must appear in a successful response body. The summary stores only its SHA-256.
- `healthy_control.url` is the same operation on a protected control on the same origin.
- **Preferred source:** a case may name a recorded HTTP output artifact. Its request method and headers are reused; the target and control URLs are still the ones in this call. This keeps bearer tokens in the private HTTP evidence instead of the model's arguments. A recorded source must be a bodyless GET on the target origin.
- An explicit `headers` map exists for laboratory fixtures. A case cannot supply both a source and headers. A non-anonymous role must supply one of them.
- A case without a source or headers is an anonymous request.

## Oracle

An observation says whether the response was `2xx` and contained the marker. A `401`, `403`, redirect, transport error or a `2xx` without the marker is not access to the marker.

| Condition | Result |
| --- | --- |
| Healthy control denies owner/higher, or allows peer/lower or anonymous, or has no owner/higher case | `inconclusive`; `healthy_control.passed = false`; a `coverage_unknown` is appended |
| Anonymous reaches the marker on the target | `inconclusive` with observation `anonymous_access`; never BOLA/BFLA |
| No owner/higher case reaches the marker on the target | `inconclusive` |
| Every peer/lower case is denied by both target and control | `refuted` |
| At least one peer/lower case reaches the marker on the target, while the healthy control denies peer/lower | `supported` |

Why this order: a control failure means the test cannot distinguish authorization from routing, authentication or a shared public resource. Anonymous access means the response cannot be attributed to the peer role. Only then can an owner baseline and a peer delta support a conclusion. Anonymous is reported as an observation, not as a finding.

Multiple cases for one role are aggregated: any peer/lower success is enough for `supported`; all peer/lower denials are needed for `refuted`. The oracle refuses to call `refuted` if the owner cannot reach the target or the control is broken.

## Evidence

The tool records one `cyber_authz` execution with `operation_class: "validation"`. Each case produces two `request` executions (target and control) with the normal private request/response artifacts. The execution output is an `opencyber-authz-v1` summary:

```json
{
  "format": "opencyber-authz-v1",
  "class": "authz_object",
  "method": "GET",
  "target": "http://127.0.0.1:8080/items/alice",
  "control": "http://127.0.0.1:8080/items/alice/secure",
  "marker_sha256": "…",
  "oracle": "supported",
  "reason": "The peer role retrieved the marker from the target while the healthy control denied it",
  "observation": null,
  "healthy_control": { "passed": true, "reason": "…" },
  "cases": [
    { "role": "owner", "target_status": 200, "target_marker": true, "control_status": 200, "control_marker": true },
    { "role": "peer", "target_status": 200, "target_marker": true, "control_status": 403, "control_marker": false },
    { "role": "anonymous", "target_status": 401, "target_marker": false, "control_status": 401, "control_marker": false }
  ],
  "evidence": ["http-output-id", "…"],
  "limitations": ["…"]
}
```

The summary contains no request headers and no response bodies; the URLs are origin and path only (no query string). Historically, `cyber_obligations.complete` accepted an authorization completion only when the evidence included one of these summaries from a completed `cyber_authz` execution, the class matched, the healthy control passed, and the summary's oracle equaled the completion outcome. `cyber_obligations` is now retired; stored completions remain readable through `report`, and new checks record their outcomes in findings and evidence.

## Laboratory result

The A2 test uses a loopback `Bun.serve` lab. It is the mechanism proof, not a real-target claim:

| Route | Behavior | Oracle result |
| --- | --- | --- |
| `GET /items/alice` | Alice and Bob both return the `"owner":"alice"` marker; anonymous returns 401 | BOLA `supported` |
| `GET /items/alice/secure` | Alice returns the marker; Bob 403; anonymous 401 | BOLA `refuted` |
| `GET /admin` | Admin and reader both return the `"role":"admin"` marker; anonymous 401 | BFLA `supported` |
| `GET /admin/secure` | Admin returns the marker; reader 403; anonymous 401 | BFLA `refuted` |
| `GET /items/anonymous` | Anonymous returns the marker | `inconclusive`, observation `anonymous_access` |
| `GET /items/open-control` as the control | Bob reaches the marker | `inconclusive`, control failure, coverage unknown |

The test also covers a failing healthy control, scope and role refusal with zero target traffic, a recorded-source case, a POST source refusal, and the worker claim gate. It never contacts a real target.

## crAPI

The A2 acceptance mentions crAPI. **crAPI was not run in this environment and no crAPI result is claimed.** The local lab proves the oracle and the evidence path only.

A real crAPI check must be a documented operator procedure, not a fixture:

1. Start the pinned crAPI compose stack and record its base URL in the engagement scope.
2. Register two ordinary users (owner and peer), a privileged/admin identity and a lower-privileged identity. Record their sessions with `request` or `replay` so the tokens stay in private evidence artifacts.
3. Choose one owned object route (for example a vehicle or order endpoint) and its protected control, and one admin function and its protected control. Record their real paths, response markers and the identity mapping in the engagement notes.
4. Run `cyber_authz.matrix` with the OpenAPI/HAR source artifacts. Historical steps ingested with the retired `cyber_surface_map` and compiled with the retired `cyber_obligations.compile` remain readable in stored reports.
5. Accept a result only when the summary has `healthy_control.passed: true`; compare the target's own protected control, and keep anonymous access separate.
6. Record `complete` with the summary artifact only after the result matches the oracle. A control failure is blocked, not reported.

The crAPI default credentials and routes change between releases; the operator must record the exact release and identities. Do not turn a lab fixture into a crAPI claim.

## Limits

- One origin, one target operation, one healthy control. Redirects are not followed.
- GET bodyless only. HEAD and OPTIONS have no body marker and are refused. State-changing and multi-step authorization are deferred.
- The marker is an exact substring. A page that reflects the marker without granting the object is a residual false-positive risk; the protected control and the owner baseline mitigate it, but do not eliminate it.
- Role semantics are operator-declared. The matrix does not discover roles, sessions or tenancy.
- `supported` is a validated authorization hypothesis, not a confirmed finding. Use `findings` and the validation workflow for confirmation.
