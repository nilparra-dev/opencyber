# API schema testing

`cyber_api_test` tests captured API descriptions without guessing payloads. It reads an OpenAPI 3.x document or a GraphQL introspection result, builds a bounded plan from the schema, and runs that plan against one declared identity.

The tool's highest risk class is R1. `openapi`, `graphql` and `cases` are offline analysis. `run` sends the planned requests through the same scope, rate-limit, capture and evidence path as `http_request`.

## Actions

| Action    | Risk | What it does                                                                                                                                                  |
| --------- | ---- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `openapi` | R0   | Reads a captured OpenAPI 3.x JSON artifact, lists operations and stores a case plan.                                                                          |
| `graphql` | R0   | Reads a captured introspection artifact, lists queries and mutations, flags fields without visible authorization metadata and stores an identity-matrix plan. |
| `cases`   | R0   | Pages the cases in a stored plan, with optional class, operation and executable filters.                                                                      |
| `run`     | R1   | Executes up to 64 R1 cases against one identity through the HTTP transport.                                                                                   |

The analysis actions send no traffic. `run` requires an explicit, approved engagement, a bare origin and either `"anonymous"` or a web identity label declared at that origin under `rules_of_engagement.web_identities`. A declared identity uses the sealed web session lease, so its cookies and headers stay out of the model and out of the plan. `anonymous` is reserved for the control; use another label for a declared identity.

## OpenAPI plans

`openapi` accepts an artifact of at most 4 MiB and requires an `openapi` field that starts with `3.`. Swagger 2.0 is refused. A relative `servers` URL supplies a base path, for example `/api`. Absolute server URLs are ignored because the run origin is operator-declared.

For each operation the plan records the method, path, operation id, declared security and response schema. The plan has at most 100 operations and 256 cases. Each operation can produce these cases:

| Case               | Source                                                                                       |
| ------------------ | -------------------------------------------------------------------------------------------- |
| `valid`            | Required parameters and required body properties.                                            |
| `boundary`         | One declared `minLength`, `maxLength`, `minimum`, `maximum`, `minItems` or `maxItems` value. |
| `wrong_type`       | One declared scalar replaced by a value of another JSON type.                                |
| `missing_required` | One required query, header or body property omitted, or a required body omitted.             |
| `extra_property`   | One fixed `unexpected` property added to the JSON body or query.                             |

Values come from `const`, `enum`, `default`, declared formats and numeric or length constraints. Other strings use the fixed benign literal `opencyber`. There is no wordlist and no random fuzz string. A required path parameter with no usable schema blocks the operation's cases instead of inventing a value.

Operations with a required cookie parameter, a non-JSON request body or a required transport header are blocked with the reason in the plan. TRACE operations are not planned because the HTTP transport does not expose TRACE.

## GraphQL plans

`graphql` accepts a captured introspection result with `data.__schema` or a bare `__schema`. It lists the fields of the query and mutation root types and builds two cases per field, one for `anonymous` and one for the declared identity.

A field has visible authorization metadata when its description or an applied directive names authentication, authorization, admin, permission, role, scope, token, bearer, session, private, internal, required access, public or anonymous. Public and anonymous wording is visible metadata too, but it does not mark the field as protected. Fields with neither are listed in `fields_without_authorization_metadata`. Absence of metadata is not evidence that the field is anonymous.

Query selections contain scalar and enum fields only, up to two object levels. A field with required arguments is blocked because the schema does not give a safe value for the argument. Mutations are listed with R2 risk and are never executable by `run`.

## Running a plan

`run` needs a plan artifact id, an origin, an identity and optionally a marker, a case list and a GraphQL endpoint path.

- With no case list, it runs the first 64 executable cases that match the identity and reports `truncated: true` when more remain.
- With a case list, it runs those cases in plan order. For an OpenAPI plan, a non-control case needs the operation's `valid` control in the same selection. The control is the comparison point; a response without it is not called "no change". GraphQL cases are their own control.
- The marker must not appear in any selected request. Reflecting a value the client sent is not a data leak.
- Redirects are not followed. A response from another origin is an executor error.
- Each case has a 15 second budget. A timeout or executor error is recorded for that case and the run continues with the next one.

### Observations

| Outcome                    | Meaning                                                                                                        |
| -------------------------- | -------------------------------------------------------------------------------------------------------------- |
| `no_change`                | The response matches the operation's control, or the control returned no signal.                               |
| `changed`                  | The response differs from the control, or a GraphQL response carries errors, without one of the signals below. |
| `schema_violation`         | A 2xx response does not match the declared response schema.                                                    |
| `server_error`             | The status is 5xx.                                                                                             |
| `data_leak`                | The response contains the synthetic marker, which no selected request contained.                               |
| `authorization_difference` | The case declares authentication, the run used the anonymous identity, and a 2xx response carried data.        |
| `error`                    | The executor failed, returned an invalid status or answered from another origin.                               |

A 2xx response alone is never a signal. The public 200 control is `no_change` unless the schema, marker or a declared authorization difference says otherwise.

Each result keeps the case id, operation, class, identity, status, body SHA-256, byte count, the observation flags, the evidence id and an error when one exists. Response bodies and identity headers are not returned.

`signals` repeats the non-clean observations with a basis. They are candidates for the validation phase. This tool does not write findings.

## Refusals

`run` refuses these before traffic:

- A case whose risk is not R1 or whose class is not `valid`, `boundary`, `wrong_type`, `missing_required`, `extra_property` or `query`. Intrusive classes go through `cyber_web_test.validate` or the matching validation tool with its own declaration and approval.
- A selected blocked case, with the plan's reason.
- A marker that appears in a selected request.
- A non-control case without its control.
- An empty selection, an unknown case id or more than 64 selected cases.
- An origin with credentials, a path, a query or a fragment.
- A declared identity that the engagement does not record at that origin.

## Evidence and limits

`openapi`, `graphql` and `run` each record one `cyber_api_test` execution. The analysis output is the plan artifact. A run output is the observation set. Every request also records an `http_request` execution with its own capture.

Known limits:

- No arbitrary payloads. String patterns are not synthesized, so a pattern constraint may reject the fixed literal. That response is `changed`, not a schema violation.
- Response validation covers the JSON Schema subset used by the plan: types, required properties, properties, items, enum, const, length, numeric bounds, `allOf`, `anyOf`, `oneOf` and `additionalProperties: false`. Formats are not checked.
- Only JSON request and response media types are planned. Form, multipart and binary bodies are blocked.
- Cookie parameters are owned by the web identity and are not generated.
- GraphQL subscriptions, required arguments and custom scalar semantics are not planned.
- A GraphQL mutation is state-changing and is always R2 here, even when it has no required arguments.
- The plan uses the schema's declared response, not the runtime's actual content type. A 2xx with an unrelated body is a schema violation.

## Verification

Run from `packages/core`:

```bash
bun test test/plugin/fork-cyber-api-test.test.ts
bun typecheck
```

The tests use a synthetic OpenAPI document, a synthetic GraphQL schema and a fake executor. They cover plan generation, operation and case caps, a schema violation, a 5xx, an authorization difference, a public 200 that stays clean, the 64-case cap, R2 refusal, a marker leak and the marker echo guard. No Docker, network or model is needed.
