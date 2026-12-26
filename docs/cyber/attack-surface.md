# Attack surface graph

> **Historical record.** The ASG ingestion and mapping tools are retired; stored graph rows and projections remain readable through `evidence` and `report`. See the [tool reference](tools.md).

The attack surface graph (ASG) is the durable inventory of what an engagement can address: hosts, services, applications, routes, inputs and the relationships between them. It is the A1 deliverable of [coverage and runtime](coverage-runtime.md#track-a-coverage). The graph is built from static artifacts only. A2 reads it with [`cyber_obligations`](obligations.md); `report.obligations` carries the compiled summary and rule-pack hashes when obligations exist. The `cyber_surface_map` tool is retired in Phase 3; historical graph rows and gaps remain readable through stored projections and archive exports, while current analysis reads captured artifacts through `evidence` and `report` limitations.

Historically, the `cyber_surface_map` tool read a specification or capture, wrote assets and inputs with provenance, and recorded explicit gaps for what the artifact could not show. It is retired; current work records captured artifacts and evidence directly, while stored graph rows remain readable through `report` and archive exports.

## Node kinds

| Kind          | Meaning                                                                 | Emitted by A1 |
| ------------- | ----------------------------------------------------------------------- | ------------- |
| `engagement`  | The assessment boundary and operator authority                          | No            |
| `host`        | A DNS name or address                                                   | Spec, HAR, HTML, JS |
| `service`     | A scheme, host and non-default port                                     | Spec, HAR, HTML, JS |
| `application` | A web application origin                                                | HTML, JS |
| `route`       | One method and canonical path                                           | Spec, HAR, HTML, JS |
| `operation`   | A named operation, when the specification declares `operationId`        | Yes           |
| `input`       | A parameter or body field; stored in `surface_input`, not `surface_asset` | All sources |
| `identity`    | An actor or credential context                                          | No            |
| `role`        | A privilege level or group                                              | No            |
| `object`      | A business object shared across routes                                  | No            |
| `state`       | A state or transition                                                   | No            |
| `secret`      | A key, token or certificate reference                                   | No            |
| `image`       | A container or filesystem image                                         | No            |
| `repository`  | A source repository                                                     | No            |

Kinds that A1 does not emit are still accepted by the schema so A2 and later phases can add them without a migration.

## Edge kinds

| Kind                | Meaning                                                    | Emitted by A1 |
| ------------------- | ---------------------------------------------------------- | ------------- |
| `resolves_to`       | Name or service resolution                                 | No            |
| `exposes`           | A host exposes a service, or a service/application exposes a route | Yes |
| `handles`           | A route handles a named operation                          | Yes           |
| `accepts`           | A route accepts an input                                   | No (inputs carry the asset link) |
| `reads` / `writes`  | Data access from runtime or code                           | No            |
| `authorizes`        | An identity or role authorizes an asset                    | No            |
| `owns`              | Ownership of a business object                             | No            |
| `transitions_to`    | A state transition                                         | No            |
| `shares_sink_with`  | Two inputs reach the same sink                             | No            |

Edges are stored once per `(owner, from_asset, to_asset, kind)`. A repeated edge raises its confidence and provenance but never duplicates.

## Provenance and confidence

Every asset has one primary `provenance` and the set of observed `sources` in `attributes.sources`. Inputs have one primary `provenance` and keep the strongest source observed; the specified input schema has no attributes column.

| Provenance | Trust | Meaning |
| ---------- | ----- | ------- |
| `spec`      | 5     | An API specification |
| `har`       | 4     | Recorded HTTP traffic |
| `crawl`     | 3     | HTML links, forms and scripts |
| `code`      | 2     | JavaScript endpoint literals |
| `manual`    | 1     | Operator statement |
| `inferred`  | 0     | A derived guess |

Confidence is `confirmed`, `likely` or `candidate`.

- `confirmed`: the response or specification states the route directly. OpenAPI and HAR use it.
- `likely`: the route is explicit in a form, link, script source, `fetch`, `axios` call or client navigation.
- `candidate`: the route is a bare string literal. A candidate is not an authorized target; it becomes one only through an authorized request or an operator declaration.

A candidate contributes to recall but is not proof that the route exists on a deployed target.

## Ingest sources

| `source`   | Artifact | What is read | Provenance | Confidence |
| ---------- | -------- | ------------ | ---------- | ---------- |
| `openapi`  | JSON OpenAPI 3.x | `servers`, paths × methods, parameters in path/query/header/cookie, JSON and form request bodies, local `$ref` | `spec` | `confirmed` |
| `swagger`  | JSON Swagger 2.0 | `host`, `basePath`, `schemes`, path/query/header/formData/body parameters, local `$ref` | `spec` | `confirmed` |
| `har`      | HAR 1.2 | Request URL and method, query string, security-relevant headers, cookies, JSON body top-level fields, form parameters | `har` | `confirmed` |
| `html`     | HTML page | Forms and their inputs/selects/textareas, links, script sources | `crawl` | `likely` |
| `js`       | JavaScript bundle | `fetch`, `axios.*`, `url:`/path literals, `pushState`/client routes, absolute URLs, query keys | `code` | `likely` for calls, `candidate` for bare literals |
| `postman`  | Postman v2.1 | Not implemented; refused with an `unsupported_format` gap | - | - |

Only JSON is accepted for OpenAPI and Swagger. There is no YAML parser in the build; a YAML document is refused with an `unsupported_format` gap and a clear error. Convert it to JSON outside the tool.

`base` resolves relative HTML and JavaScript URLs to an origin. `unreached` records operator statements such as "authenticated admin area not reached" or "scope-filtered partner service" as gaps. HAR traffic is read; it is never replayed.

### OpenAPI details

- The first absolute server URL is used. Swagger 2.0 composes `scheme://host/basePath`. Without a server or host, routes stay path-only and a `missing_server` gap is recorded.
- Body properties are flattened with dotted names to depth 3: `shipping.zip`, `items.sku`. Arrays of objects use the property name as the prefix. Deeper properties produce a `truncated` gap.
- Types, formats, enums, required flags, patterns, minimum/maximum and length bounds are recorded in `constraints`.
- Operation security becomes the route and input `auth` value. An empty security requirement is `anonymous`.
- Local `$ref` values are resolved with a depth and cycle guard. External references are not fetched and become `unresolved_ref` gaps.

### HAR details

- Query parameters and body field names are recorded; values are not. Authorization, proxy-authorization, cookie and API-key headers become inputs.
- The concrete path in a capture (for example a UUID) is its own route. The specification's templated route stays separate.

### HTML details

- Forms default to `GET` and use their action, or the supplied base when the action is empty. Controls become `form` inputs; select options become an enum.
- Links and script sources become `GET` routes. Static file links (CSS, images, fonts) are skipped; script sources are kept.
- A relative URL without a base creates a path-only route and a `relative_url_without_base` gap.

### JavaScript details

- Work is bounded to 512 candidate strings per file. Exceeding the cap records a `truncated` gap.
- A bare string inside an explicit `POST`/`PUT` call does not create a second `GET` route.
- Template placeholders such as `${id}` become `{param}`.
- Client routes from `pushState`/`replaceState` are `GET` and `likely`.

## Canonicalization and merge

- **Route identity** is `METHOD canonical-origin-and-path`. The method is uppercase; the scheme and host are lowercase; the default port is removed; repeated slashes collapse; a trailing slash is removed except for `/`. Route templates keep `{name}` braces.
- **Query strings are inputs, not route identity.** A query key is stored as a `query` input. When a full URL is canonicalized, query keys (and duplicate keys) are sorted for deterministic comparison.
- **Input identity** is `asset + location + name`. Header names are lowercase because HTTP header names are case-insensitive. Input IDs are SHA-256 over owner, asset, location and name.
- **Asset IDs** are SHA-256 over owner, kind and locator. They are deterministic: re-ingesting the same artifact produces the same IDs.
- **Merge** keeps `first_seen`, advances `last_seen`, raises confidence to the highest observed value, keeps the highest-trust provenance as primary, unions `attributes.sources`, ORs `required`, and fills missing constraints. Confidence never drops.
- Re-ingesting an artifact is idempotent at the graph level. It still writes one `surface_ingest` row and one execution record.
- Identical gaps are not appended twice; `counts.gaps` reports the gaps found and `counts.new_gaps` the ones newly recorded.

## Gap register

Gaps are stored in `surface_gap` and were listed by the retired `cyber_surface_map.gaps` action. Historical rows remain append-only and owner-scoped and readable through stored projections and archive exports.

| Reason | Cause | Next action |
| ------ | ----- | ----------- |
| `unsupported_format` | YAML, Postman or another unsupported format | Convert to JSON/OpenAPI and ingest again |
| `malformed_document` | Invalid JSON or a missing required structure | Re-export the artifact |
| `unsupported_version` | Not OpenAPI 3.x or Swagger 2.0 | Export a supported version |
| `unresolved_ref` | Missing or cyclic local `$ref` | Inline the schema or supply the missing component |
| `unsupported_body` | A non-JSON/form request body | Inspect the body manually |
| `unsupported_schema` | A parameter or schema the parser cannot represent | Inspect the specification manually |
| `relative_url_without_base` | A relative HTML/JS reference without an origin | Re-ingest with `base` |
| `truncated` | The HAR/HTML/JS cap or the body depth limit was reached | Split the artifact or inspect the deeper document |
| `missing_server` | No absolute server or host | Re-export with a server URL |
| `unreached` | Operator-supplied area that was not imported | Obtain access or an artifact before claiming coverage |
| `empty_document` | The artifact declares no paths, HAR entries or forms | Confirm the export |

A gap does not lower a count silently. The report always includes gaps by source and by reason. A `surface_gap` is an ingestion limitation; it is not a `coverage_unknown`, which records a compiled obligation that could not be tested.

## Retired `cyber_surface_map`

The tool was retired in Phase 3. Its historical actions and constraints are documented below for stored data compatibility; no current tool ingests a new graph. It sent no traffic, needed no engagement network scope and no Docker.

| Action   | Input | Output |
| -------- | ----- | ------ |
| `ingest` | `source`, exactly one of `artifact` or `file`, optional `base` and `unreached` | Execution, source artifact, counts, gaps and completion evidence |
| `list`   | Optional `kind`, `provenance`, `confidence`, `limit`, `cursor` | Assets with a bounded page and `next_cursor` |
| `get`    | `id` | Asset, inputs, incoming and outgoing edges, and provenance sources |
| `gaps`   | Optional `source`, `limit`, `cursor` | Gap rows with a bounded page and `next_cursor` |
| `report` | None | Counts by kind, provenance, confidence, input location/type and gap source, documentation ratios, ingest count and the compiled obligation summary |

Ingest constraints:

- A file is project-relative, realpath-confined, regular and at most 2 MiB. Symlinks that escape the project are refused.
- The retired caller passed both `read` and `cyber_surface_map` permission checks for a file.
- An `artifact` must belong to the caller's engagement. Another owner sees nothing.
- A failed parse records its gaps and an error execution, and returns a clear error. The graph is not partially written.

## Corpus benchmark

The A1 corpus lives in `packages/core/test/fixture/fork-cyber-asg/`. The ground truth in `ground-truth.json` was derived by hand from the OpenAPI document, HAR capture, HTML page and JavaScript bundle, including the routes and parameters that appear only in the capture, the page or the bundle.

| Measure | Found / ground truth | Ratio | Gate |
| ------- | -------------------- | ----- | ---- |
| Endpoint recall | 27 / 27 | 1.0000 | >= 0.95 |
| Parameter recall | 48 / 48 | 1.0000 | >= 0.90 |

The corpus has 13 OpenAPI routes, 3 further routes from HAR, 5 from HTML and 6 from JavaScript; 48 parameters across path, query, header, cookie, body and form locations. The test asserts the ratios and reports the actual values in its assertion message, so a parser regression fails the test instead of silently lowering recall.

The fixture proves parser recall against a hand-derived ground truth. It does not prove recall on a real target, a real browser capture, a large production specification or an authenticated area. The A0 scoreboard remains the place for pinned real targets.

## Limitations

- JSON only. There is no YAML parser, and adding a dependency is out of scope for A1.
- Static ingestion only. No request, crawl, replay or browser capture is performed; `base` is operator-supplied.
- OpenAPI 3.x and Swagger 2.0 only. GraphQL introspection, gRPC reflection and Postman v2.1 are not ingested in A1.
- Body flattening stops at depth 3; deeper properties are a gap, not silently dropped.
- `$ref` resolution is local. External references are never fetched.
- Authenticated areas, JavaScript without source maps, templates and scope-filtered services are gaps unless imported or listed with `unreached`.
- A1 does not compile obligations. A2 adds the compiler, rule packs, coverage cells, the unknown register and the bodyless authorization matrix; see [obligations](obligations.md) and [authorization](authz.md). `report.obligations` shows what has been compiled, not every applicable class.
- Confidence describes how the asset was observed, not its exploitability. A candidate is not a target.
- Portable `opencyber-archive-v2` and analysis exports include `surface_assets`, `surface_inputs`, `surface_edges`, `surface_ingests` and `surface_gaps`, plus the compiled obligations, their input links, rule packs and coverage unknowns. Purge removes them with the rest of that owner's data; rule packs stay as global reviewed manifests. The analysis archive keeps the graph and obligations as engagement-level shared context and adds no raw source bytes.
- Target names, paths and form options are untrusted data. They are recorded and returned as data, never executed.
