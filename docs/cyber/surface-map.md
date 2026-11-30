# Surface map ingest

`cyber_surface_map` turns artifacts the engagement already holds into Attack Surface Graph nodes. It reads OpenAPI 3.x JSON, HAR, HTML, JavaScript endpoint strings and a generic graph JSON document. It never sends a request, never runs the source and never calls a model.

The graph repository is in [surface graph](surface-graph.md). This guide covers the ingest tool added for Track A1. The obligation compiler that reads the graph is a separate workstream.

## Actions

| Action   | Risk | What it does                                                                                                                    |
| -------- | ---- | ------------------------------------------------------------------------------------------------------------------------------- |
| `ingest` | R0   | Parses one artifact and writes assets and inputs. Returns counts, unresolved references, the source hash and a bounded preview. |
| `list`   | R0   | Lists stored assets with input counts. Filter by `kind`, `provenance`, `confidence` or `search`.                                |
| `get`    | R0   | Reads one asset with its inputs and threats, or one input with its parent asset.                                                |
| `gaps`   | R0   | Lists route, operation and application assets without inputs, inputs without an asset, and tested obligations without evidence. |

`list`, `get` and `gaps` page with `offset` and `limit` (default 25, maximum 100). `ingest` returns up to 25 asset IDs and 25 input IDs in `preview`, and reports when the list is truncated. Unresolved references are capped at 25 entries in the response, with the full count in `unresolved.total` and a breakdown in `unresolved.by_reason`.

Example:

```json
{ "action": "ingest", "file": "artifacts/openapi.json", "format": "openapi" }
```

`file` is project-relative and must resolve inside the session directory. Absolute paths, traversal and symlinks that leave the project are refused. Inline `content` is accepted for small documents; pass exactly one of `file` or `content`. `base` supplies the page or origin that relative HTML and JavaScript links resolve against.

## Formats

| Format       | Source           | What is read                                                                                                                                                                                      |
| ------------ | ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `openapi`    | OpenAPI 3.x JSON | Servers, paths, methods, path/query/header/cookie parameters, request body media types and schemas, security requirements. Swagger 2.0 is refused.                                                |
| `har`        | HAR 1.2 JSON     | Request method, URL, query names, header names and JSON or form body field names. Header and body values are never copied.                                                                        |
| `html`       | HTML             | Forms and named controls, links, iframes, meta refresh targets, inline scripts and external script references. `<base href>` is honoured.                                                         |
| `javascript` | JavaScript       | String literals used as request targets: `fetch`, `axios.*`, `.get`-style calls, `.open("METHOD", ...)`, `method: "..."` and keys such as `url`, `endpoint`, `path`, `route`, `action` or `href`. |
| `graph`      | Generic JSON     | Explicit nodes with nested inputs, top-level inputs attached to an existing asset, and typed edges.                                                                                               |

`format` is optional. The tool detects it from the content. Passing the wrong format is an input error and records an error execution.

Static files (`.js`, `.css`, images, fonts, media, archives) are skipped by the HAR and HTML parsers and counted in `skipped.static_asset`. The JavaScript parser drops path literals with a static extension without counting them. A `<script src>` reference is reported as `not_ingested` so the operator can capture the bundle and ingest it separately.

## Deterministic ids

Ids come from the node kind and locator. Re-ingesting the same artifact updates the same rows.

| Node                         | Id                                | Locator                      |
| ---------------------------- | --------------------------------- | ---------------------------- |
| Host                         | `host:<hostname>`                 | `api.example.test`           |
| Route                        | `route:<METHOD> <path>`           | `GET /api/orders/{id}`       |
| Route with an unknown method | `route:ANY <path>`                | `ANY /api/checkout`          |
| Input                        | `input:<asset>/<location>.<name>` | `path.id` on the route above |
| Generic node                 | `<kind>:<locator>`                | The supplied locator         |

A JavaScript string with no method context becomes `route:ANY`. The tool does not guess a method. A later spec or HAR ingest creates the concrete `route:GET ...` node separately. Merging the two is the obligation compiler's job.

Path parameters keep their braces. Trailing slashes are preserved. Query strings are not part of the route id; their names become `query.*` inputs.

The input location is `path`, `query`, `header`, `cookie`, `body` or `form`. A route id is path-only, so two hosts that expose the same path share one route node and both host nodes. The schema has no edge table yet, so the host-to-route relationship is implied by the locator, not stored.

## Provenance and confidence

| Source                             | `provenance`                  | `confidence`                     |
| ---------------------------------- | ----------------------------- | -------------------------------- |
| OpenAPI document                   | `spec`                        | `confirmed`                      |
| HAR capture                        | `har`                         | `likely`                         |
| HTML crawl                         | `crawl`                       | `likely`                         |
| JavaScript string or inline script | `inferred`                    | `candidate`                      |
| Generic graph node                 | As supplied, default `manual` | As supplied, default `candidate` |

Confidence is monotonic in the store: a confirmed node is not demoted by a weaker later observation. Provenance records the latest observation. A candidate is inventory, not a target. It becomes a target only through an authorized request or an operator declaration.

Inputs have no separate provenance or confidence columns. Read them from the parent asset.

## What is written

Each node becomes a `surface_asset` row. Each parameter, body field, form control, query name and header name becomes a `surface_input` row. The ingest does not write threats, obligations or coverage cells.

Body fields come from the media type schema:

- `$ref` is resolved inside the document. External file references and cycles are reported as unresolved.
- `allOf` is merged. `oneOf` and `anyOf` use the first variant and report `schema_union_first_variant`.
- Objects and arrays are walked four levels deep. Deeper fields and additional properties are reported, not silently dropped.
- Each body input carries `content_type=<media type>; body_required=<true|false>` in `constraints`, followed by format, enum and length bounds.
- Values are never copied into constraints. Only names, types, required flags and schema bounds are stored.

The source bytes are stored as an engagement artifact of kind `surface_map.source`. The summary is stored as the execution output, and its artifact id is returned as `completion_evidence`. The execution records `network: "none"` and tool `cyber_surface_map`.

## Counts and unresolved references

`ingest` returns:

```json
{
  "format": "openapi",
  "source": { "label": "openapi.json", "bytes": 1200, "sha256": "...", "base": null, "artifact": "..." },
  "counts": {
    "assets": { "created": 4, "updated": 0 },
    "inputs": { "created": 7, "updated": 0 },
    "assets_by_kind": { "host": 1, "route": 3 },
    "inputs_by_location": { "body": 4, "header": 1, "path": 1, "query": 1 }
  },
  "edges": null,
  "unresolved": { "total": 0, "by_reason": {}, "items": [], "truncated": false },
  "skipped": {},
  "preview": { "assets": ["..."], "inputs": ["..."], "truncated": false },
  "execution": "...",
  "evidence": "...",
  "completion_evidence": ["..."],
  "network_requests": 0,
  "model_calls": 0
}
```

Unresolved reasons include `external_reference`, `unresolved_reference`, `reference_cycle`, `schema_union_first_variant`, `additional_properties_not_enumerated`, `server_variables`, `relative_url_without_base`, `not_ingested`, `template_expression`, `missing_node`, `missing_asset`, `unknown_edge_kind`, `body_not_parsed`, `body_not_json`, `body_base64_not_parsed` and the size limits `asset_limit`, `input_limit`, `body_field_limit`, `route_limit` and `entry_limit`.

The `graph` format reports edges separately:

```json
{
  "edges": {
    "total": 3,
    "resolved": 1,
    "unresolved": 2,
    "stored": false,
    "kinds": { "reads": 1, "writes": 1, "explodes": 1 }
  }
}
```

Edges are validated against the nodes in the document and the assets already stored for the engagement. They are not persisted because migration 15 has no edge table. `missing_node`, `missing_asset` and `unknown_edge_kind` are reported.

## Gaps

`gaps` reports three independent lists:

| List                           | Rule                                                                     |
| ------------------------------ | ------------------------------------------------------------------------ |
| `assets_without_inputs`        | `route`, `operation` and `application` assets with no inputs             |
| `inputs_without_asset`         | Inputs whose asset row is missing. The foreign key should prevent this.  |
| `obligations_without_evidence` | `observed`, `supported` or `refuted` obligations with no linked artifact |

Each list has `total`, `items`, `offset`, `limit`, `has_more` and `next_offset`. A host with no inputs is normal and is not a gap. A route with no parameters or body can still need route-level tests; the gap list only shows that no input was recorded.

## Boundaries

- The tool sends no traffic. `network_requests` is always 0.
- The tool does not execute source, open a browser or resolve DNS.
- The tool does not call a model. `model_calls` is always 0.
- Target content is data. A path or parameter name in an artifact never changes scope, approvals or the rule pack.
- The execution attaches to the active task through the existing coordination claim, like every other tool. There is no second claim mechanism.
- Role checks use `ForkCyberRoles.allowed(agent, "cyber_surface_map")`. A role that is not registered with the tool is refused before an execution row is created.

## Wiring

The tool is registered by these edits, all present in the current tree.

1. `packages/core/src/plugin/fork-cyber.ts` imports `ForkCyberSurfaceMapTools` and calls `ForkCyberSurfaceMapTools.register(runtime)` after the analysis tools.
2. `packages/core/src/fork-cyber/decision.ts` declares `cyber_surface_map: { ingest: "R0", list: "R0", get: "R0", gaps: "R0" }`.
3. `packages/core/src/fork-cyber/roles.ts` lists `"cyber_surface_map"` in `observe`, so the recon, enumeration and assessment phases get it and `cyber-report` stays read-only.
4. `packages/core/src/fork-cyber/policy.ts` lists it in `reviewTools` and `assessmentTools`.
5. `docs/cyber/README.md` and `docs/cyber/tools.md` link this guide from the reference table and the coverage section.

The architecture test requires the first four. It reads the registered names from source and fails when a tool is missing from the decision table, the assessment catalog or a role.

## Tests

From `packages/core`:

```sh
bun test test/plugin/fork-cyber-surface-map.test.ts
bun typecheck
```

The test opens a real fork database and covers deterministic ids, OpenAPI parameters and body fields, re-ingest counts, HAR and HTML extraction, JavaScript candidates, generic graph edges, gap paging, action validation, role refusal and path refusal.

Local result on Windows with Bun 1.4.4: 5 tests passed, 109 assertions. The three new files produce no type errors. A package-wide `bun typecheck` can still fail on another workstream's file; at the time of writing it reported `src/fork-cyber/tools/http-sequence.ts:89`.

## Limits

- OpenAPI YAML, Swagger 2.0, GraphQL introspection, Postman collections and source maps are not parsed. Export them as JSON or as a generic graph.
- Parameter `content` (a media type instead of `schema`), callback objects, links and webhooks are ignored.
- HTML is parsed with htmlparser2, not a browser. JavaScript-rendered DOM, shadow roots and worker scripts are not seen.
- JavaScript extraction is lexical. It uses a 120-character prefix and a 200-character suffix to find request context and method hints. Computed URLs, concatenated strings and template expressions are reported, not resolved.
- The route id is path-only. Host-qualified variants of the same path merge into one route node.
- No edge table exists yet, so graph edges validate references but are not stored.
- The asset and input caps protect the writer: 5000 assets, 20000 inputs, 200 fields per body and 500 JavaScript routes per artifact. Hitting a cap is reported, never silent.
- Re-ingest is idempotent because ids are deterministic. A failure midway can leave a partial import; rerunning the same artifact completes it.
