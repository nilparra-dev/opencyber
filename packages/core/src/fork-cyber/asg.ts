export * as ForkCyberAsg from "./asg.js"

import { createHash } from "node:crypto"
import { Option, Schema } from "effect"
import { DomUtils, parseDocument } from "htmlparser2"

// Node and edge vocabulary from docs/cyber/coverage-runtime.md section 4.3. A1 ingests specs and captures; the
// obligation compiler of A2 is not part of this module.
export const NodeKind = Schema.Literals([
  "engagement",
  "host",
  "service",
  "application",
  "route",
  "operation",
  "input",
  "identity",
  "role",
  "object",
  "state",
  "secret",
  "image",
  "repository",
])
export type NodeKind = typeof NodeKind.Type
export const EdgeKind = Schema.Literals([
  "resolves_to",
  "exposes",
  "handles",
  "accepts",
  "reads",
  "writes",
  "authorizes",
  "owns",
  "transitions_to",
  "shares_sink_with",
])
export type EdgeKind = typeof EdgeKind.Type
export const Provenance = Schema.Literals(["spec", "har", "crawl", "code", "manual", "inferred"])
export type Provenance = typeof Provenance.Type
export const Confidence = Schema.Literals(["confirmed", "likely", "candidate"])
export type Confidence = typeof Confidence.Type
export const InputLocation = Schema.Literals(["path", "query", "header", "cookie", "body", "form"])
export type InputLocation = typeof InputLocation.Type
export const Source = Schema.Literals(["openapi", "swagger", "har", "html", "js", "postman"])
export type Source = typeof Source.Type
export const GapReason = Schema.Literals([
  "unsupported_format",
  "malformed_document",
  "unsupported_version",
  "unresolved_ref",
  "unsupported_body",
  "unsupported_schema",
  "relative_url_without_base",
  "truncated",
  "missing_server",
  "unreached",
  "empty_document",
])
export type GapReason = typeof GapReason.Type

// Highest-trust provenance wins when two sources describe the same asset. The order follows section 4.3:
// specifications, recorded traffic, crawls, code, operator additions, inference.
const trust: Record<Provenance, number> = { spec: 5, har: 4, crawl: 3, code: 2, manual: 1, inferred: 0 }
const assurance: Record<Confidence, number> = { confirmed: 2, likely: 1, candidate: 0 }

export function strongerProvenance(left: Provenance, right: Provenance): Provenance {
  return trust[left] >= trust[right] ? left : right
}

export function strongerConfidence(left: Confidence, right: Confidence): Confidence {
  return assurance[left] >= assurance[right] ? left : right
}

export function provenanceRank(value: Provenance) {
  return trust[value]
}

export type AssetKey = { kind: NodeKind; locator: string }
export type AssetDraft = AssetKey & {
  label: string
  provenance: Provenance
  confidence: Confidence
  attributes: Record<string, unknown>
}
export type InputDraft = {
  asset: AssetKey
  location: InputLocation
  name: string
  type: string
  constraints: Record<string, unknown>
  required: boolean
  auth: string
  ownership: string
  sink: string
  provenance: Provenance
  confidence: Confidence
}
export type EdgeDraft = {
  from: AssetKey
  to: AssetKey
  kind: EdgeKind
  provenance: Provenance
  confidence: Confidence
}
export type GapDraft = {
  source: Source
  asset?: AssetKey
  reason: GapReason
  blocker: string
  next_action: string
}
export type Graph = {
  assets: readonly AssetDraft[]
  inputs: readonly InputDraft[]
  edges: readonly EdgeDraft[]
  gaps: readonly GapDraft[]
}
export type ParseResult = { ok: true; graph: Graph } | { ok: false; message: string; gaps: readonly GapDraft[] }
export type ParseOptions = { base?: string; unreached?: readonly string[] }

export const MAX_JS_FINDINGS = 512
export const MAX_HTML_ELEMENTS = 200
export const MAX_HAR_ENTRIES = 2000
const MAX_BODY_DEPTH = 3
const MAX_LABEL = 200

export function assetID(owner: string, kind: NodeKind, locator: string) {
  return createHash("sha256").update(JSON.stringify([owner, kind, locator])).digest("hex")
}

export function inputID(owner: string, asset: string, location: InputLocation, name: string) {
  return createHash("sha256").update(JSON.stringify([owner, asset, location, name])).digest("hex")
}

export function canonicalInputKey(assetLocator: string, location: InputLocation, name: string) {
  return `${assetLocator}|${location}|${name}`
}

export function canonicalPath(pathname: string) {
  const collapsed = `/${pathname}`.replace(/\/{2,}/g, "/")
  if (collapsed === "/") return "/"
  // Route templates stay readable: the URL parser percent-encodes braces, while specs and captures use {name}.
  return collapsed.replace(/\/+$/, "").replace(/%7b/gi, "{").replace(/%7d/gi, "}")
}

function canonicalQuery(search: URLSearchParams) {
  const entries = [...search.entries()].sort(([leftKey, leftValue], [rightKey, rightValue]) =>
    leftKey === rightKey ? leftValue.localeCompare(rightValue) : leftKey.localeCompare(rightKey),
  )
  return entries.length === 0 ? "" : `?${new URLSearchParams(entries).toString()}`
}

// Canonical URL: lowercase scheme and host, default port removed, collapsed path, no trailing slash except root,
// sorted query keys and no fragment. The WHATWG URL parser already lowercases the host and strips default ports.
export function canonicalUrl(value: string) {
  const url = new URL(value)
  url.hash = ""
  return `${url.protocol}//${url.host}${canonicalPath(url.pathname)}${canonicalQuery(url.searchParams)}`
}

export function canonicalRoute(method: string, url: string) {
  return `${method.toUpperCase()} ${url}`
}

// A route is an operation, not one request: the query string contributes parameters, so it is not part of the
// route identity. Query keys are still sorted whenever a full URL is canonicalized.
function routeTarget(value: string) {
  if (isHttpUrl(value)) {
    const url = new URL(value)
    url.search = ""
    return canonicalUrl(url.href)
  }
  return canonicalPath(value.split("#")[0]!.split("?")[0] ?? "/")
}

function canonicalReference(value: string) {
  const [pathPart, queryPart = ""] = value.split("#")[0]!.split("?")
  const search = new URLSearchParams(queryPart)
  return `${canonicalPath(pathPart ?? "/")}${canonicalQuery(search)}`
}

export function isHttpUrl(value: string) {
  if (!URL.canParse(value)) return false
  const protocol = new URL(value).protocol
  return protocol === "http:" || protocol === "https:"
}

function endpoint(input: {
  method: string
  url: string
  provenance: Provenance
  confidence: Confidence
  application?: boolean
  auth?: string
  attributes?: Record<string, unknown>
}) {
  const method = input.method.toUpperCase()
  const absolute = isHttpUrl(input.url)
  const locator = canonicalRoute(method, routeTarget(input.url))
  const parsed = absolute ? new URL(input.url) : undefined
  const route: AssetKey = { kind: "route", locator }
  const assets: AssetDraft[] = [
    {
      kind: "route",
      locator,
      label: shown(`${method} ${parsed?.pathname ?? input.url}`),
      provenance: input.provenance,
      confidence: input.confidence,
      attributes: { ...(input.auth === undefined ? {} : { auth: input.auth }), ...input.attributes },
    },
  ]
  const edges: EdgeDraft[] = []
  if (parsed) {
    const host: AssetKey = { kind: "host", locator: parsed.hostname.toLowerCase() }
    const service: AssetKey = { kind: "service", locator: `${parsed.protocol}//${parsed.host}` }
    assets.push(
      {
        ...host,
        label: host.locator,
        provenance: input.provenance,
        confidence: input.confidence,
        attributes: {},
      },
      {
        ...service,
        label: service.locator,
        provenance: input.provenance,
        confidence: input.confidence,
        attributes: {},
      },
    )
    edges.push(
      { from: host, to: service, kind: "exposes", provenance: input.provenance, confidence: input.confidence },
      { from: service, to: route, kind: "exposes", provenance: input.provenance, confidence: input.confidence },
    )
    if (input.application) {
      const application: AssetKey = { kind: "application", locator: service.locator }
      assets.push({
        ...application,
        label: service.locator,
        provenance: input.provenance,
        confidence: input.confidence,
        attributes: {},
      })
      edges.push({
        from: application,
        to: route,
        kind: "exposes",
        provenance: input.provenance,
        confidence: input.confidence,
      })
    }
  }
  return { assets, edges, route, locator }
}

function queryInputs(
  url: string,
  route: AssetKey,
  provenance: Provenance,
  confidence: Confidence,
  auth: string,
): InputDraft[] {
  const absolute = isHttpUrl(url)
  const parsed = new URL(absolute ? url : `http://placeholder.invalid${url.startsWith("/") ? "" : "/"}${url}`)
  const names = new Set(parsed.searchParams.keys())
  return [...names].sort().map((name) => ({
    asset: route,
    location: "query",
    name,
    type: "string",
    constraints: {},
    required: false,
    auth,
    ownership: "",
    sink: "",
    provenance,
    confidence,
  }))
}

function shown(value: string) {
  return value.length > MAX_LABEL ? `${value.slice(0, MAX_LABEL)}...` : value
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string")
}

function strings(value: unknown) {
  return isStringArray(value) ? value : []
}

function jsonObject(text: string) {
  return Option.getOrUndefined(
    Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Record(Schema.String, Schema.Unknown)))(text),
  )
}

function gap(
  source: Source,
  reason: GapReason,
  blocker: string,
  next_action: string,
  asset?: AssetKey,
): GapDraft {
  return { source, reason, blocker, next_action, ...(asset === undefined ? {} : { asset }) }
}

function addGap(gaps: GapDraft[], value: GapDraft) {
  const exists = gaps.some(
    (item) =>
      item.reason === value.reason &&
      item.blocker === value.blocker &&
      item.asset?.kind === value.asset?.kind &&
      item.asset?.locator === value.asset?.locator,
  )
  if (!exists) gaps.push(value)
}

function unreachedGaps(source: Source, unreached: readonly string[] | undefined) {
  return (unreached ?? []).map((area) =>
    gap(
      source,
      "unreached",
      `unreached: ${shown(area)}`,
      "Obtain authorized access or an artifact from this area before treating it as covered.",
    ),
  )
}

function finishGraph(
  assets: readonly AssetDraft[],
  inputs: readonly InputDraft[],
  edges: readonly EdgeDraft[],
  gaps: readonly GapDraft[],
): Graph {
  const assetMap = new Map<string, AssetDraft>()
  for (const draft of assets) {
    const key = `${draft.kind}\u0000${draft.locator}`
    const existing = assetMap.get(key)
    if (!existing) {
      assetMap.set(key, { ...draft, attributes: { ...draft.attributes } })
      continue
    }
    assetMap.set(key, {
      ...existing,
      label: existing.label || draft.label,
      provenance: strongerProvenance(existing.provenance, draft.provenance),
      confidence: strongerConfidence(existing.confidence, draft.confidence),
      attributes: { ...draft.attributes, ...existing.attributes },
    })
  }
  const inputMap = new Map<string, InputDraft>()
  for (const draft of inputs) {
    const key = `${draft.asset.kind}\u0000${draft.asset.locator}\u0000${draft.location}\u0000${draft.name}`
    const existing = inputMap.get(key)
    if (!existing) {
      inputMap.set(key, draft)
      continue
    }
    inputMap.set(key, {
      ...existing,
      type: existing.type || draft.type,
      constraints: { ...draft.constraints, ...existing.constraints },
      required: existing.required || draft.required,
      auth: existing.auth || draft.auth,
      ownership: existing.ownership || draft.ownership,
      sink: existing.sink || draft.sink,
      provenance: strongerProvenance(existing.provenance, draft.provenance),
      confidence: strongerConfidence(existing.confidence, draft.confidence),
    })
  }
  const edgeMap = new Map<string, EdgeDraft>()
  for (const draft of edges) {
    const key = `${draft.from.kind}\u0000${draft.from.locator}\u0000${draft.to.kind}\u0000${draft.to.locator}\u0000${draft.kind}`
    const existing = edgeMap.get(key)
    edgeMap.set(
      key,
      existing === undefined
        ? draft
        : {
            ...existing,
            provenance: strongerProvenance(existing.provenance, draft.provenance),
            confidence: strongerConfidence(existing.confidence, draft.confidence),
          },
    )
  }
  const gapMap = new Map<string, GapDraft>()
  for (const value of gaps) {
    const key = `${value.reason}\u0000${value.blocker}\u0000${value.asset?.kind ?? ""}\u0000${value.asset?.locator ?? ""}`
    if (!gapMap.has(key)) gapMap.set(key, value)
  }
  return {
    assets: [...assetMap.values()],
    inputs: [...inputMap.values()],
    edges: [...edgeMap.values()],
    gaps: [...gapMap.values()],
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// JSON pointer and OpenAPI schema helpers

function pointer(root: unknown, reference: string): unknown {
  if (!reference.startsWith("#/")) return undefined
  return reference
    .slice(2)
    .split("/")
    .map((segment) => segment.replace(/~1/g, "/").replace(/~0/g, "~"))
    .reduce<unknown>((value, segment) => {
      if (!isRecord(value)) return undefined
      return value[segment]
    }, root)
}

type RefContext = { root: Record<string, unknown>; gaps: GapDraft[]; source: Source }

function deref(context: RefContext, value: unknown, seen: readonly string[]): unknown {
  if (!isRecord(value) || typeof value.$ref !== "string") return value
  const reference = value.$ref
  if (seen.includes(reference)) {
    addGap(
      context.gaps,
      gap(
        context.source,
        "unresolved_ref",
        `unresolved $ref: ${shown(reference)} forms a cycle`,
        "Inline or split the recursive schema before ingesting; properties below the cycle are not captured.",
      ),
    )
    return undefined
  }
  const resolved = pointer(context.root, reference)
  if (resolved === undefined) {
    addGap(
      context.gaps,
      gap(
        context.source,
        "unresolved_ref",
        `unresolved $ref: ${shown(reference)}`,
        "Supply a self-contained document; external references are not fetched.",
      ),
    )
    return undefined
  }
  return deref(context, resolved, [...seen, reference])
}

function schemaType(value: Record<string, unknown>) {
  const type = value.type
  if (typeof type === "string") return type
  if (isStringArray(type)) return type.join("|")
  if (isRecord(value.properties)) return "object"
  if (value.items !== undefined) return "array"
  return "string"
}

function constraintsOf(value: Record<string, unknown>) {
  const constraints: Record<string, unknown> = {}
  for (const key of [
    "format",
    "pattern",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "minLength",
    "maxLength",
    "minItems",
    "maxItems",
  ]) {
    if (value[key] !== undefined) constraints[key] = value[key]
  }
  if (Array.isArray(value.enum))
    constraints.enum = value.enum.filter(
      (item) => typeof item === "string" || typeof item === "number" || typeof item === "boolean",
    )
  const items = value.items
  if (isRecord(items) && typeof items.type === "string") constraints.items_type = items.type
  return constraints
}

type Flatten = {
  context: RefContext
  asset: AssetKey
  location: InputLocation
  provenance: Provenance
  confidence: Confidence
  auth: string
  out: InputDraft[]
}

function flattenSchema(
  schema: unknown,
  prefix: string,
  required: boolean,
  depth: number,
  state: Flatten,
  seen: readonly string[] = [],
) {
  const value = deref(state.context, schema, seen)
  if (!isRecord(value)) return
  const reference = isRecord(schema) && typeof schema.$ref === "string" ? schema.$ref : undefined
  const chain = reference === undefined ? seen : [...seen, reference]
  const type = schemaType(value)
  if (prefix) {
    state.out.push({
      asset: state.asset,
      location: state.location,
      name: prefix,
      type,
      constraints: constraintsOf(value),
      required,
      auth: state.auth,
      ownership: urlOwnership(prefix),
      sink: "",
      provenance: state.provenance,
      confidence: state.confidence,
    })
  }
  if (depth >= MAX_BODY_DEPTH) {
    if (isRecord(value.properties) && Object.keys(value.properties).length > 0)
      addGap(
        state.context.gaps,
        gap(
          state.context.source,
          "truncated",
          `body schema below ${prefix || "(root)"} exceeds depth ${MAX_BODY_DEPTH}`,
          "Inspect the specification for deeper properties; dotted flattening stops at depth 3.",
          state.asset,
        ),
      )
    return
  }
  if (type === "object" || isRecord(value.properties)) {
    const properties = isRecord(value.properties) ? value.properties : {}
    const requiredNames = strings(value.required)
    for (const key of Object.keys(properties).sort()) {
      flattenSchema(
        properties[key],
        prefix ? `${prefix}.${key}` : key,
        required && requiredNames.includes(key),
        depth + 1,
        state,
        chain,
      )
    }
    return
  }
  if (type === "array" && value.items !== undefined) {
    const items = deref(state.context, value.items, chain)
    if (isRecord(items) && isRecord(items.properties)) {
      const requiredNames = strings(items.required)
      for (const key of Object.keys(items.properties).sort()) {
        flattenSchema(
          items.properties[key],
          prefix ? `${prefix}.${key}` : key,
          required && requiredNames.includes(key),
          depth + 1,
          state,
          chain,
        )
      }
    }
  }
}

// Object identifiers in a path often belong to the authenticated principal. A2 decides ownership; A1 records a
// conservative hint so the field is not mistaken for a free input.
function urlOwnership(name: string) {
  return /^id$|_id$|[a-z]Id$|^uuid$/i.test(name) ? "candidate_object" : ""
}

function parameterInput(
  context: RefContext,
  parameter: unknown,
  asset: AssetKey,
  auth: string,
  provenance: Provenance,
  confidence: Confidence,
): InputDraft | undefined {
  const value = deref(context, parameter, [])
  if (!isRecord(value)) return undefined
  const location = value.in
  const name = value.name
  if (typeof name !== "string" || !["path", "query", "header", "cookie", "formData"].includes(String(location)))
    return undefined
  const locationValue = location === "formData" ? "form" : (location as InputLocation)
  const schema = deref(context, value.schema, [])
  const shape = isRecord(schema) ? schema : value
  return {
    asset,
    location: locationValue,
    // Header names are case-insensitive; canonical lowercase keys let captures and specifications merge.
    name: locationValue === "header" ? name.toLowerCase() : name,
    type: schemaType(shape),
    constraints: constraintsOf(shape),
    required: location === "path" ? true : value.required === true,
    auth,
    ownership: urlOwnership(name),
    sink: "",
    provenance,
    confidence,
  }
}

function securityNames(root: Record<string, unknown>, operation: Record<string, unknown>) {
  const requirements = operation.security ?? root.security
  if (!Array.isArray(requirements)) return "anonymous"
  const names = [
    ...new Set(requirements.flatMap((requirement) => (isRecord(requirement) ? Object.keys(requirement) : []))),
  ].sort()
  return names.length === 0 ? "anonymous" : names.join(",")
}

function joinServer(base: string, path: string) {
  const trimmed = base.replace(/\/+$/, "")
  return `${trimmed}${path.startsWith("/") ? "" : "/"}${path}`
}

function serverValue(server: unknown) {
  if (!isRecord(server) || typeof server.url !== "string") return undefined
  const variables = isRecord(server.variables) ? server.variables : {}
  return server.url.replace(/\{([^}]+)\}/g, (_, name: string) => {
    const variable = variables[name]
    return isRecord(variable) && typeof variable.default === "string" ? variable.default : name
  })
}

// ---------------------------------------------------------------------------------------------------------------------
// OpenAPI 3.x and Swagger 2.0

export function parseOpenApi(source: Source, text: string, options: ParseOptions = {}): ParseResult {
  const gaps: GapDraft[] = unreachedGaps(source, options.unreached)
  const document = jsonObject(text)
  if (document === undefined) {
    const yaml = /(^|\n)\s*(openapi|swagger)\s*:/i.test(text)
    const reason: GapReason = yaml ? "unsupported_format" : "malformed_document"
    const blocker = yaml
      ? "the document is YAML; this build parses JSON only and bundles no YAML parser"
      : "the document is not a JSON object"
    return {
      ok: false,
      message: yaml
        ? "The OpenAPI document is YAML. Convert it to JSON before ingesting; YAML is not supported."
        : "The OpenAPI document is not valid JSON.",
      gaps: [
        ...gaps,
        gap(
          source,
          reason,
          blocker,
          "Convert the specification to JSON (for example with an operator-run converter) and ingest it again.",
        ),
      ],
    }
  }
  const version = document.openapi
  const swagger = document.swagger
  const v3 = typeof version === "string" && version.startsWith("3.")
  const v2 = swagger === "2.0"
  if (!v3 && !v2) {
    return {
      ok: false,
      message: "The document is not an OpenAPI 3.x or Swagger 2.0 specification.",
      gaps: [
        ...gaps,
        gap(
          source,
          "unsupported_version",
          `unsupported specification version: ${shown(String(version ?? swagger ?? "missing"))}`,
          "Export an OpenAPI 3.x or Swagger 2.0 JSON document.",
        ),
      ],
    }
  }
  const paths = isRecord(document.paths) ? document.paths : {}
  let base: string | undefined
  if (v3) {
    const servers = Array.isArray(document.servers) ? document.servers : []
    base = servers.map(serverValue).find((value): value is string => value !== undefined && isHttpUrl(value))
    if (base === undefined)
      addGap(
        gaps,
        gap(
          source,
          "missing_server",
          "the document declares no absolute server URL",
          "Re-export the specification with a server URL; route locators stay path-only until then.",
        ),
      )
  } else if (typeof document.host === "string" && document.host.length > 0) {
    const scheme = isStringArray(document.schemes) && document.schemes[0] ? document.schemes[0] : "https"
    base = `${scheme}://${document.host}${typeof document.basePath === "string" ? document.basePath : ""}`
  } else {
    addGap(
      gaps,
      gap(
        source,
        "missing_server",
        "the document declares no host",
        "Re-export the specification with a host and basePath; route locators stay path-only until then.",
      ),
    )
  }
  const context: RefContext = { root: document, gaps, source }
  const assets: AssetDraft[] = []
  const inputs: InputDraft[] = []
  const edges: EdgeDraft[] = []
  let operations = 0
  const methods = ["get", "put", "post", "delete", "patch", "head", "options", "trace"]
  for (const path of Object.keys(paths).sort()) {
    const item = deref(context, paths[path], [])
    if (!isRecord(item)) continue
    for (const method of methods) {
      const operation = deref(context, item[method], [])
      if (!isRecord(operation)) continue
      operations++
      const auth = securityNames(document, operation)
      const route = endpoint({
        method,
        url: base === undefined ? path : joinServer(base, path),
        provenance: "spec",
        confidence: "confirmed",
        auth,
        attributes: {
          ...(typeof operation.operationId === "string" ? { operation_id: operation.operationId } : {}),
          ...(isStringArray(operation.tags) ? { tags: operation.tags } : {}),
        },
      })
      assets.push(...route.assets)
      edges.push(...route.edges)
      const declared = [
        ...(Array.isArray(item.parameters) ? item.parameters : []),
        ...(Array.isArray(operation.parameters) ? operation.parameters : []),
      ]
      for (const parameter of declared) {
        const resolved = deref(context, parameter, [])
        if (isRecord(resolved) && resolved.in === "body") continue
        const input = parameterInput(context, parameter, route.route, auth, "spec", "confirmed")
        if (input) inputs.push(input)
        else
          addGap(
            gaps,
            gap(
              source,
              "unsupported_schema",
              `unsupported parameter on ${route.locator}`,
              "Inspect the specification manually; the parameter is not represented in the graph.",
              route.route,
            ),
          )
      }
      if (v3 && operation.requestBody !== undefined) {
        const body = deref(context, operation.requestBody, [])
        if (!isRecord(body)) {
          addGap(
            gaps,
            gap(
              source,
              "unsupported_body",
              `unsupported request body on ${route.locator}`,
              "Inspect the specification manually; the request body is not represented.",
              route.route,
            ),
          )
        } else {
          const content = isRecord(body.content) ? body.content : {}
          const entries = Object.keys(content).sort()
          const supported = entries.filter((type) => /json|form-urlencoded|multipart\/form-data/.test(type))
          if (entries.length > 0 && supported.length === 0)
            addGap(
              gaps,
              gap(
                source,
                "unsupported_body",
                `unsupported request body media type on ${route.locator}: ${entries.join(", ")}`,
                "Only JSON and form bodies are flattened; inspect other media types manually.",
                route.route,
              ),
            )
          for (const type of supported) {
            const media = content[type]
            if (!isRecord(media)) continue
            const location: InputLocation = /form-urlencoded|multipart\/form-data/.test(type) ? "form" : "body"
            const schema = deref(context, media.schema, [])
            if (!isRecord(schema)) {
              addGap(
                gaps,
                gap(
                  source,
                  "unsupported_schema",
                  `request body schema is missing on ${route.locator}`,
                  "Inspect the specification manually; body properties are not represented.",
                  route.route,
                ),
              )
              continue
            }
            flattenSchema(schema, "", body.required === true, 0, {
              context,
              asset: route.route,
              location,
              provenance: "spec",
              confidence: "confirmed",
              auth,
              out: inputs,
            })
          }
        }
      }
      if (v2 && Array.isArray(operation.parameters)) {
        for (const parameter of operation.parameters) {
          const value = deref(context, parameter, [])
          if (!isRecord(value) || value.in !== "body") continue
          const schema = deref(context, value.schema, [])
          if (!isRecord(schema)) {
            addGap(
              gaps,
              gap(
                source,
                "unsupported_schema",
                `request body schema is missing on ${route.locator}`,
                "Inspect the specification manually; body properties are not represented.",
                route.route,
              ),
            )
            continue
          }
          flattenSchema(schema, "", value.required === true, 0, {
            context,
            asset: route.route,
            location: "body",
            provenance: "spec",
            confidence: "confirmed",
            auth,
            out: inputs,
          })
        }
      }
      if (typeof operation.operationId === "string" && operation.operationId.length > 0) {
        const operationAsset: AssetKey = { kind: "operation", locator: operation.operationId }
        assets.push({
          ...operationAsset,
          label: shown(operation.operationId),
          provenance: "spec",
          confidence: "confirmed",
          attributes: { method: method.toUpperCase() },
        })
        edges.push({
          from: route.route,
          to: operationAsset,
          kind: "handles",
          provenance: "spec",
          confidence: "confirmed",
        })
      }
    }
  }
  if (operations === 0)
    addGap(
      gaps,
      gap(
        source,
        "empty_document",
        "the document declares no path operations",
        "Confirm the export contains paths and methods; an empty specification describes no endpoints.",
      ),
    )
  return { ok: true, graph: finishGraph(assets, inputs, edges, gaps) }
}

// ---------------------------------------------------------------------------------------------------------------------
// HAR 1.2

function harInput(
  asset: AssetKey,
  location: InputLocation,
  name: string,
  type: string,
  confidence: Confidence,
  required = false,
): InputDraft {
  return {
    asset,
    location,
    name,
    type,
    constraints: {},
    required,
    auth: location === "header" ? "observed" : "",
    ownership: "",
    sink: "",
    provenance: "har",
    confidence,
  }
}

export function parseHar(source: Source, text: string, options: ParseOptions = {}): ParseResult {
  const gaps: GapDraft[] = unreachedGaps(source, options.unreached)
  const document = jsonObject(text)
  const log = document && isRecord(document.log) ? document.log : undefined
  if (!document || !log || !Array.isArray(log.entries)) {
    return {
      ok: false,
      message: "The file is not a HAR 1.2 document with log.entries.",
      gaps: [
        ...gaps,
        gap(
          source,
          "malformed_document",
          "the document has no log.entries array",
          "Export a HAR 1.2 capture from the browser or proxy.",
        ),
      ],
    }
  }
  const entries = log.entries.slice(0, MAX_HAR_ENTRIES)
  if (log.entries.length > MAX_HAR_ENTRIES)
    addGap(
      gaps,
      gap(
        source,
        "truncated",
        `HAR contains ${log.entries.length} entries; only the first ${MAX_HAR_ENTRIES} were read`,
        "Split the capture and ingest the remaining entries separately.",
      ),
    )
  const assets: AssetDraft[] = []
  const inputs: InputDraft[] = []
  const edges: EdgeDraft[] = []
  for (const entry of entries) {
    if (!isRecord(entry) || !isRecord(entry.request)) continue
    const request = entry.request
    if (typeof request.url !== "string" || !isHttpUrl(request.url)) continue
    const method = typeof request.method === "string" ? request.method : "GET"
    const headers = Array.isArray(request.headers) ? request.headers.filter(isRecord) : []
    const authHeader = headers.some(
      (header) =>
        typeof header.name === "string" &&
        ["authorization", "proxy-authorization"].includes(header.name.toLowerCase()),
    )
    const response = isRecord(entry.response) ? entry.response : undefined
    const route = endpoint({
      method,
      url: request.url,
      provenance: "har",
      confidence: "confirmed",
      auth: authHeader ? "observed" : "anonymous",
      attributes: response?.status === undefined ? {} : { har_status: response.status },
    })
    assets.push(...route.assets)
    edges.push(...route.edges)
    inputs.push(...queryInputs(request.url, route.route, "har", "confirmed", authHeader ? "observed" : "anonymous"))
    for (const header of headers) {
      const name = typeof header.name === "string" ? header.name : undefined
      if (name === undefined) continue
      if (!["authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token"].includes(name.toLowerCase()))
        continue
      inputs.push(
        harInput(
          route.route,
          name.toLowerCase() === "cookie" ? "cookie" : "header",
          name.toLowerCase() === "cookie" ? name : name.toLowerCase(),
          "string",
          "confirmed",
          true,
        ),
      )
    }
    if (Array.isArray(request.cookies)) {
      for (const cookie of request.cookies) {
        if (isRecord(cookie) && typeof cookie.name === "string")
          inputs.push(harInput(route.route, "cookie", cookie.name, "string", "confirmed"))
      }
    }
    const postData = isRecord(request.postData) ? request.postData : undefined
    if (postData) {
      const mime = typeof postData.mimeType === "string" ? postData.mimeType : ""
      const params = Array.isArray(postData.params) ? postData.params.filter(isRecord) : []
      if (params.length > 0) {
        for (const parameter of params) {
          if (typeof parameter.name === "string")
            inputs.push(harInput(route.route, "form", parameter.name, "string", "confirmed"))
        }
      } else if (/json/.test(mime) && typeof postData.text === "string") {
        const body = jsonObject(postData.text)
        if (body) {
          for (const name of Object.keys(body).sort()) {
            const value = body[name]
            const type = Array.isArray(value)
              ? "array"
              : typeof value === "object" && value !== null
                ? "object"
                : typeof value
            inputs.push(harInput(route.route, "body", name, type, "confirmed"))
          }
        } else {
          addGap(
            gaps,
            gap(
              source,
              "unsupported_body",
              `HAR request body on ${route.locator} is not a JSON object`,
              "Inspect the entry manually; non-object bodies are not flattened.",
              route.route,
            ),
          )
        }
      }
    }
  }
  if (entries.length === 0)
    addGap(
      gaps,
      gap(
        source,
        "empty_document",
        "the HAR capture has no entries",
        "Record at least one request before exporting the HAR.",
      ),
    )
  return { ok: true, graph: finishGraph(assets, inputs, edges, gaps) }
}

// ---------------------------------------------------------------------------------------------------------------------
// HTML

const staticAsset = /\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|otf|map)(?:$|[?#])/i

function absoluteBase(value: string | undefined) {
  return value !== undefined && isHttpUrl(value) ? canonicalUrl(value) : undefined
}

function resolveReference(reference: string, base: string | undefined) {
  const trimmed = reference.trim()
  if (trimmed === "" || trimmed.startsWith("#") || /^(?:javascript|mailto|data|tel):/i.test(trimmed)) return undefined
  if (isHttpUrl(trimmed)) return trimmed
  if (base !== undefined) {
    try {
      return new URL(trimmed, base).href
    } catch {
      return undefined
    }
  }
  if (!trimmed.startsWith("/")) return undefined
  return canonicalReference(trimmed)
}

export function parseHtml(source: Source, text: string, options: ParseOptions = {}): ParseResult {
  const gaps: GapDraft[] = unreachedGaps(source, options.unreached)
  const document = parseDocument(text, { decodeEntities: true })
  const explicit = absoluteBase(options.base)
  const declared = DomUtils.findAll((node) => node.name === "base", document)
    .map((node) => node.attribs.href)
    .find((href) => href !== undefined && isHttpUrl(href))
  const base = explicit ?? absoluteBase(declared)
  if (options.base !== undefined && explicit === undefined)
    return {
      ok: false,
      message: "The HTML base must be an absolute HTTP(S) URL.",
      gaps: [
        ...gaps,
        gap(
          source,
          "malformed_document",
          "the supplied base is not an absolute HTTP(S) URL",
          "Supply the site origin, for example https://app.example.test.",
        ),
      ],
    }
  const assets: AssetDraft[] = []
  const inputs: InputDraft[] = []
  const edges: EdgeDraft[] = []
  let relative = 0
  const forms = DomUtils.findAll((node) => node.name === "form", document)
  for (const form of forms.slice(0, MAX_HTML_ELEMENTS)) {
    const action = form.attribs.action ?? (base === undefined ? "" : base)
    const resolved = resolveReference(action, base)
    if (resolved === undefined) {
      relative++
      continue
    }
    const method = (form.attribs.method ?? "GET").trim().toUpperCase()
    if (!/^[A-Z]+$/.test(method) || method === "DIALOG") continue
    if (!isHttpUrl(resolved)) relative++
    const route = endpoint({ method, url: resolved, provenance: "crawl", confidence: "likely", application: true })
    assets.push(...route.assets)
    edges.push(...route.edges)
    const controls = DomUtils.findAll((node) => ["input", "select", "textarea"].includes(node.name), form)
    if (controls.length > MAX_HTML_ELEMENTS)
      addGap(
        gaps,
        gap(
          source,
          "truncated",
          `an HTML form contains ${controls.length} controls; only the first ${MAX_HTML_ELEMENTS} were read`,
          "Split the form or inspect the remaining controls manually.",
        ),
      )
    for (const control of controls.slice(0, MAX_HTML_ELEMENTS)) {
      const name = control.attribs.name
      if (name === undefined || name === "") continue
      const kind = control.name === "input" ? (control.attribs.type ?? "text").toLowerCase() : control.name
      if (["submit", "button", "reset", "image"].includes(kind)) continue
      const options =
        control.name === "select"
          ? DomUtils.findAll((node) => node.name === "option", control)
              .map((option) => option.attribs.value ?? DomUtils.textContent(option).trim())
              .filter((value) => value.length > 0)
          : []
      const constraints: Record<string, unknown> = {}
      if (options.length > 0) constraints.enum = options
      if (control.attribs.pattern !== undefined) constraints.pattern = control.attribs.pattern
      if (control.attribs.minlength !== undefined) constraints.minLength = Number(control.attribs.minlength)
      if (control.attribs.maxlength !== undefined) constraints.maxLength = Number(control.attribs.maxlength)
      inputs.push({
        asset: route.route,
        location: "form",
        name,
        type: kind,
        constraints,
        required: control.attribs.required !== undefined,
        auth: "",
        ownership: urlOwnership(name),
        sink: "",
        provenance: "crawl",
        confidence: "likely",
      })
    }
  }
  if (forms.length > MAX_HTML_ELEMENTS)
    addGap(
      gaps,
      gap(
        source,
        "truncated",
        `HTML contains ${forms.length} forms; only the first ${MAX_HTML_ELEMENTS} were read`,
        "Split the page and ingest the remaining forms separately.",
      ),
    )
  const links = DomUtils.findAll((node) => node.name === "a", document)
  for (const link of links.slice(0, MAX_HTML_ELEMENTS)) {
    const href = link.attribs.href
    if (href === undefined || staticAsset.test(href)) continue
    const resolved = resolveReference(href, base)
    if (resolved === undefined) {
      if (href.startsWith("/")) relative++
      continue
    }
    if (!isHttpUrl(resolved)) relative++
    const route = endpoint({
      method: "GET",
      url: resolved,
      provenance: "crawl",
      confidence: "likely",
      application: true,
    })
    assets.push(...route.assets)
    edges.push(...route.edges)
  }
  if (links.length > MAX_HTML_ELEMENTS)
    addGap(
      gaps,
      gap(
        source,
        "truncated",
        `HTML contains ${links.length} links; only the first ${MAX_HTML_ELEMENTS} were read`,
        "Split the page and ingest the remaining links separately.",
      ),
    )
  const scripts = DomUtils.findAll((node) => node.name === "script", document)
  if (scripts.length > MAX_HTML_ELEMENTS)
    addGap(
      gaps,
      gap(
        source,
        "truncated",
        `HTML contains ${scripts.length} scripts; only the first ${MAX_HTML_ELEMENTS} were read`,
        "Split the page and ingest the remaining scripts separately.",
      ),
    )
  for (const script of scripts.slice(0, MAX_HTML_ELEMENTS)) {
    const src = script.attribs.src
    if (src === undefined) continue
    const resolved = resolveReference(src, base)
    if (resolved === undefined) {
      if (src.startsWith("/")) relative++
      continue
    }
    if (!isHttpUrl(resolved)) relative++
    const route = endpoint({
      method: "GET",
      url: resolved,
      provenance: "crawl",
      confidence: "likely",
      application: true,
    })
    assets.push(...route.assets)
    edges.push(...route.edges)
  }
  if (relative > 0)
    addGap(
      gaps,
      gap(
        source,
        "relative_url_without_base",
        `${relative} relative HTML reference(s) remain path-only because no base or origin was supplied`,
        "Ingest the page with base set to the site origin, then route locators become absolute.",
      ),
    )
  return { ok: true, graph: finishGraph(assets, inputs, edges, gaps) }
}

// ---------------------------------------------------------------------------------------------------------------------
// JavaScript

// Method inference is bounded to the call's own options: the text up to its closing parenthesis or object brace.
function methodNear(text: string, start: number, terminator: string) {
  const rest = text.slice(start)
  const stop = rest.indexOf(terminator)
  const window = stop === -1 ? rest.slice(0, 160) : rest.slice(0, stop)
  return /method\s*:\s*["']([A-Za-z]+)["']/.exec(window)?.[1]?.toUpperCase()
}

function eachMatch(pattern: RegExp, text: string, handler: (match: RegExpExecArray) => boolean) {
  const regex = new RegExp(pattern.source, pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`)
  let match: RegExpExecArray | null
  while ((match = regex.exec(text)) !== null) {
    if (match[0] === "") regex.lastIndex++
    if (!handler(match)) return
  }
}

export function parseJavaScript(source: Source, text: string, options: ParseOptions = {}): ParseResult {
  const gaps: GapDraft[] = unreachedGaps(source, options.unreached)
  const base = absoluteBase(options.base)
  type Found = { method: string; raw: string; confidence: Confidence }
  const found = new Map<string, Found>()
  let considered = 0
  let truncated = false
  const add = (raw: string, method: string, confidence: Confidence, bare = false) => {
    if (considered >= MAX_JS_FINDINGS) {
      truncated = true
      return false
    }
    // A bare string literal inside an explicit POST/PUT call is not evidence of a GET route.
    if (bare && method === "GET" && [...found.values()].some((item) => item.raw === raw && item.method !== "GET"))
      return true
    considered++
    const key = `${method} ${raw}`
    const existing = found.get(key)
    if (existing) {
      existing.confidence = strongerConfidence(existing.confidence, confidence)
      return true
    }
    found.set(key, { method, raw, confidence })
    return true
  }
  eachMatch(/(fetch|axios(?:\.(get|post|put|patch|delete|head|options))?)\s*\(\s*(["'`])([^"'`]+)\3/g, text, (match) => {
    const call = match[1] ?? "fetch"
    const url = match[4] ?? ""
    const method = call.startsWith("axios.")
      ? call.slice("axios.".length).toUpperCase()
      : (methodNear(text, match.index + match[0].length, ")") ?? "GET")
    return add(url, method, "likely")
  })
  eachMatch(/(?:pushState|replaceState)\s*\(\s*[^,]*,\s*[^,]*,\s*(["'`])([^"'`]+)\1/g, text, (match) =>
    add(match[2] ?? "", "GET", "likely"),
  )
  eachMatch(/\b(?:url|path|endpoint|href)\s*[:=]\s*(["'`])([^"'`]+)\1/g, text, (match) => {
    const url = match[2] ?? ""
    const method = methodNear(text, match.index + match[0].length, "}") ?? "GET"
    return add(url, method, "likely")
  })
  eachMatch(/(["'`])(https?:\/\/[^"'`\s<>]+)\1/g, text, (match) => add(match[2] ?? "", "GET", "likely"))
  eachMatch(/(["'`])(\/(?!\/)[^"'`\s<>]{2,})\1/g, text, (match) => add(match[2] ?? "", "GET", "candidate", true))
  if (truncated)
    addGap(
      gaps,
      gap(
        source,
        "truncated",
        `JavaScript endpoint extraction stopped after ${MAX_JS_FINDINGS} candidate strings`,
        "Split the bundle and ingest the remaining files separately.",
      ),
    )
  const assets: AssetDraft[] = []
  const inputs: InputDraft[] = []
  const edges: EdgeDraft[] = []
  let relative = 0
  for (const finding of found.values()) {
    const raw = finding.raw.replace(/\$\{[^}]+\}/g, "{param}")
    if (raw.length === 0 || (!raw.startsWith("/") && !isHttpUrl(raw)) || staticAsset.test(raw)) continue
    const resolved = isHttpUrl(raw) ? raw : base !== undefined ? new URL(raw, base).href : raw
    if (base === undefined && !isHttpUrl(raw)) relative++
    const route = endpoint({
      method: finding.method,
      url: resolved,
      provenance: "code",
      confidence: finding.confidence,
      application: isHttpUrl(resolved),
    })
    assets.push(...route.assets)
    edges.push(...route.edges)
    inputs.push(...queryInputs(resolved, route.route, "code", finding.confidence, ""))
  }
  if (relative > 0)
    addGap(
      gaps,
      gap(
        source,
        "relative_url_without_base",
        `${relative} JavaScript endpoint literal(s) remain path-only because no base or origin was supplied`,
        "Ingest the bundle with base set to the application origin to make the routes absolute.",
      ),
    )
  return { ok: true, graph: finishGraph(assets, inputs, edges, gaps) }
}

// ---------------------------------------------------------------------------------------------------------------------

export function parse(source: Source, text: string, options: ParseOptions = {}): ParseResult {
  if (source === "openapi" || source === "swagger") return parseOpenApi(source, text, options)
  if (source === "har") return parseHar(source, text, options)
  if (source === "html") return parseHtml(source, text, options)
  if (source === "js") return parseJavaScript(source, text, options)
  return {
    ok: false,
    message: "Postman collections are not supported by this build.",
    gaps: [
      ...unreachedGaps(source, options.unreached),
      gap(
        source,
        "unsupported_format",
        "Postman v2.1 ingest is not implemented",
        "Export the collection as OpenAPI, or convert it before ingesting.",
      ),
    ],
  }
}
