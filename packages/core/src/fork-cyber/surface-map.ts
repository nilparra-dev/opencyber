export * as ForkCyberSurfaceMap from "./surface-map.js"

import { Effect, Option, Schema } from "effect"
import { DomUtils, parseDocument } from "htmlparser2"
import { ForkCyberDiagnostics } from "./diagnostics.js"
import { ForkCyberRoles } from "./roles.js"
import { ForkCyberStore } from "./store.js"
import { ForkCyberSurfaceGraph } from "./surface-graph.js"

// Artifact ingest is local work. The cap matches the existing surface import boundary so one model call cannot
// stream an unbounded document through the parser or the SQLite writer.
export const MAX_SOURCE_BYTES = 4 * 1024 * 1024

export const Format = Schema.Literals(["openapi", "har", "html", "javascript", "graph"])
export type Format = typeof Format.Type

const Page = {
  offset: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(0))),
  limit: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isBetween({ minimum: 1, maximum: 100 }))),
}

const text = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(4096))

export const Action = Schema.Union([
  Schema.Struct({
    action: Schema.Literal("ingest"),
    format: Schema.optional(Format),
    file: Schema.optional(text),
    content: Schema.optional(Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(MAX_SOURCE_BYTES))),
    base: Schema.optional(Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(2048))),
  }),
  Schema.Struct({
    action: Schema.Literal("list"),
    kind: Schema.optional(ForkCyberSurfaceGraph.AssetKind),
    provenance: Schema.optional(ForkCyberSurfaceGraph.Provenance),
    confidence: Schema.optional(ForkCyberSurfaceGraph.Confidence),
    search: Schema.optional(Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(200))),
    ...Page,
  }),
  Schema.Struct({ action: Schema.Literal("get"), id: text, ...Page }),
  Schema.Struct({ action: Schema.Literal("gaps"), ...Page }),
])
export type Action = typeof Action.Type

type Store = Effect.Success<ReturnType<typeof ForkCyberStore.open>>
export type Actor = { owner: string; session: string; agent: string }
export type Source = { bytes: Uint8Array; label: string; format?: Format; base?: string }

type AssetKind = ForkCyberSurfaceGraph.AssetKind
type Provenance = ForkCyberSurfaceGraph.Provenance
type Confidence = ForkCyberSurfaceGraph.Confidence

type DraftInput = {
  location: string
  name: string
  type: string | null
  constraints: string | null
  required: boolean
  auth: string | null
  ownership: string | null
  sink: string | null
  canonicalization: string | null
}

type Draft = {
  kind: AssetKind
  locator: string
  provenance: Provenance
  confidence: Confidence
  inputs: Map<string, { input: DraftInput; rank: number }>
}

type Context = {
  drafts: Map<string, Draft>
  known: ReadonlySet<string>
  external: Map<string, { asset: string; input: DraftInput }>
  unresolved: Map<string, { reference: string; reason: string }>
  reasons: Map<string, number>
  skipped: Map<string, number>
  inputs: number
}

const MAX_ASSETS = 5000
const MAX_INPUTS = 20000
const MAX_FIELDS = 200
const MAX_ROUTES = 500
const MAX_ENTRIES = 5000
const MAX_BODY_TEXT = 256 * 1024

const methods = ["get", "put", "post", "delete", "patch", "head", "options", "trace"] as const
const concreteMethods = /^(?:GET|PUT|POST|DELETE|PATCH|HEAD|OPTIONS|TRACE)$/
const edgeKinds = new Set([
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
const staticAsset =
  /\.(?:js|mjs|cjs|css|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|mp4|webm|mp3|wav|pdf|zip|gz|tgz|br|wasm)$/i

const provenanceRank: Record<Provenance, number> = {
  spec: 6,
  har: 5,
  crawl: 4,
  code: 3,
  manual: 2,
  inferred: 1,
}
const confidenceRank: Record<Confidence, number> = { confirmed: 3, likely: 2, candidate: 1 }

const shown = (value: string, maximum: number) =>
  value.length > maximum ? value.slice(0, Math.max(0, maximum - 3)) + "..." : value

const inputID = (asset: string, location: string, name: string) => "input:" + asset + "/" + location + "." + name

const invalid = (message: string, recovery: string) =>
  new ForkCyberDiagnostics.Failure({
    category: "input",
    operation: "cyber_surface_map",
    message,
    target_started: false,
    effects: "not_started",
    recovery,
  })

const requireRole = Effect.fn(function* (actor: Actor) {
  if (!ForkCyberRoles.allowed(actor.agent, "cyber_surface_map"))
    return yield* Effect.fail(new Error("Phase " + actor.agent + " cannot execute cyber_surface_map"))
})

const context = (known: ReadonlySet<string>): Context => ({
  drafts: new Map(),
  known,
  external: new Map(),
  unresolved: new Map(),
  reasons: new Map(),
  skipped: new Map(),
  inputs: 0,
})

function note(current: Context, reason: string, reference: string) {
  current.reasons.set(reason, (current.reasons.get(reason) ?? 0) + 1)
  if (current.unresolved.size < 100)
    current.unresolved.set(reason + ":" + reference, { reference: shown(reference, 300), reason })
}

function skip(current: Context, reason: string) {
  current.skipped.set(reason, (current.skipped.get(reason) ?? 0) + 1)
}

function asset(current: Context, kind: AssetKind, locator: string, provenance: Provenance, confidence: Confidence) {
  const id = kind + ":" + locator
  const existing = current.drafts.get(id)
  if (existing) {
    if (provenanceRank[provenance] > provenanceRank[existing.provenance]) existing.provenance = provenance
    if (confidenceRank[confidence] > confidenceRank[existing.confidence]) existing.confidence = confidence
    return id
  }
  if (current.drafts.size >= MAX_ASSETS) {
    note(current, "asset_limit", locator)
    return undefined
  }
  current.drafts.set(id, { kind, locator, provenance, confidence, inputs: new Map() })
  return id
}

function input(current: Context, assetID: string, value: DraftInput, rank: number) {
  const name = shown(value.name.trim(), 200)
  if (!name) return
  const normalized = { ...value, name }
  const draft = current.drafts.get(assetID)
  if (draft) {
    const id = inputID(assetID, normalized.location, name)
    const existing = draft.inputs.get(id)
    if (existing && existing.rank > rank) return
    if (!existing && current.inputs >= MAX_INPUTS) {
      note(current, "input_limit", id)
      return
    }
    if (!existing) current.inputs += 1
    draft.inputs.set(id, { input: normalized, rank })
    return
  }
  if (!current.known.has(assetID)) return
  const id = inputID(assetID, normalized.location, name)
  if (current.external.has(id)) return
  if (current.inputs >= MAX_INPUTS) {
    note(current, "input_limit", id)
    return
  }
  current.inputs += 1
  current.external.set(id, { asset: assetID, input: normalized })
}

function host(current: Context, hostname: string, provenance: Provenance, confidence: Confidence) {
  const value = hostname.toLowerCase()
  if (!value) return
  asset(current, "host", value, provenance, confidence)
}

function queryInputs(current: Context, assetID: string, url: URL, rank: number, auth: string | null) {
  for (const name of [...new Set(url.searchParams.keys())].sort())
    input(
      current,
      assetID,
      {
        location: "query",
        name,
        type: null,
        constraints: null,
        required: false,
        auth,
        ownership: null,
        sink: null,
        canonicalization: null,
      },
      rank,
    )
}

const object = (value: unknown): Record<string, unknown> | undefined =>
  typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined
const array = (value: unknown): unknown[] | undefined => (Array.isArray(value) ? value : undefined)
const string = (value: unknown) => (typeof value === "string" ? value : undefined)
const number = (value: unknown) => (typeof value === "number" && Number.isFinite(value) ? value : undefined)

const decoded = <A>(schema: Schema.Codec<A, unknown>, value: unknown) =>
  Option.getOrUndefined(Schema.decodeUnknownOption(schema)(value))

function resolveReference(
  current: Context,
  root: Record<string, unknown>,
  value: unknown,
  seen: Set<string> = new Set(),
): unknown {
  const node = object(value)
  const reference = node === undefined ? undefined : string(node.$ref)
  if (reference === undefined) return value
  if (!reference.startsWith("#/")) {
    note(current, "external_reference", reference)
    return undefined
  }
  if (seen.has(reference)) {
    note(current, "reference_cycle", reference)
    return undefined
  }
  seen.add(reference)
  const target = reference
    .slice(2)
    .split("/")
    .reduce<unknown>((cursor, token) => {
      const key = token.replace(/~1/g, "/").replace(/~0/g, "~")
      const entry = object(cursor)
      return entry !== undefined && Object.hasOwn(entry, key) ? entry[key] : undefined
    }, root)
  if (target === undefined) {
    note(current, "unresolved_reference", reference)
    return undefined
  }
  return resolveReference(current, root, target, seen)
}

function typeOf(value: unknown): string | undefined {
  const schema = object(value)
  if (schema === undefined) return undefined
  const declared = string(schema.type)
  if (declared !== undefined) return declared
  if (object(schema.properties) !== undefined) return "object"
  if (schema.items !== undefined) return "array"
  const union = array(schema.oneOf) ?? array(schema.anyOf) ?? array(schema.allOf)
  return union?.[0] === undefined ? undefined : (typeOf(union[0]) ?? "object")
}

function constraintsOf(value: unknown): string {
  const schema = object(value)
  if (schema === undefined) return ""
  const entries: string[] = []
  const format = string(schema.format)
  if (format !== undefined) entries.push("format=" + shown(format, 60))
  const values = array(schema.enum)
  if (values !== undefined)
    entries.push(
      "enum=" +
        shown(
          values
            .slice(0, 12)
            .map((entry) => (typeof entry === "string" ? entry : String(entry)))
            .join("|"),
          120,
        ),
    )
  const pattern = string(schema.pattern)
  if (pattern !== undefined) entries.push("pattern=" + shown(pattern, 80))
  for (const key of ["minimum", "maximum", "minLength", "maxLength", "minItems", "maxItems"]) {
    const value = number(schema[key])
    if (value !== undefined) entries.push(key + "=" + value)
  }
  return shown(entries.join("; "), 200)
}

type Field = { name: string; type: string; constraints: string; required: boolean }

function bodyFields(
  current: Context,
  root: Record<string, unknown>,
  value: unknown,
  prefix: string,
  required: boolean,
  depth: number,
  out: Field[],
) {
  if (out.length >= MAX_FIELDS) {
    note(current, "body_field_limit", prefix || "body")
    return
  }
  const schema = object(resolveReference(current, root, value))
  if (schema === undefined) {
    out.push({ name: prefix || "body", type: "unknown", constraints: "", required })
    return
  }
  const union = array(schema.oneOf) ?? array(schema.anyOf)
  if (union?.[0] !== undefined) {
    note(current, "schema_union_first_variant", prefix || "body")
    bodyFields(current, root, union[0], prefix, required, depth, out)
    return
  }
  const allOf = array(schema.allOf)
  if (allOf !== undefined) {
    for (const entry of allOf) bodyFields(current, root, entry, prefix, required, depth, out)
    if (object(schema.properties) === undefined) return
  }
  const properties = object(schema.properties)
  if (properties !== undefined) {
    if (depth >= 4) {
      note(current, "body_depth_limit", prefix || "body")
      out.push({ name: prefix || "body", type: "object", constraints: "max_depth", required })
      return
    }
    if (schema.additionalProperties !== undefined && schema.additionalProperties !== false)
      note(current, "additional_properties_not_enumerated", prefix || "body")
    const requiredNames = new Set((array(schema.required) ?? []).flatMap((entry) => (string(entry) ? [entry] : [])))
    for (const [name, property] of Object.entries(properties).sort(([left], [right]) => left.localeCompare(right))) {
      bodyFields(current, root, property, prefix ? prefix + "." + name : name, requiredNames.has(name), depth + 1, out)
      if (out.length >= MAX_FIELDS) return
    }
    return
  }
  if (schema.items !== undefined || string(schema.type) === "array") {
    const items = resolveReference(current, root, schema.items)
    const item = object(items)
    const branch = prefix ? prefix + "[]" : "body[]"
    if (item !== undefined && (object(item.properties) !== undefined || item.items !== undefined)) {
      bodyFields(current, root, schema.items, branch, false, depth + 1, out)
      return
    }
    out.push({ name: branch, type: typeOf(items) ?? "unknown", constraints: constraintsOf(items), required })
    return
  }
  out.push({ name: prefix || "body", type: typeOf(schema) ?? "unknown", constraints: constraintsOf(schema), required })
}

function authOf(security: unknown): string {
  const requirements = array(security) ?? []
  const anonymous =
    requirements.length === 0 || requirements.some((entry) => Object.keys(object(entry) ?? {}).length === 0)
  if (anonymous) return "anonymous"
  const names = [...new Set(requirements.flatMap((entry) => Object.keys(object(entry) ?? {})))].sort()
  return shown(names.join("+") || "anonymous", 100)
}

const OpenApi = Schema.Struct({
  openapi: Schema.optional(Schema.String),
  swagger: Schema.optional(Schema.String),
  servers: Schema.optional(Schema.Array(Schema.Struct({ url: Schema.optional(Schema.String) }))),
  paths: Schema.optional(Schema.Record(Schema.String, Schema.Record(Schema.String, Schema.Unknown))),
  security: Schema.optional(Schema.Array(Schema.Record(Schema.String, Schema.Array(Schema.String)))),
})
const Parameter = Schema.Struct({
  name: Schema.optional(Schema.String),
  in: Schema.optional(Schema.String),
  required: Schema.optional(Schema.Boolean),
  schema: Schema.optional(Schema.Unknown),
  type: Schema.optional(Schema.String),
  format: Schema.optional(Schema.String),
  enum: Schema.optional(Schema.Array(Schema.Unknown)),
  pattern: Schema.optional(Schema.String),
  minimum: Schema.optional(Schema.Number),
  maximum: Schema.optional(Schema.Number),
  maxLength: Schema.optional(Schema.Number),
  minLength: Schema.optional(Schema.Number),
  items: Schema.optional(Schema.Unknown),
})
const Operation = Schema.Struct({
  parameters: Schema.optional(Schema.Array(Schema.Unknown)),
  requestBody: Schema.optional(Schema.Unknown),
  security: Schema.optional(Schema.Array(Schema.Record(Schema.String, Schema.Array(Schema.String)))),
})
const RequestBody = Schema.Struct({
  required: Schema.optional(Schema.Boolean),
  content: Schema.optional(Schema.Record(Schema.String, Schema.Struct({ schema: Schema.optional(Schema.Unknown) }))),
})

function serverBase(current: Context, value: string) {
  if (value.includes("{")) {
    note(current, "server_variables", value)
    return undefined
  }
  if (value.startsWith("/")) return { path: value.replace(/\/$/, "") }
  if (!/^https?:\/\//i.test(value)) {
    note(current, "relative_server", value)
    return undefined
  }
  if (!URL.canParse(value)) {
    note(current, "invalid_server", value)
    return undefined
  }
  const url = new URL(value)
  if (url.username || url.password) {
    note(current, "server_credentials", value)
    return undefined
  }
  return { host: url.hostname, path: url.pathname.replace(/\/$/, "") }
}

const joinPath = (base: string, value: string) => {
  const path = value.startsWith("/") ? value : "/" + value
  const prefix = base === "/" ? "" : base
  return prefix + path || "/"
}

function openapi(current: Context, value: unknown): string | undefined {
  const document = decoded(OpenApi, value)
  if (document === undefined) return "The source is not a JSON OpenAPI document"
  if (document.openapi === undefined || !document.openapi.startsWith("3."))
    return document.swagger === undefined
      ? "The document does not declare an OpenAPI 3.x version"
      : "Swagger 2.0 is not supported; supply an OpenAPI 3.x document"
  if (document.paths === undefined || Object.keys(document.paths).length === 0)
    return "The OpenAPI document declares no paths"
  const bases: { host?: string; path: string }[] = (document.servers ?? []).flatMap((server) => {
    if (server.url === undefined) return []
    const base = serverBase(current, server.url)
    return base === undefined ? [] : [base]
  })
  if (bases.length === 0) bases.push({ path: "" })
  for (const base of bases) if (base.host !== undefined) host(current, base.host, "spec", "confirmed")
  const root = value as Record<string, unknown>
  for (const [declared, item] of Object.entries(document.paths).sort(([left], [right]) => left.localeCompare(right))) {
    const pathItem = object(resolveReference(current, root, item))
    if (pathItem === undefined) {
      note(current, "invalid_path_item", declared)
      continue
    }
    const path = declared.split("?")[0] ?? declared
    const shared = parameters(current, root, pathItem.parameters)
    for (const method of methods) {
      const raw = pathItem[method]
      if (raw === undefined) continue
      const operation = decoded(Operation, raw)
      if (operation === undefined) {
        note(current, "invalid_operation", method.toUpperCase() + " " + declared)
        continue
      }
      const auth = authOf(operation.security ?? document.security)
      const merged = new Map<string, typeof Parameter.Type>()
      for (const parameter of [...shared, ...parameters(current, root, operation.parameters)]) {
        const name = parameter.name?.trim()
        if (!name) continue
        merged.set((parameter.in ?? "query") + ":" + name, parameter)
      }
      const body = bodyInputs(current, root, operation.requestBody, auth)
      for (const base of bases) {
        const route = asset(
          current,
          "route",
          method.toUpperCase() + " " + joinPath(base.path, path),
          "spec",
          "confirmed",
        )
        if (route === undefined) continue
        for (const parameter of [...merged.values()].sort((left, right) =>
          ((left.in ?? "query") + ":" + (left.name ?? "")).localeCompare(
            (right.in ?? "query") + ":" + (right.name ?? ""),
          ),
        )) {
          const name = parameter.name?.trim()
          if (!name) continue
          const location = parameter.in ?? "query"
          if (!["path", "query", "header", "cookie"].includes(location)) {
            note(current, "unsupported_parameter_location", location)
            continue
          }
          const schema = resolveReference(current, root, parameter.schema ?? parameter)
          input(
            current,
            route,
            {
              location,
              name,
              type: typeOf(schema) ?? parameter.type ?? "unknown",
              constraints: constraintsOf(schema) || null,
              required: location === "path" || parameter.required === true,
              auth,
              ownership: null,
              sink: null,
              canonicalization: null,
            },
            provenanceRank.spec,
          )
        }
        for (const field of body) input(current, route, field, provenanceRank.spec)
        const parsed = URL.canParse(route.slice(route.indexOf(" ") + 1), "https://surface.invalid")
          ? new URL(route.slice(route.indexOf(" ") + 1), "https://surface.invalid")
          : undefined
        if (parsed !== undefined) queryInputs(current, route, parsed, provenanceRank.spec, auth)
      }
    }
  }
  return undefined
}

function parameters(current: Context, root: Record<string, unknown>, value: unknown) {
  return (array(value) ?? []).flatMap((entry) => {
    const parameter = decoded(Parameter, resolveReference(current, root, entry))
    return parameter === undefined ? [] : [parameter]
  })
}

function bodyInputs(current: Context, root: Record<string, unknown>, value: unknown, auth: string): DraftInput[] {
  const request = decoded(RequestBody, resolveReference(current, root, value))
  if (request === undefined) return []
  const media = Object.keys(request.content ?? {}).sort()
  if (media.length === 0) {
    note(current, "request_body_without_content", "requestBody")
    return []
  }
  return media.flatMap((mediaType) => {
    const schema = request.content?.[mediaType]?.schema
    if (schema === undefined) {
      note(current, "request_body_without_schema", mediaType)
      return []
    }
    const fields: Field[] = []
    bodyFields(current, root, schema, "", false, 0, fields)
    const prefix = "content_type=" + mediaType + "; body_required=" + (request.required === true)
    return fields.map((field) => ({
      location: "body",
      name: field.name,
      type: field.type,
      constraints: shown(prefix + (field.constraints ? "; " + field.constraints : ""), 200),
      required: field.required,
      auth,
      ownership: null,
      sink: null,
      canonicalization: null,
    }))
  })
}

const Header = Schema.Struct({ name: Schema.String })
const PostData = Schema.Struct({
  mimeType: Schema.optional(Schema.String),
  text: Schema.optional(Schema.String),
  params: Schema.optional(Schema.Array(Schema.Struct({ name: Schema.String }))),
  encoding: Schema.optional(Schema.String),
})
const Har = Schema.Struct({
  log: Schema.Struct({
    entries: Schema.Array(
      Schema.Struct({
        request: Schema.Struct({
          method: Schema.String,
          url: Schema.String,
          headers: Schema.optional(Schema.Array(Header)),
          queryString: Schema.optional(Schema.Array(Schema.Struct({ name: Schema.String }))),
          postData: Schema.optional(PostData),
        }),
      }),
    ),
  }),
})

function har(current: Context, value: unknown): string | undefined {
  const document = decoded(Har, value)
  if (document === undefined) return "The source is not a HAR document with log.entries"
  const entries = document.log.entries
  if (entries.length > MAX_ENTRIES) note(current, "entry_limit", String(entries.length))
  for (const entry of entries.slice(0, MAX_ENTRIES)) {
    const request = entry.request
    if (!URL.canParse(request.url)) {
      note(current, "invalid_url", request.url)
      continue
    }
    const url = new URL(request.url)
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) {
      note(current, "unsupported_url", request.url)
      continue
    }
    const method = request.method.trim().toUpperCase()
    if (!concreteMethods.test(method)) {
      note(current, "invalid_method", method)
      continue
    }
    if (staticAsset.test(url.pathname)) {
      skip(current, "static_asset")
      continue
    }
    host(current, url.hostname, "har", "likely")
    const route = asset(current, "route", method + " " + url.pathname, "har", "likely")
    if (route === undefined) continue
    const names = new Set((request.headers ?? []).map((header) => header.name.toLowerCase()))
    const auth = names.has("authorization")
      ? "authorization"
      : names.has("cookie")
        ? "cookie"
        : names.has("x-api-key")
          ? "x-api-key"
          : "anonymous"
    const query = request.queryString?.length
      ? request.queryString.map((entry) => entry.name)
      : [...url.searchParams.keys()]
    for (const name of [...new Set(query)].sort())
      input(
        current,
        route,
        {
          location: "query",
          name,
          type: null,
          constraints: null,
          required: false,
          auth,
          ownership: null,
          sink: null,
          canonicalization: null,
        },
        provenanceRank.har,
      )
    const post = request.postData
    if (post === undefined) continue
    const media = (post.mimeType ?? "").toLowerCase()
    if (post.encoding === "base64") {
      note(current, "body_base64_not_parsed", media || "postData")
      continue
    }
    const fields: Field[] = []
    if (post.params !== undefined && post.params.length > 0) {
      for (const parameter of post.params)
        fields.push({ name: parameter.name, type: "string", constraints: "", required: false })
    } else if (
      post.text !== undefined &&
      /(?:application\/json|\+json|application\/x-www-form-urlencoded)/.test(media)
    ) {
      if (post.text.length > MAX_BODY_TEXT) {
        note(current, "body_too_large", media)
        continue
      }
      if (media.includes("x-www-form-urlencoded")) {
        for (const name of [...new Set(new URLSearchParams(post.text).keys())].sort())
          fields.push({ name, type: "string", constraints: "", required: false })
      } else {
        const json = Option.getOrUndefined(Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Json))(post.text))
        if (json === undefined) {
          note(current, "body_not_json", media)
          continue
        }
        jsonFields(current, json, "", 0, fields)
      }
    } else if (post.text !== undefined && post.text.length > 0) {
      note(current, "body_not_parsed", media || "postData")
      continue
    }
    const prefix = media ? "content_type=" + media : ""
    for (const field of fields)
      input(
        current,
        route,
        {
          location: "body",
          name: field.name,
          type: field.type,
          constraints: shown(prefix + (field.constraints ? "; " + field.constraints : ""), 200) || null,
          required: field.required,
          auth,
          ownership: null,
          sink: null,
          canonicalization: null,
        },
        provenanceRank.har,
      )
  }
  return undefined
}

function jsonFields(current: Context, value: unknown, prefix: string, depth: number, out: Field[]) {
  if (out.length >= MAX_FIELDS) {
    note(current, "body_field_limit", prefix || "body")
    return
  }
  if (Array.isArray(value)) {
    const branch = (prefix || "body") + "[]"
    if (value.length === 0) {
      out.push({ name: branch, type: "array", constraints: "", required: false })
      return
    }
    const types = [
      ...new Set(value.map((entry) => (entry === null ? "null" : Array.isArray(entry) ? "array" : typeof entry))),
    ]
    if (types.length > 1) note(current, "array_mixed_types", prefix || "body")
    jsonFields(current, value[0], branch, depth + 1, out)
    return
  }
  const objectValue = object(value)
  if (objectValue !== undefined) {
    if (depth >= 3) {
      note(current, "body_depth_limit", prefix || "body")
      out.push({ name: prefix || "body", type: "object", constraints: "max_depth", required: false })
      return
    }
    for (const [key, entry] of Object.entries(objectValue).sort(([left], [right]) => left.localeCompare(right)))
      jsonFields(current, entry, prefix ? prefix + "." + key : key, depth + 1, out)
    return
  }
  out.push({
    name: prefix || "body",
    type: value === null ? "null" : typeof value,
    constraints: "",
    required: false,
  })
}

type HtmlElement = ReturnType<typeof DomUtils.getElementsByTagName>[number]
type HtmlNode = Parameters<typeof DomUtils.getElementsByTagName>[1]

const attribute = (element: HtmlElement, name: string) => element.attribs[name.toLowerCase()]

function resolveURL(value: string, base: URL | undefined): URL | { reason: string } {
  const raw = value.trim()
  if (!raw) return base === undefined ? { reason: "empty_reference" } : new URL(base.pathname, base)
  if (raw.startsWith("#")) return { reason: "fragment_reference" }
  if (/^(?:mailto|tel|javascript|data|blob):/i.test(raw)) return { reason: "unsupported_scheme" }
  if (/^https?:\/\//i.test(raw)) {
    if (!URL.canParse(raw)) return { reason: "invalid_url" }
    const url = new URL(raw)
    if (url.username || url.password) return { reason: "url_credentials" }
    return url
  }
  if (base !== undefined && URL.canParse(raw, base.href)) return new URL(raw, base)
  return { reason: "relative_url_without_base" }
}

function html(current: Context, value: string, base: URL | undefined) {
  const document = parseDocument(value, { decodeEntities: true })
  const declaredBase = DomUtils.getElementsByTagName("base", document)[0]
  const resolvedBase = declaredBase === undefined ? undefined : resolveURL(attribute(declaredBase, "href") ?? "", base)
  const documentBase = resolvedBase instanceof URL ? resolvedBase : base
  if (documentBase !== undefined) host(current, documentBase.hostname, "crawl", "likely")
  for (const form of DomUtils.getElementsByTagName("form", document)) {
    const resolved = resolveURL(attribute(form, "action") ?? "", documentBase)
    if (!(resolved instanceof URL)) {
      note(current, resolved.reason, attribute(form, "action") ?? "")
      continue
    }
    if (staticAsset.test(resolved.pathname)) {
      skip(current, "static_asset")
      continue
    }
    host(current, resolved.hostname, "crawl", "likely")
    const declared = (attribute(form, "method") ?? "GET").toUpperCase()
    const method = concreteMethods.test(declared) ? declared : "POST"
    if (method !== declared) note(current, "unsupported_form_method", declared)
    const route = asset(current, "route", method + " " + resolved.pathname, "crawl", "likely")
    if (route === undefined) continue
    queryInputs(current, route, resolved, provenanceRank.crawl, null)
    for (const control of formControls(form)) {
      const name = attribute(control, "name")?.trim()
      if (!name) continue
      const kind = (attribute(control, "type") ?? control.name).toLowerCase()
      if (["submit", "button", "reset", "image"].includes(kind)) continue
      const pairs = [
        ["maxlength", "maxLength"],
        ["minlength", "minLength"],
        ["pattern", "pattern"],
        ["min", "min"],
        ["max", "max"],
        ["accept", "accept"],
        ["step", "step"],
      ].flatMap(([source, target]) => {
        const entry = attribute(control, source)
        return entry === undefined ? [] : [target + "=" + shown(entry, 80)]
      })
      if (Object.hasOwn(control.attribs, "multiple")) pairs.push("multiple")
      input(
        current,
        route,
        {
          location: "form",
          name,
          type: kind === "input" ? (attribute(control, "type") ?? "text") : control.name,
          constraints: pairs.length > 0 ? shown(pairs.join("; "), 200) : null,
          required: Object.hasOwn(control.attribs, "required"),
          auth: null,
          ownership: null,
          sink: null,
          canonicalization: null,
        },
        provenanceRank.crawl,
      )
    }
  }
  for (const element of [
    ...DomUtils.getElementsByTagName("a", document),
    ...DomUtils.getElementsByTagName("area", document),
    ...DomUtils.getElementsByTagName("iframe", document),
  ]) {
    const target = attribute(element, "href") ?? attribute(element, "src")
    if (target === undefined) continue
    const resolved = resolveURL(target, documentBase)
    if (!(resolved instanceof URL)) {
      if (resolved.reason !== "fragment_reference") note(current, resolved.reason, target)
      continue
    }
    if (staticAsset.test(resolved.pathname)) {
      skip(current, "static_asset")
      continue
    }
    host(current, resolved.hostname, "crawl", "likely")
    const route = asset(current, "route", "GET " + resolved.pathname, "crawl", "likely")
    if (route === undefined) continue
    queryInputs(current, route, resolved, provenanceRank.crawl, null)
  }
  for (const script of DomUtils.getElementsByTagName("script", document)) {
    const source = attribute(script, "src")
    if (source !== undefined) {
      const resolved = resolveURL(source, documentBase)
      note(current, "not_ingested", resolved instanceof URL ? resolved.href : source)
      continue
    }
    const inline = DomUtils.textContent(script)
    if (!inline.trim()) continue
    if (inline.length > MAX_BODY_TEXT) {
      note(current, "inline_script_too_large", "script")
      continue
    }
    javascript(current, inline, documentBase, "inferred", "candidate")
  }
  for (const meta of DomUtils.getElementsByTagName("meta", document)) {
    if ((attribute(meta, "http-equiv") ?? "").toLowerCase() !== "refresh") continue
    const match = /url\s*=\s*([^;]+)/i.exec(attribute(meta, "content") ?? "")
    const target = match?.[1]?.trim().replace(/^["']|["']$/g, "")
    if (!target) continue
    const resolved = resolveURL(target, documentBase)
    if (!(resolved instanceof URL)) {
      note(current, resolved.reason, target)
      continue
    }
    host(current, resolved.hostname, "crawl", "likely")
    asset(current, "route", "GET " + resolved.pathname, "crawl", "likely")
  }
}

function formControls(form: HtmlNode): HtmlElement[] {
  return [
    ...DomUtils.getElementsByTagName("input", form),
    ...DomUtils.getElementsByTagName("select", form),
    ...DomUtils.getElementsByTagName("textarea", form),
  ]
}

const literal = /(["'\x60])((?:\\.|(?!\1)[^\\\r\n]){1,2048})\1/g

function javascript(
  current: Context,
  value: string,
  base: URL | undefined,
  provenance: Provenance,
  confidence: Confidence,
) {
  type Candidate = { path: string; query: Set<string>; methods: Set<string> }
  const candidates = new Map<string, Candidate>()
  const hostsSeen = new Set<string>()
  for (const match of value.matchAll(literal)) {
    const raw = match[2]
    if (raw === undefined) continue
    if (match[1] === "\x60" && raw.includes("${")) {
      note(current, "template_expression", shown(raw, 120))
      continue
    }
    if (raw.includes("\\")) continue
    const quote = match.index
    const before = value.slice(Math.max(0, quote - 120), quote)
    const after = value.slice(quote + match[0].length, quote + match[0].length + 200)
    if (!hinted(before)) continue
    const absolute = /^https?:\/\//i.test(raw)
    let url: URL | undefined
    if (absolute) {
      if (!URL.canParse(raw)) {
        note(current, "invalid_url", shown(raw, 200))
        continue
      }
      url = new URL(raw)
      if (url.username || url.password) {
        note(current, "url_credentials", shown(raw, 200))
        continue
      }
      hostsSeen.add(url.hostname)
    } else {
      if (!raw.startsWith("/") || raw.startsWith("//")) continue
      const path = raw.split("?")[0]?.split("#")[0] ?? raw
      if (
        path.length > 1024 ||
        path.includes("..") ||
        /[\s<>\\]/.test(path) ||
        staticAsset.test(path) ||
        !/[a-z]/i.test(path)
      )
        continue
      if (!URL.canParse(raw, "https://surface.invalid")) continue
      url = new URL(raw, "https://surface.invalid")
    }
    const path = url.pathname || "/"
    if (candidates.size >= MAX_ROUTES && !candidates.has(path)) {
      note(current, "route_limit", path)
      continue
    }
    const candidate = candidates.get(path) ?? { path, query: new Set(), methods: new Set() }
    for (const name of url.searchParams.keys()) candidate.query.add(name)
    const method = hintedMethod(before, after)
    candidate.methods.add(method)
    candidates.set(path, candidate)
  }
  for (const hostname of [...hostsSeen].sort()) host(current, hostname, provenance, confidence)
  for (const [path, candidate] of [...candidates.entries()].sort(([left], [right]) => left.localeCompare(right))) {
    const concrete = [...candidate.methods].filter((method) => method !== "ANY").sort()
    const methodsForPath = concrete.length > 0 ? concrete : ["ANY"]
    for (const method of methodsForPath) {
      const route = asset(current, "route", method + " " + path, provenance, confidence)
      if (route === undefined) continue
      for (const name of [...candidate.query].sort())
        input(
          current,
          route,
          {
            location: "query",
            name,
            type: null,
            constraints: null,
            required: false,
            auth: null,
            ownership: null,
            sink: null,
            canonicalization: null,
          },
          provenanceRank[provenance],
        )
    }
  }
}

const hinted = (before: string) =>
  /(?:fetch|axios(?:\s*\.\s*[a-z]+)?|\.(?:get|post|put|patch|delete|head|options)|\b(?:url|uri|endpoint|pathname|path|route|action|href|target))\s*[(:=,]\s*$/i.test(
    before,
  )

function hintedMethod(before: string, after: string) {
  const call =
    /\.(get|post|put|patch|delete|head|options)\s*\(\s*$/i.exec(before) ??
    /\.open\s*\(\s*["'](get|post|put|patch|delete|head|options)["']\s*,\s*$/i.exec(before)
  if (call?.[1] !== undefined) return call[1].toUpperCase()
  const option = /method\s*:\s*["'](get|post|put|patch|delete|head|options)["']/i.exec(after)
  return option?.[1] === undefined ? "ANY" : option[1].toUpperCase()
}

const GraphInput = Schema.Struct({
  location: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(32)),
  name: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(200)),
  type: Schema.optional(Schema.NullOr(Schema.String)),
  constraints: Schema.optional(Schema.NullOr(Schema.String)),
  required: Schema.optional(Schema.Boolean),
  auth: Schema.optional(Schema.NullOr(Schema.String)),
  ownership: Schema.optional(Schema.NullOr(Schema.String)),
  sink: Schema.optional(Schema.NullOr(Schema.String)),
  canonicalization: Schema.optional(Schema.NullOr(Schema.String)),
})
const Graph = Schema.Struct({
  nodes: Schema.Array(
    Schema.Struct({
      kind: ForkCyberSurfaceGraph.AssetKind,
      locator: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(4096)),
      provenance: Schema.optional(ForkCyberSurfaceGraph.Provenance),
      confidence: Schema.optional(ForkCyberSurfaceGraph.Confidence),
      inputs: Schema.optional(Schema.Array(GraphInput)),
    }),
  ),
  inputs: Schema.optional(Schema.Array(Schema.Struct({ ...GraphInput.fields, asset: Schema.String }))),
  edges: Schema.optional(
    Schema.Array(
      Schema.Struct({
        from: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(4096)),
        to: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(4096)),
        kind: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(64)),
      }),
    ),
  ),
})

type EdgeSummary = {
  total: number
  resolved: number
  unresolved: number
  stored: boolean
  kinds: Record<string, number>
}

function graph(current: Context, value: unknown): EdgeSummary | string {
  const document = decoded(Graph, value)
  if (document === undefined) return "The graph document requires a nodes array"
  for (const node of document.nodes) {
    const provenance = node.provenance ?? "manual"
    const confidence = node.confidence ?? "candidate"
    const id = asset(current, node.kind, node.locator, provenance, confidence)
    if (id === undefined) continue
    for (const entry of node.inputs ?? []) input(current, id, graphInput(entry), provenanceRank[provenance])
  }
  for (const entry of document.inputs ?? []) {
    const target = entry.asset
    if (!current.drafts.has(target) && !current.known.has(target)) {
      note(current, "missing_asset", target)
      continue
    }
    input(current, target, graphInput(entry), provenanceRank.manual)
  }
  const edges = document.edges ?? []
  let resolved = 0
  const kinds = new Map<string, number>()
  for (const edge of edges) {
    kinds.set(edge.kind, (kinds.get(edge.kind) ?? 0) + 1)
    if (!edgeKinds.has(edge.kind)) {
      note(current, "unknown_edge_kind", edge.kind)
      continue
    }
    const available = current.drafts.has(edge.from) || current.known.has(edge.from)
    const target = current.drafts.has(edge.to) || current.known.has(edge.to)
    if (!available) {
      note(current, "missing_node", edge.from)
      continue
    }
    if (!target) {
      note(current, "missing_node", edge.to)
      continue
    }
    resolved += 1
  }
  return {
    total: edges.length,
    resolved,
    unresolved: edges.length - resolved,
    stored: false,
    kinds: Object.fromEntries([...kinds.entries()].sort(([left], [right]) => left.localeCompare(right))),
  }
}

const graphInput = (value: typeof GraphInput.Type): DraftInput => ({
  location: value.location,
  name: value.name,
  type: value.type ?? null,
  constraints: value.constraints ?? null,
  required: value.required === true,
  auth: value.auth ?? null,
  ownership: value.ownership ?? null,
  sink: value.sink ?? null,
  canonicalization: value.canonicalization ?? null,
})

export function detect(value: string): Format | undefined {
  const head = value.slice(0, 4096).trimStart()
  if (head.startsWith("{") || head.startsWith("[")) {
    const json = Option.getOrUndefined(Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Json))(value))
    const document = object(json)
    if (document === undefined) return undefined
    if (Object.hasOwn(document, "openapi") || Object.hasOwn(document, "swagger")) return "openapi"
    const log = object(document.log)
    if (log !== undefined && Array.isArray(log.entries)) return "har"
    if (Array.isArray(document.nodes)) return "graph"
    return undefined
  }
  if (/^(?:<!(?:doctype\s+html|--)|<[a-z][a-z0-9-]*[\s>])/i.test(head)) return "html"
  if (/<form\b/i.test(value) && /<\/form>/i.test(value)) return "html"
  return "javascript"
}

type Parsed = { error?: string; edges?: EdgeSummary }

const jsonOf = (value: string) =>
  Option.getOrUndefined(Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Json))(value))

function parse(current: Context, format: Format, value: string, base: URL | undefined): Parsed {
  if (format === "openapi") {
    const json = jsonOf(value)
    if (json === undefined) return { error: "The source is not valid JSON" }
    const error = openapi(current, json)
    return error === undefined ? {} : { error }
  }
  if (format === "har") {
    const json = jsonOf(value)
    if (json === undefined) return { error: "The source is not valid JSON" }
    const error = har(current, json)
    return error === undefined ? {} : { error }
  }
  if (format === "graph") {
    const json = jsonOf(value)
    if (json === undefined) return { error: "The source is not valid JSON" }
    const edges = graph(current, json)
    return typeof edges === "string" ? { error: edges } : { edges }
  }
  if (format === "html") {
    html(current, value, base)
    return {}
  }
  javascript(current, value, base, "inferred", "candidate")
  return {}
}

const mediaType = (format: Format) =>
  format === "html" ? "text/html" : format === "javascript" ? "text/javascript" : "application/json"

const textDecoder = new TextDecoder("utf-8", { fatal: true })

const decode = Effect.fn(function* (bytes: Uint8Array) {
  if (bytes.byteLength > MAX_SOURCE_BYTES)
    return yield* Effect.fail(
      invalid(
        "The source exceeds " + MAX_SOURCE_BYTES + " bytes",
        "Split the artifact or import the relevant document section instead.",
      ),
    )
  const value = yield* Effect.try(() => textDecoder.decode(bytes)).pipe(
    Effect.mapError(() =>
      invalid("The source is not valid UTF-8", "Export the artifact as UTF-8 text or JSON before importing it."),
    ),
  )
  if (value.includes("\u0000"))
    return yield* Effect.fail(
      invalid("The source contains a NUL byte", "Import a text artifact, not a binary capture."),
    )
  return value
})

const baseURL = Effect.fn(function* (value: string | undefined) {
  if (value === undefined) return undefined
  if (!URL.canParse(value))
    return yield* Effect.fail(
      invalid("base must be an absolute HTTP(S) URL", "Pass the page origin or URL the artifact was captured from."),
    )
  const url = new URL(value)
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password)
    return yield* Effect.fail(
      invalid("base must be an HTTP(S) URL without credentials", "Remove the credentials from base."),
    )
  return url
})

const tally = (values: readonly string[]) => {
  const counts = new Map<string, number>()
  for (const value of values) counts.set(value, (counts.get(value) ?? 0) + 1)
  return Object.fromEntries([...counts.entries()].sort(([left], [right]) => left.localeCompare(right)))
}

const mapTally = (values: Map<string, number>) =>
  Object.fromEntries([...values.entries()].sort(([left], [right]) => left.localeCompare(right)))

const write = Effect.fn(function* (store: Store, owner: string, current: Context) {
  const existingAssets = new Set((yield* store.surfaceGraph.listAssets(owner)).map((entry) => entry.id))
  const existingInputs = new Set((yield* store.surfaceGraph.listInputs(owner)).map((entry) => entry.id))
  const counts = { assets: { created: 0, updated: 0 }, inputs: { created: 0, updated: 0 } }
  for (const id of [...current.drafts.keys()].sort()) {
    const draft = current.drafts.get(id)
    if (draft === undefined) continue
    yield* store.surfaceGraph.upsertAsset({
      owner,
      id,
      kind: draft.kind,
      locator: draft.locator,
      provenance: draft.provenance,
      confidence: draft.confidence,
    })
    if (existingAssets.has(id)) counts.assets.updated += 1
    else counts.assets.created += 1
    for (const input of [...draft.inputs.keys()].sort()) {
      const entry = draft.inputs.get(input)
      if (entry === undefined) continue
      yield* store.surfaceGraph.upsertInput({
        owner,
        id: input,
        asset: id,
        location: entry.input.location,
        name: entry.input.name,
        type: entry.input.type,
        constraints: entry.input.constraints,
        required: entry.input.required,
        auth: entry.input.auth,
        ownership: entry.input.ownership,
        sink: entry.input.sink,
        canonicalization: entry.input.canonicalization,
      })
      if (existingInputs.has(input)) counts.inputs.updated += 1
      else counts.inputs.created += 1
    }
  }
  for (const id of [...current.external.keys()].sort()) {
    const entry = current.external.get(id)
    if (entry === undefined) continue
    yield* store.surfaceGraph.upsertInput({
      owner,
      id,
      asset: entry.asset,
      location: entry.input.location,
      name: entry.input.name,
      type: entry.input.type,
      constraints: entry.input.constraints,
      required: entry.input.required,
      auth: entry.input.auth,
      ownership: entry.input.ownership,
      sink: entry.input.sink,
      canonicalization: entry.input.canonicalization,
    })
    if (existingInputs.has(id)) counts.inputs.updated += 1
    else counts.inputs.created += 1
  }
  return counts
})

export const ingest = Effect.fn(function* (store: Store, actor: Actor, source: Source) {
  yield* requireRole(actor)
  const value = yield* decode(source.bytes)
  const format = source.format ?? detect(value)
  if (format === undefined)
    return yield* Effect.fail(
      invalid(
        "The source is not an OpenAPI 3.x JSON, HAR, HTML, JavaScript or graph document",
        "Pass format explicitly, or export the artifact as one of those documents.",
      ),
    )
  const base = yield* baseURL(source.base)
  const known = new Set((yield* store.surfaceGraph.listAssets(actor.owner)).map((entry) => entry.id))
  const current = context(known)
  const label = shown(source.label, 300)
  const execution = crypto.randomUUID()
  yield* store.start({
    owner: actor.owner,
    session: actor.session,
    agent: actor.agent,
    id: execution,
    tool: "cyber_surface_map",
    input: {
      action: "ingest",
      format,
      label,
      bytes: source.bytes.byteLength,
      base: base?.href ?? null,
    },
    provenance: { operation_class: "artifact_ingest", network: "none", parser: format + "-v1" },
  })
  const result = yield* Effect.gen(function* () {
    const artifact = yield* store.artifact(
      actor.owner,
      execution,
      "surface_map.source",
      source.bytes,
      mediaType(format),
    )
    const parsed = yield* Effect.try({
      try: () => parse(current, format, value, base),
      catch: (error) =>
        invalid(
          "The source could not be parsed: " + String(error),
          "Check that format matches the artifact, then retry.",
        ),
    })
    if (parsed.error !== undefined)
      return yield* Effect.fail(invalid(parsed.error, "Check that format matches the artifact, then retry."))
    const counts = yield* write(store, actor.owner, current)
    const unresolved = [...current.unresolved.values()].sort(
      (left, right) => left.reason.localeCompare(right.reason) || left.reference.localeCompare(right.reference),
    )
    const previewAssets = [...current.drafts.keys()].sort().slice(0, 25)
    const previewInputs = [
      ...[...current.drafts.values()].flatMap((draft) => [...draft.inputs.keys()]),
      ...current.external.keys(),
    ]
      .sort()
      .slice(0, 25)
    return {
      format,
      source: {
        label,
        bytes: source.bytes.byteLength,
        sha256: ForkCyberStore.digest(source.bytes),
        base: base?.href ?? null,
        artifact: artifact[0]!.id,
      },
      counts: {
        ...counts,
        assets_by_kind: tally([...current.drafts.values()].map((draft) => draft.kind)),
        inputs_by_location: tally([
          ...[...current.drafts.values()].flatMap((draft) =>
            [...draft.inputs.values()].map((entry) => entry.input.location),
          ),
          ...[...current.external.values()].map((entry) => entry.input.location),
        ]),
      },
      edges: parsed.edges ?? null,
      unresolved: {
        total: [...current.reasons.values()].reduce((sum, count) => sum + count, 0),
        by_reason: mapTally(current.reasons),
        items: unresolved.slice(0, 25),
        truncated: unresolved.length > 25,
      },
      skipped: mapTally(current.skipped),
      preview: {
        assets: previewAssets,
        inputs: previewInputs,
        truncated: current.drafts.size > previewAssets.length || current.inputs > previewInputs.length,
      },
      network_requests: 0,
      model_calls: 0,
      limitations: [
        "Ids are derived from the asset kind and locator. Re-ingesting the same source updates the same nodes.",
        "Edges are validated against the imported nodes and reported, but migration 15 has no edge table to store them.",
        "A candidate is not a target. It becomes one only through an authorized request or an operator declaration.",
        "The source bytes stay in the engagement artifact; previews never include header, query or body values.",
      ],
    }
  }).pipe(
    Effect.result,
    Effect.onInterrupt(() =>
      store
        .finish(actor.owner, execution, "error", { message: "Surface map ingest interrupted" }, "interrupted")
        .pipe(Effect.asVoid),
    ),
  )
  if (result._tag === "Failure") {
    yield* store.finish(actor.owner, execution, "error", { message: String(result.failure) })
    return yield* Effect.fail(result.failure)
  }
  const output = yield* store.finish(actor.owner, execution, "completed", result.success)
  return {
    ...result.success,
    execution,
    evidence: output[0]!.id,
    completion_evidence: [output[0]!.id],
  }
})

const pageOf = <T>(rows: readonly T[], offset: number | undefined, limit: number | undefined) => {
  const start = offset ?? 0
  const size = limit ?? 25
  return {
    items: rows.slice(start, start + size),
    total: rows.length,
    offset: start,
    limit: size,
    has_more: rows.length > start + size,
    next_offset: rows.length > start + size ? start + size : null,
  }
}

export const list = Effect.fn(function* (store: Store, actor: Actor, input: typeof Action.Type & { action: "list" }) {
  yield* requireRole(actor)
  const [assets, inputs] = yield* Effect.all([
    store.surfaceGraph.listAssets(actor.owner),
    store.surfaceGraph.listInputs(actor.owner),
  ])
  const counts = inputs.reduce((grouped, entry) => {
    grouped.set(entry.asset, (grouped.get(entry.asset) ?? 0) + 1)
    return grouped
  }, new Map<string, number>())
  const search = input.search?.toLowerCase()
  const filtered = assets.filter(
    (entry) =>
      (input.kind === undefined || entry.kind === input.kind) &&
      (input.provenance === undefined || entry.provenance === input.provenance) &&
      (input.confidence === undefined || entry.confidence === input.confidence) &&
      (search === undefined || entry.id.toLowerCase().includes(search) || entry.locator.toLowerCase().includes(search)),
  )
  return {
    ...pageOf(
      filtered.map((entry) => ({ ...entry, input_count: counts.get(entry.id) ?? 0 })),
      input.offset,
      input.limit,
    ),
    filters: {
      kind: input.kind ?? null,
      provenance: input.provenance ?? null,
      confidence: input.confidence ?? null,
      search: input.search ?? null,
    },
  }
})

export const get = Effect.fn(function* (store: Store, actor: Actor, input: typeof Action.Type & { action: "get" }) {
  yield* requireRole(actor)
  const [assets, inputs, threats] = yield* Effect.all([
    store.surfaceGraph.listAssets(actor.owner),
    store.surfaceGraph.listInputs(actor.owner),
    store.surfaceGraph.listThreats(actor.owner),
  ])
  const asset = assets.find((entry) => entry.id === input.id)
  if (asset !== undefined)
    return {
      asset,
      input: null,
      inputs: pageOf(
        inputs.filter((entry) => entry.asset === asset.id),
        input.offset,
        input.limit,
      ),
      threats: pageOf(
        threats.filter((entry) => entry.asset === asset.id),
        input.offset,
        input.limit,
      ),
    }
  const entry = inputs.find((candidate) => candidate.id === input.id)
  if (entry !== undefined) {
    const parent = assets.find((candidate) => candidate.id === entry.asset) ?? null
    return {
      asset: parent,
      input: entry,
      inputs: null,
      threats: pageOf(
        parent === null ? [] : threats.filter((candidate) => candidate.asset === parent.id),
        input.offset,
        input.limit,
      ),
    }
  }
  return yield* Effect.fail(
    new Error("Surface asset or input " + shown(input.id, 200) + " was not found in this engagement"),
  )
})

const terminal = new Set(["observed", "supported", "refuted"])
const testable = new Set<AssetKind>(["route", "operation", "application"])

export const gaps = Effect.fn(function* (store: Store, actor: Actor, input: typeof Action.Type & { action: "gaps" }) {
  yield* requireRole(actor)
  const [assets, inputs, obligations] = yield* Effect.all([
    store.surfaceGraph.listAssets(actor.owner),
    store.surfaceGraph.listInputs(actor.owner),
    store.surfaceGraph.listObligations(actor.owner),
  ])
  const covered = new Set(inputs.map((entry) => entry.asset))
  const assetIds = new Set(assets.map((entry) => entry.id))
  const withoutInputs = assets.filter((entry) => testable.has(entry.kind) && !covered.has(entry.id))
  const orphanInputs = inputs.filter((entry) => !assetIds.has(entry.asset))
  const withoutEvidence = obligations.filter((entry) => terminal.has(entry.state) && entry.evidence.length === 0)
  return {
    checked: { assets: assets.length, inputs: inputs.length, obligations: obligations.length },
    assets_without_inputs: pageOf(
      withoutInputs.map((entry) => ({
        id: entry.id,
        kind: entry.kind,
        locator: entry.locator,
        provenance: entry.provenance,
        confidence: entry.confidence,
      })),
      input.offset,
      input.limit,
    ),
    inputs_without_asset: pageOf(
      orphanInputs.map((entry) => ({
        id: entry.id,
        asset: entry.asset,
        location: entry.location,
        name: entry.name,
      })),
      input.offset,
      input.limit,
    ),
    obligations_without_evidence: pageOf(
      withoutEvidence.map((entry) => ({
        id: entry.id,
        asset: entry.asset,
        class: entry.class,
        state: entry.state,
        rule_id: entry.rule_id,
        oracle: entry.oracle,
      })),
      input.offset,
      input.limit,
    ),
    definitions: {
      assets_without_inputs: "Route, operation and application assets with no recorded inputs.",
      inputs_without_asset: "Inputs whose asset row is missing. The foreign key should prevent this.",
      obligations_without_evidence: "Observed, supported or refuted obligations with no linked artifact.",
    },
  }
})
