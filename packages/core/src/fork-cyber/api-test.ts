export * as ForkCyberApiTest from "./api-test.js"

import { createHash } from "node:crypto"
import { Effect, Exit, Option, Schema } from "effect"
import { ForkCyberDiagnostics } from "./diagnostics.js"
import { ForkCyberPagination } from "./pagination.js"
import { ForkCyberStore } from "./store.js"

// Schema testing reads captured API descriptions. It never derives a request from an artifact and sends it
// without an operator-declared origin, and it never invents payloads beyond the schema and a fixed boundary set.
export const MAX_SOURCE_BYTES = 4 * 1024 * 1024
export const MAX_PLAN_BYTES = 8 * 1024 * 1024
const MAX_OPERATIONS = 100
const MAX_CASES = 256
const MAX_RUN_CASES = 64
const MAX_BODY_BYTES = 256 * 1024
const MAX_DEPTH = 4
const MAX_ARRAY_ITEMS = 16
const MAX_STRING_BOUNDARY = 4096
const REQUEST_TIMEOUT_MS = 15000
const JSON_MEDIA = /^(?:application|text)\/(?:[a-z0-9.+-]*\+)?json(?:\s*;.*)?$/i

const digest = (value: string) => createHash("sha256").update(value).digest("hex")
const caseID = (operation: string, classification: string, variant: string) =>
  "case-" + digest(operation + "\n" + classification + "\n" + variant).slice(0, 16)

// Target-supplied names are untrusted data. Short and deterministic is the only safe shape for evidence.
const Name = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(200), Schema.isPattern(/\S/))
const OperationKey = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(2048), Schema.isPattern(/\S/))
const ArtifactID = Schema.String.check(
  Schema.isMinLength(1),
  Schema.isMaxLength(80),
  Schema.isPattern(/^[A-Za-z0-9-]+$/),
)
const CaseID = Schema.String.check(Schema.isPattern(/^case-[a-f0-9]{16}$/))
const Method = Schema.Literals(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
export type Method = typeof Method.Type
const CaseClass = Schema.Literals([
  "valid",
  "boundary",
  "wrong_type",
  "missing_required",
  "extra_property",
  "query",
  "mutation",
  "injection",
  "xss",
  "ssrf",
  "path_traversal",
  "open_redirect",
  "command_injection",
  "authz_object",
  "authz_function",
  "mass_assignment",
  "business_logic",
])
export type CaseClass = typeof CaseClass.Type
const Risk = Schema.Literals(["R1", "R2"])
export type Risk = typeof Risk.Type
const Identity = Schema.Literals(["any", "anonymous", "declared"])
const AuthorizationMetadata = Schema.Literals(["description", "directive", "none"])

// Only these classes are schema-conformance checks. Every other class is intrusive and belongs to validation.
const r1Classes: ReadonlySet<CaseClass> = new Set([
  "valid",
  "boundary",
  "wrong_type",
  "missing_required",
  "extra_property",
  "query",
])

const Request = Schema.Struct({
  method: Method,
  path: Schema.String.check(Schema.isMaxLength(2048)),
  query: Schema.Record(Schema.String, Schema.String),
  headers: Schema.Record(Schema.String, Schema.String),
  body: Schema.NullOr(Schema.String.check(Schema.isMaxLength(MAX_BODY_BYTES))),
})
export type Request = typeof Request.Type

const Expected = Schema.Struct({
  success_statuses: Schema.Array(Schema.Number),
  response_schema: Schema.NullOr(Schema.Json),
  authorization_required: Schema.Boolean,
  authorization_metadata: AuthorizationMetadata,
})
export type Expected = typeof Expected.Type

const Case = Schema.Struct({
  id: CaseID,
  operation: OperationKey,
  class: CaseClass,
  risk: Risk,
  executable: Schema.Boolean,
  blocked_reason: Schema.NullOr(Schema.String.check(Schema.isMaxLength(500))),
  identity: Identity,
  request: Request,
  expected: Expected,
  basis: Schema.String.check(Schema.isMaxLength(500)),
})
export type Case = typeof Case.Type

const Operation = Schema.Struct({
  id: OperationKey,
  key: OperationKey,
  kind: Schema.Literals(["operation", "query", "mutation"]),
  method: Method,
  path: Schema.String.check(Schema.isMaxLength(2048)),
  operation_id: Schema.NullOr(Schema.String.check(Schema.isMaxLength(200))),
  auth: Schema.Struct({ anonymous: Schema.Boolean, schemes: Schema.Array(Schema.String) }),
  authorization_metadata: AuthorizationMetadata,
  required_arguments: Schema.Array(Schema.String.check(Schema.isMaxLength(200))),
  executable_cases: Schema.Number,
  reason: Schema.NullOr(Schema.String.check(Schema.isMaxLength(500))),
})
export type Operation = typeof Operation.Type

const Stats = Schema.Struct({
  operations: Schema.Number,
  cases: Schema.Number,
  executable: Schema.Number,
  blocked: Schema.Number,
  by_class: Schema.Record(Schema.String, Schema.Number),
  operations_without_authorization_metadata: Schema.Number,
})
export type Stats = typeof Stats.Type

const PlanSource = Schema.Struct({
  artifact: Schema.String.check(Schema.isMaxLength(200)),
  sha256: Schema.String.check(Schema.isMaxLength(128)),
  bytes: Schema.Number,
})
export type PlanSource = typeof PlanSource.Type

export const Plan = Schema.Struct({
  format: Schema.Literals(["openapi", "graphql"]),
  version: Schema.Literal(1),
  source: PlanSource,
  identities: Schema.Array(Schema.String.check(Schema.isMaxLength(63))),
  operations: Schema.Array(Operation),
  cases: Schema.Array(Case),
  fields_without_authorization_metadata: Schema.Array(Schema.String.check(Schema.isMaxLength(200))),
  stats: Stats,
  limitations: Schema.Array(Schema.String.check(Schema.isMaxLength(500))),
})
export type Plan = typeof Plan.Type

const Page = {
  offset: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(0))),
  limit: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isBetween({ minimum: 1, maximum: 100 }))),
}

const OpenApiAction = Schema.Struct({
  action: Schema.Literal("openapi"),
  artifact: ArtifactID,
})
const GraphqlAction = Schema.Struct({
  action: Schema.Literal("graphql"),
  artifact: ArtifactID,
})
const CasesAction = Schema.Struct({
  action: Schema.Literal("cases"),
  plan: ArtifactID,
  class: Schema.optional(CaseClass),
  operation: Schema.optional(Name),
  executable: Schema.optional(Schema.Boolean),
  ...Page,
})
const RunAction = Schema.Struct({
  action: Schema.Literal("run"),
  plan: ArtifactID,
  origin: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(2048)),
  identity: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(63), Schema.isPattern(/^[a-z][a-z0-9-]*$/)),
  // A value that belongs to another identity and must never appear in this identity's response.
  marker: Schema.optional(
    Schema.String.check(Schema.isMinLength(8), Schema.isMaxLength(256), Schema.isPattern(/^[A-Za-z0-9._:@-]+$/)),
  ),
  cases: Schema.optional(Schema.Array(CaseID).check(Schema.isMaxLength(MAX_RUN_CASES))),
  // GraphQL endpoints are not part of an introspection artifact, so the operator names the declared path.
  endpoint: Schema.optional(Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(2048))),
})
export const Action = Schema.Union([OpenApiAction, GraphqlAction, CasesAction, RunAction])
export type Action = typeof Action.Type

type Store = Effect.Success<ReturnType<typeof ForkCyberStore.open>>
export type Actor = { owner: string; session: string; agent: string }
type Json = typeof Schema.Json.Type
type JsonObject = { readonly [key: string]: Json }

export type ExecutorRequest = {
  url: string
  method: Method
  headers: Record<string, string>
  body?: string
  timeout_ms: number
  redirects: 0
}
export type Reply = {
  url: string
  status: number
  headers: ReadonlyArray<string>
  body: string
  evidence: string
}
export type Executor = (request: ExecutorRequest) => Effect.Effect<Reply, Error>

export type CaseResult = {
  case: string
  operation: string
  class: CaseClass
  identity: string
  baseline: boolean
  status: number | null
  body_sha256: string | null
  bytes: number | null
  schema_violation: boolean
  server_error: boolean
  data_leak: boolean
  authorization_difference: boolean
  graphql_errors: number
  no_change: boolean
  outcome:
    | "no_change"
    | "changed"
    | "schema_violation"
    | "server_error"
    | "data_leak"
    | "authorization_difference"
    | "error"
  evidence: string | null
  error: string | null
}

export type RunResult = {
  plan: string
  format: Plan["format"]
  origin: string
  identity: string
  endpoint: string | null
  selected: number
  truncated: boolean
  marker_configured: boolean
  cases: ReadonlyArray<CaseResult>
  signals: ReadonlyArray<{
    case: string
    operation: string
    class: CaseClass
    outcome: CaseResult["outcome"]
    basis: string
  }>
  stats: {
    selected: number
    executed: number
    no_change: number
    changed: number
    schema_violation: number
    server_error: number
    data_leak: number
    authorization_difference: number
    errors: number
    truncated: boolean
    marker_configured: boolean
  }
  limitations: ReadonlyArray<string>
}

// ---------------------------------------------------------------------------------------------------------
// JSON helpers. Schema documents are untrusted JSON, so every access is narrowed once at this boundary.
// ---------------------------------------------------------------------------------------------------------

function object(value: unknown): JsonObject | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as JsonObject) : undefined
}
function array(value: unknown): ReadonlyArray<unknown> | undefined {
  return Array.isArray(value) ? value : undefined
}
function string(value: unknown) {
  return typeof value === "string" ? value : undefined
}
function number(value: unknown) {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined
}
function bool(value: unknown) {
  return typeof value === "boolean" ? value : undefined
}
function typeName(value: Json) {
  if (value === null) return "null"
  if (Array.isArray(value)) return "array"
  return typeof value
}
function isJsonMedia(value: string) {
  return JSON_MEDIA.test(value)
}
const dangerous = new Set(["__proto__", "constructor", "prototype"])
function safeName(value: string) {
  return !dangerous.has(value) && value.length > 0 && value.length <= 128 && !/[\u0000-\u001f\u007f]/.test(value)
}
function safeHeader(value: string) {
  return /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$/.test(value) && !dangerous.has(value.toLowerCase())
}
function compare(left: string, right: string) {
  return left < right ? -1 : left > right ? 1 : 0
}

const reservedHeaders = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
  "upgrade",
  "proxy-authorization",
  "expect",
  "cookie",
  "authorization",
])

// Local references only. A remote reference would make the artifact instruct the tool to fetch another document.
function referencePath(reference: string) {
  if (!reference.startsWith("#/")) return undefined
  return reference
    .slice(2)
    .split("/")
    .map((part) => part.replace(/~1/g, "/").replace(/~0/g, "~"))
}
function resolveReference(root: JsonObject, value: unknown, seen: ReadonlySet<string> = new Set()): unknown {
  const node = object(value)
  const reference = node === undefined ? undefined : string(node.$ref)
  if (reference === undefined) return value
  const keys = referencePath(reference)
  if (keys === undefined || seen.has(reference)) return undefined
  const target = keys.reduce<unknown>((cursor, key) => {
    const entry = object(cursor)
    return entry !== undefined && Object.hasOwn(entry, key) ? entry[key] : undefined
  }, root)
  if (target === undefined) return undefined
  return resolveReference(root, target, new Set([...seen, reference]))
}

// Response schemas travel inside the plan. Resolving them here keeps run from following artifact references later.
function resolveDeep(root: JsonObject, value: unknown, depth = 0, seen: ReadonlySet<string> = new Set()): Json {
  if (depth > 12) return {}
  if (Array.isArray(value)) return value.map((entry) => resolveDeep(root, entry, depth + 1, seen))
  const node = object(value)
  if (node === undefined) return (value ?? null) as Json
  const reference = string(node.$ref)
  if (reference !== undefined) {
    const keys = referencePath(reference)
    if (keys === undefined || seen.has(reference)) return {}
    const target = keys.reduce<unknown>((cursor, key) => {
      const entry = object(cursor)
      return entry !== undefined && Object.hasOwn(entry, key) ? entry[key] : undefined
    }, root)
    if (target === undefined) return {}
    const resolved = resolveDeep(root, target, depth + 1, new Set([...seen, reference]))
    const { $ref: _, ...siblings } = node
    if (Object.keys(siblings).length === 0) return resolved
    const base = object(resolved)
    const merged = object(resolveDeep(root, siblings, depth + 1, seen))
    return base === undefined || merged === undefined ? resolved : { ...base, ...merged }
  }
  return Object.fromEntries(
    Object.entries(node).map(([key, entry]) => [key, resolveDeep(root, entry, depth + 1, seen)]),
  )
}

// ---------------------------------------------------------------------------------------------------------
// Schema-derived values. The fixed literals below are labelled benign values, not a wordlist.
// ---------------------------------------------------------------------------------------------------------

type Drawn = { ok: true; value: Json } | { ok: false; reason: string }

const formatValues: Record<string, string> = {
  "date-time": "2000-01-01T00:00:00Z",
  date: "2000-01-01",
  time: "00:00:00Z",
  email: "opencyber@example.test",
  "idn-email": "opencyber@example.test",
  hostname: "example.test",
  "idn-hostname": "example.test",
  ipv4: "192.0.2.1",
  ipv6: "2001:db8::1",
  uri: "https://example.test/opencyber",
  url: "https://example.test/opencyber",
  uuid: "00000000-0000-4000-8000-000000000000",
  byte: "b3BlbmN5YmVy",
  binary: "opencyber",
  password: "opencyber",
}

function composed(root: JsonObject, value: unknown, depth = 0): JsonObject | undefined {
  if (depth > 8) return undefined
  const node = object(resolveReference(root, value))
  if (node === undefined) return undefined
  const allOf = array(node.allOf)
  if (allOf === undefined) return node
  let merged: JsonObject = { ...node }
  const properties: Record<string, Json> = {}
  const required = new Set<string>()
  for (const entry of allOf) {
    const branch = composed(root, entry, depth + 1)
    if (branch === undefined) continue
    Object.assign(properties, object(branch.properties) ?? {})
    for (const name of array(branch.required) ?? []) {
      const text = string(name)
      if (text !== undefined) required.add(text)
    }
    if (merged.type === undefined && branch.type !== undefined) merged = { ...merged, type: branch.type }
  }
  const own = object(node.properties) ?? {}
  Object.assign(properties, own)
  for (const name of array(node.required) ?? []) {
    const text = string(name)
    if (text !== undefined) required.add(text)
  }
  const { allOf: _, ...rest } = merged
  return { ...rest, properties, required: [...required] }
}

function inferType(root: JsonObject, value: unknown): string | undefined {
  const node = composed(root, value)
  if (node === undefined) return undefined
  const declared = node.type
  if (typeof declared === "string") return declared
  if (Array.isArray(declared)) {
    const choices = declared.flatMap((entry) => (typeof entry === "string" ? [entry] : []))
    return choices.find((entry) => entry !== "null") ?? choices[0]
  }
  if (node.const !== undefined) return typeName(node.const as Json)
  const values = array(node.enum)
  if (values?.[0] !== undefined) return typeName(values[0] as Json)
  if (node.properties !== undefined) return "object"
  if (node.items !== undefined) return "array"
  const union = array(node.oneOf) ?? array(node.anyOf)
  if (union?.[0] !== undefined) return inferType(root, union[0])
  return undefined
}

function lengthValue(literal: string, node: JsonObject): Drawn {
  const minimum = number(node.minLength)
  const maximum = number(node.maxLength)
  if (minimum !== undefined && maximum !== undefined && minimum > maximum)
    return { ok: false, reason: "minLength exceeds maxLength" }
  let value = literal
  if (minimum !== undefined && value.length < minimum) value = value + "a".repeat(minimum - value.length)
  if (maximum !== undefined && value.length > maximum) value = value.slice(0, maximum)
  if (value.length > MAX_STRING_BOUNDARY) return { ok: false, reason: "string boundary exceeds the plan limit" }
  return { ok: true, value }
}

function drawString(node: JsonObject): Drawn {
  const format = string(node.format)
  const literal = format === undefined ? "opencyber" : (formatValues[format] ?? "opencyber")
  return lengthValue(literal, node)
}

function drawNumber(node: JsonObject, integer: boolean): Drawn {
  const minimum = number(node.minimum)
  const maximum = number(node.maximum)
  const exclusiveMinimum = number(node.exclusiveMinimum)
  const exclusiveMaximum = number(node.exclusiveMaximum)
  let value = number(node.default) ?? minimum ?? 0
  if (exclusiveMinimum !== undefined) value = Math.max(value, exclusiveMinimum + (integer ? 1 : 0.5))
  if (integer) value = Math.ceil(value)
  if (maximum !== undefined) value = Math.min(value, maximum)
  if (exclusiveMaximum !== undefined) value = Math.min(value, exclusiveMaximum - (integer ? 1 : 0.5))
  if (integer) value = Math.floor(value)
  if (!Number.isFinite(value)) return { ok: false, reason: "numeric constraints do not produce a finite value" }
  if (maximum !== undefined && value > maximum) return { ok: false, reason: "numeric constraints conflict" }
  if (minimum !== undefined && value < minimum) return { ok: false, reason: "numeric constraints conflict" }
  return { ok: true, value }
}

function draw(root: JsonObject, value: unknown, depth: number): Drawn {
  if (depth > MAX_DEPTH) return { ok: false, reason: "schema nesting exceeds the plan depth limit" }
  const node = composed(root, value)
  if (node === undefined) return { ok: false, reason: "the schema is not an object" }
  if (node.const !== undefined) return { ok: true, value: node.const as Json }
  const choices = array(node.enum)
  if (choices?.[0] !== undefined) return { ok: true, value: choices[0] as Json }
  if (node.default !== undefined) return { ok: true, value: node.default as Json }
  const type = inferType(root, node)
  switch (type) {
    case "string":
      return drawString(node)
    case "integer":
      return drawNumber(node, true)
    case "number":
      return drawNumber(node, false)
    case "boolean":
      return { ok: true, value: bool(node.default) ?? true }
    case "null":
      return { ok: true, value: null }
    case "array": {
      const minimum = number(node.minItems) ?? 0
      if (minimum > MAX_ARRAY_ITEMS) return { ok: false, reason: "minItems exceeds the plan limit" }
      const items = node.items
      const out: Json[] = []
      for (let index = 0; index < Math.max(0, minimum); index++) {
        const item = items === undefined ? { ok: true as const, value: null } : draw(root, items, depth + 1)
        if (!item.ok) return item
        out.push(item.value)
      }
      return { ok: true, value: out }
    }
    case "object": {
      const properties = object(node.properties) ?? {}
      const required = (array(node.required) ?? []).flatMap((entry) => {
        const name = string(entry)
        return name !== undefined ? [name] : []
      })
      if (required.length > 32) return { ok: false, reason: "the schema declares more than 32 required properties" }
      const out: Record<string, Json> = {}
      for (const name of required) {
        if (!safeName(name)) return { ok: false, reason: "a required property name is not usable" }
        const property = properties[name]
        if (property === undefined) return { ok: false, reason: "a required property has no schema" }
        const drawn = draw(root, property, depth + 1)
        if (!drawn.ok) return drawn
        out[name] = drawn.value
      }
      return { ok: true, value: out }
    }
    default:
      return { ok: false, reason: "the schema has no supported type" }
  }
}

// A boundary is one declared constraint. It never comes from a guessed payload.
function boundaryValue(root: JsonObject, value: unknown): Json | undefined {
  const node = composed(root, value)
  if (node === undefined) return undefined
  const type = inferType(root, node)
  if (type === "string") {
    const maximum = number(node.maxLength)
    if (maximum !== undefined && maximum >= 0 && maximum <= MAX_STRING_BOUNDARY) return "a".repeat(maximum)
    const minimum = number(node.minLength)
    if (minimum !== undefined && minimum > 0 && minimum <= MAX_STRING_BOUNDARY) return "a".repeat(minimum)
    return undefined
  }
  if (type === "integer" || type === "number") {
    const maximum = number(node.maximum)
    if (maximum !== undefined) return type === "integer" ? Math.floor(maximum) : maximum
    const exclusiveMaximum = number(node.exclusiveMaximum)
    if (exclusiveMaximum !== undefined)
      return type === "integer" ? Math.ceil(exclusiveMaximum - 1) : exclusiveMaximum - 0.5
    const minimum = number(node.minimum)
    if (minimum !== undefined) return type === "integer" ? Math.ceil(minimum) : minimum
    const exclusiveMinimum = number(node.exclusiveMinimum)
    if (exclusiveMinimum !== undefined)
      return type === "integer" ? Math.floor(exclusiveMinimum + 1) : exclusiveMinimum + 0.5
    return undefined
  }
  if (type === "array") {
    const maximum = number(node.maxItems)
    if (maximum === undefined || maximum < 0 || maximum > 8) return undefined
    const items = Array.from({ length: maximum }, () => {
      const item = node.items === undefined ? { ok: true as const, value: null } : draw(root, node.items, 0)
      return item.ok ? item.value : null
    })
    return items
  }
  return undefined
}

function wrongTypeValue(root: JsonObject, value: unknown): Json | undefined {
  const type = inferType(root, value)
  if (type === "string") return 0
  if (type === "integer" || type === "number") return "0"
  if (type === "boolean") return "0"
  if (type === "array") return "opencyber"
  if (type === "object") return "opencyber"
  if (type === "null") return 0
  return undefined
}

// ---------------------------------------------------------------------------------------------------------
// OpenAPI plans
// ---------------------------------------------------------------------------------------------------------

const methods: ReadonlyArray<Method> = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]

type Slot = {
  location: "path" | "query" | "header" | "body"
  name: string
  schema: Json
  required: boolean
}
type ParameterSpec = { name: string; location: string; required: boolean; schema: unknown }

function parameterList(root: JsonObject, value: unknown): ParameterSpec[] {
  return (array(value) ?? []).flatMap((entry) => {
    const node = object(resolveReference(root, entry))
    if (node === undefined) return []
    const name = string(node.name)
    const location = string(node.in)
    if (name === undefined || location === undefined) return []
    const schema = node.schema !== undefined ? resolveReference(root, node.schema) : node
    return [{ name, location, required: node.required === true || location === "path", schema }]
  })
}

function mergeParameters(root: JsonObject, pathItem: JsonObject, operation: JsonObject) {
  const merged = new Map<string, ParameterSpec>()
  for (const parameter of [...parameterList(root, pathItem.parameters), ...parameterList(root, operation.parameters)])
    merged.set(parameter.location + ":" + parameter.name, parameter)
  return [...merged.values()]
}

function securityOf(document: JsonObject, operation: JsonObject) {
  const own = array(operation.security)
  const requirements = own ?? array(document.security) ?? []
  const anonymous =
    requirements.length === 0 || requirements.some((entry) => Object.keys(object(entry) ?? {}).length === 0)
  const schemes = [...new Set(requirements.flatMap((entry) => Object.keys(object(entry) ?? {})))].sort()
  return { anonymous, schemes }
}

function relativeBasePath(document: JsonObject) {
  for (const entry of array(document.servers) ?? []) {
    const url = string(object(entry)?.url)
    if (url === undefined) continue
    if (url.startsWith("/") && !url.includes("{") && !url.includes("?") && !url.includes("#"))
      return url.replace(/\/$/, "")
  }
  return undefined
}

function responseOf(root: JsonObject, operation: JsonObject) {
  const responses = object(operation.responses) ?? {}
  const declared = Object.entries(responses).flatMap(([code, value]) => {
    const status = Number(code)
    return Number.isInteger(status) && status >= 200 && status < 300 ? [{ status, value }] : []
  })
  declared.sort((left, right) => left.status - right.status)
  for (const entry of declared) {
    const response = object(resolveReference(root, entry.value))
    const content = object(response?.content) ?? {}
    const media = Object.keys(content).find(isJsonMedia)
    const schema = media === undefined ? undefined : object(content[media])?.schema
    if (schema !== undefined)
      return { statuses: declared.map((item) => item.status), schema: resolveDeep(root, schema) }
  }
  return { statuses: declared.map((item) => item.status), schema: null }
}

type Draft = {
  path: string
  template: string
  replacements: Record<string, string>
  query: Record<string, string>
  headers: Record<string, string>
  body: string | null
}

function scalarText(root: JsonObject, schema: unknown): { ok: true; text: string } | { ok: false; reason: string } {
  const drawn = draw(root, schema, 0)
  if (!drawn.ok) return drawn
  const type = typeName(drawn.value)
  if (type === "string" || type === "number" || type === "boolean") return { ok: true, text: String(drawn.value) }
  return { ok: false, reason: "the schema produces a " + type + " value, not a scalar" }
}

function buildOpenApiDraft(
  root: JsonObject,
  path: string,
  parameters: ReadonlyArray<ParameterSpec>,
  bodySchema: unknown,
  bodyContentType: string | null,
): { ok: true; draft: Draft } | { ok: false; reason: string } {
  const pathParameters = parameters.filter((parameter) => parameter.location === "path")
  const queryParameters = parameters.filter((parameter) => parameter.location === "query")
  const headerParameters = parameters.filter((parameter) => parameter.location === "header")
  if (parameters.some((parameter) => parameter.location === "cookie" && parameter.required))
    return { ok: false, reason: "a required cookie parameter is owned by the web identity and is not generated" }

  const pathValues = new Map<string, string>()
  for (const parameter of pathParameters) {
    if (!safeName(parameter.name)) return { ok: false, reason: "a path parameter name is not usable" }
    const value = scalarText(root, parameter.schema)
    if (!value.ok) return { ok: false, reason: "path parameter " + parameter.name + ": " + value.reason }
    pathValues.set(parameter.name, encodeURIComponent(value.text))
  }
  let resolvedPath = path
  for (const [name, value] of pathValues) resolvedPath = resolvedPath.split("{" + name + "}").join(value)
  if (/\{[^}]+\}/.test(resolvedPath))
    return { ok: false, reason: "the path has a parameter with no schema-derived value" }

  const query: Record<string, string> = {}
  for (const parameter of queryParameters) {
    if (!parameter.required) continue
    if (!safeName(parameter.name)) return { ok: false, reason: "a query parameter name is not usable" }
    const value = scalarText(root, parameter.schema)
    if (!value.ok) return { ok: false, reason: "query parameter " + parameter.name + ": " + value.reason }
    if (value.text.length > 2048) return { ok: false, reason: "a query value exceeds 2048 characters" }
    query[parameter.name] = value.text
  }

  const headers: Record<string, string> = {}
  for (const parameter of headerParameters) {
    if (!parameter.required) continue
    if (!safeHeader(parameter.name)) return { ok: false, reason: "a required header is reserved or invalid" }
    if (reservedHeaders.has(parameter.name.toLowerCase()))
      return { ok: false, reason: "a required header is owned by the transport or the identity" }
    const value = scalarText(root, parameter.schema)
    if (!value.ok) return { ok: false, reason: "header " + parameter.name + ": " + value.reason }
    if (value.text.length > 8192 || /[\r\n]/.test(value.text))
      return { ok: false, reason: "a header value exceeds 8192 characters or contains a line break" }
    headers[parameter.name] = value.text
  }

  let body: string | null = null
  if (bodySchema !== undefined) {
    const drawn = draw(root, bodySchema, 0)
    if (!drawn.ok) return { ok: false, reason: "request body: " + drawn.reason }
    const text = JSON.stringify(drawn.value)
    if (Buffer.byteLength(text, "utf8") > MAX_BODY_BYTES)
      return { ok: false, reason: "the request body exceeds the plan limit" }
    body = text
    if (bodyContentType !== null) headers["content-type"] = bodyContentType
  }
  return {
    ok: true,
    draft: {
      path: resolvedPath,
      template: path,
      replacements: Object.fromEntries(pathValues),
      query,
      headers,
      body,
    },
  }
}

function cloneDraft(draft: Draft): Draft {
  return {
    path: draft.path,
    template: draft.template,
    replacements: { ...draft.replacements },
    query: { ...draft.query },
    headers: { ...draft.headers },
    body: draft.body,
  }
}

function parseBody(body: string | null): JsonObject | undefined {
  if (body === null) return undefined
  const parsed = Option.getOrUndefined(Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Unknown))(body))
  return object(parsed)
}

function applySlot(root: JsonObject, draft: Draft, slot: Slot, value: Json) {
  const next = cloneDraft(draft)
  if (slot.location === "path") {
    next.replacements[slot.name] = encodeURIComponent(String(value))
    next.path = Object.entries(next.replacements).reduce(
      (path, [name, replacement]) => path.split("{" + name + "}").join(replacement),
      next.template,
    )
    return next
  }
  if (slot.location === "query") {
    next.query[slot.name] = String(value)
    return next
  }
  if (slot.location === "header") {
    next.headers[slot.name] = String(value)
    return next
  }
  const body = parseBody(next.body)
  if (body === undefined) return next
  const updated = { ...body, [slot.name]: value }
  next.body = JSON.stringify(updated)
  return next
}

function removeSlot(draft: Draft, slot: Slot) {
  const next = cloneDraft(draft)
  if (slot.location === "query") {
    delete next.query[slot.name]
    return next
  }
  if (slot.location === "header") {
    delete next.headers[slot.name]
    return next
  }
  const body = parseBody(next.body)
  if (body === undefined) return next
  const updated = { ...body }
  delete updated[slot.name]
  next.body = JSON.stringify(updated)
  return next
}

function extraSlot(draft: Draft, bodySchema: unknown) {
  const next = cloneDraft(draft)
  const body = parseBody(next.body)
  if (body !== undefined && bodySchema !== undefined) {
    next.body = JSON.stringify({ ...body, unexpected: "opencyber" })
    return { draft: next, where: "request body" }
  }
  if (!Object.hasOwn(next.query, "unexpected")) next.query.unexpected = "opencyber"
  return { draft: next, where: "query" }
}

function openApiCase(
  operation: string,
  classification: CaseClass,
  variant: string,
  risk: Risk,
  executable: boolean,
  blocked: string | null,
  draft: Draft,
  method: Method,
  expected: Expected,
  basis: string,
) {
  return {
    id: caseID(operation, classification, variant),
    operation,
    class: classification,
    risk,
    executable,
    blocked_reason: blocked,
    identity: "any",
    request: {
      method,
      path: draft.path,
      query: draft.query,
      headers: draft.headers,
      body: draft.body,
    },
    expected,
    basis,
  } satisfies Case
}

export function openapiPlan(text: string, source: PlanSource): { plan: Plan } | { error: string } {
  if (Buffer.byteLength(text, "utf8") > MAX_SOURCE_BYTES)
    return { error: "OpenAPI documents larger than 4 MiB are not analyzed" }
  const parsed = Option.getOrUndefined(Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Unknown))(text))
  const document = object(parsed)
  if (document === undefined) return { error: "The artifact is not a JSON OpenAPI document" }
  const version = string(document.openapi)
  if (version === undefined || !version.startsWith("3."))
    return { error: "The artifact is not an OpenAPI 3.x document; Swagger 2.0 is not supported" }
  const paths = object(document.paths)
  if (paths === undefined) return { error: "The OpenAPI document declares no paths object" }
  const base = relativeBasePath(document)
  const operations: Operation[] = []
  const cases: Case[] = []
  const limitations: string[] = []
  let truncated = false
  let casesTruncated = false

  for (const [declaredPath, itemValue] of Object.entries(paths).sort(([left], [right]) => compare(left, right))) {
    if (operations.length >= MAX_OPERATIONS) {
      truncated = true
      break
    }
    const pathItem = object(resolveReference(document, itemValue))
    if (pathItem === undefined) {
      limitations.push("A path item is not an object and was skipped.")
      continue
    }
    const path = declaredPath.split("?")[0] ?? declaredPath
    if (!path.startsWith("/")) {
      limitations.push("A declared path does not start with / and was skipped.")
      continue
    }
    for (const method of methods) {
      if (operations.length >= MAX_OPERATIONS) {
        truncated = true
        break
      }
      const raw = pathItem[method.toLowerCase()]
      if (raw === undefined) continue
      const operation = object(resolveReference(document, raw))
      if (operation === undefined) {
        limitations.push("An operation node is not an object and was skipped.")
        continue
      }
      const parameters = mergeParameters(document, pathItem, operation)
      const auth = securityOf(document, operation)
      const response = responseOf(document, operation)
      const requestBody = object(resolveReference(document, operation.requestBody))
      const content = object(requestBody?.content) ?? {}
      const media = Object.keys(content).find(isJsonMedia)
      const bodySchema = media === undefined ? undefined : object(content[media])?.schema
      const bodyRequired = requestBody?.required === true
      let blocked: string | null = null
      if (bodyRequired && bodySchema === undefined)
        blocked =
          media === undefined
            ? "the required request body has no declared content"
            : "the required request body media type is not JSON"
      if (bodySchema !== undefined && !isJsonMedia(media!)) blocked = "the request body media type is not JSON"
      const joined = base === undefined || base === "" ? path : base + path
      if (joined.length > 2048) {
        limitations.push("A joined path exceeds 2048 characters and was skipped.")
        continue
      }
      const built =
        blocked === null
          ? buildOpenApiDraft(document, joined, parameters, bodySchema, media ?? null)
          : ({ ok: false, reason: blocked } as const)
      if (!built.ok) blocked = built.reason
      const draft: Draft = built.ok
        ? built.draft
        : { path: joined, template: joined, replacements: {}, query: {}, headers: {}, body: null }
      const authorizationRequired = !auth.anonymous
      const expected: Expected = {
        success_statuses: response.statuses,
        response_schema: response.schema,
        authorization_required: authorizationRequired,
        authorization_metadata: "none",
      }
      const key = method + " " + joined
      let caseIndex = 0
      const push = (classification: CaseClass, next: Draft, basis: string) => {
        if (cases.length >= MAX_CASES) {
          casesTruncated = true
          return
        }
        cases.push(
          openApiCase(
            key,
            classification,
            String(caseIndex++) + ":" + next.path,
            "R1",
            built.ok,
            built.ok ? null : (blocked ?? built.reason),
            next,
            method,
            expected,
            basis,
          ),
        )
      }

      push("valid", draft, "Schema-derived request built from required parameters and required body properties.")
      const slots: Slot[] = [
        ...parameters
          .filter(
            (parameter) =>
              parameter.location === "path" || parameter.location === "query" || parameter.location === "header",
          )
          .map((parameter) => ({
            location: parameter.location as "path" | "query" | "header",
            name: parameter.name,
            schema: parameter.schema as Json,
            required: parameter.required,
          })),
        ...(object(composed(document, bodySchema)?.properties) === undefined
          ? []
          : Object.entries(object(composed(document, bodySchema)?.properties) ?? {}).map(([name, schema]) => ({
              location: "body" as const,
              name,
              schema: schema as Json,
              required: (array(composed(document, bodySchema)?.required) ?? []).includes(name),
            }))),
      ]
      const boundary = slots.find((slot) => boundaryValue(document, slot.schema) !== undefined)
      if (boundary !== undefined) {
        const value = boundaryValue(document, boundary.schema)
        if (value !== undefined)
          push(
            "boundary",
            applySlot(document, draft, boundary, value),
            "Declared boundary for " + boundary.location + " " + boundary.name + ".",
          )
      }
      const wrong = slots.find((slot) => wrongTypeValue(document, slot.schema) !== undefined)
      if (wrong !== undefined) {
        const value = wrongTypeValue(document, wrong.schema)
        if (value !== undefined)
          push(
            "wrong_type",
            applySlot(document, draft, wrong, value),
            "Wrong JSON type for " + wrong.location + " " + wrong.name + ".",
          )
      }
      const required = slots.find((slot) => slot.required && slot.location !== "path")
      if (required !== undefined)
        push(
          "missing_required",
          removeSlot(draft, required),
          "Required " + required.location + " " + required.name + " is omitted.",
        )
      if (bodyRequired && !(required !== undefined && required.location === "body")) {
        const next = cloneDraft(draft)
        next.body = null
        next.headers = Object.fromEntries(
          Object.entries(next.headers).filter(([name]) => name.toLowerCase() !== "content-type"),
        )
        push("missing_required", next, "The required request body is omitted.")
      }
      const extra = extraSlot(draft, bodySchema)
      push("extra_property", extra.draft, "An undeclared property is added to the " + extra.where + ".")

      operations.push({
        id: key,
        key,
        kind: "operation",
        method,
        path: joined,
        operation_id: string(operation.operationId) ?? null,
        auth,
        authorization_metadata: "none",
        required_arguments: [],
        executable_cases: cases.filter((entry) => entry.operation === key && entry.executable).length,
        reason: blocked,
      })
    }
  }

  if (truncated) limitations.push("Only the first " + MAX_OPERATIONS + " operations are planned.")
  if (casesTruncated) limitations.push("Only the first " + MAX_CASES + " cases are planned.")
  if (Object.values(paths).some((item) => Object.keys(object(item) ?? {}).some((key) => key === "trace")))
    limitations.push("TRACE operations are not planned because the HTTP transport does not expose TRACE.")
  if (
    (array(document.servers) ?? []).some((entry) => {
      const url = string(object(entry)?.url)
      return url !== undefined && !url.startsWith("/")
    })
  )
    limitations.push("Absolute server URLs in the artifact are not used; run requires an operator-declared origin.")
  if (cases.some((entry) => entry.basis.includes("boundary") && entry.executable))
    limitations.push("Boundary values are fixed benign literals; string patterns are not synthesized.")

  return {
    plan: {
      format: "openapi",
      version: 1,
      source,
      identities: ["anonymous", "declared"],
      operations,
      cases,
      fields_without_authorization_metadata: operations
        .filter((entry) => entry.auth.anonymous)
        .map((entry) => entry.key),
      stats: statsOf(operations, cases),
      limitations,
    },
  }
}

function statsOf(operations: ReadonlyArray<Operation>, cases: ReadonlyArray<Case>): Stats {
  const byClass: Record<string, number> = {}
  for (const entry of cases) byClass[entry.class] = (byClass[entry.class] ?? 0) + 1
  return {
    operations: operations.length,
    cases: cases.length,
    executable: cases.filter((entry) => entry.executable).length,
    blocked: cases.filter((entry) => !entry.executable).length,
    by_class: byClass,
    operations_without_authorization_metadata: operations.filter((entry) => entry.auth.anonymous).length,
  }
}

// ---------------------------------------------------------------------------------------------------------
// GraphQL plans
// ---------------------------------------------------------------------------------------------------------

type GraphType = {
  name: string
  kind: string
  fields: ReadonlyArray<JsonObject>
}
type GraphField = {
  name: string
  description: string | null
  args: ReadonlyArray<JsonObject>
  type: unknown
  directives: ReadonlyArray<string>
}

function introspectionSchema(value: unknown) {
  const root = object(value)
  const data = object(root?.data)
  const direct = object(root?.__schema)
  const nested = object(data?.__schema)
  const bare = root !== undefined && (root.queryType !== undefined || root.types !== undefined) ? root : undefined
  return nested ?? direct ?? bare
}

function directivesOf(value: unknown) {
  return (array(value) ?? []).flatMap((entry) => {
    const text = string(entry)
    if (text !== undefined) return [text]
    const name = string(object(entry)?.name)
    return name !== undefined ? [name] : []
  })
}

const authWords =
  /\b(auth(?:entication|orization|enticated)?|admin(?:istrator)?|permission|role|scope|token|bearer|session|public|private|internal|requires?)\b/i
const protectedWords =
  /\b(auth(?:entication|orization|enticated)?|admin(?:istrator)?|permission|role|scope|token|bearer|session|private|internal|requires?)\b/i
const publicWords = /\b(public|anonymous|unauthenticated|optional|no auth(?:entication)?)\b/i
const authDirective = /auth|role|permission|scope|admin|private|public|internal|policy|guard/i

function authorizationMetadata(description: string | null, directives: ReadonlyArray<string>) {
  if (directives.some((name) => authDirective.test(name))) return "directive" as const
  if (description !== null && authWords.test(description)) return "description" as const
  return "none" as const
}

// Visible metadata can describe public access as well as protected access. Only protection words declare auth.
function authorizationRequired(description: string | null, directives: ReadonlyArray<string>) {
  const text = [description ?? "", ...directives].join(" ")
  if (publicWords.test(text)) return false
  return protectedWords.test(text)
}

function graphTypes(schema: JsonObject) {
  const types = new Map<string, GraphType>()
  for (const entry of array(schema.types) ?? []) {
    const node = object(entry)
    const name = string(node?.name)
    const kind = string(node?.kind)
    if (name === undefined || kind === undefined) continue
    types.set(name, {
      name,
      kind,
      fields: (array(node?.fields) ?? []).flatMap((field) => {
        const value = object(field)
        return value === undefined ? [] : [value]
      }),
    })
  }
  return types
}

function unwrapType(value: unknown) {
  let current = object(value)
  for (let depth = 0; depth < 8 && current !== undefined; depth++) {
    const kind = string(current.kind)
    const name = string(current.name)
    if (name !== undefined && kind !== "NON_NULL" && kind !== "LIST") return { name, kind: kind ?? "UNKNOWN" }
    current = object(current.ofType)
  }
  return undefined
}

function fieldOf(value: unknown): GraphField | undefined {
  const node = object(value)
  const name = string(node?.name)
  if (name === undefined || !/^[_A-Za-z][_0-9A-Za-z]*$/.test(name)) return undefined
  return {
    name,
    description: string(node?.description) ?? null,
    args: (array(node?.args) ?? []).flatMap((arg) => {
      const value = object(arg)
      return value === undefined ? [] : [value]
    }),
    type: node?.type,
    directives: directivesOf(node?.directives),
  }
}

function requiredArgument(arg: JsonObject) {
  const type = object(arg.type)
  return type?.kind === "NON_NULL" && arg.defaultValue == null
}

function selectionFor(types: ReadonlyMap<string, GraphType>, value: unknown, depth: number): string {
  const named = unwrapType(value)
  if (named === undefined) return "{ __typename }"
  if (named.kind === "SCALAR" || named.kind === "ENUM") return ""
  if (named.kind === "UNION" || named.kind === "INTERFACE") return "{ __typename }"
  const type = types.get(named.name)
  if (type === undefined || depth > 1) return "{ __typename }"
  const fields = type.fields
    .flatMap((entry) => {
      const field = fieldOf(entry)
      return field === undefined ? [] : [field]
    })
    .filter((field) => !field.name.startsWith("__") && !field.args.some(requiredArgument))
    .slice(0, 6)
  const selected = fields.flatMap((field) => {
    const nested = selectionFor(types, field.type, depth + 1)
    return nested === "" ? [field.name] : [field.name + " " + nested]
  })
  return selected.length === 0 ? "{ __typename }" : "{ " + selected.join(" ") + " }"
}

function graphqlQuery(types: ReadonlyMap<string, GraphType>, kind: "query" | "mutation", field: GraphField) {
  const nested = selectionFor(types, field.type, 0)
  return kind + " { " + field.name + (nested === "" ? "" : " " + nested) + " }"
}

export function graphqlPlan(text: string, source: PlanSource): { plan: Plan } | { error: string } {
  if (Buffer.byteLength(text, "utf8") > MAX_SOURCE_BYTES)
    return { error: "GraphQL introspection artifacts larger than 4 MiB are not analyzed" }
  const parsed = Option.getOrUndefined(Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Unknown))(text))
  const schema = introspectionSchema(parsed)
  if (schema === undefined) return { error: "The artifact is not a GraphQL introspection result with __schema" }
  const types = graphTypes(schema)
  const queryName = string(object(schema.queryType)?.name) ?? (types.has("Query") ? "Query" : undefined)
  const mutationName = string(object(schema.mutationType)?.name) ?? (types.has("Mutation") ? "Mutation" : undefined)
  const operations: Operation[] = []
  const cases: Case[] = []
  const unprotected: string[] = []
  const limitations: string[] = [
    "Introspection descriptions and directives describe what the schema exposes; they do not prove the runtime authorization policy.",
    "Selection sets include scalar and enum fields only, at most two object levels deep.",
    "Required arguments are not synthesized, so fields that need them are blocked until a reviewed validation case supplies them.",
    "The graphql action sends no traffic.",
  ]
  let casesTruncated = false

  const add = (kind: "query" | "mutation", typeName: string, field: GraphField) => {
    if (operations.length >= MAX_OPERATIONS) return
    const metadata = authorizationMetadata(field.description, field.directives)
    const authorization = authorizationRequired(field.description, field.directives)
    if (metadata === "none") unprotected.push(typeName + "." + field.name)
    const required = field.args.filter(requiredArgument).map((arg) => string(arg.name) ?? "")
    const risk: Risk = kind === "mutation" ? "R2" : "R1"
    const blocked =
      kind === "mutation"
        ? "GraphQL mutations change state; R2 classes are not run by cyber_api_test"
        : required.length > 0
          ? "required arguments have no schema-derived value"
          : null
    const query = kind === "query" && required.length === 0 ? graphqlQuery(types, kind, field) : null
    const executable = query !== null && query.length <= 16384
    const operationKey = typeName + "." + field.name
    const expected: Expected = {
      success_statuses: [200],
      response_schema: null,
      authorization_required: authorization,
      authorization_metadata: metadata,
    }
    const push = (identity: "anonymous" | "declared") => {
      if (cases.length >= MAX_CASES) {
        casesTruncated = true
        return
      }
      cases.push({
        id: caseID(operationKey, kind, identity + "|" + (query ?? "")),
        operation: operationKey,
        class: kind,
        risk,
        executable,
        blocked_reason: executable ? null : (blocked ?? "the field cannot be selected"),
        identity,
        request: {
          method: "POST",
          path: "/graphql",
          query: {},
          headers: query === null ? {} : { "content-type": "application/json" },
          body: query === null ? null : JSON.stringify({ query }),
        },
        expected,
        basis:
          identity === "anonymous"
            ? "Anonymous identity case from introspection; no traffic is sent by the graphql action."
            : "Declared-identity case from introspection; no traffic is sent by the graphql action.",
      })
    }
    push("anonymous")
    push("declared")
    operations.push({
      id: operationKey,
      key: operationKey,
      kind,
      method: "POST",
      path: "/graphql",
      operation_id: null,
      auth: { anonymous: metadata !== "none" && !authorization, schemes: [] },
      authorization_metadata: metadata,
      required_arguments: required.filter((name) => name.length > 0),
      executable_cases: cases.filter((entry) => entry.operation === operationKey && entry.executable).length,
      reason: executable ? null : (blocked ?? "the field cannot be selected"),
    })
  }

  const queryType = queryName === undefined ? undefined : types.get(queryName)
  for (const entry of (queryType?.fields ?? []).slice(0, MAX_OPERATIONS)) {
    const field = fieldOf(entry)
    if (field !== undefined) add("query", queryType!.name, field)
  }
  const mutationType = mutationName === undefined ? undefined : types.get(mutationName)
  for (const entry of (mutationType?.fields ?? []).slice(0, MAX_OPERATIONS)) {
    const field = fieldOf(entry)
    if (field !== undefined) add("mutation", mutationType!.name, field)
  }
  if (operations.length >= MAX_OPERATIONS) limitations.push("Only the first " + MAX_OPERATIONS + " fields are planned.")
  if (casesTruncated) limitations.push("Only the first " + MAX_CASES + " cases are planned.")
  if (object(schema.subscriptionType) !== undefined) limitations.push("Subscriptions are not planned.")
  if (unprotected.length > 0)
    limitations.push(
      unprotected.length +
        " fields have no visible authorization metadata; absence of metadata does not prove anonymous access.",
    )
  if (mutationName !== undefined) limitations.push("Mutations are listed with R2 risk and are never executed by run.")

  return {
    plan: {
      format: "graphql",
      version: 1,
      source,
      identities: ["anonymous", "declared"],
      operations,
      cases,
      fields_without_authorization_metadata: unprotected.slice(0, 200),
      stats: {
        operations: operations.length,
        cases: cases.length,
        executable: cases.filter((entry) => entry.executable).length,
        blocked: cases.filter((entry) => !entry.executable).length,
        by_class: cases.reduce<Record<string, number>>((result, entry) => {
          result[entry.class] = (result[entry.class] ?? 0) + 1
          return result
        }, {}),
        operations_without_authorization_metadata: unprotected.length,
      },
      limitations,
    },
  }
}

// ---------------------------------------------------------------------------------------------------------
// Reading, paging and running a plan
// ---------------------------------------------------------------------------------------------------------

const decodePlan = Schema.decodeUnknownOption(Schema.fromJsonString(Plan))
const decodeJson = Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Unknown))

export function pagePlan(plan: Plan, input: typeof CasesAction.Type) {
  const rows = plan.cases.filter(
    (entry) =>
      (input.class === undefined || entry.class === input.class) &&
      (input.operation === undefined || entry.operation === input.operation) &&
      (input.executable === undefined || entry.executable === input.executable),
  )
  return {
    action: "cases" as const,
    plan: input.plan,
    format: plan.format,
    total: rows.length,
    ...ForkCyberPagination.page(rows, input.offset ?? 0, input.limit ?? 25),
  }
}

export function canonicalOrigin(value: string) {
  const parsed = new URL(value)
  if (!["http:", "https:"].includes(parsed.protocol) || parsed.username || parsed.password)
    throw new Error("Use an HTTP(S) origin without embedded credentials")
  if (parsed.pathname !== "/" || parsed.search || parsed.hash)
    throw new Error("Use a bare HTTP(S) origin such as https://app.example.test")
  return parsed.origin
}

export function canonicalEndpoint(value: string) {
  if (!value.startsWith("/") || value.includes("?") || value.includes("#") || value.includes(".."))
    throw new Error("Use an absolute path such as /graphql, without a query, fragment or parent segment")
  return value
}

function matching(item: Case, identity: string) {
  if (item.identity === "any") return true
  if (item.identity === "anonymous") return identity === "anonymous"
  return identity !== "anonymous"
}

function refusal(message: string) {
  return new ForkCyberDiagnostics.Failure({
    category: "input",
    operation: "cyber_api_test",
    message,
    target_started: false,
    effects: "not_started",
    recovery: "Read the plan with the cases action, then select executable R1 cases from the same plan.",
  })
}

function r2Refusal(item: Case) {
  return new ForkCyberDiagnostics.Failure({
    category: "capability",
    operation: "cyber_api_test",
    message:
      "Case " +
      item.id +
      " is " +
      item.risk +
      " (" +
      item.class +
      "); cyber_api_test runs only schema-derived R1 cases",
    target_started: false,
    effects: "not_started",
    recovery:
      "Route intrusive classes through cyber_web_test.validate or the matching validation tool, with its own engagement declaration and operator approval.",
  })
}

function requestFor(item: Case, origin: string, endpoint: string | null) {
  if (/\{[^}]+\}/.test(item.request.path)) throw new Error("Case " + item.id + " still contains a path parameter")
  const path = endpoint === null ? item.request.path : endpoint
  const target = new URL(path, origin)
  if (target.origin !== origin) throw new Error("Case " + item.id + " leaves the declared origin")
  for (const [name, value] of Object.entries(item.request.query)) target.searchParams.set(name, value)
  return {
    url: target.href,
    method: item.request.method,
    headers: { ...item.request.headers },
    ...(item.request.body === null ? {} : { body: item.request.body }),
    timeout_ms: REQUEST_TIMEOUT_MS,
    redirects: 0 as const,
  }
}

function containsMarker(item: Case, marker: string) {
  return (
    item.request.path.includes(marker) ||
    item.request.body?.includes(marker) === true ||
    Object.values(item.request.query).some((value) => value.includes(marker)) ||
    Object.values(item.request.headers).some((value) => value.includes(marker))
  )
}

function matchesSchema(schema: Json, value: Json): boolean {
  if (schema === null) return true
  if (schema === false) return false
  if (typeof schema !== "object") return true
  if (Array.isArray(schema)) return true
  const node = schema as JsonObject
  if (node.allOf !== undefined) {
    const branches = array(node.allOf) ?? []
    if (!branches.every((branch) => matchesSchema(branch as Json, value))) return false
  }
  if (node.anyOf !== undefined) {
    const branches = array(node.anyOf) ?? []
    if (branches.length > 0 && !branches.some((branch) => matchesSchema(branch as Json, value))) return false
  }
  if (node.oneOf !== undefined) {
    const branches = array(node.oneOf) ?? []
    if (branches.length > 0 && branches.filter((branch) => matchesSchema(branch as Json, value)).length !== 1)
      return false
  }
  const allowed = array(node.enum)
  if (allowed !== undefined && !allowed.some((entry) => JSON.stringify(entry) === JSON.stringify(value))) return false
  if (node.const !== undefined && JSON.stringify(node.const) !== JSON.stringify(value)) return false
  const types = typeof node.type === "string" ? [node.type] : (array(node.type) ?? [])
  if (types.length > 0) {
    const actual = value === null ? "null" : Array.isArray(value) ? "array" : typeof value
    const matches =
      types.includes(actual) || (actual === "number" && types.includes("integer") && Number.isInteger(value as number))
    if (!matches) return false
  }
  if (typeof value === "string") {
    const minimum = number(node.minLength)
    const maximum = number(node.maxLength)
    if (minimum !== undefined && value.length < minimum) return false
    if (maximum !== undefined && value.length > maximum) return false
  }
  if (typeof value === "number") {
    const minimum = number(node.minimum)
    const maximum = number(node.maximum)
    const exclusiveMinimum = number(node.exclusiveMinimum)
    const exclusiveMaximum = number(node.exclusiveMaximum)
    if (minimum !== undefined && value < minimum) return false
    if (maximum !== undefined && value > maximum) return false
    if (exclusiveMinimum !== undefined && value <= exclusiveMinimum) return false
    if (exclusiveMaximum !== undefined && value >= exclusiveMaximum) return false
  }
  if (Array.isArray(value)) {
    const minimum = number(node.minItems)
    const maximum = number(node.maxItems)
    if (minimum !== undefined && value.length < minimum) return false
    if (maximum !== undefined && value.length > maximum) return false
    const items = node.items
    if (items !== undefined && !value.every((entry) => matchesSchema(items as Json, entry as Json))) return false
  }
  if (typeof value === "object" && value !== null && !Array.isArray(value)) {
    const record = value as JsonObject
    const required = (array(node.required) ?? []).flatMap((entry) => {
      const name = string(entry)
      return name !== undefined ? [name] : []
    })
    if (!required.every((name) => Object.hasOwn(record, name))) return false
    const properties = object(node.properties) ?? {}
    for (const [name, property] of Object.entries(properties))
      if (Object.hasOwn(record, name) && !matchesSchema(property, record[name] as Json)) return false
    if (node.additionalProperties === false)
      for (const name of Object.keys(record)) if (!Object.hasOwn(properties, name)) return false
  }
  return true
}

function responseInvalid(schema: Json | null, status: number, body: string) {
  if (schema === null) return false
  if (status < 200 || status >= 300) return false
  if (status === 204 || status === 205) return false
  const parsed = decodeJson(body)
  if (Option.isNone(parsed)) return true
  return !matchesSchema(schema, parsed.value as Json)
}

function graphqlResponse(body: string) {
  const parsed = decodeJson(body)
  if (Option.isNone(parsed)) return { count: 0, data: false, valid: false }
  const node = object(parsed.value)
  if (node === undefined) return { count: 0, data: false, valid: false }
  const errors = array(node.errors)
  return {
    count: errors?.length ?? 0,
    data: node.data !== undefined && node.data !== null,
    valid: Object.hasOwn(node, "data") || errors !== undefined,
  }
}

type ObservationInput = {
  plan: Plan
  item: Case
  identity: string
  marker: string | undefined
  reply: Reply
  baseline: boolean
  control: { status: number; body_sha256: string } | undefined
}

function observe(input: ObservationInput): CaseResult {
  const { item, reply } = input
  const body = reply.body
  const bodyHash = digest(body)
  const serverError = reply.status >= 500 && reply.status <= 599
  const schemaViolation = responseInvalid(item.expected.response_schema, reply.status, body)
  const leak = input.marker !== undefined && body.includes(input.marker)
  const graph = input.plan.format === "graphql" ? graphqlResponse(body) : { count: 0, data: false, valid: true }
  const authorizationDifference =
    item.expected.authorization_required &&
    input.identity === "anonymous" &&
    reply.status >= 200 &&
    reply.status < 300 &&
    (input.plan.format === "graphql" ? graph.data : body.length > 0)
  const same =
    input.control !== undefined && input.control.status === reply.status && input.control.body_sha256 === bodyHash
  const noChange =
    !serverError &&
    !schemaViolation &&
    !leak &&
    !authorizationDifference &&
    (input.baseline || same) &&
    graph.count === 0 &&
    graph.valid
  const outcome: CaseResult["outcome"] = leak
    ? "data_leak"
    : schemaViolation
      ? "schema_violation"
      : serverError
        ? "server_error"
        : authorizationDifference
          ? "authorization_difference"
          : noChange
            ? "no_change"
            : "changed"
  return {
    case: item.id,
    operation: item.operation,
    class: item.class,
    identity: input.identity,
    baseline: input.baseline,
    status: reply.status,
    body_sha256: bodyHash,
    bytes: Buffer.byteLength(body, "utf8"),
    schema_violation: schemaViolation,
    server_error: serverError,
    data_leak: leak,
    authorization_difference: authorizationDifference,
    graphql_errors: graph.count,
    no_change: noChange,
    outcome,
    evidence: reply.evidence,
    error: null,
  }
}

function failed(item: Case, identity: string, message: string): CaseResult {
  return {
    case: item.id,
    operation: item.operation,
    class: item.class,
    identity,
    baseline: false,
    status: null,
    body_sha256: null,
    bytes: null,
    schema_violation: false,
    server_error: false,
    data_leak: false,
    authorization_difference: false,
    graphql_errors: 0,
    no_change: false,
    outcome: "error",
    evidence: null,
    error: message,
  }
}

const signalBasis: Record<string, string> = {
  schema_violation: "The response was a 2xx and did not match the declared response schema.",
  server_error: "The response status was 5xx.",
  data_leak: "The response contained the synthetic marker, which no selected request contained.",
  authorization_difference:
    "The operation declares authentication, the run used the anonymous identity, and the response carried protected data.",
}

function signalOf(entry: CaseResult): RunResult["signals"][number] | undefined {
  if (entry.outcome === "no_change" || entry.outcome === "changed" || entry.outcome === "error") return undefined
  return {
    case: entry.case,
    operation: entry.operation,
    class: entry.class,
    outcome: entry.outcome,
    basis: signalBasis[entry.outcome] ?? "The observation needs review.",
  }
}

export const executePlan = Effect.fn("ForkCyberApiTest.executePlan")(function* (
  plan: Plan,
  input: typeof RunAction.Type,
  execute: Executor,
) {
  const origin = yield* Effect.try({
    try: () => canonicalOrigin(input.origin),
    catch: (error) => refusal(error instanceof Error ? error.message : String(error)),
  })
  const endpoint =
    input.endpoint === undefined
      ? plan.format === "graphql"
        ? "/graphql"
        : null
      : yield* Effect.try({
          try: () => canonicalEndpoint(input.endpoint!),
          catch: (error) => refusal(error instanceof Error ? error.message : String(error)),
        })
  if (plan.format === "openapi" && input.endpoint !== undefined)
    return yield* Effect.fail(refusal("endpoint is only used by a GraphQL plan"))
  if (input.cases !== undefined && input.cases.length > MAX_RUN_CASES)
    return yield* Effect.fail(refusal("run accepts at most " + MAX_RUN_CASES + " cases"))

  const candidates = plan.cases.filter((item) => matching(item, input.identity) && item.executable)
  const intrusive = candidates.find((item) => item.risk !== "R1" || !r1Classes.has(item.class))
  if (intrusive !== undefined) return yield* Effect.fail(r2Refusal(intrusive))

  const requested = input.cases === undefined ? undefined : new Set(input.cases)
  const missing =
    requested === undefined ? [] : [...requested].filter((id) => !plan.cases.some((item) => item.id === id))
  if (missing.length > 0) return yield* Effect.fail(refusal("Unknown case ids: " + missing.join(", ")))
  const mismatched =
    requested === undefined
      ? []
      : [...requested].filter((id) => {
          const item = plan.cases.find((entry) => entry.id === id)
          return item !== undefined && !matching(item, input.identity)
        })
  if (mismatched.length > 0)
    return yield* Effect.fail(
      refusal("Cases for another identity: " + mismatched.join(", ") + "; the run uses " + input.identity),
    )
  const selected = candidates.filter((item) => requested === undefined || requested.has(item.id))
  const blocked = plan.cases.find((item) => requested?.has(item.id) === true && !item.executable)
  if (blocked !== undefined) {
    if (blocked.risk !== "R1" || !r1Classes.has(blocked.class)) return yield* Effect.fail(r2Refusal(blocked))
    return yield* Effect.fail(
      refusal("Case " + blocked.id + " is blocked: " + (blocked.blocked_reason ?? "no executable request")),
    )
  }
  if (selected.length === 0) return yield* Effect.fail(refusal("No executable cases match this identity"))
  const truncated = selected.length > MAX_RUN_CASES
  const chosen = selected.slice(0, MAX_RUN_CASES)

  // The valid case is the control for the operation. A comparison without it would be a guess.
  const controlIDs = new Map<string, string>()
  for (const item of plan.cases)
    if (item.class === "valid" && !controlIDs.has(item.operation)) controlIDs.set(item.operation, item.id)
  const missingControl = chosen.find((item) => {
    const control = controlIDs.get(item.operation)
    return control !== undefined && control !== item.id && !chosen.some((entry) => entry.id === control)
  })
  if (missingControl !== undefined)
    return yield* Effect.fail(
      refusal("Select the valid control case for " + missingControl.operation + " before its variants"),
    )

  if (input.marker !== undefined) {
    const echoed = chosen.find((item) => containsMarker(item, input.marker!))
    if (echoed !== undefined)
      return yield* Effect.fail(
        refusal("The marker appears in the request for " + echoed.id + "; an echoed value is not a data leak"),
      )
  }

  const observations: CaseResult[] = []
  const controls = new Map<string, { status: number; body_sha256: string }>()
  for (const item of chosen) {
    const request = yield* Effect.try({
      try: () => requestFor(item, origin, endpoint),
      catch: (error) => refusal(error instanceof Error ? error.message : String(error)),
    })
    const attempt = yield* execute(request).pipe(
      Effect.timeoutOrElse({
        duration: REQUEST_TIMEOUT_MS,
        orElse: () => Effect.fail(new Error("The case exceeded its " + REQUEST_TIMEOUT_MS + " ms timeout")),
      }),
      Effect.result,
    )
    if (attempt._tag === "Failure") {
      observations.push(failed(item, input.identity, String(attempt.failure)))
      continue
    }
    const reply = attempt.success
    if (!Number.isInteger(reply.status) || reply.status < 100 || reply.status > 599) {
      observations.push(failed(item, input.identity, "The executor returned an invalid HTTP status"))
      continue
    }
    const responded = URL.canParse(reply.url) ? new URL(reply.url) : undefined
    if (responded === undefined || responded.origin !== origin) {
      observations.push(failed(item, input.identity, "The response came from another origin"))
      continue
    }
    const observation = observe({
      plan,
      item,
      identity: input.identity,
      marker: input.marker,
      reply,
      baseline: !controls.has(item.operation),
      control: controls.get(item.operation),
    })
    if (!controls.has(item.operation))
      controls.set(item.operation, { status: reply.status, body_sha256: observation.body_sha256! })
    observations.push(observation)
  }

  const signals = observations.flatMap((entry) => {
    const signal = signalOf(entry)
    return signal === undefined ? [] : [signal]
  })
  return {
    plan: input.plan,
    format: plan.format,
    origin,
    identity: input.identity,
    endpoint,
    selected: chosen.length,
    truncated,
    marker_configured: input.marker !== undefined,
    cases: observations,
    signals,
    stats: {
      selected: chosen.length,
      executed: observations.filter((entry) => entry.outcome !== "error").length,
      no_change: observations.filter((entry) => entry.outcome === "no_change").length,
      changed: observations.filter((entry) => entry.outcome === "changed").length,
      schema_violation: observations.filter((entry) => entry.outcome === "schema_violation").length,
      server_error: observations.filter((entry) => entry.outcome === "server_error").length,
      data_leak: observations.filter((entry) => entry.outcome === "data_leak").length,
      authorization_difference: observations.filter((entry) => entry.outcome === "authorization_difference").length,
      errors: observations.filter((entry) => entry.outcome === "error").length,
      truncated,
      marker_configured: input.marker !== undefined,
    },
    limitations: [
      "A 2xx response alone is never a signal; schema, 5xx, marker and declared-authorization differences are required.",
      "Signals are observations for the validation phase; this tool does not write findings.",
      "Response bodies are hashed and not returned.",
      ...(truncated ? ["Only the first " + MAX_RUN_CASES + " executable cases were run."] : []),
    ],
  } satisfies RunResult
})

// ---------------------------------------------------------------------------------------------------------
// Stored actions
// ---------------------------------------------------------------------------------------------------------

function analysisFailure(message: string, recovery: string) {
  return new ForkCyberDiagnostics.Failure({
    category: "input",
    operation: "cyber_api_test",
    message,
    target_started: false,
    effects: "not_started",
    recovery,
  })
}

const loadPlan = Effect.fn(function* (store: Store, owner: string, id: string) {
  const artifact = yield* store.readArtifact(owner, id)
  if (artifact.bytes.byteLength > MAX_PLAN_BYTES)
    return yield* Effect.fail(
      analysisFailure(
        "Plan artifacts larger than 8 MiB are not read",
        "Select a plan produced by the openapi or graphql action.",
      ),
    )
  const plan = Option.getOrUndefined(decodePlan(artifact.bytes.toString("utf8")))
  if (plan === undefined)
    return yield* Effect.fail(
      analysisFailure(
        "The artifact is not a cyber_api_test plan",
        "Use the plan artifact id returned by the openapi or graphql action.",
      ),
    )
  return plan
})

const recordPlan = Effect.fn(function* (store: Store, actor: Actor, format: Plan["format"], plan: Plan) {
  const execution = crypto.randomUUID()
  yield* store.start({
    id: execution,
    owner: actor.owner,
    session: actor.session,
    agent: actor.agent,
    tool: "cyber_api_test",
    input: { action: format, artifact: plan.source.artifact },
    provenance: { operation_class: "analysis", network: "none" },
  })
  const artifacts = yield* store.finish(actor.owner, execution, "completed", plan)
  return { execution, artifact: artifacts[0]!.id }
})

export const runOpenApi = Effect.fn(function* (store: Store, actor: Actor, input: typeof OpenApiAction.Type) {
  const artifact = yield* store.readArtifact(actor.owner, input.artifact)
  const source = {
    artifact: input.artifact,
    sha256: artifact.sha256,
    bytes: artifact.bytes.byteLength,
  }
  const result = openapiPlan(artifact.bytes.toString("utf8"), source)
  if ("error" in result)
    return yield* Effect.fail(
      analysisFailure(
        result.error,
        "Select a captured OpenAPI 3.x JSON response body, not an HTML page or a Swagger 2.0 document.",
      ),
    )
  const record = yield* recordPlan(store, actor, "openapi", result.plan)
  return {
    action: input.action,
    format: "openapi" as const,
    plan: record.artifact,
    execution: record.execution,
    operations: result.plan.operations,
    cases: result.plan.cases.length,
    stats: result.plan.stats,
    limitations: result.plan.limitations,
    completion_evidence: [record.artifact],
  }
})

export const runGraphQL = Effect.fn(function* (store: Store, actor: Actor, input: typeof GraphqlAction.Type) {
  const artifact = yield* store.readArtifact(actor.owner, input.artifact)
  const source = {
    artifact: input.artifact,
    sha256: artifact.sha256,
    bytes: artifact.bytes.byteLength,
  }
  const result = graphqlPlan(artifact.bytes.toString("utf8"), source)
  if ("error" in result)
    return yield* Effect.fail(
      analysisFailure(result.error, "Select a captured GraphQL introspection response body with data.__schema."),
    )
  const record = yield* recordPlan(store, actor, "graphql", result.plan)
  return {
    action: input.action,
    format: "graphql" as const,
    plan: record.artifact,
    execution: record.execution,
    queries: result.plan.operations.filter((entry) => entry.kind === "query").length,
    mutations: result.plan.operations.filter((entry) => entry.kind === "mutation").length,
    cases: result.plan.cases.length,
    fields_without_authorization_metadata: result.plan.fields_without_authorization_metadata,
    operations: result.plan.operations,
    stats: result.plan.stats,
    limitations: result.plan.limitations,
    completion_evidence: [record.artifact],
  }
})

export const runCases = Effect.fn(function* (store: Store, actor: Actor, input: typeof CasesAction.Type) {
  const plan = yield* loadPlan(store, actor.owner, input.plan)
  return pagePlan(plan, input)
})

export const runPlan = Effect.fn(function* (
  store: Store,
  actor: Actor,
  input: typeof RunAction.Type,
  execute: Executor,
) {
  const plan = yield* loadPlan(store, actor.owner, input.plan)
  const execution = crypto.randomUUID()
  yield* store.start({
    id: execution,
    owner: actor.owner,
    session: actor.session,
    agent: actor.agent,
    tool: "cyber_api_test",
    input: {
      action: input.action,
      plan: input.plan,
      origin: input.origin,
      identity: input.identity,
      marker: input.marker === undefined ? undefined : "[redacted]",
      cases: input.cases ?? null,
      endpoint: input.endpoint ?? null,
    },
    provenance: {
      operation_class: "validation",
      network: "scoped",
      identity: input.identity,
      plan: input.plan,
      cases: input.cases?.length ?? null,
    },
  })
  const attempt = yield* executePlan(plan, input, execute).pipe(Effect.exit)
  if (Exit.isFailure(attempt)) {
    yield* store.finish(actor.owner, execution, "error", { message: String(attempt.cause) }).pipe(Effect.ignore)
    return yield* Effect.failCause(attempt.cause)
  }
  const artifacts = yield* store.finish(actor.owner, execution, "completed", attempt.value)
  return { ...attempt.value, execution, completion_evidence: [artifacts[0]!.id] }
})
