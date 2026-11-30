export * as ForkCyberObligations from "./obligations.js"

import { createHash } from "node:crypto"
import { Effect, Exit, Option, Schema } from "effect"
import { ForkCyberDiagnostics } from "./diagnostics.js"
import { ForkCyberPagination } from "./pagination.js"
import { ForkCyberRoles } from "./roles.js"
import { ForkCyberStore } from "./store.js"
import { ForkCyberSurfaceGraph } from "./surface-graph.js"

// The compiler only reads the graph. It never contacts a target, and every write it makes is a local plan,
// task or coverage projection. The rule pack is compiled in so a model cannot invent a rule that raises
// coverage on its own (docs/cyber/coverage-runtime.md 4.5).

const MethodValues = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"] as const
export const Method = Schema.Literals(MethodValues)
export type Method = typeof Method.Type

export const BodyKind = Schema.Literals(["json", "form", "multipart", "any"])
export type BodyKind = typeof BodyKind.Type

// "required" matches an explicitly authenticated asset and an unclassified one. Planning a test on an
// unclassified asset is safer than dropping it; "anonymous" matches only an explicit anonymous asset.
export const AuthModel = Schema.Literals(["required", "anonymous", "any"])
export type AuthModel = typeof AuthModel.Type

const Sink = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(32), Schema.isPattern(/^[a-z][a-z0-9_]*$/))
const RuleID = Schema.String.check(
  Schema.isMinLength(1),
  Schema.isMaxLength(120),
  Schema.isPattern(/^[a-z][a-z0-9-]*$/),
)
const ClassName = Schema.String.check(
  Schema.isMinLength(1),
  Schema.isMaxLength(64),
  Schema.isPattern(/^[a-z][a-z0-9_]*$/),
)

export const RuleWhen = Schema.Struct({
  asset: Schema.Array(ForkCyberSurfaceGraph.AssetKind).check(Schema.isMinLength(1), Schema.isMaxLength(16)),
  method: Schema.optional(Schema.Array(Method).check(Schema.isMinLength(1), Schema.isMaxLength(8))),
  body: Schema.optional(BodyKind),
  auth: Schema.optional(AuthModel),
  sink: Schema.optional(Schema.Array(Sink).check(Schema.isMinLength(1), Schema.isMaxLength(16))),
})
export type RuleWhen = typeof RuleWhen.Type

export const Requirement = Schema.Struct({
  class: ClassName,
  oracle: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(64), Schema.isPattern(/^[a-z][a-z0-9_]*$/)),
  risk: ForkCyberSurfaceGraph.Risk,
})
export type Requirement = typeof Requirement.Type

export const Rule = Schema.Struct({
  id: RuleID,
  title: Schema.optional(Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(200))),
  when: RuleWhen,
  require: Schema.Array(Requirement).check(Schema.isMinLength(1), Schema.isMaxLength(16)),
})
export type Rule = typeof Rule.Type

export const RulePack = Schema.Struct({
  id: RuleID,
  version: Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(1)),
  rules: Schema.Array(Rule).check(Schema.isMinLength(1), Schema.isMaxLength(64)),
})
export type RulePack = typeof RulePack.Type

// One rule per class in the web/API default pack. Oracle names follow section 4.6; risk classes follow the
// toolset. R2 classes are planned here but only an R2-ceiling role may claim them, and the enclosing
// decision layer still requires assessment mode, an engagement declaration and operator approval.
export const defaultRulePack = {
  id: "web-api",
  version: 1,
  rules: [
    {
      id: "web-authz-object-v1",
      title: "Object authorization (BOLA/IDOR)",
      when: { asset: ["route", "operation"], auth: "required" },
      require: [{ class: "authz_object", oracle: "cross_identity_diff", risk: "R1" }],
    },
    {
      id: "web-authz-function-v1",
      title: "Function authorization (BFLA)",
      when: { asset: ["route", "operation"], auth: "required" },
      require: [{ class: "authz_function", oracle: "role_diff", risk: "R1" }],
    },
    {
      id: "web-mass-assignment-v1",
      title: "Mass assignment",
      when: {
        asset: ["route", "operation"],
        method: ["POST", "PUT", "PATCH"],
        body: "any",
        auth: "required",
      },
      require: [{ class: "mass_assignment", oracle: "field_effect_diff", risk: "R1" }],
    },
    {
      id: "web-injection-v1",
      title: "Injection at a classified sink",
      when: {
        asset: ["route", "operation"],
        sink: ["sql", "nosql", "ldap", "shell", "command", "template", "expression", "xml", "deserialize"],
      },
      require: [{ class: "injection", oracle: "sink_specific", risk: "R2" }],
    },
    {
      id: "web-xss-v1",
      title: "Cross-site scripting",
      when: {
        asset: ["route", "operation"],
        sink: ["html", "dom", "template", "response_body"],
      },
      require: [{ class: "xss", oracle: "rendered_product", risk: "R2" }],
    },
    {
      id: "web-ssrf-v1",
      title: "Server-side request forgery",
      when: {
        asset: ["route", "operation"],
        sink: ["http", "url_fetch", "network", "webhook", "callback"],
      },
      require: [{ class: "ssrf", oracle: "callback_token", risk: "R2" }],
    },
    {
      id: "web-path-traversal-v1",
      title: "Path traversal",
      when: {
        asset: ["route", "operation"],
        sink: ["file", "filesystem", "path", "object_store"],
      },
      require: [{ class: "path_traversal", oracle: "marker_file", risk: "R2" }],
    },
    {
      id: "web-open-redirect-v1",
      title: "Open redirect",
      when: { asset: ["route", "operation"], sink: ["redirect", "location", "return_url"] },
      require: [{ class: "open_redirect", oracle: "canary_destination", risk: "R1" }],
    },
    {
      id: "web-business-logic-v1",
      title: "Business logic invariant",
      when: {
        asset: ["route", "operation"],
        method: ["POST", "PUT", "PATCH", "DELETE"],
        auth: "required",
      },
      require: [{ class: "business_logic", oracle: "invariant_sequence", risk: "R1" }],
    },
  ],
} satisfies RulePack

export type PackSummary = {
  id: string
  version: number
  rules: number
  hash: string
}

type Asset = ForkCyberSurfaceGraph.Asset
type SurfaceInput = ForkCyberSurfaceGraph.SurfaceInput
type Risk = ForkCyberSurfaceGraph.Risk
type ObligationState = ForkCyberSurfaceGraph.ObligationState
type Phase = ForkCyberRoles.Phase
type AuthPath = "required" | "anonymous" | "unknown"

export type CompileSource = {
  assets: ReadonlyArray<Asset>
  inputs: ReadonlyArray<SurfaceInput>
}

export type CompileOptions = {
  pack?: RulePack
  classes?: ReadonlyArray<string>
}

export type PlannedObligation = {
  id: string
  asset: string
  input: string | null
  class: string
  oracle: string
  risk: Risk
  priority: number
  equivalence_key: string
  rule_id: string
  phase: Phase
  hypothesis: string
  covered_inputs: ReadonlyArray<string>
}

export type EquivalenceGroup = {
  equivalence_key: string
  asset: string
  class: string
  handler: string
  sink: string | null
  auth: AuthPath
  ownership: string | null
  inputs: ReadonlyArray<string>
}

export type CompileStats = {
  assets: number
  inputs: number
  rules: number
  obligations: number
  groups: number
  covered_inputs: number
  equivalence_savings: number
}

export type CompilePlan = {
  pack: PackSummary
  obligations: ReadonlyArray<PlannedObligation>
  groups: ReadonlyArray<EquivalenceGroup>
  stats: CompileStats
  limitations: ReadonlyArray<string>
}

const riskWeight: Record<Risk, number> = { R0: 1, R1: 2, R2: 3, R3: 4 }
const riskOrder: Record<Risk, number> = { R0: 0, R1: 1, R2: 2, R3: 3 }

const phaseByClass: Record<string, Phase> = {
  authz_object: "cyber-exploit-web",
  authz_function: "cyber-exploit-web",
  mass_assignment: "cyber-exploit-web",
  injection: "cyber-exploit-web",
  xss: "cyber-exploit-web",
  ssrf: "cyber-exploit-web",
  path_traversal: "cyber-exploit-web",
  open_redirect: "cyber-exploit-web",
  business_logic: "cyber-exploit-web",
}

// Which phase may claim an obligation. Unknown classes stay on the web lane because this pack is web/API.
export function phaseFor(classification: string): Phase {
  return phaseByClass[classification] ?? "cyber-exploit-web"
}

// The phase ceiling from roles.ts. The primary has no phase limit; "none" denies everything; a worker is
// limited to its phase's risk. The enclosing decision layer separately enforces the mode and approval.
export function withinCeiling(agent: string, risk: Risk) {
  const limit = ForkCyberRoles.ceiling(agent)
  if (limit === undefined) return true
  if (limit === "none") return false
  return riskOrder[risk] <= riskOrder[limit]
}

const compare = (left: string, right: string) => (left < right ? -1 : left > right ? 1 : 0)

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

// Sorted keys make the pack hash independent of object construction order and stable across processes.
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`
  if (isRecord(value)) {
    const entries = Object.entries(value)
      .filter(([, entry]) => entry !== undefined)
      .sort(([left], [right]) => compare(left, right))
    return `{${entries.map(([key, entry]) => `${JSON.stringify(key)}:${canonical(entry)}`).join(",")}}`
  }
  return JSON.stringify(value) ?? "null"
}

export function packSummary(pack: RulePack): PackSummary {
  return {
    id: pack.id,
    version: pack.version,
    rules: pack.rules.length,
    hash: createHash("sha256").update(canonical(pack)).digest("hex"),
  }
}

function methodOf(locator: string): Method | null {
  const first = locator.trim().split(/\s+/)[0]?.toUpperCase() ?? ""
  return MethodValues.find((method) => method === first) ?? null
}

function handlerOf(locator: string) {
  const parts = locator.trim().split(/\s+/)
  const rest = parts.slice(methodOf(locator) ? 1 : 0).join(" ")
  return rest.length > 0 ? rest : locator
}

const BodyLocations = new Set(["body", "json", "form", "multipart", "payload", "request_body", "file"])
const requiredAuth = new Set([
  "required",
  "authenticated",
  "auth",
  "session",
  "user",
  "bearer",
  "cookie",
  "token",
  "private",
])
const anonymousAuth = new Set(["anonymous", "public", "none", "optional", "unauthenticated", "false", "no"])

function isBodyInput(input: SurfaceInput) {
  return BodyLocations.has(input.location.trim().toLowerCase())
}

function bodyKindOf(input: SurfaceInput): Exclude<BodyKind, "any"> | null {
  if (!isBodyInput(input)) return null
  const type = input.type?.trim().toLowerCase() ?? ""
  if (type.includes("json") || type === "object" || type === "record") return "json"
  if (type.includes("multipart")) return "multipart"
  if (type.includes("form") || type.includes("urlencoded")) return "form"
  return null
}

function normalizeAuth(value: string | null): AuthPath {
  if (!value) return "unknown"
  const text = value.trim().toLowerCase()
  if (requiredAuth.has(text)) return "required"
  if (anonymousAuth.has(text)) return "anonymous"
  return "unknown"
}

// The input's own classification wins; an unclassified input inherits the asset-level view so equivalent
// inputs are not split into two groups just because one row omitted the same authentication.
function effectiveAuth(input: SurfaceInput, assetAuth: AuthPath): AuthPath {
  const own = normalizeAuth(input.auth)
  return own === "unknown" ? assetAuth : own
}

function assetAuth(inputs: ReadonlyArray<SurfaceInput>): AuthPath {
  const values = inputs.map((input) => normalizeAuth(input.auth))
  if (values.includes("required")) return "required"
  if (values.includes("anonymous")) return "anonymous"
  return "unknown"
}

function sinkTokens(value: string | null) {
  if (!value) return []
  return value
    .trim()
    .toLowerCase()
    .split(/[^a-z0-9_]+/)
    .filter((token) => token.length > 0)
}

// "sql:orders" matches sql; "object_store" matches object_store and does not match object. The token list
// is deliberately conservative: an unclassified sink produces no sink obligation rather than a guess.
function matchesSink(value: string | null, token: string) {
  if (!value) return false
  const sink = value.trim().toLowerCase()
  if (sinkTokens(sink).includes(token)) return true
  return [":", ".", "/", "-", "_"].some((separator) => sink.startsWith(`${token}${separator}`))
}

function matchesAnySink(value: string | null, tokens: ReadonlyArray<string>) {
  return tokens.some((token) => matchesSink(value, token))
}

function applies(rule: Rule, asset: Asset, inputs: ReadonlyArray<SurfaceInput>, method: Method | null, auth: AuthPath) {
  if (!rule.when.asset.includes(asset.kind)) return false
  if (rule.when.method && (!method || !rule.when.method.includes(method))) return false
  if (rule.when.auth === "required" && auth === "anonymous") return false
  if (rule.when.auth === "anonymous" && auth !== "anonymous") return false
  if (rule.when.body === "any" && !inputs.some(isBodyInput)) return false
  if (rule.when.body && rule.when.body !== "any" && !inputs.some((input) => bodyKindOf(input) === rule.when.body))
    return false
  const sinks = rule.when.sink
  if (sinks && !inputs.some((input) => matchesAnySink(input.sink, sinks))) return false
  return true
}

type Selection = {
  sink: string | null
  auth: AuthPath
  ownership: string | null
  inputs: ReadonlyArray<SurfaceInput>
}

function groupByAuth(
  inputs: ReadonlyArray<SurfaceInput>,
  assetAuthValue: AuthPath,
  sink: string,
  ownershipOf: (input: SurfaceInput) => string | null,
): ReadonlyArray<Selection> {
  const grouped = Map.groupBy(
    inputs,
    (input) => `${ownershipOf(input) ?? ""}\u0000${effectiveAuth(input, assetAuthValue)}`,
  )
  return [...grouped.values()].map((members) => ({
    sink,
    auth: effectiveAuth(members[0]!, assetAuthValue),
    ownership: ownershipOf(members[0]!),
    inputs: members,
  }))
}

// Applicability before volume. A rule that names a sink is only planned when a classified input reaches
// it, and every input that shares the handler, sink token and authorization path collapses into one
// obligation. authz_object groups by ownership and falls back to asset level; authz_function and
// business_logic are asset-level; mass_assignment is body-level.
function select(
  requirement: Requirement,
  rule: Rule,
  asset: Asset,
  inputs: ReadonlyArray<SurfaceInput>,
  auth: AuthPath,
): ReadonlyArray<Selection> {
  if (requirement.class === "authz_object") {
    const owned = inputs.filter((input) => typeof input.ownership === "string" && input.ownership.trim().length > 0)
    if (owned.length === 0) return [{ sink: "object", auth, ownership: null, inputs: [] }]
    return groupByAuth(owned, auth, "object", (input) => input.ownership?.trim() || null)
  }
  if (requirement.class === "mass_assignment") {
    const body = inputs.filter(isBodyInput)
    if (body.length === 0) return []
    return groupByAuth(body, auth, "body", () => null)
  }
  if (requirement.class === "authz_function" || requirement.class === "business_logic")
    return [{ sink: null, auth, ownership: null, inputs: [] }]
  const sinks = rule.when.sink
  if (!sinks || sinks.length === 0) return [{ sink: null, auth, ownership: null, inputs: [] }]
  const matched = inputs.flatMap((input) => {
    const token = sinks.find((candidate) => matchesSink(input.sink, candidate))
    return token ? [{ input, token }] : []
  })
  if (matched.length === 0) return []
  const grouped = Map.groupBy(matched, (item) => `${item.token}\u0000${effectiveAuth(item.input, auth)}`)
  return [...grouped.values()].map((members) => ({
    sink: members[0]!.token,
    auth: effectiveAuth(members[0]!.input, auth),
    ownership: null,
    inputs: members.map((member) => member.input),
  }))
}

function equivalenceKey(asset: Asset, sink: string | null, auth: AuthPath, ownership: string | null) {
  const base = `${asset.id}|${handlerOf(asset.locator)}|${sink ?? "none"}|${auth}`
  return ownership ? `${base}|${ownership}` : base
}

function obligationID(rule: Rule, asset: Asset, classification: string, key: string) {
  const hash = createHash("sha256").update(`${rule.id}\n${asset.id}\n${classification}\n${key}`).digest("hex")
  return `ob-${classification}-${hash.slice(0, 16)}`
}

// Section 4.5 priority: exposure x impact x reachability x novelty / cost. The factors are deliberately
// simple and inspectable; ordering is more important than a precise score.
function priorityOf(asset: Asset, auth: AuthPath, risk: Risk, method: Method | null, reachable: boolean) {
  const exposure = auth === "anonymous" ? 1.25 : 1
  const stateChange = method === "POST" || method === "PUT" || method === "PATCH" || method === "DELETE" ? 1.15 : 1
  const reach = reachable ? 1.2 : 1
  const novelty = asset.confidence === "confirmed" ? 1.15 : asset.confidence === "likely" ? 1.05 : 1
  return Math.round(riskWeight[risk] * exposure * stateChange * reach * novelty * 100) / 100
}

export function compile(source: CompileSource, options: CompileOptions = {}): CompilePlan {
  const pack = options.pack ?? defaultRulePack
  const classes = options.classes && options.classes.length > 0 ? new Set(options.classes) : null
  const assets = [...source.assets].sort((left, right) => compare(left.id, right.id))
  const inputs = [...source.inputs].sort((left, right) => compare(left.id, right.id))
  const byAsset = Map.groupBy(inputs, (input) => input.asset)
  const obligations = new Map<string, PlannedObligation>()
  const groups = new Map<string, EquivalenceGroup>()

  for (const asset of assets) {
    const assetInputs = byAsset.get(asset.id) ?? []
    const method = methodOf(asset.locator)
    const auth = assetAuth(assetInputs)
    for (const rule of pack.rules) {
      if (!applies(rule, asset, assetInputs, method, auth)) continue
      for (const requirement of rule.require) {
        if (classes && !classes.has(requirement.class)) continue
        for (const selection of select(requirement, rule, asset, assetInputs, auth)) {
          const key = equivalenceKey(asset, selection.sink, selection.auth, selection.ownership)
          const id = obligationID(rule, asset, requirement.class, key)
          if (obligations.has(id)) continue
          const representative = selection.inputs[0] ?? null
          const covered = selection.inputs.slice(1).map((input) => input.id)
          const target = representative ? `${representative.location} ${representative.name}` : "the asset"
          const hypothesis =
            `${requirement.class} may be possible on ${asset.locator} through ${target}; confirm with ${requirement.oracle}`.slice(
              0,
              2000,
            )
          obligations.set(id, {
            id,
            asset: asset.id,
            input: representative?.id ?? null,
            class: requirement.class,
            oracle: requirement.oracle,
            risk: requirement.risk,
            priority: priorityOf(
              asset,
              selection.auth,
              requirement.risk,
              method,
              selection.inputs.length > 0 || selection.sink !== null,
            ),
            equivalence_key: key,
            rule_id: rule.id,
            phase: phaseFor(requirement.class),
            hypothesis,
            covered_inputs: covered,
          })
          const groupKey = `${asset.id}\u0000${requirement.class}\u0000${key}`
          if (!groups.has(groupKey))
            groups.set(groupKey, {
              equivalence_key: key,
              asset: asset.id,
              class: requirement.class,
              handler: handlerOf(asset.locator),
              sink: selection.sink,
              auth: selection.auth,
              ownership: selection.ownership,
              inputs: selection.inputs.map((input) => input.id),
            })
        }
      }
    }
  }

  const planned = [...obligations.values()].sort(
    (left, right) =>
      right.priority - left.priority ||
      compare(left.asset, right.asset) ||
      compare(left.class, right.class) ||
      compare(left.id, right.id),
  )
  const plannedGroups = [...groups.values()].sort(
    (left, right) =>
      compare(left.asset, right.asset) ||
      compare(left.class, right.class) ||
      compare(left.equivalence_key, right.equivalence_key),
  )
  const covered = new Set(plannedGroups.flatMap((group) => group.inputs))
  const savings = plannedGroups.reduce((total, group) => total + Math.max(0, group.inputs.length - 1), 0)
  const httpAssets = assets.filter((asset) => asset.kind === "route" || asset.kind === "operation")
  const withoutInputs = httpAssets.filter((asset) => (byAsset.get(asset.id) ?? []).length === 0)
  const withoutMethod = httpAssets.filter((asset) => methodOf(asset.locator) === null)
  const unknownSink = inputs.filter((input) => input.sink === null)
  const unknownAuth = inputs.filter((input) => input.auth === null)
  const untypedBody = inputs.filter((input) => isBodyInput(input) && bodyKindOf(input) === null)
  const outside = assets.filter((asset) => asset.kind !== "route" && asset.kind !== "operation")
  const limitations = [
    ...(withoutInputs.length > 0
      ? [`${withoutInputs.length} HTTP assets have no recorded inputs; only asset-level classes can apply to them.`]
      : []),
    ...(withoutMethod.length > 0
      ? [`${withoutMethod.length} HTTP assets have no method in their locator; method-scoped rules cannot apply.`]
      : []),
    ...(unknownSink.length > 0
      ? [`${unknownSink.length} inputs have no recorded sink; sink-scoped classes are not planned for them.`]
      : []),
    ...(unknownAuth.length > 0
      ? [`${unknownAuth.length} inputs have no recorded auth model; they are treated as potentially authenticated.`]
      : []),
    ...(untypedBody.length > 0
      ? [`${untypedBody.length} body inputs have no content type; only body rules with kind any apply.`]
      : []),
    ...(outside.length > 0
      ? [`${outside.length} graph assets are not HTTP routes or operations and are outside the web/API pack.`]
      : []),
  ]

  return {
    pack: packSummary(pack),
    obligations: planned,
    groups: plannedGroups,
    stats: {
      assets: assets.length,
      inputs: inputs.length,
      rules: pack.rules.length,
      obligations: planned.length,
      groups: plannedGroups.length,
      covered_inputs: covered.size,
      equivalence_savings: savings,
    },
    limitations,
  }
}

const text = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(2000), Schema.isPattern(/\S/))
const offset = Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(0)))
const obligationIDInput = Schema.String.check(
  Schema.isMinLength(1),
  Schema.isMaxLength(200),
  Schema.isPattern(/^[A-Za-z0-9._:-]+$/),
)

export const Action = Schema.Union([
  Schema.Struct({
    action: Schema.Literal("compile"),
    dry_run: Schema.optional(Schema.Boolean),
    classes: Schema.optional(Schema.Array(ClassName).check(Schema.isMaxLength(16))),
  }),
  Schema.Struct({
    action: Schema.Literal("list"),
    offset,
    state: Schema.optional(ForkCyberSurfaceGraph.ObligationState),
    class: Schema.optional(ClassName),
    asset: Schema.optional(Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(200))),
  }),
  Schema.Struct({ action: Schema.Literal("get"), id: obligationIDInput }),
  Schema.Struct({
    action: Schema.Literal("claim"),
    id: obligationIDInput,
    revision: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(1))),
  }),
  Schema.Struct({
    action: Schema.Literal("complete"),
    id: obligationIDInput,
    outcome: ForkCyberSurfaceGraph.Outcome,
    rationale: text,
    evidence: Schema.Array(Schema.String).check(Schema.isMinLength(1), Schema.isMaxLength(32)),
  }),
  Schema.Struct({ action: Schema.Literal("block"), id: obligationIDInput, reason: text }),
  Schema.Struct({ action: Schema.Literal("gaps"), offset }),
])
export type Action = typeof Action.Type

type CompileInput = Extract<Action, { action: "compile" }>
type ListInput = Extract<Action, { action: "list" }>
type GetInput = Extract<Action, { action: "get" }>
type ClaimInput = Extract<Action, { action: "claim" }>
type CompleteInput = Extract<Action, { action: "complete" }>
type BlockInput = Extract<Action, { action: "block" }>
type GapsInput = Extract<Action, { action: "gaps" }>

type Store = Effect.Success<ReturnType<typeof ForkCyberStore.open>>
type Actor = { owner: string; session: string; agent: string }

const testedStates: ReadonlySet<ObligationState> = new Set(["observed", "supported", "refuted"])
const terminalStates: ReadonlySet<ObligationState> = new Set([
  "supported",
  "refuted",
  "observed",
  "inconclusive",
  "blocked",
  "not_applicable",
])
// Blocked work is retained by compile but still unknown, so it stays visible as orphaned when its rule
// or input disappears. Only an outcome or an explicit exclusion closes a row for gap reporting.
const closedStates: ReadonlySet<ObligationState> = new Set([
  "supported",
  "refuted",
  "observed",
  "inconclusive",
  "not_applicable",
])

const cellKey = (asset: string, classification: string) => `${asset}\u0000${classification}`

// coordination.get returns the task row with extra projections, but its inferred type only names the
// projections. This schema reads the durable fields the compiler needs and rejects a malformed row.
const TaskProjection = Schema.Struct({
  asset: Schema.String,
  procedure: Schema.String,
  phase: Schema.String,
  revision: Schema.Number,
  status: Schema.String,
  session: Schema.NullOr(Schema.String),
  agent: Schema.NullOr(Schema.String),
  outcome: Schema.NullOr(Schema.String),
  evidence: Schema.Array(Schema.Struct({ artifact: Schema.String })),
})
type TaskProjection = typeof TaskProjection.Type

function comparePriority(left: ForkCyberSurfaceGraph.Obligation, right: ForkCyberSurfaceGraph.Obligation) {
  return (
    right.priority - left.priority ||
    compare(left.asset, right.asset) ||
    compare(left.class, right.class) ||
    compare(left.id, right.id)
  )
}

function reasonFor(states: ReadonlySet<ObligationState> | undefined) {
  if (states?.has("blocked"))
    return {
      reason: "Blocked work remains for this cell",
      blocker: "blocked",
      next_action: "Resolve the blocker, then retry or recompile the obligation.",
    }
  return {
    reason: "Applicable work is compiled but not started",
    blocker: null,
    next_action: "Claim the obligation task and record completed output evidence.",
  }
}

const requireObligation = Effect.fn(function* (store: Store, owner: string, id: string) {
  const rows = yield* store.surfaceGraph.listObligations(owner)
  const found = rows.find((row) => row.id === id)
  if (!found) return yield* Effect.fail(new Error(`Obligation ${id} was not found in this engagement`))
  return found
})

const readTask = Effect.fn(function* (store: Store, owner: string, key: string) {
  const task = yield* Effect.option(store.coordination.get(owner, key))
  if (Option.isNone(task)) return Option.none<TaskProjection>()
  const decoded = Schema.decodeUnknownOption(TaskProjection)(task.value)
  if (Option.isNone(decoded)) return yield* Effect.fail(new Error(`Task ${key} in this engagement could not be read`))
  return decoded
})

export const planAction = Effect.fn(function* (store: Store, actor: Actor, input: CompileInput) {
  const assets = yield* store.surfaceGraph.listAssets(actor.owner)
  const inputs = yield* store.surfaceGraph.listInputs(actor.owner)
  const plan = compile({ assets, inputs }, { classes: input.classes })
  return {
    dry_run: true,
    pack: plan.pack,
    scanned: { assets: assets.length, inputs: inputs.length },
    planned: plan.obligations.length,
    stats: plan.stats,
    preview: ForkCyberPagination.page(plan.obligations, 0),
    limitations: plan.limitations,
  }
})

export const compileAction = Effect.fn(function* (store: Store, actor: Actor, input: CompileInput) {
  if (actor.agent === "cyber-report")
    return yield* Effect.fail(new Error("The reporting agent can only read obligations"))
  const graph = store.surfaceGraph
  const coordination = store.coordination
  const owner = actor.owner
  const assets = yield* graph.listAssets(owner)
  const inputs = yield* graph.listInputs(owner)
  const plan = compile({ assets, inputs }, { classes: input.classes })

  const before = yield* graph.listObligations(owner)
  const beforeByID = new Map(before.map((row) => [row.id, row]))
  const counts = { created: 0, updated: 0, unchanged: 0, retained: 0 }
  for (const planned of plan.obligations) {
    const previous = beforeByID.get(planned.id)
    const stored = yield* graph.upsertObligation({
      owner,
      id: planned.id,
      asset: planned.asset,
      input: planned.input,
      class: planned.class,
      oracle: planned.oracle,
      risk: planned.risk,
      priority: planned.priority,
      equivalence_key: planned.equivalence_key,
      rule_id: planned.rule_id,
      state: "derived",
    })
    if (!previous) counts.created += 1
    else if (terminalStates.has(previous.state) || previous.state === "claimed" || previous.state === "running")
      counts.retained += 1
    else if (
      stored.input === planned.input &&
      stored.oracle === planned.oracle &&
      stored.risk === planned.risk &&
      stored.priority === planned.priority &&
      stored.equivalence_key === planned.equivalence_key
    )
      counts.unchanged += 1
    else counts.updated += 1
  }

  const taskConflicts: { obligation: string; task: string; reason: string }[] = []
  let tasksCreated = 0
  for (const planned of plan.obligations) {
    const key = ForkCyberSurfaceGraph.taskKey(planned.id)
    const existing = yield* readTask(store, owner, key)
    if (Option.isSome(existing)) {
      const task = existing.value
      if (task.asset !== planned.asset || task.procedure !== planned.class || task.phase !== planned.phase)
        taskConflicts.push({
          obligation: planned.id,
          task: key,
          reason: "The existing task describes a different asset, procedure or phase",
        })
      else if (task.status !== "pending" && task.status !== "active" && task.status !== "blocked")
        taskConflicts.push({
          obligation: planned.id,
          task: key,
          reason: `The task is ${task.status} but the obligation is not terminal`,
        })
      continue
    }
    const created = yield* Effect.exit(
      coordination.run(actor, {
        action: "create",
        key,
        asset: planned.asset,
        procedure: planned.class,
        phase: planned.phase,
        hypothesis: planned.hypothesis,
      }),
    )
    if (Exit.isSuccess(created)) {
      tasksCreated += 1
      continue
    }
    // A concurrent compile may have created the same task between the read and the insert.
    const after = yield* readTask(store, owner, key)
    if (Option.isNone(after))
      taskConflicts.push({
        obligation: planned.id,
        task: key,
        reason: String(created.cause),
      })
  }

  const stored = yield* graph.listObligations(owner)
  const statesByCell = new Map<string, Set<ObligationState>>()
  for (const row of stored) {
    const key = cellKey(row.asset, row.class)
    const states = statesByCell.get(key) ?? new Set<ObligationState>()
    states.add(row.state)
    statesByCell.set(key, states)
  }
  const knownReasons = new Set((yield* graph.unknowns(owner)).map((row) => cellKey(row.asset, row.class)))
  const compiled = yield* graph.coverage(owner)
  for (const gap of compiled.gaps) {
    if (knownReasons.has(cellKey(gap.asset, gap.class))) continue
    yield* graph.upsertUnknown({
      owner,
      asset: gap.asset,
      class: gap.class,
      ...reasonFor(statesByCell.get(cellKey(gap.asset, gap.class))),
    })
  }
  const coverage = yield* graph.coverage(owner)

  return {
    dry_run: false,
    pack: plan.pack,
    scanned: { assets: assets.length, inputs: inputs.length },
    planned: plan.obligations.length,
    ...counts,
    tasks_created: tasksCreated,
    task_conflicts: taskConflicts,
    stats: plan.stats,
    preview: ForkCyberPagination.page(plan.obligations, 0),
    coverage: { assets: coverage.assets, classes: coverage.classes, gaps: coverage.gaps },
    limitations: plan.limitations,
  }
})

export const listAction = Effect.fn(function* (store: Store, actor: Actor, input: ListInput) {
  const rows = (yield* store.surfaceGraph.listObligations(actor.owner))
    .filter((row) => (input.state === undefined ? true : row.state === input.state))
    .filter((row) => (input.class === undefined ? true : row.class === input.class))
    .filter((row) => (input.asset === undefined ? true : row.asset === input.asset))
    .sort(comparePriority)
  return {
    pack: packSummary(defaultRulePack),
    total: rows.length,
    ...ForkCyberPagination.page(rows, input.offset ?? 0),
  }
})

export const getAction = Effect.fn(function* (store: Store, actor: Actor, input: GetInput) {
  const obligation = yield* requireObligation(store, actor.owner, input.id)
  const task = yield* readTask(store, actor.owner, obligation.task)
  const rule = defaultRulePack.rules.find((candidate) => candidate.id === obligation.rule_id) ?? null
  const coverage = yield* store.surfaceGraph.coverage(actor.owner)
  const cell = coverage.cells.find((row) => row.asset === obligation.asset && row.class === obligation.class) ?? null
  return {
    pack: packSummary(defaultRulePack),
    obligation,
    task: Option.isSome(task) ? task.value : null,
    rule,
    cell,
  }
})

export const gapsAction = Effect.fn(function* (store: Store, actor: Actor, input: GapsInput) {
  const graph = store.surfaceGraph
  const owner = actor.owner
  const assets = yield* graph.listAssets(owner)
  const inputs = yield* graph.listInputs(owner)
  const plan = compile({ assets, inputs })
  const rows = yield* graph.listObligations(owner)
  const storedIDs = new Set(rows.map((row) => row.id))
  const plannedIDs = new Set(plan.obligations.map((row) => row.id))
  const work = rows
    .filter((row) => !testedStates.has(row.state) && row.state !== "not_applicable")
    .sort(comparePriority)
  const page = ForkCyberPagination.page(work, input.offset ?? 0)
  const taskless: string[] = []
  for (const row of page.items) {
    const task = yield* readTask(store, owner, row.task)
    if (Option.isNone(task)) taskless.push(row.id)
  }
  const uncompiled = plan.obligations.filter((row) => !storedIDs.has(row.id))
  const orphaned = rows.filter((row) => !plannedIDs.has(row.id) && !closedStates.has(row.state))
  const stale = rows.filter((row) => !defaultRulePack.rules.some((rule) => rule.id === row.rule_id))
  return {
    pack: plan.pack,
    coverage: yield* graph.coverage(owner),
    work: { ...page, total: work.length, taskless },
    uncompiled: { count: uncompiled.length, preview: uncompiled.slice(0, 25) },
    orphaned: { count: orphaned.length, preview: orphaned.slice(0, 25) },
    stale: { count: stale.length, preview: stale.slice(0, 25) },
    limitations: plan.limitations,
  }
})

export const claimAction = Effect.fn(function* (store: Store, actor: Actor, input: ClaimInput) {
  if (actor.agent === "cyber-report")
    return yield* Effect.fail(new Error("The reporting agent can only read obligations"))
  const obligation = yield* requireObligation(store, actor.owner, input.id)
  if (!withinCeiling(actor.agent, obligation.risk))
    return yield* Effect.fail(
      new ForkCyberDiagnostics.Failure({
        category: "capability",
        operation: "cyber_obligations.claim",
        message: `Role ${actor.agent} cannot claim ${obligation.risk} work`,
        target_started: false,
        effects: "not_started",
        recovery: "Delegate the obligation to a role whose ceiling covers its risk class.",
        details: { obligation: obligation.id, risk: obligation.risk, registered_agent: actor.agent },
      }),
    )
  if (obligation.state !== "derived" && obligation.state !== "planned")
    return yield* Effect.fail(
      new ForkCyberDiagnostics.Failure({
        category: "claim",
        operation: "cyber_obligations.claim",
        message: `Obligation ${input.id} is ${obligation.state}, not pending`,
        target_started: false,
        effects: "not_started",
        recovery:
          "Read the obligation and its task. Terminal or blocked work is not replayed; compile again only for new work.",
        details: { obligation: input.id, state: obligation.state },
      }),
    )
  const task = yield* readTask(store, actor.owner, obligation.task)
  if (Option.isNone(task))
    return yield* Effect.fail(
      new ForkCyberDiagnostics.Failure({
        category: "claim",
        operation: "cyber_obligations.claim",
        message: `Obligation ${input.id} has no coordination task ${obligation.task}`,
        target_started: false,
        effects: "not_started",
        recovery: "Run cyber_obligations with action compile so the deterministic task exists, then claim it.",
        details: { obligation: input.id, task: obligation.task },
      }),
    )
  const taskRow = task.value
  // The task key is the lock, but its procedure and phase must still describe this obligation. A task
  // created by another flow with the same key cannot silently become a claim for different work.
  if (taskRow.procedure !== obligation.class || taskRow.phase !== phaseFor(obligation.class))
    return yield* Effect.fail(
      new ForkCyberDiagnostics.Failure({
        category: "claim",
        operation: "cyber_obligations.claim",
        message: `Task ${obligation.task} does not describe ${obligation.class}`,
        target_started: false,
        effects: "not_started",
        recovery:
          "Recompile the obligation so its deterministic task is recreated with the matching procedure and phase.",
        details: {
          obligation: input.id,
          task: obligation.task,
          task_procedure: taskRow.procedure,
          task_phase: taskRow.phase,
          expected_procedure: obligation.class,
          expected_phase: phaseFor(obligation.class),
        },
      }),
    )
  const alreadyClaimed =
    taskRow.status === "active" && taskRow.session === actor.session && taskRow.agent === actor.agent
  if (!alreadyClaimed) {
    if (taskRow.status !== "pending")
      return yield* Effect.fail(
        new ForkCyberDiagnostics.Failure({
          category: "claim",
          operation: "cyber_obligations.claim",
          message: `Task ${obligation.task} is ${taskRow.status}`,
          target_started: false,
          effects: "not_started",
          recovery: "Read the task and its revision. Completed or blocked tasks cannot be claimed again.",
          details: { obligation: input.id, task: obligation.task, status: taskRow.status },
        }),
      )
    yield* store.coordination.run(actor, {
      action: "claim",
      key: obligation.task,
      revision: input.revision ?? taskRow.revision,
    })
  }
  // The obligation claim lost a race. Leave the coordination task free for the winner instead of
  // holding an active claim that cannot be completed.
  const releaseClaim = Effect.gen(function* () {
    const current = yield* readTask(store, actor.owner, obligation.task)
    if (Option.isSome(current) && current.value.status === "active")
      yield* store.coordination
        .run(actor, { action: "release", key: obligation.task, revision: current.value.revision })
        .pipe(Effect.ignore)
  })
  const claimed = yield* store.surfaceGraph.claimObligation({ ...actor, id: input.id }).pipe(
    Effect.catchIf(
      () => true,
      (error) =>
        Effect.gen(function* () {
          if (!alreadyClaimed) yield* releaseClaim
          return yield* Effect.fail(error)
        }),
    ),
  )
  const after = yield* readTask(store, actor.owner, obligation.task)
  return { obligation: claimed, task: Option.isSome(after) ? after.value : null }
})

export const completeAction = Effect.fn(function* (store: Store, actor: Actor, input: CompleteInput) {
  if (actor.agent === "cyber-report")
    return yield* Effect.fail(new Error("The reporting agent can only read obligations"))
  const obligation = yield* requireObligation(store, actor.owner, input.id)
  if (obligation.state !== "claimed" || obligation.session !== actor.session || obligation.agent !== actor.agent)
    return yield* Effect.fail(
      new ForkCyberDiagnostics.Failure({
        category: "evidence",
        operation: "cyber_obligations.complete",
        message: `Obligation ${input.id} is not claimed by this session and agent`,
        target_started: false,
        effects: "not_started",
        recovery: "Claim the obligation first; completion records the claimant's evidence.",
        details: { obligation: input.id, state: obligation.state },
      }),
    )
  const task = yield* readTask(store, actor.owner, obligation.task)
  if (Option.isNone(task))
    return yield* Effect.fail(
      new ForkCyberDiagnostics.Failure({
        category: "evidence",
        operation: "cyber_obligations.complete",
        message: `Obligation ${input.id} has no coordination task ${obligation.task}`,
        target_started: false,
        effects: "not_started",
        recovery: "Recompile the obligation and claim it before completing work.",
        details: { obligation: input.id, task: obligation.task },
      }),
    )
  const taskRow = task.value
  if (taskRow.status !== "completed")
    return yield* Effect.fail(
      new ForkCyberDiagnostics.Failure({
        category: "evidence",
        operation: "cyber_obligations.complete",
        message: `Task ${obligation.task} is ${taskRow.status}, not completed`,
        target_started: false,
        effects: "not_started",
        recovery: "Complete the task through cyber_tasks with an outcome and its completed output evidence first.",
        details: { obligation: input.id, task: obligation.task, status: taskRow.status },
      }),
    )
  if (taskRow.outcome !== input.outcome)
    return yield* Effect.fail(
      new ForkCyberDiagnostics.Failure({
        category: "evidence",
        operation: "cyber_obligations.complete",
        message: `Task outcome ${taskRow.outcome ?? "missing"} does not match ${input.outcome}`,
        target_started: false,
        effects: "not_started",
        recovery:
          "Use the outcome recorded on the completed task. Coverage is the task's oracle result, not a new verdict.",
        details: { obligation: input.id, task: obligation.task, task_outcome: taskRow.outcome ?? "missing" },
      }),
    )
  const accepted = new Set(taskRow.evidence.map((row) => row.artifact))
  const rejected = input.evidence.filter((artifact) => !accepted.has(artifact))
  if (rejected.length > 0)
    return yield* Effect.fail(
      new ForkCyberDiagnostics.Failure({
        category: "evidence",
        operation: "cyber_obligations.complete",
        message: "Completion requires completed output evidence accepted by this task",
        target_started: false,
        effects: "not_started",
        recovery: "Reference artifact ids from the task's completion_evidence. Auxiliary artifacts stay separate.",
        details: { obligation: input.id, rejected, accepted: [...accepted] },
      }),
    )
  const completed = yield* store.surfaceGraph.completeObligation({
    ...actor,
    id: input.id,
    outcome: input.outcome,
    rationale: input.rationale,
    evidence: input.evidence,
  })
  const coverage = yield* store.surfaceGraph.coverage(actor.owner)
  const cell = coverage.cells.find((row) => row.asset === completed.asset && row.class === completed.class) ?? null
  if (cell && cell.gap === 0) yield* store.surfaceGraph.clearUnknown(actor.owner, completed.asset, completed.class)
  return { obligation: completed, cell }
})

export const blockAction = Effect.fn(function* (store: Store, actor: Actor, input: BlockInput) {
  if (actor.agent === "cyber-report")
    return yield* Effect.fail(new Error("The reporting agent can only read obligations"))
  const obligation = yield* requireObligation(store, actor.owner, input.id)
  const canBlock =
    (obligation.state === "derived" ||
      obligation.state === "planned" ||
      obligation.state === "claimed" ||
      obligation.state === "running") &&
    ((obligation.session === actor.session && obligation.agent === actor.agent) || actor.session === actor.owner)
  if (!canBlock)
    return yield* Effect.fail(
      new ForkCyberDiagnostics.Failure({
        category: "claim",
        operation: "cyber_obligations.block",
        message: "Only the claimant or the top-level primary can block this obligation",
        target_started: false,
        effects: "not_started",
        recovery: "Read the obligation and block it from its owning session, or let the primary close abandoned work.",
        details: { obligation: input.id, state: obligation.state },
      }),
    )
  const task = yield* readTask(store, actor.owner, obligation.task)
  let taskBlocked = false
  if (Option.isSome(task) && (task.value.status === "pending" || task.value.status === "active")) {
    if (task.value.status === "pending")
      yield* store.coordination.run(actor, {
        action: "claim",
        key: obligation.task,
        revision: task.value.revision,
      })
    const current = yield* readTask(store, actor.owner, obligation.task)
    if (Option.isSome(current) && current.value.status === "active") {
      yield* store.coordination.run(actor, {
        action: "block",
        key: obligation.task,
        revision: current.value.revision,
        reason: input.reason,
      })
      taskBlocked = true
    }
  }
  const blocked = yield* store.surfaceGraph.blockObligation({ ...actor, id: input.id, reason: input.reason })
  yield* store.surfaceGraph.upsertUnknown({
    owner: actor.owner,
    asset: blocked.asset,
    class: blocked.class,
    reason: input.reason,
    blocker: "blocked",
    next_action: "Resolve the blocker, then retry or recompile the obligation.",
  })
  return { obligation: blocked, task_blocked: taskBlocked }
})

export const run = Effect.fn(function* (store: Store, actor: Actor, input: typeof Action.Type) {
  if (!ForkCyberRoles.allowed(actor.agent, "cyber_obligations"))
    return yield* Effect.fail(new Error(`Phase ${actor.agent} cannot execute cyber_obligations`))
  if (actor.agent === "cyber-report" && input.action !== "list" && input.action !== "get" && input.action !== "gaps")
    return yield* Effect.fail(new Error("The reporting agent can only read obligations"))
  if (input.action === "compile")
    return yield* input.dry_run ? planAction(store, actor, input) : compileAction(store, actor, input)
  if (input.action === "list") return yield* listAction(store, actor, input)
  if (input.action === "get") return yield* getAction(store, actor, input)
  if (input.action === "gaps") return yield* gapsAction(store, actor, input)
  if (input.action === "claim") return yield* claimAction(store, actor, input)
  if (input.action === "complete") return yield* completeAction(store, actor, input)
  return yield* blockAction(store, actor, input)
})
