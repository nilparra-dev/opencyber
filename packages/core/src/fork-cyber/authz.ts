export * as ForkCyberAuthz from "./authz.js"

import { createHash } from "node:crypto"
import { Effect, Schema } from "effect"
import { ForkCyberDiagnostics } from "./diagnostics.js"
import { ForkCyberHttpSequence } from "./http-sequence.js"
import { ForkCyberRedaction } from "./redaction.js"
import { ForkCyberWebSession } from "./web-session.js"

// The matrix compares three identities on one endpoint and object. Only the higher and lower identities need a
// leased jar; the anonymous control uses a fresh empty lease, so a restored cookie cannot make it authenticated.
const maximumEndpoints = 8
const maximumObjects = 8
const maximumCells = 64
const maximumBodyBytes = 1024 * 1024
const deniedStatuses = new Set([401, 403, 404])

export const ProbeRole = Schema.Literals(["higher", "lower", "anonymous"])
export type ProbeRole = typeof ProbeRole.Type
export const IdentityRole = Schema.Literals(["higher", "lower"])
export type IdentityRole = typeof IdentityRole.Type
export const Access = Schema.Literals(["allowed", "denied"])
export type Access = typeof Access.Type
export const Class = Schema.Literals(["bola", "bfla"])
export type Class = typeof Class.Type
export const Risk = Schema.Literals(["R1", "R2"])
export type Risk = typeof Risk.Type

const EndpointID = Schema.String.check(
  Schema.isMinLength(1),
  Schema.isMaxLength(32),
  Schema.isPattern(/^[a-z][a-z0-9-]{0,31}$/),
)
// An object identifier becomes one URL segment or one query value. It never contains a slash, a brace or a
// percent escape, and it cannot be a dot segment.
const ObjectID = Schema.String.check(
  Schema.isMinLength(1),
  Schema.isMaxLength(128),
  Schema.isPattern(/^[A-Za-z0-9][A-Za-z0-9._@:-]{0,127}$/),
)
const Path = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(8192))
const Marker = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(256))
const Body = Schema.String.check(
  Schema.isMaxLength(maximumBodyBytes, {
    toJsonSchema: () => ({ description: "Declared request body, at most 1 MiB when UTF-8 encoded." }),
  }),
)

export const Identity = Schema.Struct({
  role: IdentityRole,
  label: ForkCyberWebSession.Label,
})
export type Identity = typeof Identity.Type

const AccessMatrix = Schema.Struct({
  higher: Schema.Literal("allowed"),
  lower: Access,
  anonymous: Schema.Literal("denied"),
})
export type AccessMatrix = typeof AccessMatrix.Type

export const Endpoint = Schema.Struct({
  id: EndpointID,
  class: Class,
  method: ForkCyberHttpSequence.Method,
  path: Path,
  objects: Schema.optional(Schema.Array(ObjectID).check(Schema.isMaxLength(maximumObjects))),
  marker: Schema.optional(Marker),
  access: AccessMatrix,
  body: Schema.optional(Body),
  timeout_ms: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isBetween({ minimum: 1, maximum: 120000 }))),
}).check(
  Schema.makeFilter(
    (value) => value.path.startsWith("/") || "Use a path relative to the matrix origin, starting with /",
  ),
  Schema.makeFilter(
    (value) =>
      (!value.path.startsWith("//") && !value.path.includes("\\") && !value.path.includes("#")) ||
      "Use one relative path without a fragment, a double slash or a backslash",
  ),
  Schema.makeFilter(
    (value) =>
      !value.path.replaceAll("{{object}}", "").includes("{{") ||
      "Only the {{object}} placeholder is supported in an endpoint path",
  ),
  Schema.makeFilter(
    (value) =>
      value.class !== "bola" ||
      ((value.objects?.length ?? 0) > 0 && value.path.includes("{{object}}")) ||
      "A BOLA endpoint needs at least one object identifier and {{object}} in its path",
  ),
  Schema.makeFilter(
    (value) =>
      (value.objects?.length ?? 0) === 0 ||
      value.path.includes("{{object}}") ||
      "Object identifiers need {{object}} in the endpoint path",
  ),
  Schema.makeFilter(
    (value) =>
      value.body === undefined ||
      (value.method !== "GET" && value.method !== "HEAD") ||
      "A GET or HEAD cell cannot carry a body",
  ),
)
export type Endpoint = typeof Endpoint.Type

function bareOrigin(value: string) {
  if (!URL.canParse(value)) return "Use a bare HTTP(S) origin, for example https://app.example.test"
  const url = new URL(value)
  if (url.protocol !== "http:" && url.protocol !== "https:") return "The matrix origin must use HTTP or HTTPS"
  if (url.origin !== value) return "Use a bare origin without credentials, a path, a query or a fragment"
  return true
}

export const Matrix = Schema.Struct({
  origin: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(2048)),
  identities: Schema.Array(Identity).check(Schema.isMinLength(1), Schema.isMaxLength(2)),
  endpoints: Schema.Array(Endpoint).check(Schema.isMinLength(1), Schema.isMaxLength(maximumEndpoints)),
}).check(
  Schema.makeFilter((value) => bareOrigin(value.origin)),
  Schema.makeFilter(
    (value) =>
      new Set(value.identities.map((identity) => identity.label)).size === value.identities.length ||
      "Identity labels must be unique",
  ),
  Schema.makeFilter(
    (value) =>
      new Set(value.identities.map((identity) => identity.role)).size === value.identities.length ||
      "Each identity role appears at most once",
  ),
  Schema.makeFilter(
    (value) =>
      !value.identities.some((identity) => identity.label === "anonymous") ||
      "The label anonymous is reserved for the empty control session",
  ),
  Schema.makeFilter(
    (value) =>
      new Set(value.endpoints.map((endpoint) => endpoint.id)).size === value.endpoints.length ||
      "Endpoint ids must be unique",
  ),
  Schema.makeFilter(
    (value) =>
      value.endpoints.every((endpoint) => new Set(endpoint.objects ?? []).size === (endpoint.objects?.length ?? 0)) ||
      "Object identifiers must be unique within one endpoint",
  ),
  Schema.makeFilter(
    (value) =>
      value.endpoints.reduce((total, endpoint) => total + ((endpoint.objects?.length ?? 0) || 1), 0) <= maximumCells ||
      `A matrix has at most ${maximumCells} cells`,
  ),
)
export type Matrix = typeof Matrix.Type

// Read methods are R1. Everything else can change state, so the cell is R2 and this tool refuses to send it.
export function riskOf(method: ForkCyberHttpSequence.Method): Risk {
  return method === "GET" || method === "HEAD" || method === "OPTIONS" ? "R1" : "R2"
}

export type ValidationRoute = {
  tool: "cyber_web_test"
  action: "validate"
  risk: "R2"
  approval: "required"
  reason: string
}

export type PlannedProbe = {
  role: ProbeRole
  label: string | null
}

export type PlannedCell = {
  id: string
  endpoint: string
  class: Class
  method: ForkCyberHttpSequence.Method
  path: string
  object: string | null
  risk: Risk
  state: "ready" | "refused" | "missing_identity"
  expected: AccessMatrix
  marker: string | null
  body_sha256: string | null
  missing_roles: ReadonlyArray<IdentityRole>
  probes: ReadonlyArray<PlannedProbe>
  validation: ValidationRoute | null
}

export type PlannedEndpoint = {
  id: string
  class: Class
  method: ForkCyberHttpSequence.Method
  path: string
  risk: Risk
  expected: AccessMatrix
  marker: string | null
  objects: ReadonlyArray<string>
  body_sha256: string | null
  cells: ReadonlyArray<string>
}

export type PlanStats = {
  endpoints: number
  objects: number
  cells: number
  ready: number
  refused: number
  missing_identity: number
}

export type Plan = {
  format: "opencyber-authz-plan-v1"
  plan_id: string
  origin: string
  identities: ReadonlyArray<{ role: IdentityRole; label: string }>
  missing_roles: ReadonlyArray<IdentityRole>
  endpoints: ReadonlyArray<PlannedEndpoint>
  cells: ReadonlyArray<PlannedCell>
  stats: PlanStats
  limitations: ReadonlyArray<string>
}

export type SessionRequest = {
  role: ProbeRole
  label: string
}

export type Session = (request: SessionRequest) => Effect.Effect<ForkCyberWebSession.Lease, Error>

export type RunInput = {
  matrix: Matrix
  cell: string
  session: Session
  execute: ForkCyberHttpSequence.Executor
}

export type AccessState = "granted" | "denied" | "inconclusive"

export type ProbeResult = {
  role: ProbeRole
  label: string
  lease: ForkCyberWebSession.Description | null
  status: number | null
  body_sha256: string | null
  bytes: number | null
  marker_present: boolean | null
  access: AccessState
  outcome: "passed" | "assertion_failed" | "error" | "skipped"
  evidence: string | null
  error: string | null
}

export type FindingCandidate = {
  class: Class
  cwe: "CWE-639" | "CWE-285"
  severity: "high"
  confidence: number
  dedupe_key: string
  title: string
  evidence: ReadonlyArray<string>
  remediation: string
}

export type CellState = "assessed" | "refused" | "missing_identity" | "inconclusive"
export type CellVerdict =
  | "bola"
  | "bfla"
  | "healthy"
  | "refused"
  | "missing_identity"
  | "inconclusive"
  | "control_unhealthy"
  | "anonymous_access"

export type CellResult = {
  format: "opencyber-authz-cell-v1"
  plan_id: string
  cell: PlannedCell
  state: CellState
  verdict: CellVerdict
  finding: FindingCandidate | null
  probes: ReadonlyArray<ProbeResult>
  statuses: { higher: number | null; lower: number | null; anonymous: number | null }
  body_sha256: { higher: string | null; lower: string | null; anonymous: string | null }
  evidence: ReadonlyArray<string>
  reason: string
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

// Sorted keys keep a plan id stable when the same matrix arrives in another property order.
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`
  if (isRecord(value))
    return `{${Object.entries(value)
      .filter(([, entry]) => entry !== undefined)
      .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
      .map(([key, entry]) => `${JSON.stringify(key)}:${canonical(entry)}`)
      .join(",")}}`
  return JSON.stringify(value) ?? "null"
}

function digest(value: string) {
  return createHash("sha256").update(value, "utf8").digest("hex")
}

const roleOrder: Record<IdentityRole, number> = { higher: 0, lower: 1 }

function sortIdentities(identities: ReadonlyArray<Identity>) {
  return [...identities].sort((left, right) => roleOrder[left.role] - roleOrder[right.role])
}

function cellID(endpoint: string, object: string | null) {
  const suffix = object === null ? "function" : digest(object).slice(0, 10)
  return `cell-${endpoint}-${suffix}`
}

export function planID(matrix: Matrix) {
  return `authz-${createHash("sha256")
    .update(
      canonical({
        origin: matrix.origin,
        identities: sortIdentities(matrix.identities),
        endpoints: [...matrix.endpoints]
          .sort((left, right) => (left.id < right.id ? -1 : left.id > right.id ? 1 : 0))
          .map((endpoint) => ({
            ...endpoint,
            objects: [...(endpoint.objects ?? [])].sort(),
          })),
      }),
    )
    .digest("hex")
    .slice(0, 16)}`
}

function validationRoute(endpoint: Endpoint): ValidationRoute {
  return {
    tool: "cyber_web_test",
    action: "validate",
    risk: "R2",
    approval: "required",
    reason: `${endpoint.method} can change state. Route this cell through the existing R2 validation path, which needs an engagement declaration and operator approval. The current validator pack has no authorization class.`,
  }
}

export function plan(matrix: Matrix): Plan {
  const identities = sortIdentities(matrix.identities)
  const missing = (["higher", "lower"] as const).filter(
    (role) => !identities.some((identity) => identity.role === role),
  )
  const labels = new Map(identities.map((identity) => [identity.role, identity.label]))
  const planned = matrix.endpoints.map((endpoint) => {
    const risk = riskOf(endpoint.method)
    const objects = endpoint.objects && endpoint.objects.length > 0 ? endpoint.objects : [null]
    const cells = objects.map((object) => {
      const state = risk === "R2" ? "refused" : missing.length > 0 ? "missing_identity" : "ready"
      return {
        id: cellID(endpoint.id, object),
        endpoint: endpoint.id,
        class: endpoint.class,
        method: endpoint.method,
        path: endpoint.path,
        object,
        risk,
        state,
        expected: endpoint.access,
        marker: endpoint.marker ?? null,
        body_sha256: endpoint.body === undefined ? null : digest(endpoint.body),
        missing_roles: missing,
        probes: [
          { role: "higher", label: labels.get("higher") ?? null },
          { role: "lower", label: labels.get("lower") ?? null },
          { role: "anonymous", label: "anonymous" },
        ],
        validation: risk === "R2" ? validationRoute(endpoint) : null,
      } satisfies PlannedCell
    })
    return {
      endpoint: {
        id: endpoint.id,
        class: endpoint.class,
        method: endpoint.method,
        path: endpoint.path,
        risk,
        expected: endpoint.access,
        marker: endpoint.marker ?? null,
        objects: endpoint.objects ?? [],
        body_sha256: endpoint.body === undefined ? null : digest(endpoint.body),
        cells: cells.map((cell) => cell.id),
      } satisfies PlannedEndpoint,
      cells,
    }
  })
  const cells = planned.flatMap((item) => item.cells)
  const refused = cells.filter((cell) => cell.state === "refused").length
  const missingIdentity = cells.filter((cell) => cell.state === "missing_identity").length
  const withoutMarker = planned.filter((item) => item.endpoint.marker === null).length
  return {
    format: "opencyber-authz-plan-v1",
    plan_id: planID(matrix),
    origin: matrix.origin,
    identities: identities.map((identity) => ({ role: identity.role, label: identity.label })),
    missing_roles: missing,
    endpoints: planned.map((item) => item.endpoint),
    cells,
    stats: {
      endpoints: matrix.endpoints.length,
      objects: planned.reduce((total, item) => total + item.endpoint.objects.length, 0),
      cells: cells.length,
      ready: cells.filter((cell) => cell.state === "ready").length,
      refused,
      missing_identity: missingIdentity,
    },
    limitations: [
      ...(refused > 0
        ? [
            `${refused} cells use a state-changing method and are refused as R2. Run them through cyber_web_test.validate with operator approval.`,
          ]
        : []),
      ...(missingIdentity > 0
        ? [
            `${missingIdentity} cells cannot run because the matrix does not declare the ${missing.join(" and ")} identity.`,
          ]
        : []),
      ...(withoutMarker > 0
        ? [`${withoutMarker} endpoints declare no protected-data marker, so a 2xx response alone counts as access.`]
        : []),
      "The matrix asserts the declared policy. It does not discover the application's real authorization model.",
      "The anonymous control uses a fresh empty web session. Only the higher and lower labels use stored jars.",
    ],
  }
}

// The body can carry a token or a fixture value, so the archived input keeps only its digest.
export function redactMatrix(matrix: Matrix) {
  return {
    origin: matrix.origin,
    identities: matrix.identities,
    endpoints: matrix.endpoints.map((endpoint) => ({
      ...endpoint,
      ...(endpoint.body === undefined ? {} : { body: "[REDACTED]", body_sha256: digest(endpoint.body) }),
    })),
  }
}

function fillObject(path: string, object: string | null) {
  return object === null ? path : path.replaceAll("{{object}}", encodeURIComponent(object))
}

function accessOf(
  status: number | null,
  outcome: ProbeResult["outcome"],
  marker: boolean | null,
  hasMarker: boolean,
): AccessState {
  if (outcome !== "passed" || status === null) return "inconclusive"
  const success = status >= 200 && status < 300
  if (hasMarker) {
    if (success && marker === true) return "granted"
    if (deniedStatuses.has(status) && marker !== true) return "denied"
    return "inconclusive"
  }
  if (success) return "granted"
  if (deniedStatuses.has(status)) return "denied"
  return "inconclusive"
}

type ProbeOutcome = {
  probe: ProbeResult
  secrets: ReadonlyArray<string>
}

const probe = Effect.fn("ForkCyberAuthz.probe")(function* (
  input: RunInput,
  endpoint: Endpoint,
  path: string,
  planned: PlannedProbe,
) {
  const label = planned.label ?? "anonymous"
  const opened = yield* input.session({ role: planned.role, label }).pipe(Effect.result)
  if (opened._tag === "Failure") {
    return {
      probe: {
        role: planned.role,
        label,
        lease: null,
        status: null,
        body_sha256: null,
        bytes: null,
        marker_present: null,
        access: "inconclusive",
        outcome: "error",
        evidence: null,
        error: ForkCyberRedaction.text(String(opened.failure)).slice(0, 2000),
      },
      secrets: [],
    } satisfies ProbeOutcome
  }
  const lease = opened.success
  return yield* Effect.gen(function* () {
    const seen: { reply: { body_sha256: string; bytes: number; marker_present: boolean | null } | null } = {
      reply: null,
    }
    const execute: ForkCyberHttpSequence.Executor = (request) =>
      input.execute(request).pipe(
        Effect.tap((reply) =>
          Effect.sync(() => {
            seen.reply = {
              body_sha256: digest(reply.body),
              bytes: Buffer.byteLength(reply.body, "utf8"),
              marker_present: endpoint.marker === undefined ? null : reply.body.includes(endpoint.marker),
            }
          }),
        ),
      )
    const attempt = yield* ForkCyberHttpSequence.run(lease, execute, {
      steps: [
        {
          name: "authz-cell",
          url: path,
          method: endpoint.method,
          ...(endpoint.body === undefined ? {} : { body: endpoint.body }),
          ...(endpoint.timeout_ms === undefined ? {} : { timeout_ms: endpoint.timeout_ms }),
        },
      ],
    }).pipe(Effect.result)
    const secrets = lease.secrets()
    if (attempt._tag === "Failure") {
      return {
        probe: {
          role: planned.role,
          label,
          lease: lease.describe(),
          status: null,
          body_sha256: null,
          bytes: null,
          marker_present: null,
          access: "inconclusive",
          outcome: "error",
          evidence: null,
          error: ForkCyberRedaction.text(ForkCyberWebSession.redact(String(attempt.failure), secrets)).slice(0, 2000),
        },
        secrets,
      } satisfies ProbeOutcome
    }
    const step = attempt.success.steps[0]!
    const marker = seen.reply?.marker_present ?? null
    return {
      probe: {
        role: planned.role,
        label,
        lease: lease.describe(),
        status: step.status,
        body_sha256: seen.reply?.body_sha256 ?? null,
        bytes: seen.reply?.bytes ?? null,
        marker_present: marker,
        access: accessOf(step.status, step.outcome, marker, endpoint.marker !== undefined),
        outcome: step.outcome,
        evidence: step.evidence,
        error: step.error === null ? null : ForkCyberWebSession.redact(step.error, secrets).slice(0, 2000),
      },
      secrets,
    } satisfies ProbeOutcome
  }).pipe(Effect.ensuring(lease.release().pipe(Effect.ignore)))
})

function resultOf(
  planned: Plan,
  cell: PlannedCell,
  state: CellState,
  verdict: CellVerdict,
  finding: FindingCandidate | null,
  probes: ReadonlyArray<ProbeResult>,
  reason: string,
): CellResult {
  const status = (role: ProbeRole) => probes.find((probe) => probe.role === role)?.status ?? null
  const hash = (role: ProbeRole) => probes.find((probe) => probe.role === role)?.body_sha256 ?? null
  return {
    format: "opencyber-authz-cell-v1",
    plan_id: planned.plan_id,
    cell,
    state,
    verdict,
    finding,
    probes,
    statuses: { higher: status("higher"), lower: status("lower"), anonymous: status("anonymous") },
    body_sha256: { higher: hash("higher"), lower: hash("lower"), anonymous: hash("anonymous") },
    evidence: [...new Set(probes.flatMap((probe) => (probe.evidence === null ? [] : [probe.evidence])))],
    reason,
  }
}

function candidate(
  cell: PlannedCell,
  planned: Plan,
  higher: ProbeResult,
  lower: ProbeResult,
  anonymous: ProbeResult,
): FindingCandidate {
  const bola = cell.class === "bola"
  const target = `${cell.method} ${cell.path.replaceAll("{{object}}", cell.object ?? "{{object}}")}`
  const evidence = [higher.evidence, lower.evidence, anonymous.evidence].filter((item): item is string => item !== null)
  return {
    class: cell.class,
    cwe: bola ? "CWE-639" : "CWE-285",
    severity: "high",
    confidence: cell.marker === null ? 0.6 : 0.9,
    dedupe_key: `authz:${planned.plan_id}:${cell.id}`,
    title: (bola ? `Object authorization bypass on ${target}` : `Function authorization bypass on ${target}`).slice(
      0,
      200,
    ),
    evidence,
    remediation: bola
      ? "Authorize the requested object against the authenticated subject before returning it. Do not rely on an unguessable identifier."
      : "Check the role or permission for the operation before running it. Do not rely on a hidden route or a client-side check.",
  }
}

export const run = Effect.fn("ForkCyberAuthz.run")(function* (input: RunInput) {
  const planned = plan(input.matrix)
  const cell = planned.cells.find((candidate) => candidate.id === input.cell)
  if (cell === undefined)
    return yield* Effect.fail(
      new ForkCyberDiagnostics.Failure({
        category: "input",
        operation: "cyber_authz",
        message: `Matrix cell ${input.cell} was not found in this plan`,
        target_started: false,
        effects: "not_started",
        recovery: "Read the plan and use one of its cell ids. The matrix and the plan id must stay unchanged.",
      }),
    )
  if (cell.state === "refused")
    return resultOf(
      planned,
      cell,
      "refused",
      "refused",
      null,
      [],
      `The cell is R2 and was not sent. ${cell.validation?.reason ?? ""}`.trim(),
    )
  if (cell.state === "missing_identity")
    return resultOf(
      planned,
      cell,
      "missing_identity",
      "missing_identity",
      null,
      [],
      `Declare the ${cell.missing_roles.join(" and ")} identity before running this cell. No request was sent.`,
    )

  const endpoint = input.matrix.endpoints.find((candidate) => candidate.id === cell.endpoint)!
  const path = fillObject(endpoint.path, cell.object)
  const outcomes: ProbeOutcome[] = []
  for (const plannedProbe of cell.probes) {
    outcomes.push(yield* probe(input, endpoint, path, plannedProbe))
  }
  const secrets = outcomes.flatMap((outcome) => outcome.secrets)
  // One probe can echo a value that belongs to another identity. Redact every probe with the union of all
  // lease secrets, not only the lease that produced the error.
  const probes = outcomes.map((outcome) => ({
    ...outcome.probe,
    error:
      outcome.probe.error === null ? null : ForkCyberWebSession.redact(outcome.probe.error, secrets).slice(0, 2000),
  }))
  const higher = probes.find((probe) => probe.role === "higher")!
  const lower = probes.find((probe) => probe.role === "lower")!
  const anonymous = probes.find((probe) => probe.role === "anonymous")!
  const reason = (text: string) => ForkCyberRedaction.text(ForkCyberWebSession.redact(text, secrets)).slice(0, 2000)

  const incomplete = probes.find((probe) => probe.outcome !== "passed")
  if (incomplete !== undefined)
    return resultOf(
      planned,
      cell,
      "inconclusive",
      "inconclusive",
      null,
      probes,
      reason(`The ${incomplete.role} probe did not complete: ${incomplete.error ?? "no response"}`),
    )
  if (higher.access !== "granted")
    return resultOf(
      planned,
      cell,
      "inconclusive",
      "control_unhealthy",
      null,
      probes,
      reason(
        `The higher identity did not receive the protected resource (status ${higher.status}). The cell has no healthy control.`,
      ),
    )
  if (anonymous.access === "granted")
    return resultOf(
      planned,
      cell,
      "inconclusive",
      "anonymous_access",
      null,
      probes,
      reason(
        `The anonymous control received the protected resource (status ${anonymous.status}), so the lower identity's access is not attributable to authorization.`,
      ),
    )
  if (cell.expected.lower === "denied") {
    if (lower.access === "granted") {
      const finding = candidate(cell, planned, higher, lower, anonymous)
      return resultOf(
        planned,
        cell,
        "assessed",
        cell.class,
        finding,
        probes,
        reason(
          `The lower identity received the protected marker with status ${lower.status} where the matrix denies it. The higher identity was allowed (status ${higher.status}) and the anonymous control was not granted (status ${anonymous.status}).`,
        ),
      )
    }
    if (lower.access === "denied")
      return resultOf(
        planned,
        cell,
        "assessed",
        "healthy",
        null,
        probes,
        reason(
          `The lower identity was denied (status ${lower.status}) and the higher identity was allowed (status ${higher.status}). The anonymous control was not granted (status ${anonymous.status}).`,
        ),
      )
    return resultOf(
      planned,
      cell,
      "inconclusive",
      "inconclusive",
      null,
      probes,
      reason(
        `The lower identity returned status ${lower.status}, which the matrix cannot classify as access or denial.`,
      ),
    )
  }
  if (lower.access === "granted")
    return resultOf(
      planned,
      cell,
      "assessed",
      "healthy",
      null,
      probes,
      reason(
        `The lower identity was allowed as declared (status ${lower.status}) and the higher identity was allowed (status ${higher.status}).`,
      ),
    )
  return resultOf(
    planned,
    cell,
    "inconclusive",
    "inconclusive",
    null,
    probes,
    reason(
      `The lower identity was ${lower.access} (status ${lower.status}) where the matrix says it should be allowed.`,
    ),
  )
})
