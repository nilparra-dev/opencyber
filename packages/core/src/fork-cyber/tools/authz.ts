export * as ForkCyberAuthzTools from "./authz.js"

import { Effect, Option, Schema } from "effect"
import path from "node:path"
import { ForkCyberAuthz } from "../authz.js"
import { ForkCyberCredentials } from "../credentials.js"
import { ForkCyberDiagnostics } from "../diagnostics.js"
import { ForkCyberHttp } from "../http.js"
import { ForkCyberHttpSequence } from "../http-sequence.js"
import { ForkCyberScope } from "../scope.js"
import { ForkCyberWebSession } from "../web-session.js"
import { ForkCyberToolRuntime } from "./runtime.js"

const Plan = Schema.Struct({
  action: Schema.Literal("plan"),
  matrix: ForkCyberAuthz.Matrix,
})
const Run = Schema.Struct({
  action: Schema.Literal("run"),
  matrix: ForkCyberAuthz.Matrix,
  cell: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(64)),
})
const List = Schema.Struct({
  action: Schema.Literal("list"),
  offset: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(0))),
})
export const Action = Schema.Union([Plan, Run, List])
export type Action = typeof Action.Type

const PlanSummary = Schema.Struct({
  format: Schema.Literal("opencyber-authz-plan-v1"),
  plan_id: Schema.String,
  origin: Schema.String,
  stats: Schema.Struct({
    endpoints: Schema.Number,
    objects: Schema.Number,
    cells: Schema.Number,
    ready: Schema.Number,
    refused: Schema.Number,
    missing_identity: Schema.Number,
  }),
})
const CellSummary = Schema.Struct({
  format: Schema.Literal("opencyber-authz-cell-v1"),
  plan_id: Schema.String,
  cell: Schema.Struct({
    id: Schema.String,
    endpoint: Schema.String,
    object: Schema.NullOr(Schema.String),
  }),
  verdict: Schema.String,
  statuses: Schema.Struct({
    higher: Schema.NullOr(Schema.Number),
    lower: Schema.NullOr(Schema.Number),
    anonymous: Schema.NullOr(Schema.Number),
  }),
  body_sha256: Schema.Struct({
    higher: Schema.NullOr(Schema.String),
    lower: Schema.NullOr(Schema.String),
    anonymous: Schema.NullOr(Schema.String),
  }),
})

const decodePlan = Schema.decodeUnknownOption(Schema.fromJsonString(PlanSummary))
const decodeCell = Schema.decodeUnknownOption(Schema.fromJsonString(CellSummary))

// The anonymous control is a real lease with a provider that never stores or restores state. It shares the
// cipher, origin checks and injection path with the declared identities, but it cannot carry a cookie or header.
const anonymousSessions: ForkCyberWebSession.Provider = {
  read: () => Effect.succeed(undefined),
  write: () => Effect.void,
}

function rejection(category: "capability" | "scope" | "input", message: string, recovery: string) {
  return new ForkCyberDiagnostics.Failure({
    category,
    operation: "cyber_authz",
    message,
    target_started: false,
    effects: "not_started",
    recovery,
  })
}

const listRecords = Effect.fn(function* (store: ForkCyberHttp.Store, owner: string, offset: number) {
  const page = yield* store.executionsPage(owner, { tool: "cyber_authz", offset })
  const items: Array<Record<string, unknown>> = []
  for (const execution of page.items) {
    const evidence = execution.completion_evidence[0]
    if (evidence === undefined) continue
    const artifact = yield* store.readArtifact(owner, evidence)
    const text = artifact.bytes.toString("utf8")
    const planned = Option.getOrUndefined(decodePlan(text))
    if (planned !== undefined) {
      items.push({
        kind: "plan",
        execution: execution.id,
        started_at: execution.started_at,
        finished_at: execution.finished_at,
        plan_id: planned.plan_id,
        origin: planned.origin,
        stats: planned.stats,
      })
      continue
    }
    const cell = Option.getOrUndefined(decodeCell(text))
    if (cell !== undefined)
      items.push({
        kind: "cell",
        execution: execution.id,
        started_at: execution.started_at,
        finished_at: execution.finished_at,
        plan_id: cell.plan_id,
        cell: cell.cell,
        verdict: cell.verdict,
        statuses: cell.statuses,
        body_sha256: cell.body_sha256,
      })
  }
  return {
    event: "cyber_authz.list",
    offset: page.offset,
    limit: page.limit,
    has_more: page.has_more,
    next_offset: page.next_offset,
    count: items.length,
    items,
  }
})

const executor =
  (
    store: ForkCyberHttp.Store,
    owner: string,
    assessment: ForkCyberHttp.Assessment,
    identityHeaders: ReadonlySet<string>,
  ): ForkCyberHttpSequence.Executor =>
  (request) =>
    Effect.gen(function* () {
      const record = {
        ...request,
        headers: Object.fromEntries(
          Object.entries(request.headers).filter(([name]) => !identityHeaders.has(name.toLowerCase())),
        ),
      }
      const hops = yield* ForkCyberHttp.run(store, () => Effect.succeed({ ...assessment, record }), {
        url: request.url,
        method: request.method,
        headers: request.headers,
        ...(request.body === undefined ? {} : { body: request.body }),
        timeout_ms: request.timeout_ms,
        redirects: 0,
      })
      const hop = hops[0]
      if (hop === undefined) return yield* Effect.fail(new Error("The HTTP executor returned no response"))
      const body = yield* store.readArtifact(owner, hop.capture.response_body)
      return {
        url: hop.capture.url,
        status: hop.capture.status,
        headers: hop.capture.headers,
        body: body.bytes.toString("utf8"),
        evidence: hop.output,
      }
    })

export const register = Effect.fnUntraced(function* (runtime: ForkCyberToolRuntime.Runtime) {
  const engagement = runtime.engagement
  const global = runtime.global
  const httpAssessment = runtime.httpAssessment
  const permission = runtime.permission
  const store = runtime.store
  const topLevel = runtime.topLevel

  yield* runtime.context.tool.transform((editor) => {
    editor.add({
      name: "cyber_authz",
      options: { codemode: false },
      input: Action,
      description:
        'Plan, run or list an identity x endpoint x object authorization matrix as R1 read-only cells. plan builds deterministic cells from declared higher and lower web-session labels, relative endpoint paths, object identifiers and the expected access per role; run executes one cell at a time through the leased web session and HTTP sequence, comparing the higher identity, the lower identity and a fresh anonymous control, and reports a BOLA (CWE-639) or BFLA (CWE-285) candidate only when the lower identity receives the protected marker where policy denies it while the higher identity is allowed and the anonymous control is not granted. list reads prior plans and cell results. State-changing methods are refused as R2 and must go through cyber_web_test.validate with operator approval. Example: {"action":"plan","matrix":{"origin":"https://app.example.test","identities":[{"role":"higher","label":"alice"},{"role":"lower","label":"bob"}],"endpoints":[{"id":"order-read","class":"bola","method":"GET","path":"/orders/{{object}}","objects":["42"],"marker":"record-42","access":{"higher":"allowed","lower":"denied","anonymous":"denied"}}]}} then {"action":"run","matrix":{"origin":"https://app.example.test","identities":[{"role":"higher","label":"alice"},{"role":"lower","label":"bob"}],"endpoints":[{"id":"order-read","class":"bola","method":"GET","path":"/orders/{{object}}","objects":["42"],"marker":"record-42","access":{"higher":"allowed","lower":"denied","anonymous":"denied"}}]},"cell":"cell-order-read-2b0e8f6a1c"} or {"action":"list"}.',
      execute: (input, context) =>
        Effect.gen(function* () {
          const owner = yield* topLevel(context.sessionID)
          if (input.action === "list") {
            yield* permission.assert({
              action: "cyber_authz",
              resources: [owner],
              save: [owner],
              sessionID: context.sessionID,
              agent: context.agent,
              source: { type: "tool", messageID: context.messageID, id: context.id },
            })
            return { content: JSON.stringify(yield* listRecords(store, owner, input.offset ?? 0)) }
          }
          if (input.action === "plan") {
            yield* permission.assert({
              action: "cyber_authz",
              resources: [input.matrix.origin],
              save: [input.matrix.origin],
              sessionID: context.sessionID,
              agent: context.agent,
              source: { type: "tool", messageID: context.messageID, id: context.id },
            })
            const planned = ForkCyberAuthz.plan(input.matrix)
            const execution = crypto.randomUUID()
            yield* store.start({
              id: execution,
              owner,
              session: context.sessionID,
              agent: context.agent,
              tool: "cyber_authz",
              input: { action: "plan", matrix: ForkCyberAuthz.redactMatrix(input.matrix) },
              provenance: { operation_class: "validation", network: "none", plan_id: planned.plan_id },
            })
            const output = yield* store.finish(owner, execution, "completed", planned)
            return {
              content: JSON.stringify({
                ...planned,
                execution,
                completion_evidence: [output[0]!.id],
              }),
            }
          }
          const manifest = yield* engagement(context.sessionID)
          if (manifest.status !== "ready" || manifest.value.derived)
            return yield* Effect.fail(
              rejection(
                "scope",
                "An authorization matrix requires an explicit, approved engagement",
                "Record the engagement and its web identities before running a cell.",
              ),
            )
          const origin = yield* Effect.try({
            try: () => ForkCyberWebSession.origin(input.matrix.origin),
            catch: (error) =>
              rejection(
                "input",
                error instanceof Error ? error.message : String(error),
                "Use a bare HTTP(S) origin without credentials, a path, a query or a fragment.",
              ),
          })
          yield* Effect.try({
            try: () => ForkCyberHttp.authorize(new URL(origin), manifest.value),
            catch: (error) =>
              rejection(
                "scope",
                error instanceof Error ? error.message : String(error),
                "Add the origin to the engagement scope, or use an origin the operator authorized.",
              ),
          })
          for (const identity of input.matrix.identities) {
            if (ForkCyberScope.webIdentity(manifest.value, identity.label, origin) !== undefined) continue
            return yield* Effect.fail(
              rejection(
                "capability",
                `The engagement does not declare web identity ${identity.label} at ${origin}`,
                "Ask the operator to add the label and origin under rules_of_engagement.web_identities, then retry.",
              ),
            )
          }
          yield* permission.assert({
            action: "cyber_authz",
            resources: [origin],
            save: [origin],
            sessionID: context.sessionID,
            agent: context.agent,
            source: { type: "tool", messageID: context.messageID, id: context.id },
          })
          const key = yield* ForkCyberCredentials.loadKey(path.join(global.state, "opencyber", "credential.key"))
          const assessment = yield* httpAssessment(context, "cyber_authz")
          const identityHeaders = new Set<string>(["cookie"])
          const session: ForkCyberAuthz.Session = (request) =>
            Effect.gen(function* () {
              const lease = yield* ForkCyberWebSession.lease({
                provider: request.role === "anonymous" ? anonymousSessions : store.webSession,
                cipher: ForkCyberWebSession.aes(key, { owner, label: request.label, origin }),
                owner,
                label: request.label,
                origin,
              })
              for (const name of lease.describe().headers) identityHeaders.add(name.toLowerCase())
              return lease
            })
          const planned = ForkCyberAuthz.plan(input.matrix)
          const execution = crypto.randomUUID()
          yield* store.start({
            id: execution,
            owner,
            session: context.sessionID,
            agent: context.agent,
            tool: "cyber_authz",
            input: {
              action: "run",
              matrix: ForkCyberAuthz.redactMatrix(input.matrix),
              cell: input.cell,
            },
            provenance: {
              operation_class: "validation",
              network: "scoped",
              plan_id: planned.plan_id,
            },
          })
          const attempt = yield* ForkCyberAuthz.run({
            matrix: input.matrix,
            cell: input.cell,
            session,
            execute: executor(store, owner, assessment, identityHeaders),
          }).pipe(Effect.result)
          if (attempt._tag === "Failure") {
            yield* store.finish(owner, execution, "error", { message: String(attempt.failure) })
            return yield* Effect.fail(attempt.failure)
          }
          const output = yield* store.finish(owner, execution, "completed", attempt.success)
          return {
            content: JSON.stringify({
              ...attempt.success,
              execution,
              completion_evidence: [output[0]!.id],
            }),
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_authz"))),
    })
  })
})
