export * as ForkCyberAuthzTools from "./authz.js"

import { Effect, Schema } from "effect"
import { ForkCyberAuthz } from "../authz.js"
import { ForkCyberDiagnostics } from "../diagnostics.js"
import { ForkCyberHttp } from "../http.js"
import { ForkCyberRoles } from "../roles.js"
import { ForkCyberStore } from "../store.js"
import { ForkCyberToolRuntime } from "./runtime.js"

export const Action = ForkCyberAuthz.Matrix
export type Action = typeof Action.Type

type Store = Effect.Success<ReturnType<typeof ForkCyberStore.open>>

function display(url: URL) {
  return `${url.origin}${url.pathname}`
}

function refuse(message: string, recovery: string) {
  return new ForkCyberDiagnostics.Failure({
    category: "capability",
    operation: "cyber_authz",
    message,
    target_started: false,
    effects: "not_started",
    recovery,
  })
}

// Effect.try wraps thrown failures; keep the named scope/tool failure so callers can report its cause.
function attempt<A>(value: () => A) {
  return Effect.try(value).pipe(Effect.mapError((error) => (error.cause instanceof Error ? error.cause : error)))
}

function inputFailure(message: string, recovery: string) {
  return new ForkCyberDiagnostics.Failure({
    category: "input",
    operation: "cyber_authz",
    message,
    target_started: false,
    effects: "not_started",
    recovery,
  })
}

export const run = Effect.fn("ForkCyberAuthzTools.run")(function* (
  store: Store,
  resolve: () => Effect.Effect<ForkCyberHttp.Assessment, Error>,
  input: Action,
) {
  const first = yield* resolve()
  if (!first.manifest.unrestricted && !ForkCyberRoles.allowed(first.agent, "cyber_authz"))
    return yield* Effect.fail(
      refuse(
        `Phase ${first.agent} cannot execute cyber_authz`,
        "Use a role that lists cyber_authz, such as cyber-validate.",
      ),
    )
  if (!first.manifest.unrestricted && ForkCyberRoles.worker(first.agent))
    yield* store.coordination.requireClaim({ owner: first.owner, session: first.session, agent: first.agent })
  const method = input.method ?? "GET"
  if (method !== "GET")
    return yield* Effect.fail(
      inputFailure(
        "A2 authorization matrices require GET and an object or role marker in the response body",
        "Use GET with a marker. HEAD and OPTIONS carry no body to compare; state-changing authorization requires R2 and is not implemented.",
      ),
    )
  const target = yield* attempt(() => ForkCyberHttp.url(input.url))
  const control = yield* attempt(() => ForkCyberHttp.url(input.healthy_control.url))
  if (target.origin !== control.origin)
    return yield* Effect.fail(
      inputFailure(
        "The healthy control must stay on the target origin",
        "Record a control path on the same origin; a different origin would mix credentials, scope and routing.",
      ),
    )
  // Pre-authorize every URL before any execution or artifact is written. ForkCyberHttp.run repeats the check with
  // resolved addresses, but an out-of-scope URL must not even create a cyber_authz execution record.
  yield* attempt(() => {
    ForkCyberHttp.authorize(target, first.manifest)
    ForkCyberHttp.authorize(control, first.manifest)
  })

  const prepared = yield* Effect.forEach(
    input.cases,
    (item) =>
      Effect.gen(function* () {
        if (item.source === undefined) return { role: item.role, method, headers: item.headers ?? {} }
        const capture = yield* ForkCyberHttp.readCapture(store, first.owner, item.source)
        if (new URL(capture.url).origin !== target.origin)
          return yield* Effect.fail(
            inputFailure(
              "A recorded source artifact belongs to another origin",
              "Use a source captured on the target origin, or supply an explicit lab header map.",
            ),
          )
        const artifact = yield* store.readArtifact(first.owner, capture.request_artifact)
        const request = yield* Schema.decodeUnknownEffect(Schema.fromJsonString(ForkCyberHttp.Request))(
          artifact.bytes.toString("utf8"),
        )
        const recorded = request.method ?? "GET"
        if (recorded !== "GET" || request.body !== undefined)
          return yield* Effect.fail(
            inputFailure(
              "A2 accepts only a recorded bodyless GET source",
              "Record a bodyless GET as the source, or use the explicit lab header map for a bodyless case.",
            ),
          )
        return { role: item.role, method: recorded, headers: request.headers ?? {} }
      }),
    { concurrency: 1 },
  )

  const execution = crypto.randomUUID()
  const markerSha = ForkCyberStore.digest(Buffer.from(input.marker))
  yield* store.start({
    id: execution,
    owner: first.owner,
    session: first.session,
    agent: first.agent,
    tool: "cyber_authz",
    input: {
      action: input.action,
      class: input.class,
      method,
      url: display(target),
      control: display(control),
      marker_sha256: markerSha,
      cases: prepared.map((item) => ({
        role: item.role,
        header_names: Object.keys(item.headers).sort(),
      })),
    },
    provenance: {
      capture: "authz-matrix-v1",
      operation_class: "validation",
      format: "opencyber-authz-v1",
      class: input.class,
      url: display(target),
      control: display(control),
      method,
      marker_sha256: markerSha,
    },
  })

  const outcome = yield* Effect.gen(function* () {
    const observations: ForkCyberAuthz.Observation[] = []
    const evidence: string[] = []
    for (const item of prepared) {
      const targetHops = yield* ForkCyberHttp.run(store, resolve, {
        url: target.href,
        method: item.method,
        headers: item.headers,
        redirects: 0,
      })
      const targetHop = targetHops[0]!
      const targetBody = yield* store.readArtifact(first.owner, targetHop.capture.response_body)
      const targetMarker =
        targetHop.capture.status >= 200 &&
        targetHop.capture.status < 300 &&
        targetBody.bytes.toString("utf8").includes(input.marker)
      const controlHops = yield* ForkCyberHttp.run(store, resolve, {
        url: control.href,
        method: item.method,
        headers: item.headers,
        redirects: 0,
      })
      const controlHop = controlHops[0]!
      const controlBody = yield* store.readArtifact(first.owner, controlHop.capture.response_body)
      const controlMarker =
        controlHop.capture.status >= 200 &&
        controlHop.capture.status < 300 &&
        controlBody.bytes.toString("utf8").includes(input.marker)
      observations.push({
        role: item.role,
        target_status: targetHop.capture.status,
        target_marker: targetMarker,
        control_status: controlHop.capture.status,
        control_marker: controlMarker,
      })
      evidence.push(targetHop.output, controlHop.output)
    }
    const decision = ForkCyberAuthz.oracle({ class: input.class, observations })
    const summary: ForkCyberAuthz.Summary = {
      format: "opencyber-authz-v1",
      class: input.class,
      method,
      target: display(target),
      control: display(control),
      marker_sha256: markerSha,
      oracle: decision.result,
      reason: decision.reason,
      observation: decision.observation,
      healthy_control: decision.healthy_control,
      cases: observations,
      evidence,
      limitations: [
        "Only bodyless GET operations are executed. State-changing authorization requires R2 and is not implemented in A2.",
        "The summary records statuses and marker observations only. Request headers and response bodies remain in private evidence artifacts.",
        "A passing healthy control is required for supported and refuted. Anonymous access is an observation, never BOLA or BFLA.",
        "Supported is not a confirmed finding; write a candidate and complete the validation workflow with the recorded evidence.",
      ],
    }
    const output = yield* store.finish(first.owner, execution, "completed", summary)
    if (!decision.healthy_control.passed) {
      const active = yield* store.coordination.active({
        owner: first.owner,
        session: first.session,
        agent: first.agent,
      })
      const obligation = active[0] ? yield* store.obligations.obligationForTask(first.owner, active[0].key) : undefined
      yield* store.obligations.recordUnknown(first.owner, {
        obligation: obligation?.id ?? null,
        asset: obligation?.asset ?? null,
        class: input.class,
        reason: "control_failure",
        blocker: decision.reason,
        next_action:
          "Correct the healthy control or the target's role mapping and rerun the matrix. This run cannot support or refute authorization.",
        source: "execution",
      })
    }
    return {
      ...summary,
      execution,
      evidence: output[0]!.id,
      matrix_evidence: summary.evidence,
      completion_evidence: [output[0]!.id],
    }
  }).pipe(Effect.result)
  if (outcome._tag === "Success") return outcome.success
  yield* store.finish(first.owner, execution, "error", { message: String(outcome.failure) }).pipe(Effect.ignore)
  return yield* Effect.fail(outcome.failure)
})

export const register = Effect.fnUntraced(function* (runtime: ForkCyberToolRuntime.Runtime) {
  const context = runtime.context
  const permission = runtime.permission
  const store = runtime.store
  const topLevel = runtime.topLevel

  yield* context.tool.transform((editor) => {
    editor.add({
      name: "cyber_authz",
      options: { codemode: false },
      input: Action,
      description:
        'Run one bodyless identity x operation x object authorization matrix within scope and record a deterministic oracle. Supply the top-level url, class authz_object (owner, peer, anonymous) or authz_function (higher, lower, anonymous), a marker that must appear in the response body, a healthy_control.url on the same origin that allows the owner and denies peer and anonymous, and three to eight cases. A case reuses a recorded output artifact as source (preferred, so tokens stay in raw evidence) or an explicit lab header map. Every URL is scope-authorized before evidence is written. supported requires owner/higher access, peer/lower access on the target, anonymous denial and a healthy control that denies peer/lower; refuted requires peer/lower denial on both; anonymous access is a separate inconclusive observation; control failure is inconclusive plus a coverage unknown. GET only in A2. The summary opencyber-authz-v1 contains statuses, the oracle, a marker hash and evidence IDs, never headers or bodies. Example: {"action":"matrix","url":"http://127.0.0.1:8080/items/alice","class":"authz_object","marker":"\"owner\":\"alice\"","healthy_control":{"url":"http://127.0.0.1:8080/items/alice/secure"},"cases":[{"role":"owner","source":"artifact-id"},{"role":"peer","source":"artifact-id"},{"role":"anonymous"}]}.',
      execute: (input, tool) =>
        Effect.gen(function* () {
          const owner = yield* topLevel(tool.sessionID)
          yield* permission.assert({
            action: "cyber_authz",
            resources: [owner],
            save: [owner],
            sessionID: tool.sessionID,
            agent: tool.agent,
            source: { type: "tool", messageID: tool.messageID, id: tool.id },
          })
          return {
            content: JSON.stringify(yield* run(store, () => runtime.httpAssessment(tool, "cyber_authz"), input)),
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_authz"))),
    })
  })
})
