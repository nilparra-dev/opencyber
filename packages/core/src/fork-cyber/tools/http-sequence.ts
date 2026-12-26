export * as ForkCyberHttpSequenceTools from "./http-sequence.js"

import { Effect, Schema } from "effect"
import { ForkCyberDiagnostics } from "../diagnostics.js"
import { ForkCyberHttp } from "../http.js"
import { ForkCyberHttpSequence } from "../http-sequence.js"
import { ForkCyberScope } from "../scope.js"
import { ForkCyberStoreWebSession } from "../store-web-session.js"
import { ForkCyberWebSession } from "../web-session.js"
import { ForkCyberToolRuntime } from "./runtime.js"

const Run = Schema.Struct({
  action: Schema.Literal("run"),
  label: ForkCyberWebSession.Label,
  origin: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(2048)),
  steps: ForkCyberHttpSequence.Sequence.fields.steps,
})
export const Action = Schema.Union([Run])
export type Action = typeof Action.Type

export const register = Effect.fnUntraced(function* (runtime: ForkCyberToolRuntime.Runtime) {
  const engagement = runtime.engagement
  const global = runtime.global
  const httpAssessment = runtime.httpAssessment
  const permission = runtime.permission
  const store = runtime.store
  const topLevel = runtime.topLevel

  yield* runtime.context.tool.transform((editor) => {
    editor.add({
      name: "sequence",
      options: { codemode: false },
      input: Action,
      description:
        'Run a bounded sequence of HTTP requests under one leased web identity and one origin. State is sealed and isolated per audit, identity label and origin; the jar and identity headers stay in the service; the model supplies names and steps, never cookie values. A step may extract a JSON path, header, cookie or status and apply it to a later header or query parameter. Assertions and a final verdict use only the recorded response. The result reports each step timing, media type, bytes, hash and evidence ID; it also reports completed_steps, last_completed_step and last_executed_step without exposing cookie or header values. Redirects are not followed, a step that changes origin is refused before traffic, and a sequence has at most 16 steps. A failed step, assertion or cancellation stops the sequence and leaves later steps skipped; an interrupted run persists its partial redacted progress without repeating steps on reopen. Example: {"action":"run","label":"alice","origin":"https://app.example.test","steps":[{"name":"login","url":"/login","method":"POST","body":"user=alice&password=...","assert":[{"source":"status","operator":"equals","expected":"302"}]}]}.',
      execute: (input, context) =>
        Effect.gen(function* () {
          const owner = yield* topLevel(context.sessionID)
          const manifest = yield* engagement(context.sessionID)
          if (manifest.status !== "ready" || manifest.value.derived)
            return yield* Effect.fail(
              new ForkCyberDiagnostics.Failure({
                category: "scope",
                operation: "sequence",
                message: "A web sequence requires an explicit, approved engagement",
                target_started: false,
                effects: "not_started",
                recovery: "Record the engagement and its web identities before sending a sequence.",
              }),
            )
          const origin = yield* Effect.try({
            try: () => ForkCyberWebSession.origin(input.origin),
            catch: (error) =>
              new ForkCyberDiagnostics.Failure({
                category: "input",
                operation: "sequence",
                message: error instanceof Error ? error.message : String(error),
                target_started: false,
                effects: "not_started",
                recovery: "Use a bare HTTP(S) origin without credentials, path, query or fragment.",
              }),
          })
          if (!ForkCyberScope.webIdentity(manifest.value, input.label, origin))
            return yield* Effect.fail(
              new ForkCyberDiagnostics.Failure({
                category: "capability",
                operation: "sequence",
                message: `The engagement does not declare web identity ${input.label} at ${origin}`,
                target_started: false,
                effects: "not_started",
                recovery:
                  "Ask the operator to add the label and origin under rules_of_engagement.web_identities, then retry.",
              }),
            )
          yield* permission.assert({
            action: "sequence",
            resources: [origin],
            save: [origin],
            sessionID: context.sessionID,
            agent: context.agent,
            source: { type: "tool", messageID: context.messageID, id: context.id },
          })
          const key = yield* ForkCyberStoreWebSession.loadKey(global.state)
          const lease = yield* ForkCyberWebSession.lease({
            provider: store.webSession,
            cipher: ForkCyberWebSession.aes(key, { owner, label: input.label, origin }),
            owner,
            label: input.label,
            origin,
          })
          const assessment = yield* httpAssessment(context, "sequence")
          const identityHeaders = new Set(["cookie", ...lease.describe().headers.map((name) => name.toLowerCase())])
          const execute: ForkCyberHttpSequence.Executor = (request) =>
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
                body: request.body,
                timeout_ms: request.timeout_ms,
                redirects: 0,
              })
              const hop = hops[0]
              if (!hop) return yield* Effect.fail(new Error("The HTTP executor returned no response"))
              const body = yield* store.readArtifact(owner, hop.capture.response_body)
              return {
                url: hop.capture.url,
                status: hop.capture.status,
                headers: hop.capture.headers,
                body: body.bytes.toString("utf8"),
                evidence: hop.output,
                media_type: hop.capture.media_type ?? null,
                bytes: hop.capture.bytes,
                sha256: hop.capture.sha256,
                elapsed_ms: hop.capture.elapsed_ms,
                ttfb_ms: hop.capture.ttfb_ms ?? null,
                response_complete: hop.capture.response_complete ?? hop.capture.capture_truncated !== true,
              }
            })
          const execution = crypto.randomUUID()
          yield* store.start({
            owner,
            session: context.sessionID,
            agent: context.agent,
            id: execution,
            tool: "sequence",
            input: { action: input.action, label: input.label, origin: input.origin, step_count: input.steps.length },
            provenance: { operation_class: "validation", network: "scoped", identity: input.label },
          })
          const progress: ForkCyberHttpSequence.StepResult[] = []
          const result = yield* ForkCyberHttpSequence.run(lease, execute, { steps: input.steps }, {
            onStep: (step) => progress.push(step),
          }).pipe(
            Effect.ensuring(lease.release().pipe(Effect.ignore)),
            Effect.onInterrupt(() =>
              store
                .finish(
                  owner,
                  execution,
                  "error",
                  partialProgress(input.steps, progress, lease.describe(), origin, "Sequence interrupted"),
                  "interrupted",
                )
                .pipe(Effect.ignore),
            ),
            Effect.result,
          )
          if (result._tag === "Failure") {
            yield* store.finish(owner, execution, "error", {
              ...partialProgress(input.steps, progress, lease.describe(), origin, "Sequence failed"),
              message: String(result.failure),
            }).pipe(
              Effect.catch((error) =>
                String(error).includes("already finished") ? Effect.void : Effect.fail(error),
              ),
            )
            return yield* Effect.fail(result.failure)
          }
          const output = yield* store.finish(owner, execution, "completed", result.success)
          return {
            content: JSON.stringify({
              ...result.success,
              execution,
              completion_evidence: [output[0]!.id],
            }),
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "sequence"))),
    })
  })
})

function partialProgress(
  steps: ReadonlyArray<ForkCyberHttpSequence.Step>,
  progress: ReadonlyArray<ForkCyberHttpSequence.StepResult>,
  lease: ForkCyberWebSession.Description,
  origin: string,
  reason: string,
) {
  const byIndex = new Map(progress.map((step) => [step.index, step]))
  const all = steps.map((step, index) => {
    const done = byIndex.get(index)
    if (done) return done
    const path = URL.canParse(step.url, origin) ? new URL(step.url, origin).pathname : step.url
    return {
      index,
      name: step.name,
      method: step.method ?? "GET",
      path,
      status: null,
      evidence: null,
      extracted: [],
      assertions: [],
      outcome: "skipped" as const,
      error: null,
    }
  })
  const completed = progress.filter((step) => step.outcome === "passed" || step.outcome === "assertion_failed")
  const executed = progress.filter((step) => step.outcome !== "skipped")
  const summary = (step: ForkCyberHttpSequence.StepResult) => ({
    index: step.index,
    name: step.name,
    method: step.method,
    path: step.path,
    outcome: step.outcome,
    status: step.status,
  })
  return {
    lease,
    steps: all,
    extracted: [...new Set(progress.flatMap((step) => step.extracted))],
    evidence: [...new Set(progress.flatMap((step) => (step.evidence === null ? [] : [step.evidence])))],
    verdict: "error" as const,
    stopped_at: all.findIndex((step) => step.outcome === "skipped") === -1 ? null : all.findIndex((step) => step.outcome === "skipped"),
    reason,
    completed_steps: completed.length,
    last_completed_step: completed.at(-1) ? summary(completed.at(-1)!) : null,
    last_executed_step: executed.at(-1) ? summary(executed.at(-1)!) : null,
  }
}
