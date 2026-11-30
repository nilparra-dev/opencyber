export * as ForkCyberHttpSequenceTools from "./http-sequence.js"

import { Effect, Schema } from "effect"
import path from "node:path"
import { ForkCyberCredentials } from "../credentials.js"
import { ForkCyberDiagnostics } from "../diagnostics.js"
import { ForkCyberHttp } from "../http.js"
import { ForkCyberHttpSequence } from "../http-sequence.js"
import { ForkCyberScope } from "../scope.js"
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
      name: "http_sequence",
      options: { codemode: false },
      input: Action,
      description:
        'Run a bounded sequence of HTTP requests under one leased web identity and one origin. The jar and identity headers stay in the service; the model supplies names and steps, never cookie values. A step may extract a JSON path, header, cookie or status and apply it to a later header or query parameter. Assertions and a final verdict use only the recorded response. Redirects are not followed, a step that changes origin is refused before traffic, and a sequence has at most 16 steps. Example: {"action":"run","label":"alice","origin":"https://app.example.test","steps":[{"name":"login","url":"/login","method":"POST","body":"user=alice&password=...","assert":[{"source":"status","operator":"equals","expected":"302"}]}]}.',
      execute: (input, context) =>
        Effect.gen(function* () {
          const owner = yield* topLevel(context.sessionID)
          const manifest = yield* engagement(context.sessionID)
          if (manifest.status !== "ready" || manifest.value.derived)
            return yield* Effect.fail(
              new ForkCyberDiagnostics.Failure({
                category: "scope",
                operation: "http_sequence",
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
                operation: "http_sequence",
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
                operation: "http_sequence",
                message: `The engagement does not declare web identity ${input.label} at ${origin}`,
                target_started: false,
                effects: "not_started",
                recovery:
                  "Ask the operator to add the label and origin under rules_of_engagement.web_identities, then retry.",
              }),
            )
          yield* permission.assert({
            action: "http_sequence",
            resources: [origin],
            save: [origin],
            sessionID: context.sessionID,
            agent: context.agent,
            source: { type: "tool", messageID: context.messageID, id: context.id },
          })
          const key = yield* ForkCyberCredentials.loadKey(
            path.join(global.state, "opencyber", "credential.key"),
          )
          const lease = yield* ForkCyberWebSession.lease({
            provider: store.webSession,
            cipher: ForkCyberWebSession.aes(key, { owner, label: input.label, origin }),
            owner,
            label: input.label,
            origin,
          })
          const assessment = yield* httpAssessment(context, "http_sequence")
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
              }
            })
          const execution = crypto.randomUUID()
          yield* store.start({
            owner,
            session: context.sessionID,
            agent: context.agent,
            id: execution,
            tool: "http_sequence",
            input: { action: input.action, label: input.label, origin: input.origin, step_count: input.steps.length },
            provenance: { operation_class: "validation", network: "scoped", identity: input.label },
          })
          const result = yield* ForkCyberHttpSequence.run(lease, execute, { steps: input.steps }).pipe(
            Effect.ensuring(lease.release().pipe(Effect.ignore)),
            Effect.result,
          )
          if (result._tag === "Failure") {
            yield* store.finish(owner, execution, "error", { message: String(result.failure) })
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
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "http_sequence"))),
    })
  })
})
