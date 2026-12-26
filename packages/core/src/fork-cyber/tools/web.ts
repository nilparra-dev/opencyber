export * as ForkCyberWebTools from "./web.js"

import { Effect, Option, Schema } from "effect"
import { ForkCyberDiagnostics } from "../diagnostics.js"
import { ForkCyberHttp } from "../http.js"
import { ForkCyberToolRuntime } from "./runtime.js"

export const register = Effect.fnUntraced(function* (runtime: ForkCyberToolRuntime.Runtime) {
  const httpAssessment = runtime.httpAssessment
  const httpSummary = runtime.httpSummary
  const permission = runtime.permission
  const store = runtime.store
  const topLevel = runtime.topLevel

  yield* runtime.context.tool.transform((editor) => {
    editor.add({
      name: "request",
      options: { codemode: false },
      input: ForkCyberHttp.Request,
      description:
        "Send an HTTP(S) request within the recorded engagement scope. Every redirect is checked; requests share max_rps. Captures exact response entity bytes and duplicate headers, with artifact IDs. Returns status, HTTP version, redacted raw headers, redacted bounded body preview, media type, byte count, SHA-256, resolved and pinned addresses, family, elapsed and time-to-first-byte timing, TLS protocol/cipher/certificate metadata, capture completeness and whether the response is complete or interrupted/truncated. TLS verification is required. No browser cookie jar, proxy or arbitrary Host override. Defaults: 30s per hop, 1 MiB response, 5 redirects. Headers/body may contain assessment credentials and are stored privately.",
      execute: (input, context) =>
        Effect.gen(function* () {
          const owner = yield* topLevel(context.sessionID)
          const hops = yield* ForkCyberHttp.run(store, () => httpAssessment(context), input)
          return yield* httpSummary(owner, hops)
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_tool"))),
    })

    editor.add({
      name: "replay",
      options: { codemode: false },
      description:
        "Replay an HTTP output artifact under current scope and rate limits. The result identifies the source artifact, execution, request and response integrity. changes.headers replaces all original custom headers, allowing another account or an anonymous control. URL changes stay on the same origin. Replay revalidates current scope before any traffic and never modifies the source artifact. If the recorded method can repeat side effects (anything except GET, HEAD, OPTIONS) or the source execution result is uncertain, the first call returns confirmation_required with traffic_sent: false; present that warning and repeat with confirm: true only after the operator confirms the repeat. Do not automatically repeat an uncertain operation.",
      input: Schema.Struct({
        source: Schema.String,
        changes: Schema.optional(
          Schema.Struct({ ...ForkCyberHttp.Request.fields, url: Schema.optional(ForkCyberHttp.Request.fields.url) }),
        ),
        confirm: Schema.optional(Schema.Boolean).annotate({
          description:
            "Explicit confirmation to repeat a side-effect-capable request or a source whose result is uncertain. Never set automatically; set only after operator confirmation.",
        }),
      }),
      execute: (input, context) =>
        Effect.gen(function* () {
          const owner = yield* topLevel(context.sessionID)
          const capture = yield* ForkCyberHttp.readCapture(store, owner, input.source)
          const source = yield* store.readArtifact(owner, input.source)
          const requestArtifact = yield* store.readArtifact(owner, capture.request_artifact)
          const original = yield* Schema.decodeUnknownEffect(Schema.fromJsonString(ForkCyberHttp.Request))(
            requestArtifact.bytes.toString("utf8"),
          )
          const changes = input.changes ?? {}
          const next = { ...original, ...changes }
          const method = next.method ?? "GET"
          const effectful = !["GET", "HEAD", "OPTIONS"].includes(method) || next.body !== undefined
          const provenance = Option.getOrUndefined(
            Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Record(Schema.String, Schema.Json)))(
              source.provenance,
            ),
          )
          const termination = typeof provenance?.termination === "string" ? provenance.termination : null
          const uncertain = source.status !== "completed" || termination !== null
          const changedFields = Object.entries(changes)
            .filter(([, value]) => value !== undefined)
            .map(([key]) => key)
          const sourceInfo = {
            artifact: input.source,
            execution: capture.execution,
            original_request_artifact: capture.request_artifact,
            url: capture.url,
            method: capture.request_method ?? original.method ?? "GET",
            status: capture.status,
            sha256: capture.sha256,
            bytes: capture.bytes,
            capture_truncated: capture.capture_truncated === true,
            execution_status: source.status,
            termination,
            source_intact: true,
          }
          if ((effectful || uncertain) && input.confirm !== true) {
            const warnings = [
              ...(effectful ? ["The recorded method can repeat side effects."] : []),
              ...(uncertain
                ? [`The source execution outcome is uncertain (${termination ?? source.status}); repeating may duplicate effects.`]
                : []),
              ...(capture.capture_truncated ? ["The source response capture was truncated."] : []),
            ]
            return {
              content: JSON.stringify({
                confirmation_required: true,
                applied: false,
                traffic_sent: false,
                source: sourceInfo,
                replay: {
                  url: next.url,
                  method,
                  changed_fields: changedFields,
                  effects: effectful ? "may_repeat_side_effects" : "read_only",
                  source_result: uncertain ? "uncertain" : "completed",
                  warnings,
                },
                message:
                  "No request was sent. Present the source, changes, warnings and concrete destination to the operator. If the operator confirms repeating it, call replay again with confirm: true; otherwise stop or use a fresh read-only request.",
              }),
            }
          }
          const hops = yield* ForkCyberHttp.replay(
            store,
            () => httpAssessment(context, "replay"),
            input.source,
            changes,
          )
          const summary = yield* httpSummary(owner, hops)
          const entries = Schema.decodeUnknownSync(
            Schema.fromJsonString(Schema.Array(Schema.Record(Schema.String, Schema.Json))),
          )(summary.content)
          const confirmed = input.confirm === true
          return {
            content: JSON.stringify(
              entries.map((entry) => ({
                ...entry,
                replay_source: {
                  ...sourceInfo,
                  changed_fields: changedFields,
                  confirmed,
                  effects: effectful ? "may_repeat_side_effects" : "read_only",
                },
              })),
            ),
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_tool"))),
    })

    editor.add({
      name: "compare",
      options: { codemode: false },
      description:
        "Compare two captured HTTP output artifacts from this engagement locally and reproducibly, without network activity. Returns raw status/header/body byte equality separately from semantic comparison, explains ignored formatting (header order/casing, JSON key order/whitespace, text line endings/whitespace), lists header and JSON path differences, verifies capture integrity and marks verdict inconclusive when either capture is truncated or its body artifact is missing. Similarity alone does not prove an access-control failure.",
      input: Schema.Struct({ left: Schema.String, right: Schema.String }),
      execute: (input, context) =>
        Effect.gen(function* () {
          yield* permission.assert({
            action: "compare",
            resources: [input.left, input.right],
            save: ["*"],
            sessionID: context.sessionID,
            agent: context.agent,
            source: { type: "tool", messageID: context.messageID, id: context.id },
          })
          return {
            content: JSON.stringify(
              yield* ForkCyberHttp.compare(store, yield* topLevel(context.sessionID), input.left, input.right),
            ),
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_tool"))),
    })
  })
})
