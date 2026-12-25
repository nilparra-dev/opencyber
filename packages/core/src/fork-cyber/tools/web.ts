export * as ForkCyberWebTools from "./web.js"

import { Effect, Schema } from "effect"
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
      name: "http_request",
      options: { codemode: false },
      input: ForkCyberHttp.Request,
      description:
        "Send an HTTP(S) request within the recorded engagement scope. Every redirect is checked; requests share max_rps. Captures exact response entity bytes and duplicate headers, with artifact IDs. TLS verification is required. No browser cookie jar, proxy or arbitrary Host override. Defaults: 30s per hop, 1 MiB response, 5 redirects. Headers/body may contain assessment credentials and are stored privately.",
      execute: (input, context) =>
        ForkCyberHttp.run(store, () => httpAssessment(context), input).pipe(
          Effect.map(httpSummary),
          Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_tool")),
        ),
    })

    editor.add({
      name: "http_replay",
      options: { codemode: false },
      description:
        "Replay an HTTP output artifact under current scope and rate limits. changes.headers replaces all original custom headers, allowing another account or an anonymous control. URL changes stay on the same origin. This sends a new request, potentially repeating side effects.",
      input: Schema.Struct({
        source: Schema.String,
        changes: Schema.optional(
          Schema.Struct({ ...ForkCyberHttp.Request.fields, url: Schema.optional(ForkCyberHttp.Request.fields.url) }),
        ),
      }),
      execute: (input, context) =>
        ForkCyberHttp.replay(
          store,
          () => httpAssessment(context, "http_replay"),
          input.source,
          input.changes ?? {},
        ).pipe(
          Effect.map(httpSummary),
          Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_tool")),
        ),
    })

    editor.add({
      name: "http_compare",
      options: { codemode: false },
      description:
        "Compare two captured HTTP output artifacts from this engagement, without network activity. Returns status, body hashes/lengths and header equality. Similarity alone does not prove an access-control failure.",
      input: Schema.Struct({ left: Schema.String, right: Schema.String }),
      execute: (input, context) =>
        Effect.gen(function* () {
          yield* permission.assert({
            action: "http_compare",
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
