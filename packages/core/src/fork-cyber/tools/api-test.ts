export * as ForkCyberApiTestTools from "./api-test.js"

import { Effect } from "effect"
import path from "node:path"
import { ForkCyberApiTest } from "../api-test.js"
import { ForkCyberCredentials } from "../credentials.js"
import { ForkCyberDiagnostics } from "../diagnostics.js"
import { ForkCyberHttp } from "../http.js"
import { ForkCyberScope } from "../scope.js"
import { ForkCyberWebSession } from "../web-session.js"
import { ForkCyberToolRuntime } from "./runtime.js"

export const Action = ForkCyberApiTest.Action
export type Action = typeof Action.Type

export const description =
  'Test API schemas derived from captured OpenAPI 3.x and GraphQL introspection artifacts. openapi lists operations and builds a bounded plan with valid, boundary, wrong-type, missing-required and extra-property cases. graphql lists queries and mutations, flags fields without visible authorization metadata and builds a bounded anonymous/declared identity matrix. Neither action sends traffic. cases pages a stored plan. run executes up to 64 planned R1 cases against one declared web identity or anonymous, through the scope-enforced HTTP transport, and reports status, body hash, schema violation, 5xx, data-leak marker or no change. A 2xx response alone is never a signal, and R2 classes are refused. Example: {"action":"openapi","artifact":"0f8fad5b-d9cb-469f-a165-70867728950e"} then {"action":"run","plan":"1f8fad5b-d9cb-469f-a165-70867728950e","origin":"https://app.example.test","identity":"anonymous"}.'

export const register = Effect.fnUntraced(function* (runtime: ForkCyberToolRuntime.Runtime) {
  const engagement = runtime.engagement
  const global = runtime.global
  const httpAssessment = runtime.httpAssessment
  const permission = runtime.permission
  const store = runtime.store
  const topLevel = runtime.topLevel

  yield* runtime.context.tool.transform((editor) => {
    editor.add({
      name: "cyber_api_test",
      options: { codemode: false },
      input: Action,
      description,
      execute: (input, context) =>
        Effect.gen(function* () {
          const owner = yield* topLevel(context.sessionID)
          const actor = { owner, session: context.sessionID, agent: context.agent }
          const ask = (resource: string) =>
            permission.assert({
              action: "cyber_api_test",
              resources: [resource],
              save: [resource],
              sessionID: context.sessionID,
              agent: context.agent,
              source: { type: "tool", messageID: context.messageID, id: context.id },
            })

          if (input.action === "openapi") {
            yield* ask(owner)
            return { content: JSON.stringify(yield* ForkCyberApiTest.runOpenApi(store, actor, input)) }
          }
          if (input.action === "graphql") {
            yield* ask(owner)
            return { content: JSON.stringify(yield* ForkCyberApiTest.runGraphQL(store, actor, input)) }
          }
          if (input.action === "cases") {
            yield* ask(owner)
            return { content: JSON.stringify(yield* ForkCyberApiTest.runCases(store, actor, input)) }
          }

          const manifest = yield* engagement(context.sessionID)
          if (manifest.status !== "ready" || manifest.value.derived)
            return yield* Effect.fail(
              new ForkCyberDiagnostics.Failure({
                category: "scope",
                operation: "cyber_api_test",
                message: "A schema test run requires an explicit, approved engagement",
                target_started: false,
                effects: "not_started",
                recovery: "Record the engagement and its web identities before running an API test plan.",
              }),
            )
          const origin = yield* Effect.try({
            try: () => ForkCyberApiTest.canonicalOrigin(input.origin),
            catch: (error) =>
              new ForkCyberDiagnostics.Failure({
                category: "input",
                operation: "cyber_api_test",
                message: error instanceof Error ? error.message : String(error),
                target_started: false,
                effects: "not_started",
                recovery: "Use a bare HTTP(S) origin without credentials, path, query or fragment.",
              }),
          })
          if (input.identity !== "anonymous" && !ForkCyberScope.webIdentity(manifest.value, input.identity, origin))
            return yield* Effect.fail(
              new ForkCyberDiagnostics.Failure({
                category: "capability",
                operation: "cyber_api_test",
                message: `The engagement does not declare web identity ${input.identity} at ${origin}`,
                target_started: false,
                effects: "not_started",
                recovery:
                  "Ask the operator to add the label and origin under rules_of_engagement.web_identities, or run the anonymous control.",
              }),
            )
          yield* ask(origin)
          const assessment = yield* httpAssessment(context, "cyber_api_test")
          const lease =
            input.identity === "anonymous"
              ? undefined
              : yield* ForkCyberCredentials.loadKey(path.join(global.state, "opencyber", "credential.key")).pipe(
                  Effect.flatMap((key) =>
                    ForkCyberWebSession.lease({
                      provider: store.webSession,
                      cipher: ForkCyberWebSession.aes(key, {
                        owner,
                        label: input.identity,
                        origin,
                      }),
                      owner,
                      label: input.identity,
                      origin,
                    }),
                  ),
                )
          const identity = lease
          const identityHeaders = new Set(["cookie", ...(identity?.describe().headers ?? [])])
          const execute: ForkCyberApiTest.Executor = (request) =>
            Effect.gen(function* () {
              const target = new URL(request.url)
              const headers = identity === undefined ? request.headers : identity.inject(target, request.headers)
              const record = {
                ...request,
                headers: Object.fromEntries(
                  Object.entries(request.headers).filter(([name]) => !identityHeaders.has(name.toLowerCase())),
                ),
              }
              const hops = yield* ForkCyberHttp.run(store, () => Effect.succeed({ ...assessment, record }), {
                url: target.href,
                method: request.method,
                headers,
                body: request.body,
                timeout_ms: request.timeout_ms,
                redirects: 0,
              })
              const hop = hops[0]
              if (!hop) return yield* Effect.fail(new Error("The HTTP executor returned no response"))
              if (identity !== undefined) identity.capture(new URL(hop.capture.url), hop.capture.headers)
              const body = yield* store.readArtifact(owner, hop.capture.response_body)
              return {
                url: hop.capture.url,
                status: hop.capture.status,
                headers: hop.capture.headers,
                body: body.bytes.toString("utf8"),
                evidence: hop.output,
              }
            })
          const result =
            identity === undefined
              ? yield* ForkCyberApiTest.runPlan(store, actor, input, execute)
              : yield* ForkCyberApiTest.runPlan(store, actor, input, execute).pipe(
                  Effect.ensuring(identity.release().pipe(Effect.ignore)),
                )
          return { content: JSON.stringify(result) }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_api_test"))),
    })
  })
})
