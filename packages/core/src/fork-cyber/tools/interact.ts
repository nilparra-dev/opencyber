export * as ForkCyberInteractTools from "./interact.js"

import { Effect } from "effect"
import { ForkCyberDiagnostics } from "../diagnostics.js"
import { ForkCyberInteract } from "../interact.js"
import { ForkCyberToolRuntime } from "./runtime.js"

export const register = Effect.fnUntraced(function* (runtime: ForkCyberToolRuntime.Runtime) {
  const permission = runtime.permission
  const store = runtime.store
  const topLevel = runtime.topLevel

  yield* runtime.context.tool.transform((editor) => {
    editor.add({
      name: "cyber_interact",
      options: { codemode: false },
      input: ForkCyberInteract.Action,
      description:
        'Manage out-of-band callback tokens and recorded DNS, HTTP and SMTP interactions for this engagement. issue creates a random 32-hex token for one correlation key, valid for one hour by default and at most 24 hours. list returns unexpired tokens. poll returns interactions after a cursor, optionally filtered by protocol, and sweeps expired tokens. No listener, callback URL or target traffic is created. A callback is recorded only by the operator listener through the same store. Example: {"action":"issue","correlation_key":"ssrf-import-url"} or {"action":"poll","after":0,"protocol":"dns"}.',
      execute: (input, context) =>
        Effect.gen(function* () {
          const owner = yield* topLevel(context.sessionID)
          yield* permission.assert({
            action: "cyber_interact",
            resources: [owner],
            save: [owner],
            sessionID: context.sessionID,
            agent: context.agent,
            source: { type: "tool", messageID: context.messageID, id: context.id },
          })
          const execution = crypto.randomUUID()
          yield* store.start({
            owner,
            session: context.sessionID,
            agent: context.agent,
            id: execution,
            tool: "cyber_interact",
            input,
            provenance: { operation_class: "preparation", network: "none" },
          })
          const interact = ForkCyberInteract.make(store.interact)
          const result =
            input.action === "issue"
              ? yield* interact.issue({
                  owner,
                  correlation_key: input.correlation_key,
                  lifetime_ms: input.lifetime_ms,
                })
              : input.action === "list"
                ? yield* interact.list(owner)
                : yield* interact.poll({
                    owner,
                    after: input.after ?? 0,
                    protocol: input.protocol,
                    limit: input.limit,
                  })
          const output = yield* store.finish(owner, execution, "completed", { result })
          return {
            content: JSON.stringify({ result, execution, completion_evidence: [output[0]!.id] }),
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_interact"))),
    })
  })
})
