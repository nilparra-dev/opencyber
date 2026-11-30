export * as ForkCyberObligationsTools from "./obligations.js"

import { Effect } from "effect"
import { ForkCyberDiagnostics } from "../diagnostics.js"
import { ForkCyberObligations } from "../obligations.js"
import { ForkCyberToolRuntime } from "./runtime.js"

export const register = Effect.fnUntraced(function* (runtime: ForkCyberToolRuntime.Runtime) {
  const permission = runtime.permission
  const store = runtime.store
  const topLevel = runtime.topLevel

  yield* runtime.context.tool.transform((editor) => {
    editor.add({
      name: "cyber_obligations",
      options: { codemode: false },
      input: ForkCyberObligations.Action,
      description:
        'Compile the versioned web/API rule pack over the Attack Surface Graph, then list, get, claim, complete, block or inspect gaps in the resulting obligations. compile plans only classes that fit the asset kind, method, content type, auth model and classified sink, and collapses inputs that share handler, sink and authorization path into one obligation with a shared equivalence_key. Every obligation has a deterministic id and the task key obligation:<id>; claim requires that coordination already created that task and that the role ceiling covers the risk class, then claims the task and the obligation, so there is no second lock. complete requires the task completed with the same outcome and accepted output evidence. gaps reports untested work, uncompiled applicability, orphaned obligations and derived per-asset and per-class coverage. This tool sends no traffic and needs no model. Example: {"action":"compile"} then {"action":"list"} or {"action":"claim","id":"ob-authz_object-0123456789abcdef"}.',
      execute: (input, context) =>
        Effect.gen(function* () {
          const owner = yield* topLevel(context.sessionID)
          yield* permission.assert({
            action: "cyber_obligations",
            resources: [owner],
            save: [owner],
            sessionID: context.sessionID,
            agent: context.agent,
            source: { type: "tool", messageID: context.messageID, id: context.id },
          })
          return {
            content: JSON.stringify(
              yield* ForkCyberObligations.run(
                store,
                { owner, session: context.sessionID, agent: context.agent },
                input,
              ),
            ),
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_obligations"))),
    })
  })
})
