export * as ForkCyberCommands from "./commands.js"

import type { Context } from "@opencode/plugin/effect/plugin"
import { isExactRootFallback } from "@opencode/util/session-title-fallback"
import { DateTime, Effect } from "effect"
import AUDIT from "./audit.txt"
import { ForkCyberScope } from "./scope.js"
import type { ForkCyberToolRuntime } from "./tools/runtime.js"

export function register(ctx: Context, runtime: ForkCyberToolRuntime.Runtime) {
  return ctx.command.transform((editor) => {
    editor.add({
      name: "audit",
      description: "start an exhaustive scoped assessment, or resume the current engagement",
      execute: (input) =>
        Effect.gen(function* () {
          const requested = input.prompt.text.trim()
          const manifest = yield* runtime.engagement(input.sessionID)
          const text = render(requested, scopeStatus(manifest, runtime.cyberMode))
          const metadata = { source: "audit" }
          const attached = [input.prompt.files, input.prompt.agents, input.prompt.skills].some(
            (items) => items !== undefined && items.length > 0,
          )
          if (attached) {
            yield* ctx.session.prompt({
              ...input.prompt,
              sessionID: input.sessionID,
              text,
              metadata,
              delivery: input.delivery,
            })
            return
          }
          const session = yield* ctx.session.get({ sessionID: input.sessionID })
          if (
            isExactRootFallback({
              title: session.title,
              time: { created: DateTime.toEpochMillis(session.time.created) },
            })
          )
            yield* ctx.session.update({ sessionID: input.sessionID, title: `Audit: ${display(requested)}` })
          yield* ctx.session.synthetic({
            sessionID: input.sessionID,
            text,
            description: `Audit: ${display(requested)}`,
            metadata,
            delivery: input.delivery,
          })
        }).pipe(Effect.asVoid),
    })
  })
}

function scopeStatus(manifest: ForkCyberToolRuntime.Document<ForkCyberScope.Manifest>, mode: string) {
  if (mode === "free")
    return "Free mode is active: every destination, tool and permission is available. Work the requested targets with current best practices; no scope or approval step is required."
  if (manifest.status === "ready")
    return [
      "An engagement is recorded. Verify that it covers every requested target before sending any traffic.",
      ForkCyberScope.render(manifest.value),
    ].join("\n\n")
  if (manifest.status === "invalid")
    return "The stored engagement or scope.jsonc is invalid. Do not send target traffic. Report the configuration error and ask the operator to correct it."
  return "No engagement is recorded. Do not send target traffic. Use the engagement tool to propose explicit scope from operator-supplied values, then stop and report the exact approval command."
}

// One pass, so a target that contains a placeholder is not expanded again.
function render(requested: string, scope: string) {
  return AUDIT.replaceAll("$ARGUMENTS", () => requested || "(none; use the current approved engagement)").replace(
    "$SCOPE_STATUS",
    () => scope,
  )
}

function display(requested: string) {
  const value = requested.replace(/\s+/g, " ").trim()
  if (!value) return "current engagement"
  return value.length > 80 ? `${value.slice(0, 79)}…` : value
}
