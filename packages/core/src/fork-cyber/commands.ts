export * as ForkCyberCommands from "./commands.js"

import type { Context } from "@opencode/plugin/effect/plugin"
import { isExactRootFallback } from "@opencode/util/session-title-fallback"
import { DateTime, Effect } from "effect"
import WRITEUP from "./writeup.txt"
import { ForkCyberScope } from "./scope.js"
import type { ForkCyberToolRuntime } from "./tools/runtime.js"

export function register(ctx: Context, runtime: ForkCyberToolRuntime.Runtime) {
  return ctx.command.transform((editor) => {
    editor.add({
      name: "writeup",
      description: "compile a detailed vulnerability writeup (Markdown, HTML and PDF) with real screenshots and evidence",
      execute: (input) =>
        Effect.gen(function* () {
          const requested = input.prompt.text.trim()
          const manifest = yield* runtime.engagement(input.sessionID)
          const text = render(requested, engagementStatus(manifest, runtime.cyberMode))
          const metadata = { source: "writeup" }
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
            yield* ctx.session.update({ sessionID: input.sessionID, title: `Writeup: ${display(requested)}` })
          yield* ctx.session.synthetic({
            sessionID: input.sessionID,
            text,
            description: `Writeup: ${display(requested)}`,
            metadata,
            delivery: input.delivery,
          })
        }).pipe(Effect.asVoid),
    })
  })
}

function engagementStatus(manifest: ForkCyberToolRuntime.Document<ForkCyberScope.Manifest>, mode: string) {
  if (mode === "free")
    return "Free mode is active. Export works offline from archived evidence without a browser, new captures or target traffic. Live screenshot backfill with an external browse MCP already configured is optional only when a browser is available and the operator requested it; never block export on it and never install components for it."
  if (manifest.status === "ready")
    return [
      `Mode: ${mode}. Export works offline from archived evidence without a browser, new captures or target traffic. Optional live screenshot backfill with an external browse MCP already configured, only when a browser is available and it is explicitly requested, must stay strictly within the approved engagement scope below. Never install components for export.`,
      ForkCyberScope.render(manifest.value),
    ].join("\n\n")
  if (manifest.status === "invalid")
    return `Mode: ${mode}. The stored engagement configuration is invalid; compile from archived evidence only without a browser, new captures or sending target traffic.`
  return `Mode: ${mode}. No approved engagement scope is recorded; compile from archived evidence or user-supplied files without a browser, new captures or sending target traffic.`
}

// One pass, so a target that contains a placeholder is not expanded again.
function render(requested: string, status: string) {
  return WRITEUP.replaceAll("$ARGUMENTS", () => requested || "(none; compile from the current engagement)").replace(
    "$ENGAGEMENT_STATUS",
    () => status,
  )
}

function display(requested: string) {
  const value = requested.replace(/\s+/g, " ").trim()
  if (!value) return "current engagement"
  return value.length > 80 ? `${value.slice(0, 79)}…` : value
}
