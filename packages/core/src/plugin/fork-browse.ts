export * as ForkBrowsePlugin from "./fork-browse.js"

import { define } from "@opencode/plugin/effect/plugin"
import { Npm } from "@opencode/util/npm"
import { Effect, Option } from "effect"
import { Environment } from "../environment/index.js"
import { ForkBrowse } from "../fork-browse.js"
import { ForkCyberPolicy } from "../fork-cyber/policy.js"

export const Plugin = define({
  id: "opencyber.browse",
  effect: Effect.fn("ForkBrowsePlugin")(function* (ctx) {
    const mode = Option.getOrElse(yield* Effect.serviceOption(ForkCyberPolicy.Service), ForkCyberPolicy.selected)
    if (mode !== "free") return
    const environment = yield* Environment.Service
    if (!environment.local) return

    const override = process.env.OPENCYBER_BROWSE_BIN?.trim()
    if (override === "off") return

    const npm = yield* Npm.Service
    const variables = yield* ForkBrowse.environment
    const state: { binary?: string } = override ? { binary: override } : {}

    yield* ctx.mcp.transform((editor) => {
      if (!state.binary || editor.get("browse")) return
      editor.set("browse", {
        type: "local",
        command: [state.binary, "mcp"],
        environment: variables,
        protocol: "legacy",
      })
    })

    if (state.binary) return

    yield* ForkBrowse.executable().pipe(
      Effect.provideService(Npm.Service, npm),
      Effect.tap((binary) =>
        Effect.sync(() => {
          state.binary = binary
        }).pipe(Effect.andThen(ctx.mcp.reload())),
      ),
      Effect.catchCause((cause) => Effect.logWarning("failed to prepare OpenCode Browse MCP server", { cause })),
      Effect.forkScoped,
    )
  }),
})
