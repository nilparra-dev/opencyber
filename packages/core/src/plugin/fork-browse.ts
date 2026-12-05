export * as ForkBrowsePlugin from "./fork-browse.js"

import { ToolFailure } from "@opencode/ai/effect"
import { define } from "@opencode/plugin/effect/plugin"
import type { Session } from "@opencode/schema/session"
import type { Tool } from "@opencode/schema/tool"
import { Global } from "@opencode/util/global"
import { Npm } from "@opencode/util/npm"
import { Effect, Option, Schema, Semaphore } from "effect"
import { FetchHttpClient } from "effect/http"
import { randomUUID } from "node:crypto"
import { Environment } from "../environment/index.js"
import { ForkBrowse } from "../fork-browse.js"
import { ForkCyberPolicy } from "../fork-cyber/policy.js"
import { McpClient } from "../mcp/client.js"

const input = Schema.Struct({ view: Schema.Literals(["snapshot", "screenshot"]) })

export const Plugin = define({
  id: "opencyber.browse",
  effect: Effect.fn("ForkBrowsePlugin")(function* (ctx) {
    const mode = Option.getOrElse(yield* Effect.serviceOption(ForkCyberPolicy.Service), ForkCyberPolicy.selected)
    if (mode !== "free") return
    const environment = yield* Environment.Service
    if (!environment.local) return

    const global = yield* Global.Service
    const npm = yield* Npm.Service
    const fetch = yield* FetchHttpClient.Fetch
    const variables = yield* ForkBrowse.environment
    const tabs = new Map<Session.ID, string>()
    const commands = Semaphore.makeUnsafe(1)

    const connect = Effect.gen(function* () {
      const binary = yield* ForkBrowse.executable().pipe(Effect.provideService(Npm.Service, npm))
      return yield* McpClient.connect({
        server: "browse",
        directory: global.home,
        roots: false,
        config: { type: "local", command: [binary, "mcp"], environment: variables, protocol: "legacy" },
      }).pipe(
        Effect.provideService(Environment.Service, environment),
        Effect.provideService(FetchHttpClient.Fetch, fetch),
      )
    })

    yield* ctx.command.transform((editor) => {
      editor.add({
        name: "browse",
        description: "Open a read-only browser tab for this session with /browse <URL>, or close it with /browse off",
        execute: (request) =>
          commands.withPermit(
            Effect.gen(function* () {
              const target = request.prompt.text.trim()
              const previous = tabs.get(request.sessionID)
              if (target === "off") {
                tabs.delete(request.sessionID)
                if (!previous) return
                const client = yield* connect
                yield* call(client, "tabs", { action: "close", tab: previous })
                return
              }

              const url = inspectionURL(target)
              if (!url) return yield* Effect.fail(new Error("Use /browse <http(s) URL> or /browse off."))
              const client = yield* connect
              const tab = `opencyber-${randomUUID()}`
              yield* call(client, "tabs", {
                action: "new",
                id: tab,
                url: url.href,
                allowedOrigins: [url.origin],
                readOnly: true,
              })
              tabs.set(request.sessionID, tab)
              if (previous) yield* call(client, "tabs", { action: "close", tab: previous }).pipe(Effect.ignore)
            }).pipe(Effect.scoped),
          ),
      })
    })

    yield* ctx.tool.transform((editor) => {
      editor.add({
        name: "browse",
        options: { codemode: false },
        description:
          "Use OpenCode Browse for visual and accessibility review of the rendered page the user opened for this session with /browse <URL>. Take a snapshot of its page structure or a screenshot of its viewport. Ask the user to select a page if one is needed.",
        input,
        execute: (input, context) =>
          Effect.gen(function* () {
            const tab = tabs.get(context.sessionID)
            if (!tab) return yield* Effect.fail(new Error("Ask the user to select a page with /browse <URL>."))
            const client = yield* connect
            const result = yield* call(client, input.view, { tab })
            return { content: result.flatMap(partContent) }
          }).pipe(
            Effect.scoped,
            Effect.mapError((error) => new ToolFailure({ message: error.message })),
          ),
      })
    })
  }),
})

function inspectionURL(value: string) {
  const url = URL.parse(value)
  if (!url || (url.protocol !== "https:" && url.protocol !== "http:") || url.username || url.password) return
  return url
}

const call = Effect.fnUntraced(function* (
  client: McpClient.Connection,
  name: "tabs" | "snapshot" | "screenshot",
  args: Record<string, unknown>,
) {
  const result = yield* client.callTool({ name, args })
  if (result.isError) {
    const message = result.content.flatMap((part) => (part.type === "text" ? [part.text] : [])).join("\n")
    return yield* Effect.fail(new Error(message || `OpenCode Browse could not run ${name}.`))
  }
  return result.content
})

function partContent(part: McpClient.CallToolContent): Tool.Content[] {
  if (part.type === "text") return [{ type: "text", text: part.text }]
  if (part.mimeType !== "image/png" && part.mimeType !== "image/jpeg") return []
  return [{ type: "file", uri: `data:${part.mimeType};base64,${part.data}`, mime: part.mimeType }]
}
