export * as ForkCyberConnection from "./fork-cyber-connection.js"

import { Effect } from "effect"
import { Service, type Endpoint } from "@opencode/client/effect/service"
import { OPENCODE_CHANNEL } from "./version"
import { requested, type PublicMode } from "./fork-cyber-mode.js"

export const MODE_HEADER = "x-opencyber-mode"

export function mismatch(input: { url: string; requested: PublicMode; actual: string | null | undefined }) {
  const actual = input.actual?.trim()
  if (actual === input.requested) return undefined
  const open = `Start a ${input.requested} session with \`opencyber --${input.requested}\` (private server), or restart the background service in ${input.requested} mode with \`OPENCYBER_MODE=${input.requested}\`.`
  if (!actual)
    return `The server at ${input.url} did not report an OpenCyber mode, but this session requested "${input.requested}". ${open} Refusing to connect.`
  return `OpenCyber mode mismatch: the server at ${input.url} is running "${actual}", but this session requested "${input.requested}". ${open} To use the running ${actual} mode, open an ${actual} session with \`opencyber --${actual}\` or set \`OPENCYBER_MODE=${actual}\`. Refusing to connect.`
}

// Verify the effective server policy before any session is opened, resumed or acted on.
export const verify = Effect.fn("cli.fork-cyber-connection.verify")(function* (endpoint: Endpoint) {
  const wanted = requested(OPENCODE_CHANNEL, process.env)
  if (wanted === undefined) return undefined
  const actual = yield* Effect.tryPromise({
    try: async () => {
      const response = await fetch(new URL("/api/info", endpoint.url), {
        headers: Service.headers(endpoint),
        signal: AbortSignal.timeout(5_000),
      })
      if (!response.ok) throw new Error(`HTTP ${response.status}`)
      return response.headers.get(MODE_HEADER)
    },
    catch: (cause) =>
      new Error(
        `Could not verify the OpenCyber mode of the server at ${endpoint.url}: ${
          cause instanceof Error ? cause.message : String(cause)
        }`,
      ),
  })
  const failure = mismatch({ url: endpoint.url, requested: wanted, actual })
  if (failure !== undefined) return yield* Effect.fail(new Error(failure))
  process.stderr.write(`OpenCyber mode: ${wanted} (server ${endpoint.url})\n`)
  return wanted
})
