import { Effect, Schema } from "effect"
import { ForkBrowse } from "../../../../core/src/fork-browse"
import { Commands } from "../commands"
import { Runtime } from "../../framework/runtime"

const Status = Schema.fromJsonString(
  Schema.Struct({
    connected: Schema.optionalKey(Schema.Boolean),
    relay: Schema.Struct({ endpoint: Schema.String }),
    setup: Schema.Struct({ version: Schema.String }),
  }),
)

export default Runtime.handler(
  Commands.commands.browse,
  Effect.fn("cli.browse")(function* (input) {
    const binary = yield* ForkBrowse.executable()
    const env = { ...process.env, ...(yield* ForkBrowse.environment) }
    if (input.action === "status") {
      // Browse's ordinary status also reports whether its own installer registered other agents.
      const output = yield* Effect.tryPromise(async (signal) => {
        const child = Bun.spawn([binary, "status", "--json"], { env, signal, stdout: "pipe", stderr: "inherit" })
        const [text, exit] = await Promise.all([new Response(child.stdout).text(), child.exited])
        if (exit !== 0) throw new Error(`Browse status exited with code ${exit}.`)
        return text
      })
      const status = yield* Schema.decodeUnknownEffect(Status)(output)
      process.stdout.write(`OpenCode Browse ${status.setup.version} (${status.relay.endpoint})\n`)
      process.stdout.write(
        status.connected ? "Browser connected.\n" : "No browser connected. Run `opencyber browse pair` to connect one.\n",
      )
      return
    }

    const exit = yield* Effect.acquireUseRelease(
      Effect.try(() =>
        Bun.spawn([binary, "pair"], {
          env,
          stdin: "inherit",
          stdout: "inherit",
          stderr: "inherit",
        }),
      ),
      (child) => Effect.promise(() => child.exited),
      (child) =>
        Effect.sync(() => {
          if (child.exitCode === null) child.kill()
        }),
    )
    if (exit !== 0) return yield* Effect.fail(new Error(`Browse pairing exited with code ${exit}.`))
  }),
)
