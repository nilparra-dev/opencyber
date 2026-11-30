import { Effect } from "effect"
import { Global } from "@opencode/util/global"
import { ForkCyberRuntimeConfig } from "../../../core/src/fork-cyber/runtime-config"
import { Runtime } from "../framework/runtime"
import { RuntimeCommand } from "./command"
import { reportText } from "./output"

export default Runtime.handler(
  RuntimeCommand.commands.status,
  Effect.fn("cli.runtime.status")(function* (input) {
    const global = yield* Global.Service
    const report = yield* ForkCyberRuntimeConfig.status(global.config, ForkCyberRuntimeConfig.probes())
    process.stdout.write(input.json ? JSON.stringify(report, null, 2) + "\n" : reportText(report))
  }),
)
