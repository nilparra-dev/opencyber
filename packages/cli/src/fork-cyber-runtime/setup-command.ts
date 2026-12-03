import { Effect, Option } from "effect"
import { Global } from "@opencode/util/global"
import { ForkCyberRuntimeInstall } from "../../../core/src/fork-cyber/runtime-install"
import { Runtime } from "../framework/runtime"
import { RuntimeCommand } from "./command"
import { installText } from "./output"
import { setup } from "./setup"

export default Runtime.handler(
  RuntimeCommand.commands.setup,
  Effect.fn("cli.runtime.setup")(function* (input) {
    const global = yield* Global.Service
    const backend = Option.getOrUndefined(input.backend) as ForkCyberRuntimeInstall.Backend | undefined
    let last = 0
    const result = yield* setup({
      directory: global.config,
      manifestUrl: Option.getOrUndefined(input.manifest),
      ...(backend === undefined ? {} : { backend }),
      progress: (event) => {
        if (event.received !== undefined && event.total !== undefined) {
          const percent = Math.floor((event.received / event.total) * 100)
          if (percent < last + 10 && percent !== 100) return
          last = percent
          process.stderr.write(`\r${event.message} ${percent}%`)
          if (percent === 100) process.stderr.write("\n")
          return
        }
        if (event.received !== undefined) return
        process.stderr.write(event.message + "\n")
      },
    })
    process.stdout.write(input.json ? JSON.stringify(result, null, 2) + "\n" : installText(result))
  }),
)
