import { Effect, Option } from "effect"
import { Global } from "@opencode/util/global"
import { ForkCyberRuntimeInstall } from "../../../core/src/fork-cyber/runtime-install"
import { Runtime } from "../framework/runtime"
import { RuntimeCommand } from "./command"
import { installText } from "./output"

export default Runtime.handler(
  RuntimeCommand.commands.install,
  Effect.fn("cli.runtime.install")(function* (input) {
    const global = yield* Global.Service
    const network = Option.getOrUndefined(input.network)
    const result = yield* ForkCyberRuntimeInstall.install({
      directory: global.config,
      reference: input.image,
      backend: input.backend === "podman" ? "podman" : "docker",
      ...(network === undefined ? {} : { network: { kind: "scoped" as const, name: network } }),
    })
    process.stdout.write(input.json ? JSON.stringify(result, null, 2) + "\n" : installText(result))
  }),
)
