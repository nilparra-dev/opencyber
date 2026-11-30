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
    const wsl = {
      distro: Option.getOrUndefined(input.wslDistro),
      user: Option.getOrUndefined(input.wslUser),
      rootfs: Option.getOrUndefined(input.wslRootfs),
      sha256: Option.getOrUndefined(input.wslSha256),
      signature: Option.getOrUndefined(input.wslSignature),
      certificate: Option.getOrUndefined(input.wslCertificate),
    }
    const backend = input.backend === "podman" ? "podman" : input.backend === "wsl" ? "wsl" : "docker"
    const wslProvided = backend === "wsl" || Object.values(wsl).some((value) => value !== undefined)
    const result = yield* ForkCyberRuntimeInstall.install({
      directory: global.config,
      reference: input.image,
      backend,
      ...(wslProvided ? { wsl } : {}),
      ...(network === undefined ? {} : { network: { kind: "scoped" as const, name: network } }),
    })
    process.stdout.write(input.json ? JSON.stringify(result, null, 2) + "\n" : installText(result))
  }),
)
