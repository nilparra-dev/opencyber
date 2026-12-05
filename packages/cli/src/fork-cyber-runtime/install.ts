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
    const lima = {
      vm: Option.getOrUndefined(input.limaVm),
      template: Option.getOrUndefined(input.limaTemplate),
      sha256: Option.getOrUndefined(input.limaTemplateSha256),
      signature: Option.getOrUndefined(input.limaTemplateSignature),
      certificate: Option.getOrUndefined(input.limaTemplateCertificate),
    }
    const remote = {
      host: Option.getOrUndefined(input.remoteHost),
      user: Option.getOrUndefined(input.remoteUser),
      port: Option.getOrUndefined(input.remotePort),
      identity: Option.getOrUndefined(input.remoteIdentity),
      known_hosts: Option.getOrUndefined(input.remoteKnownHosts),
    }
    const backend =
      input.backend === "podman"
        ? "podman"
        : input.backend === "wsl"
          ? "wsl"
          : input.backend === "lima"
            ? "lima"
            : input.backend === "remote"
              ? "remote"
              : "docker"
    const wslProvided = backend === "wsl" || Object.values(wsl).some((value) => value !== undefined)
    const limaProvided = backend === "lima" || Object.values(lima).some((value) => value !== undefined)
    const remoteProvided = backend === "remote" || Object.values(remote).some((value) => value !== undefined)
    const result = yield* ForkCyberRuntimeInstall.install({
      directory: global.config,
      reference: input.image,
      backend,
      ...(wslProvided ? { wsl } : {}),
      ...(limaProvided ? { lima } : {}),
      ...(remoteProvided ? { remote } : {}),
      ...(network === undefined
        ? backend === "wsl"
          ? { network: { kind: "host" as const } }
          : {}
        : network === "none"
          ? { network: { kind: "none" as const } }
          : network === "host"
            ? { network: { kind: "host" as const } }
            : network === "engagement"
              ? { network: { kind: "engagement" as const } }
              : { network: { kind: "scoped" as const, name: network } }),
    })
    process.stdout.write(input.json ? JSON.stringify(result, null, 2) + "\n" : installText(result))
  }),
)
