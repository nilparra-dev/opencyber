import { Effect } from "effect"
import type { RuntimeProgress, RuntimeSource, RuntimeStatus } from "../../../tui/src/context/runtime-status"
import { ForkCyberRuntimeConfig } from "../../../core/src/fork-cyber/runtime-config"
import { reportText } from "./output"
import { setupRuntime } from "./setup"

export function createRuntimeSource(directory: string): RuntimeSource {
  const status = async (): Promise<RuntimeStatus> => {
    const loaded = await Effect.runPromise(ForkCyberRuntimeConfig.load(directory))
    if (loaded.status === "ready") {
      const backend = loaded.config.backend ?? "docker"
      const command =
        backend === "wsl" ? "wsl" : backend === "lima" ? "limactl" : backend === "remote" ? "ssh" : backend
      if (Bun.which(command) === null)
        return {
          state: "invalid",
          backend,
          image: loaded.config.image,
          managed: loaded.managed,
          path: loaded.path,
          message: `The configured ${backend} runtime needs ${command}, which is not installed.`,
        }
      return {
        state: loaded.managed ? "ready" : "legacy",
        backend,
        image: loaded.config.image,
        managed: loaded.managed,
        path: loaded.path,
        message: loaded.managed ? "Managed runtime configured" : "Legacy runtime configured (unmanaged)",
      }
    }
    return {
      state: loaded.status === "missing" ? "missing" : "invalid",
      backend: null,
      image: null,
      managed: false,
      path: loaded.path,
      message:
        loaded.status === "missing"
          ? "No assessment runtime is configured."
          : `The runtime configuration is ${loaded.status}.`,
    }
  }

  return {
    status,
    async setup(onProgress: (event: RuntimeProgress) => void) {
      await setupRuntime({
        directory,
        progress: (event) =>
          onProgress({
            phase: event.phase,
            message: event.message,
            percent:
              event.received === undefined || event.total === undefined
                ? undefined
                : Math.floor((event.received / event.total) * 100),
          }),
      })
      return status()
    },
    async doctor() {
      const report = await Effect.runPromise(
        ForkCyberRuntimeConfig.doctor(directory, ForkCyberRuntimeConfig.probes()),
      )
      return reportText(report).replaceAll("\r\n", "\n")
    },
  }
}
