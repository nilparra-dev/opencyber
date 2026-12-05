import { Effect } from "effect"
import { ForkCyberRuntimeInstall } from "../../../core/src/fork-cyber/runtime-install"
import { ForkCyberRuntimeProbe } from "../../../core/src/fork-cyber/runtime-probe"
import { load, manifestUrl, type Manifest } from "./manifest"

export type SetupProgress = NonNullable<ForkCyberRuntimeInstall.InstallOptions["progress"]>

export type SetupOptions = {
  directory: string
  manifestUrl?: string
  manifest?: Manifest
  backend?: ForkCyberRuntimeInstall.Backend
  progress?: SetupProgress
  // Injected boundaries for tests and for the TUI, which runs in the same process.
  verify?: ForkCyberRuntimeProbe.Verify
  verifyBlob?: ForkCyberRuntimeProbe.VerifyBlob
  wsl?: ForkCyberRuntimeInstall.WslOptions
  podman?: ForkCyberRuntimeProbe.Docker
  docker?: ForkCyberRuntimeProbe.Docker
}

// Windows uses WSL2 so the user never needs Docker Desktop. Linux uses rootless Podman when present; Docker is
// only a fallback for existing installations, never the preferred path.
export function detectBackend(platform: NodeJS.Platform = process.platform): ForkCyberRuntimeInstall.Backend | undefined {
  if (platform === "win32") return "wsl"
  if (Bun.which("podman")) return "podman"
  if (Bun.which("docker")) return "docker"
  return undefined
}

export const setup = Effect.fn("cli.runtime.setup")(function* (options: SetupOptions) {
  const manifest = options.manifest ?? (yield* load(options.manifestUrl ?? manifestUrl()))
  const backend = options.backend ?? detectBackend()
  if (backend === undefined)
    return yield* Effect.fail(
      new Error(
        "No supported container runtime was found. On Windows, enable WSL2 and rerun setup; on Linux, install rootless Podman.",
      ),
    )
  if (backend === "lima")
    return yield* Effect.fail(
      new Error(
        "Lima setup needs an operator-reviewed template. Run `opencyber runtime install --backend lima --lima-template <file> --lima-template-sha256 <hex> --image <digest>` instead.",
      ),
    )
  return yield* ForkCyberRuntimeInstall.install({
    directory: options.directory,
    reference: manifest.image.reference,
    backend,
    ...(backend === "wsl"
      ? {
          // WSL2 is the default no-Docker path. Host networking lets the installed Kali tools reach the target in
          // free mode without a scoped guard; Docker remains the scoped/engagement option.
          network: { kind: "host" as const },
          wsl: {
            ...options.wsl,
            rootfsUrl: options.wsl?.rootfsUrl ?? manifest.rootfs.url,
            sha256: options.wsl?.sha256 ?? manifest.rootfs.sha256,
            adopt: options.wsl?.adopt ?? true,
          },
        }
      : {}),
    ...(options.verify === undefined ? {} : { verify: options.verify }),
    ...(options.verifyBlob === undefined ? {} : { verifyBlob: options.verifyBlob }),
    ...(options.podman === undefined ? {} : { podman: options.podman }),
    ...(options.docker === undefined ? {} : { docker: options.docker }),
    ...(options.progress === undefined ? {} : { progress: options.progress }),
  })
})

export function setupRuntime(options: SetupOptions): Promise<ForkCyberRuntimeInstall.InstallResult> {
  return Effect.runPromise(setup(options))
}
