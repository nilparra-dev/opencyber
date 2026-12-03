export * as ForkCyberRuntimeProbe from "./runtime-probe.js"

import { spawn } from "node:child_process"
import { Effect, Schema } from "effect"
import { ForkCyberKali } from "./kali.js"
import { ForkCyberRuntimeLima } from "./runtime/lima.js"
import { ForkCyberRuntimePodman } from "./runtime/podman.js"
import { ForkCyberRuntimeRemote } from "./runtime/remote.js"
import { ForkCyberRuntimeWsl } from "./runtime/wsl.js"

export type CommandResult = { stdout: Buffer; stderr: Buffer; code: number }
// Both engine probes are injected in tests. The defaults are the only places that spawn a process.
export type Docker = (args: readonly string[]) => Effect.Effect<CommandResult, Error>
export type VerifyInput = { reference: string; digest: string; issuer: string; identity: string }
export type Verify = (input: VerifyInput) => Effect.Effect<void, Error>
// A detached keyless signature over the operator-supplied rootfs tarball, not over a registry image.
export type VerifyBlobInput = {
  path: string
  signature: string
  certificate: string
  issuer: string
  identity: string
}
export type VerifyBlob = (input: VerifyBlobInput) => Effect.Effect<void, Error>
export type Engine = "docker" | "podman"
export type WslProbes = { podman: Docker; control: Docker; cosign?: Docker }
export type WslProbeFactory = (settings: ForkCyberRuntimeWsl.Settings) => WslProbes
export type LimaProbes = { podman: Docker; control: Docker }
export type LimaProbeFactory = (settings: ForkCyberRuntimeLima.Settings) => LimaProbes
export type RemoteProbes = { ssh: Docker; podman: Docker }
export type RemoteProbeFactory = (settings: ForkCyberRuntimeRemote.Settings) => RemoteProbes
export type Probes = {
  docker?: Docker
  podman?: Docker
  // A factory because the distro and user only exist after the managed config is loaded.
  wsl?: WslProbes | WslProbeFactory
  // A factory because the VM name only exists after the managed config is loaded.
  lima?: LimaProbes | LimaProbeFactory
  // A factory because the remote host and user only exist after the managed config is loaded.
  remote?: RemoteProbes | RemoteProbeFactory
  verify?: Verify
  verifyBlob?: VerifyBlob
  podmanScoped?: boolean
}

// A failed Docker operation is a value, not an exception: the caller decides whether a missing image is expected.
export const docker: Docker = (args) =>
  ForkCyberKali.command([...args], undefined, 300000, undefined, true).pipe(
    Effect.map((result) => ({ stdout: result.stdout, stderr: result.stderr, code: result.code })),
  )

export const podman: Docker = (args) =>
  ForkCyberRuntimePodman.command([...args], undefined, 300000, undefined, true).pipe(
    Effect.map((result) => ({ stdout: result.stdout, stderr: result.stderr, code: result.code })),
  )

// Keyless cosign verification. The identity and issuer are compared by cosign itself, so a valid signature from
// another workflow or repository does not pass.
function cosign(args: readonly string[], labels: { interrupted: string; timedOut: string; exited: string }) {
  return Effect.tryPromise({
    try: (signal) =>
      new Promise<void>((resolve, reject) => {
        const child = spawn("cosign", [...args], { windowsHide: true, stdio: ["ignore", "ignore", "pipe"] })
        const stderr: Buffer[] = []
        let size = 0
        let settled = false
        const finish = (error?: Error) => {
          if (settled) return
          settled = true
          clearTimeout(timer)
          signal.removeEventListener("abort", abort)
          if (error) {
            reject(error)
            return
          }
          resolve()
        }
        const abort = () => {
          child.kill()
          finish(new Error(labels.interrupted))
        }
        const timer = setTimeout(() => {
          child.kill()
          finish(new Error(labels.timedOut))
        }, 120000)
        signal.addEventListener("abort", abort, { once: true })
        child.once("error", (error) => {
          const code = (error as NodeJS.ErrnoException).code
          finish(code === "ENOENT" ? new Error("cosign is unavailable; install cosign and retry") : error)
        })
        child.stderr.on("data", (chunk: Buffer) => {
          if (size >= 4096) return
          stderr.push(chunk.subarray(0, 4096 - size))
          size += chunk.length
        })
        child.once("close", (code) => {
          if (code === 0) return finish()
          finish(new Error(`${labels.exited} ${code}: ${Buffer.concat(stderr).toString().trim().slice(0, 2000)}`))
        })
        if (signal.aborted) abort()
      }),
    catch: (error) => (error instanceof Error ? error : new Error(String(error))),
  })
}

function verifyArgs(input: VerifyInput) {
  return [
    "verify",
    "--certificate-identity",
    input.identity,
    "--certificate-oidc-issuer",
    input.issuer,
    input.reference,
  ]
}

export const verify: Verify = (input) =>
  cosign(verifyArgs(input), {
    interrupted: "cosign verification interrupted",
    timedOut: "cosign verification timed out",
    exited: "cosign verify exited",
  })

// The rootfs includes cosign, so the WSL2 setup verifies the image before pulling it without a host install.
export function wslVerify(command: Docker): Verify {
  return (input) =>
    command(verifyArgs(input)).pipe(
      Effect.flatMap((result) =>
        result.code === 0
          ? Effect.void
          : Effect.fail(
              new Error(
                `cosign verify exited ${result.code}: ${ForkCyberRuntimeWsl.decode(result.stderr).trim().slice(0, 2000)}`,
              ),
            ),
      ),
    )
}

export const verifyBlob: VerifyBlob = (input) =>
  cosign(
    [
      "verify-blob",
      "--certificate-identity",
      input.identity,
      "--certificate-oidc-issuer",
      input.issuer,
      "--certificate",
      input.certificate,
      "--signature",
      input.signature,
      input.path,
    ],
    {
      interrupted: "cosign blob verification interrupted",
      timedOut: "cosign blob verification timed out",
      exited: "cosign verify-blob exited",
    },
  )

export function wsl(settings: ForkCyberRuntimeWsl.Settings): WslProbes {
  return {
    podman: ForkCyberRuntimeWsl.podmanProbe(settings),
    control: ForkCyberRuntimeWsl.control,
    cosign: ForkCyberRuntimeWsl.cosignProbe(settings),
  }
}

export function lima(settings: ForkCyberRuntimeLima.Settings): LimaProbes {
  return { podman: ForkCyberRuntimeLima.podmanProbe(settings), control: ForkCyberRuntimeLima.control }
}

export function remote(settings: ForkCyberRuntimeRemote.Settings): RemoteProbes {
  return { ssh: ForkCyberRuntimeRemote.control, podman: ForkCyberRuntimeRemote.podmanProbe(settings) }
}

export function probes(): Probes {
  return { docker, podman, wsl, lima, remote, verify, verifyBlob }
}

const DockerInspect = Schema.Array(
  Schema.Struct({
    Id: Schema.String,
    RepoDigests: Schema.Array(Schema.String),
  }),
).check(Schema.isMinLength(1))
// Podman omits RepoDigests for some locally built or imported images and may report a bare 64-hex ID. The caller
// decides whether the missing digest is acceptable; parsing itself must not crash the status report.
const PodmanInspect = Schema.Array(
  Schema.Struct({
    Id: Schema.String,
    RepoDigests: Schema.optional(Schema.NullOr(Schema.Array(Schema.String))),
  }),
).check(Schema.isMinLength(1))
export type Inspect = { Id: string; RepoDigests: string[] }

export function parseInspect(stdout: Buffer, engine: Engine = "docker"): Effect.Effect<Inspect, Error> {
  return (
    engine === "podman"
      ? Schema.decodeUnknownEffect(Schema.fromJsonString(PodmanInspect))(stdout.toString()).pipe(
          Effect.mapError((error) => new Error(`Unexpected podman image inspect output: ${String(error)}`)),
        )
      : Schema.decodeUnknownEffect(Schema.fromJsonString(DockerInspect))(stdout.toString()).pipe(
          Effect.mapError((error) => new Error(`Unexpected docker image inspect output: ${String(error)}`)),
        )
  ).pipe(
    Effect.map((value) => ({
      Id: ForkCyberRuntimePodman.normalizeImageID(value[0]!.Id),
      RepoDigests: [...(value[0]!.RepoDigests ?? [])],
    })),
  )
}
