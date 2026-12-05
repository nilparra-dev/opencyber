export * as ForkCyberRuntimePodman from "./podman.js"

import { spawn } from "node:child_process"
import { Effect, Schema } from "effect"
import { ForkCyberRuntimeContract } from "./contract.js"
import { ForkCyberRuntimeEngine } from "./engine.js"

const label = ForkCyberRuntimeEngine.label
const limit = ForkCyberRuntimeContract.INPUT_LIMIT

// Podman reports a bare 64-hex image ID in several places, while the managed configuration and evidence use the
// canonical `sha256:` form. Normalize only at the probe boundary; container IDs stay exactly as reported.
export function normalizeImageID(value: string): string {
  const trimmed = value.trim()
  return /^[a-f0-9]{64}$/i.test(trimmed) ? `sha256:${trimmed.toLowerCase()}` : trimmed
}

export function imageArgument(image: string): string {
  return image.replace(/^sha256:/, "")
}

const Inspect = Schema.Array(
  Schema.Struct({
    Id: Schema.String,
    State: Schema.optional(Schema.Struct({ Running: Schema.optional(Schema.Boolean) })),
    Config: Schema.optional(
      Schema.Struct({
        // Podman may report null label values for labels it did not set.
        Labels: Schema.optional(Schema.NullOr(Schema.Record(Schema.String, Schema.NullOr(Schema.String)))),
      }),
    ),
  }),
)
const decodeInspect = Schema.decodeUnknownEffect(Schema.fromJsonString(Inspect.check(Schema.isMinLength(1))))

const Mapping = Schema.Struct({
  container_id: Schema.optional(Schema.Number),
  host_id: Schema.optional(Schema.Number),
  size: Schema.optional(Schema.Number),
})
const NetworkTool = Schema.Struct({
  package: Schema.optional(Schema.String),
  executable: Schema.optional(Schema.String),
  version: Schema.optional(Schema.String),
})
const NetworkBackendInfo = Schema.Struct({
  backend: Schema.optional(Schema.String),
  dns: Schema.optional(Schema.NullOr(NetworkTool)),
  // Podman 4.9 reports the installed rootless network tools here instead of host.rootlessNetworkCmd.
  pasta: Schema.optional(Schema.NullOr(NetworkTool)),
  slirp4netns: Schema.optional(Schema.NullOr(NetworkTool)),
})
// Podman has changed field names across 4.x and 5.x. Parse the fields the readiness checks need and leave the rest
// untouched, so an older or newer release fails a named check instead of making every probe unreadable.
const Security = Schema.Struct({
  rootless: Schema.optional(Schema.Boolean),
  seccompEnabled: Schema.optional(Schema.Boolean),
})
export const Info = Schema.Struct({
  host: Schema.Struct({
    rootless: Schema.optional(Schema.Boolean),
    security: Schema.optional(Schema.NullOr(Security)),
    serviceIsRemote: Schema.optional(Schema.Boolean),
    cgroupVersion: Schema.optional(Schema.String),
    cgroupManager: Schema.optional(Schema.String),
    cgroupControllers: Schema.optional(Schema.NullOr(Schema.Array(Schema.String))),
    idMappings: Schema.optional(
      Schema.NullOr(
        Schema.Struct({
          uidmap: Schema.optional(Schema.NullOr(Schema.Array(Mapping))),
          gidmap: Schema.optional(Schema.NullOr(Schema.Array(Mapping))),
        }),
      ),
    ),
    networkBackend: Schema.optional(Schema.String),
    networkBackendInfo: Schema.optional(Schema.NullOr(NetworkBackendInfo)),
    // Podman 4.9 exposes the installed tools under host.pasta/host.slirp4netns.
    pasta: Schema.optional(Schema.NullOr(NetworkTool)),
    slirp4netns: Schema.optional(Schema.NullOr(NetworkTool)),
    rootlessNetworkCmd: Schema.optional(Schema.String),
    seccompEnabled: Schema.optional(Schema.Boolean),
    seccompProfilePath: Schema.optional(Schema.String),
    logDriver: Schema.optional(Schema.String),
  }),
})
export type Info = typeof Info.Type

export function parseInfo(stdout: Buffer): Effect.Effect<Info, Error> {
  return Schema.decodeUnknownEffect(Schema.fromJsonString(Info))(stdout.toString()).pipe(
    Effect.mapError((error) => new Error(`Unexpected podman info output: ${String(error)}`)),
  )
}

export type Check = { name: string; status: "pass" | "fail" | "skip"; detail: string }

function covers(mappings: readonly { container_id?: number; size?: number }[] | null | undefined, id: number) {
  return (mappings ?? []).some(
    (mapping) =>
      mapping.container_id !== undefined &&
      mapping.size !== undefined &&
      id >= mapping.container_id &&
      id < mapping.container_id + mapping.size,
  )
}

// The readiness checks the B2 memo and docs promise. `unshare` is the result of `podman unshare -- true`, which
// proves the newuidmap/newgidmap helpers are installed and usable in this user namespace.
export function readiness(info: Info, unshare: boolean): readonly Check[] {
  const host = info.host
  const controllers = host.cgroupControllers ?? []
  const dns = host.networkBackendInfo?.dns
  const rootlessNetwork =
    host.rootlessNetworkCmd ??
    (host.pasta?.executable
      ? "pasta"
      : host.slirp4netns?.executable
        ? "slirp4netns"
        : host.networkBackendInfo?.pasta?.executable
          ? "pasta"
          : host.networkBackendInfo?.slirp4netns?.executable
            ? "slirp4netns"
            : undefined)
  return [
    {
      name: "local",
      status: host.serviceIsRemote ? "fail" : "pass",
      detail: host.serviceIsRemote ? "podman is configured for a remote service" : "local Podman service",
    },
    {
      name: "rootless",
      status: (host.rootless ?? host.security?.rootless) ? "pass" : "fail",
      detail: (host.rootless ?? host.security?.rootless) ? "rootless" : "rootful Podman is not the B2 backend",
    },
    {
      name: "subuid",
      status: covers(host.idMappings?.uidmap, 0) && covers(host.idMappings?.uidmap, 1000) ? "pass" : "fail",
      detail: "UID 0 and 1000 must be mapped in /etc/subuid",
    },
    {
      name: "subgid",
      status: covers(host.idMappings?.gidmap, 0) && covers(host.idMappings?.gidmap, 1000) ? "pass" : "fail",
      detail: "GID 0 and 1000 must be mapped in /etc/subgid",
    },
    {
      name: "newuidmap",
      status: unshare ? "pass" : "fail",
      detail: "podman unshare -- true must succeed; install uidmap/newuidmap/newgidmap",
    },
    {
      name: "cgroup-v2",
      status: host.cgroupVersion === "v2" ? "pass" : "fail",
      detail: `cgroup ${host.cgroupVersion ?? "unknown"}; rootless limits need cgroup v2`,
    },
    {
      name: "cgroup-controllers",
      status: ["cpu", "memory", "pids"].every((name) => controllers.includes(name)) ? "pass" : "fail",
      detail: `cpu, memory and pids must be delegated; found ${controllers.join(", ") || "none"}`,
    },
    {
      name: "cgroup-delegation",
      status: host.cgroupManager === "systemd" && controllers.includes("memory") ? "pass" : "fail",
      detail: "systemd cgroup manager with delegated controllers",
    },
    {
      name: "netavark",
      status: host.networkBackend === "netavark" ? "pass" : "fail",
      detail: `network backend ${host.networkBackend ?? "unknown"}; CNI is not supported`,
    },
    {
      name: "aardvark-dns",
      status: dns?.package?.includes("aardvark") ? "pass" : "fail",
      detail: dns?.package ? `${dns.package} ${dns.version ?? ""}`.trim() : "aardvark-dns was not reported",
    },
    {
      name: "rootless-network",
      status: rootlessNetwork === "pasta" || rootlessNetwork === "slirp4netns" ? "pass" : "fail",
      detail: `rootless network command ${rootlessNetwork ?? "unknown"}; install pasta or slirp4netns`,
    },
    {
      name: "seccomp",
      status: (host.seccompEnabled ?? host.security?.seccompEnabled) ? "pass" : "fail",
      detail:
        (host.seccompEnabled ?? host.security?.seccompEnabled)
          ? "seccomp enabled"
          : "seccomp is disabled in the kernel or Podman build",
    },
  ]
}

// Shared with the WSL2 adapter, which runs the same Podman engine through a distro prefix.
export function inspectWith(command: ForkCyberRuntimeEngine.Command) {
  return (target: string) =>
    command(["inspect", target]).pipe(
      Effect.flatMap((result) => decodeInspect(result.stdout.toString())),
      Effect.map((result) => ({
        id: result[0]!.Id,
        running: result[0]!.State?.Running ?? false,
        labels: result[0]!.Config?.Labels ?? {},
      })),
    )
}

const adapter = (scoped: boolean): ForkCyberRuntimeEngine.Adapter => ({
  backend: "podman",
  engine: "podman",
  label: "Podman",
  provenance: "podman-exec-v1",
  command: (args, input, timeout, capture, allowFailure) => command(args, input, timeout, capture, allowFailure),
  imageArgument: (config) => imageArgument(config.image),
  createArgs,
  inspect: inspectWith(command),
  containerGone: (text) => environmentGone(Buffer.from(text)),
  diagnose: (config) => diagnose(config, scoped),
  scoped: () =>
    scoped
      ? { available: true }
      : {
          available: false,
          reason:
            'Rootless Podman scoped networking is unsupported on this host: the nftables guard, container network join and pinned hosts are not proven. Use network: "none", or run the fork-runtime-podman CI spike and set OPENCYBER_PODMAN_SCOPED=1 only after it passes.',
        },
  engagement: () => ({ available: false, reason: ForkCyberRuntimeContract.ENGAGEMENT_REASON }),
  resolvers: (target) =>
    command(["exec", target, "cat", "/etc/resolv.conf"]).pipe(
      Effect.map((result) =>
        result.stdout
          .toString()
          .split("\n")
          .flatMap((line) => {
            const match = line.match(/^\s*nameserver\s+(\S+)\s*$/)
            return match?.[1] ? [match[1]!] : []
          }),
      ),
    ),
  unavailable: {
    daemon: "Podman is unavailable",
    image: "Configured Kali image is unavailable",
    network: "Scoped Podman networking is unsupported",
  },
})

export function scopedEnabled(): boolean {
  return process.env.OPENCYBER_PODMAN_SCOPED === "1"
}

export function make(
  store: ForkCyberRuntimeContract.Store,
  profile: string,
  configuration: ForkCyberRuntimeContract.Config,
  options: { scoped?: boolean } = {},
) {
  return ForkCyberRuntimeEngine.make(store, profile, configuration, adapter(options.scoped ?? scopedEnabled()))
}

export const diagnose = Effect.fn(function* (config: ForkCyberRuntimeContract.Config, scoped = scopedEnabled()) {
  const daemon = yield* command(["info", "--format", "json"]).pipe(Effect.result)
  if (daemon._tag === "Failure")
    return {
      checked: true,
      engine: "podman",
      daemon: "unavailable",
      image: "not_checked",
      network: "not_checked",
      podman: [],
    } as const
  const parsed = yield* parseInfo(daemon.success.stdout).pipe(Effect.result)
  if (parsed._tag === "Failure")
    return {
      checked: true,
      engine: "podman",
      daemon: "unavailable",
      image: "not_checked",
      network: "not_checked",
      podman: [{ name: "info", status: "fail" as const, detail: String(parsed.failure) }],
    } as const
  const unshare = yield* command(["unshare", "--", "true"]).pipe(Effect.result)
  const checks = readiness(parsed.success, unshare._tag === "Success" && unshare.success.code === 0)
  // An unproven scoped or per-engagement capability is not a daemon failure, but the daemon must still answer.
  if (config.network.kind === "engagement" || (!scoped && config.network.kind === "scoped"))
    return {
      checked: true,
      engine: "podman",
      daemon: "available",
      image: "not_checked",
      network: "unsupported",
      podman: checks,
    } as const
  const image = yield* command(["image", "inspect", "--format", "{{.Id}}", imageArgument(config.image)]).pipe(
    Effect.result,
  )
  const network =
    config.network.kind === "scoped"
      ? yield* command(["network", "inspect", "--format", "{{.Name}}", config.network.name]).pipe(Effect.result)
      : undefined
  return {
    checked: true,
    engine: "podman",
    daemon: "available",
    image: image._tag === "Success" ? "available" : "missing",
    network:
      config.network.kind === "host"
        ? "host"
        : network === undefined
          ? "none"
          : network._tag === "Success"
            ? "available"
            : "missing",
    podman:
      config.network.kind === "host"
        ? [...checks, { name: "host-network", status: "pass" as const, detail: "host networking is available" }]
        : checks,
  } as const
})

// Exported for the argv test. Podman uses its own spellings, never Docker's: host:ip in --add-host, a bare image ID,
// a read-only root without Podman's extra tmpfs mounts, and a cgroup v2 swap cap instead of Docker's --memory-swap.
export function createArgs(input: ForkCyberRuntimeEngine.CreateInput) {
  const { name, owner, policy, config, execution, timeout, options } = input
  const effective = ForkCyberRuntimeContract.limits(config)
  return [
    "create",
    "--name",
    name,
    "--pull",
    "never",
    "--label",
    `${label}=${owner}`,
    "--label",
    `org.opencyber.kind=${options.kind}`,
    "--label",
    `org.opencyber.policy=${policy}`,
    "--label",
    `org.opencyber.execution=${execution}`,
    "--network",
    (options.kind === "environment" ? options.network : undefined) ?? input.networkName,
    ...Object.entries(
      options.kind === "guard" || options.kind === "environment" ? (options.addresses ?? {}) : {},
    ).flatMap(([host, addresses]) => addresses.flatMap((address) => ["--add-host", `${host}:${address}`])),
    "--read-only",
    "--read-only-tmpfs=false",
    "--cap-drop",
    "all",
    ...(options.kind === "guard" ? ["--cap-add", "NET_ADMIN"] : []),
    "--security-opt",
    "no-new-privileges",
    "--user",
    options.kind === "guard" ? "0:0" : "1000:1000",
    "--cpus",
    String(effective.cpus),
    "--memory",
    `${effective.memory_mb}m`,
    "--cgroup-conf",
    "memory.swap.max=0",
    "--pids-limit",
    "128",
    "--ulimit",
    "nofile=1024:1024",
    // Podman rejects uid/gid on tmpfs (containers/podman#29979). The container has one workload user, so a
    // world-writable work tmpfs inside that single-tenant namespace preserves writability without a host mount.
    "--tmpfs",
    `/work:rw,nosuid,nodev,${effective.executable_work ? "exec" : "noexec"},size=${effective.work_mb}m,mode=1777,notmpcopyup`,
    "--tmpfs",
    "/tmp:rw,nosuid,nodev,noexec,size=32m,mode=1777,notmpcopyup",
    "--shm-size",
    "16m",
    "--log-driver",
    "none",
    "--workdir",
    "/work",
    "--env",
    "HOME=/work",
    "--env",
    "TMPDIR=/tmp",
    "--entrypoint",
    "/bin/sleep",
    imageArgument(config.image),
    String(Math.ceil(timeout / 1000) + 120),
  ]
}

// Rootless Podman reports a vanished or stopped container with these forms. Exec errors include the container ID.
export function environmentGone(stderr: Buffer): boolean {
  return /no such (?:object|container)|container state improper|is not running|can only create exec sessions on running containers/i.test(
    stderr.toString(),
  )
}

export function command(
  args: string[],
  input?: string,
  timeout = 30000,
  capture: { stdout: Buffer[]; stderr: Buffer[] } = { stdout: [], stderr: [] },
  allowFailure = false,
) {
  return Effect.tryPromise({
    try: (signal) =>
      new Promise<{ stdout: Buffer; stderr: Buffer; code: number }>((resolve, reject) => {
        const child = spawn("podman", args, { windowsHide: true, stdio: ["pipe", "pipe", "pipe"] })
        const abort = () => {
          child.kill()
          reject(new Error("Podman command interrupted"))
        }
        const timer = setTimeout(() => {
          child.kill()
          reject(new Error("Podman command deadline exceeded"))
        }, timeout)
        signal.addEventListener("abort", abort, { once: true })
        child.once("error", reject)
        child.stdin.on("error", reject)
        const sizes = { stdout: 0, stderr: 0 }
        for (const stream of ["stdout", "stderr"] as const)
          child[stream].on("data", (chunk: Buffer) => {
            const remaining = limit - sizes[stream]
            if (remaining > 0) capture[stream].push(chunk.subarray(0, remaining))
            sizes[stream] += chunk.length
            if (sizes[stream] > limit) {
              child.kill()
              reject(new Error(`Podman ${stream} exceeded 2 MiB`))
            }
          })
        child.once("close", (code) => {
          clearTimeout(timer)
          signal.removeEventListener("abort", abort)
          const stdout = Buffer.concat(capture.stdout)
          const stderr = Buffer.concat(capture.stderr)
          if (code !== 0 && !allowFailure)
            return reject(new Error(`Podman exited ${code}: ${stderr.toString().slice(0, 2000)}`))
          resolve({ stdout, stderr, code: code ?? -1 })
        })
        child.stdin.end(input)
        if (signal.aborted) abort()
      }),
    catch: (error) => (error instanceof Error ? error : new Error(String(error))),
  })
}
