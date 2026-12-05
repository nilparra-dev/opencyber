export * as ForkCyberRuntimeWsl from "./wsl.js"

import { spawn } from "node:child_process"
import { Effect } from "effect"
import { ForkCyberRuntimeContract } from "./contract.js"
import { ForkCyberRuntimeEngine } from "./engine.js"
import { ForkCyberRuntimePodman } from "./podman.js"

const limit = ForkCyberRuntimeContract.INPUT_LIMIT

export const DEFAULT_DISTRO = "opencyber-runtime"
export const DEFAULT_USER = "opencyber"
// Written by the published rootfs so a retry after a failed pull can adopt the distro it already imported.
export const MARKER = "opencyber-runtime-v1"

export type Settings = ForkCyberRuntimeContract.WslSettings
export type Probe = (args: readonly string[]) => Effect.Effect<ForkCyberRuntimeEngine.CommandResult, Error>
export type Options = {
  // Exported for injected tests. Production always builds the WSL2 prefix below.
  command?: ForkCyberRuntimeEngine.Command
  control?: Probe
}

// One prefix function for every Podman call. The distro and user are operator configuration, never model input.
// --exec is deliberate: plain -- runs the rest through the distro's default shell, which re-splits and interprets
// model argv (pipes, semicolons and braces). --exec gives wsl.exe a real argv boundary, so no shell is involved.
// WSL's --exec does not run a login session, so it does not set XDG_RUNTIME_DIR or the user bus. Podman needs both
// to use the systemd cgroup manager and the rootless user manager. The managed rootfs creates the user with UID 1000.
export function podmanArgs(distro: string, user: string, args: readonly string[]): string[] {
  return [
    "-d",
    distro,
    "-u",
    user,
    "--exec",
    "env",
    "XDG_RUNTIME_DIR=/run/user/1000",
    "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
    "podman",
    ...args,
  ]
}

// Fixed control argv. None of these accept a value that a job or the model can influence.
export function importArgs(distro: string, directory: string, rootfs: string): string[] {
  return ["--import", distro, directory, rootfs, "--version", "2"]
}
export function terminateArgs(distro: string): string[] {
  return ["--terminate", distro]
}
export function unregisterArgs(distro: string): string[] {
  return ["--unregister", distro]
}
// Presence checks never run a container. An imported distro's default user is root; the requested user is separate.
export function presenceArgs(distro: string): string[] {
  return ["-d", distro, "--exec", "true"]
}
export function userArgs(distro: string, user: string): string[] {
  return ["-d", distro, "-u", user, "--exec", "true"]
}
// Rootless Podman needs a delegated cgroup for the user. The managed rootfs boots systemd; linger makes that
// delegation survive without an interactive login.
export function lingerArgs(distro: string, user: string): string[] {
  return ["-d", distro, "-u", "root", "--exec", "loginctl", "enable-linger", user]
}
export function lingerCheckArgs(distro: string, user: string): string[] {
  return ["-d", distro, "-u", "root", "--exec", "loginctl", "show-user", user, "-p", "Linger"]
}
export function systemdWaitArgs(distro: string): string[] {
  return ["-d", distro, "-u", "root", "--exec", "systemctl", "is-system-running", "--wait"]
}
export function uidArgs(distro: string, user: string): string[] {
  return ["-d", distro, "-u", "root", "--exec", "id", "-u", user]
}
export function markerArgs(distro: string): string[] {
  return ["-d", distro, "--exec", "cat", "/etc/opencyber-runtime"]
}
export function versionArgs(): string[] {
  return ["--version"]
}
export function statusArgs(): string[] {
  return ["--status"]
}

export function settings(config: ForkCyberRuntimeContract.Config): Settings {
  return {
    distro: config.wsl?.distro ?? DEFAULT_DISTRO,
    user: config.wsl?.user ?? DEFAULT_USER,
  }
}

// wsl.exe writes UTF-16LE on Windows, with or without a BOM, and some older releases use UTF-8. Detect the NUL pattern
// instead of assuming one encoding, so a localized version banner still parses.
export function decode(value: Buffer): string {
  if (value.length >= 2 && value[0] === 0xff && value[1] === 0xfe) return value.subarray(2).toString("utf16le")
  const sample = value.subarray(0, 64)
  const zeros = sample.reduce((count, byte, index) => count + (index % 2 === 1 && byte === 0 ? 1 : 0), 0)
  return zeros > sample.length / 4 ? value.toString("utf16le") : value.toString("utf8")
}

// The banner is localized ("Versión de WSL: 2.7.14.0"). The first dotted version number is the WSL version.
export function version(stdout: Buffer): string | null {
  const text = decode(stdout)
  const match = text.match(/\b(\d+\.\d+(?:\.\d+){0,3})\b/)
  if (match?.[1]) return match[1]
  return text.split(/\r?\n/).find((line) => line.trim().length > 0)?.trim() ?? null
}

type Outcome =
  | { _tag: "Success"; success: ForkCyberRuntimeEngine.CommandResult }
  | { _tag: "Failure"; failure: Error }

function succeeded(result: Outcome): result is { _tag: "Success"; success: ForkCyberRuntimeEngine.CommandResult } {
  return result._tag === "Success" && result.success.code === 0
}

function detail(result: Outcome) {
  if (result._tag === "Failure") return result.failure.message
  return decode(result.success.stderr).trim() || "exit " + result.success.code
}

export const control: Probe = (args) =>
  // An import of a multi-gigabyte rootfs is the only slow control call.
  run(args, undefined, args[0] === "--import" ? 15 * 60 * 1000 : 60000, undefined, true)

export function podmanProbe(configuration: Settings): Probe {
  return (args) => run(podmanArgs(configuration.distro, configuration.user, args), undefined, 300000, undefined, true)
}

export function cosignArgs(distro: string, user: string, args: readonly string[]): string[] {
  return ["-d", distro, "-u", user, "--exec", "cosign", ...args]
}

// The signed rootfs carries its own cosign, so signature verification never depends on a host binary.
export function cosignProbe(configuration: Settings): Probe {
  return (args) => run(cosignArgs(configuration.distro, configuration.user, args), undefined, 300000, undefined, true)
}

export function podmanCommand(configuration: Settings): ForkCyberRuntimeEngine.Command {
  return (args, input, timeout, capture, allowFailure) =>
    run(podmanArgs(configuration.distro, configuration.user, args), input, timeout, capture, allowFailure)
}

export function present(distro: string, command: Probe = control) {
  return command(presenceArgs(distro)).pipe(Effect.map((result) => result.code === 0))
}

export function userPresent(distro: string, user: string, command: Probe = control) {
  return command(userArgs(distro, user)).pipe(Effect.map((result) => result.code === 0))
}

export function importRootfs(input: {
  distro: string
  directory: string
  rootfs: string
  control?: Probe
}): Effect.Effect<void, Error> {
  const command = input.control ?? control
  return command(importArgs(input.distro, input.directory, input.rootfs)).pipe(
    Effect.flatMap((result) =>
      result.code === 0
        ? Effect.void
        : Effect.fail(
            new Error(
              "wsl --import " +
                input.distro +
                " exited " +
                result.code +
                ": " +
                (decode(result.stderr).trim().slice(0, 2000) || "no error output"),
            ),
          ),
    ),
  )
}

export function unregister(distro: string, command: Probe = control): Effect.Effect<void, Error> {
  return command(unregisterArgs(distro)).pipe(
    Effect.flatMap((result) =>
      result.code === 0
        ? Effect.void
        : Effect.fail(
            new Error(
              "wsl --unregister " +
                distro +
                " exited " +
                result.code +
                ": " +
                (decode(result.stderr).trim().slice(0, 2000) || "no error output"),
            ),
          ),
    ),
  )
}

export function terminate(distro: string, command: Probe = control): Effect.Effect<void, Error> {
  return command(terminateArgs(distro)).pipe(
    Effect.flatMap((result) =>
      result.code === 0
        ? Effect.void
        : Effect.fail(
            new Error(
              "wsl --terminate " +
                distro +
                " exited " +
                result.code +
                ": " +
                (decode(result.stderr).trim().slice(0, 2000) || "no error output"),
            ),
          ),
    ),
  )
}

export const SCOPED_REASON =
  'WSL2 scoped networking is unsupported on this backend: mirrored networking, the nftables egress guard, pinned hosts and the resolver deny are B5 work and are not proven. Use network: "none".'

export type DiagnoseOptions = { podman?: Probe; control?: Probe }

// Read-only from the container's point of view: it starts the managed distro and reads Podman's info, but never
// creates a container. It is the WSL2 analogue of the B2 Podman diagnosis.
export const diagnose = Effect.fn("ForkCyberRuntimeWsl.diagnose")(function* (
  config: ForkCyberRuntimeContract.Config,
  options: DiagnoseOptions = {},
) {
  const configuration = settings(config)
  const command = options.control ?? control
  const podman = options.podman ?? podmanProbe(configuration)
  const versionResult = yield* command(versionArgs()).pipe(Effect.result)
  const statusResult = yield* command(statusArgs()).pipe(Effect.result)
  const distro = yield* command(presenceArgs(configuration.distro)).pipe(Effect.result)
  const user = yield* command(userArgs(configuration.distro, configuration.user)).pipe(Effect.result)
  const available = succeeded(versionResult) || succeeded(statusResult) || succeeded(distro) || succeeded(user)
  const present = succeeded(distro) || succeeded(user)
  const userPresent = succeeded(user)
  const parsedVersion = succeeded(versionResult) ? version(versionResult.success.stdout) : null
  const wsl: ForkCyberRuntimeContract.WslStatus = {
    available,
    version: parsedVersion,
    distro: configuration.distro,
    user: configuration.user,
    present,
    user_present: userPresent,
    error: null,
  }
  const checks: { name: string; status: "pass" | "fail" | "skip"; detail: string }[] = [
    {
      name: "wsl",
      status: available ? "pass" : "fail",
      detail: available ? "WSL " + (parsedVersion ?? "responds") : "wsl.exe is unavailable",
    },
    {
      name: "wsl-distro",
      status: present ? "pass" : "fail",
      detail: present
        ? "distro " + configuration.distro + " present"
        : "distro " + configuration.distro + " is not present",
    },
    {
      name: "wsl-user",
      status: userPresent ? "pass" : "fail",
      detail: userPresent
        ? "user " + configuration.user + " present"
        : "user " + configuration.user + " is not present in " + configuration.distro,
    },
  ]
  if (!available)
    return {
      checked: true,
      engine: "podman",
      daemon: "unavailable",
      image: "not_checked",
      network: "not_checked",
      podman: checks,
      wsl: { ...wsl, error: "wsl.exe is unavailable" },
    } as const
  if (!present || !userPresent)
    return {
      checked: true,
      engine: "podman",
      daemon: "unavailable",
      image: "not_checked",
      network: "not_checked",
      podman: checks,
      wsl: {
        ...wsl,
        error: !present
          ? "The managed WSL2 distro " + configuration.distro + " is not present"
          : "The managed WSL2 distro " + configuration.distro + " does not contain user " + configuration.user,
      },
    } as const
  const info = yield* podman(["info", "--format", "json"]).pipe(Effect.result)
  if (!succeeded(info))
    return {
      checked: true,
      engine: "podman",
      daemon: "unavailable",
      image: "not_checked",
      network: "not_checked",
      podman: [...checks, { name: "podman-info", status: "fail" as const, detail: detail(info) }],
      wsl: { ...wsl, error: "Podman is unavailable in " + configuration.distro + ": " + detail(info) },
    } as const
  const parsed = yield* ForkCyberRuntimePodman.parseInfo(info.success.stdout).pipe(Effect.result)
  if (parsed._tag === "Failure")
    return {
      checked: true,
      engine: "podman",
      daemon: "unavailable",
      image: "not_checked",
      network: "not_checked",
      podman: [...checks, { name: "info", status: "fail" as const, detail: String(parsed.failure) }],
      wsl: { ...wsl, error: String(parsed.failure) },
    } as const
  const unshare = yield* podman(["unshare", "--", "true"]).pipe(Effect.result)
  const readiness = ForkCyberRuntimePodman.readiness(parsed.success, succeeded(unshare))
  const readinessChecks = [...checks, ...readiness]
  if (config.network.kind === "scoped" || config.network.kind === "engagement")
    return {
      checked: true,
      engine: "podman",
      daemon: "available",
      image: "not_checked",
      network: "unsupported",
      podman: [
        ...readinessChecks,
        {
          name: config.network.kind === "engagement" ? "engagement" : "scoped",
          status: "fail" as const,
          detail: config.network.kind === "engagement" ? ForkCyberRuntimeContract.ENGAGEMENT_REASON : SCOPED_REASON,
        },
      ],
      wsl,
    } as const
  const image = yield* podman([
    "image",
    "inspect",
    "--format",
    "{{.Id}}",
    ForkCyberRuntimePodman.imageArgument(config.image),
  ]).pipe(Effect.result)
  return {
    checked: true,
    engine: "podman",
    daemon: "available",
    image: succeeded(image) ? ("available" as const) : ("missing" as const),
    network: config.network.kind === "host" ? ("host" as const) : ("none" as const),
    podman:
      config.network.kind === "host"
        ? [
            ...readinessChecks,
            {
              name: "host-network",
              status: "pass" as const,
              detail: "host networking shares the WSL2 VM network; no scope guard, byte budget or callback",
            },
          ]
        : readinessChecks,
    wsl,
  } as const
})

function adapter(configuration: ForkCyberRuntimeContract.Config, options: Options): ForkCyberRuntimeEngine.Adapter {
  const resolved = settings(configuration)
  const command = options.command ?? podmanCommand(resolved)
  const controlCommand = options.control ?? control
  // The engine probe wrapper adapts a full command to the read-only probe shape used by diagnosis.
  const probe: Probe = (args) => command([...args])
  return {
    backend: "wsl",
    engine: "podman",
    label: "WSL2 Podman",
    provenance: "wsl2-podman-exec-v1",
    command,
    createArgs: ForkCyberRuntimePodman.createArgs,
    imageArgument: (config) => ForkCyberRuntimePodman.imageArgument(config.image),
    inspect: ForkCyberRuntimePodman.inspectWith(command),
    containerGone: (text) => ForkCyberRuntimePodman.environmentGone(Buffer.from(text)),
    diagnose: (config) => diagnose(config, { podman: probe, control: controlCommand }),
    scoped: () => ({ available: false, reason: SCOPED_REASON }),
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
    // Idle shutdown only terminates the managed distro. It never unregisters it and never touches another distro.
    shutdown: () => terminate(resolved.distro, controlCommand),
    unavailable: {
      daemon: "The managed WSL2 distro is unavailable",
      image: "Configured Kali image is unavailable in the managed WSL2 distro",
      network: "WSL2 scoped networking is unsupported",
    },
  }
}

export function make(
  store: ForkCyberRuntimeContract.Store,
  profile: string,
  configuration: ForkCyberRuntimeContract.Config,
  options: Options = {},
) {
  return ForkCyberRuntimeEngine.make(store, profile, configuration, adapter(configuration, options))
}

// The only process boundary. wsl.exe receives a pre-built argv array; a cancelled call kills that wsl.exe process
// and nothing else, so another distro (or the user's default distro) is unaffected.
export function run(
  args: readonly string[],
  input?: string,
  timeout = 60000,
  capture: { stdout: Buffer[]; stderr: Buffer[] } = { stdout: [], stderr: [] },
  allowFailure = false,
) {
  return Effect.tryPromise({
    try: (signal) =>
      new Promise<ForkCyberRuntimeEngine.CommandResult>((resolve, reject) => {
        const child = spawn("wsl.exe", [...args], { windowsHide: true, stdio: ["pipe", "pipe", "pipe"] })
        const abort = () => {
          child.kill()
          reject(new Error("WSL command interrupted"))
        }
        const timer = setTimeout(() => {
          child.kill()
          reject(new Error("WSL command deadline exceeded"))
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
              reject(new Error("WSL " + stream + " exceeded 2 MiB"))
            }
          })
        child.once("close", (code) => {
          clearTimeout(timer)
          signal.removeEventListener("abort", abort)
          const stdout = Buffer.concat(capture.stdout)
          const stderr = Buffer.concat(capture.stderr)
          if (code !== 0 && !allowFailure)
            return reject(new Error("wsl.exe exited " + code + ": " + decode(stderr).slice(0, 2000)))
          resolve({ stdout, stderr, code: code ?? -1 })
        })
        child.stdin.end(input)
        if (signal.aborted) abort()
      }),
    catch: (error) => (error instanceof Error ? error : new Error(String(error))),
  })
}
