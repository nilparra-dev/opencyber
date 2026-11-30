export * as ForkCyberRuntimeLima from "./lima.js"

import { spawn } from "node:child_process"
import { Effect, Schema } from "effect"
import { ForkCyberRuntimeContract } from "./contract.js"
import { ForkCyberRuntimeEngine } from "./engine.js"
import { ForkCyberRuntimePodman } from "./podman.js"

const limit = ForkCyberRuntimeContract.INPUT_LIMIT

export const DEFAULT_VM = "opencyber-runtime"

export type Settings = ForkCyberRuntimeContract.LimaSettings
export type Probe = (args: readonly string[]) => Effect.Effect<ForkCyberRuntimeEngine.CommandResult, Error>
export type Options = {
  // Exported for injected tests. Production always builds the limactl prefix below.
  command?: ForkCyberRuntimeEngine.Command
  control?: Probe
}

export const SCOPED_REASON =
  'Lima scoped networking is unsupported on this backend: the nftables egress guard, pinned hosts, resolver deny and per-engagement network are B5 work and are not proven. Use network: "none".'

// Lima has no exec command. `limactl shell` runs the guest login shell and quotes every COMMAND argument itself with
// shellescape, so the job argv is a real argument list on the host and never a string we join. --tty=false keeps the
// CLI non-interactive, --workdir / makes the guest cwd deterministic, and -- separates the instance from the command.
export function podmanArgs(vm: string, args: readonly string[]): string[] {
  return ["--tty=false", "shell", "--workdir", "/", vm, "--", "podman", ...args]
}

// Every control argv is fixed. The VM name and template path are operator configuration, never model input.
export function createArgs(vm: string, template: string): string[] {
  return ["--tty=false", "create", "--name", vm, "--mount-none", template]
}
export function startArgs(vm: string): string[] {
  return ["--tty=false", "start", vm]
}
export function stopArgs(vm: string): string[] {
  return ["--tty=false", "stop", vm]
}
export function deleteArgs(vm: string): string[] {
  return ["--tty=false", "delete", "--force", vm]
}
export function listArgs(): string[] {
  return ["--tty=false", "list", "--format", "json"]
}
export function versionArgs(): string[] {
  return ["--version"]
}

export function settings(config: ForkCyberRuntimeContract.Config): Settings {
  return { vm: config.lima?.vm ?? DEFAULT_VM }
}

// "limactl version 2.2.0". Parse the first version number so a localized or prefixed banner still works.
export function version(stdout: Buffer): string | null {
  const match = stdout.toString("utf8").match(/(\d+\.\d+(?:\.\d+){0,3})/)
  if (match?.[1]) return match[1]
  return stdout.toString("utf8").split(/\r?\n/).find((line) => line.trim().length > 0)?.trim() ?? null
}

const Instance = Schema.Struct({
  name: Schema.String,
  status: Schema.optional(Schema.String),
})
export type Instance = typeof Instance.Type
const Instances = Schema.Array(Instance)

// `limactl list --format json` is NDJSON: one object per line, not an array. Accept an array too because the CLI
// documents both the JSON and YAML views and the exact shape has changed between releases.
export function instances(stdout: Buffer): Effect.Effect<readonly Instance[], Error> {
  const text = stdout.toString("utf8").trim()
  if (text === "") return Effect.succeed([])
  if (text.startsWith("["))
    return Schema.decodeUnknownEffect(Schema.fromJsonString(Instances))(text).pipe(
      Effect.mapError((error) => new Error("Unexpected limactl list output: " + String(error))),
    )
  return Effect.forEach(text.split(/\r?\n/).filter((line) => line.trim() !== ""), (line) =>
    Schema.decodeUnknownEffect(Schema.fromJsonString(Instance))(line).pipe(
      Effect.mapError((error) => new Error("Unexpected limactl list output: " + String(error))),
    ),
  )
}

export function state(value: string | undefined): ForkCyberRuntimeContract.LimaStatus["state"] {
  const normalized = value?.trim().toLowerCase()
  if (normalized === "running" || normalized === "stopped" || normalized === "broken") return normalized
  return value === undefined ? null : "unknown"
}

export function findInstance(inventory: readonly Instance[], vm: string) {
  return inventory.find((instance) => instance.name === vm)
}

// A Lima template is reviewed operator input, but it is still data. Refuse anything that is not an explicit
// top-level `mounts: []` so a template cannot silently mount the host home or project directory. This is a strict
// scanner, not a YAML parser: a quoted key, a block list or a second document is refused before limactl sees it.
export function validateTemplate(content: string): { ok: true } | { ok: false; reason: string } {
  const text = content.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n")
  if (text.includes("\0")) return { ok: false, reason: "The template contains a NUL byte" }
  const documents = text.split("\n").filter((line) => /^---(?:\s.*)?$/.test(line)).length
  if (documents > 1) return { ok: false, reason: "Multiple YAML documents are not accepted; keep one template document" }
  const declared = text.split("\n").flatMap((line) => {
    if (/^\s/.test(line)) return []
    const match = line.match(/^mounts\s*:(.*)$/)
    return match === null ? [] : [match[1]!.trim()]
  })
  if (declared.length === 0)
    return {
      ok: false,
      reason: 'The template must declare an explicit top-level "mounts: []"; without it Lima may mount the host home',
    }
  if (declared.length > 1) return { ok: false, reason: 'The template declares "mounts" more than once' }
  if (!/^\[\]\s*(?:#.*)?$/.test(declared[0]!))
    return {
      ok: false,
      reason: 'The template must set a top-level "mounts: []"; found ' + (declared[0] || "(a block list)"),
    }
  return { ok: true }
}

type Outcome =
  | { _tag: "Success"; success: ForkCyberRuntimeEngine.CommandResult }
  | { _tag: "Failure"; failure: Error }

function succeeded(result: Outcome): result is { _tag: "Success"; success: ForkCyberRuntimeEngine.CommandResult } {
  return result._tag === "Success" && result.success.code === 0
}

function detail(result: Outcome) {
  if (result._tag === "Failure") return result.failure.message
  return result.success.stderr.toString("utf8").trim() || "exit " + result.success.code
}

export const control: Probe = (args) =>
  // The first boot downloads an image and runs provisioning, so create and start get their own budget.
  run(
    args,
    undefined,
    args.includes("create") || args.includes("start") ? 15 * 60 * 1000 : 60000,
    undefined,
    true,
  )

export function podmanProbe(configuration: Settings): Probe {
  return (args) => run(podmanArgs(configuration.vm, args), undefined, 300000, undefined, true)
}

export function podmanCommand(configuration: Settings): ForkCyberRuntimeEngine.Command {
  return (args, input, timeout, capture, allowFailure) =>
    run(podmanArgs(configuration.vm, args), input, timeout, capture, allowFailure)
}

function expect(result: ForkCyberRuntimeEngine.CommandResult, label: string): Effect.Effect<void, Error> {
  if (result.code === 0) return Effect.void
  return Effect.fail(
    new Error(
      label +
        " exited " +
        result.code +
        ": " +
        (result.stderr.toString("utf8").trim().slice(0, 2000) || "no error output"),
    ),
  )
}

export function create(vm: string, template: string, command: Probe = control): Effect.Effect<void, Error> {
  return command(createArgs(vm, template)).pipe(Effect.flatMap((result) => expect(result, "limactl create " + vm)))
}

export function start(vm: string, command: Probe = control): Effect.Effect<void, Error> {
  return command(startArgs(vm)).pipe(Effect.flatMap((result) => expect(result, "limactl start " + vm)))
}

export function stop(vm: string, command: Probe = control): Effect.Effect<void, Error> {
  return command(stopArgs(vm)).pipe(Effect.flatMap((result) => expect(result, "limactl stop " + vm)))
}

// Only the VM this installer created is deleted. `--force` is Lima's documented way to stop and remove an instance
// in one step; the caller checks ownership before calling this.
export function remove(vm: string, command: Probe = control): Effect.Effect<void, Error> {
  return command(deleteArgs(vm)).pipe(Effect.flatMap((result) => expect(result, "limactl delete " + vm)))
}

export type ProbeResult = {
  lima: ForkCyberRuntimeContract.LimaStatus
  daemon: "available" | "unavailable"
  image: "available" | "missing" | "not_checked"
  network: "none" | "unsupported" | "not_checked"
  checks: readonly { name: string; status: "pass" | "fail" | "skip"; detail: string }[]
  info?: ForkCyberRuntimePodman.Info
  // True when the probe started the VM. Status reports this local effect instead of hiding it.
  started: boolean
  error: string | null
}

export type DiagnoseOptions = {
  podman?: Probe
  control?: Probe
  // Status computes the engine checks here and lets the shared report inspect the image, so it asks for no image
  // inspection instead of running it twice.
  image?: boolean
}

// Read-only from the container's point of view: it may start the managed VM, then reads Podman info, but it never
// creates a container, pulls an image or imports anything.
export const probe = Effect.fn("ForkCyberRuntimeLima.probe")(function* (
  config: ForkCyberRuntimeContract.Config,
  options: DiagnoseOptions = {},
) {
  const configuration = settings(config)
  const controlCommand = options.control ?? control
  const podman = options.podman ?? podmanProbe(configuration)
  const versionResult = yield* controlCommand(versionArgs()).pipe(Effect.result)
  const listResult = yield* controlCommand(listArgs()).pipe(Effect.result)
  const available = succeeded(versionResult) || succeeded(listResult)
  const parsedVersion = succeeded(versionResult) ? version(versionResult.success.stdout) : null
  const inventory = succeeded(listResult)
    ? yield* instances(listResult.success.stdout).pipe(Effect.result)
    : undefined
  const found =
    inventory?._tag === "Success" ? findInstance(inventory.success, configuration.vm) : undefined
  const lima: ForkCyberRuntimeContract.LimaStatus = {
    available,
    version: parsedVersion,
    vm: configuration.vm,
    present: found !== undefined,
    state: found === undefined ? null : state(found.status),
    error: null,
  }
  const checks: { name: string; status: "pass" | "fail" | "skip"; detail: string }[] = [
    {
      name: "lima",
      status: available ? "pass" : "fail",
      detail: available ? "Lima " + (parsedVersion ?? "responds") : "limactl is unavailable",
    },
    {
      name: "lima-vm",
      status: found !== undefined ? "pass" : "fail",
      detail:
        found !== undefined
          ? "VM " + configuration.vm + " " + (lima.state === "running" ? "running" : "present")
          : "VM " + configuration.vm + " is not present",
    },
  ]
  if (!available)
    return {
      lima: { ...lima, error: "limactl is unavailable" },
      daemon: "unavailable" as const,
      image: "not_checked" as const,
      network: "not_checked" as const,
      checks,
      started: false,
      error: "Lima is unavailable: " + detail(versionResult),
    }
  if (inventory === undefined || inventory._tag === "Failure") {
    const error =
      inventory === undefined
        ? "limactl list did not answer: " + detail(listResult)
        : inventory.failure.message
    return {
      lima: { ...lima, error },
      daemon: "unavailable" as const,
      image: "not_checked" as const,
      network: "not_checked" as const,
      checks,
      started: false,
      error,
    }
  }
  if (found === undefined) {
    const error = "The managed Lima VM " + configuration.vm + " is not present"
    return {
      lima: { ...lima, error },
      daemon: "unavailable" as const,
      image: "not_checked" as const,
      network: "not_checked" as const,
      checks,
      started: false,
      error,
    }
  }

  // `limactl shell` does not start a stopped instance. Starting it is the one disclosed local effect of status.
  const started = lima.state !== "running"
  if (started) {
    const startedResult = yield* controlCommand(startArgs(configuration.vm)).pipe(Effect.result)
    if (!succeeded(startedResult)) {
      const error = "The managed Lima VM " + configuration.vm + " could not start: " + detail(startedResult)
      return {
        lima: { ...lima, error },
        daemon: "unavailable" as const,
        image: "not_checked" as const,
        network: "not_checked" as const,
        checks: [...checks, { name: "lima-start", status: "fail" as const, detail: detail(startedResult) }],
        started: false,
        error,
      }
    }
    lima.state = "running"
  }

  const info = yield* podman(["info", "--format", "json"]).pipe(Effect.result)
  if (!succeeded(info)) {
    const error = "Podman is unavailable in the Lima VM " + configuration.vm + ": " + detail(info)
    return {
      lima: { ...lima, error },
      daemon: "unavailable" as const,
      image: "not_checked" as const,
      network: "not_checked" as const,
      checks: [...checks, { name: "podman-info", status: "fail" as const, detail: detail(info) }],
      started,
      error,
    }
  }
  const parsed = yield* ForkCyberRuntimePodman.parseInfo(info.success.stdout).pipe(Effect.result)
  if (parsed._tag === "Failure") {
    return {
      lima: { ...lima, error: String(parsed.failure) },
      daemon: "unavailable" as const,
      image: "not_checked" as const,
      network: "not_checked" as const,
      checks: [...checks, { name: "info", status: "fail" as const, detail: String(parsed.failure) }],
      started,
      error: String(parsed.failure),
    }
  }
  const unshare = yield* podman(["unshare", "--", "true"]).pipe(Effect.result)
  const readinessChecks = [...checks, ...ForkCyberRuntimePodman.readiness(parsed.success, succeeded(unshare))]
  if (config.network.kind !== "none")
    return {
      lima,
      daemon: "available" as const,
      image: "not_checked" as const,
      network: "unsupported" as const,
      checks: [
        ...readinessChecks,
        {
          name: config.network.kind === "engagement" ? "engagement" : "scoped",
          status: "fail" as const,
          detail:
            config.network.kind === "engagement" ? ForkCyberRuntimeContract.ENGAGEMENT_REASON : SCOPED_REASON,
        },
      ],
      info: parsed.success,
      started,
      error: null,
    }
  if (options.image === false)
    return {
      lima,
      daemon: "available" as const,
      image: "not_checked" as const,
      network: "none" as const,
      checks: readinessChecks,
      info: parsed.success,
      started,
      error: null,
    }
  const image = yield* podman([
    "image",
    "inspect",
    "--format",
    "{{.Id}}",
    ForkCyberRuntimePodman.imageArgument(config.image),
  ]).pipe(Effect.result)
  return {
    lima,
    daemon: "available" as const,
    image: succeeded(image) ? ("available" as const) : ("missing" as const),
    network: "none" as const,
    checks: readinessChecks,
    info: parsed.success,
    started,
    error: null,
  }
})

export const diagnose = Effect.fn("ForkCyberRuntimeLima.diagnose")(function* (
  config: ForkCyberRuntimeContract.Config,
  options: DiagnoseOptions = {},
) {
  const result = yield* probe(config, options)
  return {
    checked: true as const,
    engine: "podman" as const,
    daemon: result.daemon,
    image: result.image,
    network: result.network,
    podman: result.checks,
    lima: result.lima,
  }
})

function adapter(configuration: ForkCyberRuntimeContract.Config, options: Options): ForkCyberRuntimeEngine.Adapter {
  const resolved = settings(configuration)
  const command = options.command ?? podmanCommand(resolved)
  const controlCommand = options.control ?? control
  const readOnly: Probe = (args) => command([...args])
  return {
    backend: "lima",
    engine: "podman",
    label: "Lima Podman",
    provenance: "lima-podman-exec-v1",
    command,
    createArgs: ForkCyberRuntimePodman.createArgs,
    imageArgument: (config) => ForkCyberRuntimePodman.imageArgument(config.image),
    inspect: ForkCyberRuntimePodman.inspectWith(command),
    containerGone: (text) => ForkCyberRuntimePodman.environmentGone(Buffer.from(text)),
    diagnose: (config) => diagnose(config, { podman: readOnly, control: controlCommand }),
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
    // Idle shutdown stops the managed VM. It never deletes it and never names another instance.
    shutdown: () => stop(resolved.vm, controlCommand),
    unavailable: {
      daemon: "The managed Lima VM is unavailable",
      image: "Configured Kali image is unavailable in the managed Lima VM",
      network: "Lima scoped networking is unsupported",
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

// The only process boundary. limactl receives a pre-built argv array; a cancelled call kills that limactl process
// and nothing else. The guest command may outlive the SSH client until the engine's cleanup removes the container.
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
        const child = spawn("limactl", [...args], { windowsHide: true, stdio: ["pipe", "pipe", "pipe"] })
        const abort = () => {
          child.kill()
          reject(new Error("Lima command interrupted"))
        }
        const timer = setTimeout(() => {
          child.kill()
          reject(new Error("Lima command deadline exceeded"))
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
              reject(new Error("Lima " + stream + " exceeded 2 MiB"))
            }
          })
        child.once("close", (code) => {
          clearTimeout(timer)
          signal.removeEventListener("abort", abort)
          const stdout = Buffer.concat(capture.stdout)
          const stderr = Buffer.concat(capture.stderr)
          if (code !== 0 && !allowFailure)
            return reject(
              new Error("limactl exited " + code + ": " + stderr.toString("utf8").slice(0, 2000)),
            )
          resolve({ stdout, stderr, code: code ?? -1 })
        })
        child.stdin.end(input)
        if (signal.aborted) abort()
      }),
    catch: (error) => (error instanceof Error ? error : new Error(String(error))),
  })
}
