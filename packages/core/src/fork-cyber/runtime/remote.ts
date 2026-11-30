export * as ForkCyberRuntimeRemote from "./remote.js"

// Optional tier 3 backend: the B2 Podman lifecycle on an operator-managed SSH host. It is not a microVM, it does not
// isolate hostile artifacts from the remote kernel, and it implements no Firecracker, Kata or gVisor tier. Only
// network: "none" is supported because no remote scoped-network path is proven.
import { spawn } from "node:child_process"
import { Effect } from "effect"
import { ForkCyberRuntimeContract } from "./contract.js"
import { ForkCyberRuntimeEngine } from "./engine.js"
import { ForkCyberRuntimePodman } from "./podman.js"

const limit = ForkCyberRuntimeContract.INPUT_LIMIT

export type Settings = ForkCyberRuntimeContract.RemoteSettings
export type Probe = (args: readonly string[]) => Effect.Effect<ForkCyberRuntimeEngine.CommandResult, Error>
export type Options = {
  // Exported for injected tests. Production always builds the fixed SSH prefix below.
  command?: ForkCyberRuntimeEngine.Command
  ssh?: Probe
  podman?: Probe
}

export const MISSING_SETTINGS =
  "The remote backend requires operator-supplied remote host and user settings; no model or job input can select them"

export const SCOPED_REASON =
  'Remote scoped networking is unsupported on this backend: the nftables egress guard, pinned hosts, resolver deny and per-engagement network have no proven remote path. Use network: "none".'

export const ENGAGEMENT_REASON =
  'The per-engagement network and runtime callbacks are unavailable on the remote backend until a remote network path is proven. Use network: "none".'

export function settings(configuration: ForkCyberRuntimeContract.Config): Settings | undefined {
  return configuration.remote
}

// One POSIX single-quote token. A single quote cannot end the token early; it becomes the four-character sequence
// quote-backslash-quote-quote, which the remote shell reads as a literal quote inside the same argument.
export function shellQuote(value: string): string {
  return "'" + value.replaceAll("'", "'\\''") + "'"
}

// SSH joins the remaining argv elements with spaces and hands the result to the remote login shell. The command is one
// element, and every Podman argument is quoted separately, so job argv can never become shell syntax. The podman
// executable itself is a fixed literal.
export function remoteCommand(args: readonly string[]): string {
  return ["podman", ...args.map(shellQuote)].join(" ")
}

// The fixed SSH trust boundary. BatchMode disables interactive prompts, StrictHostKeyChecking=yes refuses an unknown
// key, and there is no agent forwarding, no host-key bypass and no /dev/null known-hosts file.
export function sshArgs(configuration: Settings, command: string): string[] {
  return [
    "-T",
    "-o",
    "BatchMode=yes",
    "-o",
    "StrictHostKeyChecking=yes",
    ...(configuration.known_hosts === undefined
      ? []
      : ["-o", "UserKnownHostsFile=" + configuration.known_hosts]),
    ...(configuration.identity === undefined ? [] : ["-i", configuration.identity]),
    ...(configuration.port === undefined ? [] : ["-p", String(configuration.port)]),
    configuration.user + "@" + configuration.host,
    command,
  ]
}

export function podmanArgs(configuration: Settings, args: readonly string[]): string[] {
  return sshArgs(configuration, remoteCommand(args))
}

// "ssh -V" writes "OpenSSH_9.6p1, OpenSSL ..." to stderr and exits 0. Keep the first OpenSSH token so status can name
// the local client without pretending it is the remote server version.
export function version(stdout: Buffer, stderr: Buffer): string | null {
  const text = stdout.toString("utf8") + "\n" + stderr.toString("utf8")
  const match = text.match(/OpenSSH[_-]?[0-9][A-Za-z0-9._-]*/i)
  if (match?.[0]) return match[0]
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
  return result.success.stderr.toString("utf8").trim() || "exit " + result.success.code
}

export const control: Probe = (args) => run(args, undefined, 60000, undefined, true)

export function podmanProbe(configuration: Settings | undefined): Probe {
  return (args) => podmanCommand(configuration)([...args], undefined, 300000, undefined, true)
}

export function podmanCommand(configuration: Settings | undefined): ForkCyberRuntimeEngine.Command {
  return (args, input, timeout, capture, allowFailure) => {
    if (configuration === undefined) return Effect.fail(new Error(MISSING_SETTINGS))
    return run(podmanArgs(configuration, args), input, timeout, capture, allowFailure)
  }
}

export function resolversWith(command: ForkCyberRuntimeEngine.Command) {
  return (target: string) =>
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
    )
}

export type DiagnoseOptions = {
  podman?: Probe
  control?: Probe
  // Status computes the engine checks here and lets the shared report inspect the image, so it asks for no image
  // inspection instead of running it twice.
  image?: boolean
}

// Read-only: it proves local ssh, reads the remote Podman info and the B2 readiness checks, and may inspect the image.
// It never starts a container, pulls an image or changes the remote host.
export const probe = Effect.fn("ForkCyberRuntimeRemote.probe")(function* (
  configuration: ForkCyberRuntimeContract.Config,
  options: DiagnoseOptions = {},
) {
  const resolved = settings(configuration)
  if (resolved === undefined)
    return {
      remote: {
        available: false,
        version: null,
        host: null,
        user: null,
        port: null,
        podman: "not_checked" as const,
        rootless: null,
        error: MISSING_SETTINGS,
      },
      daemon: "unavailable" as const,
      image: "not_checked" as const,
      network: "not_checked" as const,
      checks: [{ name: "remote-settings", status: "fail" as const, detail: MISSING_SETTINGS }],
      info: undefined,
      error: MISSING_SETTINGS,
    }
  const controlCommand = options.control ?? control
  const sshResult = yield* controlCommand(["-V"]).pipe(Effect.result)
  const available = succeeded(sshResult)
  const sshVersion = available && sshResult._tag === "Success" ? version(sshResult.success.stdout, sshResult.success.stderr) : null
  const remote: ForkCyberRuntimeContract.RemoteStatus = {
    available,
    version: sshVersion,
    host: resolved.host,
    user: resolved.user,
    port: resolved.port ?? null,
    podman: "not_checked",
    rootless: null,
    error: null,
  }
  const checks: { name: string; status: "pass" | "fail" | "skip"; detail: string }[] = [
    {
      name: "ssh",
      status: available ? "pass" : "fail",
      detail: available ? "local SSH client " + (sshVersion ?? "responds") : detail(sshResult),
    },
  ]
  if (!available)
    return {
      remote: { ...remote, error: "The local ssh client is unavailable: " + detail(sshResult) },
      daemon: "unavailable" as const,
      image: "not_checked" as const,
      network: "not_checked" as const,
      checks,
      info: undefined,
      error: "The local ssh client is unavailable: " + detail(sshResult),
    }

  const podman = options.podman ?? podmanProbe(resolved)
  const info = yield* podman(["info", "--format", "json"]).pipe(Effect.result)
  if (!succeeded(info)) {
    const error = "Remote Podman is unavailable at " + resolved.user + "@" + resolved.host + ": " + detail(info)
    return {
      remote: { ...remote, podman: "unavailable" as const, error },
      daemon: "unavailable" as const,
      image: "not_checked" as const,
      network: "not_checked" as const,
      checks: [...checks, { name: "podman-info", status: "fail" as const, detail: detail(info) }],
      info: undefined,
      error,
    }
  }
  const parsed = yield* ForkCyberRuntimePodman.parseInfo(info.success.stdout).pipe(Effect.result)
  if (parsed._tag === "Failure") {
    const error = "Remote Podman returned unreadable info: " + String(parsed.failure)
    return {
      remote: { ...remote, podman: "unavailable" as const, error },
      daemon: "unavailable" as const,
      image: "not_checked" as const,
      network: "not_checked" as const,
      checks: [...checks, { name: "info", status: "fail" as const, detail: String(parsed.failure) }],
      info: undefined,
      error,
    }
  }
  const unshare = yield* podman(["unshare", "--", "true"]).pipe(Effect.result)
  const readiness = ForkCyberRuntimePodman.readiness(parsed.success, succeeded(unshare))
  const rootless = parsed.success.host.rootless ?? parsed.success.host.security?.rootless ?? null
  const ready = { ...remote, podman: "available" as const, rootless }
  if (configuration.network.kind !== "none")
    return {
      remote: ready,
      daemon: "available" as const,
      image: "not_checked" as const,
      network: "unsupported" as const,
      checks: [
        ...checks,
        ...readiness,
        {
          name: configuration.network.kind === "engagement" ? "engagement" : "scoped",
          status: "fail" as const,
          detail: configuration.network.kind === "engagement" ? ENGAGEMENT_REASON : SCOPED_REASON,
        },
      ],
      info: parsed.success,
      error: null,
    }
  if (options.image === false)
    return {
      remote: ready,
      daemon: "available" as const,
      image: "not_checked" as const,
      network: "none" as const,
      checks: [...checks, ...readiness],
      info: parsed.success,
      error: null,
    }
  const image = yield* podman([
    "image",
    "inspect",
    "--format",
    "{{.Id}}",
    ForkCyberRuntimePodman.imageArgument(configuration.image),
  ]).pipe(Effect.result)
  return {
    remote: ready,
    daemon: "available" as const,
    image: succeeded(image) ? ("available" as const) : ("missing" as const),
    network: "none" as const,
    checks: [...checks, ...readiness],
    info: parsed.success,
    error: null,
  }
})

export const diagnose = Effect.fn("ForkCyberRuntimeRemote.diagnose")(function* (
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
    remote: result.remote,
  }
})

function adapter(configuration: ForkCyberRuntimeContract.Config, options: Options): ForkCyberRuntimeEngine.Adapter {
  const resolved = settings(configuration)
  const command = options.command ?? podmanCommand(resolved)
  const controlCommand = options.ssh ?? control
  const readOnly: Probe = (args) => command([...args])
  return {
    backend: "remote",
    engine: "podman",
    label: "Remote Podman",
    provenance: "remote-podman-ssh-v1",
    command,
    createArgs: ForkCyberRuntimePodman.createArgs,
    imageArgument: (config) => ForkCyberRuntimePodman.imageArgument(config.image),
    inspect: ForkCyberRuntimePodman.inspectWith(command),
    containerGone: (text) => ForkCyberRuntimePodman.environmentGone(Buffer.from(text)),
    diagnose: (config) => diagnose(config, { podman: readOnly, control: controlCommand }),
    scoped: () => ({ available: false, reason: SCOPED_REASON }),
    engagement: () => ({ available: false, reason: ENGAGEMENT_REASON }),
    resolvers: resolversWith(command),
    unavailable: {
      daemon: "The remote SSH host or its rootless Podman is unavailable",
      image: "Configured Kali image is unavailable on the remote host",
      network: "Remote scoped networking is unsupported",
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

// The only local process boundary. ssh receives a pre-built argv array; a cancelled call kills that ssh process and
// nothing else. The remote container may outlive the client until the engine continues with cleanup.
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
        const child = spawn("ssh", [...args], { windowsHide: true, stdio: ["pipe", "pipe", "pipe"] })
        const abort = () => {
          child.kill()
          reject(new Error("SSH command interrupted"))
        }
        const timer = setTimeout(() => {
          child.kill()
          reject(new Error("SSH command deadline exceeded"))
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
              reject(new Error("SSH " + stream + " exceeded 2 MiB"))
            }
          })
        child.once("close", (code) => {
          clearTimeout(timer)
          signal.removeEventListener("abort", abort)
          const stdout = Buffer.concat(capture.stdout)
          const stderr = Buffer.concat(capture.stderr)
          if (code !== 0 && !allowFailure)
            return reject(new Error("ssh exited " + code + ": " + stderr.toString("utf8").slice(0, 2000)))
          resolve({ stdout, stderr, code: code ?? -1 })
        })
        child.stdin.end(input)
        if (signal.aborted) abort()
      }),
    catch: (error) => (error instanceof Error ? error : new Error(String(error))),
  })
}
