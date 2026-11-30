export * as ForkCyberRuntimeDocker from "./docker.js"

import { spawn } from "node:child_process"
import { Effect, Schema } from "effect"
import { ForkCyberRuntimeContract } from "./contract.js"
import { ForkCyberRuntimeEngine } from "./engine.js"

const label = ForkCyberRuntimeEngine.label
const limit = ForkCyberRuntimeContract.INPUT_LIMIT
const Inspect = Schema.Array(
  Schema.Struct({
    Id: Schema.String,
    State: Schema.Struct({ Running: Schema.Boolean }),
    Config: Schema.Struct({ Labels: Schema.Record(Schema.String, Schema.String) }),
  }),
)
const decodeInspect = Schema.decodeUnknownEffect(Schema.fromJsonString(Inspect.check(Schema.isMinLength(1))))

const adapter: ForkCyberRuntimeEngine.Adapter = {
  backend: "docker",
  engine: "docker",
  label: "Docker",
  provenance: "docker-exec-v1",
  command: (args, input, timeout, capture, allowFailure) => command(args, input, timeout, capture, allowFailure),
  imageArgument: (config) => config.image,
  createArgs,
  inspect: (target) =>
    command(["inspect", target]).pipe(
      Effect.flatMap((result) => decodeInspect(result.stdout.toString())),
      Effect.map((result) => ({
        id: result[0]!.Id,
        running: result[0]!.State.Running,
        labels: result[0]!.Config.Labels,
      })),
    ),
  containerGone: (text) => environmentGone(Buffer.from(text)),
  diagnose: (config) => diagnose(config),
  scoped: () => ({ available: true }),
  engagement: () => ({ available: true }),
  callbackArgs,
  unavailable: {
    daemon: "Docker daemon is unavailable",
    image: "Configured Kali image is unavailable",
    network: "Scoped Kali network is unavailable",
  },
}

// Docker is the default backend. A job is one ephemeral container; artifacts and evidence stay on the host.
export function make(
  store: ForkCyberRuntimeContract.Store,
  profile: string,
  configuration: ForkCyberRuntimeContract.Config,
) {
  return ForkCyberRuntimeEngine.make(store, profile, configuration, adapter)
}

export const diagnose = Effect.fn(function* (config: ForkCyberRuntimeContract.Config) {
  const daemon = yield* command(["info", "--format", "{{.ServerVersion}}"]).pipe(Effect.result)
  if (daemon._tag === "Failure")
    return { checked: true, engine: "docker", daemon: "unavailable", image: "not_checked", network: "not_checked" } as const
  const image = yield* command(["image", "inspect", "--format", "{{.Id}}", config.image]).pipe(Effect.result)
  // The per-engagement network is created by the first job, so status reports the supported mode without creating it.
  if (config.network.kind === "engagement")
    return {
      checked: true,
      engine: "docker",
      daemon: "available",
      image: image._tag === "Success" ? "available" : "missing",
      network: "on_demand",
    } as const
  const network =
    config.network.kind === "scoped"
      ? yield* command(["network", "inspect", "--format", "{{.Name}}", config.network.name]).pipe(Effect.result)
      : undefined
  return {
    checked: true,
    engine: "docker",
    daemon: "available",
    image: image._tag === "Success" ? "available" : "missing",
    network: network === undefined ? "none" : network._tag === "Success" ? "available" : "missing",
  } as const
})

// Exported for the argv regression test. Docker's argument order and spellings are part of the execution provenance.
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
    ...Object.entries(options.kind === "guard" ? options.addresses : {}).flatMap(([host, addresses]) =>
      addresses.flatMap((address) => ["--add-host", `${host}=${address}`]),
    ),
    "--read-only",
    "--cap-drop",
    "ALL",
    ...(options.kind === "guard" ? ["--cap-add", "NET_ADMIN"] : []),
    "--security-opt",
    "no-new-privileges:true",
    "--user",
    options.kind === "guard" ? "0:0" : "1000:1000",
    "--cpus",
    String(effective.cpus),
    "--memory",
    `${effective.memory_mb}m`,
    "--memory-swap",
    `${effective.memory_mb}m`,
    "--pids-limit",
    "128",
    "--ulimit",
    "nofile=1024:1024",
    "--tmpfs",
    `/work:rw,nosuid,nodev,${effective.executable_work ? "exec" : "noexec"},size=${effective.work_mb}m,mode=0700,uid=1000,gid=1000`,
    "--tmpfs",
    "/tmp:rw,nosuid,nodev,noexec,size=32m,mode=1777",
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
    ...(input.callbackUrl === undefined ? [] : ["--env", `OPENCODE_CALLBACK_URL=${input.callbackUrl}`]),
    "--entrypoint",
    "/bin/sleep",
    config.image,
    // The daemon also expires the environment if the host process dies mid-job.
    String(Math.ceil(timeout / 1000) + 120),
  ]
}

// The callback sidecar is not part of the workload's network namespace and never executes model input. It is a fixed
// Python listener on the engagement network, with the same image and resource shape as other OpenCyber containers.
export function callbackArgs(input: ForkCyberRuntimeEngine.CallbackInput) {
  const effective = ForkCyberRuntimeContract.limits(input.config)
  return [
    "create",
    "--name",
    input.name,
    "--pull",
    "never",
    "--label",
    `${label}=${input.owner}`,
    "--label",
    "org.opencyber.kind=callback",
    "--label",
    `org.opencyber.policy=${input.policy}`,
    "--label",
    `org.opencyber.execution=${input.execution}`,
    "--network",
    input.network,
    "--network-alias",
    ForkCyberRuntimeEngine.CALLBACK_ALIAS,
    "--read-only",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges:true",
    "--user",
    "1000:1000",
    "--cpus",
    String(effective.cpus),
    "--memory",
    `${effective.memory_mb}m`,
    "--memory-swap",
    `${effective.memory_mb}m`,
    "--pids-limit",
    "32",
    "--ulimit",
    "nofile=1024:1024",
    "--tmpfs",
    "/tmp:rw,nosuid,nodev,noexec,size=8m,mode=1777",
    "--log-driver",
    "none",
    "--entrypoint",
    "python3",
    input.config.image,
    "-I",
    "-c",
    ForkCyberRuntimeEngine.CALLBACK,
    input.token,
  ]
}

// Docker reports a missing or stopped container on stderr with exit 1. The job did not finish its command.
export function environmentGone(stderr: Buffer): boolean {
  // Inspect can race a concurrent rm and returns "No such object" instead of "No such container".
  return /Error response from daemon:.*(?:No such container|is not running|No such object)|No such (?:container|object):/i.test(
    stderr.toString(),
  )
}

// Bound both CLI duration and retained bytes. Killing the client alone does not stop docker exec;
// the manager removes the environment on failure, while GNU timeout also bounds normal jobs.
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
        const child = spawn("docker", args, { windowsHide: true, stdio: ["pipe", "pipe", "pipe"] })
        const abort = () => {
          child.kill()
          reject(new Error("Docker command interrupted"))
        }
        const timer = setTimeout(() => {
          child.kill()
          reject(new Error("Docker command deadline exceeded"))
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
              reject(new Error(`Docker ${stream} exceeded 2 MiB`))
            }
          })
        child.once("close", (code) => {
          clearTimeout(timer)
          signal.removeEventListener("abort", abort)
          const stdout = Buffer.concat(capture.stdout)
          const stderr = Buffer.concat(capture.stderr)
          if (code !== 0 && !allowFailure)
            return reject(new Error(`Docker exited ${code}: ${stderr.toString().slice(0, 2000)}`))
          resolve({ stdout, stderr, code: code ?? -1 })
        })
        child.stdin.end(input)
        if (signal.aborted) abort()
      }),
    catch: (error) => (error instanceof Error ? error : new Error(String(error))),
  })
}
