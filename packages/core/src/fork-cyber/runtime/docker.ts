export * as ForkCyberRuntimeDocker from "./docker.js"

import { spawn } from "node:child_process"
import { Effect, Exit, Schema } from "effect"
import { ForkCyberDiagnostics } from "../diagnostics.js"
import { ForkCyberRuntime } from "../runtime.js"

// The label is the cross-process ownership boundary. It keeps the Kali label so a container created here is still
// found by the old cleanup path during the migration. Names and image IDs are never enough because another caller
// can reuse them.
export const SCOPE_LABEL = "org.opencyber.environment"
export const JOB_LABEL = "org.opencyber.runtime.job"
const limit = ForkCyberRuntime.INPUT_LIMIT
const commandDeadline = 30000
const pullDeadline = 300000

export interface CliResult {
  readonly stdout: Buffer
  readonly stderr: Buffer
  readonly code: number
  readonly truncated: { readonly stdout: boolean; readonly stderr: boolean }
}

export type CliFailure =
  | { readonly _tag: "spawn"; readonly message: string }
  | { readonly _tag: "timeout" }
  | { readonly _tag: "interrupted" }

export type Cli = (
  args: readonly string[],
  options?: { readonly input?: string; readonly timeout?: number },
) => Effect.Effect<CliResult, CliFailure>

// A stream over 2 MiB is a capture failure, but the bounded prefix is still useful evidence. The CLI returns it
// with a truncated flag instead of discarding it, and the caller decides whether the job is usable.
export const cli: Cli = (args, options = {}) =>
  Effect.tryPromise({
    try: (signal) =>
      new Promise<CliResult>((resolve, reject) => {
        const child = spawn("docker", args, { windowsHide: true, stdio: ["pipe", "pipe", "pipe"] })
        const stdout: Buffer[] = []
        const stderr: Buffer[] = []
        const sizes = { stdout: 0, stderr: 0 }
        const truncated = { stdout: false, stderr: false }
        const timer = setTimeout(() => {
          child.kill()
          reject({ _tag: "timeout" } satisfies CliFailure)
        }, options.timeout ?? commandDeadline)
        const abort = () => {
          child.kill()
          reject({ _tag: "interrupted" } satisfies CliFailure)
        }
        signal.addEventListener("abort", abort, { once: true })
        child.once("error", (error) => {
          clearTimeout(timer)
          signal.removeEventListener("abort", abort)
          reject({ _tag: "spawn", message: error.message } satisfies CliFailure)
        })
        child.stdin.on("error", (error) => reject({ _tag: "spawn", message: error.message } satisfies CliFailure))
        for (const stream of ["stdout", "stderr"] as const) {
          const capture = stream === "stdout" ? stdout : stderr
          child[stream].on("data", (chunk: Buffer) => {
            const remaining = limit - sizes[stream]
            if (remaining > 0) capture.push(chunk.subarray(0, remaining))
            sizes[stream] += chunk.length
            if (sizes[stream] > limit) {
              truncated[stream] = true
              child.kill()
            }
          })
        }
        child.once("close", (code) => {
          clearTimeout(timer)
          signal.removeEventListener("abort", abort)
          resolve({ stdout: Buffer.concat(stdout), stderr: Buffer.concat(stderr), code: code ?? -1, truncated })
        })
        child.stdin.end(options.input)
        if (signal.aborted) abort()
      }),
    catch: (error) =>
      isCliFailure(error) ? error : { _tag: "spawn", message: error instanceof Error ? error.message : String(error) },
  })

export function translate(operation: string, failure: CliFailure): ForkCyberRuntime.RuntimeError {
  if (failure._tag === "spawn")
    return configurationFailure(operation, `Docker is not available: ${failure.message}`)
  if (failure._tag === "timeout")
    return new ForkCyberDiagnostics.Failure({
      category: "interruption",
      operation,
      message: `Docker ${operation} exceeded its deadline`,
      target_started: false,
      effects: "not_started",
    })
  return new ForkCyberDiagnostics.Failure({
    category: "interruption",
    operation,
    message: `Docker ${operation} was interrupted`,
    target_started: false,
    effects: "not_started",
  })
}

export function commandFailure(operation: string, result: CliResult) {
  return new ForkCyberDiagnostics.Failure({
    category: "internal",
    operation,
    message: `Docker exited ${result.code}: ${detail(result)}`,
    target_started: true,
    effects: "unknown",
  })
}

export function configurationFailure(operation: string, message: string) {
  return new ForkCyberDiagnostics.Failure({
    category: "configuration",
    operation,
    message,
    target_started: false,
    effects: "not_started",
  })
}

export function captureFailure(operation: string, message: string) {
  return new ForkCyberDiagnostics.Failure({
    category: "capture",
    operation,
    message,
    target_started: true,
    effects: "unknown",
  })
}

export function inputFailure(operation: string, message: string) {
  return new ForkCyberDiagnostics.Failure({
    category: "input",
    operation,
    message,
    target_started: false,
    effects: "not_started",
  })
}

export function transportFailure(operation: string, result: CliResult) {
  return new ForkCyberDiagnostics.Failure({
    category: "transport",
    operation,
    message: `${operation} failed (exit ${result.code}): ${detail(result)}`,
    target_started: true,
    effects: "unknown",
  })
}

function daemonMessage(result: CliResult) {
  const text = result.stderr.toString().trim().slice(0, 2000)
  return text.length ? `Docker daemon is unavailable: ${text}` : `Docker daemon is unavailable (exit ${result.code})`
}

function detail(result: CliResult) {
  return result.stderr.toString().slice(0, 2000)
}

function isCliFailure(error: unknown): error is CliFailure {
  return (
    typeof error === "object" &&
    error !== null &&
    "_tag" in error &&
    ["spawn", "timeout", "interrupted"].includes(String(error._tag))
  )
}

export function createArgs(input: {
  readonly name: string
  readonly scope: string
  readonly job: string
  readonly image: string
  readonly network: ForkCyberRuntime.NetworkHandle
  readonly timeout: number
  readonly config: ForkCyberRuntime.Config
}) {
  const effective = ForkCyberRuntime.limits(input.config)
  return [
    "create",
    "--name",
    input.name,
    "--pull",
    "never",
    "--label",
    `${SCOPE_LABEL}=${input.scope}`,
    "--label",
    `${JOB_LABEL}=${input.job}`,
    "--label",
    "org.opencyber.kind=environment",
    "--label",
    `org.opencyber.execution=${input.job}`,
    "--network",
    input.network.kind === "scoped" ? input.network.name : "none",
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
    "--entrypoint",
    "/bin/sleep",
    input.image,
    // The daemon expires the container if the host process dies mid-job.
    String(Math.ceil(input.timeout / 1000) + 120),
  ]
}

export function inputArgs(name: string, files: readonly { readonly name: string; readonly base64: string }[]) {
  return ["exec", "-i", name, "python3", "-I", "-c", INPUTS, JSON.stringify(files)]
}

export function outputArgs(name: string, file: string) {
  return ["exec", name, "python3", "-I", "-c", OUTPUT, file]
}

export function execArgs(name: string, timeout: number, argv: readonly string[]) {
  return ["exec", name, "timeout", "--signal=TERM", "--kill-after=2s", "--", `${timeout / 1000}s`, ...argv]
}

export function stopArgs(scope: string) {
  return ["ps", "-aq", "--filter", `label=${SCOPE_LABEL}=${scope}`]
}

const INPUTS = `import os,json,sys,base64
for item in json.load(sys.stdin):
    fd=os.open('/work/'+item['name'],os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f: f.write(base64.b64decode(item['base64'],validate=True))
`
const OUTPUT = `import os,sys,stat
fd=os.open('/work/'+sys.argv[1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
with os.fdopen(fd,'rb') as f:
    if not stat.S_ISREG(os.fstat(f.fileno()).st_mode): raise ValueError('Output must be a regular file')
    data=f.read(2097153)
    if len(data)>2097152: raise ValueError('Output exceeds 2 MiB')
    sys.stdout.buffer.write(data)
`

const Inspect = Schema.Array(Schema.Struct({ Id: Schema.String, RepoDigests: Schema.Array(Schema.String) }))
const decodeInspect = Schema.decodeUnknownEffect(Schema.fromJsonString(Inspect.check(Schema.isMinLength(1))))

export function make(
  config: ForkCyberRuntime.Config,
  options: { readonly cli?: Cli } = {},
): ForkCyberRuntime.Runtime {
  const command = options.cli ?? cli
  const backend = "docker"

  const status = Effect.fn("ForkCyberRuntimeDocker.status")(function* () {
    const info = yield* command(["info", "--format", "{{.ServerVersion}}"]).pipe(
      Effect.mapError((failure) => translate("docker info", failure)),
      Effect.result,
    )
    if (info._tag === "Failure")
      return {
        backend,
        state: "unavailable",
        version: null,
        reason: info.failure.message,
      } satisfies ForkCyberRuntime.Status
    if (info.success.code !== 0)
      return {
        backend,
        state: "unavailable",
        version: null,
        reason: daemonMessage(info.success),
      } satisfies ForkCyberRuntime.Status
    const version = info.success.stdout.toString().trim()
    const image = yield* command(["image", "inspect", "--format", "{{.Id}}", config.image]).pipe(
      Effect.mapError((failure) => translate("docker image inspect", failure)),
      Effect.result,
    )
    if (image._tag === "Failure")
      return {
        backend,
        state: "unavailable",
        version,
        reason: image.failure.message,
      } satisfies ForkCyberRuntime.Status
    if (image.success.code !== 0)
      return {
        backend,
        state: "unavailable",
        version,
        reason: `The configured image is not available locally: ${detail(image.success)}`,
      } satisfies ForkCyberRuntime.Status
    if (image.success.stdout.toString().trim() !== config.image)
      return {
        backend,
        state: "unavailable",
        version,
        reason: `The configured image ID does not match the local image: ${image.success.stdout.toString().trim()}`,
      } satisfies ForkCyberRuntime.Status
    return { backend, state: "ready", version, reason: null } satisfies ForkCyberRuntime.Status
  })

  const ensure = Effect.fn("ForkCyberRuntimeDocker.ensure")(function* () {
    const current = yield* status()
    if (current.state === "ready") return current
    return yield* Effect.fail(
      configurationFailure("runtime.ensure", current.reason ?? "The Docker runtime is unavailable"),
    )
  })

  const pull = Effect.fn("ForkCyberRuntimeDocker.pull")(function* (ref: ForkCyberRuntime.DigestRef) {
    const image = ForkCyberRuntime.digest(ref)
    if (image === undefined)
      return yield* Effect.fail(inputFailure("runtime.pull", "Expected a digest-pinned image reference"))
    const pulled = yield* command(["pull", ref], { timeout: pullDeadline }).pipe(
      Effect.mapError((failure) => translate("docker pull", failure)),
    )
    if (pulled.code !== 0) return yield* Effect.fail(transportFailure("docker pull", pulled))
    const inspected = yield* checked("docker image inspect", command(["image", "inspect", ref]))
    const entries = yield* decodeInspect(inspected.stdout.toString()).pipe(
      Effect.mapError((error) => captureFailure("docker image inspect", String(error))),
    )
    const result = entries[0]!
    if (!result.RepoDigests.some((entry) => entry.endsWith(`@${image.digest}`)))
      return yield* Effect.fail(
        captureFailure(
          "docker pull",
          `Docker did not record the requested digest ${image.digest} for the pulled image`,
        ),
      )
    return {
      reference: ref,
      digest: image.digest,
      id: result.Id,
      repo_digests: result.RepoDigests,
      status: pulled.stdout.toString().match(/^Status: (.+)$/m)?.[1] ?? null,
    } satisfies ForkCyberRuntime.Image
  })

  const network = Effect.fn("ForkCyberRuntimeDocker.network")(function* (engagement: string) {
    const owner = yield* Schema.decodeUnknownEffect(ForkCyberRuntime.Name)(engagement).pipe(
      Effect.mapError((error) => inputFailure("runtime.network", String(error))),
    )
    if (config.network.kind === "none") return { engagement: owner, kind: "none" } as const
    if (["host", "bridge", "none"].includes(config.network.name))
      return yield* Effect.fail(
        configurationFailure("runtime.network", "Use a dedicated scoped audit network"),
      )
    const inspected = yield* command(["network", "inspect", "--format", "{{.Name}}", config.network.name]).pipe(
      Effect.mapError((failure) => translate("docker network inspect", failure)),
    )
    if (inspected.code !== 0)
      return yield* Effect.fail(
        configurationFailure(
          "docker network inspect",
          `The scoped network is not available: ${detail(inspected)}`,
        ),
      )
    return { engagement: owner, kind: "scoped", name: config.network.name } as const
  })

  const run = Effect.fn("ForkCyberRuntimeDocker.run")(function* (input: ForkCyberRuntime.Job) {
    const job = yield* Schema.decodeUnknownEffect(ForkCyberRuntime.Job)(input).pipe(
      Effect.mapError((error) => inputFailure("runtime.run", String(error))),
    )
    const effective = ForkCyberRuntime.limits(config)
    const timeout = Math.min(job.timeout_ms ?? effective.default_job_timeout_ms, effective.profile_timeout_ms)
    const handle = yield* network(job.scope)
    const id = crypto.randomUUID()
    const name = `opencyber-runtime-${id}`
    const image = config.image
    const files = (job.inputs ?? []).map((file) => ({
      name: file.name,
      base64: Buffer.from(file.bytes).toString("base64"),
    }))
    if (files.reduce((bytes, file) => bytes + file.base64.length, 0) > effective.combined_input_base64_bytes)
      return yield* Effect.fail(inputFailure("runtime.run", "Combined inputs exceed the transfer budget"))
    const create = command(
      createArgs({ name, scope: job.scope, job: id, image, network: handle, timeout, config }),
    )
    const body = Effect.gen(function* () {
      yield* checked("docker start", command(["start", name]))
      if (files.length) yield* checked("docker input", command(inputArgs(name, files)))
      const result = yield* command(execArgs(name, timeout, job.argv), { timeout: timeout + 10000 }).pipe(
        Effect.mapError((failure) => translate("docker exec", failure)),
      )
      const outputs = yield* Effect.forEach(job.outputs ?? [], (file) =>
        command(outputArgs(name, file)).pipe(
          Effect.mapError((failure) => translate("docker output", failure)),
          Effect.flatMap((output) =>
            output.code === 0
              ? Effect.succeed({ name: file, bytes: output.stdout })
              : Effect.fail(commandFailure("docker output", output)),
          ),
        ),
      )
      return {
        container: name,
        image,
        network: handle,
        exit_code: result.code,
        timed_out: result.code === 124 || result.code === 137,
        stdout: result.stdout,
        stderr: result.stderr,
        stdout_truncated: result.truncated.stdout,
        stderr_truncated: result.truncated.stderr,
        files: outputs,
      } satisfies ForkCyberRuntime.JobResult
    })
    // Cleanup must also run when the caller interrupts the job, so only the body is interruptible. A failed body
    // keeps its own error; a failed removal is reported when the body succeeded.
    return yield* Effect.uninterruptibleMask((restore) =>
      Effect.gen(function* () {
        // Creation and removal form one ownership window. Interrupting between them would leave a container no
        // caller holds a handle to.
        yield* checked("docker create", create)
        const result = yield* restore(body).pipe(Effect.exit)
        const removed = yield* checked("docker rm", command(["rm", "-f", name])).pipe(Effect.exit)
        if (Exit.isFailure(result)) return yield* Effect.failCause(result.cause)
        if (Exit.isFailure(removed)) return yield* Effect.failCause(removed.cause)
        return result.value
      }),
    )
  })

  const stop = Effect.fn("ForkCyberRuntimeDocker.stop")(function* (scope: string) {
    const owner = yield* Schema.decodeUnknownEffect(ForkCyberRuntime.Name)(scope).pipe(
      Effect.mapError((error) => inputFailure("runtime.stop", String(error))),
    )
    const listed = yield* checked("docker ps", command(stopArgs(owner)))
    const ids = listed.stdout.toString().trim().split(/\s+/).filter(Boolean)
    yield* Effect.forEach(ids, (id) => checked("docker rm", command(["rm", "-f", id])).pipe(Effect.asVoid), {
      concurrency: "unbounded",
    })
  })

  // Docker Desktop and a shared daemon belong to the operator. Stopping them would break every other client on the
  // host, so the Docker backend only forgets its own state. A managed backend terminates its VM here instead.
  const shutdown = Effect.fn("ForkCyberRuntimeDocker.shutdown")(function* () {})

  return { ensure, status, pull, network, run, stop, shutdown }
}

function checked(operation: string, result: Effect.Effect<CliResult, CliFailure>) {
  return result.pipe(
    Effect.mapError((failure) => translate(operation, failure)),
    Effect.flatMap((value) =>
      value.code === 0 ? Effect.succeed(value) : Effect.fail(commandFailure(operation, value)),
    ),
  )
}
