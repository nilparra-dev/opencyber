export * as ForkCyberRuntimeDocker from "./docker.js"

import { spawn } from "node:child_process"
import { isIP } from "node:net"
import { Cause, Effect, Exit, Schema } from "effect"
import { ForkCyberStore } from "../store.js"
import { ForkCyberScope } from "../scope.js"
import { ForkCyberNetwork } from "../network.js"
import { ForkCyberCredentialOutput } from "../credential-output.js"
import { ForkCyberRuntimeContract } from "./contract.js"

const label = "org.opencyber.environment"
const Inspect = Schema.Array(
  Schema.Struct({
    Id: Schema.String,
    State: Schema.Struct({ Running: Schema.Boolean }),
    Config: Schema.Struct({ Labels: Schema.Record(Schema.String, Schema.String) }),
  }),
)
const decodeInspect = Schema.decodeUnknownEffect(Schema.fromJsonString(Inspect.check(Schema.isMinLength(1))))
const limit = ForkCyberRuntimeContract.INPUT_LIMIT

// Docker is the default backend. A job is one ephemeral container; artifacts and evidence stay on the host.
export function make(
  store: ForkCyberRuntimeContract.Store,
  profile: string,
  configuration: ForkCyberRuntimeContract.Config,
) {
  const config = configuration
  const policy = ForkCyberStore.digest(Buffer.from(JSON.stringify(config)))
  const identity = (owner: string) => ForkCyberStore.digest(Buffer.from(JSON.stringify([profile, owner])))
  const name = (owner: string) => `opencyber-${identity(owner).slice(0, 32)}`
  const inspect = (target: string) =>
    command(["inspect", target]).pipe(
      Effect.flatMap((result) => decodeInspect(result.stdout.toString())),
      Effect.map((result) => result[0]!),
    )
  const owned = Effect.fn(function* (owner: string, target: string) {
    const container = yield* inspect(target)
    if (container.Config.Labels[label] !== identity(owner))
      return yield* Effect.fail(new Error("Container ownership does not match this engagement and profile"))
    return container
  })
  const list = (owner: string) =>
    command(["ps", "-aq", "--filter", `label=${label}=${identity(owner)}`]).pipe(
      Effect.map((result) => result.stdout.toString().trim().split(/\s+/).filter(Boolean)),
    )
  const jobs = Effect.fn(function* (owner: string) {
    return (yield* Effect.forEach(yield* list(owner), (id) =>
      owned(owner, id).pipe(
        Effect.map((item) => ({
          id: item.Id,
          running: item.State.Running,
          kind: item.Config.Labels["org.opencyber.kind"],
          policy: item.Config.Labels["org.opencyber.policy"],
          execution: item.Config.Labels["org.opencyber.execution"],
        })),
        // Stop and the job finalizer can remove a listed container before inspection.
        Effect.catchIf(
          (error) => error.message.trim().toLowerCase() === `docker exited 1: error: no such object: ${id}`,
          () => Effect.undefined,
        ),
      ),
    )).filter((item) => item !== undefined)
  })
  const cleanup = Effect.fn(function* (owner: string, includeLock = true, execution?: string) {
    // Remove by immutable ID, never by a name that another caller can reuse.
    const containers = (yield* jobs(owner)).filter(
      (item) => (includeLock || item.kind !== "lock") && (execution === undefined || item.execution === execution),
    )
    const order = (kind: string | undefined) => (kind === "lock" ? 2 : kind === "guard" ? 1 : 0)
    // Removal is idempotent: another client or the job finalizer can remove the same container between status and rm.
    for (const container of containers.toSorted((a, b) => order(a.kind) - order(b.kind)))
      yield* command(["rm", "-f", container.id], undefined, 30000, undefined, true)
    return { removed: containers.map((item) => item.id), evidence_preserved: true as const }
  })
  const run = <Capture = never>(
    assessment: ForkCyberRuntimeContract.Assessment,
    input: ForkCyberRuntimeContract.Run,
    capture?: ForkCyberRuntimeContract.CaptureSpec<Capture>,
    leases: readonly ForkCyberRuntimeContract.Leased[] = [],
  ) =>
    Effect.uninterruptibleMask((restore) =>
      Effect.gen(function* () {
        // File names become argv paths under /work, so they must be plain names.
        yield* Effect.forEach(leases, (lease) => Schema.decodeUnknownEffect(ForkCyberRuntimeContract.FileName)(lease.name))
        const values = leases.map((lease) => lease.value)
        const leased = leases.map((lease) => ({ name: lease.name, base64: lease.value.toString("base64") }))
        const config =
          input.network === "none" ? { ...configuration, network: { kind: "none" as const } } : configuration
        if (assessment.manifest.derived) return yield* Effect.fail(new Error("Kali requires an explicit engagement"))
        if (config.network.kind === "scoped" && ["host", "bridge", "none"].includes(config.network.name))
          return yield* Effect.fail(new Error("Use a dedicated scoped audit network"))
        const budget = config.network.kind === "scoped" ? assessment.manifest.rules_of_engagement.network : undefined
        if (config.network.kind === "scoped" && !budget)
          return yield* Effect.fail(
            new Error("Scoped Kali networking requires explicit network budgets in the engagement"),
          )
        const id = crypto.randomUUID()
        const owner = assessment.owner
        const timeout = Math.min(
          input.timeout_ms ?? ForkCyberRuntimeContract.limits(config).default_job_timeout_ms,
          ForkCyberRuntimeContract.limits(config).profile_timeout_ms,
          budget?.duration_ms ?? 900000,
        )
        const inputs = yield* Effect.forEach(input.inputs ?? [], (file) =>
          store
            .readArtifact(owner, file.artifact)
            .pipe(
              Effect.flatMap((artifact) =>
                artifact.bytes.length > ForkCyberRuntimeContract.INPUT_LIMIT
                  ? Effect.fail(new Error("Input artifact exceeds 2 MiB"))
                  : Effect.succeed({ name: file.name, base64: artifact.bytes.toString("base64") }),
              ),
            ),
        )
        if (inputs.reduce((bytes, file) => bytes + file.base64.length, 0) > 4 * 1024 * 1024)
          return yield* Effect.fail(new Error("Combined inputs exceed the transfer budget"))
        // Docker's unique name is the cross-process admission lock. A crash leaves it for explicit cleanup.
        const lock = (yield* command([
          "create",
          "--pull",
          "never",
          "--name",
          `${name(owner)}-lock`,
          "--network",
          "none",
          "--label",
          `${label}=${identity(owner)}`,
          "--label",
          "org.opencyber.kind=lock",
          "--label",
          `org.opencyber.execution=${id}`,
          "--entrypoint",
          "/bin/true",
          config.image,
        ])).stdout
          .toString()
          .trim()
        const operation = Effect.gen(function* () {
          yield* store.start({
            id,
            ...assessment,
            tool: capture?.tool ?? "kali_run",
            input,
            provenance: {
              capture: "docker-exec-v1",
              operation_class: ["cyber_services", "cyber_discover"].includes(capture?.tool ?? "")
                ? "acquisition"
                : capture
                  ? "validation"
                  : "unknown",
              image: config.image,
              ...(config.digest === undefined ? {} : { image_digest: config.digest }),
              ...(config.source === undefined ? {} : { image_source: config.source }),
              policy: config,
              scope: assessment.manifest,
            },
          })
          const stdout: Buffer[] = []
          const stderr: Buffer[] = []
          // Every captured stream passes through here before it is stored or returned.
          const captured = (chunks: Buffer[]) => {
            const bytes = Buffer.concat(chunks)
            return ForkCyberCredentialOutput.scrub(bytes, values, bytes.length >= limit)
          }
          const text = <E>(cause: Cause.Cause<E>) => ForkCyberCredentialOutput.scrubText(Cause.pretty(cause), values)
          const guards: string[] = []
          const execute = Effect.gen(function* () {
            const containers = yield* jobs(owner)
            if (containers.some((item) => item.kind !== "lock"))
              return yield* Effect.fail(new Error("A stale Kali environment exists; stop it before starting a new job"))
            const network = yield* Effect.gen(function* () {
              if (!budget) return undefined
              const before = yield* store.networkBudget(owner, budget.bytes_total)
              const reserved = yield* store.reserveNetwork(owner, budget.bytes_per_job, budget.bytes_total)
              const resolver = (yield* command(
                createArgs(`${name(owner)}-resolver`, identity(owner), policy, config, id, 30000, { kind: "resolver" }),
              )).stdout
                .toString()
                .trim()
              yield* command(["start", resolver])
              const hosts = [
                ...new Set(
                  [
                    ...assessment.manifest.scope.domains,
                    ...assessment.manifest.scope.excluded,
                    ...(assessment.manifest.scope.services ?? []).map((entry) => entry.target),
                    ...(assessment.manifest.scope.excluded_services ?? []).map((entry) => entry.target),
                  ]
                    .map(ForkCyberScope.normalize)
                    .filter((value) => !value.includes("/") && !isIP(value)),
                ),
              ]
              const resolved = yield* command(
                ["exec", "-i", resolver, "python3", "-I", "-c", ForkCyberNetwork.RESOLVE],
                JSON.stringify(hosts),
              )
              const addresses = yield* Schema.decodeUnknownEffect(Schema.fromJsonString(ForkCyberNetwork.Addresses))(
                resolved.stdout.toString(),
              )
              yield* command(["rm", "-f", resolver])
              const rules = yield* Effect.try(() => ForkCyberNetwork.policy(assessment.manifest, addresses))
              const guard = (yield* command(
                createArgs(`${name(owner)}-guard`, identity(owner), policy, config, id, timeout, {
                  kind: "guard",
                  addresses,
                }),
              )).stdout
                .toString()
                .trim()
              guards.push(guard)
              yield* command(["start", guard])
              // Install the complete policy before creating a container that can execute model commands.
              yield* command(["exec", "-i", guard, "nft", "-f", "-"], rules)
              yield* store.artifact(
                owner,
                id,
                "kali.network.policy",
                Buffer.from(JSON.stringify({ rules, addresses, budget, reserved_bytes: reserved })),
                "application/json",
              )
              return {
                guard,
                budget: {
                  before,
                  reservation: budget.bytes_per_job,
                  reserved,
                  remaining: budget.bytes_total - reserved,
                  limits: budget,
                  http_max_rps_applies: false as const,
                },
              }
            })
            const environment = (yield* command(
              createArgs(name(owner), identity(owner), policy, config, id, timeout, {
                kind: "environment",
                ...(network ? { network: `container:${network.guard}` } : {}),
              }),
            )).stdout
              .toString()
              .trim()
            yield* command(["start", environment])
            yield* command(["exec", "-i", environment, "python3", "-I", "-c", INPUTS], JSON.stringify([...inputs, ...leased]))
            const inventory = yield* command(["exec", environment, "cat", "/opt/opencyber/packages.txt"])
            yield* store.artifact(owner, id, "kali.inventory", inventory.stdout, "text/plain")
            const result = yield* restore(
              command(
                [
                  "exec",
                  environment,
                  "timeout",
                  "--signal=TERM",
                  "--kill-after=2s",
                  "--",
                  `${timeout / 1000}s`,
                  ...input.argv,
                ],
                undefined,
                timeout + 10000,
                { stdout, stderr },
                true,
              ),
            )
            if (result.code === 124 || result.code === 137)
              return yield* Effect.fail(new Error(`Command timed out or was killed (exit ${result.code})`))
            // Cleanup or another client can remove the environment before the exec starts. That is a failed job, not
            // a command that ran and returned this exit code.
            if (result.code !== 0 && environmentGone(result.stderr))
              return yield* Effect.fail(new Error(`Kali environment ended during the job (exit ${result.code})`))
            const artifacts = yield* Effect.forEach(input.outputs ?? [], (file) =>
              Effect.gen(function* () {
                const output = yield* command(["exec", environment, "python3", "-I", "-c", OUTPUT, file])
                // The OUTPUT script refuses files over 2 MiB, so the bytes are never a truncated capture.
                const bytes = ForkCyberCredentialOutput.scrub(output.stdout, values, false)
                const rows = yield* store.artifact(owner, id, "kali.file", bytes, "application/octet-stream")
                return { name: file, artifact: rows[0]!.id, bytes: bytes.length }
              }),
            )
            return {
              exit_code: result.code,
              network: network ? { kind: "scoped" as const, budget: network.budget } : { kind: "none" as const, reservation: 0 as const },
              files: artifacts,
              environment,
              ...(capture
                ? { capture: yield* capture.parse({ execution: id, exit_code: result.code, files: artifacts }) }
                : {}),
            }
          })
          const result = yield* execute.pipe(Effect.exit)
          const counters = yield* Effect.forEach(guards, (guard) =>
            command(["exec", guard, "nft", "-j", "list", "table", "inet", "opencyber"]).pipe(
              Effect.flatMap((result) =>
                store.artifact(owner, id, "kali.network.counters", result.stdout, "application/json"),
              ),
            ),
          ).pipe(Effect.exit)
          const output = yield* store.artifact(
            owner,
            id,
            "kali.stdout",
            captured(stdout),
            "application/octet-stream",
          )
          const errors = yield* store.artifact(
            owner,
            id,
            "kali.stderr",
            captured(stderr),
            "application/octet-stream",
          )
          // Cancellation/timeout must kill descendants, including processes detached from `timeout`.
          const removed = yield* cleanup(owner, false, id).pipe(Effect.exit)
          const summary = {
            execution: id,
            stdout: output[0]!.id,
            stderr: errors[0]!.id,
            ...(Exit.isSuccess(result)
              ? result.value
              : { error: text(result.cause), output_may_be_truncated: true }),
            ...(Exit.isFailure(removed) ? { cleanup_error: text(removed.cause) } : {}),
            ...(Exit.isFailure(counters) ? { network_capture_error: text(counters.cause) } : {}),
          }
          const finished = yield* store.finish(
            owner,
            id,
            Exit.isSuccess(result) &&
              result.value.exit_code === 0 &&
              Exit.isSuccess(removed) &&
              Exit.isSuccess(counters)
              ? "completed"
              : "error",
            summary,
            Exit.hasInterrupts(result) ? "interrupted" : undefined,
          )
          if (Exit.isFailure(result))
            return yield* Effect.fail(
              new Error(`Kali execution ${id} failed; evidence ${finished[0]!.id}. ${text(result.cause)}`),
            )
          if (Exit.isFailure(removed))
            return yield* Effect.fail(
              new Error(`Kali cleanup failed; evidence ${finished[0]!.id}. ${text(removed.cause)}`),
            )
          if (Exit.isFailure(counters))
            return yield* Effect.fail(
              new Error(`Kali network audit failed; evidence ${finished[0]!.id}. ${text(counters.cause)}`),
            )
          return {
            execution: id,
            stdout: output[0]!.id,
            stderr: errors[0]!.id,
            stdout_excerpt: ForkCyberRuntimeContract.excerpt(captured(stdout)),
            stderr_excerpt: ForkCyberRuntimeContract.excerpt(captured(stderr)),
            ...result.value,
            evidence: finished[0]!.id,
            completion_evidence:
              result.value.exit_code === 0 && Exit.isSuccess(removed) && Exit.isSuccess(counters)
                ? [finished[0]!.id]
                : [],
            artifacts: yield* store.artifacts(owner, id),
          }
        })
        // A failed evidence write must still release the admission lock. Failed cleanup remains visible.
        return yield* operation.pipe(
          Effect.ensuring(
            cleanup(owner, false, id).pipe(
              // The test client or another manager can remove the lock first; removal is idempotent.
              Effect.andThen(command(["rm", "-f", lock], undefined, 30000, undefined, true)),
              Effect.orDie,
            ),
          ),
        )
      }),
    )
  const runtimeStatus = diagnose(config).pipe(Effect.map(toStatus))
  function status(): Effect.Effect<ForkCyberRuntimeContract.RuntimeStatus>
  function status(owner: string): Effect.Effect<readonly ForkCyberRuntimeContract.ActiveJob[]>
  function status(owner?: string): unknown {
    return owner === undefined ? runtimeStatus : jobs(owner)
  }
  const ensure = Effect.gen(function* () {
    const result = yield* diagnose(config)
    const ready = toStatus(result)
    if (!ready.ready) {
      if (result.daemon !== "available") return yield* Effect.fail(new Error("Docker daemon is unavailable"))
      if (result.image !== "available") return yield* Effect.fail(new Error("Configured Kali image is unavailable"))
      return yield* Effect.fail(new Error("Scoped Kali network is unavailable"))
    }
    return ready
  })
  const stop = (owner: string) => cleanup(owner)
  return {
    backend: "docker" as const,
    ensure: () => ensure,
    status,
    diagnose: () => diagnose(config),
    run,
    stop,
    cleanup,
    shutdown: () => Effect.void,
  }
}

function toStatus(result: ForkCyberRuntimeContract.Diagnosis): ForkCyberRuntimeContract.RuntimeStatus {
  return {
    backend: "docker",
    ready: result.daemon === "available" && result.image === "available" && (result.network === "available" || result.network === "none"),
    daemon: result.daemon,
    image: result.image,
    network: result.network,
  }
}

export const diagnose = Effect.fn(function* (config: ForkCyberRuntimeContract.Config) {
  const daemon = yield* command(["info", "--format", "{{.ServerVersion}}"]).pipe(Effect.result)
  if (daemon._tag === "Failure")
    return { checked: true, daemon: "unavailable", image: "not_checked", network: "not_checked" } as const
  const image = yield* command(["image", "inspect", "--format", "{{.Id}}", config.image]).pipe(Effect.result)
  const network =
    config.network.kind === "scoped"
      ? yield* command(["network", "inspect", "--format", "{{.Name}}", config.network.name]).pipe(Effect.result)
      : undefined
  return {
    checked: true,
    daemon: "available",
    image: image._tag === "Success" ? "available" : "missing",
    network: network === undefined ? "none" : network._tag === "Success" ? "available" : "missing",
  } as const
})

function createArgs(
  name: string,
  owner: string,
  policy: string,
  config: ForkCyberRuntimeContract.Config,
  execution: string,
  timeout: number,
  options:
    | { kind: "resolver" }
    | { kind: "guard"; addresses: ForkCyberNetwork.Addresses }
    | { kind: "environment"; network?: string } = { kind: "environment" },
) {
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
    (options.kind === "environment" ? options.network : undefined) ??
      (config.network.kind === "none" ? "none" : config.network.name),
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
    "--entrypoint",
    "/bin/sleep",
    config.image,
    // The daemon also expires the environment if the host process dies mid-job.
    String(Math.ceil(timeout / 1000) + 120),
  ]
}

// Docker reports a missing or stopped container on stderr with exit 1. The job did not finish its command.
export function environmentGone(stderr: Buffer): boolean {
  return /Error response from daemon:.*(?:No such container|is not running)|No such container:/i.test(stderr.toString())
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
