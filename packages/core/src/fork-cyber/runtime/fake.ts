export * as ForkCyberRuntimeFake from "./fake.js"

import { Cause, Deferred, Effect, Exit, Schema } from "effect"
import { ForkCyberCredentialOutput } from "../credential-output.js"
import { ForkCyberStore } from "../store.js"
import { ForkCyberRuntimeContract } from "./contract.js"
import { ForkCyberRuntimeEngine } from "./engine.js"

// Scripted outcome for one job. A handler can return one per call; otherwise `results` is consumed in order and the
// default is a successful job with no output.
export type Script = {
  exit_code?: number
  stdout?: string | Buffer
  stderr?: string | Buffer
  files?: readonly { name: string; bytes: string | Buffer }[]
  delay_ms?: number
  fail?: Error
}

export type Handler = (job: {
  assessment: ForkCyberRuntimeContract.Assessment
  input: ForkCyberRuntimeContract.RunInput
  leases: readonly ForkCyberRuntimeContract.Leased[]
  inputs: readonly { name: string; bytes: Buffer }[]
}) => Effect.Effect<Script, Error>

export type FakeOptions = {
  handler?: Handler
  results?: readonly Script[]
  inventory?: string | Buffer
}

type JobState = {
  id: string
  execution: string
  kind: "environment"
  policy: string
  stopped: Deferred.Deferred<void>
}

const defaultScript: Script = { exit_code: 0 }

// Admission follows Docker's lock: managers that share one store and profile see each other's jobs. The registry is
// keyed by the store instance so tests with separate databases never share state.
const registries = new WeakMap<
  ForkCyberRuntimeContract.Store,
  Map<string, Map<string, Set<JobState>>>
>()
function shared(store: ForkCyberRuntimeContract.Store, profile: string) {
  const profiles = registries.get(store) ?? new Map<string, Map<string, Set<JobState>>>()
  registries.set(store, profiles)
  const owners = profiles.get(profile) ?? new Map<string, Set<JobState>>()
  profiles.set(profile, owners)
  return owners
}

// The fake backend never spawns a process. It keeps the manager's evidence, admission and stop semantics so tests can
// exercise callers without Docker, and so a future backend can follow the same shape.
export function make(
  store: ForkCyberRuntimeContract.Store,
  profile: string,
  configuration: ForkCyberRuntimeContract.Config,
  options: FakeOptions = {},
) {
  const config = configuration
  const policy = ForkCyberStore.digest(Buffer.from(JSON.stringify(config)))
  const states = shared(store, profile)
  const networks = new Set<string>()
  let ensured = false
  let cursor = 0
  const networkName = (owner: string) => ForkCyberRuntimeEngine.networkName(profile, owner)
  const ensureNetwork = (owner: string) => {
    if (config.network.kind !== "engagement")
      return Effect.fail(new Error('The per-engagement network requires network: "engagement"'))
    const name = networkName(owner)
    const created = !networks.has(name)
    networks.add(name)
    return Effect.succeed({ name, created })
  }

  const statusNow = (): ForkCyberRuntimeContract.RuntimeStatus => ({
    backend: "fake",
    engine: null,
    ready: ensured,
    daemon: "available",
    image: "available",
    network:
      config.network.kind === "scoped"
        ? "available"
        : config.network.kind === "engagement"
          ? "on_demand"
          : config.network.kind === "host"
            ? "host"
            : "none",
  })
  const jobs = (owner: string): readonly ForkCyberRuntimeContract.ActiveJob[] =>
    [...(states.get(owner) ?? [])].map((job) => ({
      id: job.id,
      running: true,
      kind: job.kind,
      policy: job.policy,
      execution: job.execution,
    }))
  const remove = (owner: string, execution?: string) =>
    Effect.suspend(() => {
      const active = [...(states.get(owner) ?? [])].filter(
        (job) => execution === undefined || job.execution === execution,
      )
      if (active.length === 0) {
        const name = networkName(owner)
        const network =
          config.network.kind === "engagement" ? { name, removed: networks.delete(name) } : undefined
        return Effect.succeed({
          removed: [] as string[],
          evidence_preserved: true as const,
          ...(network === undefined ? {} : { network }),
        })
      }
      const remaining = [...(states.get(owner) ?? [])].filter((job) => !active.includes(job))
      if (remaining.length === 0) states.delete(owner)
      else states.set(owner, new Set(remaining))
      const name = networkName(owner)
      const network =
        config.network.kind === "engagement"
          ? { name, removed: remaining.length === 0 && networks.delete(name) }
          : undefined
      return Effect.forEach(active, (job) => Deferred.succeed(job.stopped, undefined), { discard: true }).pipe(
        Effect.as({
          removed: active.map((job) => job.id),
          evidence_preserved: true as const,
          ...(network === undefined ? {} : { network }),
        }),
      )
    })

  const run = <Capture = never>(
    assessment: ForkCyberRuntimeContract.Assessment,
    input: ForkCyberRuntimeContract.RunInput,
    capture?: ForkCyberRuntimeContract.CaptureSpec<Capture>,
    leases: readonly ForkCyberRuntimeContract.Leased[] = [],
  ) =>
    Effect.uninterruptibleMask((restore) =>
      Effect.gen(function* () {
        yield* Effect.forEach(leases, (lease) => Schema.decodeUnknownEffect(ForkCyberRuntimeContract.FileName)(lease.name))
        const values = leases.map((lease) => lease.value)
        const config =
          input.network === "none" ? { ...configuration, network: { kind: "none" as const } } : configuration
        if (assessment.manifest.derived) return yield* Effect.fail(new Error("Kali requires an explicit engagement"))
        if (config.network.kind === "scoped" && ["host", "bridge", "none"].includes(config.network.name))
          return yield* Effect.fail(new Error("Use a dedicated scoped audit network"))
        if (input.callback && config.network.kind !== "engagement")
          return yield* Effect.fail(
            new Error('A runtime callback requires the per-engagement network: set network: "engagement"'),
          )
        if (input.callback)
          return yield* Effect.fail(
            new Error("The fake backend does not implement the runtime callback sidecar; use the real Docker lab"),
          )
        const budget = config.network.kind !== "none" ? assessment.manifest.rules_of_engagement.network : undefined
        if (config.network.kind !== "none" && !budget)
          return yield* Effect.fail(
            new Error("Scoped Kali networking requires explicit network budgets in the engagement"),
          )
        const owner = assessment.owner
        const timeout = Math.min(
          input.timeout_ms ?? ForkCyberRuntimeContract.limits(config).default_job_timeout_ms,
          ForkCyberRuntimeContract.limits(config).profile_timeout_ms,
          budget?.duration_ms ?? 900000,
        )
        const inputs = yield* Effect.forEach(input.inputs ?? [], (file) =>
          store.readArtifact(owner, file.artifact).pipe(
            Effect.flatMap((artifact) =>
              artifact.bytes.length > ForkCyberRuntimeContract.INPUT_LIMIT
                ? Effect.fail(new Error("Input artifact exceeds 2 MiB"))
                : Effect.succeed({ name: file.name, bytes: artifact.bytes }),
            ),
          ),
        )
        if (config.network.kind === "engagement") yield* ensureNetwork(owner)
        const current = states.get(owner)
        if (current && current.size > 0)
          return yield* Effect.fail(new Error("A Kali environment is already running for this engagement"))
        const id = crypto.randomUUID()
        const job: JobState = {
          id,
          execution: id,
          kind: "environment",
          policy,
          stopped: yield* Deferred.make<void>(),
        }
        const active = current ?? new Set<JobState>()
        active.add(job)
        states.set(owner, active)
        const release = Effect.sync(() => {
          const running = states.get(owner)
          if (!running) return
          running.delete(job)
          if (running.size === 0) states.delete(owner)
        })
        const operation = Effect.gen(function* () {
          yield* store.start({
            id,
            ...assessment,
            tool: capture?.tool ?? "kali_run",
            input,
            provenance: {
              capture: "fake-runtime-v1",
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
          const network: ForkCyberRuntimeContract.JobNetwork =
            config.network.kind === "host"
              ? { kind: "host" as const, reservation: 0 }
              : budget
                ? yield* Effect.gen(function* () {
                    const before = yield* store.networkBudget(owner, budget.bytes_total)
                    const reserved = yield* store.reserveNetwork(owner, budget.bytes_per_job, budget.bytes_total)
                    return {
                      kind: "scoped" as const,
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
                : { kind: "none", reservation: 0 }
          const scripted = options.handler
            ? options.handler({ assessment, input, leases, inputs })
            : Effect.suspend(() => {
                const script = options.results?.[cursor] ?? defaultScript
                cursor += 1
                return script.delay_ms === undefined
                  ? Effect.succeed(script)
                  : Effect.sleep(script.delay_ms).pipe(Effect.as(script))
              })
          const stopped = Deferred.await(job.stopped).pipe(
            Effect.flatMap(() => Effect.fail(new Error("Kali environment stopped"))),
          )
          const script = yield* restore(Effect.raceFirst(scripted, stopped).pipe(Effect.timeout(timeout)))
          if (script.fail) return yield* Effect.fail(script.fail)
          const files = yield* Effect.forEach(script.files ?? [], (file) =>
            Effect.gen(function* () {
              yield* Schema.decodeUnknownEffect(ForkCyberRuntimeContract.FileName)(file.name)
              const bytes = ForkCyberCredentialOutput.scrub(Buffer.from(file.bytes), values, false)
              const rows = yield* store.artifact(owner, id, "kali.file", bytes, "application/octet-stream")
              return { name: file.name, artifact: rows[0]!.id, bytes: bytes.length }
            }),
          )
          const exit_code = script.exit_code ?? 0
          return {
            exit_code,
            stdout: script.stdout === undefined ? Buffer.alloc(0) : Buffer.from(script.stdout),
            stderr: script.stderr === undefined ? Buffer.alloc(0) : Buffer.from(script.stderr),
            network,
            files,
            environment: id,
            capture: capture === undefined ? undefined : yield* capture.parse({ execution: id, exit_code, files }),
          }
        }).pipe(Effect.ensuring(release))
        const result = yield* operation.pipe(Effect.exit)
        const stdout = Exit.isSuccess(result)
          ? ForkCyberCredentialOutput.scrub(result.value.stdout, values, false)
          : Buffer.alloc(0)
        const stderr = Exit.isSuccess(result)
          ? ForkCyberCredentialOutput.scrub(result.value.stderr, values, false)
          : Buffer.alloc(0)
        const output = yield* store.artifact(owner, id, "kali.stdout", stdout, "application/octet-stream")
        const errors = yield* store.artifact(owner, id, "kali.stderr", stderr, "application/octet-stream")
        if (options.inventory !== undefined)
          yield* store.artifact(owner, id, "kali.inventory", Buffer.from(options.inventory), "text/plain")
        const text = <E>(cause: Cause.Cause<E>) => ForkCyberCredentialOutput.scrubText(Cause.pretty(cause), values)
        const summary = Exit.isSuccess(result)
          ? {
              execution: id,
              stdout: output[0]!.id,
              stderr: errors[0]!.id,
              exit_code: result.value.exit_code,
              network: result.value.network,
              files: result.value.files,
              environment: result.value.environment,
              capture: result.value.capture,
            }
          : {
              execution: id,
              stdout: output[0]!.id,
              stderr: errors[0]!.id,
              error: text(result.cause),
              output_may_be_truncated: true,
            }
        const finished = yield* store.finish(
          owner,
          id,
          Exit.isSuccess(result) && result.value.exit_code === 0 ? "completed" : "error",
          summary,
          Exit.hasInterrupts(result) ? "interrupted" : undefined,
        )
        if (Exit.isFailure(result))
          return yield* Effect.fail(
            new Error(`Kali execution ${id} failed; evidence ${finished[0]!.id}. ${text(result.cause)}`),
          )
        return {
          execution: id,
          stdout: output[0]!.id,
          stderr: errors[0]!.id,
          stdout_excerpt: ForkCyberRuntimeContract.excerpt(stdout),
          stderr_excerpt: ForkCyberRuntimeContract.excerpt(stderr),
          exit_code: result.value.exit_code,
          network: result.value.network,
          files: result.value.files,
          environment: result.value.environment,
          capture: result.value.capture,
          evidence: finished[0]!.id,
          completion_evidence: result.value.exit_code === 0 ? [finished[0]!.id] : [],
          artifacts: yield* store.artifacts(owner, id),
        }
      }),
    )

  const runtimeStatus = Effect.sync(statusNow)
  function status(): Effect.Effect<ForkCyberRuntimeContract.RuntimeStatus>
  function status(owner: string): Effect.Effect<readonly ForkCyberRuntimeContract.ActiveJob[]>
  function status(owner?: string): unknown {
    return owner === undefined ? runtimeStatus : Effect.sync(() => jobs(owner))
  }
  const ensure = Effect.sync(() => {
    ensured = true
    return statusNow()
  })
  const stop = (owner: string) => remove(owner)
  const cleanup = (owner: string, _includeLock = true, execution?: string) => remove(owner, execution)
  const shutdown = Effect.suspend(() => {
    if ([...states.values()].some((active) => active.size > 0))
      return Effect.fail(new Error("Runtime has active jobs"))
    ensured = false
    states.clear()
    return Effect.void
  })
  return {
    backend: "fake" as const,
    ensure: () => ensure,
    status,
    diagnose: () =>
      Effect.succeed({
        checked: true as const,
        daemon: "available" as const,
        image: "available" as const,
        network:
          config.network.kind === "scoped"
            ? ("available" as const)
            : config.network.kind === "engagement"
              ? ("on_demand" as const)
              : config.network.kind === "host"
                ? ("host" as const)
                : ("none" as const),
      }),
    network: ensureNetwork,
    run,
    stop,
    cleanup,
    shutdown: () => shutdown,
  }
}
