export * as ForkCyberRuntimeEngine from "./engine.js"

import { isIP } from "node:net"
import { Cause, Effect, Exit, Schema } from "effect"
import { ForkCyberStore } from "../store.js"
import { ForkCyberScope } from "../scope.js"
import { ForkCyberNetwork } from "../network.js"
import { ForkCyberCredentialOutput } from "../credential-output.js"
import { ForkCyberRuntimeContract } from "./contract.js"

export const label = "org.opencyber.environment"

export type CommandResult = { stdout: Buffer; stderr: Buffer; code: number }
export type CommandCapture = { stdout: Buffer[]; stderr: Buffer[] }
export type Command = (
  args: string[],
  input?: string,
  timeout?: number,
  capture?: CommandCapture,
  allowFailure?: boolean,
) => Effect.Effect<CommandResult, Error>

export type Inspected = {
  id: string
  running: boolean
  labels: Record<string, string | null | undefined>
}

export type CreateOptions =
  | { kind: "resolver" }
  | { kind: "guard"; addresses: ForkCyberNetwork.Addresses }
  // Podman puts the pinned hosts on the workload too. Docker keeps its existing argv and resolves through the
  // engine's DNS instead.
  | { kind: "environment"; network?: string; addresses?: ForkCyberNetwork.Addresses }

export type CreateInput = {
  name: string
  owner: string
  policy: string
  config: ForkCyberRuntimeContract.Config
  execution: string
  timeout: number
  options: CreateOptions
}

// Everything that differs between container engines. The lifecycle below is shared so Docker and Podman cannot
// drift on admission, evidence, budgets, cleanup or cancellation.
export type Adapter = {
  backend: "docker" | "podman" | "wsl" | "lima"
  // The engine that actually executes a job. A WSL2 or Lima backend runs Podman inside the VM/distro.
  engine: "docker" | "podman"
  label: "Docker" | "Podman" | "WSL2 Podman" | "Lima Podman"
  provenance: string
  command: Command
  createArgs(input: CreateInput): string[]
  // Podman accepts a bare image ID; Docker uses the recorded `sha256:` form.
  imageArgument(config: ForkCyberRuntimeContract.Config): string
  inspect(target: string): Effect.Effect<Inspected, Error>
  // Docker and Podman word a vanished container differently. A missing environment is a failed job, not a command
  // that ran and returned this exit code.
  containerGone(text: string): boolean
  diagnose(config: ForkCyberRuntimeContract.Config): Effect.Effect<ForkCyberRuntimeContract.Diagnosis>
  // Rootless Podman cannot yet promise the scoped nftables guard without proof. Docker always can.
  scoped(config: ForkCyberRuntimeContract.Config): { available: true } | { available: false; reason: string }
  // Podman resolves DNS on a routable address instead of Docker's 127.0.0.11. Scoped jobs deny the runtime's own
  // resolvers explicitly. Docker returns an empty list without running anything, keeping its argv unchanged.
  resolvers?(target: string): Effect.Effect<readonly string[], Error>
  // Idle shutdown for a backend with a VM or distro. Docker and Podman have no daemon to stop on this path.
  shutdown?(): Effect.Effect<void, Error>
  unavailable: { daemon: string; image: string; network: string }
}

const limit = ForkCyberRuntimeContract.INPUT_LIMIT

// The container name is the cross-process admission lock. Podman can accept a second create with the same name
// before the first one is fully registered, so a process-local guard makes same-process admission deterministic.
// It is keyed by profile + owner and released when the job ends, including failures and interruption.
const active = new Set<string>()

// A job is one ephemeral container; artifacts and evidence stay on the host.
export function make(
  store: ForkCyberRuntimeContract.Store,
  profile: string,
  configuration: ForkCyberRuntimeContract.Config,
  adapter: Adapter,
) {
  const config = configuration
  const policy = ForkCyberStore.digest(Buffer.from(JSON.stringify(config)))
  const identity = (owner: string) => ForkCyberStore.digest(Buffer.from(JSON.stringify([profile, owner])))
  const name = (owner: string) => `opencyber-${identity(owner).slice(0, 32)}`
  const admission = (owner: string) => `${profile}\u0000${owner}`
  const owned = Effect.fn(function* (owner: string, target: string) {
    const container = yield* adapter.inspect(target)
    if (container.labels[label] !== identity(owner))
      return yield* Effect.fail(new Error("Container ownership does not match this engagement and profile"))
    return container
  })
  const list = (owner: string) =>
    adapter.command(["ps", "-aq", "--filter", `label=${label}=${identity(owner)}`]).pipe(
      Effect.map((result) => result.stdout.toString().trim().split(/\s+/).filter(Boolean)),
    )
  const jobs = Effect.fn(function* (owner: string) {
    return (yield* Effect.forEach(yield* list(owner), (id) =>
      owned(owner, id).pipe(
        Effect.map((item) => ({
          id: item.id,
          running: item.running,
          kind: item.labels["org.opencyber.kind"],
          policy: item.labels["org.opencyber.policy"],
          execution: item.labels["org.opencyber.execution"],
        })),
        // Stop and the job finalizer can remove a listed container before inspection.
        Effect.catchIf(
          (error) => adapter.containerGone(error.message),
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
    const order = (kind: string | null | undefined) => (kind === "lock" ? 2 : kind === "guard" ? 1 : 0)
    // Removal is idempotent: another client or the job finalizer can remove the same container between status and rm.
    for (const container of containers.toSorted((a, b) => order(a.kind) - order(b.kind)))
      yield* adapter.command(["rm", "-f", container.id], undefined, 30000, undefined, true)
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
        const owner = assessment.owner
        const lock = admission(owner)
        if (active.has(lock))
          return yield* Effect.fail(new Error("A Kali environment is already running for this engagement"))
        active.add(lock)
        return yield* Effect.gen(function* () {
        // File names become argv paths under /work, so they must be plain names.
        yield* Effect.forEach(leases, (lease) => Schema.decodeUnknownEffect(ForkCyberRuntimeContract.FileName)(lease.name))
        const values = leases.map((lease) => lease.value)
        const leased = leases.map((lease) => ({ name: lease.name, base64: lease.value.toString("base64") }))
        const config =
          input.network === "none" ? { ...configuration, network: { kind: "none" as const } } : configuration
        if (assessment.manifest.derived) return yield* Effect.fail(new Error("Kali requires an explicit engagement"))
        if (config.network.kind === "scoped" && ["host", "bridge", "none"].includes(config.network.name))
          return yield* Effect.fail(new Error("Use a dedicated scoped audit network"))
        // Refuse unsupported scoped networking before the admission lock, any network reservation or any container.
        if (config.network.kind === "scoped") {
          const capability = adapter.scoped(config)
          if (!capability.available) return yield* Effect.fail(new Error(capability.reason))
        }
        const budget = config.network.kind === "scoped" ? assessment.manifest.rules_of_engagement.network : undefined
        if (config.network.kind === "scoped" && !budget)
          return yield* Effect.fail(
            new Error("Scoped Kali networking requires explicit network budgets in the engagement"),
          )
        const id = crypto.randomUUID()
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
        // The engine's unique name is the cross-process admission lock. A crash leaves it for explicit cleanup.
        const lock = (yield* adapter.command([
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
          adapter.imageArgument(config),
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
              capture: adapter.provenance,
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
              const resolver = (yield* adapter.command(
                adapter.createArgs({
                  name: `${name(owner)}-resolver`,
                  owner: identity(owner),
                  policy,
                  config,
                  execution: id,
                  timeout: 30000,
                  options: { kind: "resolver" },
                }),
              )).stdout
                .toString()
                .trim()
              yield* adapter.command(["start", resolver])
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
              const resolved = yield* adapter.command(
                ["exec", "-i", resolver, "python3", "-I", "-c", ForkCyberNetwork.RESOLVE],
                JSON.stringify(hosts),
              )
              const addresses = yield* Schema.decodeUnknownEffect(Schema.fromJsonString(ForkCyberNetwork.Addresses))(
                resolved.stdout.toString(),
              )
              yield* adapter.command(["rm", "-f", resolver])
              const guard = (yield* adapter.command(
                adapter.createArgs({
                  name: `${name(owner)}-guard`,
                  owner: identity(owner),
                  policy,
                  config,
                  execution: id,
                  timeout,
                  options: { kind: "guard", addresses },
                }),
              )).stdout
                .toString()
                .trim()
              guards.push(guard)
              yield* adapter.command(["start", guard])
              // The guard shares the workload's network namespace. Read its resolver after it joins the scoped network
              // so Podman's DNS deny covers the nameservers the workload will actually use.
              const resolvers = adapter.resolvers ? yield* adapter.resolvers(guard) : []
              const rules = yield* Effect.try(() => ForkCyberNetwork.policy(assessment.manifest, addresses, resolvers))
              // Install the complete policy before creating a container that can execute model commands.
              yield* adapter.command(["exec", "-i", guard, "nft", "-f", "-"], rules)
              yield* store.artifact(
                owner,
                id,
                "kali.network.policy",
                Buffer.from(JSON.stringify({ rules, addresses, budget, reserved_bytes: reserved })),
                "application/json",
              )
              return {
                guard,
                addresses,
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
            const environment = (yield* adapter.command(
              adapter.createArgs({
                name: name(owner),
                owner: identity(owner),
                policy,
                config,
                execution: id,
                timeout,
                options: {
                  kind: "environment",
                  ...(network ? { network: `container:${network.guard}`, addresses: network.addresses } : {}),
                },
              }),
            )).stdout
              .toString()
              .trim()
            yield* adapter.command(["start", environment])
            yield* adapter.command(["exec", "-i", environment, "python3", "-I", "-c", INPUTS], JSON.stringify([...inputs, ...leased]))
            const inventory = yield* adapter.command(["exec", environment, "cat", "/opt/opencyber/packages.txt"])
            yield* store.artifact(owner, id, "kali.inventory", inventory.stdout, "text/plain")
            const result = yield* restore(
              adapter.command(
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
            if (result.code !== 0 && adapter.containerGone(result.stderr.toString()))
              return yield* Effect.fail(new Error(`Kali environment ended during the job (exit ${result.code})`))
            // Podman can return 0 when the environment is removed while exec runs. A job whose environment is gone
            // is cancelled/failed, never a successful command.
            const alive = yield* adapter.inspect(environment).pipe(Effect.result)
            if (alive._tag === "Failure" || !alive.success.running)
              return yield* Effect.fail(new Error("Kali environment ended during the job"))
            const artifacts = yield* Effect.forEach(input.outputs ?? [], (file) =>
              Effect.gen(function* () {
                const output = yield* adapter.command(["exec", environment, "python3", "-I", "-c", OUTPUT, file])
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
            adapter.command(["exec", guard, "nft", "-j", "list", "table", "inet", "opencyber"]).pipe(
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
              Effect.andThen(adapter.command(["rm", "-f", lock], undefined, 30000, undefined, true)),
              Effect.orDie,
            ),
          ),
        )
        }).pipe(Effect.ensuring(Effect.sync(() => active.delete(lock))))
      }),
    )
  const runtimeStatus = adapter.diagnose(config).pipe(Effect.map(toStatus(adapter)))
  function status(): Effect.Effect<ForkCyberRuntimeContract.RuntimeStatus>
  function status(owner: string): Effect.Effect<readonly ForkCyberRuntimeContract.ActiveJob[]>
  function status(owner?: string): unknown {
    return owner === undefined ? runtimeStatus : jobs(owner)
  }
  const ensure = Effect.gen(function* () {
    const result = yield* adapter.diagnose(config)
    const ready = toStatus(adapter)(result)
    if (!ready.ready) {
      if (result.daemon !== "available") return yield* Effect.fail(new Error(adapter.unavailable.daemon))
      const failed = (result.podman ?? []).find((check) => check.status === "fail")
      if (failed) return yield* Effect.fail(new Error(`Podman readiness failed: ${failed.name}: ${failed.detail}`))
      if (result.network === "unsupported") return yield* Effect.fail(new Error(adapter.unavailable.network))
      if (result.image !== "available") return yield* Effect.fail(new Error(adapter.unavailable.image))
      return yield* Effect.fail(new Error(adapter.unavailable.network))
    }
    return ready
  })
  const stop = (owner: string) => cleanup(owner)
  return {
    backend: adapter.backend,
    ensure: () => ensure,
    status,
    diagnose: () => adapter.diagnose(config),
    run,
    stop,
    cleanup,
    shutdown: () => adapter.shutdown?.() ?? Effect.void,
  }
}

function toStatus(adapter: Adapter) {
  return (result: ForkCyberRuntimeContract.Diagnosis): ForkCyberRuntimeContract.RuntimeStatus => ({
    backend: adapter.backend,
    engine: adapter.engine,
    ready:
      result.daemon === "available" &&
      result.image === "available" &&
      (result.network === "available" || result.network === "none") &&
      !(result.podman ?? []).some((check) => check.status === "fail"),
    daemon: result.daemon,
    image: result.image,
    network: result.network,
    ...(result.wsl === undefined ? {} : { wsl: result.wsl }),
    ...(result.lima === undefined ? {} : { lima: result.lima }),
  })
}

export const INPUTS = `import os,json,sys,base64
for item in json.load(sys.stdin):
    fd=os.open('/work/'+item['name'],os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f: f.write(base64.b64decode(item['base64'],validate=True))
`
export const OUTPUT = `import os,sys,stat
fd=os.open('/work/'+sys.argv[1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
with os.fdopen(fd,'rb') as f:
    if not stat.S_ISREG(os.fstat(f.fileno()).st_mode): raise ValueError('Output must be a regular file')
    data=f.read(2097153)
    if len(data)>2097152: raise ValueError('Output exceeds 2 MiB')
    sys.stdout.buffer.write(data)
`
