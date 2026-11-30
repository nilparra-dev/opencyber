export * as ForkCyberRuntimeFake from "./fake.js"

import { Effect, Schema } from "effect"
import { ForkCyberDiagnostics } from "../diagnostics.js"
import { ForkCyberRuntime } from "../runtime.js"

export type Call =
  | { readonly operation: "ensure" }
  | { readonly operation: "status" }
  | { readonly operation: "pull"; readonly reference: string }
  | { readonly operation: "network"; readonly engagement: string }
  | { readonly operation: "run"; readonly job: ForkCyberRuntime.Job }
  | { readonly operation: "stop"; readonly scope: string }
  | { readonly operation: "shutdown" }

export interface Fake {
  readonly runtime: ForkCyberRuntime.Runtime
  readonly calls: Call[]
  readonly state: { status: ForkCyberRuntime.Status }
}

// No process is ever spawned, so tests can exercise lifecycle and failure paths on a machine without Docker. The
// call log makes the interface observable without a global recorder.
export function make(
  input: {
    readonly status?: ForkCyberRuntime.Status
    readonly network?: ForkCyberRuntime.Config["network"]
    readonly result?: Partial<ForkCyberRuntime.JobResult>
  } = {},
): Fake {
  const calls: Call[] = []
  const state = {
    status: input.status ?? {
      backend: "fake",
      state: "ready",
      version: "fake",
      reason: null,
    },
  }
  const network = input.network ?? { kind: "none" }
  const handle = (engagement: string): ForkCyberRuntime.NetworkHandle =>
    network.kind === "none"
      ? { engagement, kind: "none" }
      : { engagement, kind: "scoped", name: network.name }

  const ensure = Effect.fn("ForkCyberRuntimeFake.ensure")(function* () {
    calls.push({ operation: "ensure" })
    if (state.status.state === "unavailable")
      return yield* Effect.fail(notReady("runtime.ensure", state.status.reason))
    state.status = { ...state.status, state: "ready", reason: null }
    return state.status
  })

  const status = Effect.fn("ForkCyberRuntimeFake.status")(function* () {
    calls.push({ operation: "status" })
    return state.status
  })

  const pull = Effect.fn("ForkCyberRuntimeFake.pull")(function* (reference: ForkCyberRuntime.DigestRef) {
    calls.push({ operation: "pull", reference })
    const image = ForkCyberRuntime.digest(reference)
    if (image === undefined)
      return yield* Effect.fail(inputFailure("runtime.pull", "Expected a digest-pinned image reference"))
    return {
      reference,
      digest: image.digest,
      id: `sha256:${"0".repeat(64)}`,
      repo_digests: [reference],
      status: null,
    } satisfies ForkCyberRuntime.Image
  })

  const networkOf = Effect.fn("ForkCyberRuntimeFake.network")(function* (engagement: string) {
    calls.push({ operation: "network", engagement })
    const owner = yield* Schema.decodeUnknownEffect(ForkCyberRuntime.Name)(engagement).pipe(
      Effect.mapError(() => inputFailure("runtime.network", "Expected an engagement identifier")),
    )
    return handle(owner)
  })

  const run = Effect.fn("ForkCyberRuntimeFake.run")(function* (job: ForkCyberRuntime.Job) {
    calls.push({ operation: "run", job })
    if (state.status.state !== "ready")
      return yield* Effect.fail(notReady("runtime.run", state.status.reason))
    return {
      container: `fake-${calls.length}`,
      image: `sha256:${"f".repeat(64)}`,
      network: handle(job.scope),
      exit_code: 0,
      timed_out: false,
      stdout: Buffer.alloc(0),
      stderr: Buffer.alloc(0),
      stdout_truncated: false,
      stderr_truncated: false,
      files: (job.outputs ?? []).map((name) => ({ name, bytes: Buffer.alloc(0) })),
      ...input.result,
    } satisfies ForkCyberRuntime.JobResult
  })

  const stop = Effect.fn("ForkCyberRuntimeFake.stop")(function* (scope: string) {
    calls.push({ operation: "stop", scope })
    yield* Schema.decodeUnknownEffect(ForkCyberRuntime.Name)(scope).pipe(
      Effect.mapError(() => inputFailure("runtime.stop", "Expected an engagement identifier")),
    )
  })

  const shutdown = Effect.fn("ForkCyberRuntimeFake.shutdown")(function* () {
    calls.push({ operation: "shutdown" })
    state.status = { ...state.status, state: "stopped", reason: null }
  })

  return {
    runtime: { ensure, status, pull, network: networkOf, run, stop, shutdown },
    calls,
    state,
  }
}

function inputFailure(operation: string, message: string) {
  return new ForkCyberDiagnostics.Failure({
    category: "input",
    operation,
    message,
    target_started: false,
    effects: "not_started",
  })
}

function notReady(operation: string, reason: string | null) {
  return new ForkCyberDiagnostics.Failure({
    category: "configuration",
    operation,
    message: reason ?? "The fake runtime is not ready",
    target_started: false,
    effects: "not_started",
  })
}
