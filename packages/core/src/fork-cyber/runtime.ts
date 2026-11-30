export * as ForkCyberRuntime from "./runtime.js"

import { Effect } from "effect"
import { ForkCyberRuntimeContract } from "./runtime/contract.js"
import { ForkCyberRuntimeDocker } from "./runtime/docker.js"
import { ForkCyberRuntimeFake } from "./runtime/fake.js"

export { Config, INPUT_LIMIT, Run, excerpt, limits } from "./runtime/contract.js"
export { command, diagnose } from "./runtime/docker.js"
export type {
  ActiveJob,
  Artifact,
  Assessment,
  Backend,
  CaptureSpec,
  Diagnosis,
  JobFile,
  JobNetwork,
  JobResult,
  Leased,
  RuntimeStatus,
  StopResult,
  Store,
} from "./runtime/contract.js"
export type { FakeOptions } from "./runtime/fake.js"

// The manager calls this seam. Docker is the default and keeps the existing behavior; the fake backend is for tests
// and for backends that do not exist yet. Tools never choose a backend.
// `status()` reports backend readiness while `status(owner)` keeps the manager's job listing. `stop` is the lifecycle
// verb; `cleanup` preserves the previous manager signature, including its lock and execution filters.
export interface Runtime {
  readonly backend: ForkCyberRuntimeContract.Backend
  ensure(): Effect.Effect<ForkCyberRuntimeContract.RuntimeStatus, Error>
  status(): Effect.Effect<ForkCyberRuntimeContract.RuntimeStatus>
  status(owner: string): Effect.Effect<readonly ForkCyberRuntimeContract.ActiveJob[]>
  diagnose(): Effect.Effect<ForkCyberRuntimeContract.Diagnosis>
  run<Capture = never>(
    assessment: ForkCyberRuntimeContract.Assessment,
    input: ForkCyberRuntimeContract.Run,
    capture?: ForkCyberRuntimeContract.CaptureSpec<Capture>,
    leases?: readonly ForkCyberRuntimeContract.Leased[],
  ): Effect.Effect<ForkCyberRuntimeContract.JobResult<Capture>, Error>
  stop(owner: string): Effect.Effect<ForkCyberRuntimeContract.StopResult, Error>
  cleanup(owner: string, includeLock?: boolean, execution?: string): Effect.Effect<ForkCyberRuntimeContract.StopResult, Error>
  shutdown(): Effect.Effect<void, Error>
}

export type RuntimeOptions = {
  store: ForkCyberRuntimeContract.Store
  profile: string
  config: ForkCyberRuntimeContract.Config
  backend?: ForkCyberRuntimeContract.Backend
  fake?: ForkCyberRuntimeFake.FakeOptions
}

// A fake backend must be selected explicitly; Docker remains the default.
export function make(options: RuntimeOptions): Runtime {
  return options.backend === "fake"
    ? ForkCyberRuntimeFake.make(options.store, options.profile, options.config, options.fake)
    : ForkCyberRuntimeDocker.make(options.store, options.profile, options.config)
}
