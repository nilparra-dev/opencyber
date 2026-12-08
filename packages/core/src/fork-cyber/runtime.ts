export * as ForkCyberRuntime from "./runtime.js"

import { Effect } from "effect"
import { ForkCyberRuntimeContract } from "./runtime/contract.js"
import { ForkCyberRuntimeDocker } from "./runtime/docker.js"
import { ForkCyberRuntimeFake } from "./runtime/fake.js"
import { ForkCyberRuntimeLima } from "./runtime/lima.js"
import { ForkCyberRuntimePodman } from "./runtime/podman.js"
import { ForkCyberRuntimeRemote } from "./runtime/remote.js"
import { ForkCyberRuntimeWsl } from "./runtime/wsl.js"

export { Config, INPUT_LIMIT, Run, excerpt, limits } from "./runtime/contract.js"
export { command, diagnose } from "./runtime/docker.js"
export type {
  ActiveJob,
  Artifact,
  Assessment,
  Backend,
  CaptureSpec,
  CallbackResult,
  Diagnosis,
  Engine,
  JobFile,
  JobNetwork,
  JobResult,
  Leased,
  NetworkHandle,
  RemoteStatus,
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
  // Explicitly create or validate the deterministic per-engagement network. Jobs call the same path; the operator
  // and the real Docker laboratory use it to attach a target before the job starts.
  network(owner: string): Effect.Effect<ForkCyberRuntimeContract.NetworkHandle, Error>
  run<Capture = never>(
    assessment: ForkCyberRuntimeContract.Assessment,
    input: ForkCyberRuntimeContract.RunInput,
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
  // Rootless Podman scoped networking is opt-in until the CI spike proves it. The default refusal is the honest state.
  podmanScoped?: boolean
  // Injected probe boundary for the WSL2 backend. Production uses wsl.exe and no caller supplies this.
  wsl?: ForkCyberRuntimeWsl.Options
  // Injected probe boundary for the Lima backend. Production uses limactl and no caller supplies this.
  lima?: ForkCyberRuntimeLima.Options
  // Injected probe boundary for the remote backend. Production uses ssh and no caller supplies this.
  remote?: ForkCyberRuntimeRemote.Options
}

// A fake backend must be selected explicitly. Otherwise the managed configuration chooses the engine; a job
// configuration without a backend keeps the historical Docker default, including legacy opencyber-kali.jsonc.
export function make(options: RuntimeOptions): Runtime {
  if (options.backend === "fake")
    return ForkCyberRuntimeFake.make(options.store, options.profile, options.config, options.fake)
  const engine = options.backend ?? options.config.backend ?? "docker"
  if (engine === "wsl") return ForkCyberRuntimeWsl.make(options.store, options.profile, options.config, options.wsl)
  if (engine === "lima") return ForkCyberRuntimeLima.make(options.store, options.profile, options.config, options.lima)
  if (engine === "remote")
    return ForkCyberRuntimeRemote.make(options.store, options.profile, options.config, options.remote)
  return engine === "podman"
    ? ForkCyberRuntimePodman.make(options.store, options.profile, options.config, {
        scoped: options.podmanScoped,
      })
    : ForkCyberRuntimeDocker.make(options.store, options.profile, options.config)
}
