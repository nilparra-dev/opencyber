export * as ForkCyberKali from "./kali.js"

import { ForkCyberRuntime } from "./runtime.js"

// Public Kali API. The schemas, limits and shared types live in the runtime contract so every backend observes the
// same bounds; `manager` selects Docker unless a caller explicitly asks for the fake backend.
export { Config, INPUT_LIMIT, Run, command, diagnose, excerpt, limits } from "./runtime.js"
export type { ActiveJob, Assessment, Backend, FakeOptions, Runtime, RuntimeStatus, StopResult, Store } from "./runtime.js"

export function manager(
  store: ForkCyberRuntime.Store,
  profile: string,
  configuration: ForkCyberRuntime.Config,
  options: { backend?: ForkCyberRuntime.Backend; fake?: ForkCyberRuntime.FakeOptions } = {},
) {
  return ForkCyberRuntime.make({ store, profile, config: configuration, ...options })
}
