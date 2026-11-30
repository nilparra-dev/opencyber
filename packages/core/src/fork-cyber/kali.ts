export * as ForkCyberKali from "./kali.js"

import { ForkCyberRuntime } from "./runtime.js"
import type { ForkCyberRuntimeLima } from "./runtime/lima.js"
import type { ForkCyberRuntimeRemote } from "./runtime/remote.js"
import type { ForkCyberRuntimeWsl } from "./runtime/wsl.js"

// Public Kali API. The schemas, limits and shared types live in the runtime contract so every backend observes the
// same bounds; `manager` takes the engine from the configuration unless a caller explicitly selects one.
export { Config, INPUT_LIMIT, Run, command, diagnose, excerpt, limits } from "./runtime.js"
export type {
  ActiveJob,
  Assessment,
  Backend,
  Engine,
  FakeOptions,
  NetworkHandle,
  Runtime,
  RuntimeStatus,
  StopResult,
  Store,
} from "./runtime.js"

export function manager(
  store: ForkCyberRuntime.Store,
  profile: string,
  configuration: ForkCyberRuntime.Config,
  options: {
    backend?: ForkCyberRuntime.Backend
    fake?: ForkCyberRuntime.FakeOptions
    podmanScoped?: boolean
    wsl?: ForkCyberRuntimeWsl.Options
    lima?: ForkCyberRuntimeLima.Options
    remote?: ForkCyberRuntimeRemote.Options
  } = {},
) {
  return ForkCyberRuntime.make({ store, profile, config: configuration, ...options })
}
