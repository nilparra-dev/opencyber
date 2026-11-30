export * as ForkCyberRuntime from "./runtime.js"

import { Effect, Schema } from "effect"
import { ForkCyberDiagnostics } from "./diagnostics.js"
import { ForkCyberScope } from "./scope.js"

export const Name = Schema.String.check(Schema.isPattern(/^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$/))
const ImageID = Schema.String.check(Schema.isPattern(/^sha256:[a-f0-9]{64}$/))
const FileName = Schema.String.check(Schema.isPattern(/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/))
const integer = (minimum: number, maximum: number) =>
  Schema.Number.check(Schema.isInt(), Schema.isBetween({ minimum, maximum }))

// A reference the daemon can pull without a tag lookup. The parser lives in scope.ts because the engagement also
// records the registry as a target; duplicating the rule here would let the two drift.
export const DigestRef = Schema.String.check(
  Schema.makeFilter<string>(
    (value) =>
      ForkCyberScope.imageReference(value) !== undefined ||
      "Expected an explicit registry host, repository and sha256 digest, without a tag",
  ),
)
export type DigestRef = typeof DigestRef.Type

export const digest = (value: DigestRef) => ForkCyberScope.imageReference(value)

// The operator owns the image and the network. The model never supplies either, so a runtime instance carries
// them and every job inherits them.
export const Config = Schema.Struct({
  image: ImageID,
  network: Schema.Union([
    Schema.Struct({ kind: Schema.Literal("none") }),
    Schema.Struct({ kind: Schema.Literal("scoped"), name: Name }),
  ]),
  memory_mb: Schema.optional(integer(256, 8192)),
  work_mb: Schema.optional(integer(16, 1024)),
  cpus: Schema.optional(Schema.Number.check(Schema.isBetween({ minimum: 0.1, maximum: 8 }))),
  timeout_ms: Schema.optional(integer(100, 900000)),
  executable_work: Schema.optional(Schema.Boolean),
})
export type Config = typeof Config.Type

export const Status = Schema.Struct({
  backend: Schema.String,
  state: Schema.Literals(["starting", "ready", "stopped", "unavailable"]),
  version: Schema.NullOr(Schema.String),
  reason: Schema.NullOr(Schema.String),
})
export type Status = typeof Status.Type

export const Image = Schema.Struct({
  reference: DigestRef,
  digest: Schema.String.check(Schema.isPattern(/^sha256:[a-f0-9]{64}$/)),
  id: ImageID,
  repo_digests: Schema.Array(Schema.String),
  status: Schema.NullOr(Schema.String),
})
export type Image = typeof Image.Type

export const NetworkHandle = Schema.Union([
  Schema.Struct({ engagement: Name, kind: Schema.Literal("none") }),
  Schema.Struct({ engagement: Name, kind: Schema.Literal("scoped"), name: Name }),
])
export type NetworkHandle = typeof NetworkHandle.Type

export const Job = Schema.Struct({
  scope: Name,
  argv: Schema.Array(Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(16384))).check(
    Schema.isMinLength(1),
    Schema.isMaxLength(128),
  ),
  timeout_ms: Schema.optional(integer(100, 900000)),
  inputs: Schema.optional(
    Schema.Array(Schema.Struct({ name: FileName, bytes: Schema.Uint8Array })).check(Schema.isMaxLength(16)),
  ),
  outputs: Schema.optional(Schema.Array(FileName).check(Schema.isMaxLength(16))),
})
export type Job = typeof Job.Type

export interface JobResult {
  readonly container: string
  readonly image: string
  readonly network: NetworkHandle
  readonly exit_code: number
  readonly timed_out: boolean
  readonly stdout: Buffer
  readonly stderr: Buffer
  readonly stdout_truncated: boolean
  readonly stderr_truncated: boolean
  readonly files: readonly { readonly name: string; readonly bytes: Buffer }[]
}

// The runtime vocabulary reuses the diagnostic categories the cyber tools already report, so a Docker failure
// reaches cyber_capabilities and cyber_doctor with a category and a recovery step instead of a bare Error.
export type RuntimeError = ForkCyberDiagnostics.Failure

export interface Runtime {
  /** Idempotent. Verifies the backend is usable; a managed backend also starts or imports it. */
  readonly ensure: () => Effect.Effect<Status, RuntimeError>
  /** Reports the last known state. It never fails: an unreachable backend is a state, not an exception. */
  readonly status: () => Effect.Effect<Status>
  readonly pull: (ref: DigestRef) => Effect.Effect<Image, RuntimeError>
  readonly network: (engagement: string) => Effect.Effect<NetworkHandle, RuntimeError>
  readonly run: (job: Job) => Effect.Effect<JobResult, RuntimeError>
  readonly stop: (scope: string) => Effect.Effect<void, RuntimeError>
  /** Idle shutdown. Shared daemons are left running; a backend we own is terminated. */
  readonly shutdown: () => Effect.Effect<void>
}

export const INPUT_LIMIT = 2 * 1024 * 1024

export function limits(config: Config) {
  return {
    memory_mb: config.memory_mb ?? 512,
    cpus: config.cpus ?? 1,
    work_mb: config.work_mb ?? 128,
    executable_work: config.executable_work ?? false,
    profile_timeout_ms: config.timeout_ms ?? 300000,
    default_job_timeout_ms: Math.min(60000, config.timeout_ms ?? 300000),
    input_artifact_bytes: INPUT_LIMIT,
    combined_input_base64_bytes: 4 * 1024 * 1024,
    input_files: 16,
    output_files: 16,
  }
}
