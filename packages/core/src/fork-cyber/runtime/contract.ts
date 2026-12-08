export * as ForkCyberRuntimeContract from "./contract.js"

import { isIP } from "node:net"
import { isAbsolute } from "node:path"
import { Effect, Schema } from "effect"
import { ForkCyberScope } from "../scope.js"
import { ForkCyberStore } from "../store.js"

const integer = (minimum: number, maximum: number) =>
  Schema.Number.check(Schema.isInt(), Schema.isBetween({ minimum, maximum }))
// The remote backend runs Podman on an operator-managed SSH host. Every value is operator configuration and never
// model input; the host and user become one fixed SSH argv element, and the identity and known-hosts paths stay local.
const Host = Schema.String.check(
  Schema.isMinLength(1),
  Schema.isMaxLength(253),
  Schema.makeFilter<string>((value) =>
    /^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/.test(value) && !value.includes("..")
      ? true
      : isIP(value) === 6
        ? true
        : "Expected a DNS name, IPv4 or IPv6 address without whitespace or shell characters",
  ),
)
const User = Schema.String.check(Schema.isPattern(/^[A-Za-z_][A-Za-z0-9_.-]{0,31}$/))
const AbsolutePath = Schema.String.check(
  Schema.isMinLength(1),
  Schema.isMaxLength(4096),
  Schema.makeFilter<string>((value) =>
    isAbsolute(value) && !/[\0\r\n]/.test(value)
      ? true
      : "Expected an absolute path without NUL or line breaks",
  ),
)
export const Remote = Schema.Struct({
  host: Host,
  user: User,
  port: Schema.optional(integer(1, 65535)),
  identity: Schema.optional(AbsolutePath),
  known_hosts: Schema.optional(AbsolutePath),
})
export type RemoteSettings = typeof Remote.Type
export const FileName = Schema.String.check(Schema.isPattern(/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/))
export const Config = Schema.Struct({
  // Selected only by the operator's managed configuration. A job configuration without a backend keeps the
  // historical Docker behavior, including the legacy opencyber-kali.jsonc file.
  backend: Schema.optional(Schema.Literals(["docker", "podman", "wsl", "lima", "remote"])),
  // The WSL2 backend runs Podman inside an operator-installed managed distro. The names are operator values, never
  // model values, and every command is assembled from them without a shell.
  wsl: Schema.optional(
    Schema.Struct({
      distro: Schema.String.check(Schema.isPattern(/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/)),
      user: Schema.String.check(Schema.isPattern(/^[A-Za-z0-9_][A-Za-z0-9_-]{0,31}$/)),
    }),
  ),
  // The Lima backend runs Podman inside an operator-started macOS VM. The VM name is operator configuration, never
  // model input, and "default" is refused because it is the user's shared Lima instance.
  lima: Schema.optional(
    Schema.Struct({
      vm: Schema.String.check(Schema.isPattern(/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/)),
    }),
  ),
  // The remote backend runs the B2 Podman lifecycle on an SSH host. Only the operator configuration supplies these
  // values; the model never does, and the adapter never accepts a remote flag from a job.
  remote: Schema.optional(Remote),
  image: Schema.String.check(Schema.isPattern(/^sha256:[a-f0-9]{64}$/)),
  // A managed installation records the signed registry digest and reference next to the local image ID.
  digest: Schema.optional(Schema.String.check(Schema.isPattern(/^sha256:[a-f0-9]{64}$/))),
  source: Schema.optional(
    Schema.String.check(
      Schema.makeFilter<string>(
        (value) =>
          ForkCyberScope.imageReference(value) !== undefined ||
          "Expected a registry host, repository and sha256 digest, without a tag",
      ),
    ),
  ),
  // The per-engagement mode has no model-supplied name: the engine derives one deterministic name per engagement and
  // ownership-labels it. It is Docker-only until the Podman, WSL2 and Lima scoped paths are proven.
  // "host" shares the host network namespace. It is the free-mode default on WSL2 so the installed Kali tools can
  // reach the target without Docker. It has no scope guard, byte budget or callback; Docker remains the scoped path.
  network: Schema.Union([
    Schema.Struct({ kind: Schema.Literal("none") }),
    Schema.Struct({ kind: Schema.Literal("host") }),
    Schema.Struct({
      kind: Schema.Literal("scoped"),
      name: Schema.String.check(Schema.isPattern(/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/)),
    }),
    // A supplied name is refused at decode time: the engine derives it from the engagement and profile.
    Schema.Struct({ kind: Schema.Literal("engagement"), name: Schema.optionalKey(Schema.Never) }),
  ]),
  memory_mb: Schema.optional(integer(256, 8192)),
  work_mb: Schema.optional(integer(16, 1024)),
  cpus: Schema.optional(Schema.Number.check(Schema.isBetween({ minimum: 0.1, maximum: 8 }))),
  timeout_ms: Schema.optional(integer(100, 900000)),
  executable_work: Schema.optional(Schema.Boolean),
})
export type Config = typeof Config.Type
export const Run = Schema.Struct({
  network: Schema.optional(Schema.Literal("none")),
  // Request one harness-generated callback URL for this job. The model never supplies the URL, token, image, network
  // or command; the URL is only available through the job environment and result. Engagement network only.
  callback: Schema.optional(Schema.Boolean),
  argv: Schema.Array(Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(16384))).check(
    Schema.isMinLength(1),
    Schema.isMaxLength(128),
  ),
  timeout_ms: Schema.optional(integer(100, 900000)),
  inputs: Schema.optional(
    Schema.Array(Schema.Struct({ name: FileName, artifact: Schema.String })).check(Schema.isMaxLength(16)),
  ),
  outputs: Schema.optional(Schema.Array(FileName).check(Schema.isMaxLength(16))),
})
export type Run = typeof Run.Type
// Internal fast-path switch. It is not part of the model-facing Run schema; only typed tools that own the capture
// semantics set it.
export type RunInput = Run & { fast?: boolean }
export type Store = Effect.Success<ReturnType<typeof ForkCyberStore.open>>
export type Assessment = { owner: string; session: string; agent: string; manifest: ForkCyberScope.Manifest }
// A leased value written into the job as one file. Only the caller holds the value; it is never part of `Run`,
// so the stored execution input cannot carry it.
export type Leased = { name: string; value: Buffer }
export const INPUT_LIMIT = 2 * 1024 * 1024

// The per-engagement network reuses the Docker scoped guard. Podman, WSL2, Lima and remote scoped networking are
// still refused, so their per-engagement path is refused for the same reason rather than silently sharing a network.
export const ENGAGEMENT_REASON =
  'The per-engagement network is Docker-only until the Podman, WSL2, Lima and remote scoped networking paths are proven. Use network: "none" or the Docker backend.'

export function limits(config: Config) {
  return {
    memory_mb: config.memory_mb ?? 2048,
    cpus: config.cpus ?? 2,
    work_mb: config.work_mb ?? 512,
    executable_work: config.executable_work ?? false,
    profile_timeout_ms: config.timeout_ms ?? 900000,
    default_job_timeout_ms: Math.min(config.timeout_ms ?? 900000, 900000),
    input_artifact_bytes: INPUT_LIMIT,
    combined_input_base64_bytes: 4 * 1024 * 1024,
    input_files: 16,
    output_files: 16,
  }
}

export type Engine = "docker" | "podman"
// "wsl" runs the Podman engine inside an imported WSL2 distro; "lima" runs it inside a managed Lima VM; "remote" runs
// it on an operator-managed SSH host. The engine field stays Podman because that is what executes the job.
export type Backend = Engine | "wsl" | "lima" | "remote" | "fake"

export type WslSettings = { distro: string; user: string }
export type LimaSettings = { vm: string }
export type RemoteStatus = {
  available: boolean
  version: string | null
  host: string | null
  user: string | null
  port: number | null
  podman: "available" | "unavailable" | "not_checked"
  rootless: boolean | null
  error: string | null
}

export type WslStatus = {
  available: boolean
  version: string | null
  distro: string
  user: string
  present: boolean
  user_present: boolean
  error: string | null
}

export type LimaStatus = {
  available: boolean
  version: string | null
  vm: string
  present: boolean
  state: "running" | "stopped" | "broken" | "unknown" | null
  error: string | null
}

export type RuntimeStatus = {
  backend: Backend
  engine: Engine | null
  ready: boolean
  daemon: "available" | "unavailable"
  image: "available" | "missing" | "not_checked"
  network: "available" | "missing" | "none" | "host" | "on_demand" | "unsupported" | "not_checked"
  wsl?: WslStatus
  lima?: LimaStatus
  remote?: RemoteStatus
}

export type Diagnosis = {
  checked: true
  engine?: Engine
  daemon: "available" | "unavailable"
  image: "available" | "missing" | "not_checked"
  // "on_demand" means the per-engagement network is created by the first job rather than pre-created by the operator.
  network: "available" | "missing" | "none" | "host" | "on_demand" | "unsupported" | "not_checked"
  // Podman only: the rootless readiness checks, so status and doctor explain a refusal instead of guessing.
  podman?: readonly { name: string; status: "pass" | "fail" | "skip"; detail: string }[]
  // WSL2 only: wsl.exe availability, the managed distro and the rootless user.
  wsl?: WslStatus
  // Lima only: limactl availability, the managed VM and its state.
  lima?: LimaStatus
  // Remote only: local ssh availability, the operator host/user and remote Podman readiness.
  remote?: RemoteStatus
}

export type ActiveJob = {
  id: string
  running: boolean
  kind: string | undefined
  policy: string | undefined
  execution: string | undefined
}

// A per-engagement Docker network is derived from the profile and owner, then ownership-labelled. The handle reports
// whether this call created it so status and tests do not guess.
export type NetworkHandle = { name: string; created: boolean }

export type StopResult = {
  removed: string[]
  evidence_preserved: true
  // Present only for the per-engagement network. "removed: false" means no network existed, or foreign containers
  // still attach to it; OpenCyber never deletes a network or container it does not own.
  network?: { name: string; removed: boolean }
}

// One callback sidecar per job. The URL is generated by the harness and injected into the workload environment; the
// hits are bounded by the fixed server and by this record.
export type CallbackResult = {
  url: string
  hits: number
  sources: readonly string[]
  evidence: string
}

export type JobFile = { name: string; artifact: string; bytes: number }

export type JobNetwork =
  | {
      kind: "scoped"
      budget: {
        before: { total: number; reserved: number; remaining: number; unit: string }
        reservation: number
        reserved: number
        remaining: number
        limits: typeof ForkCyberScope.NetworkBudget.Type
        http_max_rps_applies: false
      }
    }
  | { kind: "none"; reservation: 0 }
  | { kind: "host"; reservation: 0 }

export type Artifact = {
  id: string
  execution: string
  kind: string
  media_type: string
  sha256: string
  bytes: number
}

export type JobResult<Capture = never> = {
  execution: string
  stdout: string
  stderr: string
  stdout_excerpt: { preview: string; next_offset: number | null }
  stderr_excerpt: { preview: string; next_offset: number | null }
  exit_code: number
  network: JobNetwork
  callback?: CallbackResult
  files: readonly JobFile[]
  environment: string
  evidence: string
  completion_evidence: readonly string[]
  artifacts: readonly Artifact[]
  capture?: Capture
}

export type CaptureSpec<Capture> = {
  tool: string
  parse: (result: {
    execution: string
    exit_code: number
    files: readonly JobFile[]
  }) => Effect.Effect<Capture, Error>
}

// A long stream returns a redacted preview and the position to continue from. `evidence` reads from that position.
export function excerpt(bytes: Buffer) {
  const text = bytes.toString("utf8")
  const preview = ForkCyberStore.preview(text)
  const whole = ForkCyberStore.preview(text, 0, "output", Number.MAX_SAFE_INTEGER)
  return { preview, next_offset: preview.length < whole.length ? preview.length : null }
}
