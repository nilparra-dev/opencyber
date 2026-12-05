export * as ForkCyberRuntimeConfig from "./runtime-config.js"

import { chmod, mkdir, rename, rm, writeFile } from "node:fs/promises"
import path from "node:path"
import { Effect, Schema } from "effect"
import { ForkCyberJsonc } from "./jsonc.js"
import { ForkCyberKali } from "./kali.js"
import { ForkCyberRuntimeContract } from "./runtime/contract.js"
import { ForkCyberRuntimeLima } from "./runtime/lima.js"
import { ForkCyberRuntimePodman } from "./runtime/podman.js"
import { ForkCyberRuntimeRemote } from "./runtime/remote.js"
import { ForkCyberRuntimeWsl } from "./runtime/wsl.js"
import { ForkCyberRuntimeProbe } from "./runtime-probe.js"
import { ForkCyberScope } from "./scope.js"

export const FORMAT = "opencyber-runtime-v1" as const
export const DEFAULT_REPOSITORY = "ghcr.io/nilparra-dev/opencyber-toolbox"
export const DEFAULT_ISSUER = "https://token.actions.githubusercontent.com"
export const DEFAULT_IDENTITY =
  "https://github.com/nilparra-dev/opencyber/.github/workflows/fork-runtime.yml@refs/heads/custom"
export const defaults = {
  repository: DEFAULT_REPOSITORY,
  issuer: DEFAULT_ISSUER,
  identity: DEFAULT_IDENTITY,
} as const

const Digest = Schema.String.check(Schema.isPattern(/^sha256:[a-f0-9]{64}$/))
const Timestamp = Schema.String.check(
  Schema.isMinLength(1),
  Schema.isMaxLength(64),
  Schema.makeFilter<string>((value) => !Number.isNaN(Date.parse(value)) || "Expected an ISO-8601 timestamp"),
)

export const Image = Schema.Struct({
  reference: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(512)),
  digest: Digest,
  id: Digest,
})
export type Image = typeof Image.Type

export const Signature = Schema.Struct({
  type: Schema.Literal("cosign-keyless"),
  issuer: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(2048)),
  identity: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(2048)),
  verified_at: Timestamp,
  image_id: Digest,
  digest: Digest,
})
export type Signature = typeof Signature.Type

const Resources = ForkCyberRuntimeContract.Config.fields

export const Config = Schema.Struct({
  format: Schema.Literal(FORMAT),
  // Required in the managed file so a configured Podman never silently becomes Docker. Legacy
  // opencyber-kali.jsonc remains Docker-only and is mapped in `load`.
  backend: Schema.Literals(["docker", "podman", "wsl", "lima", "remote"]),
  // WSL2 only: the managed distro and the rootless user inside it. Both have fixed defaults; the distro and user are
  // operator values and never come from a job or the model.
  wsl: Schema.optional(
    Schema.Struct({
      distro: Schema.String.check(Schema.isPattern(/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/)),
      user: Schema.String.check(Schema.isPattern(/^[A-Za-z0-9_][A-Za-z0-9_-]{0,31}$/)),
    }),
  ),
  // Lima only: the managed VM name. "default" is refused because it is the user's shared Lima instance.
  lima: Schema.optional(
    Schema.Struct({
      vm: Schema.String.check(Schema.isPattern(/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/)),
    }),
  ),
  // Remote only: the operator-managed SSH host, user and optional local trust files. This is never model or job input.
  remote: Schema.optional(ForkCyberRuntimeContract.Remote),
  image: Image,
  signature: Signature,
  network: Resources.network,
  memory_mb: Resources.memory_mb,
  work_mb: Resources.work_mb,
  cpus: Resources.cpus,
  timeout_ms: Resources.timeout_ms,
  executable_work: Resources.executable_work,
})
export type Config = typeof Config.Type

export type Issue = { field: string; reason: string; code?: string; offset?: number }

// The schema binds types; the cross-field binding is checked here so a mismatch names the field that is wrong.
export function bindings(config: Config): readonly Issue[] {
  const reference = ForkCyberScope.imageReference(config.image.reference)
  if (!reference)
    return [
      {
        field: "image.reference",
        reason: "Expected a registry host, repository and sha256 digest, without a tag",
      },
    ]
  const issues: Issue[] = []
  if (config.backend === "wsl" && config.wsl?.user === "root")
    issues.push({ field: "wsl.user", reason: "Must be a non-root user; the WSL2 backend runs rootless Podman" })
  if (config.backend !== "wsl" && config.wsl !== undefined)
    issues.push({ field: "wsl", reason: 'Is only valid with backend "wsl"' })
  if (config.backend === "lima" && config.lima?.vm === "default")
    issues.push({ field: "lima.vm", reason: 'Must not be the shared "default" Lima instance' })
  if (config.backend !== "lima" && config.lima !== undefined)
    issues.push({ field: "lima", reason: 'Is only valid with backend "lima"' })
  if (config.backend === "remote" && config.remote === undefined)
    issues.push({ field: "remote", reason: 'Is required with backend "remote"' })
  if (config.backend === "remote" && config.remote?.user === "root")
    issues.push({
      field: "remote.user",
      reason: "Must be a non-root user; the remote backend runs rootless Podman",
    })
  if (config.backend !== "remote" && config.remote !== undefined)
    issues.push({ field: "remote", reason: 'Is only valid with backend "remote"' })
  if (config.network.kind === "engagement" && config.backend !== "docker")
    issues.push({
      field: "network",
      reason:
        'The per-engagement network is only valid with backend "docker" until the Podman, WSL2, Lima and remote scoped paths are proven',
    })
  if (config.network.kind === "host" && (config.backend === "lima" || config.backend === "remote"))
    issues.push({
      field: "network",
      reason: 'Host networking is only supported on the "docker", "podman" and "wsl" backends; use "none" or Docker scoped',
    })
  if (reference.digest !== config.image.digest)
    issues.push({ field: "image.reference", reason: "The reference digest must equal image.digest" })
  if (config.signature.image_id !== config.image.id)
    issues.push({ field: "signature.image_id", reason: "Must equal image.id" })
  if (config.signature.digest !== config.image.digest)
    issues.push({ field: "signature.digest", reason: "Must equal image.digest" })
  if (config.signature.issuer !== DEFAULT_ISSUER)
    issues.push({ field: "signature.issuer", reason: "Must equal the OpenCyber workflow issuer" })
  if (config.signature.identity !== DEFAULT_IDENTITY)
    issues.push({ field: "signature.identity", reason: "Must equal the OpenCyber workflow identity" })
  return issues
}

// The manager receives a local image ID, never a tag or a registry reference. The digest and reference stay in the
// provenance so evidence can state which signed image ran.
export function effective(config: Config): ForkCyberKali.Config {
  return {
    backend: config.backend,
    ...(config.backend === "wsl"
      ? {
          wsl: {
            distro: config.wsl?.distro ?? ForkCyberRuntimeWsl.DEFAULT_DISTRO,
            user: config.wsl?.user ?? ForkCyberRuntimeWsl.DEFAULT_USER,
          },
        }
      : {}),
    ...(config.backend === "lima"
      ? { lima: { vm: config.lima?.vm ?? ForkCyberRuntimeLima.DEFAULT_VM } }
      : {}),
    ...(config.backend === "remote" && config.remote !== undefined ? { remote: config.remote } : {}),
    image: config.image.id,
    network: config.network,
    ...(config.memory_mb === undefined ? {} : { memory_mb: config.memory_mb }),
    ...(config.work_mb === undefined ? {} : { work_mb: config.work_mb }),
    ...(config.cpus === undefined ? {} : { cpus: config.cpus }),
    ...(config.timeout_ms === undefined ? {} : { timeout_ms: config.timeout_ms }),
    ...(config.executable_work === undefined ? {} : { executable_work: config.executable_work }),
    digest: config.image.digest,
    source: config.image.reference,
  }
}

export function runtimePath(directory: string) {
  return path.join(directory, "opencyber-runtime.jsonc")
}

export function legacyPath(directory: string) {
  return path.join(directory, "opencyber-kali.jsonc")
}

export type FileStatus =
  | { status: "ready" | "missing" | "unreadable" | "disabled"; path: string }
  | { status: "invalid_jsonc" | "invalid_schema"; path: string; errors: readonly Issue[] }

export type LoadStatus = FileStatus["status"]

function summary<T>(state: ForkCyberJsonc.State<T>): FileStatus {
  if (state.status === "invalid_jsonc")
    return {
      status: "invalid_jsonc",
      path: state.path,
      errors: state.errors.map((error) => ({
        field: "",
        reason: "Invalid JSONC",
        code: error.code,
        offset: error.offset,
      })),
    }
  if (state.status === "invalid_schema") return { status: "invalid_schema", path: state.path, errors: state.errors }
  return { status: state.status, path: state.path }
}

export type Loaded =
  | {
      status: "ready"
      source: "managed" | "legacy"
      path: string
      runtime_path: string
      legacy_path: string
      runtime: FileStatus
      legacy_file: FileStatus
      managed: boolean
      legacy: boolean
      config: ForkCyberKali.Config
      digest: string | null
      reference: string | null
      signature: Signature | null
    }
  | {
      status: Exclude<LoadStatus, "ready">
      path: string
      runtime_path: string
      legacy_path: string
      runtime: FileStatus
      legacy_file: FileStatus
      source: null
      managed: false
      legacy: false
      errors: readonly Issue[]
    }

// A valid opencyber-runtime.jsonc wins. Only a missing runtime file falls back to the legacy opencyber-kali.jsonc;
// an unreadable, disabled or invalid managed file is reported instead of silently running the unmanaged path.
export function load(directory: string): Effect.Effect<Loaded> {
  return Effect.gen(function* () {
    const configPath = runtimePath(directory)
    const legacyFilePath = legacyPath(directory)
    const runtime = yield* ForkCyberJsonc.read(configPath, Config)
    const legacy = yield* ForkCyberJsonc.read(legacyFilePath, ForkCyberKali.Config)
    const runtimeStatus = summary(runtime)
    const legacyStatus = summary(legacy)
    const unavailable = (
      status: Exclude<LoadStatus, "ready">,
      failingPath: string,
      errors: readonly Issue[] = [],
      currentRuntime: FileStatus = runtimeStatus,
    ): Loaded => ({
      status,
      path: failingPath,
      runtime_path: configPath,
      legacy_path: legacyFilePath,
      runtime: currentRuntime,
      legacy_file: legacyStatus,
      source: null,
      managed: false,
      legacy: false,
      errors,
    })

    if (runtime.status === "ready") {
      const issues = bindings(runtime.value)
      if (issues.length)
        return unavailable("invalid_schema", configPath, issues, {
          status: "invalid_schema",
          path: configPath,
          errors: issues,
        })
      return {
        status: "ready",
        source: "managed",
        path: configPath,
        runtime_path: configPath,
        legacy_path: legacyFilePath,
        runtime: runtimeStatus,
        legacy_file: legacyStatus,
        managed: true,
        legacy: false,
        config: effective(runtime.value),
        digest: runtime.value.image.digest,
        reference: runtime.value.image.reference,
        signature: runtime.value.signature,
      }
    }
    if (runtime.status !== "missing")
      return unavailable(
        runtime.status,
        configPath,
        runtimeStatus.status === "invalid_jsonc" || runtimeStatus.status === "invalid_schema"
          ? runtimeStatus.errors
          : [],
      )
    if (legacy.status === "ready")
      return {
        status: "ready",
        source: "legacy",
        path: legacyFilePath,
        runtime_path: configPath,
        legacy_path: legacyFilePath,
        runtime: runtimeStatus,
        legacy_file: legacyStatus,
        managed: false,
        legacy: true,
        // A legacy file cannot claim a digest, source or backend: it is the historical Docker-only format.
        config: {
          ...legacy.value,
          backend: "docker" as const,
          digest: undefined,
          source: undefined,
          wsl: undefined,
          lima: undefined,
          remote: undefined,
        },
        digest: null,
        reference: null,
        signature: null,
      }
    if (legacy.status === "missing") return unavailable("missing", configPath)
    return unavailable(
      legacy.status,
      legacyFilePath,
      legacyStatus.status === "invalid_jsonc" || legacyStatus.status === "invalid_schema" ? legacyStatus.errors : [],
    )
  })
}

export type EngineStatus = "available" | "unavailable" | "not_checked"
export type DockerStatus = EngineStatus
export type ImageStatus = "available" | "missing" | "mismatch" | "not_checked"
export type SignatureStatus = "verified" | "failed" | "recorded" | "missing" | "not_checked"
export type DigestStatus = "match" | "mismatch" | "unrecorded" | "not_checked"
export type NetworkStatus = "available" | "missing" | "none" | "host" | "on_demand" | "unsupported" | "not_checked"
export type PodmanCheck = { name: string; status: "pass" | "fail" | "skip"; detail: string }
export type ScopedStatus = "available" | "unsupported" | "not_checked"

export type Report = {
  format: "opencyber-runtime-status-v1"
  ok: boolean
  ready: boolean
  checked: boolean
  source: "managed" | "legacy" | null
  backend: "docker" | "podman" | "wsl" | "lima" | "remote" | null
  path: string
  runtime_path: string
  legacy_path: string
  config: {
    status: LoadStatus
    present: boolean
    valid: boolean
    source: "managed" | "legacy" | null
    managed: boolean
    legacy: boolean
    runtime: FileStatus
    legacy_file: FileStatus
    errors: readonly Issue[]
  }
  // `docker` stays for clients of the B1 report shape. It names the configured engine probe even when that engine is
  // Podman; `engine` and `backend` are the explicit fields.
  docker: { status: EngineStatus; error: string | null }
  engine: {
    name: "docker" | "podman" | null
    // WSL2, Lima and remote report the Podman engine behind wsl.exe, limactl or ssh, so the engine and the process
    // boundary are separate fields.
    cli: "docker" | "podman" | "wsl.exe" | "limactl" | "ssh" | null
    status: EngineStatus
    error: string | null
  }
  wsl: {
    status: EngineStatus
    available: boolean | null
    version: string | null
    distro: string | null
    user: string | null
    present: boolean | null
    user_present: boolean | null
    error: string | null
  }
  lima: {
    status: EngineStatus
    available: boolean | null
    version: string | null
    vm: string | null
    present: boolean | null
    state: "running" | "stopped" | "broken" | "unknown" | null
    error: string | null
  }
  remote: {
    status: EngineStatus
    available: boolean | null
    version: string | null
    host: string | null
    user: string | null
    port: number | null
    podman: EngineStatus
    rootless: boolean | null
    error: string | null
  }
  podman: {
    status: EngineStatus
    error: string | null
    rootless: boolean | null
    remote: boolean | null
    cgroup_version: string | null
    cgroup_manager: string | null
    controllers: readonly string[]
    network_backend: string | null
    dns_backend: string | null
    rootless_network: string | null
    seccomp: boolean | null
    log_driver: string | null
    scoped: ScopedStatus
    checks: readonly PodmanCheck[]
  }
  image: { status: ImageStatus; expected: string | null; actual: string | null; error: string | null }
  signature: {
    status: SignatureStatus
    type: "cosign-keyless" | null
    issuer: string | null
    identity: string | null
    verified_at: string | null
    image_id: string | null
    digest: string | null
    error: string | null
  }
  digest: { status: DigestStatus; reference: string | null; digest: string | null }
  network: {
    status: NetworkStatus
    kind: "none" | "host" | "scoped" | "engagement" | null
    name: string | null
    error: string | null
  }
  warnings: readonly string[]
  repair: readonly string[]
  local_effects: readonly string[]
  runtime: {
    checked: boolean
    backend: "docker" | "podman" | "wsl" | "lima" | "remote" | null
    engine: "docker" | "podman" | null
    rootless: boolean | null
    daemon: EngineStatus
    image: ImageStatus
    network: NetworkStatus
    signature: SignatureStatus
    digest: DigestStatus
  }
}

export function probes(): ForkCyberRuntimeProbe.Probes {
  return ForkCyberRuntimeProbe.probes()
}

export function scopedEnabled(options: ForkCyberRuntimeProbe.Probes = {}) {
  return options.podmanScoped ?? process.env.OPENCYBER_PODMAN_SCOPED === "1"
}

// Read-only. The probes are injected so a unit test and a backend that is not configured never spawn a process.
export function status(directory: string, options: ForkCyberRuntimeProbe.Probes = {}): Effect.Effect<Report> {
  return report(directory, options, false)
}

// Doctor may run one disposable capability container on Podman. The report lists that local effect; status never does.
export function doctor(directory: string, options: ForkCyberRuntimeProbe.Probes = {}): Effect.Effect<Report> {
  return report(directory, options, true)
}

const report = Effect.fn("ForkCyberRuntimeConfig.report")(function* (
  directory: string,
  options: ForkCyberRuntimeProbe.Probes,
  capability: boolean,
) {
  const loaded = yield* load(directory)
  const warnings: string[] = []
  const repair: string[] = []
  const local_effects: string[] = []
  const backend = loaded.status === "ready" ? (loaded.config.backend ?? "docker") : null
  const wslSettings =
    loaded.status === "ready" && backend === "wsl"
      ? {
          distro: loaded.config.wsl?.distro ?? ForkCyberRuntimeWsl.DEFAULT_DISTRO,
          user: loaded.config.wsl?.user ?? ForkCyberRuntimeWsl.DEFAULT_USER,
        }
      : undefined
  // A WSL2 probe factory needs the loaded distro and user. Tests may inject a direct probe pair.
  const wslProbes =
    options.wsl === undefined || wslSettings === undefined
      ? undefined
      : typeof options.wsl === "function"
        ? options.wsl(wslSettings)
        : options.wsl
  const limaSettings =
    loaded.status === "ready" && backend === "lima"
      ? { vm: loaded.config.lima?.vm ?? ForkCyberRuntimeLima.DEFAULT_VM }
      : undefined
  const limaProbes =
    options.lima === undefined || limaSettings === undefined
      ? undefined
      : typeof options.lima === "function"
        ? options.lima(limaSettings)
        : options.lima
  const remoteSettings =
    loaded.status === "ready" && backend === "remote" ? loaded.config.remote : undefined
  // A remote probe factory needs the loaded host and user. Tests may inject a direct probe pair.
  const remoteProbes =
    options.remote === undefined || remoteSettings === undefined
      ? undefined
      : typeof options.remote === "function"
        ? options.remote(remoteSettings)
        : options.remote
  const probe =
    backend === "podman"
      ? options.podman
      : backend === "docker"
        ? options.docker
        : backend === "wsl"
          ? wslProbes?.podman
          : backend === "lima"
            ? limaProbes?.podman
            : backend === "remote"
              ? remoteProbes?.podman
              : undefined
  const scoped = loaded.status === "ready" && loaded.config.network.kind === "scoped"
  const engaged = loaded.status === "ready" && loaded.config.network.kind === "engagement"
  const hosted = loaded.status === "ready" && loaded.config.network.kind === "host"
  const networkName =
    loaded.status === "ready" && loaded.config.network.kind === "scoped" ? loaded.config.network.name : null
  const checked = probe !== undefined && loaded.status === "ready"
  let engine: Report["engine"] = {
    name: backend === "wsl" || backend === "lima" || backend === "remote" ? "podman" : backend,
    cli:
      backend === "wsl"
        ? "wsl.exe"
        : backend === "lima"
          ? "limactl"
          : backend === "remote"
            ? "ssh"
            : backend,
    status: "not_checked",
    error: null,
  }
  let wsl: Report["wsl"] =
    wslSettings === undefined
      ? {
          status: "not_checked",
          available: null,
          version: null,
          distro: null,
          user: null,
          present: null,
          user_present: null,
          error: null,
        }
      : {
          status: "not_checked",
          available: null,
          version: null,
          distro: wslSettings.distro,
          user: wslSettings.user,
          present: null,
          user_present: null,
          error: null,
        }
  let lima: Report["lima"] =
    limaSettings === undefined
      ? {
          status: "not_checked",
          available: null,
          version: null,
          vm: null,
          present: null,
          state: null,
          error: null,
        }
      : {
          status: "not_checked",
          available: null,
          version: null,
          vm: limaSettings.vm,
          present: null,
          state: null,
          error: null,
        }
  let remote: Report["remote"] =
    remoteSettings === undefined
      ? {
          status: "not_checked",
          available: null,
          version: null,
          host: null,
          user: null,
          port: null,
          podman: "not_checked",
          rootless: null,
          error: null,
        }
      : {
          status: "not_checked",
          available: null,
          version: null,
          host: remoteSettings.host,
          user: remoteSettings.user,
          port: remoteSettings.port ?? null,
          podman: "not_checked",
          rootless: null,
          error: null,
        }
  let podman: Report["podman"] = {
    status: "not_checked",
    error: null,
    rootless: null,
    remote: null,
    cgroup_version: null,
    cgroup_manager: null,
    controllers: [],
    network_backend: null,
    dns_backend: null,
    rootless_network: null,
    seccomp: null,
    log_driver: null,
    scoped: "not_checked",
    checks: [],
  }
  let image: Report["image"] = {
    status: "not_checked",
    expected: loaded.status === "ready" ? loaded.config.image : null,
    actual: null,
    error: null,
  }
  let digest: Report["digest"] =
    loaded.status === "ready"
      ? loaded.managed
        ? { status: "not_checked", reference: loaded.reference, digest: loaded.digest }
        : { status: "unrecorded", reference: null, digest: null }
      : { status: "not_checked", reference: null, digest: null }
  let network: Report["network"] = scoped
    ? { status: "not_checked", kind: "scoped", name: networkName, error: null }
    : engaged
      ? { status: "on_demand", kind: "engagement", name: null, error: null }
      : hosted
        ? { status: "available", kind: "host", name: null, error: null }
        : { status: loaded.status === "ready" ? "none" : "not_checked", kind: null, name: null, error: null }
  let signature: Report["signature"] =
    loaded.status === "ready" && loaded.signature
      ? {
          status: loaded.managed ? "recorded" : "missing",
          type: loaded.signature.type,
          issuer: loaded.signature.issuer,
          identity: loaded.signature.identity,
          verified_at: loaded.signature.verified_at,
          image_id: loaded.signature.image_id,
          digest: loaded.signature.digest,
          error: null,
        }
      : {
          status: loaded.status === "ready" ? "missing" : "not_checked",
          type: null,
          issuer: null,
          identity: null,
          verified_at: null,
          image_id: null,
          digest: null,
          error: null,
        }

  if (loaded.status !== "ready") {
    repair.push(
      loaded.status === "missing"
        ? `Run "opencyber runtime install --image <registry/repo@sha256:...>" to install and verify the signed toolbox.`
        : `Correct ${loaded.path}; the runtime configuration is not valid (${loaded.status}).`,
    )
    if (loaded.legacy_file.status !== "missing" && loaded.legacy_file.path !== loaded.path)
      repair.push(`Legacy fallback: ${loaded.legacy_file.path} is ${loaded.legacy_file.status}.`)
  } else if (loaded.legacy) {
    warnings.push(
      "This installation uses opencyber-kali.jsonc: it runs, but it is unmanaged, has no recorded digest and was not signature-verified.",
    )
    repair.push(
      `Run "opencyber runtime install --image <registry/repo@sha256:...>" to adopt the signed managed runtime. The legacy file remains a fallback.`,
    )
  } else if (loaded.signature && (backend === "wsl" && wslProbes?.cosign ? true : options.verify)) {
    const verify =
      backend === "wsl" && wslProbes?.cosign ? ForkCyberRuntimeProbe.wslVerify(wslProbes.cosign) : options.verify!
    const verified = yield* verify({
        reference: loaded.reference!,
        digest: loaded.digest!,
        issuer: DEFAULT_ISSUER,
        identity: DEFAULT_IDENTITY,
      })
      .pipe(Effect.result)
    local_effects.push("read-only cosign signature verification")
    signature =
      verified._tag === "Success"
        ? { ...signature, status: "verified" }
        : { ...signature, status: "failed", error: String(verified.failure) }
    if (verified._tag === "Failure")
      repair.push(
        `Signature verification failed. ${
          backend === "wsl"
            ? "Check the managed rootfs cosign and network access"
            : "Install cosign and re-check"
        }; if it still fails, reinstall the recorded digest. ${String(verified.failure)}`,
      )
  } else if (loaded.signature) {
    warnings.push(
      "The signature record is present but cosign did not re-verify it (runtime probes were not requested).",
    )
    repair.push('Run "opencyber runtime doctor" with cosign installed to re-verify the recorded signature.')
  }

  if (loaded.status === "ready" && probe && backend === "podman") {
    const info = yield* probe(["info", "--format", "json"]).pipe(Effect.result)
    if (info._tag === "Failure" || info.success.code !== 0) {
      engine = {
        name: backend,
        cli: backend,
        status: "unavailable",
        error: info._tag === "Failure" ? String(info.failure) : info.success.stderr.toString().trim() || null,
      }
      podman = { ...podman, status: "unavailable", error: engine.error }
      repair.push(
        'Install rootless Podman, then run "opencyber runtime doctor". OpenCyber never falls back to Docker automatically.',
      )
    } else {
      const parsed = yield* ForkCyberRuntimePodman.parseInfo(info.success.stdout).pipe(Effect.result)
      if (parsed._tag === "Failure") {
        engine = { name: backend, cli: backend, status: "unavailable", error: String(parsed.failure) }
        podman = {
          ...podman,
          status: "unavailable",
          error: String(parsed.failure),
          checks: [{ name: "info", status: "fail", detail: String(parsed.failure) }],
        }
        repair.push("Podman returned unreadable info. Update Podman or repair its installation.")
      } else {
        engine = { name: backend, cli: backend, status: "available", error: null }
        const unshare = yield* probe(["unshare", "--", "true"]).pipe(Effect.result)
        const checks = [
          ...ForkCyberRuntimePodman.readiness(parsed.success, unshare._tag === "Success" && unshare.success.code === 0),
        ]
        const scopedCheck: PodmanCheck | undefined = scoped
          ? {
              name: "scoped",
              status: scopedEnabled(options) ? "pass" : "fail",
              detail: scopedEnabled(options)
                ? "rootless nftables guard is enabled by OPENCYBER_PODMAN_SCOPED; the CI spike is the proof"
                : "rootless nftables guard is unproven; use network: none or run the fork-runtime-podman CI spike",
            }
          : undefined
        if (scopedCheck) checks.push(scopedCheck)
        podman = {
          status: "available",
          error: null,
          rootless: parsed.success.host.rootless ?? parsed.success.host.security?.rootless ?? null,
          remote: parsed.success.host.serviceIsRemote ?? null,
          cgroup_version: parsed.success.host.cgroupVersion ?? null,
          cgroup_manager: parsed.success.host.cgroupManager ?? null,
          controllers: parsed.success.host.cgroupControllers ?? [],
          network_backend: parsed.success.host.networkBackend ?? null,
          dns_backend: parsed.success.host.networkBackendInfo?.dns?.package ?? null,
          rootless_network: parsed.success.host.rootlessNetworkCmd ?? null,
          seccomp: parsed.success.host.seccompEnabled ?? parsed.success.host.security?.seccompEnabled ?? null,
          log_driver: parsed.success.host.logDriver ?? null,
          scoped: scoped ? (scopedEnabled(options) ? "available" : "unsupported") : "not_checked",
          checks,
        }
        for (const check of checks.filter((item) => item.status === "fail"))
          repair.push(`Podman ${check.name}: ${check.detail}`)
        if (scoped && !scopedEnabled(options)) {
          network = {
            status: "unsupported",
            kind: "scoped",
            name: networkName,
            error: "Rootless Podman scoped networking is unproven on this host",
          }
          repair.push(
            'Use network: "none", or run the fork-runtime-podman CI spike and set OPENCYBER_PODMAN_SCOPED=1 only after it passes.',
          )
        }
      }
    }
  }

  // WSL2: wsl.exe availability, the managed distro and the rootless user come before Podman. The backend is Podman
  // inside the distro; the process boundary is wsl.exe. Scoped networking is always refused here because it needs the
  // B5 mirrored-networking and nftables work, so the Podman scoped opt-in does not apply. Host networking is the
  // free-mode path: it shares the WSL2 VM network and has no scope guard or byte budget.
  if (loaded.status === "ready" && probe && backend === "wsl" && wslProbes && wslSettings) {
    const control = wslProbes.control
    const versionResult = yield* control(["--version"]).pipe(Effect.result)
    const statusResult = yield* control(["--status"]).pipe(Effect.result)
    const distro = yield* control(ForkCyberRuntimeWsl.presenceArgs(wslSettings.distro)).pipe(Effect.result)
    const user = yield* control(ForkCyberRuntimeWsl.userArgs(wslSettings.distro, wslSettings.user)).pipe(Effect.result)
    const versionOk = versionResult._tag === "Success" && versionResult.success.code === 0
    const statusOk = statusResult._tag === "Success" && statusResult.success.code === 0
    const distroOk = distro._tag === "Success" && distro.success.code === 0
    const userOk = user._tag === "Success" && user.success.code === 0
    const available = versionOk || statusOk || distroOk || userOk
    const present = distroOk || userOk
    const userPresent = userOk
    const parsedVersion =
      versionOk && versionResult._tag === "Success" ? ForkCyberRuntimeWsl.version(versionResult.success.stdout) : null
    const checks: PodmanCheck[] = [
      {
        name: "wsl",
        status: available ? "pass" : "fail",
        detail: available ? "WSL " + (parsedVersion ?? "responds") : "wsl.exe is unavailable",
      },
      {
        name: "wsl-distro",
        status: present ? "pass" : "fail",
        detail: present
          ? "distro " + wslSettings.distro + " present"
          : "distro " + wslSettings.distro + " is not present",
      },
      {
        name: "wsl-user",
        status: userPresent ? "pass" : "fail",
        detail: userPresent
          ? "user " + wslSettings.user + " present"
          : "user " + wslSettings.user + " is not present in " + wslSettings.distro,
      },
    ]
    const error = !available
      ? "wsl.exe is unavailable"
      : !present
        ? "The managed WSL2 distro " + wslSettings.distro + " is not present"
        : !userPresent
          ? "The managed WSL2 distro " + wslSettings.distro + " does not contain user " + wslSettings.user
          : null
    wsl = {
      status: available && present && userPresent ? "available" : "unavailable",
      available,
      version: parsedVersion,
      distro: wslSettings.distro,
      user: wslSettings.user,
      present,
      user_present: userPresent,
      error,
    }
    podman = { ...podman, checks }
    local_effects.push("starts the managed WSL2 distro for read-only Podman inspection (no container)")
    if (!available) {
      engine = { name: "podman", cli: "wsl.exe", status: "unavailable", error }
      podman = { ...podman, status: "unavailable", error }
      repair.push(
        'Enable WSL2 with "wsl --install" and retry; OpenCyber never starts Docker Desktop automatically.',
      )
    } else if (!present || !userPresent) {
      engine = { name: "podman", cli: "wsl.exe", status: "unavailable", error }
      podman = { ...podman, status: "unavailable", error }
      repair.push(
        'Import the signed rootfs with "opencyber runtime install --backend wsl --wsl-rootfs <tar> --wsl-sha256 <hex>". The rootfs must already contain the requested user and rootless Podman.',
      )
    } else {
      const info = yield* probe(["info", "--format", "json"]).pipe(Effect.result)
      if (info._tag === "Failure" || info.success.code !== 0) {
        const message =
          info._tag === "Failure"
            ? String(info.failure)
            : ForkCyberRuntimeWsl.decode(info.success.stderr).trim() || null
        engine = { name: "podman", cli: "wsl.exe", status: "unavailable", error: message }
        wsl = {
          ...wsl,
          status: "unavailable",
          error: "Podman is unavailable in " + wslSettings.distro + ": " + (message ?? "no error output"),
        }
        podman = {
          ...podman,
          status: "unavailable",
          error: message,
          checks: [
            ...checks,
            { name: "podman-info", status: "fail", detail: message ?? "podman info did not answer" },
          ],
        }
        repair.push(
          "The managed distro has no working rootless Podman. Use a signed rootfs that includes Podman and the requested user; OpenCyber never installs into an existing user distro.",
        )
      } else {
        const parsed = yield* ForkCyberRuntimePodman.parseInfo(info.success.stdout).pipe(Effect.result)
        if (parsed._tag === "Failure") {
          engine = { name: "podman", cli: "wsl.exe", status: "unavailable", error: String(parsed.failure) }
          wsl = { ...wsl, status: "unavailable", error: String(parsed.failure) }
          podman = {
            ...podman,
            status: "unavailable",
            error: String(parsed.failure),
            checks: [...checks, { name: "info", status: "fail", detail: String(parsed.failure) }],
          }
          repair.push("Podman in the managed WSL2 distro returned unreadable info. Reinstall the recorded digest or the signed rootfs.")
        } else {
          engine = { name: "podman", cli: "wsl.exe", status: "available", error: null }
          const unshare = yield* probe(["unshare", "--", "true"]).pipe(Effect.result)
          const readiness = ForkCyberRuntimePodman.readiness(
            parsed.success,
            unshare._tag === "Success" && unshare.success.code === 0,
          )
          if (scoped) {
            network = {
              status: "unsupported",
              kind: "scoped",
              name: networkName,
              error: ForkCyberRuntimeWsl.SCOPED_REASON,
            }
            repair.push(ForkCyberRuntimeWsl.SCOPED_REASON)
          }
          podman = {
            status: "available",
            error: null,
            rootless: parsed.success.host.rootless ?? parsed.success.host.security?.rootless ?? null,
            remote: parsed.success.host.serviceIsRemote ?? null,
            cgroup_version: parsed.success.host.cgroupVersion ?? null,
            cgroup_manager: parsed.success.host.cgroupManager ?? null,
            controllers: parsed.success.host.cgroupControllers ?? [],
            network_backend: parsed.success.host.networkBackend ?? null,
            dns_backend: parsed.success.host.networkBackendInfo?.dns?.package ?? null,
            rootless_network: parsed.success.host.rootlessNetworkCmd ?? null,
            seccomp:
              parsed.success.host.seccompEnabled ?? parsed.success.host.security?.seccompEnabled ?? null,
            log_driver: parsed.success.host.logDriver ?? null,
            scoped: scoped ? "unsupported" : "not_checked",
            checks: scoped
              ? [...checks, ...readiness, { name: "scoped", status: "fail", detail: ForkCyberRuntimeWsl.SCOPED_REASON }]
              : hosted
                ? [
                    ...checks,
                    ...readiness,
                    {
                      name: "host-network",
                      status: "pass",
                      detail:
                        "host networking shares the WSL2 VM network; no scope guard, byte budget or callback",
                    },
                  ]
                : [...checks, ...readiness],
          }
          for (const check of readiness.filter((item) => item.status === "fail"))
            repair.push("WSL2 Podman " + check.name + ": " + check.detail)
        }
      }
    }
  }

  // Remote: local ssh and the operator-provided SSH target come before Podman. The probe reads remote podman info and
  // the B2 readiness checks and refuses scoped networking. The shared block below inspects the image over the same SSH
  // prefix. No probe here starts a container or touches a remote VM.
  if (loaded.status === "ready" && probe && backend === "remote" && remoteProbes && remoteSettings) {
    const result = yield* ForkCyberRuntimeRemote.probe(loaded.config, {
      podman: probe,
      control: remoteProbes.ssh,
      image: false,
    })
    remote = {
      status:
        result.remote.available && result.remote.podman === "available" && result.remote.rootless === true
          ? "available"
          : "unavailable",
      available: result.remote.available,
      version: result.remote.version,
      host: result.remote.host,
      user: result.remote.user,
      port: result.remote.port,
      podman: result.remote.podman,
      rootless: result.remote.rootless,
      error: result.error ?? result.remote.error,
    }
    warnings.push("The remote backend is not a microVM; do not run hostile artifacts on the remote host.")
    if (result.daemon === "available" && result.remote.rootless === true) {
      engine = { name: "podman", cli: "ssh", status: "available", error: null }
      podman = {
        status: "available",
        error: null,
        rootless: result.info?.host.rootless ?? result.info?.host.security?.rootless ?? null,
        remote: result.info?.host.serviceIsRemote ?? null,
        cgroup_version: result.info?.host.cgroupVersion ?? null,
        cgroup_manager: result.info?.host.cgroupManager ?? null,
        controllers: result.info?.host.cgroupControllers ?? [],
        network_backend: result.info?.host.networkBackend ?? null,
        dns_backend: result.info?.host.networkBackendInfo?.dns?.package ?? null,
        rootless_network: result.info?.host.rootlessNetworkCmd ?? null,
        seccomp: result.info?.host.seccompEnabled ?? result.info?.host.security?.seccompEnabled ?? null,
        log_driver: result.info?.host.logDriver ?? null,
        scoped: scoped ? "unsupported" : "not_checked",
        checks: result.checks,
      }
      for (const check of result.checks.filter(
        (item) => item.name !== "ssh" && item.name !== "scoped" && item.name !== "engagement" && item.status === "fail",
      ))
        repair.push("Remote Podman " + check.name + ": " + check.detail)
    } else {
      const rootful = result.remote.podman === "available" && result.remote.rootless !== true
      const error = rootful
        ? "The remote host runs rootful Podman; the remote backend requires rootless Podman"
        : (result.error ?? "Remote Podman is unavailable")
      engine = { name: "podman", cli: "ssh", status: "unavailable", error }
      podman = { ...podman, status: "unavailable", error, checks: result.checks }
      if (!result.remote.available)
        repair.push(
          'Install an OpenSSH client and retry "opencyber runtime doctor"; OpenCyber never falls back to Docker automatically.',
        )
      else if (rootful)
        repair.push(
          "The remote host runs rootful Podman. Configure rootless Podman for " +
            remoteSettings.user +
            "; the remote backend does not run rootful Podman. OpenCyber never falls back to local Docker automatically.",
        )
      else repair.push(error)
    }
    if (scoped) {
      network = {
        status: "unsupported",
        kind: "scoped",
        name: networkName,
        error: ForkCyberRuntimeRemote.SCOPED_REASON,
      }
      repair.push(ForkCyberRuntimeRemote.SCOPED_REASON)
    } else if (result.daemon === "available") {
      network = { status: "none", kind: null, name: null, error: null }
    }
  }

  // Lima: limactl availability and the managed VM come before Podman. The probe may start a stopped VM (the report
  // lists that local effect), reads podman info and the B2 readiness checks, and refuses scoped networking. The shared
  // block below inspects the image through the same limactl prefix.
  if (loaded.status === "ready" && probe && backend === "lima" && limaProbes && limaSettings) {
    const result = yield* ForkCyberRuntimeLima.probe(loaded.config, {
      podman: probe,
      control: limaProbes.control,
      image: false,
    })
    lima = {
      status:
        result.lima.available && result.lima.present && result.daemon === "available" ? "available" : "unavailable",
      available: result.lima.available,
      version: result.lima.version,
      vm: result.lima.vm,
      present: result.lima.present,
      state: result.lima.state,
      error: result.error ?? result.lima.error,
    }
    if (result.started)
      local_effects.push("starts the managed Lima VM for read-only Podman inspection (no container)")
    if (result.daemon === "available") {
      engine = { name: "podman", cli: "limactl", status: "available", error: null }
      podman = {
        status: "available",
        error: null,
        rootless: result.info?.host.rootless ?? result.info?.host.security?.rootless ?? null,
        remote: result.info?.host.serviceIsRemote ?? null,
        cgroup_version: result.info?.host.cgroupVersion ?? null,
        cgroup_manager: result.info?.host.cgroupManager ?? null,
        controllers: result.info?.host.cgroupControllers ?? [],
        network_backend: result.info?.host.networkBackend ?? null,
        dns_backend: result.info?.host.networkBackendInfo?.dns?.package ?? null,
        rootless_network: result.info?.host.rootlessNetworkCmd ?? null,
        seccomp: result.info?.host.seccompEnabled ?? result.info?.host.security?.seccompEnabled ?? null,
        log_driver: result.info?.host.logDriver ?? null,
        scoped: scoped ? "unsupported" : "not_checked",
        checks: result.checks,
      }
      for (const check of result.checks.filter(
        (item) => item.name !== "lima" && item.name !== "lima-vm" && item.status === "fail",
      ))
        repair.push("Lima Podman " + check.name + ": " + check.detail)
    } else {
      engine = { name: "podman", cli: "limactl", status: "unavailable", error: result.error }
      podman = { ...podman, status: "unavailable", error: result.error, checks: result.checks }
    }
    if (scoped) {
      network = {
        status: "unsupported",
        kind: "scoped",
        name: networkName,
        error: ForkCyberRuntimeLima.SCOPED_REASON,
      }
      repair.push(ForkCyberRuntimeLima.SCOPED_REASON)
    } else if (result.daemon === "available") {
      network = { status: "none", kind: null, name: null, error: null }
    }
    if (!result.lima.available)
      repair.push('Install Lima (for example "brew install lima"), then run "opencyber runtime doctor".')
    else if (!result.lima.present)
      repair.push(
        'Run "opencyber runtime install --backend lima --lima-template <file> --lima-template-sha256 <hex> ..." to create the managed Lima VM.',
      )
    else if (result.error !== null) repair.push(result.error)
  }

  if (
    loaded.status === "ready" &&
    probe &&
    engine.status !== "unavailable" &&
    !(backend === "podman" && engine.status !== "available")
  ) {
    if (backend === "docker") {
      const daemon = yield* options.docker!(["info", "--format", "{{.ServerVersion}}"]).pipe(Effect.result)
      if (daemon._tag === "Failure" || daemon.success.code !== 0) {
        engine = {
          name: "docker",
          cli: "docker",
          status: "unavailable",
          error: daemon._tag === "Failure" ? String(daemon.failure) : daemon.success.stderr.toString().trim() || null,
        }
        repair.push("Start Docker with Linux containers; OpenCyber never starts Docker Desktop automatically.")
      } else {
        engine = { name: "docker", cli: "docker", status: "available", error: null }
      }
    }

    if (engine.status === "available") {
      const inspected = yield* probe([
        "image",
        "inspect",
        backend === "podman" || backend === "wsl" || backend === "lima" || backend === "remote"
          ? ForkCyberRuntimePodman.imageArgument(loaded.config.image)
          : loaded.config.image,
      ]).pipe(Effect.result)
      if (inspected._tag === "Failure" || inspected.success.code !== 0) {
        image = {
          status: "missing",
          expected: loaded.config.image,
          actual: null,
          error:
            inspected._tag === "Failure"
              ? String(inspected.failure)
              : inspected.success.stderr.toString().trim() || null,
        }
        repair.push(`The recorded image ${loaded.config.image} is not present. Reinstall the recorded digest.`)
      } else {
        // WSL2, Lima and remote use Podman's inspect shape even though the backend name is not "podman".
        const parsed = yield* ForkCyberRuntimeProbe.parseInspect(
          inspected.success.stdout,
          engine.name === "podman" ? "podman" : "docker",
        ).pipe(Effect.result)
        if (parsed._tag === "Failure") {
          image = { status: "mismatch", expected: loaded.config.image, actual: null, error: String(parsed.failure) }
          repair.push(
            `${engine.name === "podman" ? "Podman" : "Docker"} returned an image record that could not be read. Reinstall the recorded digest.`,
          )
        } else {
          const found = parsed.success
          image =
            found.Id === loaded.config.image
              ? { status: "available", expected: loaded.config.image, actual: found.Id, error: null }
              : { status: "mismatch", expected: loaded.config.image, actual: found.Id, error: null }
          if (image.status === "mismatch")
            repair.push("The local image ID does not match the recorded ID. Reinstall the recorded digest.")
          if (loaded.managed && loaded.reference) {
            digest = found.RepoDigests.includes(loaded.reference)
              ? { status: "match", reference: loaded.reference, digest: loaded.digest }
              : { status: "mismatch", reference: loaded.reference, digest: loaded.digest }
            if (digest.status === "mismatch")
              repair.push(
                "The local image does not carry the recorded registry digest. Reinstall the recorded digest; do not use a tag.",
              )
          }
        }
      }
      if (scoped && network.status !== "unsupported") {
        const found = yield* probe(["network", "inspect", "--format", "{{.Name}}", networkName!]).pipe(Effect.result)
        network =
          found._tag === "Success" && found.success.code === 0
            ? { status: "available", kind: "scoped", name: networkName, error: null }
            : {
                status: "missing",
                kind: "scoped",
                name: networkName,
                error:
                  found._tag === "Failure" ? String(found.failure) : found.success.stderr.toString().trim() || null,
              }
        if (network.status === "missing")
          repair.push(
            `Create the ${engine.name === "podman" ? "Podman" : "Docker"} network "${networkName}" or change the scoped network in the runtime configuration.`,
          )
      }

      // Doctor only: one disposable container that proves the configured image runs under the B2 limits and the
      // cgroup v2 swap cap. Status never starts a container.
      if (
        capability &&
        (backend === "podman" || backend === "wsl" || backend === "lima" || backend === "remote") &&
        image.status === "available" &&
        podman.status === "available"
      ) {
        const run = yield* probe([
          "run",
          "--rm",
          "--pull",
          "never",
          "--network",
          "none",
          "--log-driver",
          "none",
          "--read-only",
          "--read-only-tmpfs=false",
          "--cap-drop",
          "all",
          "--security-opt",
          "no-new-privileges",
          "--user",
          "1000:1000",
          "--memory",
          "64m",
          "--cgroup-conf",
          "memory.swap.max=0",
          "--pids-limit",
          "32",
          "--tmpfs",
          "/tmp:rw,nosuid,nodev,noexec,size=8m,notmpcopyup",
          "--entrypoint",
          "/bin/sh",
          ForkCyberRuntimePodman.imageArgument(loaded.config.image),
          "-c",
          "cat /sys/fs/cgroup/memory.swap.max",
        ]).pipe(Effect.result)
        local_effects.push(
          backend === "wsl"
            ? "disposable WSL2 Podman capability probe (one short-lived container, no network)"
            : backend === "lima"
              ? "disposable Lima Podman capability probe (one short-lived container, no network)"
              : backend === "remote"
                ? "disposable remote Podman capability probe (one short-lived container over SSH, no network)"
                : "disposable Podman capability probe (one short-lived container, no network)",
        )
        const passed = run._tag === "Success" && run.success.code === 0 && run.success.stdout.toString().trim() === "0"
        podman = {
          ...podman,
          log_driver: passed ? "none" : podman.log_driver,
          checks: [
            ...podman.checks,
            {
              name: "capability",
              status: passed ? "pass" : "fail",
              detail: passed
                ? "image runs with no-new-privileges, log driver none and memory.swap.max=0"
                : `${run._tag === "Failure" ? String(run.failure) : run.success.stderr.toString().trim() || `exit ${run.success.code}`}`,
            },
          ],
        }
        if (!passed)
          repair.push(
            'The Podman capability probe failed; run "opencyber runtime doctor" after fixing the reported check.',
          )
      }
    }
  }

  const engineOk = engine.status !== "unavailable"
  const imageOk = image.status !== "missing" && image.status !== "mismatch"
  const signatureOk =
    signature.status !== "failed" && !(loaded.status === "ready" && loaded.managed && signature.status === "missing")
  const digestOk = digest.status !== "mismatch"
  const networkOk = network.status !== "missing" && network.status !== "unsupported"
  const podmanOk =
    (backend !== "podman" && backend !== "wsl" && backend !== "lima" && backend !== "remote") ||
    podman.checks.every((check) => check.status !== "fail")
  const ok = loaded.status === "ready" && engineOk && imageOk && signatureOk && digestOk && networkOk && podmanOk
  const ready =
    loaded.status === "ready" &&
    engine.status === "available" &&
    image.status === "available" &&
    network.status !== "missing" &&
    network.status !== "unsupported" &&
    podmanOk &&
    (loaded.managed ? signature.status === "verified" && digest.status === "match" : true)

  return {
    format: "opencyber-runtime-status-v1" as const,
    ok,
    ready,
    checked,
    source: loaded.status === "ready" ? loaded.source : null,
    backend,
    path: loaded.path,
    runtime_path: loaded.runtime_path,
    legacy_path: loaded.legacy_path,
    config: {
      status: loaded.status,
      present: loaded.runtime.status !== "missing" || loaded.legacy_file.status !== "missing",
      valid: loaded.status === "ready",
      source: loaded.status === "ready" ? loaded.source : null,
      managed: loaded.status === "ready" && loaded.managed,
      legacy: loaded.status === "ready" && loaded.legacy,
      runtime: loaded.runtime,
      legacy_file: loaded.legacy_file,
      errors: loaded.status === "ready" ? [] : loaded.errors,
    },
    docker: { status: engine.status, error: engine.error },
    engine,
    wsl,
    lima,
    remote,
    podman,
    image,
    signature,
    digest,
    network,
    warnings,
    repair: [...new Set(repair)],
    local_effects,
    runtime: {
      checked,
      backend,
      engine: engine.name,
      rootless: podman.rootless,
      daemon: engine.status,
      image: image.status,
      network: network.status,
      signature: signature.status,
      digest: digest.status,
    },
  }
})

export function write(directory: string, config: Config): Effect.Effect<string, Error> {
  return Effect.gen(function* () {
    const decoded = yield* Schema.decodeUnknownEffect(Config)(config).pipe(
      Effect.mapError((error) => new Error(`The runtime configuration is invalid: ${String(error)}`)),
    )
    const issues = bindings(decoded)
    if (issues.length)
      return yield* Effect.fail(
        new Error(
          `The runtime configuration is invalid: ${issues.map((issue) => `${issue.field}: ${issue.reason}`).join("; ")}`,
        ),
      )
    const target = runtimePath(directory)
    yield* Effect.tryPromise(() => mkdir(directory, { recursive: true, mode: 0o700 }))
    const temporary = path.join(directory, `.${path.basename(target)}.${crypto.randomUUID()}.tmp`)
    yield* Effect.tryPromise(async () => {
      await writeFile(temporary, JSON.stringify(decoded, null, 2) + "\n", { mode: 0o600 })
      if (process.platform === "win32") await chmod(temporary, 0o600).catch(() => undefined)
      if (process.platform !== "win32") await chmod(temporary, 0o600)
      await rename(temporary, target)
    }).pipe(Effect.tapError(() => Effect.promise(() => rm(temporary, { force: true }))))
    return target
  })
}
