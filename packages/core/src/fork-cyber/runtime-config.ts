export * as ForkCyberRuntimeConfig from "./runtime-config.js"

import { chmod, mkdir, rename, rm, writeFile } from "node:fs/promises"
import path from "node:path"
import { Effect, Schema } from "effect"
import { ForkCyberJsonc } from "./jsonc.js"
import { ForkCyberKali } from "./kali.js"
import { ForkCyberRuntimeContract } from "./runtime/contract.js"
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
  backend: Schema.Literal("docker"),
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
        // A legacy file cannot claim a digest or source: those fields are only recorded by the signed installer.
        config: { ...legacy.value, digest: undefined, source: undefined },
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

export type DockerStatus = "available" | "unavailable" | "not_checked"
export type ImageStatus = "available" | "missing" | "mismatch" | "not_checked"
export type SignatureStatus = "verified" | "failed" | "recorded" | "missing" | "not_checked"
export type DigestStatus = "match" | "mismatch" | "unrecorded" | "not_checked"
export type NetworkStatus = "available" | "missing" | "none" | "not_checked"

export type Report = {
  format: "opencyber-runtime-status-v1"
  ok: boolean
  ready: boolean
  checked: boolean
  source: "managed" | "legacy" | null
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
  docker: { status: DockerStatus; error: string | null }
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
  network: { status: NetworkStatus; kind: "none" | "scoped" | null; name: string | null; error: string | null }
  warnings: readonly string[]
  repair: readonly string[]
  runtime: {
    checked: boolean
    daemon: DockerStatus
    image: ImageStatus
    network: NetworkStatus
    signature: SignatureStatus
    digest: DigestStatus
  }
}

export function probes(): ForkCyberRuntimeProbe.Probes {
  return ForkCyberRuntimeProbe.probes()
}

// Read-only. The probes are injected so a unit test and a backend that is not Docker never spawn a process.
export function status(directory: string, options: ForkCyberRuntimeProbe.Probes = {}): Effect.Effect<Report> {
  return report(directory, options)
}

export function doctor(directory: string, options: ForkCyberRuntimeProbe.Probes = {}): Effect.Effect<Report> {
  return report(directory, options)
}

const report = Effect.fn("ForkCyberRuntimeConfig.report")(function* (
  directory: string,
  options: ForkCyberRuntimeProbe.Probes,
) {
  const loaded = yield* load(directory)
  const warnings: string[] = []
  const repair: string[] = []
  const checked = options.docker !== undefined && loaded.status === "ready"
  let docker: Report["docker"] = { status: "not_checked", error: null }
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
  let network: Report["network"] =
    loaded.status === "ready" && loaded.config.network.kind === "scoped"
      ? { status: "not_checked", kind: "scoped", name: loaded.config.network.name, error: null }
      : { status: loaded.status === "ready" ? "none" : "not_checked", kind: null, name: null, error: null }
  let signature: Report["signature"] = loaded.status === "ready" && loaded.signature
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
  } else if (loaded.signature && options.verify) {
    const verified = yield* options
      .verify({
        reference: loaded.reference!,
        digest: loaded.digest!,
        issuer: DEFAULT_ISSUER,
        identity: DEFAULT_IDENTITY,
      })
      .pipe(Effect.result)
    signature =
      verified._tag === "Success"
        ? { ...signature, status: "verified" }
        : { ...signature, status: "failed", error: String(verified.failure) }
    if (verified._tag === "Failure") repair.push(`Signature verification failed. Install cosign and re-check; if it still fails, reinstall the recorded digest. ${String(verified.failure)}`)
  } else if (loaded.signature) {
    warnings.push("The signature record is present but cosign did not re-verify it (runtime probes were not requested).")
    repair.push("Run \"opencyber runtime doctor\" with cosign installed to re-verify the recorded signature.")
  }

  if (loaded.status === "ready" && options.docker) {
    const daemon = yield* options.docker(["info", "--format", "{{.ServerVersion}}"]).pipe(Effect.result)
    if (daemon._tag === "Failure" || daemon.success.code !== 0) {
      docker = {
        status: "unavailable",
        error: daemon._tag === "Failure" ? String(daemon.failure) : daemon.success.stderr.toString().trim() || null,
      }
      repair.push("Start Docker with Linux containers; OpenCyber never starts Docker Desktop automatically.")
    } else {
      docker = { status: "available", error: null }
      const inspected = yield* options.docker(["image", "inspect", loaded.config.image]).pipe(Effect.result)
      if (inspected._tag === "Failure" || inspected.success.code !== 0) {
        image = {
          status: "missing",
          expected: loaded.config.image,
          actual: null,
          error: inspected._tag === "Failure" ? String(inspected.failure) : inspected.success.stderr.toString().trim() || null,
        }
        repair.push(`The recorded image ${loaded.config.image} is not present. Reinstall the recorded digest.`)
      } else {
        const parsed = yield* ForkCyberRuntimeProbe.parseInspect(inspected.success.stdout).pipe(Effect.result)
        if (parsed._tag === "Failure") {
          image = { status: "mismatch", expected: loaded.config.image, actual: null, error: String(parsed.failure) }
          repair.push("Docker returned an image record that could not be read. Reinstall the recorded digest.")
        } else {
          const found = parsed.success[0]!
          image =
            found.Id === loaded.config.image
              ? { status: "available", expected: loaded.config.image, actual: found.Id, error: null }
              : { status: "mismatch", expected: loaded.config.image, actual: found.Id, error: null }
          if (image.status === "mismatch") repair.push("The local image ID does not match the recorded ID. Reinstall the recorded digest.")
          if (loaded.managed && loaded.reference) {
            digest = found.RepoDigests.includes(loaded.reference)
              ? { status: "match", reference: loaded.reference, digest: loaded.digest }
              : { status: "mismatch", reference: loaded.reference, digest: loaded.digest }
            if (digest.status === "mismatch")
              repair.push("The local image does not carry the recorded registry digest. Reinstall the recorded digest; do not use a tag.")
          }
        }
      }
      if (loaded.config.network.kind === "scoped") {
        const found = yield* options
          .docker(["network", "inspect", "--format", "{{.Name}}", loaded.config.network.name])
          .pipe(Effect.result)
        network =
          found._tag === "Success" && found.success.code === 0
            ? { status: "available", kind: "scoped", name: loaded.config.network.name, error: null }
            : {
                status: "missing",
                kind: "scoped",
                name: loaded.config.network.name,
                error: found._tag === "Failure" ? String(found.failure) : found.success.stderr.toString().trim() || null,
              }
        if (network.status === "missing")
          repair.push(`Create the Docker network "${loaded.config.network.name}" or change the scoped network in the runtime configuration.`)
      }
    }
  }

  const configOk = loaded.status === "ready"
  const dockerOk = docker.status !== "unavailable"
  const imageOk = image.status !== "missing" && image.status !== "mismatch"
  const signatureOk =
    signature.status !== "failed" && !(loaded.status === "ready" && loaded.managed && signature.status === "missing")
  const digestOk = digest.status !== "mismatch"
  const networkOk = network.status !== "missing"
  const ok = configOk && dockerOk && imageOk && signatureOk && digestOk && networkOk
  const ready =
    configOk &&
    docker.status === "available" &&
    image.status === "available" &&
    network.status !== "missing" &&
    (loaded.status === "ready" && loaded.managed
      ? signature.status === "verified" && digest.status === "match"
      : true)

  return {
    format: "opencyber-runtime-status-v1" as const,
    ok,
    ready,
    checked,
    source: loaded.status === "ready" ? loaded.source : null,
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
    docker,
    image,
    signature,
    digest,
    network,
    warnings,
    repair: [...new Set(repair)],
    runtime: {
      checked,
      daemon: docker.status,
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
        new Error(`The runtime configuration is invalid: ${issues.map((issue) => `${issue.field}: ${issue.reason}`).join("; ")}`),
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
