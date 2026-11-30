export * as ForkCyberRuntimeInstall from "./runtime-install.js"

import { Effect } from "effect"
import { ForkCyberRuntimeConfig } from "./runtime-config.js"
import { ForkCyberRuntimePodman } from "./runtime/podman.js"
import { ForkCyberRuntimeProbe } from "./runtime-probe.js"
import { ForkCyberScope } from "./scope.js"

export type InstallOptions = {
  directory: string
  reference: string
  backend?: "docker" | "podman"
  network?: ForkCyberRuntimeConfig.Config["network"]
  limits?: {
    memory_mb?: number
    work_mb?: number
    cpus?: number
    timeout_ms?: number
    executable_work?: boolean
  }
  docker?: ForkCyberRuntimeProbe.Docker
  podman?: ForkCyberRuntimeProbe.Docker
  verify?: ForkCyberRuntimeProbe.Verify
}

export type InstallResult = {
  changed: boolean
  path: string
  backend: "docker" | "podman"
  reference: string
  digest: string
  image_id: string
  verified_at: string
  signature: ForkCyberRuntimeConfig.Signature
  config: ForkCyberRuntimeConfig.Config
}

const inspectArgument = (backend: "docker" | "podman", image: string) =>
  backend === "podman" ? ForkCyberRuntimePodman.imageArgument(image) : image

// The model never reaches this function: only the operator CLI calls it with a digest-pinned reference. Every refusal
// and verification happens before a write, so a failure leaves the previous configuration untouched.
export const install = Effect.fn("ForkCyberRuntimeInstall.install")(function* (options: InstallOptions) {
  const backend = options.backend ?? "docker"
  const label = backend === "podman" ? "Podman" : "Docker"
  const image = ForkCyberScope.imageReference(options.reference)
  if (!image)
    return yield* Effect.fail(
      new Error(
        `Refusing "${options.reference}": expected registry-host/repository@sha256:<64 hex characters>. Tags and unpinned references are not installed.`,
      ),
    )
  const command =
    backend === "podman"
      ? (options.podman ?? ForkCyberRuntimeProbe.podman)
      : (options.docker ?? ForkCyberRuntimeProbe.docker)
  const verify = options.verify ?? ForkCyberRuntimeProbe.verify
  const digest = image.digest
  const existing = yield* ForkCyberRuntimeConfig.load(options.directory)

  // A configured Podman that is missing is a hard error. It never becomes a Docker installation or a silent fallback.
  if (backend === "podman") {
    const info = yield* command(["info", "--format", "json"]).pipe(Effect.result)
    if (info._tag === "Failure" || info.success.code !== 0)
      return yield* Effect.fail(
        new Error(
          `Podman is unavailable: ${info._tag === "Failure" ? String(info.failure) : info.success.stderr.toString().trim() || `exit ${info.success.code}`}. Install rootless Podman and uidmap, then run "opencyber runtime doctor". The configuration was not changed.`,
        ),
      )
  }

  if (
    existing.status === "ready" &&
    existing.managed &&
    existing.config.backend === backend &&
    existing.digest === digest &&
    existing.reference === options.reference &&
    existing.signature
  ) {
    const present = yield* command([
      "image",
      "inspect",
      inspectArgument(backend, existing.config.image),
    ]).pipe(Effect.result)
    if (present._tag === "Success" && present.success.code === 0) {
      const parsed = yield* ForkCyberRuntimeProbe.parseInspect(present.success.stdout, backend).pipe(Effect.result)
      if (parsed._tag === "Success" && parsed.success.Id === existing.config.image)
        return {
          changed: false,
          path: existing.path,
          backend,
          reference: existing.reference,
          digest,
          image_id: existing.config.image,
          verified_at: existing.signature.verified_at,
          signature: existing.signature,
          config: {
            format: ForkCyberRuntimeConfig.FORMAT,
            backend,
            image: {
              reference: existing.reference,
              digest,
              id: existing.config.image,
            },
            signature: existing.signature,
            network: existing.config.network,
            ...(existing.config.memory_mb === undefined ? {} : { memory_mb: existing.config.memory_mb }),
            ...(existing.config.work_mb === undefined ? {} : { work_mb: existing.config.work_mb }),
            ...(existing.config.cpus === undefined ? {} : { cpus: existing.config.cpus }),
            ...(existing.config.timeout_ms === undefined ? {} : { timeout_ms: existing.config.timeout_ms }),
            ...(existing.config.executable_work === undefined
              ? {}
              : { executable_work: existing.config.executable_work }),
          },
        }
    }
  }

  yield* verify({
    reference: options.reference,
    digest,
    issuer: ForkCyberRuntimeConfig.DEFAULT_ISSUER,
    identity: ForkCyberRuntimeConfig.DEFAULT_IDENTITY,
  }).pipe(
    Effect.mapError(
      (error) =>
        new Error(
          `Signature verification failed for ${options.reference}: ${error.message}. Install cosign and check network access; the image was not pulled and the configuration was not changed.`,
        ),
    ),
  )

  const pulled = yield* command(["pull", options.reference])
  if (pulled.code !== 0)
    return yield* Effect.fail(
      new Error(
        `${label} could not pull ${options.reference}: ${pulled.stderr.toString().trim().slice(0, 2000) || "exit " + pulled.code}. The configuration was not changed.`,
      ),
    )

  const inspected = yield* command(["image", "inspect", options.reference])
  if (inspected.code !== 0)
    return yield* Effect.fail(
      new Error(
        `${label} could not inspect ${options.reference} after pulling it: ${inspected.stderr.toString().trim().slice(0, 2000) || "exit " + inspected.code}. The configuration was not changed.`,
      ),
    )
  const parsed = yield* ForkCyberRuntimeProbe.parseInspect(inspected.stdout, backend).pipe(
    Effect.mapError(
      (error) => new Error(`${label} returned an unreadable image record for ${options.reference}: ${error.message}. The configuration was not changed.`),
    ),
  )
  const found = parsed
  if (!found.Id)
    return yield* Effect.fail(
      new Error(`${label} returned no image for ${options.reference}. The configuration was not changed.`),
    )
  if (!found.RepoDigests.includes(options.reference))
    return yield* Effect.fail(
      new Error(
        `${label} did not record ${options.reference} on the pulled image (RepoDigests: ${found.RepoDigests.join(", ") || "none"}). The configuration was not changed.`,
      ),
    )
  const recorded = found.RepoDigests.map((entry) => entry.slice(entry.lastIndexOf("@") + 1))
  if (!recorded.includes(digest))
    return yield* Effect.fail(
      new Error(
        `The pulled manifest digest does not equal the requested digest ${digest}. The configuration was not changed.`,
      ),
    )

  const verified_at = new Date().toISOString()
  const config: ForkCyberRuntimeConfig.Config = {
    format: ForkCyberRuntimeConfig.FORMAT,
    backend,
    image: {
      reference: options.reference,
      digest,
      id: found.Id,
    },
    signature: {
      type: "cosign-keyless",
      issuer: ForkCyberRuntimeConfig.DEFAULT_ISSUER,
      identity: ForkCyberRuntimeConfig.DEFAULT_IDENTITY,
      verified_at,
      image_id: found.Id,
      digest,
    },
    network: options.network ?? { kind: "none" },
    ...(options.limits?.memory_mb === undefined ? {} : { memory_mb: options.limits.memory_mb }),
    ...(options.limits?.work_mb === undefined ? {} : { work_mb: options.limits.work_mb }),
    ...(options.limits?.cpus === undefined ? {} : { cpus: options.limits.cpus }),
    ...(options.limits?.timeout_ms === undefined ? {} : { timeout_ms: options.limits.timeout_ms }),
    ...(options.limits?.executable_work === undefined ? {} : { executable_work: options.limits.executable_work }),
  }

  const written = yield* ForkCyberRuntimeConfig.write(options.directory, config).pipe(
    Effect.mapError(
      (error) =>
        new Error(`The runtime configuration could not be written: ${error.message}. The previous configuration was not changed.`),
    ),
  )
  return {
    changed: true,
    path: written,
    backend,
    reference: options.reference,
    digest,
    image_id: found.Id,
    verified_at,
    signature: config.signature,
    config,
  }
})
