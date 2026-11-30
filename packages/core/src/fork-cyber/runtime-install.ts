export * as ForkCyberRuntimeInstall from "./runtime-install.js"

import { createHash } from "node:crypto"
import { createReadStream } from "node:fs"
import { mkdir } from "node:fs/promises"
import path from "node:path"
import { Cause, Effect } from "effect"
import { ForkCyberRuntimeConfig } from "./runtime-config.js"
import { ForkCyberRuntimePodman } from "./runtime/podman.js"
import { ForkCyberRuntimeWsl } from "./runtime/wsl.js"
import { ForkCyberRuntimeProbe } from "./runtime-probe.js"
import { ForkCyberScope } from "./scope.js"

export type Backend = "docker" | "podman" | "wsl"

export type WslOptions = {
  distro?: string
  user?: string
  rootfs?: string
  sha256?: string
  // Detached keyless cosign signature and certificate over the rootfs tarball.
  signature?: string
  certificate?: string
  command?: ForkCyberRuntimeProbe.WslProbes
}

export type InstallOptions = {
  directory: string
  reference: string
  backend?: Backend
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
  wsl?: WslOptions
  verify?: ForkCyberRuntimeProbe.Verify
  verifyBlob?: ForkCyberRuntimeProbe.VerifyBlob
}

export type InstallResult = {
  changed: boolean
  path: string
  backend: Backend
  wsl?: ForkCyberRuntimeWsl.Settings
  reference: string
  digest: string
  image_id: string
  verified_at: string
  signature: ForkCyberRuntimeConfig.Signature
  config: ForkCyberRuntimeConfig.Config
}

const DISTRO = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const USER = /^[A-Za-z0-9_][A-Za-z0-9_-]{0,31}$/
const SHA256 = /^[a-fA-F0-9]{64}$/

const inspectArgument = (backend: Backend, image: string) =>
  backend === "docker" ? image : ForkCyberRuntimePodman.imageArgument(image)

const inspectEngine = (backend: Backend) => (backend === "docker" ? "docker" : "podman")

function sha256File(file: string): Effect.Effect<string, Error> {
  return Effect.tryPromise({
    try: async () => {
      const hash = createHash("sha256")
      for await (const chunk of createReadStream(file)) hash.update(chunk)
      return hash.digest("hex")
    },
    catch: (error) => new Error("Cannot read " + file + ": " + (error instanceof Error ? error.message : String(error))),
  })
}

// The installer never imports before both checks pass. A missing or invalid digest is refused before the directory is
// created, before wsl.exe --import and before any configuration write.
const verifyRootfs = Effect.fn("ForkCyberRuntimeInstall.verifyRootfs")(function* (
  options: InstallOptions,
  verifyBlob: ForkCyberRuntimeProbe.VerifyBlob,
) {
  const rootfs = path.resolve(options.wsl!.rootfs!)
  const expected = options.wsl!.sha256!.toLowerCase()
  const actual = yield* sha256File(rootfs)
  if (actual !== expected)
    return yield* Effect.fail(
      new Error(
        "Refusing the WSL2 rootfs " +
          rootfs +
          ": expected sha256 " +
          expected +
          " but found " +
          actual +
          ". The rootfs was not imported and the configuration was not changed.",
      ),
    )
  if (options.wsl!.signature === undefined) return
  const signature = path.resolve(options.wsl!.signature!)
  const certificate = path.resolve(options.wsl!.certificate!)
  const readable = yield* Effect.promise(async () => ({
    signature: await Bun.file(signature).exists(),
    certificate: await Bun.file(certificate).exists(),
  }))
  if (!readable.signature || !readable.certificate)
    return yield* Effect.fail(
      new Error(
        "Refusing the WSL2 rootfs " +
          rootfs +
          ": the detached signature or certificate is not readable. The rootfs was not imported and the configuration was not changed.",
      ),
    )
  yield* verifyBlob({
    path: rootfs,
    signature,
    certificate,
    issuer: ForkCyberRuntimeConfig.DEFAULT_ISSUER,
    identity: ForkCyberRuntimeConfig.DEFAULT_IDENTITY,
  }).pipe(
    Effect.mapError(
      (error) =>
        new Error(
          "Rootfs signature verification failed for " +
            rootfs +
            ": " +
            error.message +
            ". The rootfs was not imported and the configuration was not changed.",
        ),
    ),
  )
})

// The model never reaches this function: only the operator CLI calls it with a digest-pinned reference. Every refusal
// and verification happens before a write, so a failure leaves the previous configuration untouched.
export const install = Effect.fn("ForkCyberRuntimeInstall.install")(function* (options: InstallOptions) {
  const backend = options.backend ?? "docker"
  const label = backend === "podman" ? "Podman" : backend === "wsl" ? "WSL2 Podman" : "Docker"
  const image = ForkCyberScope.imageReference(options.reference)
  if (!image)
    return yield* Effect.fail(
      new Error(
        'Refusing "' +
          options.reference +
          '": expected registry-host/repository@sha256:<64 hex characters>. Tags and unpinned references are not installed.',
      ),
    )
  const digest = image.digest
  const verify = options.verify ?? ForkCyberRuntimeProbe.verify
  const verifyBlob = options.verifyBlob ?? ForkCyberRuntimeProbe.verifyBlob

  if (backend !== "wsl" && options.wsl !== undefined)
    return yield* Effect.fail(
      new Error(
        "The WSL2 options require --backend wsl. The configuration was not changed.",
      ),
    )

  const settings =
    backend === "wsl"
      ? {
          distro: options.wsl?.distro ?? ForkCyberRuntimeWsl.DEFAULT_DISTRO,
          user: options.wsl?.user ?? ForkCyberRuntimeWsl.DEFAULT_USER,
        }
      : undefined

  const existing = yield* ForkCyberRuntimeConfig.load(options.directory)
  const existingWsl = existing.status === "ready" ? existing.config.wsl : undefined
  const sameWsl =
    backend !== "wsl" ||
    ((existingWsl?.distro ?? ForkCyberRuntimeWsl.DEFAULT_DISTRO) === settings!.distro &&
      (existingWsl?.user ?? ForkCyberRuntimeWsl.DEFAULT_USER) === settings!.user)
  // A managed installation of the same distro can repair or update its image without importing the distro again.
  // A first install, or a configured distro that no longer exists, still needs the rootfs.
  const reuseWsl =
    backend === "wsl" &&
    existing.status === "ready" &&
    existing.managed &&
    existing.config.backend === "wsl" &&
    sameWsl

  if (backend === "wsl") {
    if (settings!.user === "root")
      return yield* Effect.fail(
        new Error("The WSL2 backend runs rootless Podman; --wsl-user must not be root. The configuration was not changed."),
      )
    if (!DISTRO.test(settings!.distro))
      return yield* Effect.fail(
        new Error("Refusing --wsl-distro: use letters, digits, dot, underscore or hyphen. The configuration was not changed."),
      )
    if (!USER.test(settings!.user))
      return yield* Effect.fail(
        new Error("Refusing --wsl-user: use letters, digits, underscore or hyphen. The configuration was not changed."),
      )
    if (!reuseWsl && options.wsl?.rootfs === undefined)
      return yield* Effect.fail(
        new Error("The WSL2 backend requires --wsl-rootfs <tar|tar.gz> for a first install. The configuration was not changed."),
      )
    if (!reuseWsl && options.wsl?.sha256 === undefined)
      return yield* Effect.fail(
        new Error("The WSL2 backend requires --wsl-sha256 <64 hex characters> for a first install. The configuration was not changed."),
      )
    if (options.wsl?.sha256 !== undefined && !SHA256.test(options.wsl.sha256))
      return yield* Effect.fail(
        new Error("Refusing --wsl-sha256: expected 64 hex characters. The configuration was not changed."),
      )
    if ((options.wsl?.signature === undefined) !== (options.wsl?.certificate === undefined))
      return yield* Effect.fail(
        new Error(
          "A detached rootfs signature requires both --wsl-signature and --wsl-certificate. The configuration was not changed.",
        ),
      )
  }

  // A supplied rootfs is verified before any WSL control call or import, including on an update. A reused
  // managed distro may omit it.
  if (backend === "wsl" && options.wsl?.rootfs !== undefined && options.wsl.sha256 !== undefined)
    yield* verifyRootfs(options, verifyBlob)

  const command =
    backend === "wsl"
      ? (options.wsl?.command ?? ForkCyberRuntimeProbe.wsl(settings!)).podman
      : backend === "podman"
        ? (options.podman ?? ForkCyberRuntimeProbe.podman)
        : (options.docker ?? ForkCyberRuntimeProbe.docker)
  // A configured Podman or WSL2 backend that is missing is a hard error. It never becomes a Docker installation.
  if (backend === "podman") {
    const info = yield* command(["info", "--format", "json"]).pipe(Effect.result)
    if (info._tag === "Failure" || info.success.code !== 0)
      return yield* Effect.fail(
        new Error(
          "Podman is unavailable: " +
            (info._tag === "Failure" ? String(info.failure) : info.success.stderr.toString().trim() || "exit " + info.success.code) +
            '. Install rootless Podman and uidmap, then run "opencyber runtime doctor". The configuration was not changed.',
        ),
      )
  }

  if (
    existing.status === "ready" &&
    existing.managed &&
    existing.config.backend === backend &&
    existing.digest === digest &&
    existing.reference === options.reference &&
    existing.signature &&
    sameWsl
  ) {
    const present = yield* command([
      "image",
      "inspect",
      inspectArgument(backend, existing.config.image),
    ]).pipe(Effect.result)
    if (present._tag === "Success" && present.success.code === 0) {
      const parsed = yield* ForkCyberRuntimeProbe.parseInspect(
        present.success.stdout,
        inspectEngine(backend),
      ).pipe(Effect.result)
      if (parsed._tag === "Success" && parsed.success.Id === existing.config.image)
        return {
          changed: false,
          path: existing.path,
          backend,
          ...(settings === undefined ? {} : { wsl: settings }),
          reference: existing.reference,
          digest,
          image_id: existing.config.image,
          verified_at: existing.signature.verified_at,
          signature: existing.signature,
          config: {
            format: ForkCyberRuntimeConfig.FORMAT,
            backend,
            ...(settings === undefined ? {} : { wsl: settings }),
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

  let imported = false
  let importDirectory: string | undefined
  const wslProbes = backend === "wsl" ? (options.wsl?.command ?? ForkCyberRuntimeProbe.wsl(settings!)) : undefined
  if (backend === "wsl") {
    const control = wslProbes!.control
    const version = yield* control(["--version"]).pipe(Effect.result)
    const status = yield* control(["--status"]).pipe(Effect.result)
    const available =
      (version._tag === "Success" && version.success.code === 0) ||
      (status._tag === "Success" && status.success.code === 0)
    if (!available)
      return yield* Effect.fail(
        new Error(
          "WSL2 is unavailable: " +
            (version._tag === "Failure" ? version.failure.message : ForkCyberRuntimeWsl.decode(version.success.stderr).trim()) +
            '. Enable WSL2, then run "opencyber runtime doctor". The rootfs was not imported and the configuration was not changed.',
        ),
      )
    const present = yield* ForkCyberRuntimeWsl.present(settings!.distro, control).pipe(Effect.result)
    if (present._tag === "Failure")
      return yield* Effect.fail(
        new Error(
          "Could not query the managed WSL2 distro " +
            settings!.distro +
            ": " +
            present.failure.message +
            ". The rootfs was not imported and the configuration was not changed.",
        ),
      )
    if (present.success && !reuseWsl)
      return yield* Effect.fail(
        new Error(
          "Refusing to import " +
            settings!.distro +
            ": the distro already exists. OpenCyber never overwrites or unregisters an unmanaged distro. Remove it yourself or use a different --wsl-distro. The configuration was not changed.",
        ),
      )
    if (!present.success) {
      if (options.wsl?.rootfs === undefined || options.wsl.sha256 === undefined)
        return yield* Effect.fail(
          new Error(
            "The managed WSL2 distro " +
              settings!.distro +
              " is missing. Pass --wsl-rootfs <tar|tar.gz> and --wsl-sha256 <64 hex characters> to import it. The configuration was not changed.",
          ),
        )
      const rootfs = path.resolve(options.wsl.rootfs)
      importDirectory = path.join(options.directory, "wsl", settings!.distro)
      yield* Effect.tryPromise(() => mkdir(importDirectory!, { recursive: true, mode: 0o700 }))
      yield* ForkCyberRuntimeWsl.importRootfs({
        distro: settings!.distro,
        directory: importDirectory,
        rootfs,
        control,
      }).pipe(
        Effect.mapError(
          (error) =>
            new Error(
              error.message + ". The configuration was not changed and no distro was imported.",
            ),
        ),
      )
      imported = true
    }
  }

  const provision = Effect.gen(function* () {
    if (backend === "wsl") {
      const info = yield* wslProbes!.podman(["info", "--format", "json"]).pipe(Effect.result)
      if (info._tag === "Failure" || info.success.code !== 0)
        return yield* Effect.fail(
          new Error(
            "The imported distro does not run Podman as user " +
              settings!.user +
              ": " +
              (info._tag === "Failure"
                ? String(info.failure)
                : ForkCyberRuntimeWsl.decode(info.success.stderr).trim() || "exit " + info.success.code) +
              ". The rootfs must already contain the requested user and rootless Podman; OpenCyber does not install into it.",
          ),
        )
      const parsed = yield* ForkCyberRuntimePodman.parseInfo(info.success.stdout).pipe(
        Effect.mapError(
          (error) =>
            new Error(
              "Podman in the imported distro returned unreadable info: " +
                error.message +
                ". The rootfs must contain a working rootless Podman.",
            ),
        ),
      )
      const rootless = parsed.host.rootless ?? parsed.host.security?.rootless
      if (rootless !== true)
        return yield* Effect.fail(
          new Error(
            "The imported distro runs rootful Podman. The WSL2 backend requires rootless Podman for user " +
              settings!.user +
              ".",
          ),
        )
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
            "Signature verification failed for " +
              options.reference +
              ": " +
              error.message +
              ". Install cosign and check network access; the image was not pulled and the configuration was not changed.",
          ),
      ),
    )

    const pulled = yield* command(["pull", options.reference])
    if (pulled.code !== 0)
      return yield* Effect.fail(
        new Error(
          label +
            " could not pull " +
            options.reference +
            ": " +
            (pulled.stderr.toString().trim().slice(0, 2000) || "exit " + pulled.code) +
            ". The configuration was not changed.",
        ),
      )

    const inspected = yield* command(["image", "inspect", options.reference])
    if (inspected.code !== 0)
      return yield* Effect.fail(
        new Error(
          label +
            " could not inspect " +
            options.reference +
            " after pulling it: " +
            (inspected.stderr.toString().trim().slice(0, 2000) || "exit " + inspected.code) +
            ". The configuration was not changed.",
        ),
      )
    const parsed = yield* ForkCyberRuntimeProbe.parseInspect(inspected.stdout, inspectEngine(backend)).pipe(
      Effect.mapError(
        (error) =>
          new Error(
            label +
              " returned an unreadable image record for " +
              options.reference +
              ": " +
              error.message +
              ". The configuration was not changed.",
          ),
      ),
    )
    const found = parsed
    if (!found.Id)
      return yield* Effect.fail(
        new Error(label + " returned no image for " + options.reference + ". The configuration was not changed."),
      )
    if (!found.RepoDigests.includes(options.reference))
      return yield* Effect.fail(
        new Error(
          label +
            " did not record " +
            options.reference +
            " on the pulled image (RepoDigests: " +
            (found.RepoDigests.join(", ") || "none") +
            "). The configuration was not changed.",
        ),
      )
    const recorded = found.RepoDigests.map((entry) => entry.slice(entry.lastIndexOf("@") + 1))
    if (!recorded.includes(digest))
      return yield* Effect.fail(
        new Error(
          "The pulled manifest digest does not equal the requested digest " +
            digest +
            ". The configuration was not changed.",
        ),
      )

    const verified_at = new Date().toISOString()
    const config: ForkCyberRuntimeConfig.Config = {
      format: ForkCyberRuntimeConfig.FORMAT,
      backend,
      ...(settings === undefined ? {} : { wsl: settings }),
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
      ...(options.limits?.executable_work === undefined
        ? {}
        : { executable_work: options.limits.executable_work }),
    }

    const written = yield* ForkCyberRuntimeConfig.write(options.directory, config).pipe(
      Effect.mapError(
        (error) =>
          new Error(
            "The runtime configuration could not be written: " +
              error.message +
              ". The previous configuration was not changed.",
          ),
      ),
    )
    return {
      changed: true,
      path: written,
      backend,
      ...(settings === undefined ? {} : { wsl: settings }),
      reference: options.reference,
      digest,
      image_id: found.Id,
      verified_at,
      signature: config.signature,
      config,
    } satisfies InstallResult
  })

  if (backend === "wsl" && imported) {
    const result = yield* provision.pipe(Effect.exit)
    if (result._tag === "Failure") {
      const cleaned = yield* ForkCyberRuntimeWsl.unregister(settings!.distro, wslProbes!.control).pipe(Effect.exit)
      const note =
        cleaned._tag === "Success"
          ? " The imported WSL2 distro was unregistered."
          : " The imported WSL2 distro could not be unregistered: " +
            (cleaned._tag === "Failure" ? Cause.pretty(cleaned.cause) : "")
      return yield* Effect.fail(new Error(Cause.pretty(result.cause) + note))
    }
    return result.value
  }
  return yield* provision
})
