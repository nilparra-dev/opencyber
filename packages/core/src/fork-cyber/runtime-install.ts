export * as ForkCyberRuntimeInstall from "./runtime-install.js"

import { createHash } from "node:crypto"
import { createReadStream } from "node:fs"
import { mkdir, rm } from "node:fs/promises"
import path from "node:path"
import { Cause, Effect, Schema } from "effect"
import { ForkCyberRuntimeConfig } from "./runtime-config.js"
import { ForkCyberRuntimeContract } from "./runtime/contract.js"
import { ForkCyberRuntimeLima } from "./runtime/lima.js"
import { ForkCyberRuntimePodman } from "./runtime/podman.js"
import { ForkCyberRuntimeRemote } from "./runtime/remote.js"
import { ForkCyberRuntimeWsl } from "./runtime/wsl.js"
import { ForkCyberRuntimeProbe } from "./runtime-probe.js"
import { ForkCyberScope } from "./scope.js"

export type Backend = "docker" | "podman" | "wsl" | "lima" | "remote"

export type WslDownload = (input: {
  url: string
  destination: string
  onProgress?: (received: number, total: number | undefined) => void
}) => Effect.Effect<void, Error>

export type WslOptions = {
  distro?: string
  user?: string
  rootfs?: string
  // A published rootfs URL used when no local path is supplied. The SHA-256 is still mandatory.
  rootfsUrl?: string
  sha256?: string
  // Detached keyless cosign signature and certificate over the rootfs tarball.
  signature?: string
  certificate?: string
  command?: ForkCyberRuntimeProbe.WslProbes
  // Injected download boundary for tests.
  download?: WslDownload
  // Allow setup to adopt a distro that carries the published rootfs marker after a failed pull.
  adopt?: boolean
}

export type LimaOptions = {
  vm?: string
  // An operator-reviewed Lima template. It must declare top-level "mounts: []" and provision rootless Podman.
  template?: string
  sha256?: string
  // Detached keyless cosign signature and certificate over the template file.
  signature?: string
  certificate?: string
  command?: ForkCyberRuntimeProbe.LimaProbes
  // The real installer is macOS-only. Tests inject the platform together with the probes.
  platform?: NodeJS.Platform
}

export type RemoteOptions = {
  host?: string
  user?: string
  port?: number
  // Local SSH trust files. Both are absolute operator paths; neither is model or job input.
  identity?: string
  known_hosts?: string
  command?: ForkCyberRuntimeProbe.RemoteProbes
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
  lima?: LimaOptions
  remote?: RemoteOptions
  verify?: ForkCyberRuntimeProbe.Verify
  verifyBlob?: ForkCyberRuntimeProbe.VerifyBlob
  // Operator-facing progress for a long first install. It never receives model or target data.
  progress?: (event: {
    phase: "download" | "import" | "podman" | "signature" | "pull" | "inspect" | "write"
    message: string
    received?: number
    total?: number
  }) => void
}

export type InstallResult = {
  changed: boolean
  path: string
  backend: Backend
  wsl?: ForkCyberRuntimeWsl.Settings
  lima?: ForkCyberRuntimeLima.Settings
  remote?: ForkCyberRuntimeRemote.Settings
  reference: string
  digest: string
  image_id: string
  verified_at: string
  signature: ForkCyberRuntimeConfig.Signature
  config: ForkCyberRuntimeConfig.Config
}

const DISTRO = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const USER = /^[A-Za-z0-9_][A-Za-z0-9_-]{0,31}$/
const VM = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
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

const downloadRootfs: WslDownload = (input) =>
  Effect.tryPromise({
    try: async (signal) => {
      const response = await fetch(input.url, { signal })
      if (!response.ok || response.body === null)
        throw new Error(`rootfs download failed with HTTP ${response.status}`)
      const total = Number(response.headers.get("content-length")) || undefined
      const writer = Bun.file(input.destination).writer()
      let received = 0
      try {
        for await (const chunk of response.body) {
          writer.write(chunk)
          received += chunk.byteLength
          input.onProgress?.(received, total)
        }
        await writer.end()
      } catch (error) {
        await writer.end()
        throw error
      }
    },
    catch: (error) => new Error("Cannot download the WSL2 rootfs: " + (error instanceof Error ? error.message : String(error))),
  })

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

// The template must be reviewed, digest-pinned and mount-free before limactl can see it. The detached signature is
// optional; without it the operator-supplied SHA-256 proves integrity but not who published the template.
const verifyTemplate = Effect.fn("ForkCyberRuntimeInstall.verifyTemplate")(function* (
  options: InstallOptions,
  verifyBlob: ForkCyberRuntimeProbe.VerifyBlob,
) {
  const template = path.resolve(options.lima!.template!)
  const content = yield* Effect.tryPromise({
    try: () => Bun.file(template).text(),
    catch: (error) =>
      new Error(
        "Cannot read the Lima template " +
          template +
          ": " +
          (error instanceof Error ? error.message : String(error)) +
          ". No VM was created and the configuration was not changed.",
      ),
  })
  const validation = ForkCyberRuntimeLima.validateTemplate(content)
  if (!validation.ok)
    return yield* Effect.fail(
      new Error(
        "Refusing the Lima template " +
          template +
          ": " +
          validation.reason +
          ". No VM was created and the configuration was not changed.",
      ),
    )
  const expected = options.lima!.sha256!.toLowerCase()
  const actual = yield* sha256File(template)
  if (actual !== expected)
    return yield* Effect.fail(
      new Error(
        "Refusing the Lima template " +
          template +
          ": expected sha256 " +
          expected +
          " but found " +
          actual +
          ". No VM was created and the configuration was not changed.",
      ),
    )
  if (options.lima!.signature === undefined) return
  const signature = path.resolve(options.lima!.signature!)
  const certificate = path.resolve(options.lima!.certificate!)
  const readable = yield* Effect.promise(async () => ({
    signature: await Bun.file(signature).exists(),
    certificate: await Bun.file(certificate).exists(),
  }))
  if (!readable.signature || !readable.certificate)
    return yield* Effect.fail(
      new Error(
        "Refusing the Lima template " +
          template +
          ": the detached signature or certificate is not readable. No VM was created and the configuration was not changed.",
      ),
    )
  yield* verifyBlob({
    path: template,
    signature,
    certificate,
    issuer: ForkCyberRuntimeConfig.DEFAULT_ISSUER,
    identity: ForkCyberRuntimeConfig.DEFAULT_IDENTITY,
  }).pipe(
    Effect.mapError(
      (error) =>
        new Error(
          "Template signature verification failed for " +
            template +
            ": " +
            error.message +
            ". No VM was created and the configuration was not changed.",
        ),
    ),
  )
})

// The model never reaches this function: only the operator CLI calls it with a digest-pinned reference. Every refusal
// and verification happens before a write, so a failure leaves the previous configuration untouched.
export const install = Effect.fn("ForkCyberRuntimeInstall.install")(function* (options: InstallOptions) {
  const backend = options.backend ?? "docker"
  const label =
    backend === "podman"
      ? "Podman"
      : backend === "wsl"
        ? "WSL2 Podman"
        : backend === "lima"
          ? "Lima Podman"
          : backend === "remote"
            ? "Remote Podman"
            : "Docker"
  if (options.network?.kind === "engagement" && backend !== "docker")
    return yield* Effect.fail(
      new Error(
        'The per-engagement network requires --backend docker until the Podman, WSL2, Lima and remote scoped networking paths are proven. The configuration was not changed.',
      ),
    )
  if (backend === "remote" && options.network?.kind === "scoped")
    return yield* Effect.fail(
      new Error(
        'Remote scoped networking is unsupported because no remote nftables guard, pinned-host path or resolver deny is proven. Use network: "none". The configuration was not changed.',
      ),
    )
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
  const verifyBlob = options.verifyBlob ?? ForkCyberRuntimeProbe.verifyBlob

  if (backend !== "wsl" && options.wsl !== undefined)
    return yield* Effect.fail(
      new Error(
        "The WSL2 options require --backend wsl. The configuration was not changed.",
      ),
    )
  if (backend !== "lima" && options.lima !== undefined)
    return yield* Effect.fail(
      new Error("The Lima options require --backend lima. The configuration was not changed."),
    )
  if (backend !== "remote" && options.remote !== undefined)
    return yield* Effect.fail(
      new Error("The remote options require --backend remote. The configuration was not changed."),
    )

  const settings =
    backend === "wsl"
      ? {
          distro: options.wsl?.distro ?? ForkCyberRuntimeWsl.DEFAULT_DISTRO,
          user: options.wsl?.user ?? ForkCyberRuntimeWsl.DEFAULT_USER,
        }
      : undefined
  const limaSettings =
    backend === "lima" ? { vm: options.lima?.vm ?? ForkCyberRuntimeLima.DEFAULT_VM } : undefined
  const limaProbes =
    backend === "lima" ? (options.lima?.command ?? ForkCyberRuntimeProbe.lima(limaSettings!)) : undefined

  const existing = yield* ForkCyberRuntimeConfig.load(options.directory)
  const existingWsl = existing.status === "ready" ? existing.config.wsl : undefined
  const sameWsl =
    backend !== "wsl" ||
    ((existingWsl?.distro ?? ForkCyberRuntimeWsl.DEFAULT_DISTRO) === settings!.distro &&
      (existingWsl?.user ?? ForkCyberRuntimeWsl.DEFAULT_USER) === settings!.user)
  const existingLima = existing.status === "ready" ? existing.config.lima : undefined
  const sameLima =
    backend !== "lima" ||
    (existingLima?.vm ?? ForkCyberRuntimeLima.DEFAULT_VM) === limaSettings!.vm
  const existingRemote = existing.status === "ready" ? existing.config.remote : undefined
  const explicitRemote =
    options.remote === undefined
      ? undefined
      : {
          ...(options.remote.host === undefined ? {} : { host: options.remote.host }),
          ...(options.remote.user === undefined ? {} : { user: options.remote.user }),
          ...(options.remote.port === undefined ? {} : { port: options.remote.port }),
          ...(options.remote.identity === undefined ? {} : { identity: options.remote.identity }),
          ...(options.remote.known_hosts === undefined ? {} : { known_hosts: options.remote.known_hosts }),
        }
  const suppliedRemote =
    explicitRemote !== undefined && Object.values(explicitRemote).some((value) => value !== undefined)
  if (
    explicitRemote !== undefined &&
    suppliedRemote &&
    (explicitRemote.host === undefined || explicitRemote.user === undefined)
  )
    return yield* Effect.fail(
      new Error(
        "The remote backend requires both --remote-host and --remote-user. The configuration was not changed.",
      ),
    )
  const remoteCandidate =
    backend === "remote"
      ? suppliedRemote
        ? explicitRemote
        : existing.status === "ready" && existing.managed && existing.config.backend === "remote"
          ? existingRemote
          : undefined
      : undefined
  if (backend === "remote" && remoteCandidate === undefined)
    return yield* Effect.fail(
      new Error(
        "The remote backend requires --remote-host <host> and --remote-user <user>. The configuration was not changed.",
      ),
    )
  const remoteSettings =
    backend === "remote"
      ? yield* Schema.decodeUnknownEffect(ForkCyberRuntimeContract.Remote)(remoteCandidate!).pipe(
          Effect.mapError(
            (error) =>
              new Error(
                "Refusing the remote settings: " +
                  String(error) +
                  ". The configuration was not changed.",
              ),
          ),
        )
      : undefined
  if (backend === "remote" && remoteSettings!.user === "root")
    return yield* Effect.fail(
      new Error(
        "The remote backend runs rootless Podman; --remote-user must not be root. The configuration was not changed.",
      ),
    )
  for (const file of [remoteSettings?.identity, remoteSettings?.known_hosts])
    if (file !== undefined) {
      const exists = yield* Effect.promise(() => Bun.file(file).exists())
      if (!exists)
        return yield* Effect.fail(
          new Error(
            "Refusing " +
              file +
              ": the local SSH identity or known-hosts file is not readable. The configuration was not changed.",
          ),
        )
    }
  const sameRemote =
    backend !== "remote" ||
    (existingRemote?.host === remoteSettings!.host &&
      existingRemote?.user === remoteSettings!.user &&
      existingRemote?.port === remoteSettings!.port &&
      existingRemote?.identity === remoteSettings!.identity &&
      existingRemote?.known_hosts === remoteSettings!.known_hosts)
  // A managed installation of the same distro, VM or SSH host can repair or update its image without importing,
  // creating or re-registering it. A first install still needs its template, rootfs or host flags.
  const reuseWsl =
    backend === "wsl" &&
    existing.status === "ready" &&
    existing.managed &&
    existing.config.backend === "wsl" &&
    sameWsl
  const managedLima =
    backend === "lima" &&
    existing.status === "ready" &&
    existing.managed &&
    existing.config.backend === "lima" &&
    sameLima

  if (backend === "lima") {
    // The real backend is macOS-only. Unit tests inject the platform together with the probes; production never does.
    if ((options.lima?.platform ?? process.platform) !== "darwin")
      return yield* Effect.fail(
        new Error(
          "The Lima backend runs on macOS only. This host is " +
            (options.lima?.platform ?? process.platform) +
            ". Use --backend wsl on Windows or --backend podman on Linux. No VM was created and the configuration was not changed.",
        ),
      )
    if (!VM.test(limaSettings!.vm))
      return yield* Effect.fail(
        new Error(
          "Refusing --lima-vm: use letters, digits, dot, underscore or hyphen. The configuration was not changed.",
        ),
      )
    if (limaSettings!.vm === "default")
      return yield* Effect.fail(
        new Error(
          'Refusing --lima-vm default: that is the shared Lima instance. Use a dedicated name such as "opencyber-runtime". The configuration was not changed.',
        ),
      )
    if (!managedLima && options.lima?.template === undefined)
      return yield* Effect.fail(
        new Error(
          "The Lima backend requires --lima-template <reviewed template> for a first install or a missing VM. The configuration was not changed.",
        ),
      )
    if (options.lima?.template === undefined && options.lima?.sha256 !== undefined)
      return yield* Effect.fail(
        new Error("--lima-template-sha256 requires --lima-template. The configuration was not changed."),
      )
    if (options.lima?.template !== undefined && options.lima?.sha256 === undefined)
      return yield* Effect.fail(
        new Error(
          "The Lima backend requires --lima-template-sha256 <64 hex characters> with --lima-template. The configuration was not changed.",
        ),
      )
    if (options.lima?.sha256 !== undefined && !SHA256.test(options.lima.sha256))
      return yield* Effect.fail(
        new Error("Refusing --lima-template-sha256: expected 64 hex characters. The configuration was not changed."),
      )
    if ((options.lima?.signature === undefined) !== (options.lima?.certificate === undefined))
      return yield* Effect.fail(
        new Error(
          "A detached template signature requires both --lima-template-signature and --lima-template-certificate. The configuration was not changed.",
        ),
      )
  }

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
    if (!reuseWsl && options.wsl?.adopt !== true && options.wsl?.rootfs === undefined && options.wsl?.rootfsUrl === undefined)
      return yield* Effect.fail(
        new Error(
          "The WSL2 backend requires --wsl-rootfs <tar|tar.gz> or a published rootfs URL for a first install. The configuration was not changed.",
        ),
      )
    if (!reuseWsl && options.wsl?.adopt !== true && options.wsl?.sha256 === undefined)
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

  // A first WSL2 install can fetch the published rootfs instead of asking the operator to download it by hand.
  let downloaded = false
  if (backend === "wsl" && !reuseWsl && options.wsl?.rootfs === undefined && options.wsl?.rootfsUrl !== undefined) {
    const destination = path.join(
      options.directory,
      "wsl",
      "downloads",
      `${settings!.distro}-${options.wsl.sha256!.toLowerCase()}.tar.gz`,
    )
    yield* Effect.tryPromise(() => mkdir(path.dirname(destination), { recursive: true, mode: 0o700 }))
    const present = yield* Effect.promise(() => Bun.file(destination).exists())
    const expected = options.wsl.sha256!.toLowerCase()
    // A previous interrupted download must not make the next run fail its hash check forever.
    if (present && (yield* sha256File(destination)) !== expected) yield* Effect.promise(() => rm(destination, { force: true }))
    if (!present || !(yield* Effect.promise(() => Bun.file(destination).exists()))) {
      options.progress?.({ phase: "download", message: "Downloading the assessment runtime…" })
      yield* (options.wsl.download ?? downloadRootfs)({
        url: options.wsl.rootfsUrl,
        destination,
        onProgress: (received, total) =>
          options.progress?.({
            phase: "download",
            message: "Downloading the assessment runtime…",
            received,
            total,
          }),
      })
      downloaded = true
    }
    options.wsl.rootfs = destination
  }

  // A supplied rootfs or template is verified before any control call or import, including on an update. A reused
  // managed distro or VM may omit it.
  if (backend === "wsl" && options.wsl?.rootfs !== undefined && options.wsl.sha256 !== undefined)
    yield* verifyRootfs(options, verifyBlob)
  if (backend === "lima" && options.lima?.template !== undefined && options.lima.sha256 !== undefined)
    yield* verifyTemplate(options, verifyBlob)

  const remoteProbes =
    backend === "remote" ? (options.remote?.command ?? ForkCyberRuntimeProbe.remote(remoteSettings!)) : undefined
  const command =
    backend === "wsl"
      ? (options.wsl?.command ?? ForkCyberRuntimeProbe.wsl(settings!)).podman
      : backend === "lima"
        ? (options.lima?.command ?? ForkCyberRuntimeProbe.lima(limaSettings!)).podman
        : backend === "remote"
          ? remoteProbes!.podman
          : backend === "podman"
            ? (options.podman ?? ForkCyberRuntimeProbe.podman)
            : (options.docker ?? ForkCyberRuntimeProbe.docker)
  // A configured Podman, WSL2 or remote backend that is missing is a hard error. It never becomes a Docker
  // installation.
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
  if (backend === "remote") {
    const ssh = yield* remoteProbes!.ssh(["-V"]).pipe(Effect.result)
    if (ssh._tag === "Failure" || ssh.success.code !== 0)
      return yield* Effect.fail(
        new Error(
          "The local ssh client is unavailable: " +
            (ssh._tag === "Failure" ? String(ssh.failure) : ssh.success.stderr.toString().trim() || "exit " + ssh.success.code) +
            '. Install OpenSSH and verify StrictHostKeyChecking=yes, then run "opencyber runtime doctor". The configuration was not changed.',
        ),
      )
    const info = yield* command(["info", "--format", "json"]).pipe(Effect.result)
    if (info._tag === "Failure" || info.success.code !== 0)
      return yield* Effect.fail(
        new Error(
          "Remote Podman is unavailable at " +
            remoteSettings!.user +
            "@" +
            remoteSettings!.host +
            ": " +
            (info._tag === "Failure"
              ? String(info.failure)
              : info.success.stderr.toString().trim() || "exit " + info.success.code) +
            '. Fix the SSH trust and remote rootless Podman, then run "opencyber runtime doctor". The configuration was not changed.',
        ),
      )
    const parsed = yield* ForkCyberRuntimePodman.parseInfo(info.success.stdout).pipe(
      Effect.mapError(
        (error) =>
          new Error(
            "Remote Podman returned unreadable info: " +
              error.message +
              ". The configuration was not changed.",
          ),
      ),
    )
    if ((parsed.host.rootless ?? parsed.host.security?.rootless) !== true)
      return yield* Effect.fail(
        new Error(
          "The remote host runs rootful Podman. Configure rootless Podman for " +
            remoteSettings!.user +
            "; the remote backend does not run rootful Podman. The configuration was not changed.",
        ),
      )
  }

  // `limactl shell` does not start a stopped VM. Start the managed VM before the unchanged-image check so a
  // stopped but correct installation is still idempotent; a failure here is reported by the presence block below.
  if (backend === "lima" && managedLima)
    yield* ForkCyberRuntimeLima.start(limaSettings!.vm, limaProbes!.control).pipe(Effect.ignore)

  if (
    existing.status === "ready" &&
    existing.managed &&
    existing.config.backend === backend &&
    existing.digest === digest &&
    existing.reference === options.reference &&
    existing.signature &&
    sameWsl &&
    sameLima &&
    sameRemote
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
      if (parsed._tag === "Success" && parsed.success.Id === existing.config.image) {
        // A setup run may only be changing the network. Keep the image and signature, but write the requested
        // network instead of silently returning the old file.
        const network = options.network ?? existing.config.network
        const networkChanged =
          options.network !== undefined &&
          JSON.stringify(options.network) !== JSON.stringify(existing.config.network)
        const config: ForkCyberRuntimeConfig.Config = {
          format: ForkCyberRuntimeConfig.FORMAT,
          backend,
          ...(settings === undefined ? {} : { wsl: settings }),
          ...(limaSettings === undefined ? {} : { lima: limaSettings }),
          ...(remoteSettings === undefined ? {} : { remote: remoteSettings }),
          image: {
            reference: existing.reference,
            digest,
            id: existing.config.image,
          },
          signature: existing.signature,
          network,
          ...(existing.config.memory_mb === undefined ? {} : { memory_mb: existing.config.memory_mb }),
          ...(existing.config.work_mb === undefined ? {} : { work_mb: existing.config.work_mb }),
          ...(existing.config.cpus === undefined ? {} : { cpus: existing.config.cpus }),
          ...(existing.config.timeout_ms === undefined ? {} : { timeout_ms: existing.config.timeout_ms }),
          ...(existing.config.executable_work === undefined
            ? {}
            : { executable_work: existing.config.executable_work }),
        }
        const path = networkChanged
          ? yield* ForkCyberRuntimeConfig.write(options.directory, config).pipe(
              Effect.mapError(
                (error) =>
                  new Error(
                    "The runtime configuration could not be written: " +
                      error.message +
                      ". The previous configuration was not changed.",
                  ),
              ),
            )
          : existing.path
        return {
          changed: networkChanged,
          path,
          backend,
          ...(settings === undefined ? {} : { wsl: settings }),
          ...(limaSettings === undefined ? {} : { lima: limaSettings }),
          ...(remoteSettings === undefined ? {} : { remote: remoteSettings }),
          reference: existing.reference,
          digest,
          image_id: existing.config.image,
          verified_at: existing.signature.verified_at,
          signature: existing.signature,
          config,
        }
      }
    }
  }

  let imported = false
  let created = false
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
            '. Enable WSL2 (run "wsl --install" in an elevated terminal, then restart), then run "opencyber runtime setup" again. The rootfs was not imported and the configuration was not changed.',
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
    if (present.success && !reuseWsl) {
      const marker = yield* control(ForkCyberRuntimeWsl.markerArgs(settings!.distro)).pipe(Effect.result)
      const value = marker._tag === "Success" && marker.success.code === 0 ? ForkCyberRuntimeWsl.decode(marker.success.stdout).trim() : ""
      if (options.wsl?.adopt !== true || value !== ForkCyberRuntimeWsl.MARKER)
        return yield* Effect.fail(
          new Error(
            "Refusing to import " +
              settings!.distro +
              ": the distro already exists. OpenCyber never overwrites or unregisters an unmanaged distro. Remove it yourself or use a different --wsl-distro. The configuration was not changed.",
          ),
        )
    }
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
      options.progress?.({ phase: "import", message: "Importing the assessment runtime into WSL2…" })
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
      // The imported VHDX no longer needs the downloaded tarball. Keep an operator-supplied file untouched.
      if (downloaded) yield* Effect.promise(() => rm(rootfs, { force: true }))
    }
    const uidResult = yield* control(ForkCyberRuntimeWsl.uidArgs(settings!.distro, settings!.user)).pipe(Effect.result)
    const uid =
      uidResult._tag === "Success" && uidResult.success.code === 0
        ? ForkCyberRuntimeWsl.decode(uidResult.success.stdout).trim()
        : ""
    if (uid !== "1000")
      return yield* Effect.fail(
        new Error(
          "The WSL2 backend requires the requested user " +
            settings!.user +
            " to have UID 1000, because WSL --exec does not start a login session and the runtime binds the user bus at /run/user/1000. The configuration was not changed.",
        ),
      )
    // Wait for systemd, then start and persist the user manager before the Podman proof.
    yield* control(ForkCyberRuntimeWsl.systemdWaitArgs(settings!.distro)).pipe(Effect.ignore)
    const linger = yield* control(ForkCyberRuntimeWsl.lingerArgs(settings!.distro, settings!.user)).pipe(Effect.result)
    if (linger._tag === "Failure" || linger.success.code !== 0)
      return yield* Effect.fail(
        new Error(
          "Could not enable the systemd user session for " +
            settings!.user +
            ": " +
            (linger._tag === "Failure"
              ? String(linger.failure)
              : ForkCyberRuntimeWsl.decode(linger.success.stderr).trim() || "exit " + linger.success.code) +
            ". The configuration was not changed.",
        ),
      )
    const persisted = yield* control(ForkCyberRuntimeWsl.lingerCheckArgs(settings!.distro, settings!.user)).pipe(
      Effect.result,
    )
    const lingerState =
      persisted._tag === "Success" && persisted.success.code === 0
        ? ForkCyberRuntimeWsl.decode(persisted.success.stdout).trim()
        : ""
    if (!lingerState.includes("Linger=yes"))
      return yield* Effect.fail(
        new Error(
          "The systemd user session for " +
            settings!.user +
            " did not report Linger=yes. The imported rootfs needs libpam-systemd and dbus-user-session. The configuration was not changed.",
        ),
      )
  }

  let limaPresent = false
  if (backend === "lima") {
    const control = limaProbes!.control
    const version = yield* control(ForkCyberRuntimeLima.versionArgs()).pipe(Effect.result)
    const list = yield* control(ForkCyberRuntimeLima.listArgs()).pipe(Effect.result)
    const versionOk = version._tag === "Success" && version.success.code === 0
    const listOk = list._tag === "Success" && list.success.code === 0
    if (!versionOk && !listOk)
      return yield* Effect.fail(
        new Error(
          "Lima is unavailable: " +
            (version._tag === "Failure"
              ? String(version.failure)
              : version.success.stderr.toString().trim() || "exit " + version.success.code) +
            '. Install Lima (for example "brew install lima"), then run "opencyber runtime doctor". No VM was created and the configuration was not changed.',
        ),
      )
    if (!listOk)
      return yield* Effect.fail(
        new Error(
          "Could not list Lima instances: " +
            (list._tag === "Failure"
              ? String(list.failure)
              : list.success.stderr.toString().trim() || "exit " + list.success.code) +
            ". No VM was created and the configuration was not changed.",
        ),
      )
    const inventory = yield* ForkCyberRuntimeLima.instances(list.success.stdout).pipe(
      Effect.mapError(
        (error) =>
          new Error(
            error.message + ". No VM was created and the configuration was not changed.",
          ),
      ),
    )
    const found = ForkCyberRuntimeLima.findInstance(inventory, limaSettings!.vm)
    if (found !== undefined && !managedLima)
      return yield* Effect.fail(
        new Error(
          "Refusing to use the existing Lima VM " +
            limaSettings!.vm +
            ": it has no matching managed configuration. OpenCyber never overwrites or deletes an unmanaged VM. Remove it yourself with \"limactl delete --force " +
            limaSettings!.vm +
            '\" or choose a different --lima-vm. The configuration was not changed.',
        ),
      )
    limaPresent = found !== undefined
    if (!limaPresent && (options.lima?.template === undefined || options.lima.sha256 === undefined))
      return yield* Effect.fail(
        new Error(
          "The managed Lima VM " +
            limaSettings!.vm +
            " is missing. Pass --lima-template <reviewed template> and --lima-template-sha256 <64 hex characters> to create it. The configuration was not changed.",
        ),
      )
  }

  const provision = Effect.gen(function* () {
    if (backend === "lima") {
      if (!limaPresent) {
        yield* ForkCyberRuntimeLima.create(
          limaSettings!.vm,
          path.resolve(options.lima!.template!),
          limaProbes!.control,
        )
        created = true
      }
      yield* ForkCyberRuntimeLima.start(limaSettings!.vm, limaProbes!.control)
      const info = yield* command(["info", "--format", "json"]).pipe(Effect.result)
      if (info._tag === "Failure" || info.success.code !== 0)
        return yield* Effect.fail(
          new Error(
            "The Lima VM " +
              limaSettings!.vm +
              " does not run Podman as its default user: " +
              (info._tag === "Failure"
                ? String(info.failure)
                : info.success.stderr.toString().trim() || "exit " + info.success.code) +
              ". The template must install rootless Podman and make it available on the login PATH; OpenCyber does not modify the guest.",
          ),
        )
      const parsed = yield* ForkCyberRuntimePodman.parseInfo(info.success.stdout).pipe(
        Effect.mapError(
          (error) =>
            new Error(
              "Podman in the Lima VM returned unreadable info: " +
                error.message +
                ". The template must contain a working rootless Podman.",
            ),
        ),
      )
      const rootless = parsed.host.rootless ?? parsed.host.security?.rootless
      if (rootless !== true)
        return yield* Effect.fail(
          new Error(
            "The Lima VM runs rootful Podman. The Lima backend requires rootless Podman for the template's default user.",
          ),
        )
    }

    if (backend === "wsl") {
      options.progress?.({ phase: "podman", message: "Checking rootless Podman inside WSL2…" })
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

    const verify =
      options.verify ??
      (backend === "wsl" && wslProbes?.cosign ? ForkCyberRuntimeProbe.wslVerify(wslProbes.cosign) : ForkCyberRuntimeProbe.verify)
    options.progress?.({ phase: "signature", message: "Verifying the signed toolbox image…" })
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
              (backend === "wsl"
                ? ". The managed rootfs must include cosign and the host needs network access; the image was not pulled and the configuration was not changed."
                : ". Install cosign and check network access; the image was not pulled and the configuration was not changed."),
          ),
      ),
    )

    options.progress?.({ phase: "pull", message: "Pulling the signed toolbox image…" })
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

    options.progress?.({ phase: "inspect", message: "Recording the local image ID…" })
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
      ...(limaSettings === undefined ? {} : { lima: limaSettings }),
      ...(remoteSettings === undefined ? {} : { remote: remoteSettings }),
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

    options.progress?.({ phase: "write", message: "Saving the runtime configuration…" })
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
      ...(limaSettings === undefined ? {} : { lima: limaSettings }),
      ...(remoteSettings === undefined ? {} : { remote: remoteSettings }),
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
  if (backend === "lima") {
    // `created` is set inside provision after limactl create succeeds, so the exit is captured before deciding
    // whether this call owns cleanup. A reused managed VM is never deleted.
    const result = yield* provision.pipe(Effect.exit)
    if (result._tag === "Failure") {
      if (!created) return yield* Effect.fail(new Error(Cause.pretty(result.cause)))
      const cleaned = yield* ForkCyberRuntimeLima.remove(limaSettings!.vm, limaProbes!.control).pipe(Effect.exit)
      const note =
        cleaned._tag === "Success"
          ? " The created Lima VM was deleted."
          : " The created Lima VM could not be deleted: " +
            (cleaned._tag === "Failure" ? Cause.pretty(cleaned.cause) : "")
      return yield* Effect.fail(new Error(Cause.pretty(result.cause) + note))
    }
    return result.value
  }
  return yield* provision
})
