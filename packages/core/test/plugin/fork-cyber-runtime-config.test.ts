import { expect } from "bun:test"
import { stat } from "node:fs/promises"
import path from "node:path"
import { Effect } from "effect"
import { ForkCyberEnvironment } from "@opencode/core/fork-cyber/environment"
import { ForkCyberKali } from "@opencode/core/fork-cyber/kali"
import { ForkCyberRuntimeConfig } from "@opencode/core/fork-cyber/runtime-config"
import { ForkCyberRuntimeInstall } from "@opencode/core/fork-cyber/runtime-install"
import { ForkCyberRuntimeProbe } from "@opencode/core/fork-cyber/runtime-probe"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { tmpdirScoped } from "../fixture/tmpdir"
import { it } from "../lib/effect"

const digest = `sha256:${"a".repeat(64)}`
const imageId = `sha256:${"b".repeat(64)}`
const otherImageId = `sha256:${"c".repeat(64)}`
const otherDigest = `sha256:${"d".repeat(64)}`
const reference = `registry.example.test/opencyber/toolbox@${digest}`
const otherReference = `registry.example.test/opencyber/toolbox@${otherDigest}`
const configFile = "opencyber-runtime.jsonc"
const legacyFile = "opencyber-kali.jsonc"

const managed = (overrides: Partial<ForkCyberRuntimeConfig.Config> = {}): ForkCyberRuntimeConfig.Config => ({
  format: ForkCyberRuntimeConfig.FORMAT,
  backend: "docker",
  image: { reference, digest, id: imageId },
  signature: {
    type: "cosign-keyless",
    issuer: ForkCyberRuntimeConfig.DEFAULT_ISSUER,
    identity: ForkCyberRuntimeConfig.DEFAULT_IDENTITY,
    verified_at: "2026-01-01T00:00:00.000Z",
    image_id: imageId,
    digest,
  },
  network: { kind: "none" },
  ...overrides,
})

const write = (file: string, value: unknown) =>
  Effect.promise(() => Bun.write(file, typeof value === "string" ? value : JSON.stringify(value)))

const result = (value: { code?: number; stdout?: string; stderr?: string }) => ({
  code: value.code ?? 0,
  stdout: Buffer.from(value.stdout ?? ""),
  stderr: Buffer.from(value.stderr ?? ""),
})

type DockerScript = {
  daemon?: { code?: number; stderr?: string }
  pull?: { code?: number; stderr?: string }
  inspect?: (args: readonly string[]) => { code?: number; stdout?: string; stderr?: string } | undefined
  network?: { code?: number; name?: string }
}

function dockerProbe(script: DockerScript = {}) {
  const calls: string[][] = []
  const docker: ForkCyberRuntimeProbe.Docker = (args) =>
    Effect.sync(() => {
      calls.push([...args])
      if (args[0] === "info") return result(script.daemon ?? {})
      if (args[0] === "pull") return result(script.pull ?? {})
      if (args[0] === "network")
        return result({ code: script.network?.code, stdout: script.network?.name ?? String(args.at(-1)) })
      if (args[0] === "image" && args[1] === "inspect") {
        const custom = script.inspect?.(args)
        if (custom) return result(custom)
        return result({
          stdout: JSON.stringify([{ Id: imageId, RepoDigests: [reference] }]),
        })
      }
      return result({ code: 1, stderr: "unexpected Docker call" })
    })
  return { calls, docker }
}

function verifyProbe(failure?: Error) {
  const calls: ForkCyberRuntimeProbe.VerifyInput[] = []
  const verify: ForkCyberRuntimeProbe.Verify = (input) =>
    Effect.suspend(() => {
      calls.push(input)
      return failure ? Effect.fail(failure) : Effect.void
    })
  return { calls, verify }
}

async function read(file: string) {
  return Bun.file(file).text()
}

it.live("loads a managed config and keeps the local image id, verified digest and source in the effective config", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    yield* write(path.join(tmp.path, configFile), managed())
    const loaded = yield* ForkCyberRuntimeConfig.load(tmp.path)
    expect(loaded).toMatchObject({
      status: "ready",
      source: "managed",
      managed: true,
      legacy: false,
      digest,
      reference,
    })
    if (loaded.status !== "ready") return
    expect(loaded.config).toMatchObject({
      image: imageId,
      digest,
      source: reference,
      network: { kind: "none" },
    })
    expect(loaded.signature).toMatchObject({ type: "cosign-keyless", image_id: imageId, digest })
    expect(ForkCyberRuntimeConfig.effective(managed())).toMatchObject({
      image: imageId,
      digest,
      source: reference,
    })
  }),
)

it.live("the per-engagement network is on demand on Docker and refused for other managed backends", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    yield* write(path.join(tmp.path, configFile), managed({ network: { kind: "engagement" } }))
    const loaded = yield* ForkCyberRuntimeConfig.load(tmp.path)
    expect(loaded).toMatchObject({ status: "ready", source: "managed" })
    if (loaded.status !== "ready") return
    expect(loaded.config.network).toEqual({ kind: "engagement" })

    const docker = dockerProbe()
    const report = yield* ForkCyberRuntimeConfig.status(tmp.path, {
      docker: docker.docker,
      verify: verifyProbe().verify,
    })
    expect(report).toMatchObject({
      ok: true,
      ready: true,
      network: { status: "on_demand", kind: "engagement", name: null, error: null },
    })
    expect(docker.calls.some((call) => call[0] === "network")).toBe(false)

    yield* write(
      path.join(tmp.path, configFile),
      managed({ backend: "podman", network: { kind: "engagement" } }),
    )
    const invalid = yield* ForkCyberRuntimeConfig.load(tmp.path)
    expect(invalid.status).toBe("invalid_schema")
    if (invalid.status === "invalid_schema")
      expect(invalid.errors).toContainEqual({
        field: "network",
        reason:
          'The per-engagement network is only valid with backend "docker" until the Podman, WSL2, Lima and remote scoped paths are proven',
      })

    const calls: string[] = []
    const podman: ForkCyberRuntimeProbe.Docker = (args) =>
      Effect.sync(() => {
        calls.push(args[0] ?? "")
        return result({})
      })
    const verify = verifyProbe()
    const error = yield* ForkCyberRuntimeInstall.install({
      directory: tmp.path,
      reference,
      backend: "podman",
      network: { kind: "engagement" },
      podman,
      verify: verify.verify,
    }).pipe(Effect.flip)
    expect(error.message).toContain("requires --backend docker")
    expect(calls).toEqual([])
    expect(verify.calls).toEqual([])
  }),
)

it.live("a legacy opencyber-kali.jsonc still runs as an unmanaged Docker configuration", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    yield* write(path.join(tmp.path, legacyFile), { image: imageId, network: { kind: "none" } })
    const loaded = yield* ForkCyberRuntimeConfig.load(tmp.path)
    expect(loaded).toMatchObject({ status: "ready", source: "legacy", managed: false, legacy: true, digest: null })
    if (loaded.status !== "ready") return
    expect(loaded.config.image).toBe(imageId)
    expect(loaded.config.digest).toBeUndefined()
    expect(loaded.config.source).toBeUndefined()
    expect(loaded.signature).toBeNull()
  }),
)

it.live("invalid JSON, invalid schema and a tag-only reference report the path and fields", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    const file = path.join(tmp.path, configFile)
    yield* write(file, "{")
    const malformed = yield* ForkCyberRuntimeConfig.load(tmp.path)
    expect(malformed).toMatchObject({ status: "invalid_jsonc", path: file })
    if (malformed.status === "invalid_jsonc")
      expect(malformed.errors[0]?.offset ?? -1).toBeGreaterThanOrEqual(0)

    yield* write(file, { format: ForkCyberRuntimeConfig.FORMAT })
    const invalid = yield* ForkCyberRuntimeConfig.load(tmp.path)
    expect(invalid.status).toBe("invalid_schema")
    if (invalid.status === "invalid_schema")
      expect(invalid.errors.some((error) => error.reason === "MissingKey")).toBe(true)

    const tagged = managed({ image: { ...managed().image, reference: "registry.example.test/team/app:latest" } })
    yield* write(file, tagged)
    const tagOnly = yield* ForkCyberRuntimeConfig.load(tmp.path)
    expect(tagOnly.status).toBe("invalid_schema")
    if (tagOnly.status === "invalid_schema") {
      expect(tagOnly.errors).toContainEqual({
        field: "image.reference",
        reason: "Expected a registry host, repository and sha256 digest, without a tag",
      })
    }

    const wrongSignature = managed({
      signature: { ...managed().signature, digest: otherDigest },
    })
    yield* write(file, wrongSignature)
    const mismatch = yield* ForkCyberRuntimeConfig.load(tmp.path)
    expect(mismatch.status).toBe("invalid_schema")
    if (mismatch.status === "invalid_schema")
      expect(mismatch.errors).toContainEqual({ field: "signature.digest", reason: "Must equal image.digest" })

    const wrongReference = managed({ image: { ...managed().image, reference: otherReference } })
    yield* write(file, wrongReference)
    const referenceMismatch = yield* ForkCyberRuntimeConfig.load(tmp.path)
    expect(referenceMismatch.status).toBe("invalid_schema")
    if (referenceMismatch.status === "invalid_schema")
      expect(referenceMismatch.errors).toContainEqual({
        field: "image.reference",
        reason: "The reference digest must equal image.digest",
      })

    const wrongId = managed({
      signature: { ...managed().signature, image_id: otherImageId },
    })
    yield* write(file, wrongId)
    const idMismatch = yield* ForkCyberRuntimeConfig.load(tmp.path)
    expect(idMismatch.status).toBe("invalid_schema")
    if (idMismatch.status === "invalid_schema")
      expect(idMismatch.errors).toContainEqual({ field: "signature.image_id", reason: "Must equal image.id" })

    const wrongIdentity = managed({
      signature: { ...managed().signature, identity: "https://github.com/other/repo/.github/workflows/sign.yml@refs/heads/main" },
    })
    yield* write(file, wrongIdentity)
    const identityMismatch = yield* ForkCyberRuntimeConfig.load(tmp.path)
    expect(identityMismatch.status).toBe("invalid_schema")
    if (identityMismatch.status === "invalid_schema")
      expect(identityMismatch.errors).toContainEqual({
        field: "signature.identity",
        reason: "Must equal the OpenCyber workflow identity",
      })
  }),
)

it.live("installer verifies first, pulls by digest, records the image id and writes a private config", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    const docker = dockerProbe()
    const verify = verifyProbe()
    const installed = yield* ForkCyberRuntimeInstall.install({
      directory: tmp.path,
      reference,
      docker: docker.docker,
      verify: verify.verify,
    })
    expect(installed).toMatchObject({
      changed: true,
      reference,
      digest,
      image_id: imageId,
      signature: { type: "cosign-keyless", issuer: ForkCyberRuntimeConfig.DEFAULT_ISSUER },
    })
    expect(verify.calls).toEqual([
      {
        reference,
        digest,
        issuer: ForkCyberRuntimeConfig.DEFAULT_ISSUER,
        identity: ForkCyberRuntimeConfig.DEFAULT_IDENTITY,
      },
    ])
    expect(docker.calls.map((call) => call[0])).toEqual(["pull", "image"])
    const file = path.join(tmp.path, configFile)
    const text = yield* Effect.promise(() => read(file))
    expect(JSON.parse(text)).toMatchObject({
      format: ForkCyberRuntimeConfig.FORMAT,
      backend: "docker",
      image: { reference, digest, id: imageId },
      signature: { type: "cosign-keyless", image_id: imageId, digest, verified_at: installed.verified_at },
    })
    if (process.platform !== "win32") {
      const mode = (yield* Effect.promise(() => stat(file))).mode & 0o777
      expect(mode).toBe(0o600)
    }
    const loaded = yield* ForkCyberRuntimeConfig.load(tmp.path)
    expect(loaded).toMatchObject({ status: "ready", source: "managed", digest, reference })
  }),
)

it.live("installer is idempotent for the same reference and present image without rewriting or verifying again", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    const file = path.join(tmp.path, configFile)
    yield* write(file, managed())
    const before = yield* Effect.promise(() => read(file))
    const docker = dockerProbe()
    const verify = verifyProbe()
    const installed = yield* ForkCyberRuntimeInstall.install({
      directory: tmp.path,
      reference,
      docker: docker.docker,
      verify: verify.verify,
    })
    expect(installed.changed).toBe(false)
    expect(installed.verified_at).toBe("2026-01-01T00:00:00.000Z")
    expect(verify.calls).toEqual([])
    expect(docker.calls).toEqual([["image", "inspect", imageId]])
    expect(yield* Effect.promise(() => read(file))).toBe(before)
  }),
)

it.live("installer refuses tags and unpinned references before any executor call", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    const calls: string[] = []
    const docker: ForkCyberRuntimeProbe.Docker = () =>
      Effect.sync(() => {
        calls.push("docker")
        return result({})
      })
    const verify: ForkCyberRuntimeProbe.Verify = () =>
      Effect.sync(() => {
        calls.push("verify")
      })
    for (const invalid of [
      "registry.example.test/team/app:1.2",
      "registry.example.test/team/app",
      "team/app@sha256:" + "a".repeat(64),
    ]) {
      const error = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference: invalid,
        docker,
        verify,
      }).pipe(Effect.flip)
      expect(error.message).toContain("Refusing")
    }
    expect(calls).toEqual([])
    expect(yield* Effect.promise(() => Bun.file(path.join(tmp.path, configFile)).exists())).toBe(false)
  }),
)

it.live("installer aborts before pull when cosign is missing or the signature fails", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    const legacy = path.join(tmp.path, legacyFile)
    const previous = JSON.stringify({ image: imageId, network: { kind: "none" } })
    yield* write(legacy, previous)
    for (const failure of [
      new Error("cosign is unavailable; install cosign and retry"),
      new Error("cosign verify exited 1: no matching signatures"),
    ]) {
      const docker = dockerProbe()
      const verify = verifyProbe(failure)
      const error = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference,
        docker: docker.docker,
        verify: verify.verify,
      }).pipe(Effect.flip)
      expect(error.message).toContain("Signature verification failed")
      expect(error.message).toContain(failure.message)
      expect(docker.calls).toEqual([])
      expect(yield* Effect.promise(() => Bun.file(path.join(tmp.path, configFile)).exists())).toBe(false)
      expect(yield* Effect.promise(() => read(legacy))).toBe(previous)
    }
  }),
)

it.live("installer failure never writes or changes the previous legacy config", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    const legacy = path.join(tmp.path, legacyFile)
    const previous = JSON.stringify({ image: imageId, network: { kind: "none" } })
    yield* write(legacy, previous)
    const failingPull = dockerProbe({ pull: { code: 1, stderr: "registry denied" } })
    const verify = verifyProbe()
    const pullError = yield* ForkCyberRuntimeInstall.install({
      directory: tmp.path,
      reference,
      docker: failingPull.docker,
      verify: verify.verify,
    }).pipe(Effect.flip)
    expect(pullError.message).toContain("could not pull")
    expect(yield* Effect.promise(() => read(legacy))).toBe(previous)
    expect(yield* Effect.promise(() => Bun.file(path.join(tmp.path, configFile)).exists())).toBe(false)

    const wrongDigest = dockerProbe({
      inspect: () => ({ stdout: JSON.stringify([{ Id: imageId, RepoDigests: [otherReference] }]) }),
    })
    const digestError = yield* ForkCyberRuntimeInstall.install({
      directory: tmp.path,
      reference,
      docker: wrongDigest.docker,
      verify: verify.verify,
    }).pipe(Effect.flip)
    expect(digestError.message).toContain("did not record")
    expect(yield* Effect.promise(() => Bun.file(path.join(tmp.path, configFile)).exists())).toBe(false)
  }),
)

it.live("status and doctor report a ready managed runtime with verified signature and matching digest", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    yield* write(path.join(tmp.path, configFile), managed())
    const docker = dockerProbe()
    const verify = verifyProbe()
    for (const command of [ForkCyberRuntimeConfig.status, ForkCyberRuntimeConfig.doctor]) {
      const report = yield* command(tmp.path, { docker: docker.docker, verify: verify.verify })
      expect(report).toMatchObject({
        ok: true,
        ready: true,
        checked: true,
        source: "managed",
        docker: { status: "available" },
        image: { status: "available" },
        signature: { status: "verified" },
        digest: { status: "match" },
        network: { status: "none" },
        runtime: { checked: true, daemon: "available", image: "available", signature: "verified" },
      })
    }
    expect(verify.calls).toHaveLength(2)
    expect(verify.calls[0]).toMatchObject({ reference, digest, issuer: ForkCyberRuntimeConfig.DEFAULT_ISSUER })
  }),
)

it.live("status explains a missing daemon, missing image, failed signature and missing scoped network", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    yield* write(path.join(tmp.path, configFile), managed())

    const noDaemon = dockerProbe({ daemon: { code: 1, stderr: "daemon down" } })
    const daemonReport = yield* ForkCyberRuntimeConfig.status(tmp.path, {
      docker: noDaemon.docker,
      verify: verifyProbe().verify,
    })
    expect(daemonReport).toMatchObject({
      ok: false,
      ready: false,
      docker: { status: "unavailable" },
      image: { status: "not_checked" },
      signature: { status: "verified" },
    })
    expect(daemonReport.repair.join(" ")).toContain("Docker")

    const noImage = dockerProbe({ inspect: () => ({ code: 1, stderr: "no such image" }) })
    const imageReport = yield* ForkCyberRuntimeConfig.status(tmp.path, {
      docker: noImage.docker,
      verify: verifyProbe().verify,
    })
    expect(imageReport).toMatchObject({ ok: false, ready: false, image: { status: "missing" } })
    expect(imageReport.repair.join(" ")).toContain("not present")

    const failed = verifyProbe(new Error("certificate identity mismatch"))
    const signatureReport = yield* ForkCyberRuntimeConfig.status(tmp.path, {
      docker: dockerProbe().docker,
      verify: failed.verify,
    })
    expect(signatureReport).toMatchObject({ ok: false, signature: { status: "failed" } })
    expect(signatureReport.repair.join(" ")).toContain("Signature verification failed")

    yield* write(path.join(tmp.path, configFile), managed({ network: { kind: "scoped", name: "audit-lab" } }))
    const noNetwork = dockerProbe({ network: { code: 1 } })
    const networkReport = yield* ForkCyberRuntimeConfig.status(tmp.path, {
      docker: noNetwork.docker,
      verify: verifyProbe().verify,
    })
    expect(networkReport).toMatchObject({ ok: false, ready: false, network: { status: "missing", name: "audit-lab" } })
    expect(networkReport.repair.join(" ")).toContain("audit-lab")
  }),
)

it.live("a legacy config is a warning that still runs, and no signature check is attempted", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    yield* write(path.join(tmp.path, legacyFile), { image: imageId, network: { kind: "none" } })
    const verify = verifyProbe()
    const report = yield* ForkCyberRuntimeConfig.status(tmp.path, {
      docker: dockerProbe().docker,
      verify: verify.verify,
    })
    expect(report).toMatchObject({
      ok: true,
      ready: true,
      source: "legacy",
      signature: { status: "missing" },
      digest: { status: "unrecorded" },
      network: { status: "none" },
    })
    expect(report.warnings.join(" ")).toContain("unmanaged")
    expect(verify.calls).toEqual([])
  }),
)

it.live("without probes the signature is recorded but not verified, so readiness is not claimed", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    yield* write(path.join(tmp.path, configFile), managed())
    const report = yield* ForkCyberRuntimeConfig.status(tmp.path)
    expect(report).toMatchObject({
      ok: true,
      ready: false,
      checked: false,
      signature: { status: "recorded" },
      docker: { status: "not_checked" },
      image: { status: "not_checked" },
    })
    expect(report.warnings.join(" ")).toContain("did not re-verify")
  }),
)

it.live("environment doctor reports managed or legacy state without probing when runtime is false", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    yield* write(path.join(tmp.path, configFile), managed())
    const managedReport = yield* ForkCyberEnvironment.doctor(tmp.path)
    expect(managedReport.kali).toMatchObject({
      status: "ready",
      source: "managed",
      managed: true,
      legacy: false,
      digest,
      signature: { type: "cosign-keyless", digest, image_id: imageId },
      runtime: { checked: false },
    })
    expect(managedReport.local_effects).toEqual([])

    const legacy = {
      image: imageId,
      network: { kind: "none" },
    }
    yield* Effect.promise(() => Bun.file(path.join(tmp.path, configFile)).delete())
    yield* write(path.join(tmp.path, legacyFile), legacy)
    const legacyReport = yield* ForkCyberEnvironment.doctor(tmp.path)
    expect(legacyReport.kali).toMatchObject({
      status: "ready",
      source: "legacy",
      managed: false,
      legacy: true,
      digest: null,
      signature: null,
      runtime: { checked: false },
    })
    expect(legacyReport.kali.warnings.join(" ")).toContain("unmanaged")
  }),
)

it.live("the fake backend records the managed digest and source in execution provenance", () =>
  Effect.scoped(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      yield* write(path.join(tmp.path, configFile), managed())
      const loaded = yield* ForkCyberRuntimeConfig.load(tmp.path)
      expect(loaded.status).toBe("ready")
      if (loaded.status !== "ready") return
      const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
      const runtime = ForkCyberKali.manager(store, tmp.path, loaded.config, { backend: "fake" })
      const assessment = {
        owner: "runtime-provenance",
        session: "runtime-session",
        agent: "build",
        manifest: {
          engagement: "runtime-lab",
          authorized_by: "operator",
          authorization_ref: "offline-fixture",
          scope: { domains: [], cidrs: [], excluded: [] },
          rules_of_engagement: { no_dos: true, max_rps: 1, window: "test", contact: "operator" },
        },
      }
      yield* runtime.ensure()
      const job = yield* runtime.run(assessment, { argv: ["true"] })
      expect(job.exit_code).toBe(0)
      const page = yield* store.executionsPage(assessment.owner, { detail: true })
      const provenance = JSON.parse(page.items[0]!.provenance ?? "null")
      expect(provenance).toMatchObject({
        image: imageId,
        image_digest: digest,
        image_source: reference,
      })
    }),
  ),
)
