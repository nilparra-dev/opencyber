import { expect, test } from "bun:test"
import { createHash } from "node:crypto"
import { createReadStream } from "node:fs"
import { mkdir, rm } from "node:fs/promises"
import path from "node:path"
import { Deferred, Effect, Exit, Fiber, Schema, Scope } from "effect"
import { ForkCyberKali } from "@opencode/core/fork-cyber/kali"
import { ForkCyberRuntimeConfig } from "@opencode/core/fork-cyber/runtime-config"
import { ForkCyberRuntimeEngine } from "@opencode/core/fork-cyber/runtime/engine"
import { ForkCyberRuntimeInstall } from "@opencode/core/fork-cyber/runtime-install"
import { ForkCyberRuntimePodman } from "@opencode/core/fork-cyber/runtime/podman"
import { ForkCyberRuntimeProbe } from "@opencode/core/fork-cyber/runtime-probe"
import { ForkCyberRuntimeWsl } from "@opencode/core/fork-cyber/runtime/wsl"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { tmpdirScoped } from "../fixture/tmpdir"

const digest = "sha256:" + "a".repeat(64)
const imageId = "sha256:" + "b".repeat(64)
const bareImageId = "b".repeat(64)
const reference = "registry.example.test/opencyber/toolbox@" + digest
const distro = "opencyber-runtime"
const user = "opencyber"

const managed = (overrides: Partial<ForkCyberRuntimeConfig.Config> = {}): ForkCyberRuntimeConfig.Config => ({
  format: ForkCyberRuntimeConfig.FORMAT,
  backend: "wsl",
  wsl: { distro, user },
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

const assessment = {
  owner: "wsl-owner",
  session: "wsl-session",
  agent: "build",
  manifest: {
    engagement: "wsl-lab",
    authorized_by: "operator",
    authorization_ref: "offline-fixture",
    scope: { domains: [], cidrs: [], excluded: [] },
    rules_of_engagement: {
      no_dos: true,
      max_rps: 1,
      window: "test",
      contact: "operator",
      network: {
        connections_per_second: 100,
        packets_per_second: 10000,
        bytes_per_job: 1024 * 1024,
        bytes_total: 10 * 1024 * 1024,
        duration_ms: 60000,
      },
    },
  },
}

const write = (file: string, value: unknown) =>
  Effect.promise(() => Bun.write(file, typeof value === "string" ? value : JSON.stringify(value)))
const read = (file: string) => Effect.promise(() => Bun.file(file).text())
const result = (value: { code?: number; stdout?: string | Buffer; stderr?: string }) => ({
  code: value.code ?? 0,
  stdout: typeof value.stdout === "string" ? Buffer.from(value.stdout) : (value.stdout ?? Buffer.alloc(0)),
  stderr: Buffer.from(value.stderr ?? ""),
})
const utf16 = (text: string) => Buffer.from(text, "utf16le")
const scopedRun = <A, E>(effect: Effect.Effect<A, E, Scope.Scope>) =>
  Effect.runPromise(Effect.scoped(effect))

const podmanInfo = (host: Record<string, unknown> = {}) =>
  JSON.stringify({
    host: {
      security: { rootless: true, seccompEnabled: true },
      serviceIsRemote: false,
      cgroupVersion: "v2",
      cgroupManager: "systemd",
      cgroupControllers: ["cpu", "memory", "pids", "io"],
      idMappings: {
        uidmap: [{ container_id: 0, host_id: 1000, size: 65536 }],
        gidmap: [{ container_id: 0, host_id: 1000, size: 65536 }],
      },
      networkBackend: "netavark",
      networkBackendInfo: { backend: "netavark", dns: { package: "aardvark-dns", version: "1.12.0" } },
      rootlessNetworkCmd: "pasta",
      seccompProfilePath: "/usr/share/containers/seccomp.json",
      logDriver: "journald",
      ...host,
    },
  })

type Script = {
  version?: { code?: number; stdout?: string | Buffer; stderr?: string }
  status?: { code?: number; stdout?: string | Buffer; stderr?: string }
  distro?: { code?: number; stderr?: string }
  user?: { code?: number; stderr?: string }
  info?: { code?: number; stdout?: string; stderr?: string }
  unshare?: { code?: number; stderr?: string }
  image?: { code?: number; stdout?: string; stderr?: string }
  pull?: { code?: number; stderr?: string }
  run?: { code?: number; stdout?: string; stderr?: string }
  import?: { code?: number; stderr?: string }
  marker?: { code?: number; stdout?: string; stderr?: string }
  uid?: { code?: number; stdout?: string; stderr?: string }
  linger?: { code?: number; stdout?: string; stderr?: string }
  terminate?: { code?: number; stderr?: string }
  unregister?: { code?: number; stderr?: string }
}

function wslProbe(script: Script = {}) {
  const calls = { podman: [] as string[][], control: [] as string[][] }
  const podman: ForkCyberRuntimeProbe.Docker = (args) =>
    Effect.sync(() => {
      calls.podman.push([...args])
      if (args[0] === "info") return result(script.info ?? { stdout: podmanInfo() })
      if (args[0] === "unshare") return result(script.unshare ?? {})
      if (args[0] === "pull") return result(script.pull ?? {})
      if (args[0] === "run") return result(script.run ?? { stdout: "0\n" })
      if (args[0] === "image" && args[1] === "inspect")
        return result(script.image ?? { stdout: JSON.stringify([{ Id: bareImageId, RepoDigests: [reference] }]) })
      return result({ code: 1, stderr: "unexpected Podman call" })
    })
  const control: ForkCyberRuntimeProbe.Docker = (args) =>
    Effect.sync(() => {
      calls.control.push([...args])
      if (args[0] === "--version")
        return result(script.version ?? { stdout: utf16("WSL version: 2.7.14.0\r\n") })
      if (args[0] === "--status") return result(script.status ?? { code: 1 })
      if (args[0] === "--import") return result(script.import ?? {})
      if (args[0] === "--terminate") return result(script.terminate ?? {})
      if (args[0] === "--unregister") return result(script.unregister ?? {})
      if (args.includes("/etc/opencyber-runtime"))
        return result(script.marker ?? { stdout: ForkCyberRuntimeWsl.MARKER + "\n" })
      if (args.includes("id") && args.includes("-u")) return result(script.uid ?? { stdout: "1000\n" })
      if (args.includes("is-system-running")) return result({})
      if (args.includes("enable-linger")) return result(script.linger ?? {})
      if (args.includes("show-user")) return result(script.linger ?? { stdout: "Linger=yes\n" })
      if (args[0] === "-d") return result(args.includes("-u") ? (script.user ?? {}) : (script.distro ?? {}))
      return result({ code: 1, stderr: "unexpected WSL control call" })
    })
  return { calls, probes: { podman, control } }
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

function verifyBlobProbe(failure?: Error) {
  const calls: ForkCyberRuntimeProbe.VerifyBlobInput[] = []
  const verifyBlob: ForkCyberRuntimeProbe.VerifyBlob = (input) =>
    Effect.suspend(() => {
      calls.push(input)
      return failure ? Effect.fail(failure) : Effect.void
    })
  return { calls, verifyBlob }
}

const check = (report: ForkCyberRuntimeConfig.Report, name: string) =>
  report.podman.checks.find((item) => item.name === name)

test("the public manager selects WSL2 from the managed configuration and uses the injected probes", () =>
  scopedRun(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        yield* write(path.join(tmp.path, "opencyber-runtime.jsonc"), managed())
        const loaded = yield* ForkCyberRuntimeConfig.load(tmp.path)
        expect(loaded.status).toBe("ready")
        if (loaded.status !== "ready") return
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
        const probe = wslProbe()
        const runtime = ForkCyberKali.manager(store, tmp.path, loaded.config, {
          wsl: { command: probe.probes.podman, control: probe.probes.control },
        })
        expect(runtime.backend).toBe("wsl")
        expect(yield* runtime.ensure()).toMatchObject({ backend: "wsl", engine: "podman", ready: true })
        yield* runtime.shutdown()
        expect(probe.calls.control).toContainEqual(["--terminate", distro])
      }),
    ),
  ))

test("the WSL2 prefix is one fixed argv with no shell, and wsl.exe output decodes", () => {
  expect(ForkCyberRuntimeWsl.podmanArgs(distro, user, ["exec", "-i", "env", "true"])).toEqual([
    "-d",
    distro,
    "-u",
    user,
    "--exec",
    "env",
    "XDG_RUNTIME_DIR=/run/user/1000",
    "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
    "podman",
    "exec",
    "-i",
    "env",
    "true",
  ])
  expect(ForkCyberRuntimeWsl.importArgs(distro, "C:\\runtime", "C:\\rootfs.tar")).toEqual([
    "--import",
    distro,
    "C:\\runtime",
    "C:\\rootfs.tar",
    "--version",
    "2",
  ])
  expect(ForkCyberRuntimeWsl.cosignArgs(distro, user, ["verify", "--certificate-identity", "id", "ref"])).toEqual([
    "-d",
    distro,
    "-u",
    user,
    "--exec",
    "cosign",
    "verify",
    "--certificate-identity",
    "id",
    "ref",
  ])
  expect(ForkCyberRuntimeWsl.markerArgs(distro)).toEqual([
    "-d",
    distro,
    "--exec",
    "cat",
    "/etc/opencyber-runtime",
  ])
  expect(ForkCyberRuntimeWsl.lingerArgs(distro, user)).toEqual([
    "-d",
    distro,
    "-u",
    "root",
    "--exec",
    "loginctl",
    "enable-linger",
    user,
  ])
  expect(ForkCyberRuntimeWsl.terminateArgs(distro)).toEqual(["--terminate", distro])
  expect(ForkCyberRuntimeWsl.unregisterArgs(distro)).toEqual(["--unregister", distro])
  expect(ForkCyberRuntimeWsl.presenceArgs(distro)).toEqual(["-d", distro, "--exec", "true"])
  expect(ForkCyberRuntimeWsl.userArgs(distro, user)).toEqual(["-d", distro, "-u", user, "--exec", "true"])
  expect(ForkCyberRuntimeWsl.decode(Buffer.from("plain utf8"))).toBe("plain utf8")
  expect(ForkCyberRuntimeWsl.decode(utf16("WSL version"))).toBe("WSL version")
  expect(ForkCyberRuntimeWsl.version(utf16("Versión de WSL: 2.7.14.0\r\n"))).toBe("2.7.14.0")
})

test("a managed WSL2 config defaults the distro and user and rejects unsafe settings", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      const file = path.join(tmp.path, "opencyber-runtime.jsonc")
      yield* write(file, managed({ wsl: undefined }))
      const defaults = yield* ForkCyberRuntimeConfig.load(tmp.path)
      expect(defaults).toMatchObject({ status: "ready", source: "managed" })
      if (defaults.status !== "ready") return
      expect(defaults.config.backend).toBe("wsl")
      expect(defaults.config.wsl).toEqual({ distro, user })
      expect(ForkCyberRuntimeConfig.effective(managed({ wsl: undefined })).wsl).toEqual({ distro, user })

      yield* write(file, managed({ wsl: { distro: "lab-runtime", user: "audit" } }))
      const explicit = yield* ForkCyberRuntimeConfig.load(tmp.path)
      expect(explicit).toMatchObject({ status: "ready" })
      if (explicit.status !== "ready") return
      expect(explicit.config.wsl).toEqual({ distro: "lab-runtime", user: "audit" })

      const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
      expect(ForkCyberKali.manager(store, tmp.path, explicit.config).backend).toBe("wsl")

      yield* write(file, managed({ wsl: { distro: "-bad", user } }))
      const invalidDistro = yield* ForkCyberRuntimeConfig.load(tmp.path)
      expect(invalidDistro.status).toBe("invalid_schema")

      yield* write(file, managed({ wsl: { distro, user: "root" } }))
      const invalidUser = yield* ForkCyberRuntimeConfig.load(tmp.path)
      expect(invalidUser.status).toBe("invalid_schema")
      if (invalidUser.status === "invalid_schema")
        expect(invalidUser.errors).toContainEqual({
          field: "wsl.user",
          reason: "Must be a non-root user; the WSL2 backend runs rootless Podman",
        })

      yield* write(file, managed({ backend: "docker", wsl: { distro, user } }))
      const misplaced = yield* ForkCyberRuntimeConfig.load(tmp.path)
      expect(misplaced.status).toBe("invalid_schema")
      if (misplaced.status === "invalid_schema")
        expect(misplaced.errors).toContainEqual({ field: "wsl", reason: 'Is only valid with backend "wsl"' })
    }),
  ))

test("status and doctor report WSL2, distro, user, rootless readiness and the signed image", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      yield* write(path.join(tmp.path, "opencyber-runtime.jsonc"), managed())
      const probe = wslProbe()
      const verify = verifyProbe()
      const status = yield* ForkCyberRuntimeConfig.status(tmp.path, { wsl: probe.probes, verify: verify.verify })
      expect(status).toMatchObject({
        ok: true,
        ready: true,
        source: "managed",
        backend: "wsl",
        engine: { name: "podman", cli: "wsl.exe", status: "available" },
        wsl: {
          status: "available",
          available: true,
          version: "2.7.14.0",
          distro,
          user,
          present: true,
          user_present: true,
        },
        image: { status: "available" },
        digest: { status: "match" },
        signature: { status: "verified" },
        network: { status: "none" },
        runtime: { backend: "wsl", engine: "podman", rootless: true, checked: true },
      })
      expect(check(status, "wsl")?.status).toBe("pass")
      expect(check(status, "wsl-distro")?.status).toBe("pass")
      expect(check(status, "wsl-user")?.status).toBe("pass")
      expect(check(status, "rootless")?.status).toBe("pass")
      expect(status.local_effects).toContain(
        "starts the managed WSL2 distro for read-only Podman inspection (no container)",
      )
      expect(probe.calls.podman.some((args) => args[0] === "run")).toBe(false)
      expect(probe.calls.control).toEqual(
        expect.arrayContaining([
          ["--version"],
          ["-d", distro, "--exec", "true"],
          ["-d", distro, "-u", user, "--exec", "true"],
        ]),
      )
      expect(probe.calls.podman).toEqual(
        expect.arrayContaining([
          ["info", "--format", "json"],
          ["unshare", "--", "true"],
          ["image", "inspect", bareImageId],
        ]),
      )

      const doctorProbe = wslProbe()
      const doctor = yield* ForkCyberRuntimeConfig.doctor(tmp.path, {
        wsl: doctorProbe.probes,
        verify: verifyProbe().verify,
      })
      expect(doctor.ready).toBe(true)
      expect(check(doctor, "capability")?.status).toBe("pass")
      expect(doctor.local_effects).toContain(
        "disposable WSL2 Podman capability probe (one short-lived container, no network)",
      )
      expect(doctorProbe.calls.podman.some((args) => args[0] === "run")).toBe(true)
    }),
  ))

test("a machine without WSL2 is unavailable and never runs Podman", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      yield* write(path.join(tmp.path, "opencyber-runtime.jsonc"), managed())
      const probe = wslProbe({
        version: { code: 1, stderr: "WSL is not installed" },
        status: { code: 1, stderr: "WSL is not installed" },
        distro: { code: 1, stderr: "no such distro" },
        user: { code: 1, stderr: "no such distro" },
      })
      const report = yield* ForkCyberRuntimeConfig.status(tmp.path, {
        wsl: probe.probes,
        verify: verifyProbe().verify,
      })
      expect(report).toMatchObject({
        ok: false,
        ready: false,
        backend: "wsl",
        engine: { name: "podman", cli: "wsl.exe", status: "unavailable" },
        wsl: { status: "unavailable", available: false, present: false, user_present: false },
        image: { status: "not_checked" },
      })
      expect(report.repair.join(" ")).toContain("Enable WSL2")
      expect(probe.calls.podman).toEqual([])
    }),
  ))

test("a missing distro and a missing user are reported separately", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      yield* write(path.join(tmp.path, "opencyber-runtime.jsonc"), managed())

      const noDistro = wslProbe({ distro: { code: 1 }, user: { code: 1 } })
      const absent = yield* ForkCyberRuntimeConfig.status(tmp.path, {
        wsl: noDistro.probes,
        verify: verifyProbe().verify,
      })
      expect(absent.wsl.error).toContain("is not present")
      expect(check(absent, "wsl-distro")?.status).toBe("fail")
      expect(noDistro.calls.podman).toEqual([])

      const noUser = wslProbe({ user: { code: 1, stderr: "user not found" } })
      const missingUser = yield* ForkCyberRuntimeConfig.status(tmp.path, {
        wsl: noUser.probes,
        verify: verifyProbe().verify,
      })
      expect(missingUser.wsl).toMatchObject({ available: true, present: true, user_present: false })
      expect(missingUser.wsl.error).toContain("does not contain user " + user)
      expect(check(missingUser, "wsl-user")?.status).toBe("fail")
      expect(noUser.calls.podman).toEqual([])
    }),
  ))

test("WSL2 refuses scoped networking with the B5 reason before a budget or container", () =>
  scopedRun(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const file = path.join(tmp.path, "opencyber-runtime.jsonc")
        yield* write(file, managed({ network: { kind: "scoped", name: "audit-lab" } }))
        const probe = wslProbe()
        const report = yield* ForkCyberRuntimeConfig.status(tmp.path, {
          wsl: probe.probes,
          verify: verifyProbe().verify,
        })
        expect(report).toMatchObject({ ok: false, ready: false, network: { status: "unsupported" } })
        expect(report.network.error).toContain("mirrored networking")
        expect(report.repair.join(" ")).toContain("mirrored networking")
        expect(check(report, "scoped")?.status).toBe("fail")

        const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
        const config = ForkCyberRuntimeConfig.effective(
          managed({ network: { kind: "scoped", name: "audit-lab" } }),
        )
        const runProbe = wslProbe()
        const runtime = ForkCyberRuntimeWsl.make(store, tmp.path, config, {
          command: runProbe.probes.podman,
          control: runProbe.probes.control,
        })
        expect(runtime.backend).toBe("wsl")
        const error = yield* runtime.run(assessment, { argv: ["true"] }).pipe(Effect.flip)
        expect(error.message).toContain("mirrored networking")
        expect(runProbe.calls.podman).toEqual([])
        expect(yield* store.executions(assessment.owner)).toEqual([])
      }),
    ),
  ))

test("WSL2 refuses the per-engagement network before any Podman call", () =>
  scopedRun(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
        const config = ForkCyberRuntimeConfig.effective(managed({ network: { kind: "engagement" } }))
        const probe = wslProbe()
        const runtime = ForkCyberRuntimeWsl.make(store, tmp.path, config, {
          command: probe.probes.podman,
          control: probe.probes.control,
        })
        const error = yield* runtime.run(assessment, { argv: ["true"] }).pipe(Effect.flip)
        expect(error.message).toContain("Docker-only")
        expect(probe.calls.podman).toEqual([])
        expect(yield* store.executions(assessment.owner)).toEqual([])
        const handle = yield* runtime.network(assessment.owner).pipe(Effect.flip)
        expect(handle.message).toContain("Docker-only")
      }),
    ),
  ))

test("WSL2 accepts host networking as the free-mode live path", () =>
  scopedRun(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        yield* write(path.join(tmp.path, "opencyber-runtime.jsonc"), managed({ network: { kind: "host" } }))
        const probe = wslProbe()
        const report = yield* ForkCyberRuntimeConfig.status(tmp.path, {
          wsl: probe.probes,
          verify: verifyProbe().verify,
        })
        expect(report.network).toMatchObject({ status: "available", kind: "host" })
        expect(report.runtime.network).toBe("available")
        expect(check(report, "host-network")).toMatchObject({ status: "pass" })
        expect(report.repair.join(" ")).not.toContain("mirrored networking")

        const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
        const config = ForkCyberRuntimeConfig.effective(managed({ network: { kind: "host" } }))
        const runProbe = wslProbe()
        const runtime = ForkCyberRuntimeWsl.make(store, tmp.path, config, {
          command: runProbe.probes.podman,
          control: runProbe.probes.control,
        })
        expect(yield* runtime.ensure()).toMatchObject({ network: "host", ready: true })
      }),
    ),
  ))

test("the installer refuses a missing, wrong or invalid rootfs digest before import", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      const rootfs = path.join(tmp.path, "rootfs.tar")
      yield* write(rootfs, "rootfs")
      const sha256 = new Bun.CryptoHasher("sha256").update("rootfs").digest("hex")
      const configFile = path.join(tmp.path, "opencyber-runtime.jsonc")
      const base = {
        directory: tmp.path,
        reference,
        backend: "wsl" as const,
        verify: verifyProbe().verify,
        verifyBlob: verifyBlobProbe().verifyBlob,
      }
      for (const [wsl, message] of [
        [{ distro, user, rootfs }, "requires --wsl-sha256"],
        [{ distro, user, rootfs, sha256: "f".repeat(64) }, "expected sha256"],
        [{ distro, user, rootfs, sha256: "abc" }, "expected 64 hex characters"],
      ] as const) {
        const probe = wslProbe()
        const error = yield* ForkCyberRuntimeInstall.install({
          ...base,
          wsl: { ...wsl, command: probe.probes },
        }).pipe(Effect.flip)
        expect(error.message).toContain(message)
        expect(probe.calls.control.some((args) => args[0] === "--import")).toBe(false)
        expect(yield* Effect.promise(() => Bun.file(configFile).exists())).toBe(false)
      }
      expect(sha256).toHaveLength(64)
    }),
  ))

test("the installer refuses an existing distro and unavailable WSL2 before import", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      const rootfs = path.join(tmp.path, "rootfs.tar")
      yield* write(rootfs, "rootfs")
      const sha256 = new Bun.CryptoHasher("sha256").update("rootfs").digest("hex")
      const configFile = path.join(tmp.path, "opencyber-runtime.jsonc")
      const base = {
        directory: tmp.path,
        reference,
        backend: "wsl" as const,
        verify: verifyProbe().verify,
        verifyBlob: verifyBlobProbe().verifyBlob,
      }

      const existing = wslProbe()
      const existsError = yield* ForkCyberRuntimeInstall.install({
        ...base,
        wsl: { distro, user, rootfs, sha256, command: existing.probes },
      }).pipe(Effect.flip)
      expect(existsError.message).toContain("the distro already exists")
      expect(existing.calls.control.some((args) => args[0] === "--import")).toBe(false)
      expect(yield* Effect.promise(() => Bun.file(configFile).exists())).toBe(false)

      const unavailable = wslProbe({
        version: { code: 1, stderr: "WSL is not installed" },
        status: { code: 1, stderr: "WSL is not installed" },
        distro: { code: 1 },
        user: { code: 1 },
      })
      const unavailableError = yield* ForkCyberRuntimeInstall.install({
        ...base,
        wsl: { distro, user, rootfs, sha256, command: unavailable.probes },
      }).pipe(Effect.flip)
      expect(unavailableError.message).toContain("WSL2 is unavailable")
      expect(unavailable.calls.control.some((args) => args[0] === "--import")).toBe(false)
      expect(yield* Effect.promise(() => Bun.file(configFile).exists())).toBe(false)
    }),
  ))

test("the installer refuses an unverified detached rootfs signature before import", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      const rootfs = path.join(tmp.path, "rootfs.tar")
      const signature = path.join(tmp.path, "rootfs.sig")
      const certificate = path.join(tmp.path, "rootfs.pem")
      yield* write(rootfs, "rootfs")
      yield* write(signature, "signature")
      yield* write(certificate, "certificate")
      const sha256 = new Bun.CryptoHasher("sha256").update("rootfs").digest("hex")
      const probe = wslProbe()
      const verifyBlob = verifyBlobProbe(new Error("certificate identity mismatch"))
      const error = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference,
        backend: "wsl",
        wsl: { distro, user, rootfs, sha256, signature, certificate, command: probe.probes },
        verify: verifyProbe().verify,
        verifyBlob: verifyBlob.verifyBlob,
      }).pipe(Effect.flip)
      expect(error.message).toContain("Rootfs signature verification failed")
      expect(error.message).toContain("certificate identity mismatch")
      expect(verifyBlob.calls).toHaveLength(1)
      expect(probe.calls.control).toEqual([])
      expect(yield* Effect.promise(() => Bun.file(path.join(tmp.path, "opencyber-runtime.jsonc")).exists())).toBe(
        false,
      )
    }),
  ))

test("a published rootfs is downloaded, verified and imported into WSL2", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      const content = "published-rootfs"
      const sha256 = new Bun.CryptoHasher("sha256").update(content).digest("hex")
      const destination = path.join(tmp.path, "wsl", "downloads", `${distro}-${sha256}.tar.gz`)
      const downloads: { url: string; destination: string }[] = []
      const probe = wslProbe({ distro: { code: 1 }, user: { code: 1 } })
      const progress: string[] = []
      const installed = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference,
        backend: "wsl",
        wsl: {
          distro,
          user,
          rootfsUrl: "https://example.test/opencyber-runtime.tar.gz",
          sha256,
          command: probe.probes,
          download: (input) =>
            Effect.promise(async () => {
              downloads.push({ url: input.url, destination: input.destination })
              await Bun.write(input.destination, content)
            }),
        },
        verify: verifyProbe().verify,
        verifyBlob: verifyBlobProbe().verifyBlob,
        progress: (event) => progress.push(event.phase),
      })
      expect(installed).toMatchObject({ changed: true, backend: "wsl", image_id: imageId })
      expect(downloads).toEqual([{ url: "https://example.test/opencyber-runtime.tar.gz", destination }])
      expect(progress).toEqual(expect.arrayContaining(["download", "import", "podman", "signature", "pull", "write"]))
      expect(probe.calls.control).toContainEqual([
        "--import",
        distro,
        path.join(tmp.path, "wsl", distro),
        destination,
        "--version",
        "2",
      ])
    }),
  ))

test("setup adopts a marked distro after a failed pull instead of asking for a new rootfs", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      const probe = wslProbe()
      const installed = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference,
        backend: "wsl",
        wsl: { distro, user, command: probe.probes, adopt: true },
        verify: verifyProbe().verify,
        verifyBlob: verifyBlobProbe().verifyBlob,
      })
      expect(installed).toMatchObject({ changed: true, backend: "wsl", wsl: { distro, user } })
      expect(probe.calls.control.some((args) => args[0] === "--import")).toBe(false)
      expect(probe.calls.control).toContainEqual(ForkCyberRuntimeWsl.markerArgs(distro))
    }),
  ))

test("the installer refuses WSL2 options without the WSL2 backend and the root user", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      const rootfs = path.join(tmp.path, "rootfs.tar")
      yield* write(rootfs, "rootfs")
      const sha256 = new Bun.CryptoHasher("sha256").update("rootfs").digest("hex")
      const probe = wslProbe()
      const misplaced = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference,
        backend: "docker",
        wsl: { rootfs, sha256, command: probe.probes },
        docker: probe.probes.podman,
        verify: verifyProbe().verify,
        verifyBlob: verifyBlobProbe().verifyBlob,
      }).pipe(Effect.flip)
      expect(misplaced.message).toContain("require --backend wsl")
      expect(probe.calls.podman).toEqual([])

      const root = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference,
        backend: "wsl",
        wsl: { distro, user: "root", rootfs, sha256, command: probe.probes },
        verify: verifyProbe().verify,
        verifyBlob: verifyBlobProbe().verifyBlob,
      }).pipe(Effect.flip)
      expect(root.message).toContain("must not be root")
      expect(probe.calls.control).toEqual([])
    }),
  ))

test("the installer imports with --import, proves rootless Podman and records the WSL2 backend", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      const rootfs = path.join(tmp.path, "rootfs.tar")
      const signature = path.join(tmp.path, "rootfs.sig")
      const certificate = path.join(tmp.path, "rootfs.pem")
      yield* write(rootfs, "rootfs")
      yield* write(signature, "signature")
      yield* write(certificate, "certificate")
      const sha256 = new Bun.CryptoHasher("sha256").update("rootfs").digest("hex")
      const probe = wslProbe({ distro: { code: 1 }, user: { code: 1 } })
      const verify = verifyProbe()
      const verifyBlob = verifyBlobProbe()
      const installed = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference,
        backend: "wsl",
        wsl: { distro, user, rootfs, sha256, signature, certificate, command: probe.probes },
        verify: verify.verify,
        verifyBlob: verifyBlob.verifyBlob,
      })
      expect(installed).toMatchObject({
        changed: true,
        backend: "wsl",
        wsl: { distro, user },
        image_id: imageId,
        digest,
      })
      expect(verify.calls).toHaveLength(1)
      expect(verifyBlob.calls).toHaveLength(1)
      expect(verifyBlob.calls[0]).toMatchObject({ path: path.resolve(rootfs), signature, certificate })
      const importDirectory = path.join(tmp.path, "wsl", distro)
      expect(probe.calls.control).toEqual(
        expect.arrayContaining([
          ["--version"],
          ["-d", distro, "--exec", "true"],
          ["--import", distro, importDirectory, path.resolve(rootfs), "--version", "2"],
        ]),
      )
      expect(probe.calls.control.some((args) => args.includes("--set-default"))).toBe(false)
      expect(probe.calls.podman[0]).toEqual(["info", "--format", "json"])
      expect(probe.calls.podman).toEqual(
        expect.arrayContaining([
          ["pull", reference],
          ["image", "inspect", reference],
        ]),
      )
      const stored = JSON.parse(yield* read(path.join(tmp.path, "opencyber-runtime.jsonc")))
      expect(stored).toMatchObject({
        backend: "wsl",
        wsl: { distro, user },
        image: { reference, digest, id: imageId },
        signature: { image_id: imageId, digest },
      })

      const again = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference,
        backend: "wsl",
        wsl: { distro, user, rootfs, sha256, command: wslProbe().probes },
        verify: verifyProbe().verify,
        verifyBlob: verifyBlobProbe().verifyBlob,
      })
      expect(again.changed).toBe(false)

      // An update reuses the managed distro: no import, no rootfs, but a new verified image.
      const nextDigest = "sha256:" + "c".repeat(64)
      const nextReference = reference.slice(0, reference.lastIndexOf("@") + 1) + nextDigest
      const updateProbe = wslProbe({
        image: { stdout: JSON.stringify([{ Id: bareImageId, RepoDigests: [nextReference] }]) },
      })
      const updated = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference: nextReference,
        backend: "wsl",
        wsl: { distro, user, command: updateProbe.probes },
        verify: verifyProbe().verify,
        verifyBlob: verifyBlobProbe().verifyBlob,
      })
      expect(updated).toMatchObject({ changed: true, backend: "wsl", digest: nextDigest })
      expect(updateProbe.calls.control.some((args) => args[0] === "--import")).toBe(false)
      expect(JSON.parse(yield* read(path.join(tmp.path, "opencyber-runtime.jsonc"))).image).toMatchObject({
        reference: nextReference,
        digest: nextDigest,
      })
    }),
  ))

test("the installer updates the network on an unchanged image", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      const rootfs = path.join(tmp.path, "rootfs.tar")
      yield* write(rootfs, "rootfs")
      const sha256 = new Bun.CryptoHasher("sha256").update("rootfs").digest("hex")
      const first = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference,
        backend: "wsl",
        network: { kind: "none" },
        wsl: {
          distro,
          user,
          rootfs,
          sha256,
          command: wslProbe({ distro: { code: 1 }, user: { code: 1 } }).probes,
        },
        verify: verifyProbe().verify,
        verifyBlob: verifyBlobProbe().verifyBlob,
      })
      expect(first).toMatchObject({ changed: true, config: { network: { kind: "none" } } })
      const second = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference,
        backend: "wsl",
        network: { kind: "host" },
        wsl: { distro, user, command: wslProbe().probes },
        verify: verifyProbe().verify,
        verifyBlob: verifyBlobProbe().verifyBlob,
      })
      expect(second).toMatchObject({ changed: true, config: { network: { kind: "host" } } })
      expect(JSON.parse(yield* read(path.join(tmp.path, "opencyber-runtime.jsonc"))).network).toEqual({
        kind: "host",
      })
    }),
  ))

test("the installer unregisters a distro whose import does not run rootless Podman", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      const rootfs = path.join(tmp.path, "rootfs.tar")
      yield* write(rootfs, "rootfs")
      const sha256 = new Bun.CryptoHasher("sha256").update("rootfs").digest("hex")
      const probe = wslProbe({
        distro: { code: 1 },
        user: { code: 1 },
        info: { code: 1, stderr: "podman: not found" },
      })
      const error = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference,
        backend: "wsl",
        wsl: { distro, user, rootfs, sha256, command: probe.probes },
        verify: verifyProbe().verify,
        verifyBlob: verifyBlobProbe().verifyBlob,
      }).pipe(Effect.flip)
      expect(error.message).toContain("does not run Podman as user " + user)
      expect(error.message).toContain("was unregistered")
      expect(probe.calls.control).toContainEqual(["--unregister", distro])
      expect(yield* Effect.promise(() => Bun.file(path.join(tmp.path, "opencyber-runtime.jsonc")).exists())).toBe(
        false,
      )
    }),
  ))

test("WSL2 shutdown terminates only the managed distro", () =>
  scopedRun(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
        const probe = wslProbe()
        const runtime = ForkCyberRuntimeWsl.make(
          store,
          tmp.path,
          ForkCyberRuntimeConfig.effective(managed({ wsl: { distro: "lab-runtime", user: "audit" } })),
          { command: probe.probes.podman, control: probe.probes.control },
        )
        yield* runtime.shutdown()
        expect(probe.calls.control).toEqual([["--terminate", "lab-runtime"]])
        expect(probe.calls.control.some((args) => args[0] === "--unregister")).toBe(false)
      }),
    ),
  ))

// The shared B2 lifecycle is exercised through the WSL2 prefix with a small in-memory Podman. It proves admission,
// evidence, cancellation and cleanup, but it is not a capability claim for a real distro.
function fakePodman() {
  const containers = new Map<
    string,
    { id: string; running: boolean; labels: Record<string, string>; stopped: Deferred.Deferred<void> }
  >()
  let next = 0
  const command: ForkCyberRuntimeEngine.Command = (args) => {
    if (args[0] === "exec" && args.includes("timeout") && args.at(-1) !== "true") {
      const container = containers.get(args[1] ?? "")
      if (!container) return Effect.succeed(result({ code: 125, stderr: "no such container" }))
      // The workload command blocks until the container is removed, like podman rm -f ending the exec.
      return Deferred.await(container.stopped).pipe(
        Effect.timeout("30 seconds"),
        Effect.as(result({})),
      )
    }
    return Effect.sync(() => {
      if (args[0] === "info") return result({ stdout: podmanInfo() })
      if (args[0] === "unshare") return result({})
      if (args[0] === "pull") return result({})
      if (args[0] === "run") return result({ stdout: "0\n" })
      if (args[0] === "image" && args[1] === "inspect")
        return result({ stdout: JSON.stringify([{ Id: bareImageId, RepoDigests: [reference] }]) })
      if (args[0] === "ps") {
        const filter = args.find((value) => value.startsWith("label="))?.slice("label=".length)
        const ids = [...containers.values()]
          .filter((container) => filter === undefined || Object.entries(container.labels).some(([key, value]) => key + "=" + value === filter))
          .map((container) => container.id)
        return result({ stdout: ids.join("\n") })
      }
      if (args[0] === "create") {
        const id = "container-" + next++
        const labels: Record<string, string> = {}
        for (let index = 0; index < args.length; index += 1) {
          if (args[index] !== "--label" || args[index + 1] === undefined) continue
          const [key, value] = args[index + 1]!.split("=")
          if (key !== undefined && value !== undefined) labels[key] = value
        }
        containers.set(id, { id, running: false, labels, stopped: Deferred.makeUnsafe<void>() })
        return result({ stdout: id + "\n" })
      }
      if (args[0] === "start") {
        const container = containers.get(args[1] ?? "")
        if (container) container.running = true
        return result({})
      }
      if (args[0] === "inspect") {
        const container = containers.get(args[1] ?? "")
        if (!container) return result({ code: 125, stderr: "no such container" })
        return result({
          stdout: JSON.stringify([
            { Id: container.id, State: { Running: container.running }, Config: { Labels: container.labels } },
          ]),
        })
      }
      if (args[0] === "exec") {
        const container = containers.get(args[1] ?? "")
        if (!container) return result({ code: 125, stderr: "no such container" })
        if (args.includes("/opt/opencyber/packages.txt")) return result({ stdout: "fixture\n" })
        return result({})
      }
      if (args[0] === "rm") {
        const id = args.at(-1) ?? ""
        const container = containers.get(id)
        containers.delete(id)
        if (container) Deferred.doneUnsafe(container.stopped, Effect.void)
        return result({})
      }
      return result({ code: 1, stderr: "unexpected fake Podman call" })
    })
  }
  const control: ForkCyberRuntimeProbe.Docker = (args) =>
    Effect.sync(() => {
      if (args[0] === "--version") return result({ stdout: utf16("WSL version: 2.7.14.0\r\n") })
      if (args[0] === "--status") return result({})
      if (args[0] === "-d") return result({})
      if (args[0] === "--terminate") return result({})
      return result({ code: 1, stderr: "unexpected fake WSL call" })
    })
  return { command, control, containers }
}

test("the WSL2 backend conforms to the shared runtime lifecycle with a fake Podman", () =>
  Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
        const fake = fakePodman()
        const runtime = ForkCyberRuntimeWsl.make(
          store,
          tmp.path,
          ForkCyberRuntimeConfig.effective(managed()),
          { command: fake.command, control: fake.control },
        )
        const owner = "wsl-conformance-" + crypto.randomUUID()
        const other = "wsl-other-" + crypto.randomUUID()
        const ensured = yield* runtime.ensure()
        expect(ensured).toMatchObject({ backend: "wsl", engine: "podman", ready: true })
        expect(yield* runtime.ensure()).toEqual(ensured)
        expect(yield* runtime.status(owner)).toEqual([])

        const result = yield* runtime.run({ ...assessment, owner }, { argv: ["true"] })
        expect(result.exit_code).toBe(0)
        expect((yield* store.executions(owner)).find((item) => item.id === result.execution)!.status).toBe(
          "completed",
        )
        expect((yield* store.artifacts(owner, result.execution)).map((item) => item.kind)).toContain("kali.stdout")
        expect((yield* store.readArtifact(owner, result.stdout)).bytes.length).toBe(0)
        expect(yield* runtime.status(owner)).toEqual([])

        const job = yield* runtime
          .run({ ...assessment, owner }, { argv: ["sleep", "60"] })
          .pipe(Effect.forkChild({ startImmediately: true }))
        yield* Effect.gen(function* () {
          while (!(yield* runtime.status(owner)).some((item) => item.kind === "environment" && item.running))
            yield* Effect.sleep("50 millis")
        }).pipe(Effect.timeout("20 seconds"))
        const early = yield* Effect.exit(Fiber.await(job).pipe(Effect.timeout("1 second")))
        expect(Exit.isSuccess(early)).toBe(false)
        expect(Exit.isFailure(yield* runtime.run({ ...assessment, owner }, { argv: ["true"] }).pipe(Effect.exit))).toBe(
          true,
        )
        const separate = yield* runtime.run({ ...assessment, owner: other }, { argv: ["true"] })
        expect(separate.exit_code).toBe(0)
        expect((yield* runtime.stop(owner)).removed.length).toBeGreaterThan(0)
        expect(Exit.isFailure(yield* Fiber.await(job))).toBe(true)
        expect(yield* runtime.status(owner)).toEqual([])
        yield* runtime.shutdown()
      }),
    ),
  ),
  60000,
)

test("offline one-shot admission checks stale resources and reconciles failed runs", () =>
  Effect.runPromise(
    Effect.scoped(Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
      const fake = fakePodman()
      const commands: string[] = []
      const runtime = ForkCyberRuntimeWsl.make(store, tmp.path, ForkCyberRuntimeConfig.effective(managed()), {
        command: (...args) => {
          commands.push(args[0][0]!)
          if (args[0][0] === "run" && args[1]?.includes("false"))
            return Effect.succeed(result({ code: 1 }))
          return fake.command(...args)
        },
      })
      const success = yield* runtime.run(assessment, { argv: ["true"], fast: true })
      expect(success.exit_code).toBe(0)
      expect(commands).toEqual(["create", "ps", "run", "rm"])
      expect(fake.containers.size).toBe(0)

      commands.length = 0
      const failure = yield* runtime.run(assessment, { argv: ["false"], fast: true })
      expect(failure.exit_code).toBe(1)
      expect(failure.completion_evidence).toEqual([])
      expect(commands.slice(commands.indexOf("run") + 1)).toContain("ps")
      expect(fake.containers.size).toBe(0)
    })),
  ),
)

const realDistro = process.env.OPENCYBER_TEST_WSL_DISTRO
const realUser = process.env.OPENCYBER_TEST_WSL_USER ?? "opencyber"
const realImage = process.env.OPENCYBER_TEST_KALI_IMAGE
const realWsl = process.platform === "win32" && realDistro ? test : test.skip
const realLifecycle = process.platform === "win32" && realDistro && realImage ? test : test.skip

realLifecycle(
  "offline WSL file batches preserve empty, binary and partial evidence",
  () => Effect.runPromise(Effect.scoped(Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
    const config = Schema.decodeUnknownSync(ForkCyberKali.Config)({
      backend: "wsl",
      wsl: { distro: realDistro!, user: realUser },
      image: "sha256:" + ForkCyberRuntimePodman.imageArgument(realImage!.trim()),
      network: { kind: "none" },
    })
    const runtime = ForkCyberRuntimeWsl.make(store, tmp.path, config)
    const result = yield* runtime.run(assessment, {
      argv: ["python3", "-I", "-c", [
        "open('empty','wb').close()",
        "open('full','wb').write(bytes(range(256))*8192)",
        "open('tail','wb').write(b'end')",
      ].join("\n")],
      outputs: ["empty", "full", "tail"],
    })
    expect(result.files.map(file => [file.name, file.bytes])).toEqual([["empty", 0], ["full", 2097152], ["tail", 3]])
    const full = yield* store.readArtifact(assessment.owner, result.files[1]!.artifact)
    expect(full.bytes.every((byte, i) => byte === i % 256)).toBe(true)
    expect((yield* store.readArtifact(assessment.owner, result.files[2]!.artifact)).bytes.toString()).toBe("end")

    const failed = yield* runtime.run(assessment, {
      argv: ["sh", "-c", "printf preserved > good && ln -s good link"],
      outputs: ["good", "link"],
    }).pipe(Effect.exit)
    expect(Exit.isFailure(failed)).toBe(true)
    const execution = (yield* store.executions(assessment.owner)).find(row => row.status === "error")!
    const files = (yield* store.artifacts(assessment.owner, execution.id)).filter(row => row.kind === "kali.file")
    expect(files).toHaveLength(1)
    expect((yield* store.readArtifact(assessment.owner, files[0]!.id)).bytes.toString()).toBe("preserved")
    expect(yield* runtime.status(assessment.owner)).toEqual([])
  }))),
  120000,
)

realWsl(
  "the real WSL2 distro answers podman info",
  async () => {
    const probes = ForkCyberRuntimeProbe.wsl({ distro: realDistro!, user: realUser })
    const info = await Effect.runPromise(probes.podman(["info", "--format", "json"]))
    expect(info.code).toBe(0)
    const parsed = await Effect.runPromise(ForkCyberRuntimePodman.parseInfo(info.stdout))
    expect(parsed.host).toBeDefined()
  },
  120000,
)

realWsl(
  "cancelling a WSL2 command kills wsl.exe without terminating the distro",
  async () => {
    const cancelled = await Effect.runPromise(
      Effect.exit(
        ForkCyberRuntimeWsl.run(
          ["-d", realDistro!, "-u", realUser, "--exec", "sleep", "60"],
          undefined,
          60000,
        ).pipe(Effect.timeout("500 millis")),
      ),
    )
    expect(Exit.isFailure(cancelled)).toBe(true)
    const probes = ForkCyberRuntimeProbe.wsl({ distro: realDistro!, user: realUser })
    const info = await Effect.runPromise(probes.podman(["info", "--format", "json"]))
    expect(info.code).toBe(0)
  },
  120000,
)

realLifecycle(
  "the real WSL2 distro runs a network:none lifecycle with the configured test image",
  async () => {
    const normalized = /^[a-f0-9]{64}$/i.test(realImage!.trim())
      ? "sha256:" + realImage!.trim().toLowerCase()
      : realImage!.trim()
    await Effect.runPromise(
      Effect.scoped(
        Effect.gen(function* () {
          const tmp = yield* tmpdirScoped()
          const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
          const config = Schema.decodeUnknownSync(ForkCyberKali.Config)({
            backend: "wsl",
            wsl: { distro: realDistro!, user: realUser },
            image: normalized,
            network: { kind: "none" },
          })
          const runtime = ForkCyberRuntimeWsl.make(store, tmp.path, config)
          const owner = "wsl-real-" + crypto.randomUUID()
          const fixture = crypto.randomUUID()
          yield* store.start({
            id: fixture,
            owner,
            session: assessment.session,
            tool: "fixture",
            agent: assessment.agent,
            input: {},
          })
          const input = yield* store.artifact(
            owner,
            fixture,
            "input",
            Buffer.from("wsl-input"),
            "text/plain",
          )
          const result = yield* runtime.run({ ...assessment, owner }, {
            argv: ["sh", "-c", "cat in.txt > out.txt"],
            inputs: [{ name: "in.txt", artifact: input[0]!.id }],
            outputs: ["out.txt"],
          })
          expect(result.exit_code).toBe(0)
          expect(result.files).toHaveLength(1)
          expect((yield* store.readArtifact(owner, result.files[0]!.artifact)).bytes.toString()).toBe("wsl-input")

          const job = yield* runtime
            .run({ ...assessment, owner }, { argv: ["sleep", "60"] })
            .pipe(Effect.forkChild({ startImmediately: true }))
          yield* Effect.gen(function* () {
            while (!(yield* runtime.status(owner)).some((item) => item.kind === "environment" && item.running))
              yield* Effect.sleep("100 millis")
          }).pipe(Effect.timeout("20 seconds"))
          const early = yield* Effect.exit(Fiber.await(job).pipe(Effect.timeout("1 second")))
          expect(Exit.isSuccess(early)).toBe(false)
          const stopped = yield* runtime.stop(owner)
          expect(stopped.removed.length).toBeGreaterThan(0)
          expect(Exit.isFailure(yield* Fiber.await(job))).toBe(true)
          // The gated test explicitly terminates the distro named by OPENCYBER_TEST_WSL_DISTRO.
          yield* runtime.shutdown()
        }),
      ),
    )
  },
  300000,
)

const realRootfs = process.env.OPENCYBER_TEST_WSL_ROOTFS
const realRootfsSha = process.env.OPENCYBER_TEST_WSL_ROOTFS_SHA256
const managedImport = process.platform === "win32" && realRootfs && realRootfsSha ? test : test.skip

managedImport(
  "the gated managed import imports, proves Podman and unregisters a unique distro",
  async () => {
    const name = "opencyber-test-" + crypto.randomUUID().slice(0, 8)
    const directory = path.join(process.env.TEMP ?? process.env.TMP ?? ".", "opencyber-wsl-test-" + crypto.randomUUID())
    await Effect.runPromise(
      Effect.gen(function* () {
        yield* Effect.tryPromise(() => mkdir(directory, { recursive: true }))
        const actual = yield* Effect.tryPromise(async () => {
          const hash = createHash("sha256")
          for await (const chunk of createReadStream(realRootfs!)) hash.update(chunk)
          return hash.digest("hex")
        })
        expect(actual).toBe(realRootfsSha!.toLowerCase())
        yield* ForkCyberRuntimeWsl.importRootfs({ distro: name, directory, rootfs: path.resolve(realRootfs!) })
        const probes = ForkCyberRuntimeProbe.wsl({ distro: name, user: realUser })
        const info = yield* probes.podman(["info", "--format", "json"])
        expect(info.code).toBe(0)
      }).pipe(
        Effect.ensuring(
          Effect.all(
            [
              ForkCyberRuntimeWsl.unregister(name).pipe(Effect.ignore),
              Effect.promise(() => rm(directory, { recursive: true, force: true })),
            ],
            { discard: true },
          ),
        ),
      ),
    )
  },
  600000,
)
