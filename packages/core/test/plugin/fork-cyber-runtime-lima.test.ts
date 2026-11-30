import { expect, test } from "bun:test"
import path from "node:path"
import { Deferred, Effect, Exit, Fiber, Schema, Scope } from "effect"
import { ForkCyberKali } from "@opencode/core/fork-cyber/kali"
import { ForkCyberRuntimeConfig } from "@opencode/core/fork-cyber/runtime-config"
import { ForkCyberRuntimeEngine } from "@opencode/core/fork-cyber/runtime/engine"
import { ForkCyberRuntimeInstall } from "@opencode/core/fork-cyber/runtime-install"
import { ForkCyberRuntimeLima } from "@opencode/core/fork-cyber/runtime/lima"
import { ForkCyberRuntimePodman } from "@opencode/core/fork-cyber/runtime/podman"
import { ForkCyberRuntimeProbe } from "@opencode/core/fork-cyber/runtime-probe"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { tmpdirScoped } from "../fixture/tmpdir"

const digest = "sha256:" + "a".repeat(64)
const imageId = "sha256:" + "b".repeat(64)
const bareImageId = "b".repeat(64)
const reference = "registry.example.test/opencyber/toolbox@" + digest
const vm = "opencyber-runtime"

const managed = (overrides: Partial<ForkCyberRuntimeConfig.Config> = {}): ForkCyberRuntimeConfig.Config => ({
  format: ForkCyberRuntimeConfig.FORMAT,
  backend: "lima",
  lima: { vm },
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
  owner: "lima-owner",
  session: "lima-session",
  agent: "build",
  manifest: {
    engagement: "lima-lab",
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

type Outcome = { code?: number; stdout?: string | Buffer; stderr?: string }
const result = (value: Outcome = {}) => ({
  code: value.code ?? 0,
  stdout: typeof value.stdout === "string" ? Buffer.from(value.stdout) : (value.stdout ?? Buffer.alloc(0)),
  stderr: Buffer.from(value.stderr ?? ""),
})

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

type Instance = { name: string; status?: string }
type Script = {
  initial?: Instance[]
  version?: Outcome
  list?: Outcome | ((instances: Instance[]) => Outcome)
  create?: Outcome
  start?: Outcome
  stop?: Outcome
  delete?: Outcome
  info?: Outcome
  unshare?: Outcome
  image?: Outcome
  pull?: Outcome
  run?: Outcome
}

function limaProbe(script: Script = {}) {
  let instances = script.initial ?? [{ name: vm, status: "Running" }]
  const calls = { podman: [] as string[][], control: [] as string[][] }
  const running = () => instances.some((instance) => instance.name === vm && instance.status === "Running")
  const podman: ForkCyberRuntimeProbe.Docker = (args) =>
    Effect.sync(() => {
      calls.podman.push([...args])
      if (!running()) return result({ code: 1, stderr: 'instance "' + vm + '" is stopped' })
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
      if (args.includes("--version")) return result(script.version ?? { stdout: "limactl version 2.2.0\n" })
      if (args.includes("list")) {
        if (typeof script.list === "function") return result(script.list(instances))
        return result(
          script.list ?? {
            stdout: instances.map((instance) => JSON.stringify(instance)).join("\n"),
          },
        )
      }
      if (args.includes("create")) {
        const response = script.create ?? {}
        if ((response.code ?? 0) === 0 && !instances.some((instance) => instance.name === vm))
          instances = [...instances, { name: vm, status: "Stopped" }]
        return result(response)
      }
      if (args.includes("start")) {
        const response = script.start ?? {}
        if ((response.code ?? 0) === 0)
          instances = instances.map((instance) =>
            instance.name === vm ? { ...instance, status: "Running" } : instance,
          )
        return result(response)
      }
      if (args.includes("stop")) {
        const response = script.stop ?? {}
        if ((response.code ?? 0) === 0)
          instances = instances.map((instance) =>
            instance.name === vm ? { ...instance, status: "Stopped" } : instance,
          )
        return result(response)
      }
      if (args.includes("delete")) {
        const response = script.delete ?? {}
        if ((response.code ?? 0) === 0) instances = instances.filter((instance) => instance.name !== vm)
        return result(response)
      }
      return result({ code: 1, stderr: "unexpected Lima control call" })
    })
  return { calls, probes: { podman, control }, instances: () => instances }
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

const scopedRun = <A, E>(effect: Effect.Effect<A, E, Scope.Scope>) => Effect.runPromise(Effect.scoped(effect))
const sha256 = (value: string) => new Bun.CryptoHasher("sha256").update(value).digest("hex")
const check = (report: ForkCyberRuntimeConfig.Report, name: string) =>
  report.podman.checks.find((item) => item.name === name)

const template = "images: []\nmounts: []\nprovision:\n  - mode: system\n"

test("the Lima prefix and control argv are fixed and the list is NDJSON", () => {
  expect(ForkCyberRuntimeLima.podmanArgs(vm, ["exec", "-i", "env", "true"])).toEqual([
    "--tty=false",
    "shell",
    "--workdir",
    "/",
    vm,
    "--",
    "podman",
    "exec",
    "-i",
    "env",
    "true",
  ])
  expect(ForkCyberRuntimeLima.createArgs(vm, "/tmp/toolbox.yaml")).toEqual([
    "--tty=false",
    "create",
    "--name",
    vm,
    "--mount-none",
    "/tmp/toolbox.yaml",
  ])
  expect(ForkCyberRuntimeLima.startArgs(vm)).toEqual(["--tty=false", "start", vm])
  expect(ForkCyberRuntimeLima.stopArgs(vm)).toEqual(["--tty=false", "stop", vm])
  expect(ForkCyberRuntimeLima.deleteArgs(vm)).toEqual(["--tty=false", "delete", "--force", vm])
  expect(ForkCyberRuntimeLima.listArgs()).toEqual(["--tty=false", "list", "--format", "json"])
  expect(ForkCyberRuntimeLima.versionArgs()).toEqual(["--version"])
  expect(ForkCyberRuntimeLima.version(Buffer.from("limactl version 2.2.0"))).toBe("2.2.0")
  expect(ForkCyberRuntimeLima.version(Buffer.from("Lima v1.0.3"))).toBe("1.0.3")
  expect(
    Effect.runSync(
      ForkCyberRuntimeLima.instances(
        Buffer.from('{"name":"opencyber-runtime","status":"Running"}\n{"name":"other","status":"Stopped"}\n'),
      ),
    ),
  ).toEqual([
    { name: "opencyber-runtime", status: "Running" },
    { name: "other", status: "Stopped" },
  ])
  expect(
    Effect.runSync(
      ForkCyberRuntimeLima.instances(Buffer.from('[{"name":"opencyber-runtime","status":"Running"}]')),
    ),
  ).toEqual([{ name: "opencyber-runtime", status: "Running" }])
  expect(Effect.runSync(ForkCyberRuntimeLima.instances(Buffer.from("")))).toEqual([])
  expect(ForkCyberRuntimeLima.state("Running")).toBe("running")
  expect(ForkCyberRuntimeLima.state("Stopped")).toBe("stopped")
  expect(ForkCyberRuntimeLima.state("Broken")).toBe("broken")
  expect(ForkCyberRuntimeLima.state("Fresh")).toBe("unknown")
  expect(ForkCyberRuntimeLima.state(undefined)).toBeNull()
})

test("template validation requires an explicit top-level mounts: []", () => {
  for (const accepted of [
    "mounts: []\n",
    "mounts: [] # no host mounts\n",
    "---\nmounts: []\nimages: []\n",
    "\uFEFFmounts:   []\r\n",
    "mounts : []\n",
  ])
    expect(ForkCyberRuntimeLima.validateTemplate(accepted)).toEqual({ ok: true })
  const rejected = [
    "",
    "images: []\n",
    "mounts:\n  - location: \"~\"\n",
    "mounts:\n  - location: /Users/operator/project\n",
    "mounts: [{ location: \"~\" }]\n",
    "mounts: []\nmounts: []\n",
    "\"mounts\": []\n",
    "mounts: []\n---\nmounts: []\n",
    "images:\n  - location: |\n    mounts: []\n",
    "mounts: []\u0000\n",
  ]
  for (const value of rejected) expect(ForkCyberRuntimeLima.validateTemplate(value).ok).toBe(false)
  for (const value of ["", "mounts:", "mounts: []\nmounts: []\n", '"mounts": []\n']) {
    const validation = ForkCyberRuntimeLima.validateTemplate(value)
    expect(validation.ok).toBe(false)
    if (!validation.ok) expect(validation.reason).toContain("mount")
  }
})

test("a managed Lima config defaults the VM and rejects unsafe settings", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      const file = path.join(tmp.path, "opencyber-runtime.jsonc")
      yield* write(file, managed({ lima: undefined }))
      const defaults = yield* ForkCyberRuntimeConfig.load(tmp.path)
      expect(defaults).toMatchObject({ status: "ready", source: "managed" })
      if (defaults.status !== "ready") return
      expect(defaults.config.backend).toBe("lima")
      expect(defaults.config.lima).toEqual({ vm })
      expect(ForkCyberRuntimeConfig.effective(managed()).lima).toEqual({ vm })

      yield* write(file, managed({ lima: { vm: "lab-lima" } }))
      const explicit = yield* ForkCyberRuntimeConfig.load(tmp.path)
      expect(explicit).toMatchObject({ status: "ready" })
      if (explicit.status !== "ready") return
      expect(explicit.config.lima).toEqual({ vm: "lab-lima" })

      const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
      expect(ForkCyberKali.manager(store, tmp.path, explicit.config).backend).toBe("lima")

      yield* write(file, managed({ lima: { vm: "default" } }))
      const shared = yield* ForkCyberRuntimeConfig.load(tmp.path)
      expect(shared.status).toBe("invalid_schema")
      if (shared.status === "invalid_schema")
        expect(shared.errors).toContainEqual({
          field: "lima.vm",
          reason: 'Must not be the shared "default" Lima instance',
        })

      yield* write(file, managed({ lima: { vm: "-bad" } }))
      expect((yield* ForkCyberRuntimeConfig.load(tmp.path)).status).toBe("invalid_schema")

      yield* write(file, managed({ backend: "docker", lima: { vm } }))
      const misplaced = yield* ForkCyberRuntimeConfig.load(tmp.path)
      expect(misplaced.status).toBe("invalid_schema")
      if (misplaced.status === "invalid_schema")
        expect(misplaced.errors).toContainEqual({ field: "lima", reason: 'Is only valid with backend "lima"' })
    }),
  ))

test("status and doctor report Lima, the VM, rootless readiness and the signed image", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      yield* write(path.join(tmp.path, "opencyber-runtime.jsonc"), managed())
      const probe = limaProbe()
      const verify = verifyProbe()
      const status = yield* ForkCyberRuntimeConfig.status(tmp.path, { lima: probe.probes, verify: verify.verify })
      expect(status).toMatchObject({
        ok: true,
        ready: true,
        source: "managed",
        backend: "lima",
        engine: { name: "podman", cli: "limactl", status: "available" },
        lima: {
          status: "available",
          available: true,
          version: "2.2.0",
          vm,
          present: true,
          state: "running",
        },
        image: { status: "available" },
        digest: { status: "match" },
        signature: { status: "verified" },
        network: { status: "none" },
        runtime: { backend: "lima", engine: "podman", rootless: true, checked: true },
      })
      expect(check(status, "lima")?.status).toBe("pass")
      expect(check(status, "lima-vm")?.status).toBe("pass")
      expect(check(status, "rootless")?.status).toBe("pass")
      expect(status.local_effects).not.toContain(
        "starts the managed Lima VM for read-only Podman inspection (no container)",
      )
      expect(probe.calls.podman.some((args) => args[0] === "run")).toBe(false)
      expect(probe.calls.podman.some((args) => args[0] === "pull")).toBe(false)
      expect(probe.calls.control).toEqual([
        ["--version"],
        ["--tty=false", "list", "--format", "json"],
      ])
      expect(probe.calls.podman).toEqual(
        expect.arrayContaining([
          ["info", "--format", "json"],
          ["unshare", "--", "true"],
          ["image", "inspect", bareImageId],
        ]),
      )

      const stopped = limaProbe({ initial: [{ name: vm, status: "Stopped" }] })
      const started = yield* ForkCyberRuntimeConfig.status(tmp.path, {
        lima: stopped.probes,
        verify: verifyProbe().verify,
      })
      expect(started.ready).toBe(true)
      expect(started.lima.state).toBe("running")
      expect(started.local_effects).toContain(
        "starts the managed Lima VM for read-only Podman inspection (no container)",
      )
      expect(stopped.calls.control).toContainEqual(["--tty=false", "start", vm])

      const doctorProbe = limaProbe({ initial: [{ name: vm, status: "Stopped" }] })
      const doctor = yield* ForkCyberRuntimeConfig.doctor(tmp.path, {
        lima: doctorProbe.probes,
        verify: verifyProbe().verify,
      })
      expect(doctor.ready).toBe(true)
      expect(check(doctor, "capability")?.status).toBe("pass")
      expect(doctor.local_effects).toContain(
        "disposable Lima Podman capability probe (one short-lived container, no network)",
      )
      expect(doctorProbe.calls.podman.some((args) => args[0] === "run")).toBe(true)
      expect(doctorProbe.calls.podman.some((args) => args[0] === "pull")).toBe(false)
    }),
  ))

test("a machine without Lima is unavailable and never runs Podman", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      yield* write(path.join(tmp.path, "opencyber-runtime.jsonc"), managed())
      const probe = limaProbe({
        version: { code: 1, stderr: "limactl: command not found" },
        list: { code: 1, stderr: "limactl: command not found" },
      })
      const report = yield* ForkCyberRuntimeConfig.status(tmp.path, {
        lima: probe.probes,
        verify: verifyProbe().verify,
      })
      expect(report).toMatchObject({
        ok: false,
        ready: false,
        backend: "lima",
        engine: { name: "podman", cli: "limactl", status: "unavailable" },
        lima: { status: "unavailable", available: false, present: false },
        image: { status: "not_checked" },
      })
      expect(report.repair.join(" ")).toContain("Install Lima")
      expect(probe.calls.podman).toEqual([])
    }),
  ))

test("a failed instance list and a missing VM are reported separately", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      yield* write(path.join(tmp.path, "opencyber-runtime.jsonc"), managed())

      const noList = limaProbe({ list: { code: 1, stderr: "limactl list failed" } })
      const failedList = yield* ForkCyberRuntimeConfig.status(tmp.path, {
        lima: noList.probes,
        verify: verifyProbe().verify,
      })
      expect(failedList.engine.status).toBe("unavailable")
      expect(failedList.lima.error).toContain("limactl list did not answer")
      expect(noList.calls.podman).toEqual([])

      const absent = limaProbe({ initial: [] })
      const missing = yield* ForkCyberRuntimeConfig.status(tmp.path, {
        lima: absent.probes,
        verify: verifyProbe().verify,
      })
      expect(missing.lima).toMatchObject({ available: true, present: false, state: null })
      expect(missing.lima.error).toContain("is not present")
      expect(missing.repair.join(" ")).toContain("opencyber runtime install --backend lima")
      expect(check(missing, "lima-vm")?.status).toBe("fail")
      expect(absent.calls.podman).toEqual([])
    }),
  ))

test("Lima refuses scoped networking with the B5 reason before a budget or container", () =>
  scopedRun(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const file = path.join(tmp.path, "opencyber-runtime.jsonc")
        yield* write(file, managed({ network: { kind: "scoped", name: "audit-lab" } }))
        const probe = limaProbe()
        const report = yield* ForkCyberRuntimeConfig.status(tmp.path, {
          lima: probe.probes,
          verify: verifyProbe().verify,
        })
        expect(report).toMatchObject({ ok: false, ready: false, network: { status: "unsupported" } })
        expect(report.network.error).toContain("B5")
        expect(report.repair.join(" ")).toContain("B5")
        expect(check(report, "scoped")?.status).toBe("fail")

        const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
        const config = ForkCyberRuntimeConfig.effective(
          managed({ network: { kind: "scoped", name: "audit-lab" } }),
        )
        const runProbe = limaProbe()
        const runtime = ForkCyberRuntimeLima.make(store, tmp.path, config, {
          command: runProbe.probes.podman,
          control: runProbe.probes.control,
        })
        expect(runtime.backend).toBe("lima")
        const error = yield* runtime.run(assessment, { argv: ["true"] }).pipe(Effect.flip)
        expect(error.message).toContain("B5")
        expect(runProbe.calls.podman).toEqual([])
        expect(yield* store.executions(assessment.owner)).toEqual([])
      }),
    ),
  ))

test("Lima refuses the per-engagement network before any Podman call", () =>
  scopedRun(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
        const config = ForkCyberRuntimeConfig.effective(managed({ network: { kind: "engagement" } }))
        const probe = limaProbe()
        const runtime = ForkCyberRuntimeLima.make(store, tmp.path, config, {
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

test("the installer refuses Lima on a non-macOS host and validates its flags before a probe", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      const configFile = path.join(tmp.path, "opencyber-runtime.jsonc")
      const base = {
        directory: tmp.path,
        reference,
        verify: verifyProbe().verify,
        verifyBlob: verifyBlobProbe().verifyBlob,
      }
      const native = yield* ForkCyberRuntimeInstall.install({ ...base, backend: "lima" }).pipe(Effect.flip)
      expect(native.message).toContain("runs on macOS only")
      if (process.platform !== "darwin") expect(native.message).toContain(process.platform)

      const probe = limaProbe({ initial: [] })
      const cases: readonly [ForkCyberRuntimeInstall.LimaOptions, string][] = [
        [{ platform: "darwin", command: probe.probes }, "requires --lima-template"],
        [{ platform: "darwin", template: "x", command: probe.probes }, "--lima-template-sha256"],
        [{ platform: "darwin", template: "x", sha256: "abc", command: probe.probes }, "64 hex"],
        [{ platform: "darwin", template: "x", sha256: "a".repeat(64), signature: "s", command: probe.probes }, "both"],
        [{ platform: "darwin", vm: "default", command: probe.probes }, "shared Lima instance"],
        [{ platform: "darwin", vm: "-bad", command: probe.probes }, "Refusing --lima-vm"],
      ]
      for (const [lima, message] of cases) {
        const error = yield* ForkCyberRuntimeInstall.install({ ...base, backend: "lima", lima }).pipe(Effect.flip)
        expect(error.message).toContain(message)
      }
      expect(probe.calls.control).toEqual([])
      expect(yield* Effect.promise(() => Bun.file(configFile).exists())).toBe(false)

      const misplaced = yield* ForkCyberRuntimeInstall.install({
        ...base,
        backend: "docker",
        lima: { vm },
        docker: probe.probes.podman,
      }).pipe(Effect.flip)
      expect(misplaced.message).toContain("require --backend lima")
      expect(probe.calls.podman).toEqual([])
    }),
  ))

test("the installer refuses a host-mounting, wrong-digest or unverified template before create", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      const configFile = path.join(tmp.path, "opencyber-runtime.jsonc")
      const badTemplate = path.join(tmp.path, "bad.yaml")
      const goodTemplate = path.join(tmp.path, "good.yaml")
      const signature = path.join(tmp.path, "template.sig")
      const certificate = path.join(tmp.path, "template.pem")
      const mounting = "mounts:\n  - location: /Users/operator/project\n"
      yield* write(badTemplate, mounting)
      yield* write(goodTemplate, template)
      yield* write(signature, "signature")
      yield* write(certificate, "certificate")
      const base = {
        directory: tmp.path,
        reference,
        backend: "lima" as const,
        verify: verifyProbe().verify,
      }

      const unmanaged = limaProbe()
      const unmanagedError = yield* ForkCyberRuntimeInstall.install({
        ...base,
        lima: {
          platform: "darwin",
          template: goodTemplate,
          sha256: sha256(template),
          command: unmanaged.probes,
        },
        verifyBlob: verifyBlobProbe().verifyBlob,
      }).pipe(Effect.flip)
      expect(unmanagedError.message).toContain("Refusing to use the existing Lima VM")
      expect(unmanaged.calls.control.some((args) => args.includes("create"))).toBe(false)
      expect(unmanaged.calls.control.some((args) => args.includes("delete"))).toBe(false)
      expect(yield* Effect.promise(() => Bun.file(configFile).exists())).toBe(false)

      const mounted = limaProbe({ initial: [] })
      const mountError = yield* ForkCyberRuntimeInstall.install({
        ...base,
        lima: {
          platform: "darwin",
          template: badTemplate,
          sha256: sha256(mounting),
          command: mounted.probes,
        },
        verifyBlob: verifyBlobProbe().verifyBlob,
      }).pipe(Effect.flip)
      expect(mountError.message).toContain("mounts")
      expect(mounted.calls.control).toEqual([])

      const wrong = limaProbe({ initial: [] })
      const digestError = yield* ForkCyberRuntimeInstall.install({
        ...base,
        lima: {
          platform: "darwin",
          template: goodTemplate,
          sha256: "f".repeat(64),
          command: wrong.probes,
        },
        verifyBlob: verifyBlobProbe().verifyBlob,
      }).pipe(Effect.flip)
      expect(digestError.message).toContain("expected sha256")
      expect(wrong.calls.control).toEqual([])

      const unverified = limaProbe({ initial: [] })
      const verifyBlob = verifyBlobProbe(new Error("certificate identity mismatch"))
      const signatureError = yield* ForkCyberRuntimeInstall.install({
        ...base,
        lima: {
          platform: "darwin",
          template: goodTemplate,
          sha256: sha256(template),
          signature,
          certificate,
          command: unverified.probes,
        },
        verifyBlob: verifyBlob.verifyBlob,
      }).pipe(Effect.flip)
      expect(signatureError.message).toContain("Template signature verification failed")
      expect(signatureError.message).toContain("certificate identity mismatch")
      expect(verifyBlob.calls).toHaveLength(1)
      expect(unverified.calls.control).toEqual([])
      expect(yield* Effect.promise(() => Bun.file(configFile).exists())).toBe(false)
    }),
  ))

test("the installer creates the VM, proves rootless Podman and records the Lima backend", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      const templateFile = path.join(tmp.path, "toolbox.yaml")
      yield* write(templateFile, template)
      const probe = limaProbe({ initial: [] })
      const verify = verifyProbe()
      const verifyBlob = verifyBlobProbe()
      const installed = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference,
        backend: "lima",
        lima: {
          platform: "darwin",
          template: templateFile,
          sha256: sha256(template),
          command: probe.probes,
        },
        verify: verify.verify,
        verifyBlob: verifyBlob.verifyBlob,
      })
      expect(installed).toMatchObject({ changed: true, backend: "lima", lima: { vm }, image_id: imageId, digest })
      expect(probe.calls.control).toContainEqual([
        "--tty=false",
        "create",
        "--name",
        vm,
        "--mount-none",
        path.resolve(templateFile),
      ])
      expect(probe.calls.control).toContainEqual(["--tty=false", "start", vm])
      expect(probe.calls.control.some((args) => args.includes("delete"))).toBe(false)
      expect(probe.calls.podman[0]).toEqual(["info", "--format", "json"])
      expect(probe.calls.podman).toEqual(expect.arrayContaining([["pull", reference], ["image", "inspect", reference]]))
      expect(verify.calls).toHaveLength(1)
      const stored = JSON.parse(yield* read(path.join(tmp.path, "opencyber-runtime.jsonc")))
      expect(stored).toMatchObject({
        backend: "lima",
        lima: { vm },
        image: { reference, digest, id: imageId },
        signature: { image_id: imageId, digest },
      })

      // A stopped but correct managed VM is started for the read-only image check and stays idempotent.
      const stopped = limaProbe({ initial: [{ name: vm, status: "Stopped" }] })
      const again = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference,
        backend: "lima",
        lima: { platform: "darwin", command: stopped.probes },
        verify: verifyProbe().verify,
        verifyBlob: verifyBlobProbe().verifyBlob,
      })
      expect(again.changed).toBe(false)
      expect(again.lima).toEqual({ vm })
      expect(stopped.calls.control).toContainEqual(["--tty=false", "start", vm])
      expect(stopped.calls.control.some((args) => args.includes("create"))).toBe(false)

      const nextDigest = "sha256:" + "c".repeat(64)
      const nextReference = reference.slice(0, reference.lastIndexOf("@") + 1) + nextDigest
      const updateProbe = limaProbe({
        image: { stdout: JSON.stringify([{ Id: bareImageId, RepoDigests: [nextReference] }]) },
      })
      const updated = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference: nextReference,
        backend: "lima",
        lima: { platform: "darwin", command: updateProbe.probes },
        verify: verifyProbe().verify,
        verifyBlob: verifyBlobProbe().verifyBlob,
      })
      expect(updated).toMatchObject({ changed: true, backend: "lima", digest: nextDigest })
      expect(updateProbe.calls.control.some((args) => args.includes("create"))).toBe(false)
      expect(JSON.parse(yield* read(path.join(tmp.path, "opencyber-runtime.jsonc"))).image).toMatchObject({
        reference: nextReference,
        digest: nextDigest,
      })
    }),
  ))

test("a failure after creating a Lima VM deletes only that VM; a reused VM is never deleted", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      const templateFile = path.join(tmp.path, "toolbox.yaml")
      yield* write(templateFile, template)
      const failedInfo = { code: 1, stderr: "podman: command not found" }
      const probe = limaProbe({ initial: [], info: failedInfo })
      const error = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference,
        backend: "lima",
        lima: {
          platform: "darwin",
          template: templateFile,
          sha256: sha256(template),
          command: probe.probes,
        },
        verify: verifyProbe().verify,
        verifyBlob: verifyBlobProbe().verifyBlob,
      }).pipe(Effect.flip)
      expect(error.message).toContain("does not run Podman")
      expect(error.message).toContain("created Lima VM was deleted")
      expect(probe.calls.control).toContainEqual(["--tty=false", "delete", "--force", vm])
      expect(yield* Effect.promise(() => Bun.file(path.join(tmp.path, "opencyber-runtime.jsonc")).exists())).toBe(
        false,
      )

      // A managed VM that fails an update is reused, never deleted.
      yield* write(path.join(tmp.path, "opencyber-runtime.jsonc"), managed())
      const reuseProbe = limaProbe({ info: failedInfo })
      const reuseError = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference: "registry.example.test/opencyber/toolbox@" + "sha256:" + "c".repeat(64),
        backend: "lima",
        lima: { platform: "darwin", command: reuseProbe.probes },
        verify: verifyProbe().verify,
        verifyBlob: verifyBlobProbe().verifyBlob,
      }).pipe(Effect.flip)
      expect(reuseError.message).toContain("does not run Podman")
      expect(reuseProbe.calls.control.some((args) => args.includes("delete"))).toBe(false)
      expect(reuseProbe.instances().some((instance) => instance.name === vm)).toBe(true)

      const createFailure = limaProbe({ initial: [], create: { code: 1, stderr: "template rejected" } })
      const createError = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference,
        backend: "lima",
        lima: {
          platform: "darwin",
          template: templateFile,
          sha256: sha256(template),
          command: createFailure.probes,
        },
        verify: verifyProbe().verify,
        verifyBlob: verifyBlobProbe().verifyBlob,
      }).pipe(Effect.flip)
      expect(createError.message).toContain("template rejected")
      expect(createFailure.calls.control.some((args) => args.includes("delete"))).toBe(false)
    }),
  ))

test("Lima shutdown stops only the managed VM and never deletes it", () =>
  scopedRun(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
        const probe = limaProbe()
        const runtime = ForkCyberRuntimeLima.make(
          store,
          tmp.path,
          ForkCyberRuntimeConfig.effective(managed({ lima: { vm: "lab-lima" } })),
          { command: probe.probes.podman, control: probe.probes.control },
        )
        yield* runtime.shutdown()
        expect(probe.calls.control).toEqual([["--tty=false", "stop", "lab-lima"]])
        expect(probe.calls.control.some((args) => args.includes("delete"))).toBe(false)
      }),
    ),
  ))

// The shared B2 lifecycle through the Lima adapter with an in-memory Podman. It proves admission, evidence,
// cancellation and cleanup, but it is not a capability claim for a real Lima VM.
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
      return Deferred.await(container.stopped).pipe(Effect.timeout("30 seconds"), Effect.as(result({})))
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
          .filter(
            (container) =>
              filter === undefined ||
              Object.entries(container.labels).some(([key, value]) => key + "=" + value === filter),
          )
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
      if (args.includes("--version")) return result({ stdout: "limactl version 2.2.0\n" })
      if (args.includes("list"))
        return result({ stdout: JSON.stringify({ name: vm, status: "Running" }) })
      if (args.includes("start") || args.includes("stop") || args.includes("delete")) return result({})
      return result({ code: 1, stderr: "unexpected fake Lima call" })
    })
  return { command, control, containers }
}

test("the Lima backend conforms to the shared runtime lifecycle with a fake Podman", () =>
  Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
        const fake = fakePodman()
        const runtime = ForkCyberRuntimeLima.make(store, tmp.path, ForkCyberRuntimeConfig.effective(managed()), {
          command: fake.command,
          control: fake.control,
        })
        const owner = "lima-conformance-" + crypto.randomUUID()
        const other = "lima-other-" + crypto.randomUUID()
        const ensured = yield* runtime.ensure()
        expect(ensured).toMatchObject({ backend: "lima", engine: "podman", ready: true })
        expect(yield* runtime.ensure()).toEqual(ensured)
        expect(yield* runtime.status(owner)).toEqual([])

        const done = yield* runtime.run({ ...assessment, owner }, { argv: ["true"] })
        expect(done.exit_code).toBe(0)
        expect((yield* store.executions(owner)).find((item) => item.id === done.execution)!.status).toBe(
          "completed",
        )
        expect((yield* store.artifacts(owner, done.execution)).map((item) => item.kind)).toContain("kali.stdout")
        expect(yield* runtime.status(owner)).toEqual([])

        const job = yield* runtime
          .run({ ...assessment, owner }, { argv: ["sleep", "60"] })
          .pipe(Effect.forkChild({ startImmediately: true }))
        yield* Effect.gen(function* () {
          while (!(yield* runtime.status(owner)).some((item) => item.kind === "environment" && item.running))
            yield* Effect.sleep("50 millis")
        }).pipe(Effect.timeout("20 seconds"))
        expect(Exit.isSuccess(yield* Effect.exit(Fiber.await(job).pipe(Effect.timeout("1 second"))))).toBe(false)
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

const realVm = process.env.OPENCYBER_TEST_LIMA_VM
const realImage = process.env.OPENCYBER_TEST_KALI_IMAGE
const realLima = process.platform === "darwin" && realVm ? test : test.skip
const realLifecycle = process.platform === "darwin" && realVm && realImage ? test : test.skip

realLima(
  "the real Lima VM answers podman info",
  async () => {
    const probes = ForkCyberRuntimeProbe.lima({ vm: realVm! })
    const info = await Effect.runPromise(probes.podman(["info", "--format", "json"]))
    expect(info.code).toBe(0)
    const parsed = await Effect.runPromise(ForkCyberRuntimePodman.parseInfo(info.stdout))
    expect(parsed.host).toBeDefined()
  },
  120000,
)

realLima(
  "cancelling a Lima command kills limactl without stopping the VM",
  async () => {
    const cancelled = await Effect.runPromise(
      Effect.exit(
        ForkCyberRuntimeLima.run(
          ["--tty=false", "shell", realVm!, "--", "sleep", "60"],
          undefined,
          60000,
        ).pipe(Effect.timeout("500 millis")),
      ),
    )
    expect(Exit.isFailure(cancelled)).toBe(true)
    const probes = ForkCyberRuntimeProbe.lima({ vm: realVm! })
    const info = await Effect.runPromise(probes.podman(["info", "--format", "json"]))
    expect(info.code).toBe(0)
  },
  120000,
)

realLifecycle(
  "the real Lima VM runs a network:none lifecycle with the configured test image",
  async () => {
    const normalized = /^[a-f0-9]{64}$/i.test(realImage!.trim())
      ? "sha256:" + realImage!.trim().toLowerCase()
      : realImage!.trim()
    await Effect.runPromise(
      Effect.scoped(
        Effect.gen(function* () {
          const tmp = yield* tmpdirScoped()
          yield* ForkCyberRuntimeLima.start(realVm!)
          const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
          const config = Schema.decodeUnknownSync(ForkCyberKali.Config)({
            backend: "lima",
            lima: { vm: realVm! },
            image: normalized,
            network: { kind: "none" },
          })
          const runtime = ForkCyberRuntimeLima.make(store, tmp.path, config)
          const owner = "lima-real-" + crypto.randomUUID()
          const fixture = crypto.randomUUID()
          yield* store.start({
            id: fixture,
            owner,
            session: assessment.session,
            tool: "fixture",
            agent: assessment.agent,
            input: {},
          })
          const input = yield* store.artifact(owner, fixture, "input", Buffer.from("lima-input"), "text/plain")
          const result = yield* runtime.run({ ...assessment, owner }, {
            argv: ["sh", "-c", "cat in.txt > out.txt"],
            inputs: [{ name: "in.txt", artifact: input[0]!.id }],
            outputs: ["out.txt"],
          })
          expect(result.exit_code).toBe(0)
          expect(result.files).toHaveLength(1)
          expect((yield* store.readArtifact(owner, result.files[0]!.artifact)).bytes.toString()).toBe("lima-input")

          const job = yield* runtime
            .run({ ...assessment, owner }, { argv: ["sleep", "60"] })
            .pipe(Effect.forkChild({ startImmediately: true }))
          yield* Effect.gen(function* () {
            while (!(yield* runtime.status(owner)).some((item) => item.kind === "environment" && item.running))
              yield* Effect.sleep("100 millis")
          }).pipe(Effect.timeout("20 seconds"))
          expect(Exit.isSuccess(yield* Effect.exit(Fiber.await(job).pipe(Effect.timeout("1 second"))))).toBe(false)
          const stopped = yield* runtime.stop(owner)
          expect(stopped.removed.length).toBeGreaterThan(0)
          expect(Exit.isFailure(yield* Fiber.await(job))).toBe(true)
          yield* runtime.shutdown()
        }),
      ),
    )
  },
  300000,
)

const realTemplate = process.env.OPENCYBER_TEST_LIMA_TEMPLATE
const managedStart = process.platform === "darwin" && realTemplate ? test : test.skip

managedStart(
  "the gated managed start creates, proves and deletes a unique Lima VM",
  async () => {
    const name = "opencyber-test-" + crypto.randomUUID().slice(0, 8)
    await Effect.runPromise(
      Effect.gen(function* () {
        const content = yield* Effect.promise(() => Bun.file(realTemplate!).text())
        const validation = ForkCyberRuntimeLima.validateTemplate(content)
        expect(validation.ok).toBe(true)
        yield* ForkCyberRuntimeLima.create(name, path.resolve(realTemplate!))
        yield* ForkCyberRuntimeLima.start(name)
        const probes = ForkCyberRuntimeProbe.lima({ vm: name })
        const info = yield* probes.podman(["info", "--format", "json"])
        expect(info.code).toBe(0)
      }).pipe(Effect.ensuring(ForkCyberRuntimeLima.remove(name).pipe(Effect.ignore))),
    )
  },
  600000,
)
