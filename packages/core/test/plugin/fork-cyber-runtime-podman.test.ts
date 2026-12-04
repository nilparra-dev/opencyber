import { expect, test } from "bun:test"
import { Effect, Exit, Fiber, Schema, Scope } from "effect"
import path from "node:path"
import { ForkCyberKali } from "@opencode/core/fork-cyber/kali"
import { ForkCyberNetwork } from "@opencode/core/fork-cyber/network"
import { ForkCyberRuntimeConfig } from "@opencode/core/fork-cyber/runtime-config"
import { ForkCyberRuntimeDocker } from "@opencode/core/fork-cyber/runtime/docker"
import { ForkCyberRuntimeInstall } from "@opencode/core/fork-cyber/runtime-install"
import { ForkCyberRuntimePodman } from "@opencode/core/fork-cyber/runtime/podman"
import { ForkCyberRuntimeProbe } from "@opencode/core/fork-cyber/runtime-probe"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import * as RuntimeFixture from "../fixture/fork-cyber-runtime"
import { tmpdirScoped } from "../fixture/tmpdir"

const digest = `sha256:${"a".repeat(64)}`
const imageId = `sha256:${"b".repeat(64)}`
const bareImageId = "b".repeat(64)
const otherDigest = `sha256:${"d".repeat(64)}`
const reference = `registry.example.test/opencyber/toolbox@${digest}`
const otherReference = `registry.example.test/opencyber/toolbox@${otherDigest}`

const managed = (overrides: Partial<ForkCyberRuntimeConfig.Config> = {}): ForkCyberRuntimeConfig.Config => ({
  format: ForkCyberRuntimeConfig.FORMAT,
  backend: "podman",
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
  owner: "podman-owner",
  session: "podman-session",
  agent: "build",
  manifest: {
    engagement: "podman-lab",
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
const result = (value: { code?: number; stdout?: string; stderr?: string }) => ({
  code: value.code ?? 0,
  stdout: Buffer.from(value.stdout ?? ""),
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

type Script = {
  info?: { code?: number; stderr?: string; stdout?: string }
  unshare?: { code?: number; stderr?: string }
  image?: { code?: number; stdout?: string; stderr?: string }
  network?: { code?: number; name?: string }
  run?: { code?: number; stdout?: string; stderr?: string }
  pull?: { code?: number; stderr?: string }
}

function podmanProbe(script: Script = {}) {
  const calls: string[][] = []
  const podman: ForkCyberRuntimeProbe.Docker = (args) =>
    Effect.sync(() => {
      calls.push([...args])
      if (args[0] === "info") return result(script.info ?? { stdout: podmanInfo() })
      if (args[0] === "unshare") return result(script.unshare ?? {})
      if (args[0] === "pull") return result(script.pull ?? {})
      if (args[0] === "network")
        return result({ code: script.network?.code, stdout: script.network?.name ?? String(args.at(-1)) })
      if (args[0] === "image" && args[1] === "inspect")
        return result(script.image ?? { stdout: JSON.stringify([{ Id: bareImageId, RepoDigests: [reference] }]) })
      if (args[0] === "run") return result(script.run ?? { stdout: "0\n" })
      return result({ code: 1, stderr: "unexpected Podman call" })
    })
  return { calls, podman }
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

const check = (report: ForkCyberRuntimeConfig.Report, name: string) =>
  report.podman.checks.find((item) => item.name === name)

// Every Effect test below may acquire a temporary directory or a store scope. This keeps the tests on the plain
// Bun runner while still releasing those resources.
const scopedRun = <A, E>(effect: Effect.Effect<A, E, Scope.Scope>) => Effect.runPromise(Effect.scoped(effect))

const podmanTest = process.env.OPENCYBER_TEST_RUNTIME === "podman" && RuntimeFixture.image ? test : test.skip

test("Podman normalizes bare image IDs and tolerates missing RepoDigests", () => {
  expect(ForkCyberRuntimePodman.normalizeImageID(bareImageId)).toBe(imageId)
  expect(ForkCyberRuntimePodman.normalizeImageID(imageId)).toBe(imageId)
  expect(ForkCyberRuntimePodman.imageArgument(imageId)).toBe(bareImageId)
  expect(ForkCyberRuntimePodman.normalizeImageID("sha256:not-hex")).toBe("sha256:not-hex")
  const parsed = Effect.runSync(
    ForkCyberRuntimeProbe.parseInspect(Buffer.from(JSON.stringify([{ Id: bareImageId, RepoDigests: null }])), "podman"),
  )
  expect(parsed).toEqual({ Id: imageId, RepoDigests: [] })
  expect(
    Effect.runSync(ForkCyberRuntimeProbe.parseInspect(Buffer.from(JSON.stringify([{ Id: imageId }])), "podman")),
  ).toEqual({ Id: imageId, RepoDigests: [] })
})

test("Podman translates Docker flags without changing their meaning", () => {
  const config = Schema.decodeUnknownSync(ForkCyberKali.Config)({
    backend: "podman",
    image: imageId,
    network: { kind: "none" },
    memory_mb: 512,
    cpus: 1,
  })
  const args = ForkCyberRuntimePodman.createArgs({
    name: "opencyber-test",
    owner: "owner",
    policy: "policy",
    config,
    execution: "execution",
    timeout: 60000,
    networkName: "none",
    options: { kind: "guard", addresses: { target: ["192.0.2.10", "2001:db8::10"] } },
  })
  expect(args).toContain("--add-host")
  expect(args).toContain("target:192.0.2.10")
  expect(args).toContain("target:2001:db8::10")
  expect(args).not.toContain("target=192.0.2.10")
  expect(args).toEqual(
    expect.arrayContaining([
      "--security-opt",
      "no-new-privileges",
      "--cap-drop",
      "all",
      "--read-only-tmpfs=false",
      "--cgroup-conf",
      "memory.swap.max=0",
      "--cap-add",
      "NET_ADMIN",
    ]),
  )
  expect(args.join(" ")).toContain("notmpcopyup")
  expect(args).not.toContain("--memory-swap")
  expect(args).not.toContain("no-new-privileges:true")
  expect(args.at(-2)).toBe(bareImageId)
  expect(args.at(-1)).toBe("180")

  const workload = ForkCyberRuntimePodman.createArgs({
    name: "opencyber-test",
    owner: "owner",
    policy: "policy",
    config,
    execution: "execution",
    timeout: 60000,
    networkName: "none",
    options: {
      kind: "environment",
      network: "container:guard",
      addresses: { target: ["192.0.2.10"] },
    },
  })
  // The workload shares the guard network namespace but keeps its own /etc/hosts, so Podman pins hosts there too.
  expect(workload).toEqual(expect.arrayContaining(["--add-host", "target:192.0.2.10"]))
  expect(workload).toEqual(expect.arrayContaining(["--network", "container:guard"]))
})

test("Docker's argv is unchanged by the shared lifecycle", () => {
  const config = Schema.decodeUnknownSync(ForkCyberKali.Config)({
    image: imageId,
    network: { kind: "scoped", name: "audit-lab" },
    memory_mb: 512,
    cpus: 1,
  })
  const expected = [
    "create",
    "--name",
    "opencyber-test",
    "--pull",
    "never",
    "--label",
    "org.opencyber.environment=owner",
    "--label",
    "org.opencyber.kind=environment",
    "--label",
    "org.opencyber.policy=policy",
    "--label",
    "org.opencyber.execution=execution",
    "--network",
    "container:guard",
    "--read-only",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges:true",
    "--user",
    "1000:1000",
    "--cpus",
    "1",
    "--memory",
    "512m",
    "--memory-swap",
    "512m",
    "--pids-limit",
    "128",
    "--ulimit",
    "nofile=1024:1024",
    "--tmpfs",
    "/work:rw,nosuid,nodev,noexec,size=128m,mode=0700,uid=1000,gid=1000",
    "--tmpfs",
    "/tmp:rw,nosuid,nodev,noexec,size=32m,mode=1777",
    "--shm-size",
    "16m",
    "--log-driver",
    "none",
    "--workdir",
    "/work",
    "--env",
    "HOME=/work",
    "--env",
    "TMPDIR=/tmp",
    "--entrypoint",
    "/bin/sleep",
    imageId,
    "180",
  ]
  expect(
    ForkCyberRuntimeDocker.createArgs({
      name: "opencyber-test",
      owner: "owner",
      policy: "policy",
      config,
      execution: "execution",
      timeout: 60000,
      networkName: "audit-lab",
      options: { kind: "environment", network: "container:guard" },
    }),
  ).toEqual(expected)
})

test("Podman denies its routable resolver while Docker's policy stays byte-for-byte unchanged", () => {
  const manifest = {
    engagement: "dns-lab",
    authorized_by: "operator",
    authorization_ref: "offline-fixture",
    scope: { domains: ["target"], cidrs: [], excluded: [] },
    rules_of_engagement: {
      no_dos: true,
      max_rps: 1,
      window: "test",
      contact: "operator",
      network: {
        connections_per_second: 100,
        packets_per_second: 10000,
        bytes_per_job: 1024,
        bytes_total: 1024,
        duration_ms: 60000,
      },
    },
  }
  const addresses = { target: ["192.0.2.10"] }
  const podman = ForkCyberNetwork.policy(manifest, addresses, ["10.0.2.3", "2001:db8::53"])
  expect(podman).toContain("ip daddr 10.0.2.3 udp dport 53 counter drop")
  expect(podman).toContain("ip daddr 10.0.2.3 tcp dport 53 counter drop")
  expect(podman).toContain("ip6 daddr 2001:db8::53 udp dport 53 counter drop")
  const docker = ForkCyberNetwork.policy(manifest, addresses)
  expect(docker).not.toContain("dport 53")
  // A resolver the engagement explicitly declares as a DNS service stays an allowed destination.
  const explicit = {
    ...manifest,
    scope: {
      ...manifest.scope,
      services: [{ target: "target", protocol: "udp" as const, ports: [53] }],
    },
  }
  const allowed = ForkCyberNetwork.policy(explicit, addresses, ["192.0.2.10"])
  expect(allowed).not.toContain("ip daddr 192.0.2.10 udp dport 53 counter drop")
})

test("Podman recognizes its own vanished-environment errors", () => {
  for (const text of [
    "Error: no such object: abc",
    "Error: no such container abc",
    "Error: container state improper",
    "Error: container abc is not running",
    "Error: can only create exec sessions on running containers",
  ])
    expect(ForkCyberRuntimePodman.environmentGone(Buffer.from(text))).toBe(true)
  expect(ForkCyberRuntimePodman.environmentGone(Buffer.from("permission denied"))).toBe(false)
  expect(ForkCyberRuntimePodman.environmentGone(Buffer.from(""))).toBe(false)
})

test("a managed config selects Podman and effective() carries the backend", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      yield* write(path.join(tmp.path, "opencyber-runtime.jsonc"), managed())
      const loaded = yield* ForkCyberRuntimeConfig.load(tmp.path)
      expect(loaded).toMatchObject({ status: "ready", source: "managed" })
      if (loaded.status !== "ready") return
      expect(loaded.config.backend).toBe("podman")
      expect(ForkCyberRuntimeConfig.effective(managed()).backend).toBe("podman")
      const runtime = ForkCyberKali.manager(
        yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite")),
        tmp.path,
        loaded.config,
      )
      expect(runtime.backend).toBe("podman")
    }),
  ))

test("legacy opencyber-kali.jsonc still maps to Docker and never claims a backend", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      yield* write(path.join(tmp.path, "opencyber-kali.jsonc"), { image: imageId, network: { kind: "none" } })
      const loaded = yield* ForkCyberRuntimeConfig.load(tmp.path)
      expect(loaded).toMatchObject({ status: "ready", source: "legacy", managed: false })
      if (loaded.status !== "ready") return
      expect(loaded.config.backend).toBe("docker")
    }),
  ))

test("a configured Podman that is missing is a hard error with a doctor repair", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      const file = path.join(tmp.path, "opencyber-runtime.jsonc")
      yield* write(file, managed())
      const probe = podmanProbe({ info: { code: 1, stderr: "podman: command not found" } })
      const report = yield* ForkCyberRuntimeConfig.status(tmp.path, {
        podman: probe.podman,
        verify: verifyProbe().verify,
      })
      expect(report).toMatchObject({
        backend: "podman",
        ok: false,
        ready: false,
        engine: { name: "podman", status: "unavailable" },
        image: { status: "not_checked" },
      })
      expect(report.repair.join(" ")).toContain("Install rootless Podman")
      expect(report.repair.join(" ")).toContain("never falls back to Docker")
      expect(probe.calls.some((args) => args[0] === "image")).toBe(false)
    }),
  ))

const doctorCase = (name: string, host: Record<string, unknown>, expected: string, unshare = false) =>
  test(`doctor reports ${name}`, () =>
    scopedRun(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        yield* write(path.join(tmp.path, "opencyber-runtime.jsonc"), managed())
        const probe = podmanProbe({
          info: { stdout: podmanInfo(host) },
          unshare: unshare ? { code: 1, stderr: "newuidmap: not found" } : {},
        })
        const report = yield* ForkCyberRuntimeConfig.doctor(tmp.path, {
          podman: probe.podman,
          verify: verifyProbe().verify,
        })
        expect(check(report, expected)?.status).toBe("fail")
        expect(report.ok).toBe(false)
        expect(report.ready).toBe(false)
        expect(report.repair.join(" ")).toContain(expected)
      }),
    ))

test("Podman 4.9 host.pasta metadata satisfies the rootless-network check", async () => {
  const info = await Effect.runPromise(
    ForkCyberRuntimePodman.parseInfo(
      Buffer.from(
        podmanInfo({
          rootlessNetworkCmd: undefined,
          pasta: { executable: "/usr/bin/pasta" },
        }),
      ),
    ),
  )
  const check = ForkCyberRuntimePodman.readiness(info, true).find((item) => item.name === "rootless-network")
  expect(check?.status).toBe("pass")
})

doctorCase("a missing subuid mapping", { idMappings: { uidmap: [], gidmap: [] } }, "subuid")
doctorCase("cgroup v1", { cgroupVersion: "v1" }, "cgroup-v2")
doctorCase("missing memory and pids controllers", { cgroupControllers: ["cpu"] }, "cgroup-controllers")
doctorCase("CNI instead of netavark", { networkBackend: "cni" }, "netavark")
doctorCase("no aardvark DNS backend", { networkBackendInfo: { backend: "netavark" } }, "aardvark-dns")
doctorCase("no pasta or slirp4netns", { rootlessNetworkCmd: "none" }, "rootless-network")
doctorCase("a remote Podman service", { serviceIsRemote: true }, "local")
doctorCase("a rootful Podman service", { security: { rootless: false, seccompEnabled: true } }, "rootless")
doctorCase("disabled seccomp", { security: { rootless: true, seccompEnabled: false } }, "seccomp")
doctorCase("missing newuidmap/newgidmap", {}, "newuidmap", true)

test("doctor runs one disclosed capability probe; status never starts a container", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      yield* write(path.join(tmp.path, "opencyber-runtime.jsonc"), managed())
      const statusProbe = podmanProbe()
      const status = yield* ForkCyberRuntimeConfig.status(tmp.path, {
        podman: statusProbe.podman,
        verify: verifyProbe().verify,
      })
      expect(status.ready).toBe(true)
      expect(status.podman.rootless).toBe(true)
      expect(status.podman.seccomp).toBe(true)
      expect(status.local_effects).not.toContain(
        "disposable Podman capability probe (one short-lived container, no network)",
      )
      expect(statusProbe.calls.some((args) => args[0] === "run")).toBe(false)

      const doctorProbe = podmanProbe()
      const doctor = yield* ForkCyberRuntimeConfig.doctor(tmp.path, {
        podman: doctorProbe.podman,
        verify: verifyProbe().verify,
      })
      expect(doctor.ready).toBe(true)
      expect(doctor.podman.rootless).toBe(true)
      expect(doctor.local_effects).toContain(
        "disposable Podman capability probe (one short-lived container, no network)",
      )
      expect(doctorProbe.calls.some((args) => args[0] === "run")).toBe(true)
      expect(check(doctor, "capability")?.status).toBe("pass")
      expect(doctor.podman.log_driver).toBe("none")
    }),
  ))

test("doctor reports a failed capability probe without pretending the runtime is ready", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      yield* write(path.join(tmp.path, "opencyber-runtime.jsonc"), managed())
      const probe = podmanProbe({ run: { code: 126, stderr: "cannot set memory.swap.max" } })
      const report = yield* ForkCyberRuntimeConfig.doctor(tmp.path, {
        podman: probe.podman,
        verify: verifyProbe().verify,
      })
      expect(check(report, "capability")?.status).toBe("fail")
      expect(report.ready).toBe(false)
      expect(report.repair.join(" ")).toContain("capability probe failed")
    }),
  ))

test("Podman reports a missing image, a digest mismatch and a missing scoped network", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      const file = path.join(tmp.path, "opencyber-runtime.jsonc")
      yield* write(file, managed())
      const missing = podmanProbe({ image: { code: 1, stderr: "no such image" } })
      const missingReport = yield* ForkCyberRuntimeConfig.status(tmp.path, {
        podman: missing.podman,
        verify: verifyProbe().verify,
      })
      expect(missingReport.image.status).toBe("missing")
      expect(missingReport.repair.join(" ")).toContain("not present")

      const wrong = podmanProbe({
        image: { stdout: JSON.stringify([{ Id: bareImageId, RepoDigests: [otherReference] }]) },
      })
      const wrongReport = yield* ForkCyberRuntimeConfig.status(tmp.path, {
        podman: wrong.podman,
        verify: verifyProbe().verify,
      })
      expect(wrongReport.digest.status).toBe("mismatch")
      expect(wrongReport.repair.join(" ")).toContain("registry digest")

      yield* write(file, managed({ network: { kind: "scoped", name: "audit-lab" } }))
      const noNetwork = podmanProbe({ network: { code: 1 } })
      const networkReport = yield* ForkCyberRuntimeConfig.status(tmp.path, {
        podman: noNetwork.podman,
        verify: verifyProbe().verify,
        podmanScoped: true,
      })
      expect(networkReport.network).toMatchObject({ status: "missing", name: "audit-lab" })
      expect(networkReport.repair.join(" ")).toContain("audit-lab")
    }),
  ))

test("rootless Podman refuses scoped networking before a lock, budget or execution record", () =>
  scopedRun(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
        const config = Schema.decodeUnknownSync(ForkCyberKali.Config)({
          backend: "podman",
          image: imageId,
          network: { kind: "scoped", name: "audit-lab" },
        })
        const runtime = ForkCyberRuntimePodman.make(store, tmp.path, config, { scoped: false })
        const error = yield* runtime.run(assessment, { argv: ["true"] }).pipe(Effect.flip)
        expect(error.message).toContain("unsupported")
        expect(yield* store.executions(assessment.owner)).toEqual([])
        expect((yield* store.exportArchive(assessment.owner)).network_budget).toEqual([])
        expect(runtime.backend).toBe("podman")
        // The refusal is before every container command, so this test needs no Podman executable.
        yield* runtime.shutdown()
      }),
    ),
  ))

test("the installer refuses a missing Podman before cosign, a pull or a config write", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      const probe = podmanProbe({ info: { code: 1, stderr: "podman: command not found" } })
      const verify = verifyProbe()
      const error = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference,
        backend: "podman",
        podman: probe.podman,
        verify: verify.verify,
      }).pipe(Effect.flip)
      expect(error.message).toContain("Podman is unavailable")
      expect(error.message).toContain("opencyber runtime doctor")
      expect(verify.calls).toEqual([])
      expect(probe.calls.map((call) => call[0])).toEqual(["info"])
      expect(yield* Effect.promise(() => Bun.file(path.join(tmp.path, "opencyber-runtime.jsonc")).exists())).toBe(false)
    }),
  ))

test("the installer records the Podman backend, normalizes a bare image ID and requires the same backend", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      const file = path.join(tmp.path, "opencyber-runtime.jsonc")
      const probe = podmanProbe()
      const verify = verifyProbe()
      const installed = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference,
        backend: "podman",
        podman: probe.podman,
        verify: verify.verify,
      })
      expect(installed).toMatchObject({ changed: true, backend: "podman", image_id: imageId })
      expect(verify.calls).toHaveLength(1)
      const stored = JSON.parse(yield* read(file))
      expect(stored).toMatchObject({
        backend: "podman",
        image: { reference, digest, id: imageId },
        signature: { image_id: imageId, digest },
      })

      const again = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference,
        backend: "podman",
        podman: podmanProbe().podman,
        verify: verifyProbe().verify,
      })
      expect(again.changed).toBe(false)

      const dockerVerify = verifyProbe()
      const switched = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference,
        backend: "docker",
        docker: podmanProbe().podman,
        verify: dockerVerify.verify,
      })
      expect(switched.changed).toBe(true)
      expect(switched.backend).toBe("docker")
      expect(dockerVerify.calls).toHaveLength(1)
    }),
  ))

podmanTest(
  "the real Podman backend runs the daemonless none lifecycle, evidence, admission, cleanup and shutdown",
  () =>
    Effect.runPromise(
      Effect.scoped(
        Effect.gen(function* () {
          const tmp = yield* tmpdirScoped()
          const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
          const runtime = ForkCyberKali.manager(store, tmp.path, RuntimeFixture.config())
          const owner = `podman-conformance-${crypto.randomUUID()}`
          const ensured = yield* runtime.ensure()
          expect(ensured).toMatchObject({ backend: "podman", engine: "podman", ready: true })
          expect(yield* runtime.ensure()).toEqual(ensured)

          const result = yield* runtime.run({ ...assessment, owner }, { argv: ["true"] })
          expect(result.exit_code).toBe(0)
          expect((yield* store.executions(owner)).find((item) => item.id === result.execution)!.status).toBe(
            "completed",
          )
          expect((yield* store.artifacts(owner, result.execution)).map((item) => item.kind)).toContain("kali.stdout")
          expect(yield* runtime.status(owner)).toEqual([])

          const job = yield* runtime
            .run({ ...assessment, owner }, { argv: ["sleep", "60"] })
            .pipe(Effect.forkChild({ startImmediately: true }))
          yield* Effect.gen(function* () {
            while (!(yield* runtime.status(owner)).some((item) => item.kind === "environment" && item.running))
              yield* Effect.sleep("100 millis")
          }).pipe(Effect.timeout("20 seconds"))
          const early = yield* Effect.exit(Fiber.await(job).pipe(Effect.timeout("1 second")))
          expect(Exit.isSuccess(early)).toBe(false)
          const second = yield* runtime.run({ ...assessment, owner }, { argv: ["true"] }).pipe(Effect.exit)
          expect(Exit.isFailure(second)).toBe(true)
          expect((yield* runtime.stop(owner)).removed.length).toBeGreaterThan(0)
          expect(Exit.isFailure(yield* Fiber.await(job))).toBe(true)
          expect(yield* runtime.status(owner)).toEqual([])
          yield* runtime.shutdown()
        }),
      ),
    ),
  120000,
)
