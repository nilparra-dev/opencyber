import { expect, test } from "bun:test"
import path from "node:path"
import { Deferred, Effect, Exit, Fiber, Schema, Scope } from "effect"
import { ForkCyberKali } from "@opencode/core/fork-cyber/kali"
import { ForkCyberRuntimeConfig } from "@opencode/core/fork-cyber/runtime-config"
import { ForkCyberRuntimeEngine } from "@opencode/core/fork-cyber/runtime/engine"
import { ForkCyberRuntimeInstall } from "@opencode/core/fork-cyber/runtime-install"
import { ForkCyberRuntimePodman } from "@opencode/core/fork-cyber/runtime/podman"
import { ForkCyberRuntimeProbe } from "@opencode/core/fork-cyber/runtime-probe"
import { ForkCyberRuntimeRemote } from "@opencode/core/fork-cyber/runtime/remote"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { tmpdirScoped } from "../fixture/tmpdir"

const digest = "sha256:" + "a".repeat(64)
const imageId = "sha256:" + "b".repeat(64)
const bareImageId = "b".repeat(64)
const reference = "registry.example.test/opencyber/toolbox@" + digest
const host = "lab.example.test"
const user = "opencyber"
const port = 2222
const identity = path.resolve("opencyber-test-id")
const knownHosts = path.resolve("opencyber-test-known-hosts")

const remote = { host, user, port, identity, known_hosts: knownHosts }
const remoteBase = { host, user }

const managed = (overrides: Partial<ForkCyberRuntimeConfig.Config> = {}): ForkCyberRuntimeConfig.Config => ({
  format: ForkCyberRuntimeConfig.FORMAT,
  backend: "remote",
  remote,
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
  owner: "remote-owner",
  session: "remote-session",
  agent: "build",
  manifest: {
    engagement: "remote-lab",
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
const result = (value: { code?: number; stdout?: string; stderr?: string } = {}) => ({
  code: value.code ?? 0,
  stdout: Buffer.from(value.stdout ?? ""),
  stderr: Buffer.from(value.stderr ?? ""),
})
const scopedRun = <A, E>(effect: Effect.Effect<A, E, Scope.Scope>) => Effect.runPromise(Effect.scoped(effect))

const podmanInfo = (hostOverrides: Record<string, unknown> = {}) =>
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
      ...hostOverrides,
    },
  })

type Outcome = { code?: number; stdout?: string; stderr?: string }
type Script = {
  ssh?: Outcome
  info?: Outcome
  unshare?: Outcome
  image?: Outcome
  pull?: Outcome
  run?: Outcome
}

function remoteProbe(script: Script = {}) {
  const calls = { ssh: [] as string[][], podman: [] as string[][] }
  const ssh: ForkCyberRuntimeProbe.Docker = (args) =>
    Effect.sync(() => {
      calls.ssh.push([...args])
      if (args[0] === "-V")
        return result(script.ssh ?? { stderr: "OpenSSH_9.6p1, OpenSSL 3.0.13 30 Jan 2024" })
      return result({ code: 1, stderr: "unexpected SSH call" })
    })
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
  return { calls, probes: { ssh, podman } }
}

function installerProbe(script: Script = {}) {
  const calls = { ssh: [] as string[][], podman: [] as string[][] }
  const events: string[] = []
  const ssh: ForkCyberRuntimeProbe.Docker = (args) =>
    Effect.sync(() => {
      calls.ssh.push([...args])
      events.push("ssh")
      if (args[0] === "-V")
        return result(script.ssh ?? { stderr: "OpenSSH_9.6p1, OpenSSL 3.0.13 30 Jan 2024" })
      return result({ code: 1, stderr: "unexpected SSH call" })
    })
  const podman: ForkCyberRuntimeProbe.Docker = (args) =>
    Effect.sync(() => {
      calls.podman.push([...args])
      events.push("podman:" + args[0])
      if (args[0] === "info") return result(script.info ?? { stdout: podmanInfo() })
      if (args[0] === "pull") return result(script.pull ?? {})
      if (args[0] === "image" && args[1] === "inspect")
        return result(script.image ?? { stdout: JSON.stringify([{ Id: bareImageId, RepoDigests: [reference] }]) })
      return result({ code: 1, stderr: "unexpected Podman call" })
    })
  return { calls, events, probes: { ssh, podman } }
}

function verifyProbe(failure?: Error, events: string[] = []) {
  const calls: ForkCyberRuntimeProbe.VerifyInput[] = []
  const verify: ForkCyberRuntimeProbe.Verify = (input) =>
    Effect.suspend(() => {
      calls.push(input)
      events.push("verify")
      return failure ? Effect.fail(failure) : Effect.void
    })
  return { calls, verify }
}

const check = (report: ForkCyberRuntimeConfig.Report, name: string) =>
  report.podman.checks.find((item) => item.name === name)

test("the SSH boundary is one fixed argv and every Podman argument is single-quoted", () => {
  expect(ForkCyberRuntimeRemote.shellQuote("a'b")).toBe("'a'\\''b'")
  expect(ForkCyberRuntimeRemote.remoteCommand(["true"])).toBe("podman 'true'")
  expect(
    ForkCyberRuntimeRemote.sshArgs(
      { host, user, port, identity, known_hosts: knownHosts },
      ForkCyberRuntimeRemote.remoteCommand(["exec", "-i", "env", "true"]),
    ),
  ).toEqual([
    "-T",
    "-o",
    "BatchMode=yes",
    "-o",
    "StrictHostKeyChecking=yes",
    "-o",
    "UserKnownHostsFile=" + knownHosts,
    "-i",
    identity,
    "-p",
    String(port),
    user + "@" + host,
    "podman 'exec' '-i' 'env' 'true'",
  ])
  expect(ForkCyberRuntimeRemote.sshArgs(remoteBase, ForkCyberRuntimeRemote.remoteCommand(["ps"]))).toEqual([
    "-T",
    "-o",
    "BatchMode=yes",
    "-o",
    "StrictHostKeyChecking=yes",
    user + "@" + host,
    "podman 'ps'",
  ])
  expect(ForkCyberRuntimeRemote.podmanArgs(remoteBase, ["exec", "-i", "env", "true"])).toEqual([
    "-T",
    "-o",
    "BatchMode=yes",
    "-o",
    "StrictHostKeyChecking=yes",
    user + "@" + host,
    "podman 'exec' '-i' 'env' 'true'",
  ])
})

test("quotes, semicolons, backticks, newlines and braces stay one literal remote argument", () => {
  const hostile = [
    "a'b",
    "x; rm -rf /",
    "`id`",
    "$(touch /tmp/opencyber-pwned)",
    "{a,b}",
    "line\nbreak",
    "  spaces  ",
    "*",
    "~",
    "--option",
    "",
  ]
  const command = ForkCyberRuntimeRemote.remoteCommand(hostile)
  expect(command).toBe(
    "podman 'a'\\''b' 'x; rm -rf /' '`id`' '$(touch /tmp/opencyber-pwned)' '{a,b}' 'line\nbreak' '  spaces  ' '*' '~' '--option' ''",
  )
  const argv = ForkCyberRuntimeRemote.sshArgs(remoteBase, command)
  const joined = argv.join(" ")
  expect(joined).not.toContain("StrictHostKeyChecking=no")
  expect(joined).not.toContain("UserKnownHostsFile=/dev/null")
  expect(argv).not.toContain("-A")
  // The two documented option pairs are present; no attacker-supplied argv can add another.
  expect(argv.filter((value) => value === "-o")).toHaveLength(2)
  expect(argv.at(-2)).toBe(user + "@" + host)
  expect(argv.at(-1)).toBe(command)
})

const posixShell = Bun.which("sh")
test.skipIf(posixShell === null)(
  "a real POSIX shell reconstructs the quoted hostile arguments byte for byte",
  () => {
    const hostile = [
      "a'b",
      "x; rm -rf /",
      "`id`",
      "$(touch /tmp/opencyber-pwned)",
      "{a,b}",
      "line\nbreak",
      "  spaces  ",
      "*",
      "~",
      "--option",
      "",
    ]
    const command =
      "set -- " + hostile.map(ForkCyberRuntimeRemote.shellQuote).join(" ") + '; printf "%s\\0" "$@"'
    const child = Bun.spawnSync([posixShell!, "-c", command])
    expect(child.exitCode).toBe(0)
    const output = new TextDecoder().decode(child.stdout)
    expect(output.split("\0").slice(0, -1)).toEqual(hostile)
  },
)

test("a managed remote config binds the host, user and optional SSH trust files", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      const file = path.join(tmp.path, "opencyber-runtime.jsonc")
      yield* write(file, managed())
      const loaded = yield* ForkCyberRuntimeConfig.load(tmp.path)
      expect(loaded).toMatchObject({ status: "ready", source: "managed" })
      if (loaded.status !== "ready") return
      expect(loaded.config.backend).toBe("remote")
      expect(loaded.config.remote).toEqual(remote)
      expect(ForkCyberRuntimeConfig.effective(managed()).remote).toEqual(remote)
      expect(ForkCyberRuntimeConfig.effective(managed({ remote: remoteBase })).remote).toEqual(remoteBase)
      const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
      expect(ForkCyberKali.manager(store, tmp.path, loaded.config).backend).toBe("remote")

      const cases: readonly [Partial<ForkCyberRuntimeConfig.Config>, string][] = [
        [{ remote: undefined }, "remote"],
        [{ backend: "docker" }, "remote"],
        [{ remote: { host, user: "root" } }, "remote.user"],
        [{ remote: { host: "bad host", user } }, "remote"],
        [{ remote: { host: "host;id", user } }, "remote"],
        [{ remote: { host, user, port: 0 } }, "remote"],
        [{ remote: { host, user, port: 70000 } }, "remote"],
        [{ remote: { host, user, identity: "id_ed25519" } }, "remote"],
        [{ remote: { host, user, known_hosts: "known_hosts" } }, "remote"],
        [{ network: { kind: "engagement" } }, "network"],
      ]
      for (const [overrides, field] of cases) {
        yield* write(file, managed(overrides))
        const invalid = yield* ForkCyberRuntimeConfig.load(tmp.path)
        expect(invalid.status).toBe("invalid_schema")
        if (invalid.status === "invalid_schema")
          expect(
            invalid.errors.some((issue) => issue.field === field || issue.field.startsWith(field + ".")),
          ).toBe(true)
      }
    }),
  ))

test("status and doctor report SSH, the remote host, Podman readiness and the signed image", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      yield* write(path.join(tmp.path, "opencyber-runtime.jsonc"), managed())
      const probe = remoteProbe()
      const verify = verifyProbe()
      const status = yield* ForkCyberRuntimeConfig.status(tmp.path, {
        remote: probe.probes,
        verify: verify.verify,
      })
      expect(status).toMatchObject({
        ok: true,
        ready: true,
        source: "managed",
        backend: "remote",
        engine: { name: "podman", cli: "ssh", status: "available" },
        remote: {
          status: "available",
          available: true,
          version: "OpenSSH_9.6p1",
          host,
          user,
          port,
          podman: "available",
          rootless: true,
        },
        image: { status: "available" },
        digest: { status: "match" },
        signature: { status: "verified" },
        network: { status: "none" },
        runtime: { backend: "remote", engine: "podman", rootless: true, checked: true },
      })
      expect(check(status, "ssh")?.status).toBe("pass")
      expect(check(status, "rootless")?.status).toBe("pass")
      expect(status.warnings.join(" ")).toContain("not a microVM")
      expect(probe.calls.ssh).toEqual([["-V"]])
      expect(probe.calls.podman.some((args) => args[0] === "run")).toBe(false)
      expect(probe.calls.podman.some((args) => args[0] === "pull")).toBe(false)
      expect(probe.calls.podman).toEqual(
        expect.arrayContaining([
          ["info", "--format", "json"],
          ["unshare", "--", "true"],
          ["image", "inspect", bareImageId],
        ]),
      )

      const doctorProbe = remoteProbe()
      const doctor = yield* ForkCyberRuntimeConfig.doctor(tmp.path, {
        remote: doctorProbe.probes,
        verify: verifyProbe().verify,
      })
      expect(doctor.ready).toBe(true)
      expect(check(doctor, "capability")?.status).toBe("pass")
      expect(doctor.local_effects).toContain(
        "disposable remote Podman capability probe (one short-lived container over SSH, no network)",
      )
      expect(doctorProbe.calls.podman.some((args) => args[0] === "run")).toBe(true)
    }),
  ))

test("a missing SSH client is a hard error and never falls back to local Docker", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      yield* write(path.join(tmp.path, "opencyber-runtime.jsonc"), managed())
      const probe = remoteProbe({ ssh: { code: 127, stderr: "ssh: command not found" } })
      const report = yield* ForkCyberRuntimeConfig.status(tmp.path, {
        remote: probe.probes,
        verify: verifyProbe().verify,
      })
      expect(report).toMatchObject({
        ok: false,
        ready: false,
        backend: "remote",
        engine: { name: "podman", cli: "ssh", status: "unavailable" },
        remote: { status: "unavailable", available: false, podman: "not_checked" },
        image: { status: "not_checked" },
      })
      expect(report.remote.error).toContain("local ssh client is unavailable")
      expect(report.repair.join(" ")).toContain("Install an OpenSSH client")
      expect(report.repair.join(" ")).toContain("never falls back to Docker")
      expect(probe.calls.podman).toEqual([])
    }),
  ))

test("a failed host-key check and a rootful remote Podman are reported without a fallback", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      yield* write(path.join(tmp.path, "opencyber-runtime.jsonc"), managed())

      const hostKey = remoteProbe({
        info: { code: 255, stderr: "Host key verification failed." },
      })
      const hostKeyReport = yield* ForkCyberRuntimeConfig.status(tmp.path, {
        remote: hostKey.probes,
        verify: verifyProbe().verify,
      })
      expect(hostKeyReport.ready).toBe(false)
      expect(hostKeyReport.remote.error).toContain("Host key verification failed")
      expect(check(hostKeyReport, "podman-info")?.status).toBe("fail")
      expect(hostKeyReport.repair.join(" ")).toContain("Host key verification failed")

      const rootful = remoteProbe({
        info: {
          stdout: podmanInfo({ security: { rootless: false, seccompEnabled: true } }),
        },
      })
      const rootfulReport = yield* ForkCyberRuntimeConfig.status(tmp.path, {
        remote: rootful.probes,
        verify: verifyProbe().verify,
      })
      expect(rootfulReport.ready).toBe(false)
      expect(rootfulReport.remote.rootless).toBe(false)
      expect(check(rootfulReport, "rootless")?.status).toBe("fail")
      expect(rootfulReport.repair.join(" ")).toContain("rootful Podman")
      expect(rootfulReport.repair.join(" ")).toContain("never falls back to local Docker")
    }),
  ))

test("remote scoped networking and engagement are refused before any container or execution", () =>
  scopedRun(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const file = path.join(tmp.path, "opencyber-runtime.jsonc")
        yield* write(file, managed({ network: { kind: "scoped", name: "audit-lab" } }))
        const probe = remoteProbe()
        const report = yield* ForkCyberRuntimeConfig.status(tmp.path, {
          remote: probe.probes,
          verify: verifyProbe().verify,
        })
        expect(report).toMatchObject({ ok: false, ready: false, network: { status: "unsupported" } })
        expect(report.network.error).toContain("Remote scoped networking")
        expect(report.repair.join(" ")).toContain("Remote scoped networking")
        expect(check(report, "scoped")?.status).toBe("fail")

        const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
        const scoped = ForkCyberRuntimeConfig.effective(
          managed({ network: { kind: "scoped", name: "audit-lab" } }),
        )
        const runProbe = remoteProbe()
        const runtime = ForkCyberRuntimeRemote.make(store, tmp.path, scoped, {
          command: (args) => Effect.fail(new Error("unexpected remote Podman call: " + args[0])),
          ssh: runProbe.probes.ssh,
        })
        expect(runtime.backend).toBe("remote")
        const scopedError = yield* runtime.run(assessment, { argv: ["true"] }).pipe(Effect.flip)
        expect(scopedError.message).toContain("Remote scoped networking")
        expect(yield* store.executions(assessment.owner)).toEqual([])

        const engaged = ForkCyberRuntimeConfig.effective(managed({ network: { kind: "engagement" } }))
        const engagement = ForkCyberRuntimeRemote.make(store, tmp.path, engaged, {
          command: (args) => Effect.fail(new Error("unexpected remote Podman call: " + args[0])),
          ssh: runProbe.probes.ssh,
        })
        const engagementError = yield* engagement.run(assessment, { argv: ["true"] }).pipe(Effect.flip)
        expect(engagementError.message).toContain("per-engagement network")
        expect(engagementError.message).toContain("remote backend")
        const handle = yield* engagement.network(assessment.owner).pipe(Effect.flip)
        expect(handle.message).toContain("per-engagement network")

        const plain = ForkCyberRuntimeRemote.make(
          store,
          tmp.path,
          ForkCyberRuntimeConfig.effective(managed()),
          {
            command: (args) => Effect.fail(new Error("unexpected remote Podman call: " + args[0])),
            ssh: runProbe.probes.ssh,
          },
        )
        const callback = yield* plain.run(assessment, { argv: ["true"], callback: true }).pipe(Effect.flip)
        expect(callback.message).toContain("requires the per-engagement network")
        expect(yield* store.executions(assessment.owner)).toEqual([])
      }),
    ),
  ))

test("the installer refuses a missing SSH client, a failed remote Podman and a rootful host before cosign", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      const configFile = path.join(tmp.path, "opencyber-runtime.jsonc")
      const base = { directory: tmp.path, reference, backend: "remote" as const }

      const missingSsh = installerProbe({ ssh: { code: 127, stderr: "ssh: command not found" } })
      const sshError = yield* ForkCyberRuntimeInstall.install({
        ...base,
        remote: { ...remoteBase, command: missingSsh.probes },
        verify: verifyProbe().verify,
      }).pipe(Effect.flip)
      expect(sshError.message).toContain("local ssh client is unavailable")
      expect(missingSsh.calls.podman).toEqual([])

      const missingPodman = installerProbe({ info: { code: 1, stderr: "podman: command not found" } })
      const podmanVerify = verifyProbe()
      const podmanError = yield* ForkCyberRuntimeInstall.install({
        ...base,
        remote: { ...remoteBase, command: missingPodman.probes },
        verify: podmanVerify.verify,
      }).pipe(Effect.flip)
      expect(podmanError.message).toContain("Remote Podman is unavailable")
      expect(podmanVerify.calls).toEqual([])
      expect(missingPodman.calls.podman.some((args) => args[0] === "pull")).toBe(false)

      const rootful = installerProbe({
        info: { stdout: podmanInfo({ security: { rootless: false, seccompEnabled: true } }) },
      })
      const rootfulVerify = verifyProbe()
      const rootfulError = yield* ForkCyberRuntimeInstall.install({
        ...base,
        remote: { ...remoteBase, command: rootful.probes },
        verify: rootfulVerify.verify,
      }).pipe(Effect.flip)
      expect(rootfulError.message).toContain("rootful Podman")
      expect(rootfulVerify.calls).toEqual([])
      expect(rootful.calls.podman.some((args) => args[0] === "pull")).toBe(false)
      expect(yield* Effect.promise(() => Bun.file(configFile).exists())).toBe(false)
    }),
  ))

test("the installer verifies, pulls, inspects and writes the remote configuration atomically", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      const settings = {
        host,
        user,
        port,
        identity: path.join(tmp.path, "id_ed25519"),
        known_hosts: path.join(tmp.path, "known_hosts"),
      }
      yield* write(settings.identity, "identity")
      yield* write(settings.known_hosts, "known-hosts")
      const probe = installerProbe()
      const events: string[] = []
      const verify = verifyProbe(undefined, events)
      const originalPush = events.push.bind(events)
      const installProbe = {
        ssh: (args: readonly string[]) => {
          originalPush("ssh")
          return probe.probes.ssh(args)
        },
        podman: (args: readonly string[]) => {
          originalPush("podman:" + args[0])
          return probe.probes.podman(args)
        },
      }
      const installed = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference,
        backend: "remote",
        remote: { ...settings, command: installProbe },
        verify: verify.verify,
      })
      expect(installed).toMatchObject({
        changed: true,
        backend: "remote",
        remote: settings,
        image_id: imageId,
        digest,
      })
      expect(events).toEqual(["ssh", "podman:info", "verify", "podman:pull", "podman:image"])
      expect(verify.calls).toHaveLength(1)
      const stored = JSON.parse(yield* read(path.join(tmp.path, "opencyber-runtime.jsonc")))
      expect(stored).toMatchObject({
        backend: "remote",
        remote: settings,
        image: { reference, digest, id: imageId },
        signature: { image_id: imageId, digest },
      })

      const again = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference,
        backend: "remote",
        remote: { ...settings, command: installerProbe().probes },
        verify: verifyProbe().verify,
      })
      expect(again.changed).toBe(false)
      expect(again.remote).toEqual(settings)

      // The CLI always passes a remote object, but after a managed install the host flags may be omitted; the
      // installer reuses the recorded host and still proves SSH and rootless Podman.
      const reusedProbe = installerProbe()
      const reused = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference,
        backend: "remote",
        remote: { command: reusedProbe.probes },
        verify: verifyProbe().verify,
      })
      expect(reused.changed).toBe(false)
      expect(reused.remote).toEqual(settings)
      expect(reusedProbe.calls.ssh).toEqual([["-V"]])
      expect(reusedProbe.calls.podman[0]).toEqual(["info", "--format", "json"])
    }),
  ))

test("the installer refuses partial, missing and unreadable remote settings before SSH", () =>
  scopedRun(
    Effect.gen(function* () {
      const tmp = yield* tmpdirScoped()
      const configFile = path.join(tmp.path, "opencyber-runtime.jsonc")
      const probe = installerProbe()
      const base = { directory: tmp.path, reference, backend: "remote" as const, verify: verifyProbe().verify }

      const missing = yield* ForkCyberRuntimeInstall.install({
        ...base,
        remote: { command: probe.probes },
      }).pipe(Effect.flip)
      expect(missing.message).toContain("--remote-host")
      expect(missing.message).toContain("--remote-user")

      const partial = yield* ForkCyberRuntimeInstall.install({
        ...base,
        remote: { host, command: probe.probes },
      }).pipe(Effect.flip)
      expect(partial.message).toContain("both --remote-host and --remote-user")

      const root = yield* ForkCyberRuntimeInstall.install({
        ...base,
        remote: { host, user: "root", command: probe.probes },
      }).pipe(Effect.flip)
      expect(root.message).toContain("must not be root")

      const absentIdentity = yield* ForkCyberRuntimeInstall.install({
        ...base,
        remote: {
          host,
          user,
          identity: path.join(tmp.path, "missing-id"),
          command: probe.probes,
        },
      }).pipe(Effect.flip)
      expect(absentIdentity.message).toContain("not readable")
      expect(probe.calls.ssh).toEqual([])

      const misplaced = yield* ForkCyberRuntimeInstall.install({
        directory: tmp.path,
        reference,
        backend: "docker",
        remote: { host, user, command: probe.probes },
        docker: probe.probes.podman,
        verify: verifyProbe().verify,
      }).pipe(Effect.flip)
      expect(misplaced.message).toContain("require --backend remote")
      expect(probe.calls.podman).toEqual([])

      const scopedProbe = installerProbe()
      const scoped = yield* ForkCyberRuntimeInstall.install({
        ...base,
        network: { kind: "scoped", name: "audit-lab" },
        remote: { ...remoteBase, command: scopedProbe.probes },
      }).pipe(Effect.flip)
      expect(scoped.message).toContain("Remote scoped networking is unsupported")
      expect(scopedProbe.calls.ssh).toEqual([])
      expect(scopedProbe.calls.podman).toEqual([])
      expect(yield* Effect.promise(() => Bun.file(configFile).exists())).toBe(false)
    }),
  ))

// The shared B2 lifecycle through the remote adapter with an in-memory Podman. It proves admission, evidence,
// cancellation and cleanup; it is not a capability claim for a real remote host.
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
  const ssh: ForkCyberRuntimeRemote.Probe = (args) =>
    Effect.sync(() =>
      args[0] === "-V"
        ? result({ stderr: "OpenSSH_9.6p1" })
        : result({ code: 1, stderr: "unexpected fake SSH call" }),
    )
  return { command, ssh, containers }
}

test("the remote backend conforms to the shared runtime lifecycle with a fake Podman", () =>
  Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
        const fake = fakePodman()
        const runtime = ForkCyberRuntimeRemote.make(
          store,
          tmp.path,
          ForkCyberRuntimeConfig.effective(managed()),
          { command: fake.command, ssh: fake.ssh },
        )
        const owner = "remote-conformance-" + crypto.randomUUID()
        const other = "remote-other-" + crypto.randomUUID()
        const ensured = yield* runtime.ensure()
        expect(ensured).toMatchObject({ backend: "remote", engine: "podman", ready: true })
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

const realHost = process.env.OPENCYBER_TEST_REMOTE_HOST
const realUser = process.env.OPENCYBER_TEST_REMOTE_USER ?? "opencyber"
const realPort = process.env.OPENCYBER_TEST_REMOTE_PORT
const realIdentity = process.env.OPENCYBER_TEST_REMOTE_IDENTITY
const realKnownHosts = process.env.OPENCYBER_TEST_REMOTE_KNOWN_HOSTS
const realImage = process.env.OPENCYBER_TEST_KALI_IMAGE
const realSettings = {
  host: realHost ?? "",
  user: realUser,
  ...(realPort === undefined ? {} : { port: Number(realPort) }),
  ...(realIdentity === undefined ? {} : { identity: realIdentity }),
  ...(realKnownHosts === undefined ? {} : { known_hosts: realKnownHosts }),
}
const realRemote = realHost ? test : test.skip
const realLifecycle = realHost && realImage ? test : test.skip

realRemote(
  "the real remote host answers ssh and rootless podman info",
  async () => {
    const probes = ForkCyberRuntimeProbe.remote(realSettings)
    const info = await Effect.runPromise(probes.podman(["info", "--format", "json"]))
    expect(info.code).toBe(0)
    const parsed = await Effect.runPromise(ForkCyberRuntimePodman.parseInfo(info.stdout))
    expect(parsed.host.rootless ?? parsed.host.security?.rootless).toBe(true)
  },
  120000,
)

realLifecycle(
  "the real remote host runs a network:none lifecycle with the configured test image",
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
            backend: "remote",
            remote: realSettings,
            image: normalized,
            network: { kind: "none" },
          })
          const runtime = ForkCyberRuntimeRemote.make(store, tmp.path, config)
          const owner = "remote-real-" + crypto.randomUUID()
          const fixture = crypto.randomUUID()
          yield* store.start({
            id: fixture,
            owner,
            session: assessment.session,
            tool: "fixture",
            agent: assessment.agent,
            input: {},
          })
          const input = yield* store.artifact(owner, fixture, "input", Buffer.from("remote-input"), "text/plain")
          const result = yield* runtime.run({ ...assessment, owner }, {
            argv: ["sh", "-c", "cat in.txt > out.txt"],
            inputs: [{ name: "in.txt", artifact: input[0]!.id }],
            outputs: ["out.txt"],
          })
          expect(result.exit_code).toBe(0)
          expect(result.files).toHaveLength(1)
          expect((yield* store.readArtifact(owner, result.files[0]!.artifact)).bytes.toString()).toBe("remote-input")
          expect((yield* runtime.stop(owner)).evidence_preserved).toBe(true)
        }),
      ),
    )
  },
  300000,
)
