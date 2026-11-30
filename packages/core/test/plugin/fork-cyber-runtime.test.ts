import { describe, expect, test } from "bun:test"
import { Deferred, Effect, Fiber, Schema } from "effect"
import { ForkCyberDiagnostics } from "@opencode/core/fork-cyber/diagnostics"
import { ForkCyberRuntime } from "@opencode/core/fork-cyber/runtime"
import { ForkCyberRuntimeDocker } from "@opencode/core/fork-cyber/runtime/docker"
import { ForkCyberRuntimeFake } from "@opencode/core/fork-cyber/runtime/fake"

const image = `sha256:${"a".repeat(64)}`
const otherImage = `sha256:${"c".repeat(64)}`
const scope = "owner-1"
const reference = `registry.example.test:5000/team/app@sha256:${"b".repeat(64)}`
const config = Schema.decodeUnknownSync(ForkCyberRuntime.Config)({ image, network: { kind: "none" } })

const result = (code = 0, stdout = "", stderr = ""): ForkCyberRuntimeDocker.CliResult => ({
  stdout: Buffer.from(stdout),
  stderr: Buffer.from(stderr),
  code,
  truncated: { stdout: false, stderr: false },
})

type Reply = ForkCyberRuntimeDocker.CliResult | ForkCyberRuntimeDocker.CliFailure

// The adapter takes its CLI as a parameter, so a test can prove the exact argument order and error mapping without
// Docker on the machine.
function script(replies: Reply[]) {
  const calls: string[][] = []
  const cli: ForkCyberRuntimeDocker.Cli = (args) =>
    Effect.suspend(() => {
      calls.push([...args])
      const reply = replies.shift()
      if (reply === undefined)
        return Effect.fail({ _tag: "spawn", message: `docker ${args[0] ?? "command"} was not scripted` })
      return "_tag" in reply ? Effect.fail(reply) : Effect.succeed(reply)
    })
  return { calls, cli }
}

const diagnostic = (error: unknown) =>
  error instanceof ForkCyberDiagnostics.Failure ? error.diagnostic : undefined

const inspected = (digests: readonly string[]) =>
  result(0, JSON.stringify([{ Id: otherImage, RepoDigests: digests }]))

describe("runtime contract", () => {
  test("configuration pins the image and bounds resources", () => {
    expect(ForkCyberRuntime.limits(config)).toEqual({
      memory_mb: 512,
      cpus: 1,
      work_mb: 128,
      executable_work: false,
      profile_timeout_ms: 300000,
      default_job_timeout_ms: 60000,
      input_artifact_bytes: 2 * 1024 * 1024,
      combined_input_base64_bytes: 4 * 1024 * 1024,
      input_files: 16,
      output_files: 16,
    })
    const decode = Schema.decodeUnknownSync(ForkCyberRuntime.Config)
    expect(() => decode({ ...config, image: "opencyber-kali:latest" })).toThrow()
    expect(() => decode({ ...config, network: { kind: "scoped", name: "../audit" } })).toThrow()
    expect(() => decode({ ...config, memory_mb: 0 })).toThrow()
    expect(ForkCyberRuntime.limits({ ...config, memory_mb: 1024, cpus: 2 })).toMatchObject({
      memory_mb: 1024,
      cpus: 2,
    })
  })

  test("the fake adapter covers the lifecycle without spawning", async () => {
    const fake = ForkCyberRuntimeFake.make()
    expect((await Effect.runPromise(fake.runtime.ensure())).state).toBe("ready")
    expect((await Effect.runPromise(fake.runtime.ensure())).state).toBe("ready")
    expect((await Effect.runPromise(fake.runtime.status())).state).toBe("ready")
    const pulled = await Effect.runPromise(fake.runtime.pull(reference))
    expect(pulled.reference).toBe(reference)
    expect(pulled.repo_digests).toEqual([reference])
    expect(await Effect.runPromise(fake.runtime.network(scope))).toEqual({ engagement: scope, kind: "none" })
    const job = await Effect.runPromise(
      fake.runtime.run({ scope, argv: ["true"], outputs: ["out.txt"] }),
    )
    expect(job.exit_code).toBe(0)
    expect(job.files.map((file) => file.name)).toEqual(["out.txt"])
    await Effect.runPromise(fake.runtime.stop(scope))
    await Effect.runPromise(fake.runtime.shutdown())
    expect(fake.state.status.state).toBe("stopped")
    const failure = await Effect.runPromise(fake.runtime.run({ scope, argv: ["true"] }).pipe(Effect.flip))
    expect(diagnostic(failure)).toMatchObject({ category: "not_configured", kind: "configuration" })
    expect((await Effect.runPromise(fake.runtime.ensure())).state).toBe("ready")
    expect(fake.calls.map((call) => call.operation)).toEqual([
      "ensure",
      "ensure",
      "status",
      "pull",
      "network",
      "run",
      "stop",
      "shutdown",
      "run",
      "ensure",
    ])
  })

  test("the fake adapter refuses an invalid digest and reports configured results", async () => {
    const fake = ForkCyberRuntimeFake.make({ result: { exit_code: 7, stdout: Buffer.from("failed") } })
    const invalid = await Effect.runPromise(fake.runtime.pull("team/app:latest").pipe(Effect.flip))
    expect(diagnostic(invalid)?.category).toBe("invalid_input")
    const job = await Effect.runPromise(fake.runtime.run({ scope, argv: ["false"] }))
    expect(job.exit_code).toBe(7)
    expect(job.stdout.toString()).toBe("failed")
    const unavailable = ForkCyberRuntimeFake.make({
      status: { backend: "fake", state: "unavailable", version: null, reason: "image missing" },
    })
    const failure = await Effect.runPromise(unavailable.runtime.ensure().pipe(Effect.flip))
    expect(diagnostic(failure)?.message).toBe("image missing")
  })
})

describe("docker arguments", () => {
  test("createArgs matches the kali workload profile", () => {
    expect(
      ForkCyberRuntimeDocker.createArgs({
        name: "container",
        scope,
        job: "job-1",
        image,
        network: { engagement: scope, kind: "none" },
        timeout: 60000,
        config,
      }),
    ).toEqual([
      "create",
      "--name",
      "container",
      "--pull",
      "never",
      "--label",
      "org.opencyber.environment=owner-1",
      "--label",
      "org.opencyber.runtime.job=job-1",
      "--label",
      "org.opencyber.kind=environment",
      "--label",
      "org.opencyber.execution=job-1",
      "--network",
      "none",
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
      image,
      "180",
    ])
  })

  test("createArgs uses the scoped network and explicit limits", () => {
    const scoped = Schema.decodeUnknownSync(ForkCyberRuntime.Config)({
      image,
      network: { kind: "scoped", name: "audit-lab" },
      memory_mb: 1024,
      work_mb: 64,
      cpus: 2,
      timeout_ms: 900000,
      executable_work: true,
    })
    const args = ForkCyberRuntimeDocker.createArgs({
      name: "container",
      scope,
      job: "job-1",
      image,
      network: { engagement: scope, kind: "scoped", name: "audit-lab" },
      timeout: 900000,
      config: scoped,
    })
    expect(args[args.indexOf("--network") + 1]).toBe("audit-lab")
    expect(args).toContain("/work:rw,nosuid,nodev,exec,size=64m,mode=0700,uid=1000,gid=1000")
    expect(args[args.indexOf("--cpus") + 1]).toBe("2")
    expect(args[args.indexOf("--memory") + 1]).toBe("1024m")
    expect(args.at(-1)).toBe("1020")
  })

  test("exec, transfer and stop arguments are fixed at the adapter boundary", () => {
    expect(ForkCyberRuntimeDocker.execArgs("container", 300, ["true"])).toEqual([
      "exec",
      "container",
      "timeout",
      "--signal=TERM",
      "--kill-after=2s",
      "--",
      "0.3s",
      "true",
    ])
    expect(ForkCyberRuntimeDocker.inputArgs("container", [{ name: "a.txt", base64: "QQ==" }])).toEqual([
      "exec",
      "-i",
      "container",
      "python3",
      "-I",
      "-c",
      expect.any(String),
      JSON.stringify([{ name: "a.txt", base64: "QQ==" }]),
    ])
    expect(ForkCyberRuntimeDocker.outputArgs("container", "out.txt")).toEqual([
      "exec",
      "container",
      "python3",
      "-I",
      "-c",
      expect.any(String),
      "out.txt",
    ])
    expect(ForkCyberRuntimeDocker.stopArgs(scope)).toEqual([
      "ps",
      "-aq",
      "--filter",
      "label=org.opencyber.environment=owner-1",
    ])
  })
})

describe("docker error mapping", () => {
  test("process and deadline failures keep a category and a recovery step", () => {
    const spawn = ForkCyberRuntimeDocker.translate("runtime.ensure", {
      _tag: "spawn",
      message: "spawn docker ENOENT",
    })
    expect(spawn.diagnostic).toMatchObject({ category: "not_configured", kind: "configuration" })
    expect(spawn.diagnostic.message).toContain("Docker is not available")
    const timeout = ForkCyberRuntimeDocker.translate("runtime.run", { _tag: "timeout" })
    expect(timeout.diagnostic).toMatchObject({ category: "tool_failure", kind: "interruption" })
    expect(timeout.diagnostic.message).toContain("exceeded its deadline")
    const interrupted = ForkCyberRuntimeDocker.translate("runtime.run", { _tag: "interrupted" })
    expect(interrupted.diagnostic.category).toBe("tool_failure")
  })

  test("a nonzero docker exit keeps the bounded stderr", () => {
    const failure = ForkCyberRuntimeDocker.commandFailure("runtime.pull", result(125, "", "denied"))
    expect(failure.diagnostic).toMatchObject({ category: "tool_failure", kind: "internal" })
    expect(failure.diagnostic.message).toBe("Docker exited 125: denied")
  })
})

describe("docker adapter", () => {
  test("pull verifies the digest the daemon recorded", async () => {
    const { calls, cli } = script([result(0, "Status: pulled"), inspected([reference])])
    const runtime = ForkCyberRuntimeDocker.make(config, { cli })
    const pulled = await Effect.runPromise(runtime.pull(reference))
    expect(pulled).toEqual({
      reference,
      digest: `sha256:${"b".repeat(64)}`,
      id: otherImage,
      repo_digests: [reference],
      status: "pulled",
    })
    expect(calls).toEqual([
      ["pull", reference],
      ["image", "inspect", reference],
    ])
  })

  test("pull refuses an invalid reference before any docker call", async () => {
    const { calls, cli } = script([])
    const runtime = ForkCyberRuntimeDocker.make(config, { cli })
    const failure = await Effect.runPromise(runtime.pull("team/app:latest").pipe(Effect.flip))
    expect(diagnostic(failure)?.category).toBe("invalid_input")
    expect(calls).toEqual([])
  })

  test("pull maps a registry failure to transport and a missing digest to capture", async () => {
    const registry = script([result(1, "", "manifest unknown")])
    const failure = await Effect.runPromise(
      ForkCyberRuntimeDocker.make(config, { cli: registry.cli }).pull(reference).pipe(Effect.flip),
    )
    expect(diagnostic(failure)?.category).toBe("target_unreachable")
    const mismatch = script([result(0), inspected([`${reference.split("@")[0]}@sha256:${"d".repeat(64)}`])])
    const captured = await Effect.runPromise(
      ForkCyberRuntimeDocker.make(config, { cli: mismatch.cli }).pull(reference).pipe(Effect.flip),
    )
    expect(diagnostic(captured)).toMatchObject({ category: "tool_failure", kind: "capture" })
    expect(diagnostic(captured)?.message).toContain("did not record")
  })

  test("ensure is idempotent and status explains an unavailable daemon", async () => {
    const ready = script([
      result(0, "29.1.2\n"),
      result(0, `${image}\n`),
      result(0, "29.1.2\n"),
      result(0, `${image}\n`),
    ])
    const runtime = ForkCyberRuntimeDocker.make(config, { cli: ready.cli })
    expect(await Effect.runPromise(runtime.ensure())).toEqual({
      backend: "docker",
      state: "ready",
      version: "29.1.2",
      reason: null,
    })
    expect(await Effect.runPromise(runtime.ensure())).toEqual({
      backend: "docker",
      state: "ready",
      version: "29.1.2",
      reason: null,
    })
    expect(ready.calls).toHaveLength(4)
    const down = script([result(1, "", "Cannot connect to the Docker daemon")])
    const failure = await Effect.runPromise(
      ForkCyberRuntimeDocker.make(config, { cli: down.cli }).ensure().pipe(Effect.flip),
    )
    expect(diagnostic(failure)).toMatchObject({ category: "not_configured", kind: "configuration" })
    expect(diagnostic(failure)?.message).toContain("Cannot connect")
    const status = await Effect.runPromise(
      ForkCyberRuntimeDocker.make(config, { cli: script([result(1, "", "down")]).cli }).status(),
    )
    expect(status).toMatchObject({ state: "unavailable", version: null, reason: "Docker daemon is unavailable: down" })
  })

  test("status reports a missing or replaced image without failing", async () => {
    const missing = script([result(0, "29.1.2"), result(1, "", "No such image")])
    expect(await Effect.runPromise(ForkCyberRuntimeDocker.make(config, { cli: missing.cli }).status())).toMatchObject({
      state: "unavailable",
      version: "29.1.2",
    })
    const replaced = script([result(0, "29.1.2"), result(0, otherImage)])
    const status = await Effect.runPromise(ForkCyberRuntimeDocker.make(config, { cli: replaced.cli }).status())
    expect(status.reason).toContain("does not match")
  })

  test("network verifies the scoped network and returns an inert handle otherwise", async () => {
    const none = script([])
    expect(await Effect.runPromise(ForkCyberRuntimeDocker.make(config, { cli: none.cli }).network(scope))).toEqual({
      engagement: scope,
      kind: "none",
    })
    expect(none.calls).toEqual([])
    const scoped = Schema.decodeUnknownSync(ForkCyberRuntime.Config)({
      image,
      network: { kind: "scoped", name: "audit-lab" },
    })
    const inspectedNetwork = script([result(0, "audit-lab\n")])
    expect(
      await Effect.runPromise(ForkCyberRuntimeDocker.make(scoped, { cli: inspectedNetwork.cli }).network(scope)),
    ).toEqual({ engagement: scope, kind: "scoped", name: "audit-lab" })
    expect(inspectedNetwork.calls).toEqual([["network", "inspect", "--format", "{{.Name}}", "audit-lab"]])
    const absent = script([result(1, "", "No such network")])
    const failure = await Effect.runPromise(
      ForkCyberRuntimeDocker.make(scoped, { cli: absent.cli }).network(scope).pipe(Effect.flip),
    )
    expect(diagnostic(failure)?.category).toBe("not_configured")
    const reserved = Schema.decodeUnknownSync(ForkCyberRuntime.Config)({
      image,
      network: { kind: "scoped", name: "host" },
    })
    const never = script([])
    const refused = await Effect.runPromise(
      ForkCyberRuntimeDocker.make(reserved, { cli: never.cli }).network(scope).pipe(Effect.flip),
    )
    expect(diagnostic(refused)?.message).toBe("Use a dedicated scoped audit network")
    expect(never.calls).toEqual([])
  })

  test("run creates, starts, executes, captures outputs and removes the container", async () => {
    const { calls, cli } = script([
      result(0),
      result(0),
      result(0),
      result(0, "hello", "diagnostic"),
      result(0),
      result(0),
    ])
    const runtime = ForkCyberRuntimeDocker.make(config, { cli })
    const job = await Effect.runPromise(
      runtime.run({
        scope,
        argv: ["true"],
        inputs: [{ name: "a.txt", bytes: Buffer.from("A") }],
        outputs: ["out.txt"],
      }),
    )
    const name = calls[0]![calls[0]!.indexOf("--name") + 1]!
    expect(calls[1]).toEqual(["start", name])
    expect(calls[2]!.slice(0, 6)).toEqual(["exec", "-i", name, "python3", "-I", "-c"])
    expect(JSON.parse(calls[2]!.at(-1)!)).toEqual([{ name: "a.txt", base64: "QQ==" }])
    expect(calls[3]).toEqual(ForkCyberRuntimeDocker.execArgs(name, 60000, ["true"]))
    expect(calls[4]!.slice(0, 5)).toEqual(["exec", name, "python3", "-I", "-c"])
    expect(calls[4]!.at(-1)).toBe("out.txt")
    expect(calls[5]).toEqual(["rm", "-f", name])
    expect(job).toMatchObject({
      container: name,
      image,
      network: { engagement: scope, kind: "none" },
      exit_code: 0,
      timed_out: false,
    })
    expect(job.stdout.toString()).toBe("hello")
    expect(job.stderr.toString()).toBe("diagnostic")
    expect(job.files).toEqual([{ name: "out.txt", bytes: Buffer.from("") }])
  })

  test("run returns a nonzero exit and a timeout flag instead of masking them", async () => {
    const nonzero = script([result(0), result(0), result(7, "partial", "denied"), result(0)])
    const job = await Effect.runPromise(
      ForkCyberRuntimeDocker.make(config, { cli: nonzero.cli }).run({ scope, argv: ["false"] }),
    )
    expect(job.exit_code).toBe(7)
    expect(job.timed_out).toBe(false)
    expect(job.stdout.toString()).toBe("partial")
    const timed = script([result(0), result(0), result(124), result(0)])
    const killed = await Effect.runPromise(
      ForkCyberRuntimeDocker.make(config, { cli: timed.cli }).run({ scope, argv: ["sleep", "30"] }),
    )
    expect(killed.timed_out).toBe(true)
  })

  test("run removes the container when docker exec fails", async () => {
    const { calls, cli } = script([result(0), result(0), { _tag: "timeout" }, result(0)])
    const failure = await Effect.runPromise(
      ForkCyberRuntimeDocker.make(config, { cli }).run({ scope, argv: ["true"] }).pipe(Effect.flip),
    )
    expect(diagnostic(failure)?.category).toBe("tool_failure")
    const name = calls[0]![calls[0]!.indexOf("--name") + 1]!
    expect(calls.at(-1)).toEqual(["rm", "-f", name])
  })

  test("run removes the container when the job is interrupted", async () => {
    const calls: string[][] = []
    const executing = Deferred.makeUnsafe<void>()
    const cli: ForkCyberRuntimeDocker.Cli = (args) =>
      Effect.suspend(() => {
        calls.push([...args])
        if (args[0] === "exec") return Deferred.succeed(executing, undefined).pipe(Effect.andThen(Effect.never))
        return Effect.succeed(result(0))
      })
    await Effect.runPromise(
      Effect.gen(function* () {
        const fiber = yield* ForkCyberRuntimeDocker.make(config, { cli })
          .run({ scope, argv: ["true"] })
          .pipe(Effect.forkChild)
        yield* Deferred.await(executing)
        yield* Fiber.interrupt(fiber)
      }),
    )
    const name = calls[0]![calls[0]!.indexOf("--name") + 1]!
    expect(calls.at(-1)).toEqual(["rm", "-f", name])
  })

  test("run refuses inputs over the transfer budget before creating a container", async () => {
    const { calls, cli } = script([])
    const failure = await Effect.runPromise(
      ForkCyberRuntimeDocker.make(config, { cli })
        .run({
          scope,
          argv: ["true"],
          inputs: [{ name: "large.bin", bytes: Buffer.alloc(3_200_000) }],
        })
        .pipe(Effect.flip),
    )
    expect(diagnostic(failure)?.category).toBe("invalid_input")
    expect(calls).toEqual([])
  })

  test("stop removes only containers labelled with the scope", async () => {
    const { calls, cli } = script([result(0, "a\nb\n"), result(0), result(0)])
    await Effect.runPromise(ForkCyberRuntimeDocker.make(config, { cli }).stop(scope))
    expect(calls).toEqual([
      ["ps", "-aq", "--filter", "label=org.opencyber.environment=owner-1"],
      ["rm", "-f", "a"],
      ["rm", "-f", "b"],
    ])
    const empty = script([result(0, "  ")])
    await Effect.runPromise(ForkCyberRuntimeDocker.make(config, { cli: empty.cli }).stop(scope))
    expect(empty.calls).toHaveLength(1)
  })

  test("shutdown leaves a shared daemon alone", async () => {
    const { calls, cli } = script([])
    await Effect.runPromise(ForkCyberRuntimeDocker.make(config, { cli }).shutdown())
    expect(calls).toEqual([])
  })
})
