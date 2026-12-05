import { expect, test } from "bun:test"
import { Effect, Exit, Fiber, Schema } from "effect"
import path from "node:path"
import { ForkCyberKali } from "@opencode/core/fork-cyber/kali"
import { ForkCyberRuntimeDocker } from "@opencode/core/fork-cyber/runtime/docker"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import * as RuntimeFixture from "../fixture/fork-cyber-runtime"
import { tmpdirScoped } from "../fixture/tmpdir"

const assessment = {
  owner: "runtime-owner",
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
const config = Schema.decodeUnknownSync(ForkCyberKali.Config)({
  image: `sha256:${"a".repeat(64)}`,
  network: { kind: "none" },
})

const fakeFixture = (options?: ForkCyberKali.FakeOptions) =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
    const runtime = ForkCyberKali.manager(store, tmp.path, config, { backend: "fake", fake: options })
    return { runtime, store, profile: tmp.path }
  })

const waitForRunning = (runtime: ForkCyberKali.Runtime, owner: string) =>
  Effect.gen(function* () {
    while (!(yield* runtime.status(owner)).some((item) => item.kind === "environment" && item.running))
      yield* Effect.sleep("50 millis")
  }).pipe(Effect.timeout("20 seconds"))

test("fake runtime ensures idempotently and reports backend state", () =>
  Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { runtime } = yield* fakeFixture()
        expect(yield* runtime.status()).toMatchObject({
          backend: "fake",
          ready: false,
          daemon: "available",
          image: "available",
          network: "none",
        })
        const first = yield* runtime.ensure()
        expect(first).toMatchObject({ backend: "fake", ready: true })
        expect(yield* runtime.ensure()).toEqual(first)
        expect(yield* runtime.status()).toEqual(first)
        expect(yield* runtime.status(assessment.owner)).toEqual([])
        expect(yield* runtime.diagnose()).toMatchObject({
          checked: true,
          daemon: "available",
          image: "available",
          network: "none",
        })
        yield* runtime.shutdown()
        expect((yield* runtime.status()).ready).toBe(false)
      }),
    ),
  ))

const hostConfig = Schema.decodeUnknownSync(ForkCyberKali.Config)({
  image: `sha256:${"a".repeat(64)}`,
  network: { kind: "host" },
})

const hostAssessment = {
  ...assessment,
  manifest: {
    ...assessment.manifest,
    rules_of_engagement: {
      ...assessment.manifest.rules_of_engagement,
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

test("fake runtime reports host networking and runs a job without a scoped reservation", () =>
  Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
        const runtime = ForkCyberKali.manager(store, tmp.path, hostConfig, {
          backend: "fake",
          fake: { results: [{ exit_code: 0, stdout: "live", stderr: "", files: [] }] },
        })
        yield* runtime.ensure()
        expect(yield* runtime.status()).toMatchObject({ network: "host" })
        expect(yield* runtime.diagnose()).toMatchObject({ network: "host" })
        const result = yield* runtime.run(hostAssessment, { argv: ["true"] })
        expect(result.network).toEqual({ kind: "host", reservation: 0 })
      }),
    ),
  ))

test("fake runtime runs a scripted job, writes the same evidence kinds and clears status", () =>
  Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { runtime, store } = yield* fakeFixture({
          results: [
            {
              exit_code: 0,
              stdout: "captured",
              stderr: "diagnostic",
              files: [{ name: "result.bin", bytes: Buffer.from([0, 255, 13, 10]) }],
            },
          ],
        })
        yield* runtime.ensure()
        const result = yield* runtime.run(assessment, { argv: ["true"], outputs: ["result.bin"] })
        expect(result.exit_code).toBe(0)
        expect((yield* store.readArtifact(assessment.owner, result.stdout)).bytes.toString()).toBe("captured")
        expect((yield* store.readArtifact(assessment.owner, result.stderr)).bytes.toString()).toBe("diagnostic")
        expect(result.files).toHaveLength(1)
        expect((yield* store.readArtifact(assessment.owner, result.files[0]!.artifact)).bytes).toEqual(
          Buffer.from([0, 255, 13, 10]),
        )
        expect(result.completion_evidence).toEqual([result.evidence])
        expect((yield* store.executions(assessment.owner)).find((item) => item.id === result.execution)!.status).toBe(
          "completed",
        )
        expect((yield* store.artifacts(assessment.owner, result.execution)).map((item) => item.kind).sort()).toEqual(
          ["input", "kali.file", "kali.stderr", "kali.stdout", "output"].sort(),
        )
        expect(yield* runtime.status(assessment.owner)).toEqual([])
      }),
    ),
  ))

test("fake runtime uses an injected handler and archives a nonzero exit as an error", () =>
  Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { runtime, store } = yield* fakeFixture({
          handler: ({ input }) =>
            input.argv[0] === "fail"
              ? Effect.succeed({ exit_code: 7, stdout: "handler", stderr: "failed" })
              : Effect.succeed({ exit_code: 0 }),
        })
        yield* runtime.ensure()
        const result = yield* runtime.run(assessment, { argv: ["fail"] })
        expect(result.exit_code).toBe(7)
        expect((yield* store.readArtifact(assessment.owner, result.stdout)).bytes.toString()).toBe("handler")
        expect((yield* store.executions(assessment.owner))[0]!.status).toBe("error")
        expect(result.completion_evidence).toEqual([])
      }),
    ),
  ))

test("fake runtime scrubs leased values and exposes the capture hook", () =>
  Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { runtime, store } = yield* fakeFixture({
          results: [
            {
              exit_code: 0,
              stdout: "value=secret-value",
              files: [{ name: "copy.bin", bytes: "secret-value" }],
            },
          ],
        })
        const result = yield* runtime.run(
          assessment,
          { argv: ["true"], outputs: ["copy.bin"] },
          {
            tool: "cyber_services",
            parse: ({ execution, exit_code, files }) => Effect.succeed({ execution, exit_code, files: files.length }),
          },
          [{ name: "secret.txt", value: Buffer.from("secret-value") }],
        )
        expect((yield* store.readArtifact(assessment.owner, result.stdout)).bytes.toString()).toBe("value=[CREDENTIAL]")
        expect((yield* store.readArtifact(assessment.owner, result.files[0]!.artifact)).bytes.toString()).toBe(
          "[CREDENTIAL]",
        )
        expect(result.capture).toEqual({ execution: result.execution, exit_code: 0, files: 1 })
      }),
    ),
  ))

test("fake runtime admits one job per owner, isolates owners and stops only its own jobs", () =>
  Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { runtime, store } = yield* fakeFixture({
          handler: ({ input }) =>
            input.argv[0] === "sh"
              ? Effect.sleep(30000).pipe(Effect.as({ exit_code: 0 }))
              : Effect.succeed({ exit_code: 0, stdout: "ok" }),
        })
        yield* runtime.ensure()
        const first = { ...assessment, owner: "owner-a" }
        const second = { ...assessment, owner: "owner-b" }
        const job = yield* runtime
          .run(first, { argv: ["sh", "-c", "sleep 30"] })
          .pipe(Effect.forkChild({ startImmediately: true }))
        yield* waitForRunning(runtime, first.owner)
        expect((yield* runtime.status(first.owner)).some((item) => item.running)).toBe(true)
        expect(Exit.isFailure(yield* runtime.run(first, { argv: ["true"] }).pipe(Effect.exit))).toBe(true)
        const other = yield* runtime.run(second, { argv: ["true"] })
        expect(other.exit_code).toBe(0)
        expect(yield* runtime.status(second.owner)).toEqual([])
        const stopped = yield* runtime.stop(first.owner)
        expect(stopped).toEqual({ removed: [expect.any(String)], evidence_preserved: true })
        expect(yield* runtime.status(first.owner)).toEqual([])
        expect(Exit.isFailure(yield* Fiber.await(job))).toBe(true)
        expect((yield* store.executions(first.owner)).every((item) => item.status === "error")).toBe(true)
        expect(yield* runtime.stop(first.owner)).toEqual({ removed: [], evidence_preserved: true })
      }),
    ),
  ))

test("fake runtime shares admission and status with another manager for the same store and profile", () =>
  Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { runtime, store, profile } = yield* fakeFixture({
          handler: ({ input }) =>
            input.argv[0] === "sh"
              ? Effect.sleep(30000).pipe(Effect.as({ exit_code: 0 }))
              : Effect.succeed({ exit_code: 0 }),
        })
        const other = ForkCyberKali.manager(store, profile, config, { backend: "fake" })
        const job = yield* runtime
          .run(assessment, { argv: ["sh", "-c", "sleep 30"] })
          .pipe(Effect.forkChild({ startImmediately: true }))
        yield* waitForRunning(runtime, assessment.owner)
        expect((yield* other.status(assessment.owner)).some((item) => item.running)).toBe(true)
        expect(Exit.isFailure(yield* other.run(assessment, { argv: ["true"] }).pipe(Effect.exit))).toBe(true)
        expect((yield* other.stop(assessment.owner)).removed).toHaveLength(1)
        expect(Exit.isFailure(yield* Fiber.await(job))).toBe(true)
      }),
    ),
  ))

test("fake runtime refuses shutdown while a job is active and clears idle state afterwards", () =>
  Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { runtime } = yield* fakeFixture({
          handler: ({ input }) =>
            input.argv[0] === "sh"
              ? Effect.sleep(30000).pipe(Effect.as({ exit_code: 0 }))
              : Effect.succeed({ exit_code: 0 }),
        })
        yield* runtime.ensure()
        const job = yield* runtime
          .run(assessment, { argv: ["sh", "-c", "sleep 30"] })
          .pipe(Effect.forkChild({ startImmediately: true }))
        yield* waitForRunning(runtime, assessment.owner)
        expect(Exit.isFailure(yield* runtime.shutdown().pipe(Effect.exit))).toBe(true)
        yield* runtime.stop(assessment.owner)
        expect(Exit.isFailure(yield* Fiber.await(job))).toBe(true)
        yield* runtime.shutdown()
        expect((yield* runtime.status()).ready).toBe(false)
        expect(yield* runtime.ensure()).toMatchObject({ ready: true })
      }),
    ),
  ))

test("a vanished environment is a failed job, not a command exit", () => {
  expect(
    ForkCyberRuntimeDocker.environmentGone(Buffer.from("Error response from daemon: No such container: abc")),
  ).toBe(true)
  expect(
    ForkCyberRuntimeDocker.environmentGone(Buffer.from("Error response from daemon: Container abc is not running")),
  ).toBe(true)
  expect(ForkCyberRuntimeDocker.environmentGone(Buffer.from("Error: No such object: abc"))).toBe(true)
  expect(ForkCyberRuntimeDocker.environmentGone(Buffer.from("permission denied"))).toBe(false)
  expect(ForkCyberRuntimeDocker.environmentGone(Buffer.from(""))).toBe(false)
})

test("manager returns the Docker runtime by default and selects the fake backend explicitly", () =>
  Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store } = yield* fakeFixture()
        const docker = ForkCyberKali.manager(store, path.join("profile"), config)
        expect(docker.backend).toBe("docker")
        expect(typeof docker.run).toBe("function")
        expect(typeof docker.status).toBe("function")
        expect(typeof docker.cleanup).toBe("function")
        expect(typeof ForkCyberKali.command).toBe("function")
        expect(typeof ForkCyberKali.diagnose).toBe("function")
        const fake = ForkCyberKali.manager(store, path.join("profile"), config, { backend: "fake" })
        expect(fake.backend).toBe("fake")
        yield* fake.ensure()
        const result = yield* fake.run(assessment, { argv: ["true"] })
        expect(result.exit_code).toBe(0)
      }),
    ),
  ))

// Shared contract checks. The fake half runs everywhere; the Docker half is opt-in through OPENCYBER_TEST_KALI_IMAGE.
const conformance = (
  runtime: ForkCyberKali.Runtime,
  store: ForkCyberKali.Store,
  owners: { owner: string; other: string },
) =>
  Effect.gen(function* () {
    const ensured = yield* runtime.ensure()
    expect(ensured.ready).toBe(true)
    expect(yield* runtime.ensure()).toEqual(ensured)
    expect(yield* runtime.status()).toEqual(ensured)
    expect(yield* runtime.diagnose()).toMatchObject({ checked: true, daemon: "available", image: "available" })
    expect(yield* runtime.status(owners.owner)).toEqual([])

    const result = yield* runtime.run({ ...assessment, owner: owners.owner }, { argv: ["true"] })
    expect(result.exit_code).toBe(0)
    expect((yield* store.readArtifact(owners.owner, result.stdout)).bytes.length).toBe(0)
    expect((yield* store.readArtifact(owners.owner, result.stderr)).bytes.length).toBe(0)
    expect((yield* store.executions(owners.owner)).find((item) => item.id === result.execution)!.status).toBe(
      "completed",
    )
    expect(yield* runtime.status(owners.owner)).toEqual([])

    const job = yield* runtime
      .run({ ...assessment, owner: owners.owner }, { argv: ["sh", "-c", "sleep 60"] })
      .pipe(Effect.forkChild({ startImmediately: true }))
    yield* waitForRunning(runtime, owners.owner)
    const early = yield* Effect.exit(Fiber.await(job).pipe(Effect.timeout("1 second")))
    expect(Exit.isSuccess(early)).toBe(false)
    expect(
      Exit.isFailure(yield* runtime.run({ ...assessment, owner: owners.owner }, { argv: ["true"] }).pipe(Effect.exit)),
    ).toBe(true)
    const other = yield* runtime.run({ ...assessment, owner: owners.other }, { argv: ["true"] })
    expect(other.exit_code).toBe(0)
    const stopped = yield* runtime.stop(owners.owner)
    expect(stopped.removed.length).toBeGreaterThan(0)
    expect(yield* runtime.status(owners.owner)).toEqual([])
    expect(Exit.isFailure(yield* Fiber.await(job))).toBe(true)
    expect(yield* runtime.status(owners.other)).toEqual([])
    yield* runtime.shutdown()
  })

test("fake backend conforms to the runtime contract", () =>
  Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { runtime, store } = yield* fakeFixture({
          handler: ({ input }) =>
            input.argv[0] === "sh"
              ? Effect.sleep(30000).pipe(Effect.as({ exit_code: 0 }))
              : Effect.succeed({ exit_code: 0 }),
        })
        yield* conformance(runtime, store, { owner: "conformance-owner", other: "conformance-other" })
      }),
    ),
  ))

RuntimeFixture.real(
  `${RuntimeFixture.engine} backend conforms to the runtime contract`,
  async () => {
    await Effect.runPromise(
      Effect.scoped(
        Effect.gen(function* () {
          const tmp = yield* tmpdirScoped()
          const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
          const runtime = RuntimeFixture.manager(store, tmp.path)
          const owners = {
            owner: `runtime-${RuntimeFixture.engine}-${crypto.randomUUID()}`,
            other: `runtime-other-${crypto.randomUUID()}`,
          }
          yield* Effect.addFinalizer(() =>
            Effect.all([runtime.stop(owners.owner), runtime.stop(owners.other)], { discard: true }).pipe(Effect.orDie),
          )
          yield* conformance(runtime, store, owners)
        }),
      ),
    )
  },
  120000,
)
